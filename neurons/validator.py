#!/usr/bin/env python3
"""GAUNTLET replay validator.

Broadcasts the round's target package, collects commitments, then reveals,
**re-executes every revealed claim in the deterministic harness**, and sets
on-chain weights from the validator core (``gauntlet.validator_core``):
margin over the multi-seed public baseline, novelty decay x0.5, family
saturation cap, champion/tail 70/30 across independent families, burn
when nothing beats the baseline. A claim that does not reproduce — or
only matches the public library — gets zero weight. The validator
never votes on plausibility, it re-runs the attack and reads the numbers.
Each round's recomputable log is written to --log-dir (verify with
``python3 scripts/verify_round.py <log>``).

Modes:
  --mock   run the full round loop locally with no chain (demo / CI).
  live     attach to a registered testnet netuid, poll every 60s,
           score a round when claims reveal, and set weights on
           chain after a scored round (chain tempo / weights rate
           limit still apply on chain; this loop does not claim to
           set weights exactly per tempo). A round with no revealed
           claims sets NO weights — previous weights stand; the burn
           weight vector is set only when claims were scored and none
           beat the baseline. Identical claims are ordered by the
           round-nonce tie-break in validator_core, never by axon /
           metagraph UID order. The replay ledger persists atomically
           to --ledger-path (default <log-dir>/claim-ledger.json) and
           is reloaded at startup, so restarts keep fingerprint
           ownership and the round-log hash chain.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, __file__.rsplit("/neurons/", 1)[0])

from gauntlet.adjudication import ClaimLedger, record_key
from gauntlet.claims import is_finite_number
from gauntlet.claims import Claim
from gauntlet.mechanisms import MECHANISMS
from gauntlet.round import run_local_round
from gauntlet.validator_core import commitment_key, score_validator_round


def _placeholder_claim(axon_hotkey: str, mechanism: str,
                       attack_class: str, budget: float,
                       round_id: str, salt) -> Claim:
    """Recorded zero for an unparseable/impersonating reveal.

    Empty ``claimed`` adjudicates ``invalid_claim`` in the round log
    instead of the reveal silently vanishing (or crashing the
    validator)."""
    return Claim(round_id=round_id, miner_id=str(axon_hotkey),
                 mechanism=mechanism, attack_class=attack_class,
                 budget=budget, strategy_params={}, claimed={},
                 salt=salt if isinstance(salt, str) else repr(salt)[:512])


# Reveal size bound (fix round 6): an honest claim_json is well
# under 2 KB (params capped at 1024 bytes by the whitelist). A
# reveal larger than this is a placeholder invalid_claim WITHOUT
# parsing — "["*100000 previously RecursionError-crashed the
# validator inside json.loads, outside the except tuple.
MAX_CLAIM_JSON_BYTES = 8192

# Aggregate batch caps (fix round 7, consult ChatGPT): the per-
# reveal 8 KB cap bounds ONE payload, but many axons x 12
# (class, budget) batches of ~8 KB reveals could still DoS
# validator memory/CPU in parse + adjudication + round log.
# Per round, at most MAX_CLAIMS_PER_ROUND reveals are processed
# (parsed/adjudicated on their merits) and at most
# MAX_REVEAL_BYTES_PER_ROUND reveal bytes are parsed; reveals
# beyond either cap are recorded as placeholder invalid_claim
# WITHOUT parsing (counted in the shared batch_budget dict the
# live loop threads through every batch of the round). Order is
# batch/axon order — a fairness limit stated plainly: at netuid
# 688 scale (3 UIDs) the cap is unreachable honestly; raise it
# as the subnet grows, before honest claims can hit it.
MAX_CLAIMS_PER_ROUND = 512
MAX_REVEAL_BYTES_PER_ROUND = MAX_CLAIMS_PER_ROUND * MAX_CLAIM_JSON_BYTES


def process_commit_batch(axons, responses, attack_class: str,
                         budget: float, commitments: dict,
                         commit_meta: dict, sequence: int, *,
                         block, timestamp: str) -> int:
    """Record one (class, budget) commit batch; return next sequence.

    Keyed by axon hotkey + the *queried* pair, never by response
    fields: a miner returning ``budget="x"`` or a lying attack_class
    cannot crash keying or overwrite another pair's commitment
    (fix round 3). Sequence is audit metadata only — identical
    claims are decided by the validator_core nonce tie-break, not
    by this axon-list order."""
    for ax, resp in zip(axons, responses or []):
        try:
            commitment = getattr(resp, "commitment", "")
            if not isinstance(commitment, str) or not commitment:
                continue
            key = commitment_key(ax.hotkey, attack_class, budget)
            commitments[key] = commitment[:128]
            commit_meta[key] = {"sequence": sequence, "block": block,
                                "timestamp": timestamp}
            sequence += 1
        except Exception:  # noqa: BLE001 - one axon never kills
            continue        # the batch (fix round 6)
    return sequence


def process_reveal_batch(axons, responses, attack_class: str,
                         budget: float, commitments: dict,
                         commit_meta: dict, claims: list,
                         claim_commitments: list, claim_order: list, *,
                         mechanism: str, round_id: str, block,
                         timestamp: str,
                         batch_budget: dict | None = None) -> None:
    """Collect one (class, budget) reveal batch in place.

    Every non-empty reveal becomes a claim in the round: parseable
    claims adjudicate on their merits (malformed fields zero with a
    recorded reason in validator_core), unparseable or
    impersonating reveals become placeholder ``invalid_claim``
    rows. Nothing here raises on miner-controlled payloads.

    Aggregate caps (fix round 7): ``batch_budget`` is the round-
    shared {"processed": int, "bytes": int, "ignored_excess": int}
    counter; reveals beyond MAX_CLAIMS_PER_ROUND processed or
    MAX_REVEAL_BYTES_PER_ROUND parsed bytes become placeholder
    invalid_claim rows unparsed and increment ignored_excess.
    Callers that omit it get a per-call budget seeded from the
    claims already accumulated."""
    if batch_budget is None:
        batch_budget = {"processed": len(claims), "bytes": 0,
                        "ignored_excess": 0}
    for ax, resp in zip(axons, responses or []):
        # Per-axon isolation (fix round 6): ANY failure handling
        # one miner's reveal — RecursionError from deeply nested
        # JSON, OverflowError from a 401-digit integer, hostile
        # types — records that miner as placeholder invalid_claim
        # and the batch continues. One bad miner never kills the
        # round or the process.
        try:
            claim_json = getattr(resp, "claim_json", "")
            if not claim_json:
                continue
            salt = getattr(resp, "salt", "")
            claim = None
            reveal_bytes = len(claim_json) \
                if isinstance(claim_json, str) else 0
            over_cap = (
                batch_budget["processed"] >= MAX_CLAIMS_PER_ROUND
                or batch_budget["bytes"] + reveal_bytes
                > MAX_REVEAL_BYTES_PER_ROUND)
            if over_cap:
                # Recorded invalid/ignored with the aggregate-cap
                # reason counted; never parsed (fix round 7).
                batch_budget["ignored_excess"] += 1
            else:
                batch_budget["processed"] += 1
                batch_budget["bytes"] += reveal_bytes
            if not over_cap and isinstance(claim_json, str) \
                    and len(claim_json) <= MAX_CLAIM_JSON_BYTES:
                try:
                    core = json.loads(claim_json)
                    if isinstance(core, dict):
                        claim = Claim(
                            salt=salt if isinstance(salt, str)
                            else repr(salt)[:512], **core)
                except Exception:  # noqa: BLE001 - parse/hostile
                    claim = None
            # A reveal must belong to the axon hotkey that
            # committed it; impersonation earns a recorded
            # invalid_claim zero. Oversize/unparseable likewise.
            if claim is None or claim.miner_id != ax.hotkey:
                claim = _placeholder_claim(ax.hotkey, mechanism,
                                           attack_class, budget,
                                           round_id, salt)
            key = commitment_key(ax.hotkey, claim.attack_class,
                                 claim.budget)
            claims.append(claim)
            claim_commitments.append(commitments.get(key, ""))
            claim_order.append(commit_meta.get(key, {
                "sequence": 10 ** 9 + len(claims),
                "block": block, "timestamp": timestamp}))
        except Exception:  # noqa: BLE001
            try:
                claims.append(_placeholder_claim(
                    ax.hotkey, mechanism, attack_class, budget,
                    round_id, getattr(resp, "salt", "")))
                claim_commitments.append("")
                claim_order.append({
                    "sequence": 10 ** 9 + len(claims),
                    "block": block, "timestamp": timestamp})
            except Exception:  # noqa: BLE001 - axon itself hostile;
                continue        # skip it, never crash the batch

class PersistenceError(RuntimeError):
    """Ledger/round-log persistence failed: the round must NOT pay.

    Fix round 4 (24 Dec 2026, consult round 3 blocker G): before
    this, a ledger save failure was printed and the validator went
    on to set_weights on chain — miners were paid while the
    fingerprint-ownership record vanished on restart. Persistence
    is now fail-closed: any failure before set_weights aborts the
    round and stops the process with a critical error."""


class RateLimitedNotSent(RuntimeError):
    """set_weights provably never sent: chain weights rate limit.

    Fix round 6: the SDK's own set_weights checks
    blocks_since_last_update(netuid, uid) > weights_rate_limit
    (netuid) before attempting and silently returns
    success=False with NO attempt when rate-limited — previously
    indistinguishable here from an unknown failure, so the
    validator SystemExit(4)-ed and startup refused until manual
    acknowledgement for a round that provably never paid. The
    live path now pre-checks with the same SDK methods; only the
    pre-check path raises this. A success=False AFTER the
    pre-check passed remains unknown and keeps SystemExit(4).
    Carries the measured state dict for the receipt."""

    def __init__(self, state: dict):
        super().__init__(
            "weights rate limit: blocks_since_last_update="
            f"{state.get('blocks_since_last_update')} <= "
            f"weights_rate_limit={state.get('weights_rate_limit')}; "
            "set_weights not attempted, nothing sent")
        self.state = state


def weights_rate_limit_state(subtensor, netuid: int, uid: int):
    """Measured rate-limit state via the SDK's own methods, or
    None when it cannot be read (RPC failure / unknown uid) —
    callers then fall back to the unknown-outcome path, never
    assume rate-limited. Attempt condition mirrors the SDK:
    blocks_since_last_update > weights_rate_limit."""
    try:
        bslu = subtensor.blocks_since_last_update(netuid, uid)
        wrl = subtensor.weights_rate_limit(netuid)
    except Exception:  # noqa: BLE001 - RPC read failure
        return None
    if bslu is None or wrl is None:
        return None
    return {"blocks_since_last_update": int(bslu),
            "weights_rate_limit": int(wrl),
            "rate_limited": int(bslu) <= int(wrl)}


class NoPayableUidsNotSent(RuntimeError):
    """set_weights provably never sent: no payable UID row.

    Fix round 7: previously the live closure returned a string
    ("no payable uids; nothing set") that finalize_round treated
    as a successful set — best-paid record would have been born
    from a round that sent nothing. Like RateLimitedNotSent this
    completes the round with a not-sent receipt; ownership stays
    recorded, the paid record does not."""


def set_weights_with_precheck(subtensor, wallet, netuid: int,
                              own_uid, uids, weights, *,
                              wait_for_inclusion: bool = False):
    """The live set_weights call site, extracted for regression
    tests (fix round 7, consult DeepSeek: the pre-check call site
    in the live loop tail was unverified from the fetch).

    Order is the contract: empty row -> NoPayableUidsNotSent
    (nothing attempted); rate-limit pre-check with the SDK's own
    methods -> RateLimitedNotSent BEFORE any extrinsic; only
    then subtensor.set_weights. A success=False AFTER the
    pre-check passed (state changed between pre-check and SDK,
    or any other rejection) is an UNKNOWN outcome and raises
    RuntimeError — never reclassified as not-sent (consult
    ChatGPT race condition)."""
    if not uids:
        raise NoPayableUidsNotSent(
            "no payable uids; set_weights not attempted")
    if own_uid is not None:
        state = weights_rate_limit_state(subtensor, netuid, own_uid)
        if state is not None and state["rate_limited"]:
            raise RateLimitedNotSent(state)
    resp = subtensor.set_weights(
        wallet=wallet, netuid=netuid, uids=uids, weights=weights,
        wait_for_inclusion=wait_for_inclusion)
    if getattr(resp, "success", True) is False:
        raise RuntimeError(f"set_weights rejected: {resp!r}")
    return resp


def atomic_write_json(path: str, obj) -> None:
    """Write JSON atomically (temp in same dir + fsync + rename +
    best-effort dir fsync), strict JSON (allow_nan=False).

    Atomicity is per file only: it does not make the multi-step
    log -> ledger -> chain -> receipt sequence a single atomic
    transaction (startup reconciliation covers part of the crash
    windows; on-chain finality uncertainty remains). The target
    is canonicalised with ``realpath`` so writing through a
    symlink alias updates the physical file (fix round 5)."""
    path = os.path.realpath(path)
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".gauntlet-",
                               suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2, allow_nan=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        dfd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def acquire_ledger_lock(ledger_path: str):
    """Exclusive single-writer flock on ``<ledger_path>.lock``.

    Held for the validator process lifetime (the returned fd must
    stay open). A second validator pointed at the same ledger is
    refused at startup instead of racing absorb/save and silently
    overwriting ownership. The path is canonicalised with
    ``realpath`` first (fix round 5), so a symlink/alias to the
    same physical ledger resolves to the same lock file instead
    of a second, independent lock. Returns the lock fd."""
    canonical = os.path.realpath(ledger_path)
    lock_path = canonical + ".lock"
    os.makedirs(os.path.dirname(lock_path), exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise SystemExit(
            f"claim ledger {canonical} is already "
            f"locked by another validator process ({lock_path}); "
            "refusing to start a second writer on the same ledger")
    return fd


def _round_log_files(log_dir: str) -> list[str]:
    if not log_dir or not os.path.isdir(log_dir):
        return []
    names = [n for n in os.listdir(log_dir)
             if n.endswith(".json")
             and not n.endswith(".weights.json")
             and n != "claim-ledger.json"
             and not n.startswith(".")]
    return [os.path.join(log_dir, n) for n in names]


def _log_content_order(path: str, log: dict):
    """Order key from the log's own contents, not filesystem mtime.

    Fix round 5: mtime order breaks when logs are restored from a
    backup (timestamps change) and can silently reorder history.
    Prefer the recorded chain block, then a numeric ``block-<n>``
    round id, then the recorded timestamp; mtime/path are only
    the last-resort tie-break for logs carrying none of those.
    If content order disagrees with the ledger hash chain,
    reconcile_startup refuses — it never falls back to mtime
    order to make a broken chain look consistent."""
    block = log.get("block")
    if isinstance(block, (int, float)) \
            and not isinstance(block, bool) and block == block \
            and abs(block) != float("inf"):
        return (0, float(block), os.path.getmtime(path), path)
    round_id = str(log.get("round_id") or "")
    if round_id.startswith("block-"):
        try:
            return (0, float(int(round_id[len("block-"):], 10)),
                    os.path.getmtime(path), path)
        except ValueError:
            pass
    timestamp = log.get("timestamp")
    if isinstance(timestamp, str) and timestamp:
        return (1, timestamp, os.path.getmtime(path), path)
    return (2, "", os.path.getmtime(path), path)


def _read_receipt(log_path: str):
    """Weights receipt dict for a round log, or None if absent.
    A present-but-corrupt receipt refuses startup: it is the
    payment record the hash chain now depends on (fix round 7)."""
    receipt_path = log_path[:-len(".json")] + ".weights.json"
    if not os.path.exists(receipt_path):
        return None
    try:
        with open(receipt_path, encoding="utf-8") as f:
            receipt = json.load(f)
    except (OSError, ValueError) as e:
        raise SystemExit(
            f"weights receipt {receipt_path} is unreadable/corrupt "
            f"({e}); refusing to start until the operator "
            "inspects it")
    if not isinstance(receipt, dict):
        raise SystemExit(
            f"weights receipt {receipt_path} is not a JSON object; "
            "refusing to start")
    return receipt


def _effective_after_hash(log_path: str, log: dict) -> str:
    """Ledger hash the NEXT round must chain from (fix round 7).

    The round log's ledger_after is ownership-only (written
    before payment). When weights were set, the receipt carries
    ledger_after_payment (ownership + best-paid record) and that
    is the chain head; for not-sent receipts (rate-limited / no
    payable uids) and missing receipts the head is the log's
    ownership-only ledger_after."""
    receipt = _read_receipt(log_path)
    if receipt is not None and receipt.get("status") == "set" \
            and isinstance(receipt.get("ledger_after_payment_hash"),
                           str):
        embedded = ClaimLedger.from_dict(
            receipt.get("ledger_after_payment")).ledger_hash()
        if embedded != receipt["ledger_after_payment_hash"]:
            raise SystemExit(
                f"weights receipt for {log_path}: embedded "
                "ledger_after_payment does not hash to "
                "ledger_after_payment_hash; refusing to start on "
                "a broken hash chain")
        return receipt["ledger_after_payment_hash"]
    return log["ledger_after_hash"]


def _expected_after_payment(log: dict) -> ClaimLedger:
    """Ownership ledger_after + best-paid records recomputed from
    the log's own paid rows. Lets reconciliation recognise the
    crash window 'best-paid saved, receipt not yet written'
    without trusting a receipt that does not exist."""
    from gauntlet.mechanisms import MechanismPackage
    ledger = ClaimLedger.from_dict(log.get("ledger_after"))
    try:
        pkg = MechanismPackage.from_dict(log["package"])
    except Exception:  # noqa: BLE001 - malformed log package
        return ledger
    for row in log.get("claims") or []:
        if not isinstance(row, dict):
            continue
        if row.get("adjudication_reason") != "valid" \
                or not is_finite_number(row.get("final_score")) \
                or float(row["final_score"]) <= 0 \
                or not is_finite_number(row.get("utility_u")):
            continue
        key = record_key(pkg, str(row.get("attack_class") or ""))
        current = ledger.best_paid.get(key)
        if current is None \
                or float(row["utility_u"]) > float(current["u"]):
            ledger.best_paid[key] = {
                "u": float(row["utility_u"]),
                "hotkey": str(row.get("miner_hotkey") or "")}
    return ledger



def reconcile_startup(ledger: ClaimLedger, ledger_path: str,
                      log_dir: str, *,
                      acknowledge_unreceipted: bool = False,
                      acknowledge_missing_history: str = "") -> dict:
    """Verify ledger <-> round-log hash chain before scoring.

    finalize_round writes (1) round log, (2) ledger, (3) weights,
    (4) weights receipt. The log embeds ledger_before/after, so a
    crash between steps is recoverable or detectable here:

    - ledger == last log's ledger_after (ownership-only, fix
      round 7) + not-sent receipt: clean. + "set" receipt: crash
      after receipt, before best-paid save — recover
      ledger_after_payment from the receipt. Ledger ==
      receipt ledger_after_payment: clean. The hash chain heads
      at the receipt's ledger_after_payment for set rounds, at
      the log's ownership-only ledger_after otherwise.
    - ledger == last log's ledger_before: crash after log, before
      ledger save; weights were provably never set (step 3 runs
      only after step 2). Recover by persisting ledger_after.
    - ledger == ledger_after but NO receipt: weights may or may
      not have landed. Refuse to start until the operator checks
      the chain and passes --acknowledge-unreceipted-round.
    - ledger matches neither, or the log chain itself is broken
      (log N ledger_before != log N-1 ledger_after, or embedded
      ledger dicts do not hash to their stated hashes): refuse.
    - NON-EMPTY ledger but NO round logs at all: refuse (fix
      round 5, ChatGPT round-4 blocker). Before this, startup
      only warned and scored on — deleting every log (or pointing
      --log-dir at an empty/wrong directory) silently skipped
      receipt and hash-chain verification while ownership
      persisted. An empty ledger with no logs is a fresh install
      and starts clean. The only way past a non-empty ledger
      with missing history is the explicit operator flag
      --acknowledge-missing-round-history "<reason>", recorded
      in the startup output; it has no config/env default.
    """
    logs = []
    for path in _round_log_files(log_dir):
        try:
            with open(path, encoding="utf-8") as f:
                log = json.load(f)
        except (OSError, ValueError) as e:
            raise SystemExit(
                f"round log {path} is unreadable/corrupt ({e}); "
                "refusing to start until the operator inspects it")
        if not isinstance(log, dict) \
                or "ledger_before_hash" not in log \
                or "ledger_after_hash" not in log:
            continue  # not a validator round log; ignore
        for side in ("before", "after"):
            embedded = ClaimLedger.from_dict(
                log.get(f"ledger_{side}")).ledger_hash()
            if embedded != log[f"ledger_{side}_hash"]:
                raise SystemExit(
                    f"round log {path}: embedded ledger_{side} does "
                    "not hash to ledger_"
                    f"{side}_hash; refusing to start on a broken "
                    "hash chain")
        logs.append((path, log))
    # Order by log contents (block / block-<n> round id /
    # timestamp), mtime only as last-resort tie-break (fix round
    # 5). Content order vs hash chain disagreement refuses below
    # instead of reordering by mtime to hide it.
    logs.sort(key=lambda item: _log_content_order(item[0], item[1]))
    for (prev_path, prev), (path, log) in zip(logs, logs[1:]):
        if log["ledger_before_hash"] != _effective_after_hash(
                prev_path, prev):
            raise SystemExit(
                f"round log chain broken at {path}: ledger_before_"
                f"hash != previous log ({prev_path}) effective "
                "ledger-after hash (receipt ledger_after_payment "
                "for set rounds, ownership ledger_after otherwise) "
                "in content order; refusing to start")
    if not logs:
        if not ledger.owners and not ledger.best_paid:
            return {"reconcile": "no_round_logs_fresh_install",
                    "ledger_owners": 0,
                    "warning": None}
        reason = (acknowledge_missing_history or "").strip()
        if not reason:
            raise SystemExit(
                f"claim ledger {os.path.realpath(ledger_path)} "
                f"holds {len(ledger.owners)} fingerprint "
                f"owner(s) but log dir "
                f"{os.path.realpath(log_dir) if log_dir else '(none)'} "
                "contains no round logs: payment history, weights "
                "receipts and the ledger hash chain cannot be "
                "verified (logs deleted, or --log-dir pointing at "
                "the wrong directory). Refusing to start. Restore "
                "the round logs / fix --log-dir, or — only after "
                "verifying the on-chain weights history — restart "
                "with --acknowledge-missing-round-history "
                "\"<reason>\"")
        return {"reconcile": "missing_history_acknowledged",
                "ledger_owners": len(ledger.owners),
                "warning": ("non-empty ledger started WITHOUT "
                            "round-log history by explicit "
                            "operator acknowledgement; receipt and "
                            "hash-chain verification skipped"),
                "acknowledge_missing_history_reason": reason}
    last_path, last = logs[-1]
    current = ledger.ledger_hash()
    receipt = _read_receipt(last_path)
    receipt_path = last_path[:-len(".json")] + ".weights.json"
    if current == last["ledger_before_hash"] \
            and current != last["ledger_after_hash"]:
        # Crash after log, before ownership-ledger save: weights
        # provably never set (payment runs only after the save).
        recovered = ClaimLedger.from_dict(last["ledger_after"])
        recovered.save(ledger_path)
        if ClaimLedger.load(ledger_path).ledger_hash() != \
                last["ledger_after_hash"]:
            raise SystemExit(
                "ledger recovery from round log did not verify; "
                "refusing to start")
        ledger.owners = recovered.owners
        ledger.best_paid = recovered.best_paid
        return {"reconcile": "recovered_ledger_from_log",
                "round_id": last.get("round_id"),
                "weights_were_set": False,
                "ledger_owners": len(ledger.owners)}
    if receipt is not None and receipt.get("status") == "set" \
            and isinstance(receipt.get("ledger_after_payment_hash"),
                           str):
        after_payment_hash = _effective_after_hash(last_path, last)
        if current == after_payment_hash:
            return {"reconcile": "clean",
                    "round_id": last.get("round_id"),
                    "ledger_owners": len(ledger.owners)}
        if current == last["ledger_after_hash"]:
            # Crash after set_weights + receipt, before the
            # best-paid ledger save (fix round 7 order). The
            # receipt embeds the exact post-payment ledger;
            # recover it — weights WERE set.
            recovered = ClaimLedger.from_dict(
                receipt.get("ledger_after_payment"))
            recovered.save(ledger_path)
            if ClaimLedger.load(ledger_path).ledger_hash() != \
                    after_payment_hash:
                raise SystemExit(
                    "best-paid recovery from weights receipt did "
                    "not verify; refusing to start")
            ledger.owners = recovered.owners
            ledger.best_paid = recovered.best_paid
            return {"reconcile": "recovered_best_paid_from_receipt",
                    "round_id": last.get("round_id"),
                    "weights_were_set": True,
                    "ledger_owners": len(ledger.owners)}
    if current == last["ledger_after_hash"] \
            or current == _expected_after_payment(last).ledger_hash():
        if receipt is not None:
            # Not-sent receipt (rate-limited / no payable uids):
            # ownership recorded, no paid record, clean. A "set"
            # receipt without ledger_after_payment is a pre-fix7
            # receipt whose ledger_after already included the
            # record; also clean at ledger_after.
            return {"reconcile": "clean",
                    "round_id": last.get("round_id"),
                    "ledger_owners": len(ledger.owners)}
        if not acknowledge_unreceipted:
            raise SystemExit(
                f"last round {last.get('round_id')!r} persisted its "
                "log+ledger but has no weights receipt "
                f"({receipt_path}): set_weights may or may not have "
                "landed before a crash. Check the chain, then "
                "restart with --acknowledge-unreceipted-round. "
                "Refusing to score on an unverified payment state")
        return {"reconcile": "unreceipted_acknowledged",
                "round_id": last.get("round_id"),
                "ledger_owners": len(ledger.owners)}
    raise SystemExit(
        "claim ledger matches neither ledger_before, ownership "
        "ledger_after, nor ledger_after_payment of last round log "
        f"{last_path}; ownership state has diverged — refusing "
        "to start until the operator reconciles it explicitly")


def finalize_round(result, ledger: ClaimLedger, ledger_path: str,
                   log_dir: str, round_id: str,
                   set_weights_fn) -> dict:
    """Persist-then-pay, fail-closed (fix round 4, blocker G;
    ownership/record split fix round 7).

    Order: (1) round log atomically — embeds ledger_before and
    ownership-only ledger_after, the write-ahead record;
    (2) ownership absorb + atomic save; (3) set_weights via
    callback; (4) weights receipt; (5) ONLY on set success,
    best-paid record absorb + save (receipt already embeds
    ledger_after_payment, so a crash between (4) and (5)
    recovers from the receipt at startup). Any failure in
    (1)/(2) raises PersistenceError and set_weights is NEVER
    called. Provably-not-sent outcomes (RateLimitedNotSent,
    NoPayableUidsNotSent) complete the round with a not-sent
    receipt: ownership STAYS recorded (revealed claim; cancelling
    would let a copycat steal the fingerprint), the best-paid
    record is NOT born (no phantom bar from an unpaid round —
    stale-record griefing). Unknown failures propagate: log+
    ownership ledger are consistent, startup reconciliation
    detects the missing receipt instead of paying blind."""
    # Fail-closed on missing log dir (fix round 6): --log-dir ""
    # previously skipped the round log AND receipt entirely and
    # still paid — payment with no recomputable record. No log
    # dir, no weights.
    if not log_dir:
        raise PersistenceError(
            "no log dir configured; weights NOT set — a paid round "
            "without a recomputable round log is not allowed "
            "(pass --log-dir)")
    log_path = os.path.join(os.path.abspath(log_dir),
                            f"{round_id}.json")
    receipt_path = log_path[:-len(".json")] + ".weights.json"
    try:
        atomic_write_json(log_path, result.log)
    except (OSError, ValueError) as e:
        raise PersistenceError(
            f"round log write failed ({e}); weights NOT set") \
            from e
    ledger.absorb(result.adjudications, only_paid=True,
                  include_best_paid=False)
    try:
        ledger.save(ledger_path)
    except OSError as e:
        raise PersistenceError(
            f"ledger save failed ({e}); weights NOT set — "
            "ownership must persist before anyone is paid") from e
    # Verify what is on disk is what we think we paid on.
    if ClaimLedger.load(ledger_path).ledger_hash() != \
            result.log["ledger_after_hash"]:
        raise PersistenceError(
            "persisted ledger does not match round log "
            "ledger_after_hash; weights NOT set")
    try:
        receipt = set_weights_fn(result.weights)
    except (RateLimitedNotSent, NoPayableUidsNotSent) as e:
        # Provably not sent. Record a receipt so startup
        # reconciliation stays clean, complete the round WITHOUT
        # killing the process. Ownership deliberately STAYS
        # recorded (ledger already persisted): the claim is
        # revealed, so cancelling ownership would let a copycat
        # steal the fingerprint during the rate-limit window; the
        # originator keeps its rights and is paid on resubmission
        # next round, while this round's weights simply never
        # landed and previous on-chain weights stand. The
        # best-paid δ record is NOT recorded (fix round 7): it is
        # a paid record, and nobody was paid.
        status = ("rate_limited_not_sent"
                  if isinstance(e, RateLimitedNotSent)
                  else "not_sent_no_payable_uids")
        body = {"round_id": round_id,
                "status": status,
                "ledger_after_hash": result.log["ledger_after_hash"],
                "ledger_after_payment": result.ledger_after,
                "ledger_after_payment_hash":
                    result.log["ledger_after_hash"],
                "weights": result.weights,
                "ownership_recorded": True,
                "best_paid_recorded": False}
        if isinstance(e, RateLimitedNotSent):
            body["rate_limit_state"] = e.state
        atomic_write_json(receipt_path, body)
        outcome = {"log_path": log_path, "ledger_path": ledger_path,
                   "weights_set": False, "status": status,
                   "best_paid_recorded": False}
        if isinstance(e, RateLimitedNotSent):
            outcome["rate_limit_state"] = e.state
        return outcome
    after_payment = result.ledger_after_payment \
        or result.ledger_after
    after_payment_hash = ClaimLedger.from_dict(
        after_payment).ledger_hash()
    atomic_write_json(
        receipt_path,
        {"round_id": round_id,
         "status": "set",
         "ledger_after_hash": result.log["ledger_after_hash"],
         "ledger_after_payment": after_payment,
         "ledger_after_payment_hash": after_payment_hash,
         "weights": result.weights,
         "ownership_recorded": True,
         "best_paid_recorded": True,
         "set_weights_response": repr(receipt)[:512]})
    # Weights landed: NOW the best-paid record is born. Receipt
    # is already on disk embedding ledger_after_payment, so a
    # save failure here is recoverable at startup from the
    # receipt — but it must still stop the process loudly
    # (RuntimeError -> live SystemExit(4)), never score on with
    # an in-memory ledger the disk does not have.
    ledger.record_best_paid(result.adjudications)
    try:
        ledger.save(ledger_path)
    except OSError as e:
        raise RuntimeError(
            f"best-paid ledger save failed after weights set "
            f"({e}); receipt {receipt_path} embeds "
            "ledger_after_payment for startup recovery") from e
    if ClaimLedger.load(ledger_path).ledger_hash() != \
            after_payment_hash:
        raise RuntimeError(
            "persisted ledger does not match receipt "
            "ledger_after_payment_hash after weights set; "
            "startup reconciliation will refuse/recover")
    return {"log_path": log_path, "ledger_path": ledger_path,
            "weights_set": True, "status": "set",
            "best_paid_recorded": True}


def mock_round(mechanism: str) -> None:
    pkg = MECHANISMS[mechanism]
    result = run_local_round(pkg, round_id="mock-1",
                             miner_ids=[f"miner-{i}" for i in range(4)])
    failed = [v for v in result.verifications if not v.ok]
    print(json.dumps({
        "mechanism": mechanism,
        "claims_verified": sum(1 for v in result.verifications if v.ok),
        "claims_failed": len(failed),
        "burn": result.validator.burn if result.validator else None,
        "champion_family": (result.validator.champion_family
                            if result.validator else None),
        "weights": result.weights,
        "grade": result.grade,
        "note": "library-default claims earn zero margin; a "
                "library-only round burns by design",
    }, indent=2))


def live(args) -> None:
    if not args.log_dir:
        raise SystemExit(
            "--log-dir must be non-empty: paid rounds without a "
            "recomputable round log are refused (fix round 6)")
    import bittensor as bt
    from gauntlet.netfix import maybe_apply_from_env
    maybe_apply_from_env()
    from gauntlet.mechanisms import MechanismPackage
    from gauntlet.scoring import ScoreBoard

    wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey)
    subtensor = bt.Subtensor(network=args.network)
    metagraph = subtensor.metagraph(args.netuid)
    if wallet.hotkey.ss58_address not in metagraph.hotkeys:
        raise SystemExit(
            f"hotkey {wallet.hotkey.ss58_address} is not registered on "
            f"netuid {args.netuid} ({args.network}); register first "
            f"(see README: testnet registration).")
    # Dendrite() takes no external_ip argument and calls
    # networking.get_external_ip() unconditionally, which fails on this VM
    # (see miner.py --external-ip note). Patch it to the VM's primary
    # interface IP — and NOTE: it must NOT equal the axon IP we query (see
    # the loopback rewrite below), because the dendrite maps "axon ip ==
    # my external ip" to the 0.0.0.0 endpoint, which this environment's
    # network sandbox blocks.
    import socket as _socket
    import bittensor.utils.networking as _nw

    def _primary_ip() -> str:
        try:
            s = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except OSError:
            return "198.19.0.2"

    _nw.get_external_ip = _primary_ip
    dendrite = bt.Dendrite(wallet=wallet)
    board = ScoreBoard()
    # Canonical paths, resolved once at startup and printed: a cwd
    # change can never silently point the validator at a different
    # (empty) ledger and reset fingerprint ownership (fix round 4),
    # and realpath collapses symlink aliases of the same physical
    # ledger/log dir onto one lock and one history (fix round 5).
    log_dir = os.path.realpath(args.log_dir)
    ledger_path = os.path.realpath(
        args.ledger_path
        or os.path.join(log_dir or ".", "claim-ledger.json"))
    _ledger_lock_fd = acquire_ledger_lock(ledger_path)  # noqa: F841
    try:
        ledger = ClaimLedger.load(ledger_path)
    except (OSError, ValueError) as e:
        raise SystemExit(
            f"claim ledger at {ledger_path} is unreadable/corrupt "
            f"({e}); refusing to start with reset fingerprint "
            f"ownership — fix or move the file explicitly")
    reconcile = reconcile_startup(
        ledger, ledger_path, log_dir,
        acknowledge_unreceipted=args.acknowledge_unreceipted_round,
        acknowledge_missing_history=(
            args.acknowledge_missing_round_history))
    print(json.dumps({"ledger_path": ledger_path,
                      "log_dir": log_dir,
                      "ledger_lock": ledger_path + ".lock",
                      "ledger_owners": len(ledger.owners),
                      **reconcile}),
          flush=True)
    pkg = MechanismPackage.from_dict(MECHANISMS[args.mechanism].to_dict())

    while True:
        metagraph.sync(subtensor=subtensor)
        round_id = f"block-{subtensor.block}"
        # 1. broadcast target, 2. collect commitments, 3. request reveals,
        # 4. re-execute every claim, 5. score, 6. set weights.
        # The commit/reveal exchange runs per (attack_class, budget) pair:
        # the miner builds one claim per pair, and the reveal carries the
        # pair so the miner can find the matching stored claim.
        from gauntlet.attacks import ATTACK_CLASSES
        from gauntlet.protocol import AttackCommit, AttackReveal, RoundTarget
        budgets = [50.0, 200.0, 1000.0]
        axons = [metagraph.axons[uid] for uid in range(len(metagraph.axons))
                 if metagraph.axons[uid].is_serving]
        # Axon endpoints are queried at their advertised IP by default,
        # so external miners are reachable. Same-host deployments on a
        # sandbox that blocks non-loopback TCP to its own interface IP
        # may opt in to loopback rewriting with --loopback-axons (or
        # GAUNTLET_LOOPBACK_AXONS=1): the *local copy* of the endpoint
        # becomes 127.0.0.1:same-port, on-chain record untouched. Never
        # enable it when external miners should be queried — it would
        # point their endpoints at this host.
        if args.loopback_axons:
            for ax in axons:
                ax.ip = "127.0.0.1"
        if axons:
            # Fresh random nonce per round: miners derive commitment
            # salts from it plus their own secret (claims.derive_salt),
            # so salts are neither guessable nor precomputable.
            import secrets as _secrets
            nonce = _secrets.token_hex(16)
            dendrite.query(axons, RoundTarget(
                round_id=round_id, nonce=nonce,
                package_json=json.dumps(pkg.to_dict())), deserialize=False)
            # Commitments are recorded with a receipt sequence
            # (counter + block + timestamp) as each commit response is
            # processed — audit metadata in the round log. It does
            # NOT decide identical claims: within one batch the
            # sequence is axon-list (UID) order, so identical
            # fingerprints are ordered by the nonce tie-break in
            # validator_core. Commitments are not published on-chain
            # and no commit window is chain-enforced today; ordering
            # is single-validator (shared nonce needed for
            # multi-validator agreement, not implemented).
            commitments = {}
            commit_meta = {}
            sequence = 0
            for attack_class in ATTACK_CLASSES:
                for budget in budgets:
                    commits = dendrite.query(axons, AttackCommit(
                        round_id=round_id, attack_class=attack_class,
                        budget=budget, nonce=nonce), deserialize=False)
                    sequence = process_commit_batch(
                        axons, commits, attack_class, budget,
                        commitments, commit_meta, sequence,
                        block=subtensor.block,
                        timestamp=time.strftime(
                            "%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
            claims, claim_commitments, claim_order = [], [], []
            # Round-shared aggregate reveal budget (fix round 7):
            # caps processed claims / parsed bytes across ALL
            # (class, budget) batches of this round.
            batch_budget = {"processed": 0, "bytes": 0,
                            "ignored_excess": 0}
            for attack_class in ATTACK_CLASSES:
                for budget in budgets:
                    reveals = dendrite.query(axons, AttackReveal(
                        round_id=round_id, attack_class=attack_class,
                        budget=budget), deserialize=False)
                    process_reveal_batch(
                        axons, reveals, attack_class, budget,
                        commitments, commit_meta, claims,
                        claim_commitments, claim_order,
                        mechanism=pkg.name, round_id=round_id,
                        block=subtensor.block,
                        timestamp=time.strftime(
                            "%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        batch_budget=batch_budget)
            if claims:
                miner_ids = sorted({c.miner_id for c in claims})
                burn_uid = args.burn_hotkey or ""
                try:
                    result = score_validator_round(
                        pkg, claims, claim_commitments, round_id,
                        miner_ids=miner_ids, burn_uid=burn_uid,
                        ledger=ledger, commit_order=claim_order,
                        validator_hotkey=wallet.hotkey.ss58_address,
                        round_nonce=nonce,
                        block=subtensor.block,
                        timestamp=time.strftime(
                            "%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        valid_uids=set(metagraph.hotkeys))
                except ValueError as e:
                    # e.g. burn required but no valid burn destination:
                    # an error, never a silent all-zero weight vector.
                    print(json.dumps({"round": round_id,
                                      "scoring_error": str(e)}),
                          flush=True)
                    time.sleep(60)
                    continue
                weights = result.weights
                print(json.dumps({
                    "round": round_id, "claims": len(claims),
                    "verified": sum(1 for a in result.adjudications
                                    if a.ok),
                    "adjudication_reasons": [a.reason
                                             for a in result.adjudications],
                    "burn": result.burn,
                    "champion_family": result.champion_family,
                    "baseline_hash": result.baseline_hash,
                    "ignored_excess_reveals":
                        batch_budget["ignored_excess"],
                    "weights": weights,
                }), flush=True)
                board.update({m: weights.get(m, 0.0) for m in miner_ids})
                uids, w = [], []
                for m, weight in weights.items():
                    if m in metagraph.hotkeys and weight > 0:
                        uids.append(metagraph.hotkeys.index(m))
                        w.append(weight)

                def _set_weights(_weights, _uids=uids, _w=w):
                    # Extracted call site (fix round 7):
                    # set_weights_with_precheck owns the order —
                    # no-payable-uids / rate-limit pre-check
                    # provably-not-sent BEFORE any extrinsic;
                    # success=False after pre-check = unknown.
                    own_uid = (metagraph.hotkeys.index(
                        wallet.hotkey.ss58_address)
                        if wallet.hotkey.ss58_address
                        in metagraph.hotkeys else None)
                    resp = set_weights_with_precheck(
                        subtensor, wallet, args.netuid, own_uid,
                        _uids, _w, wait_for_inclusion=False)
                    print(json.dumps({
                        "round": round_id, "set_weights_uids": _uids,
                        "set_weights": _w,
                        "response": repr(resp),
                    }), flush=True)
                    return resp

                # Fail-closed persist-then-pay (fix round 4): round
                # log -> ledger -> set_weights -> receipt. A
                # persistence failure stops the process BEFORE any
                # weight is set; it never prints-and-pays.
                try:
                    outcome = finalize_round(
                        result, ledger, ledger_path,
                        log_dir, round_id, _set_weights)
                    if outcome.get("status") in (
                            "rate_limited_not_sent",
                            "not_sent_no_payable_uids"):
                        print(json.dumps({
                            "round": round_id,
                            "status": outcome["status"],
                            "rate_limit_state":
                                outcome.get("rate_limit_state"),
                            "weights_set": False,
                            "ownership_recorded": True,
                            "best_paid_recorded": False,
                            "action": "round complete; previous "
                                      "on-chain weights stand; "
                                      "resubmission next round "
                                      "pays the originator",
                        }), flush=True)
                except PersistenceError as e:
                    print(json.dumps({
                        "round": round_id,
                        "critical_persistence_error": str(e),
                        "ledger_path": ledger_path,
                        "weights_set": False,
                        "action": "validator stopping; fix "
                                  "persistence, restart reconciles "
                                  "log/ledger before scoring",
                    }), flush=True)
                    raise SystemExit(3) from e
                except Exception as e:  # noqa: BLE001
                    # set_weights/receipt failed AFTER log+ledger
                    # persisted: stop; startup reconciliation will
                    # refuse until the operator verifies the chain
                    # (--acknowledge-unreceipted-round).
                    print(json.dumps({
                        "round": round_id,
                        "critical_set_weights_error": str(e),
                        "weights_set": "unknown",
                        "action": "validator stopping; verify "
                                  "on-chain weights before restart",
                    }), flush=True)
                    raise SystemExit(4) from e
            else:
                # No revealed claims: set NO weights (previous weights
                # stand). Burn vector only after a scored round where
                # no claim beat the baseline — documented in README.
                print(json.dumps({
                    "round": round_id, "claims": 0,
                    "commitments": len(commitments),
                    "weights_set": False,
                }), flush=True)
        time.sleep(60)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mock", action="store_true")
    ap.add_argument("--mechanism", default="naive-v1",
                    choices=list(MECHANISMS))
    ap.add_argument("--network", default="test")
    ap.add_argument("--netuid", type=int, default=None)
    ap.add_argument("--wallet_name", default="gauntlet")
    ap.add_argument("--wallet_hotkey", default="validator1")
    ap.add_argument("--burn-hotkey",
                    default=os.environ.get("GAUNTLET_BURN_HOTKEY", ""),
                    help="registered hotkey receiving 100%% weight on a "
                         "burn round (required live; burn without a "
                         "valid destination is an error, not zero)")
    ap.add_argument("--loopback-axons", action="store_true",
                    default=os.environ.get("GAUNTLET_LOOPBACK_AXONS")
                    == "1",
                    help="rewrite axon endpoints to 127.0.0.1 (same-host "
                         "sandbox only; breaks external miners)")
    ap.add_argument("--log-dir", default="results/round-logs",
                    help="write recomputable round logs here")
    ap.add_argument("--ledger-path",
                    default=os.environ.get("GAUNTLET_LEDGER_PATH", ""),
                    help="persistent replay-ledger file (atomic save "
                         "after every scored round, loaded at "
                         "startup); default <log-dir>/claim-ledger.json")
    ap.add_argument("--acknowledge-unreceipted-round",
                    action="store_true",
                    help="operator acknowledgement that the last "
                         "round's set_weights outcome was verified "
                         "on chain after a crash left log+ledger "
                         "persisted without a weights receipt; "
                         "without it startup refuses to score")
    # Deliberately NO env/config default: missing round history
    # with a non-empty ledger must never be auto-accepted by a
    # stale environment variable (fix round 5). The operator
    # types the flag + a reason, and both land in startup output.
    ap.add_argument("--acknowledge-missing-round-history",
                    metavar="REASON", default="",
                    help="explicit operator acknowledgement, with "
                         "a recorded reason, that the on-chain "
                         "weights history was verified despite a "
                         "non-empty claim ledger and NO round logs "
                         "in --log-dir (logs deleted or wrong "
                         "log dir); without it startup refuses")
    args = ap.parse_args()
    if args.mock or args.netuid is None:
        mock_round(args.mechanism)
    else:
        live(args)


if __name__ == "__main__":
    main()
