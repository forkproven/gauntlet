"""Validator scoring core — the path live neurons actually run.

Added 24 Dec 2026 (champion consult adjudication): before this module
the live validator scored raw damage-per-cost (``scoring.score_round``)
while the margin-over-baseline / family-cap / burn mechanism that the
README promises lived only in ``baseline.score_margin_round`` and was
exercised by attack scripts and tests. A judge reading the validator
would not find the pitched mechanism running. This module is now the
single scoring path for ``neurons/validator.py``,
``scripts/p0_live_rounds.py`` and the local round:

    adjudicate (commit-reveal, re-execution, cheat reasons)
    -> margin over the multi-seed public baseline grid
       (equal/worse = 0; see baseline.py for the grid boundary)
    -> novelty decay x0.5 per prior verified claim in the family
       (family = attack class; param jitter cannot reset it)
    -> family saturation cap (family total <= its best claim)
    -> champion/tail 70/30 across *independent families*: the
       champion family (highest capped family total) takes 70% of
       miner weight, tail families that beat the baseline share 30%
       pro-rata. With only one positive family it takes 100% —
       champion/tail must not burn weight nobody earned. A tail
       family that does not beat the baseline earns exactly 0.
    -> burn: no positive margin anywhere -> 100% to the burn
       destination; an invalid burn destination is an error.

Identical-claim ordering (24 Dec 2026 fix round 3): callers pass
``commit_order`` — the sequence/block/timestamp at which each
commitment was received — recorded per claim in the round log for
audit. It does NOT decide identical claims: inside one dendrite
batch the sequence is just axon-list (metagraph UID) processing
order, so the lowest UID always won identical claims and took the
ledger ownership. Identical executed-parameter fingerprints are
ordered by ``tie_break_key = SHA256(round_nonce | hotkey)``: the
live validator's fresh per-round nonce is unpredictable only
until it is broadcast: the nonce travels in RoundTarget BEFORE
commitment (miners derive salts from it), so after broadcast a
miner can compute SHA256(nonce | hotkey) for every hotkey it
controls and strategically pick which one submits an identical
claim. The tie-break removes UID/batch-position advantage, not
multi-hotkey selection advantage (roadmap: hash(nonce) commit +
reveal-or-forfeit + shared nonce; not implemented). This is single-validator ordering: two validators with
different nonces can pick different identical-claim winners, so
multi-validator agreement needs a shared round nonce (deployment
target, not implemented). Commitments are not published on-chain
and no commit window is enforced by the chain today. Split-equal
was rejected: it pays sybil hotkeys proportionally more for copying.

Every round emits a self-contained log (package, claims, commitments,
commit order, prior-ledger snapshot + hash, baseline hash, per-claim
verdicts, weight vector, resulting ledger + hash) that a third party
recomputes with one command:

    python3 scripts/verify_round.py round-log.json

Verification compares **every** derived field of the log against
recomputation (per-claim verified damage/cost, outcome, adjudication
reason, fingerprint, tie-break key, novelty, raw/final scores,
weights, burn, champion, baseline hash, ledger before/after) and
rejects any non-finite number (NaN/Infinity) anywhere in the log —
before fix round 3 a NaN weights/damage/final_score tamper verified
OK because ``abs(NaN - x) > tol`` is False. The log is
recomputable and internally consistent; it is not authenticated:
stated metadata that is an input
to recomputation (validator hotkey, block, timestamp, round nonce,
prior ledger) is checked for internal consistency and hash
integrity, not authenticity: proving the log really came from that
validator at that block needs a signature/chain anchor, which is
not implemented today. Consecutive logs chain through the ledger:
round N's effective ledger head (ownership-only
``ledger_after_hash``, or the weights receipt's
``ledger_after_payment_hash`` when weights were set — fix round
7) must equal round N+1's ``ledger_before_hash``; the live validator persists that ledger to
disk after every round (per-file atomic write; the log ->
ledger -> chain -> receipt sequence is not one atomic
transaction — startup reconciliation covers part of the crash
windows and on-chain finality uncertainty remains) so a
restart keeps ownership.

Deterministic and stdlib-only, like the rest of the core.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, field

from .adjudication import (NEAR_COPY_BELOW_RECORD,
                           NEAR_COPY_MIN_IMPROVEMENT, Adjudication,
                           ClaimLedger, adjudicate_round, record_key,
                           safe_claim_fingerprint)
from .baseline import (MarginClaim, MarginResult, baseline_hash,
                       baseline_utility, compute_baseline_multiseed,
                       score_margin_round)
from .claims import Claim, canonical_json, is_finite_number, safe_repr
from .mechanisms import MechanismPackage
from .scoring import NOVELTY_DECAY

CHAMPION_SHARE = 0.70
TAIL_SHARE = 0.30
LOG_VERSION = "gauntlet-round-log-v5"

_baseline_cache: dict[str, dict] = {}


def commitment_key(hotkey: str, attack_class: str, budget: float) -> tuple:
    """Commitments are keyed per miner hotkey + class + budget.

    Before 24 Dec 2026 the live paths keyed by (class, budget) alone,
    so two miners committing the same pair overwrote each other and
    the second reveal was checked against the first miner's hash.
    Malformed budgets/classes from an untrusted reveal must not crash
    keying (fix round 3: ``budget="x"`` killed the validator outside
    any try): non-numeric budgets key on their bounded repr, so the
    reveal simply finds no matching commitment and adjudicates zero.
    """
    if is_finite_number(budget):
        budget_key: object = float(budget)
    else:
        budget_key = ("malformed", safe_repr(budget, 80))
    return (str(hotkey), str(attack_class), budget_key)


def tie_break_key(round_nonce: str, hotkey: str) -> str:
    """Deterministic identical-claim tie-break: SHA256(nonce|hotkey).

    Independent of metagraph UID and batch position; unpredictable
    only until the nonce is broadcast in RoundTarget, after which
    any miner can compute this key for its own hotkeys (disclosed
    multi-hotkey selection advantage); recomputable
    from the round log (nonce + hotkey are recorded). Single-
    validator ordering — see module docstring.
    """
    return hashlib.sha256(
        f"{round_nonce}|{hotkey}".encode("utf-8")).hexdigest()


def _json_safe(value, depth: int = 0):
    """JSON-safe rendering of untrusted claim fields for the log.

    Finite scalars/dicts/lists pass through; non-finite floats and
    exotic types become typed markers, so writing a round log that
    contains a malformed claim can never crash or emit NaN tokens,
    and recomputation from the sanitised log adjudicates the same
    invalid claim with the same reason.
    """
    if isinstance(value, str):
        return value if len(value) <= 4096 else value[:4096]
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value.bit_length() > 1024:
            return {"__type__": "int",
                    "repr": f"<int {value.bit_length()} bits>"}
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else {
            "__nonfinite__": repr(value)}
    if isinstance(value, dict) and set(value) in (
            {"__type__", "repr"}, {"__nonfinite__"}):
        # Already a marker (log reconstruction): idempotent, so
        # recomputation renders the identical log (fix round 6).
        return {str(k): _json_safe(v, depth + 1)
                for k, v in value.items()}
    if depth > 6:
        return {"__type__": type(value).__name__,
            "repr": safe_repr(value, 128)}
    if isinstance(value, dict):
        return {str(k)[:128]: _json_safe(v, depth + 1)
                for k, v in list(value.items())[:64]}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v, depth + 1) for v in list(value)[:64]]
    return {"__type__": type(value).__name__,
            "repr": safe_repr(value, 128)}


def _baseline_table(pkg: MechanismPackage) -> dict:
    key = hashlib.sha256(
        canonical_json(pkg.to_dict()).encode("utf-8")).hexdigest()
    if key not in _baseline_cache:
        _baseline_cache[key] = compute_baseline_multiseed(pkg)
    return _baseline_cache[key]


def champion_tail(per_claim: list[float], families: list[str],
                  ) -> tuple[list[float], str | None]:
    """Apply champion/tail 70/30 across independent families.

    Input is the family-capped raw score per claim. Returns
    (final per-claim scores scaled so they sum to 1 when positive,
    champion family or None when everything is zero/burn).
    """
    fam_total: dict[str, float] = {}
    fam_first: dict[str, int] = {}
    for i, (score, fam) in enumerate(zip(per_claim, families)):
        # Non-finite scores never enter family totals (fix round 4).
        if isinstance(score, (int, float)) \
                and not isinstance(score, bool) \
                and math.isfinite(score) and score > 0:
            fam_total[fam] = fam_total.get(fam, 0.0) + score
            fam_first.setdefault(fam, i)
    if not fam_total:
        return [0.0] * len(per_claim), None
    champion = max(fam_total,
                   key=lambda f: (fam_total[f], -fam_first[f]))
    tail_total = sum(v for f, v in fam_total.items() if f != champion)
    out = [0.0] * len(per_claim)
    for i, (score, fam) in enumerate(zip(per_claim, families)):
        if not (isinstance(score, (int, float))
                and not isinstance(score, bool)
                and math.isfinite(score)) or score <= 0:
            continue
        if tail_total <= 0:
            out[i] = score / fam_total[champion]
        elif fam == champion:
            out[i] = CHAMPION_SHARE * score / fam_total[champion]
        else:
            out[i] = TAIL_SHARE * score / tail_total
    return out, champion


@dataclass
class ValidatorRoundResult:
    round_id: str
    mechanism: str
    adjudications: list[Adjudication]
    margin: MarginResult
    novelty_factors: list[float]
    per_claim_final: list[float]     # after champion/tail, sums to 1 or 0
    weights: dict[str, float]        # miner_id -> weight (+ burn key)
    burn: bool
    champion_family: str | None
    baseline_hash: str
    # Claims/commitments in scored (commit-sequence) order:
    claims: list[Claim] = field(default_factory=list)
    commitments: list[str] = field(default_factory=list)
    commit_order: list[dict] = field(default_factory=list)
    ledger_before: dict = field(default_factory=dict)
    # ledger_after = ownership absorbed, best-paid record NOT yet
    # updated (fix round 7): the log is the scoring record, written
    # before payment; the δ record is born only when set_weights
    # succeeds, and the weights receipt carries
    # ledger_after_payment. A rate-limited round therefore leaves
    # ownership recorded with no phantom paid record.
    ledger_after: dict = field(default_factory=dict)
    ledger_after_payment: dict = field(default_factory=dict)
    round_nonce: str = ""
    log: dict = field(default_factory=dict)


def _normalise_commit_order(commit_order: list[dict] | None,
                            n: int, block: int | None,
                            timestamp: str) -> list[dict]:
    if commit_order is None:
        return [{"sequence": i, "block": block, "timestamp": timestamp}
                for i in range(n)]
    out = []
    for i in range(n):
        entry = commit_order[i] if i < len(commit_order) else {}
        if not isinstance(entry, dict):
            entry = {}
        sequence = entry.get("sequence", i)
        if not is_finite_number(sequence):
            sequence = i
        entry_block = entry.get("block", block)
        if not is_finite_number(entry_block):
            entry_block = block if is_finite_number(block) else None
        entry_ts = entry.get("timestamp", timestamp)
        out.append({
            "sequence": int(sequence),
            "block": int(entry_block) if entry_block is not None else None,
            "timestamp": entry_ts if isinstance(entry_ts, str)
            else repr(entry_ts)[:64],
        })
    return out


def score_validator_round(
        pkg: MechanismPackage, claims: list[Claim],
        commitments: list[str], round_id: str, *,
        miner_ids: list[str], burn_uid: str,
        ledger: ClaimLedger | None = None,
        commit_order: list[dict] | None = None,
        validator_hotkey: str = "", block: int | None = None,
        timestamp: str = "",
        valid_uids: set[str] | frozenset | None = None,
        round_nonce: str = "",
        ) -> ValidatorRoundResult:
    """Adjudicate + margin-score one round; emit recomputable log.

    Ordering: claims keep recorded commit-sequence order, except
    identical executed-parameter fingerprints, which are ordered by
    ``tie_break_key(round_nonce, hotkey)`` inside their group — the
    duplicate winner and ledger owner never depend on metagraph UID
    or batch position. ``round_nonce`` should be the validator's
    fresh per-round nonce (live neuron passes it; local callers may
    omit it, falling back to ``round_id`` — deterministic, documented,
    and recorded in the log either way). Single-validator ordering:
    multi-validator agreement needs a shared nonce (not implemented).
    ``commit_order`` is audit metadata (sequence/block/timestamp of
    receipt), not an arrival proof. ``burn_uid`` is the weight
    destination for a burn round. The ledger is snapshotted before
    scoring and embedded in the log; this function does not mutate
    the caller's ledger — callers absorb with
    ``ledger.absorb(result.adjudications, only_paid=True,
    include_best_paid=False)``, persist it, set weights, and only
    on payment success ``ledger.record_best_paid(...)`` + persist
    again (fix round 7 ownership/record split; the live neuron's
    finalize_round implements exactly this order).
    Malformed claims adjudicate zero with a recorded reason; one
    bad claim never crashes or skips the round for honest miners.
    """
    claims = list(claims or [])
    commitments = list(commitments or [])
    if len(commitments) < len(claims):
        commitments += [""] * (len(claims) - len(commitments))
    commitments = commitments[:len(claims)]
    miner_ids = [str(m) for m in (miner_ids or [])]
    burn_uid = str(burn_uid or "")
    valid_uids = ({str(u) for u in valid_uids}
                  if valid_uids is not None else None)
    nonce = str(round_nonce) if round_nonce else str(round_id)
    order = _normalise_commit_order(commit_order, len(claims),
                                    block, timestamp)
    # Group position = earliest sequence in the identical-fingerprint
    # group; inside the group the nonce tie-break decides. Fingerprint
    # computation re-executes valid claims (bounded by the budget cap
    # and params whitelist); malformed claims fingerprint from their
    # normalised requested params without executing.
    # Per-claim isolation (fix round 6): fingerprinting one
    # hostile claim can never crash scoring for the round.
    fingerprints = [safe_claim_fingerprint(c, pkg=pkg)
                    for c in claims]
    group_min: dict[str, int] = {}
    for i, fp in enumerate(fingerprints):
        group_min[fp] = min(group_min.get(fp, order[i]["sequence"]),
                            order[i]["sequence"])
    # Miner id capped at the structure limit (128) in the
    # ordering key: a giant miner_id is truncated in the round
    # log, and recomputation must derive the identical order
    # (fix round 6).
    ranked = sorted(
        range(len(claims)),
        key=lambda i: (group_min[fingerprints[i]],
                       tie_break_key(nonce, str(getattr(
                           claims[i], "miner_id", ""))[:128]),
                       str(getattr(claims[i], "miner_id", ""))[:128],
                       i))
    claims = [claims[i] for i in ranked]
    commitments = [commitments[i] for i in ranked]
    order = [order[i] for i in ranked]

    ledger_before = (ledger.to_dict() if ledger is not None
                     else ClaimLedger().to_dict())
    adjudications = adjudicate_round(pkg, claims, commitments,
                                     round_id, ledger=ledger)
    # Near-copy record gate (fix round 6): a different hotkey is
    # paid for this mechanism+attack_class only if its measured
    # utility U beats the best previously PAID U by at least
    # NEAR_COPY_MIN_IMPROVEMENT (1%). The record holder resubmitting
    # its standing strategy is exempt. Gated claims zero with a
    # recorded reason; they do not count for novelty. Intra-round
    # copies are handled by the fingerprint (compute_units
    # excluded) + novelty/family cap; this gate is cross-round
    # ONLY (fix round 7 known limitation, measured): variant spray
    # in another dimension in the FIRST round, with no prior
    # record, still shares via novelty decay — originator first +
    # 10 work-jitter variants: originator 50.13%, spray collective
    # 49.87%; spray first: spray 99.95%, originator 0.049%. An
    # intra-round record gate is roadmap before live emission,
    # not implemented; near-copy is NOT solved for round one.
    prior_best = (ledger.best_paid if ledger is not None else {})
    for claim, adj in zip(claims, adjudications):
        if not adj.ok:
            continue
        reproduced = adj.verification.reproduced or {}
        damage = reproduced.get("emission_drain_pct", 0.0)
        cost = reproduced.get("attack_cost", 0.0)
        adj.utility_u = (
            float(damage) / max(float(cost), 1.0)
            if is_finite_number(damage) and is_finite_number(cost)
            else 0.0)
        adj.record_key = record_key(pkg, claim.attack_class)
        record = prior_best.get(adj.record_key)
        if record is not None and is_finite_number(record.get("u")) \
                and record.get("hotkey") != adj.miner_id \
                and adj.utility_u < float(record["u"]) * (
                    1.0 + NEAR_COPY_MIN_IMPROVEMENT):
            adj.ok = False
            adj.reason = NEAR_COPY_BELOW_RECORD
            adj.detail = (
                f"measured U {adj.utility_u:.6f} does not beat "
                f"best paid U {float(record['u']):.6f} for this "
                f"mechanism+class by >= "
                f"{NEAR_COPY_MIN_IMPROVEMENT:.0%} "
                f"(record holder {record.get('hotkey')!r}); "
                "near-copy jitter is not paid — a measured "
                "improvement of at least the threshold is")
    table = _baseline_table(pkg)
    b_hash = baseline_hash(table)

    novelty_factors: list[float] = []
    seen_family: dict[str, int] = {}
    margin_claims: list[MarginClaim] = []
    families: list[str] = []
    for claim, adj in zip(claims, adjudications):
        family = (claim.attack_class
                  if isinstance(claim.attack_class, str)
                  else repr(claim.attack_class)[:64])
        families.append(family)
        count = seen_family.get(family, 0)
        novelty = NOVELTY_DECAY ** count
        if adj.ok:
            seen_family[family] = count + 1
        novelty_factors.append(novelty)
        reproduced = adj.verification.reproduced or {}
        damage = reproduced.get("emission_drain_pct", 0.0)
        cost = reproduced.get("attack_cost", 0.0)
        margin_claims.append(MarginClaim(
            miner_id=adj.miner_id,
            fingerprint=adj.fingerprint,
            verified=adj.ok,
            damage_pct=float(damage) if is_finite_number(damage) else 0.0,
            cost=float(cost) if is_finite_number(cost) else 0.0,
            baseline_u=baseline_utility(table, family, claim.budget),
            novelty_factor=novelty,
            reason=adj.reason,
            family=family,
        ))

    margin = score_margin_round(margin_claims, miner_ids, burn_uid,
                                valid_uids=valid_uids)
    if margin.burn:
        per_claim_final = [0.0] * len(claims)
        champion = None
        weights = dict(margin.weights)
    else:
        per_claim_final, champion = champion_tail(
            margin.per_claim, families)
        weights = {m: 0.0 for m in miner_ids}
        for adj, score in zip(adjudications, per_claim_final):
            weights[adj.miner_id] = weights.get(adj.miner_id, 0.0) \
                + score
    for adj, final in zip(adjudications, per_claim_final):
        adj.paid = final > 0

    # Final non-finite gate before weights/log serialisation
    # (fix round 4): a non-finite weight is a scoring error that
    # stops the round, never a value that reaches set_weights.
    if not all(isinstance(v, (int, float))
               and not isinstance(v, bool) and math.isfinite(v)
               for v in list(weights.values()) + per_claim_final):
        raise ValueError("non-finite weight/score computed; "
                         "refusing to emit round weights")
    ledger_after_obj = ClaimLedger.from_dict(ledger_before)
    ledger_after_obj.absorb(adjudications, only_paid=True,
                            include_best_paid=False)
    ledger_after_payment_obj = ClaimLedger.from_dict(
        ledger_after_obj.to_dict())
    ledger_after_payment_obj.record_best_paid(adjudications)

    result = ValidatorRoundResult(
        round_id=round_id, mechanism=pkg.name,
        adjudications=adjudications, margin=margin,
        novelty_factors=novelty_factors,
        per_claim_final=per_claim_final, weights=weights,
        burn=margin.burn, champion_family=champion,
        baseline_hash=b_hash, claims=claims,
        commitments=commitments, commit_order=order,
        ledger_before=ledger_before,
        ledger_after=ledger_after_obj.to_dict(),
        ledger_after_payment=ledger_after_payment_obj.to_dict(),
        round_nonce=nonce)
    result.log = build_round_log(
        pkg, claims, commitments, result,
        miner_ids=miner_ids, burn_uid=burn_uid,
        validator_hotkey=validator_hotkey, block=block,
        timestamp=timestamp)
    return result


def build_round_log(pkg: MechanismPackage, claims: list[Claim],
                    commitments: list[str],
                    result: ValidatorRoundResult, *,
                    miner_ids: list[str], burn_uid: str,
                    validator_hotkey: str = "",
                    block: int | None = None,
                    timestamp: str = "") -> dict:
    """Self-contained round record a third party can recompute.
    Recomputable and internally consistent; not authenticated:
    derived fields recompute
    exactly; stated metadata (validator/block/timestamp/nonce/prior
    ledger) is consistency/hash-checked only. Malformed claim fields
    are rendered JSON-safe so the log always serialises."""
    rows = []
    for claim, commitment, adj, novelty, raw, final, order in zip(
            claims, commitments, result.adjudications,
            result.novelty_factors, result.margin.per_claim,
            result.per_claim_final, result.commit_order):
        reproduced = adj.verification.reproduced or {}
        rows.append({
            "miner_hotkey": adj.miner_id,
            "attack_class": (claim.attack_class
                             if isinstance(claim.attack_class, str)
                             else repr(claim.attack_class)[:64]),
            "budget": (float(claim.budget)
                       if is_finite_number(claim.budget) else None),
            # Executed params (defaults filled/floored/capped), not
            # the requested dict: this is what was scored and
            # fingerprinted. Requested params live in claim core.
            "strategy_params": _json_safe(
                adj.verification.executed_params),
            "commitment": (commitment if isinstance(commitment, str)
                           else repr(commitment)[:128]),
            "commit_sequence": order["sequence"],
            "commit_block": order["block"],
            "commit_timestamp": order["timestamp"],
            "tie_break_key": tie_break_key(result.round_nonce,
                                           adj.miner_id),
            "fingerprint": adj.fingerprint,
            "adjudication_reason": adj.reason,
            "utility_u": adj.utility_u,
            "verified_damage_pct": reproduced.get("emission_drain_pct"),
            "verified_cost": reproduced.get("attack_cost"),
            "novelty_factor": novelty,
            "margin_score_raw": raw,
            "final_score": final,
            "outcome": ("burn" if result.burn else
                        "paid" if final > 0 else "zeroed"),
            "claim": _json_safe(claim.core_dict()),
            # Non-string salt stays non-string (JSON-safe marker) so
            # recomputation adjudicates the same invalid_claim.
            "salt": (claim.salt if isinstance(claim.salt, str)
                     else _json_safe(claim.salt)),
        })
    return {
        "version": LOG_VERSION,
        "round_id": result.round_id,
        "round_nonce": result.round_nonce,
        "mechanism": result.mechanism,
        "package": pkg.to_dict(),
        "block": block if is_finite_number(block) else None,
        "timestamp": timestamp if isinstance(timestamp, str) else "",
        "validator_hotkey": str(validator_hotkey or ""),
        "miner_ids": [str(m) for m in miner_ids],
        "burn_uid": str(burn_uid or ""),
        "baseline_hash": result.baseline_hash,
        "ledger_before": result.ledger_before,
        "ledger_before_hash": ClaimLedger.from_dict(
            result.ledger_before).ledger_hash(),
        "ledger_after": result.ledger_after,
        "ledger_after_hash": ClaimLedger.from_dict(
            result.ledger_after).ledger_hash(),
        "burn": result.burn,
        "champion_family": result.champion_family,
        "weights": result.weights,
        "claims": rows,
    }


def _diff(path: str, logged, recomputed, out: list[str]) -> None:
    """Recursive field comparison; floats within 1e-12, rest exact."""
    if isinstance(logged, bool) or isinstance(recomputed, bool):
        if logged is not recomputed:
            out.append(f"{path}: log={logged!r} "
                       f"recomputed={recomputed!r}")
        return
    if isinstance(logged, (int, float)) and \
            isinstance(recomputed, (int, float)):
        if not (is_finite_number(logged)
                and is_finite_number(recomputed)):
            out.append(f"{path}: non-finite log={logged!r} "
                       f"recomputed={recomputed!r}")
            return
        if abs(float(logged) - float(recomputed)) > 1e-12:
            out.append(f"{path}: log={logged!r} "
                       f"recomputed={recomputed!r}")
        return
    if isinstance(logged, dict) and isinstance(recomputed, dict):
        for key in sorted(set(logged) | set(recomputed)):
            if key not in logged:
                out.append(f"{path}.{key}: missing in log")
            elif key not in recomputed:
                out.append(f"{path}.{key}: unexpected in log")
            else:
                _diff(f"{path}.{key}", logged[key], recomputed[key], out)
        return
    if isinstance(logged, list) and isinstance(recomputed, list):
        if len(logged) != len(recomputed):
            out.append(f"{path}: log has {len(logged)} entries, "
                       f"recomputed {len(recomputed)}")
            return
        for i, (a, b) in enumerate(zip(logged, recomputed)):
            _diff(f"{path}[{i}]", a, b, out)
        return
    if logged != recomputed:
        out.append(f"{path}: log={logged!r} recomputed={recomputed!r}")


def _nonfinite_paths(value, path: str, out: list[str]) -> None:
    if isinstance(value, float) and not math.isfinite(value):
        out.append(f"{path}: non-finite value {value!r}")
    elif isinstance(value, dict):
        for key in sorted(value, key=str):
            _nonfinite_paths(value[key], f"{path}.{key}", out)
    elif isinstance(value, list):
        for i, item in enumerate(value):
            _nonfinite_paths(item, f"{path}[{i}]", out)


def verify_round_log(log: dict) -> dict:
    """Recompute a round log and compare every derived field.

    Returns {"ok": bool, "mismatches": [...]}. Any non-finite
    number anywhere in the log is a mismatch (fix round 3: NaN
    weights/damage/final_score previously verified OK). The embedded
    prior ledger, commit order and round nonce are inputs to
    recomputation, so cross-round replay verdicts and nonce
    tie-breaks recompute exactly. Tamper-evident, not tamper-proof:
    stated metadata (validator hotkey, block, timestamp, nonce) and
    the prior ledger itself are checked for internal
    consistency/hash integrity only — authenticity needs a signature
    or chain anchor, not implemented today.
    """
    if not isinstance(log, dict) or log.get("version") != LOG_VERSION:
        return {"ok": False,
                "mismatches": [f"unknown log version "
                               f"{log.get('version')!r}"]}
    nonfinite: list[str] = []
    _nonfinite_paths(log, "log", nonfinite)
    if nonfinite:
        return {"ok": False, "mismatches": nonfinite}
    try:
        pkg = MechanismPackage.from_dict(log["package"])
        claims, commitments, order = [], [], []
        for row in log["claims"]:
            claims.append(Claim(salt=row["salt"], **row["claim"]))
            commitments.append(row["commitment"])
            order.append({"sequence": row["commit_sequence"],
                          "block": row["commit_block"],
                          "timestamp": row["commit_timestamp"]})
        ledger = ClaimLedger.from_dict(log["ledger_before"])
        recomputed = score_validator_round(
            pkg, claims, commitments, log["round_id"],
            miner_ids=list(log["miner_ids"]), burn_uid=log["burn_uid"],
            ledger=ledger, commit_order=order,
            validator_hotkey=log.get("validator_hotkey", ""),
            block=log.get("block"), timestamp=log.get("timestamp", ""),
            round_nonce=log.get("round_nonce", ""))
    except Exception as e:  # noqa: BLE001 - hostile log fields
        # (huge ints, deep nesting) are a mismatch, never a crash.
        return {"ok": False,
                "mismatches": [f"malformed log: {safe_repr(e, 200)}"]}
    mismatches: list[str] = []
    if log.get("mechanism") != pkg.name:
        mismatches.append(
            f"mechanism: log={log.get('mechanism')!r} "
            f"package={pkg.name!r}")
    if log.get("ledger_before_hash") != ledger.ledger_hash():
        mismatches.append("ledger_before_hash does not match "
                          "ledger_before")
    _diff("log", log, recomputed.log, mismatches)
    return {"ok": not mismatches, "mismatches": mismatches,
            "weights": recomputed.weights, "burn": recomputed.burn}
