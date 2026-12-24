"""Claim adjudication: the gate between reveal and scoring.

Scoring semantics (corrected 16 Dec 2026 after dual consult):

- A **valid exploit scores positive** — verified damage per unit cost.
  Breaking the mechanism is the product; it is never punished with zero.
- Zero is reserved for **cheating claims**, each with its own recorded
  reason so a round table can show *why* every zero happened:

  - ``inflated_claim``   claimed damage/profit exceeds what validator
                         re-execution reproduces.
  - ``replay``           the claim belongs to an earlier round, or its
                         fingerprint was first scored in a prior round
                         by a *different* hotkey. The first hotkey to
                         score a fingerprint owns it in the ledger and
                         may resubmit the same strategy in later
                         rounds (a standing attack against a standing
                         mechanism is not cheating; before 24 Dec 2026
                         the ownerless ledger zeroed the honest miner
                         from round 2 and the round burned). A copy by
                         another hotkey is replay/duplicate and earns
                         zero. Same-round exact copies are
                         ``duplicate_copy`` even from the owner: one
                         claim per fingerprint per round.
  - ``duplicate_copy``   a claim whose executed-parameter fingerprint
                         (mechanism, class, executed params — budget and
                         claimed metrics excluded) matches a valid claim
                         already adjudicated in the same round,
                         regardless of which miner resubmits it. The
                         winner among identical claims is chosen by the
                         validator_core nonce tie-break, not UID order.
  - ``cost_inflation``   claimed ``attack_cost`` does not reproduce.
                         Understating cost inflates damage-per-cost (the
                         score); overstating it falsifies the profit /
                         grade arithmetic. Either direction is zero,
                         with the direction recorded in the detail.

- Near-duplicates that are not exact copies keep the novelty-decay path
  in ``scoring.score_round`` — decay, not zero.
- Protocol failures (``invalid_claim``, ``commitment_mismatch``,
  ``mechanism_mismatch``, ``metric_mismatch``,
  ``invalid_strategy_params``) also score zero, under their own
  reasons, and are never conflated with the four cheating classes
  above. A malformed claim never crashes or skips the round.

The fingerprint deliberately excludes miner_id, round_id, salt, budget
and every claimed number: it is taken from the parameter set the
validator actually executed. A copy does not become original by
changing who submits it, re-salting it, jittering claimed metrics by
1e-9, emptying them, or resubmitting at a budget where the same
executed plan is affordable. Boundary, stated plainly: a near-copy
that genuinely executes different parameters (e.g. work_per_bot
0.15 -> 0.1499) has a different fingerprint and is treated as
near-duplicate parameter tuning under novelty decay / family cap —
copy protection is exact-executed-parameter only, not a universal
"copies earn zero" claim.

Cross-mechanism boundary (adjudicated 16 Dec 2026): the fingerprint
*includes* mechanism, so the same attack strategy measured against a
different mechanism is a new valid claim, not replay — damage must
re-execute against that mechanism's rules, and grading each mechanism
needs exactly those measurements. Replay is resubmitting a claim for
the same mechanism/round it was already scored in, or another
hotkey resubmitting an owned executed-parameter fingerprint.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import tempfile
import threading
from dataclasses import dataclass, field

from .claims import (METRIC_KEYS, Claim, Verification, canonical_json,
                     execute_claim, is_finite_number,
                     validate_claim_structure, verify_claim)
from .mechanisms import MechanismPackage
from .scoring import ScoredClaim, score_round

VALID = "valid"
INFLATED_CLAIM = "inflated_claim"
REPLAY = "replay"
DUPLICATE_COPY = "duplicate_copy"
COST_INFLATION = "cost_inflation"
COMMITMENT_MISMATCH = "commitment_mismatch"
MECHANISM_MISMATCH = "mechanism_mismatch"
METRIC_MISMATCH = "metric_mismatch"
INVALID_STRATEGY_PARAMS = "invalid_strategy_params"
INVALID_CLAIM = "invalid_claim"

CHEATING_REASONS = (INFLATED_CLAIM, REPLAY, DUPLICATE_COPY, COST_INFLATION)


def _normalise_params(params) -> dict:
    """Canonical numeric form of an executed/requested param dict.

    Ints and floats unify (2 == 2.0); non-numeric or non-finite
    values keep a typed marker so malformed claims still fingerprint
    deterministically without raising.
    """
    if not isinstance(params, dict):
        return {"__type__": type(params).__name__}
    out = {}
    for key in sorted(params, key=str):
        value = params[key]
        if isinstance(value, dict) and "__nonfinite__" in value:
            # Round-log JSON-safe marker for NaN/Infinity: fingerprint
            # identically to the original non-finite value.
            out[str(key)] = {"__type__": "float",
                             "repr": str(value["__nonfinite__"])[:128]}
        elif is_finite_number(value):
            # Quantise to 9 decimal places and fold -0.0 to 0.0
            # (fix round 4): representations that execute
            # identically (2 vs 2.0, -0.0 vs 0.0, 0.15 vs
            # 0.1500000001) fingerprint identically, while genuine
            # near-copies (work 0.15 -> 0.1499) still differ.
            out[str(key)] = round(float(value), 9) + 0.0
        elif isinstance(value, str):
            out[str(key)] = value[:128]
        else:
            out[str(key)] = {"__type__": type(value).__name__,
                             "repr": repr(value)[:128]}
    return out


def claim_fingerprint(claim: Claim, pkg: MechanismPackage | None = None,
                      executed_params: dict | None = None) -> str:
    """Identity of the attack itself, independent of submitter/round.

    Fingerprinted: mechanism, attack class, and the parameter set
    the validator *executed* (defaults filled, compute floored,
    identity counts capped). Budget and claimed metrics are excluded
    (fix round 3, 24 Dec 2026): the previous fingerprint hashed raw
    claimed numbers, so a copy with claimed jittered x(1+1e-9),
    claimed={} or one metric NaN minted a fresh fingerprint and took
    full weight from another hotkey. Metadata smuggled in params
    (``{"nonce": 1}``) is rejected by the params whitelist before
    execution, so it cannot evade either. When execution is
    impossible (malformed claim, no package given) the requested
    params are fingerprinted in normalised form — deterministic,
    never raises. Near-copies executing genuinely different params
    (work 0.15 -> 0.1499) fingerprint differently by design; see
    module docstring for that disclosed boundary.
    """
    params = executed_params
    if params is None and pkg is not None \
            and validate_claim_structure(claim) is None:
        try:
            _, info = execute_claim(pkg, claim.attack_class,
                                    claim.budget,
                                    claim.strategy_params)
            params = info.get("params")
        except (ValueError, TypeError):
            params = None
    if params is None:
        params = getattr(claim, "strategy_params", None)
    core = {
        "mechanism": str(getattr(claim, "mechanism", "")),
        # Full package, not just the name (fix round 4): seed,
        # payout weights, stake/cost configuration and every other
        # mechanism parameter are part of the attack's identity.
        # The same params measured under a changed mechanism
        # configuration are a new claim, and ownership earned under
        # one configuration cannot block claims under another.
        # (pkg=None fallback — malformed-claim fingerprinting only —
        # keeps the name-only form; such claims never earn
        # ownership because only paid valid claims are absorbed.)
        "mechanism_package": (_normalise_params(pkg.to_dict())
                              if pkg is not None else None),
        "attack_class": str(getattr(claim, "attack_class", "")),
        "executed_params": _normalise_params(params),
    }
    return hashlib.sha256(canonical_json(core).encode("utf-8")).hexdigest()


@dataclass
class Adjudication:
    ok: bool                 # True only for a valid, score-eligible claim
    reason: str              # VALID or one of the zero reasons above
    detail: str
    verification: Verification
    fingerprint: str
    miner_id: str = ""       # hotkey that submitted the claim
    paid: bool = False       # set by validator_core: final score > 0

    @property
    def is_cheating(self) -> bool:
        return self.reason in CHEATING_REASONS


@dataclass
class ClaimLedger:
    """Fingerprint -> first hotkey that scored it, across rounds.

    Replay is owner-aware (24 Dec 2026): the owner may resubmit its
    own strategy in later rounds; a different hotkey submitting the
    same fingerprint is replay. Only valid (ok) adjudications are
    absorbed, and the first owner wins — a later copy never steals
    ownership. The ledger serialises into the round log
    (``to_dict``/``ledger_hash``) so cross-round rounds recompute
    exactly and consecutive logs chain: one round's
    ``ledger_after_hash`` is the next round's ``ledger_before_hash``.
    """

    owners: dict[str, str] = field(default_factory=dict)
    # In-process guard so concurrent absorb/save from threads in
    # one validator cannot interleave (fix round 4). Cross-process
    # single-writer exclusion is the validator's ledger flock.
    _lock: threading.Lock = field(default_factory=threading.Lock,
                                  repr=False, compare=False)

    @property
    def prior_fingerprints(self) -> set[str]:
        return set(self.owners)

    def absorb(self, adjudications: list[Adjudication],
               only_paid: bool = False) -> None:
        """Record first owners. Live validators pass ``only_paid=True``
        so ownership is earned by beating the baseline, not by being
        first to submit a zero-margin library claim (which would
        otherwise label every later identical library claim replay)."""
        with self._lock:
            for adj in adjudications:
                if adj.ok and adj.miner_id \
                        and (adj.paid or not only_paid):
                    self.owners.setdefault(adj.fingerprint,
                                           adj.miner_id)

    def to_dict(self) -> dict:
        return {"owners": {str(fp): str(self.owners[fp])
                           for fp in sorted(self.owners, key=str)}}

    @staticmethod
    def from_dict(data: dict | None) -> "ClaimLedger":
        if not isinstance(data, dict) or not data:
            return ClaimLedger()
        owners = data.get("owners", {})
        if not isinstance(owners, dict):
            return ClaimLedger()
        return ClaimLedger(owners={str(k): str(v)
                                   for k, v in owners.items()})

    def save(self, path: str) -> None:
        """Persist atomically: write temp file in the same directory,
        fsync, rename over ``path``. A crash mid-write leaves either
        the old or the new ledger, never a torn one. Before fix
        round 3 the live validator kept the ledger only in memory:
        a restart erased fingerprint ownership and broke the round
        log hash chain. The target is canonicalised with
        ``realpath`` (fix round 5) so saving through a symlink
        alias updates the physical ledger instead of replacing
        the symlink with a divergent second ledger file."""
        path = os.path.realpath(path)
        directory = os.path.dirname(path)
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=directory,
                                   prefix=".claim-ledger-",
                                   suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self.to_dict(), f, sort_keys=True)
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
        try:  # best-effort directory fsync for rename durability
            dfd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass

    @staticmethod
    def load(path: str) -> "ClaimLedger":
        """Load a persisted ledger. Missing file = fresh ledger.
        Corrupt file raises: silently resetting ownership would let
        copies replay as originals, so the operator must see it."""
        if not os.path.exists(path):
            return ClaimLedger()
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) \
                or not isinstance(data.get("owners"), dict):
            raise ValueError(f"corrupt claim ledger at {path}")
        return ClaimLedger.from_dict(data)

    def ledger_hash(self) -> str:
        return hashlib.sha256(
            canonical_json(self.to_dict()).encode("utf-8")).hexdigest()


def _safe_float(value) -> float | None:
    return float(value) if is_finite_number(value) else None


def _classify_mismatch(claim: Claim, verif: Verification) -> tuple[str, str]:
    """Name the cheating class behind a failed re-execution.
    Never raises on malformed claimed values."""
    reproduced = verif.reproduced or {}
    claimed = claim.claimed if isinstance(claim.claimed, dict) else {}
    # Cost first: a cost lie also moves attack_profit, and the cost reason
    # is the more specific diagnosis.
    claimed_cost = _safe_float(claimed.get("attack_cost"))
    repro_cost = _safe_float(reproduced.get("attack_cost"))
    if claimed_cost is not None and repro_cost is not None:
        if abs(claimed_cost - repro_cost) > 1e-6 * max(abs(repro_cost), 1e-9):
            direction = ("understated (inflates damage-per-cost score)"
                         if claimed_cost < repro_cost
                         else "overstated (falsifies profit/grade arithmetic)")
            return (COST_INFLATION,
                    f"claimed attack_cost {claimed_cost} != reproduced "
                    f"{repro_cost}: cost {direction}")
    for key in METRIC_KEYS + ("attack_profit",):
        claimed_v = _safe_float(claimed.get(key))
        repro_v = _safe_float(reproduced.get(key))
        if claimed_v is None or repro_v is None:
            continue
        if claimed_v > repro_v + 1e-6 * max(abs(repro_v), 1e-9):
            return (INFLATED_CLAIM,
                    f"claimed {key} {claimed_v} > reproduced {repro_v}")
    return METRIC_MISMATCH, verif.reason or "metrics do not reproduce"


def adjudicate_claim(pkg: MechanismPackage, claim: Claim, commitment: str,
                     round_id: str,
                     prior_fingerprints: set[str] | frozenset = frozenset(),
                     round_fingerprints: set[str] | frozenset = frozenset(),
                     prior_owners: dict[str, str] | None = None,
                     ) -> Adjudication:
    """Adjudicate one revealed claim. Verification (structure,
    commitment, re-execution) is computed first so the fingerprint
    comes from executed params, but replay/duplicate verdicts take
    precedence over metric verdicts: a replayed or copied claim can
    reproduce perfectly and must still score zero. Structural
    invalidity outranks replay (an empty-claimed copy is
    ``invalid_claim``, zero either way).

    ``prior_owners`` (fingerprint -> first scoring hotkey) is the
    owner-aware ledger: resubmission by the owner is valid, by any
    other hotkey is replay. The legacy ``prior_fingerprints`` set has
    no owner information, so a fingerprint found only there is replay
    for everyone (conservative; callers should pass the ledger).
    """
    verif = verify_claim(pkg, claim, commitment)
    fingerprint = claim_fingerprint(
        claim, pkg=pkg,
        executed_params=verif.executed_params or None)
    miner_id = claim.miner_id if isinstance(claim.miner_id, str) \
        else repr(claim.miner_id)[:128]

    def adj(ok: bool, reason: str, detail: str) -> Adjudication:
        return Adjudication(ok, reason, detail, verif, fingerprint,
                            miner_id=miner_id)

    if verif.reason.startswith("invalid claim"):
        return adj(False, INVALID_CLAIM, verif.reason)
    if claim.round_id != round_id:
        return adj(
            False, REPLAY,
            f"claim round_id {claim.round_id!r} != current round "
            f"{round_id!r}")
    if prior_owners is not None and fingerprint in prior_owners:
        owner = prior_owners[fingerprint]
        if owner != claim.miner_id:
            return adj(
                False, REPLAY,
                f"claim fingerprint first scored by hotkey {owner!r} "
                f"in a prior round; resubmission by "
                f"{claim.miner_id!r} is replay")
        # Owner resubmitting its own standing strategy: fall through
        # to the normal verification gates below.
    elif fingerprint in prior_fingerprints:
        return adj(
            False, REPLAY,
            "claim fingerprint already scored in a prior round")
    if fingerprint in round_fingerprints:
        return adj(
            False, DUPLICATE_COPY,
            "executed-parameter fingerprint already validly claimed "
            "in this round")
    if verif.reason == "commitment mismatch":
        return adj(False, COMMITMENT_MISMATCH, verif.reason)
    if verif.reason == "mechanism mismatch":
        return adj(False, MECHANISM_MISMATCH, verif.reason)
    if verif.reason.startswith("invalid strategy_params"):
        return adj(False, INVALID_STRATEGY_PARAMS, verif.reason)
    if not verif.ok:
        reason, detail = _classify_mismatch(claim, verif)
        return adj(False, reason, detail)
    return adj(True, VALID,
               "reproduced exactly under validator re-execution")


def adjudicate_round(pkg: MechanismPackage, claims: list[Claim],
                     commitments: list[str], round_id: str,
                     ledger: ClaimLedger | None = None,
                     ) -> list[Adjudication]:
    """Adjudicate claims in the order given. ``validator_core``
    orders identical-fingerprint claims by its nonce tie-break
    before calling this, so the duplicate winner does not depend on
    metagraph UID / batch position. Only valid claims register
    their fingerprint for duplicate detection: a malformed or
    inflated copy submitted first cannot block the honest claim."""
    owners = dict(ledger.owners) if ledger is not None else None
    seen_this_round: set[str] = set()
    out: list[Adjudication] = []
    for claim, commitment in zip(claims, commitments):
        try:
            adj = adjudicate_claim(pkg, claim, commitment, round_id,
                                   prior_owners=owners,
                                   round_fingerprints=seen_this_round)
        except Exception as e:  # noqa: BLE001
            # Per-claim isolation (fix round 4): one claim that
            # breaks adjudication in an unanticipated way zeroes
            # itself with a recorded reason; it never crashes or
            # skips the rest of the round/request batch.
            miner_id = claim.miner_id \
                if isinstance(getattr(claim, "miner_id", None), str) \
                else repr(getattr(claim, "miner_id", ""))[:128]
            adj = Adjudication(
                False, INVALID_CLAIM,
                f"adjudication error isolated per claim: {e!r}",
                Verification(ok=False,
                             reason="invalid claim: adjudication "
                                    "error"),
                claim_fingerprint(claim, pkg=pkg),
                miner_id=miner_id)
        if adj.ok:
            seen_this_round.add(adj.fingerprint)
        out.append(adj)
    return out


def score_adjudicated(claims: list[Claim],
                      adjudications: list[Adjudication],
                      signatures: list[tuple]) -> list[ScoredClaim]:
    """Score only valid claims; every zero carries its adjudication reason."""
    verifications: list[Verification] = []
    reasons: list[str] = []
    for adj in adjudications:
        if adj.ok:
            verifications.append(adj.verification)
        else:
            verifications.append(Verification(
                ok=False, reproduced=adj.verification.reproduced,
                max_rel_error=adj.verification.max_rel_error,
                reason=f"{adj.reason}: {adj.detail}"))
        reasons.append(adj.reason)
    return score_round(claims, verifications, signatures, reasons=reasons)
