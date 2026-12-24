"""Claim adjudication: the gate between reveal and scoring.

Scoring semantics (corrected 16 Dec 2026 after dual consult):

- A **valid exploit scores positive** — verified damage per unit cost.
  Breaking the mechanism is the product; it is never punished with zero.
- Zero is reserved for **cheating claims**, each with its own recorded
  reason so a round table can show *why* every zero happened:

  - ``inflated_claim``   claimed damage/profit exceeds what validator
                         re-execution reproduces.
  - ``replay``           the claim belongs to an earlier round, or its
                         fingerprint was already scored in a prior round.
  - ``duplicate_copy``   an exact copy (same mechanism, class, budget,
                         strategy params and claimed metrics) of a claim
                         already revealed earlier in the same round,
                         regardless of which miner resubmits it.
  - ``cost_inflation``   claimed ``attack_cost`` does not reproduce.
                         Understating cost inflates damage-per-cost (the
                         score); overstating it falsifies the profit /
                         grade arithmetic. Either direction is zero,
                         with the direction recorded in the detail.

- Near-duplicates that are not exact copies keep the novelty-decay path
  in ``scoring.score_round`` — decay, not zero.
- Protocol failures (``commitment_mismatch``, ``mechanism_mismatch``,
  ``metric_mismatch``) also score zero, under their own reasons, and are
  never conflated with the four cheating classes above.

The fingerprint deliberately excludes miner_id, round_id and salt: a copy
does not become original by changing who submits it or re-salting it.

Cross-mechanism boundary (adjudicated 16 Dec 2026): the fingerprint
*includes* mechanism, so the same attack strategy measured against a
different mechanism is a new valid claim, not replay — damage must
re-execute against that mechanism's rules, and grading each mechanism
needs exactly those measurements. Replay is resubmitting a claim for
the same mechanism/round it was already scored in. Copying another
miner's revealed strategy is handled by commit-reveal ordering plus
novelty decay on the coarse attack-shape signature, not by replay.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .claims import METRIC_KEYS, Claim, Verification, canonical_json, verify_claim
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

CHEATING_REASONS = (INFLATED_CLAIM, REPLAY, DUPLICATE_COPY, COST_INFLATION)


def claim_fingerprint(claim: Claim) -> str:
    """Identity of the attack itself, independent of submitter and round.

    Only verified economic fields are fingerprinted: mechanism,
    attack class, budget, and the claimed metric/cost values that
    re-execution checks. ``strategy_params`` and any extra claimed
    keys are excluded (20 Dec 2026, consult exploit): including them
    let an exact copy evade duplicate_copy by adding a metadata
    nonce (``{"nonce": 1}``) that changed the fingerprint without
    changing the economics. Two claims with identical verified
    economics are the same discovery, whatever metadata they carry.
    """
    economic = {k: claim.claimed.get(k)
                for k in METRIC_KEYS + ("attack_cost",)}
    core = {
        "mechanism": claim.mechanism,
        "attack_class": claim.attack_class,
        "budget": claim.budget,
        "claimed": economic,
    }
    return hashlib.sha256(canonical_json(core).encode("utf-8")).hexdigest()


@dataclass
class Adjudication:
    ok: bool                 # True only for a valid, score-eligible claim
    reason: str              # VALID or one of the zero reasons above
    detail: str
    verification: Verification
    fingerprint: str

    @property
    def is_cheating(self) -> bool:
        return self.reason in CHEATING_REASONS


@dataclass
class ClaimLedger:
    """Fingerprints scored in prior rounds, for replay detection."""

    prior_fingerprints: set[str] = field(default_factory=set)

    def absorb(self, adjudications: list[Adjudication]) -> None:
        for adj in adjudications:
            self.prior_fingerprints.add(adj.fingerprint)


def _classify_mismatch(claim: Claim, verif: Verification) -> tuple[str, str]:
    """Name the cheating class behind a failed re-execution."""
    reproduced = verif.reproduced or {}
    # Cost first: a cost lie also moves attack_profit, and the cost reason
    # is the more specific diagnosis.
    if "attack_cost" in reproduced:
        claimed_cost = float(claim.claimed.get("attack_cost", float("nan")))
        repro_cost = float(reproduced["attack_cost"])
        if abs(claimed_cost - repro_cost) > 1e-6 * max(abs(repro_cost), 1e-9):
            direction = ("understated (inflates damage-per-cost score)"
                         if claimed_cost < repro_cost
                         else "overstated (falsifies profit/grade arithmetic)")
            return (COST_INFLATION,
                    f"claimed attack_cost {claimed_cost} != reproduced "
                    f"{repro_cost}: cost {direction}")
    for key in METRIC_KEYS + ("attack_profit",):
        if key not in reproduced:
            continue
        claimed_v = float(claim.claimed.get(key, float("nan")))
        repro_v = float(reproduced[key])
        if claimed_v > repro_v + 1e-6 * max(abs(repro_v), 1e-9):
            return (INFLATED_CLAIM,
                    f"claimed {key} {claimed_v} > reproduced {repro_v}")
    return METRIC_MISMATCH, verif.reason or "metrics do not reproduce"


def adjudicate_claim(pkg: MechanismPackage, claim: Claim, commitment: str,
                     round_id: str,
                     prior_fingerprints: set[str] | frozenset = frozenset(),
                     round_fingerprints: set[str] | frozenset = frozenset(),
                     ) -> Adjudication:
    """Adjudicate one revealed claim. Order is deliberate: replay and
    duplicate checks run before re-execution verdicts, because a replayed
    or copied claim can reproduce perfectly and must still score zero."""
    fingerprint = claim_fingerprint(claim)
    verif = verify_claim(pkg, claim, commitment)

    if claim.round_id != round_id:
        return Adjudication(
            False, REPLAY,
            f"claim round_id {claim.round_id!r} != current round "
            f"{round_id!r}", verif, fingerprint)
    if fingerprint in prior_fingerprints:
        return Adjudication(
            False, REPLAY,
            "claim fingerprint already scored in a prior round",
            verif, fingerprint)
    if fingerprint in round_fingerprints:
        return Adjudication(
            False, DUPLICATE_COPY,
            "exact copy of a claim already revealed in this round",
            verif, fingerprint)
    if verif.reason == "commitment mismatch":
        return Adjudication(False, COMMITMENT_MISMATCH, verif.reason,
                            verif, fingerprint)
    if verif.reason == "mechanism mismatch":
        return Adjudication(False, MECHANISM_MISMATCH, verif.reason,
                            verif, fingerprint)
    if verif.reason.startswith("invalid strategy_params"):
        return Adjudication(False, INVALID_STRATEGY_PARAMS, verif.reason,
                            verif, fingerprint)
    if not verif.ok:
        reason, detail = _classify_mismatch(claim, verif)
        return Adjudication(False, reason, detail, verif, fingerprint)
    return Adjudication(True, VALID,
                        "reproduced exactly under validator re-execution",
                        verif, fingerprint)


def adjudicate_round(pkg: MechanismPackage, claims: list[Claim],
                     commitments: list[str], round_id: str,
                     ledger: ClaimLedger | None = None,
                     ) -> list[Adjudication]:
    """Adjudicate a round in reveal order; first reveal wins duplicates."""
    prior = ledger.prior_fingerprints if ledger is not None else frozenset()
    seen_this_round: set[str] = set()
    out: list[Adjudication] = []
    for claim, commitment in zip(claims, commitments):
        adj = adjudicate_claim(pkg, claim, commitment, round_id,
                               prior_fingerprints=prior,
                               round_fingerprints=seen_this_round)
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
