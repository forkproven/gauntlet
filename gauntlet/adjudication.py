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

    @property
    def prior_fingerprints(self) -> set[str]:
        return set(self.owners)

    def absorb(self, adjudications: list[Adjudication],
               only_paid: bool = False) -> None:
        """Record first owners. Live validators pass ``only_paid=True``
        so ownership is earned by beating the baseline, not by being
        first to submit a zero-margin library claim (which would
        otherwise label every later identical library claim replay)."""
        for adj in adjudications:
            if adj.ok and adj.miner_id and (adj.paid or not only_paid):
                self.owners.setdefault(adj.fingerprint, adj.miner_id)

    def to_dict(self) -> dict:
        return {"owners": {fp: self.owners[fp]
                           for fp in sorted(self.owners)}}

    @staticmethod
    def from_dict(data: dict | None) -> "ClaimLedger":
        if not data:
            return ClaimLedger()
        owners = data.get("owners", {})
        return ClaimLedger(owners={str(k): str(v)
                                   for k, v in owners.items()})

    def ledger_hash(self) -> str:
        return hashlib.sha256(
            canonical_json(self.to_dict()).encode("utf-8")).hexdigest()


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
                     prior_owners: dict[str, str] | None = None,
                     ) -> Adjudication:
    """Adjudicate one revealed claim. Order is deliberate: replay and
    duplicate checks run before re-execution verdicts, because a replayed
    or copied claim can reproduce perfectly and must still score zero.

    ``prior_owners`` (fingerprint -> first scoring hotkey) is the
    owner-aware ledger: resubmission by the owner is valid, by any
    other hotkey is replay. The legacy ``prior_fingerprints`` set has
    no owner information, so a fingerprint found only there is replay
    for everyone (conservative; callers should pass the ledger).
    """
    fingerprint = claim_fingerprint(claim)
    verif = verify_claim(pkg, claim, commitment)

    def adj(ok: bool, reason: str, detail: str) -> Adjudication:
        return Adjudication(ok, reason, detail, verif, fingerprint,
                            miner_id=claim.miner_id)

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
            "exact copy of a claim already revealed in this round")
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
    """Adjudicate a round in commit order; first commitment wins
    duplicates. ``claims`` must already be sorted by recorded commit
    sequence (validator_core does this when commit_order is given)."""
    owners = dict(ledger.owners) if ledger is not None else None
    seen_this_round: set[str] = set()
    out: list[Adjudication] = []
    for claim, commitment in zip(claims, commitments):
        adj = adjudicate_claim(pkg, claim, commitment, round_id,
                               prior_owners=owners,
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
