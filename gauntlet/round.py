"""The full GAUNTLET round loop, runnable with no chain involved.

    intake -> miners build claims -> commitments published
           -> reveals -> validator re-executes every claim
           -> validator core (margin over baseline, novelty x0.5,
           family cap, champion/tail 70/30, burn) -> weights
           -> mechanism grade from verified results

This is the local demo, the test harness core, and — with the transport
swapped for axon/dendrite synapses — the live subnet loop. The harness the
demo runs is the same code validators run.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .adjudication import Adjudication, ClaimLedger, score_adjudicated
from .attacks import ATTACK_CLASSES
from .claims import Claim, Verification, execute_claim, make_claim
from .grading import STANDARD_BUDGETS, grade_mechanism
from .mechanisms import MechanismPackage
from .scoring import ScoredClaim
from .validator_core import (ValidatorRoundResult, commitment_key,
                             score_validator_round)


@dataclass
class RoundResult:
    round_id: str
    mechanism: str
    claims: list[Claim] = field(default_factory=list)
    verifications: list[Verification] = field(default_factory=list)
    adjudications: list[Adjudication] = field(default_factory=list)
    scored: list[ScoredClaim] = field(default_factory=list)
    weights: dict[str, float] = field(default_factory=dict)
    grade: dict = field(default_factory=dict)
    # Margin/champion-tail/burn result + recomputable round log
    # (24 Dec 2026: local round runs the identical validator core
    # as the live neurons; library-default claims earn zero margin,
    # so a library-only local round burns — that is the mechanism).
    validator: ValidatorRoundResult | None = None
    round_log: dict = field(default_factory=dict)


def run_local_round(pkg: MechanismPackage, round_id: str = "local-1",
                    miner_ids: list[str] | None = None,
                    budgets: tuple = STANDARD_BUDGETS,
                    ledger: ClaimLedger | None = None) -> RoundResult:
    """Run one complete round locally.

    Miner assignment is deterministic: miners rotate across attack classes
    and budgets so every class is attacked at every standard budget.
    """
    miner_ids = miner_ids or [f"miner-{i}" for i in range(4)]
    claims: list[Claim] = []
    commitments: dict[tuple, str] = {}
    combos = [(cls, b) for cls in ATTACK_CLASSES for b in budgets]
    for i, (cls, budget) in enumerate(combos):
        miner = miner_ids[i % len(miner_ids)]
        claim = make_claim(round_id, miner, pkg, cls, budget,
                           salt=f"{round_id}:{miner}:{cls}:{budget}")
        claims.append(claim)
        commitments[commitment_key(claim.miner_id, cls, budget)] = \
            claim.commitment()

    commitment_list = [
        commitments[commitment_key(c.miner_id, c.attack_class, c.budget)]
        for c in claims]
    validator = score_validator_round(
        pkg, claims, commitment_list, round_id, miner_ids=miner_ids,
        burn_uid="burn", ledger=ledger)
    adjudications = validator.adjudications
    verifications = [a.verification for a in adjudications]
    signatures: list[tuple] = []
    class_results: dict[str, list[dict]] = {}
    for claim, adj in zip(claims, adjudications):
        _, info = execute_claim(pkg, claim.attack_class, claim.budget)
        signatures.append(info["signature"])
        if adj.ok:
            entry = dict(adj.verification.reproduced)
            entry["budget"] = claim.budget
            class_results.setdefault(claim.attack_class, []).append(entry)

    scored = score_adjudicated(claims, adjudications, signatures)
    weights = validator.weights
    grade = grade_mechanism(class_results)
    return RoundResult(round_id=round_id, mechanism=pkg.name, claims=claims,
                       verifications=verifications,
                       adjudications=adjudications, scored=scored,
                       weights=weights, grade=grade,
                       validator=validator, round_log=validator.log)
