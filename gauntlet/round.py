"""The full GAUNTLET round loop, runnable with no chain involved.

    intake -> miners build claims -> commitments published
           -> reveals -> validator re-executes every claim
           -> scoring (damage/cost, novelty decay) -> weights
           -> mechanism grade from verified results

This is the local demo, the test harness core, and — with the transport
swapped for axon/dendrite synapses — the live subnet loop. The harness the
demo runs is the same code validators run.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .attacks import ATTACK_CLASSES
from .claims import Claim, Verification, execute_claim, make_claim, verify_claim
from .grading import STANDARD_BUDGETS, grade_mechanism
from .mechanisms import MechanismPackage
from .scoring import ScoredClaim, score_round, weight_vector


@dataclass
class RoundResult:
    round_id: str
    mechanism: str
    claims: list[Claim] = field(default_factory=list)
    verifications: list[Verification] = field(default_factory=list)
    scored: list[ScoredClaim] = field(default_factory=list)
    weights: dict[str, float] = field(default_factory=dict)
    grade: dict = field(default_factory=dict)


def run_local_round(pkg: MechanismPackage, round_id: str = "local-1",
                    miner_ids: list[str] | None = None,
                    budgets: tuple = STANDARD_BUDGETS) -> RoundResult:
    """Run one complete round locally.

    Miner assignment is deterministic: miners rotate across attack classes
    and budgets so every class is attacked at every standard budget.
    """
    miner_ids = miner_ids or [f"miner-{i}" for i in range(4)]
    claims: list[Claim] = []
    commitments: dict[str, str] = {}
    combos = [(cls, b) for cls in ATTACK_CLASSES for b in budgets]
    for i, (cls, budget) in enumerate(combos):
        miner = miner_ids[i % len(miner_ids)]
        claim = make_claim(round_id, miner, pkg, cls, budget,
                           salt=f"{round_id}:{miner}:{cls}:{budget}")
        claims.append(claim)
        commitments[claim.miner_id + cls + str(budget)] = claim.commitment()

    verifications: list[Verification] = []
    signatures: list[tuple] = []
    class_results: dict[str, list[dict]] = {}
    for claim in claims:
        key = claim.miner_id + claim.attack_class + str(claim.budget)
        verif = verify_claim(pkg, claim, commitments[key])
        verifications.append(verif)
        _, info = execute_claim(pkg, claim.attack_class, claim.budget)
        signatures.append(info["signature"])
        if verif.ok:
            entry = dict(verif.reproduced)
            entry["budget"] = claim.budget
            class_results.setdefault(claim.attack_class, []).append(entry)

    scored = score_round(claims, verifications, signatures)
    weights = weight_vector(scored, miner_ids)
    grade = grade_mechanism(class_results)
    return RoundResult(round_id=round_id, mechanism=pkg.name, claims=claims,
                       verifications=verifications, scored=scored,
                       weights=weights, grade=grade)
