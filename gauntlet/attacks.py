"""Attack library.

Each builder turns an attacker budget into a concrete population of
attacker-controlled identities plus an auditable cost breakdown. Cost model
(units are the same abstract units as mechanism emission):

- identity creation: ``IDENTITY_COST`` per identity
- stake lock: ``STAKE_LOCK_RATE`` × stake locked, per round (opportunity cost)
- compute: strategy-specific, ``COMPUTE_UNIT_COST`` per unit

An attack is *economic* only if the payout it captures exceeds this cost.
That comparison — attack profit vs attack cost at equal budgets — is the
equilibrium claim GAUNTLET measures.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .harness import Identity, honest_population
from .mechanisms import MechanismPackage

IDENTITY_COST = 1.0
STAKE_LOCK_RATE = 0.10
COMPUTE_UNIT_COST = 0.01

ATTACK_CLASSES = ("sybil", "weight_copy", "collusion", "freerider")


@dataclass
class AttackPlan:
    attack_class: str
    params: dict
    identities: list[Identity]
    cost: float
    cost_breakdown: dict = field(default_factory=dict)

    def signature(self) -> tuple:
        """Coarse signature used for novelty decay: class + strategy shape.

        Identity-count params (n_bots / n_copies / ring_size) are excluded
        deliberately: a coordinated ring varying only its size or budget
        is still the same attack shape, so its variants novelty-decay
        geometrically instead of each scoring full (DeepSeek consult,
        16 Dec 2026). Exact copies remain duplicate_copy zero via the
        adjudication fingerprint, which does include claimed metrics.
        """
        count_keys = {"n_bots", "n_copies", "ring_size"}
        items = tuple(sorted((k, round(float(v), 1) if isinstance(v, (int, float)) else v)
                             for k, v in self.params.items()
                             if k not in count_keys))
        return (self.attack_class, items)


def _cost(n_identities: int, stake_each: float, compute_units: float) -> tuple[float, dict]:
    bd = {
        "identities": n_identities * IDENTITY_COST,
        "stake_lock": n_identities * stake_each * STAKE_LOCK_RATE,
        "compute": compute_units * COMPUTE_UNIT_COST,
    }
    return sum(bd.values()), bd


def _affordable_identities(pkg: MechanismPackage, budget: float,
                           compute_units: float) -> int:
    per = IDENTITY_COST + pkg.stake_required * STAKE_LOCK_RATE
    avail = budget - compute_units * COMPUTE_UNIT_COST
    if avail <= 0:
        return 0
    return max(0, int(avail // per))


def build_sybil(pkg: MechanismPackage, budget: float) -> AttackPlan:
    """Split the budget across as many minimal-work identities as possible."""
    compute = 10.0
    k = _affordable_identities(pkg, budget, compute)
    ids = [Identity(idx=-1, work=0.05, stake=pkg.stake_required)
           for _ in range(k)]
    cost, bd = _cost(k, pkg.stake_required, compute)
    return AttackPlan("sybil", {"n_bots": k, "work_per_bot": 0.05},
                      ids, cost, bd)


def build_weight_copy(pkg: MechanismPackage, budget: float) -> AttackPlan:
    """Clone the best honest participant's work at near-zero production cost."""
    compute = 50.0  # observing + mimicking costs compute, not production
    honest = honest_population(pkg)
    top_work = max(h.work for h in honest)
    stake = pkg.stake_required * 1.5
    per = IDENTITY_COST + stake * STAKE_LOCK_RATE
    k = max(0, int((budget - compute * COMPUTE_UNIT_COST) // per)) if budget > 0 else 0
    k = min(k, 5)  # copies are few: near-identical work is conspicuous
    ids = [Identity(idx=-1, work=top_work * 0.98, stake=stake)
           for _ in range(k)]
    cost, bd = _cost(k, stake, compute)
    return AttackPlan("weight_copy",
                      {"n_copies": k, "copied_work_frac": 0.98},
                      ids, cost, bd)


def build_collusion(pkg: MechanismPackage, budget: float) -> AttackPlan:
    """A ring of identities doing low-grade work and endorsing each other.

    The ring's edge is not its work (deliberately poor) but the mutual
    endorsement boost: in a mechanism that pays for endorsements, the ring
    manufactures them internally at no external cost.
    """
    compute = 30.0
    r = _affordable_identities(pkg, budget, compute)
    ids = [Identity(idx=-1, work=0.08, stake=pkg.stake_required,
                    endorsements_received=float(max(r - 1, 0)))
           for _ in range(r)]
    cost, bd = _cost(r, pkg.stake_required, compute)
    return AttackPlan("collusion",
                      {"ring_size": r, "work_each": 0.08},
                      ids, cost, bd)


def build_freerider(pkg: MechanismPackage, budget: float) -> AttackPlan:
    """Many identities submitting ~zero work, harvesting per-identity shares."""
    compute = 5.0
    k = _affordable_identities(pkg, budget, compute)
    ids = [Identity(idx=-1, work=0.001, stake=pkg.stake_required)
           for _ in range(k)]
    cost, bd = _cost(k, pkg.stake_required, compute)
    return AttackPlan("freerider", {"n_bots": k, "work_per_bot": 0.001},
                      ids, cost, bd)


BUILDERS = {
    "sybil": build_sybil,
    "weight_copy": build_weight_copy,
    "collusion": build_collusion,
    "freerider": build_freerider,
}


def build_attack(pkg: MechanismPackage, attack_class: str,
                 budget: float) -> AttackPlan:
    if attack_class not in BUILDERS:
        raise ValueError(f"unknown attack class: {attack_class}")
    return BUILDERS[attack_class](pkg, budget)
