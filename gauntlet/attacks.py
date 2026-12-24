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

import json
import math
from dataclasses import dataclass, field

from .harness import Identity, honest_population
from .mechanisms import MechanismPackage

IDENTITY_COST = 1.0
STAKE_LOCK_RATE = 0.10
COMPUTE_UNIT_COST = 0.01

ATTACK_CLASSES = ("sybil", "weight_copy", "collusion", "freerider")

# Validator-cost guard (20 Dec 2026, cost-externalization round):
# re-execution cost grows with the identity count a budget buys, so an
# unbounded budget lets one claim externalize unbounded compute onto
# every validator. Claims above this budget are rejected before any
# re-execution; standard budgets are 50/200/1000, so the cap is 10x
# headroom, not a strategy restriction.
MAX_CLAIM_BUDGET = 10_000.0

# Miner-supplied strategy parameters (24 Dec 2026 validator fix).
# A miner may now parameterise its attack instead of only naming a
# library class+budget, but only through this whitelist: bounded keys,
# bounded numeric ranges, bounded serialised size. Anything else is
# rejected before re-execution, so a claim cannot externalise
# validator compute or smuggle arbitrary payloads through params.
MAX_STRATEGY_PARAMS_BYTES = 1024
MAX_STRATEGY_PARAMS_KEYS = 8
# key -> (min, max, is_int)
# Work caps are economic, not cosmetic: honest work per identity is
# quality*effort in [0.175, 1.0], and the cost model does not price
# work production per unit — an uncapped work_per_bot would let a
# miner declare honest-grade work at bot prices and manufacture
# margin. Attacker identities are low-grade by definition (library:
# 0.001-0.08), so params may tune up to 0.15, still below the honest
# floor. copied_work_frac caps at 1.0 (copying the best honest work
# is the attack; exceeding it is fabricating better work for free).
# compute_units is floored at each class's library default in the
# builders: declaring less compute than the public library spends is
# cost understatement, not strategy.
STRATEGY_PARAM_SPECS: dict[str, dict[str, tuple]] = {
    "sybil": {"work_per_bot": (0.0, 0.15, False),
              "n_bots": (0, 10000, True),
              "compute_units": (0.0, 10000.0, False)},
    "freerider": {"work_per_bot": (0.0, 0.15, False),
                  "n_bots": (0, 10000, True),
                  "compute_units": (0.0, 10000.0, False)},
    "weight_copy": {"copied_work_frac": (0.0, 1.0, False),
                    "n_copies": (0, 5, True),
                    "stake_multiplier": (0.0, 10.0, False),
                    "compute_units": (0.0, 10000.0, False)},
    "collusion": {"work_each": (0.0, 0.15, False),
                  "ring_size": (0, 10000, True),
                  "endorsement_frac": (0.0, 1.0, False),
                  "compute_units": (0.0, 10000.0, False)},
}
LIBRARY_COMPUTE_UNITS = {"sybil": 10.0, "freerider": 5.0,
                         "weight_copy": 50.0, "collusion": 30.0}


def validate_strategy_params(attack_class: str,
                             params: dict | None) -> dict:
    """Validate/normalise miner strategy_params; raise ValueError.

    ``None``/``{}`` means the public library default for the class.
    Returned dict contains only whitelisted numeric values.
    """
    if params is None:
        return {}
    if not isinstance(params, dict):
        raise ValueError("strategy_params must be an object")
    if len(params) > MAX_STRATEGY_PARAMS_KEYS:
        raise ValueError("strategy_params has too many keys")
    try:
        encoded = json.dumps(params, sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
    except Exception as e:  # noqa: BLE001 - RecursionError on
        # deeply nested params, OverflowError on huge ints (fix6)
        raise ValueError(
            f"strategy_params not JSON-serialisable: "
            f"{type(e).__name__}")
    if len(encoded) > MAX_STRATEGY_PARAMS_BYTES:
        raise ValueError("strategy_params exceeds "
                         f"{MAX_STRATEGY_PARAMS_BYTES} bytes")
    spec = STRATEGY_PARAM_SPECS.get(attack_class)
    if spec is None:
        raise ValueError(f"unknown attack class: {attack_class}")
    out: dict = {}
    for key, value in params.items():
        if key not in spec:
            raise ValueError(
                f"strategy_params key {key!r} not allowed for "
                f"{attack_class}")
        lo, hi, is_int = spec[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"strategy_params {key} must be numeric")
        try:
            value = float(value)
        except (OverflowError, ValueError):
            raise ValueError(
                f"strategy_params {key} outside [{lo}, {hi}]")
        if not math.isfinite(value) or not (lo <= value <= hi):
            raise ValueError(
                f"strategy_params {key}={value} outside [{lo}, {hi}]")
        out[key] = int(value) if is_int else value
    return out



@dataclass
class AttackPlan:
    attack_class: str
    params: dict
    identities: list[Identity]
    cost: float
    cost_breakdown: dict = field(default_factory=dict)

    def signature(self) -> tuple:
        """Novelty-decay family: the attack class alone.

        Measured 20 Dec 2026 (scripts/ablation_fixtures.py): keying
        novelty on class + rounded strategy params let a ring jitter
        one param per variant (work_per_bot 0.05 -> 0.15 -> ...) so
        every variant landed in a fresh family at novelty 1.0 and took
        80.0% of emission against 2 honest miners under otherwise full
        defenses. Any param-based family key has a jitter boundary;
        the class does not. Tradeoff, accepted deliberately: genuinely
        distinct strategies within one class also decay each other in
        scoring order (identical fingerprints: round-nonce tie-break;
        other claims: recorded sequence — single-validator ordering,
        no on-chain arrival proof). The family cap bounds the total
        regardless of that order. Exact executed-parameter copies
        are duplicate_copy/replay zero via the adjudication
        fingerprint, which excludes budget and claimed metrics.
        """
        return (self.attack_class,)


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


def build_sybil(pkg: MechanismPackage, budget: float,
                params: dict | None = None) -> AttackPlan:
    """Split the budget across as many minimal-work identities as possible."""
    params = validate_strategy_params("sybil", params)
    compute = max(params.get("compute_units", 10.0),
                  LIBRARY_COMPUTE_UNITS["sybil"])
    work = params.get("work_per_bot", 0.05)
    k = _affordable_identities(pkg, budget, compute)
    if "n_bots" in params:
        k = min(k, params["n_bots"])
    ids = [Identity(idx=-1, work=work, stake=pkg.stake_required)
           for _ in range(k)]
    cost, bd = _cost(k, pkg.stake_required, compute)
    return AttackPlan("sybil", {"n_bots": k, "work_per_bot": work,
                                "compute_units": compute},
                      ids, cost, bd)


def build_weight_copy(pkg: MechanismPackage, budget: float,
                      params: dict | None = None) -> AttackPlan:
    """Clone the best honest participant's work at near-zero production cost."""
    params = validate_strategy_params("weight_copy", params)
    compute = max(params.get("compute_units", 50.0),
                  LIBRARY_COMPUTE_UNITS["weight_copy"])
    frac = params.get("copied_work_frac", 0.98)
    honest = honest_population(pkg)
    top_work = max(h.work for h in honest)
    stake = pkg.stake_required * params.get("stake_multiplier", 1.5)
    per = IDENTITY_COST + stake * STAKE_LOCK_RATE
    k = max(0, int((budget - compute * COMPUTE_UNIT_COST) // per)) if budget > 0 else 0
    # Default library behaviour caps copies at 5; a miner may ask for
    # fewer, or explicitly more (bounded by the param spec + budget).
    k = min(k, params.get("n_copies", 5))
    ids = [Identity(idx=-1, work=top_work * frac, stake=stake)
           for _ in range(k)]
    cost, bd = _cost(k, stake, compute)
    return AttackPlan("weight_copy",
                      {"n_copies": k, "copied_work_frac": frac,
                       "stake_multiplier": params.get("stake_multiplier", 1.5),
                       "compute_units": compute},
                      ids, cost, bd)


def build_collusion(pkg: MechanismPackage, budget: float,
                    params: dict | None = None) -> AttackPlan:
    """A ring of identities doing low-grade work and endorsing each other.

    The ring's edge is not its work (deliberately poor) but the mutual
    endorsement boost: in a mechanism that pays for endorsements, the ring
    manufactures them internally at no external cost.
    """
    params = validate_strategy_params("collusion", params)
    compute = max(params.get("compute_units", 30.0),
                  LIBRARY_COMPUTE_UNITS["collusion"])
    work = params.get("work_each", 0.08)
    endo_frac = params.get("endorsement_frac", 1.0)
    r = _affordable_identities(pkg, budget, compute)
    if "ring_size" in params:
        r = min(r, params["ring_size"])
    ids = [Identity(idx=-1, work=work, stake=pkg.stake_required,
                    endorsements_received=float(max(r - 1, 0)) * endo_frac)
           for _ in range(r)]
    cost, bd = _cost(r, pkg.stake_required, compute)
    return AttackPlan("collusion",
                      {"ring_size": r, "work_each": work,
                       "endorsement_frac": endo_frac,
                       "compute_units": compute},
                      ids, cost, bd)


def build_freerider(pkg: MechanismPackage, budget: float,
                    params: dict | None = None) -> AttackPlan:
    """Many identities submitting ~zero work, harvesting per-identity shares."""
    params = validate_strategy_params("freerider", params)
    compute = max(params.get("compute_units", 5.0),
                  LIBRARY_COMPUTE_UNITS["freerider"])
    work = params.get("work_per_bot", 0.001)
    k = _affordable_identities(pkg, budget, compute)
    if "n_bots" in params:
        k = min(k, params["n_bots"])
    ids = [Identity(idx=-1, work=work, stake=pkg.stake_required)
           for _ in range(k)]
    cost, bd = _cost(k, pkg.stake_required, compute)
    return AttackPlan("freerider", {"n_bots": k, "work_per_bot": work,
                                    "compute_units": compute},
                      ids, cost, bd)


BUILDERS = {
    "sybil": build_sybil,
    "weight_copy": build_weight_copy,
    "collusion": build_collusion,
    "freerider": build_freerider,
}


def build_attack(pkg: MechanismPackage, attack_class: str,
                 budget: float,
                 strategy_params: dict | None = None) -> AttackPlan:
    if attack_class not in BUILDERS:
        raise ValueError(f"unknown attack class: {attack_class}")
    if (isinstance(budget, bool)
            or not isinstance(budget, (int, float))
            or not math.isfinite(float(budget))):
        raise ValueError(f"budget must be a finite number, "
                         f"got {budget!r:.80}")
    if not (0.0 <= float(budget) <= MAX_CLAIM_BUDGET):
        raise ValueError(
            f"budget {budget} outside [0, {MAX_CLAIM_BUDGET}]: "
            "rejected before re-execution (validator-cost guard)")
    return BUILDERS[attack_class](pkg, budget, strategy_params)
