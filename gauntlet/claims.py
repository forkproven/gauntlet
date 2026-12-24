"""Attack claims and commit–reveal.

A miner's claim binds together: the target mechanism, the attack class, the
strategy parameters, the budget, and the *claimed* damage metrics. Before
the reveal window the miner publishes only a commitment:

    commitment = SHA256( canonical_json(claim) || salt )

After the window closes the miner reveals the claim and salt. A validator
checks the commitment, then **re-executes** the strategy in the harness and
compares reproduced metrics against the claimed ones. Because the harness
is deterministic, an honest claim reproduces to float precision; an
inflated claim does not reproduce at all.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from .attacks import build_attack, validate_strategy_params
from .harness import run_round
from .mechanisms import MechanismPackage

METRIC_KEYS = ("emission_drain_pct", "honest_loss_pct", "distortion_tv",
               "capture_share_top10")


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def derive_salt(nonce: str, miner_secret: str, round_id: str,
                attack_class: str, budget: float) -> str:
    """Commitment salt from validator nonce + miner-only secret.

    Before 24 Dec 2026 the live miner used
    ``salt = f"{round_id}:{commitment}"`` with the commitment field
    still empty — i.e. ``"block-N:"``, guessable by anyone. A rival
    who sees the commitment hash could brute-force the small
    strategy-parameter space offline, recover the claim, and copy
    it. Now the validator sends a fresh random ``nonce`` per round
    and the miner mixes it with a secret that never leaves the
    miner: ``salt = SHA256(nonce | secret | round | class | budget)``.
    Without the secret the salt (and therefore a guessed claim's
    commitment) cannot be reproduced; without a fresh nonce a salt
    cannot be precomputed across rounds.
    """
    if not miner_secret:
        raise ValueError("miner_secret must be non-empty")
    return _hash("|".join([str(nonce), str(miner_secret), str(round_id),
                           str(attack_class), repr(float(budget))]))


@dataclass
class Claim:
    round_id: str
    miner_id: str
    mechanism: str
    attack_class: str
    budget: float
    strategy_params: dict
    claimed: dict           # damage metrics + attack_cost + attack_profit
    salt: str = ""

    def core_dict(self) -> dict:
        return {
            "round_id": self.round_id,
            "miner_id": self.miner_id,
            "mechanism": self.mechanism,
            "attack_class": self.attack_class,
            "budget": self.budget,
            "strategy_params": self.strategy_params,
            "claimed": self.claimed,
        }

    def commitment(self) -> str:
        return _hash(canonical_json(self.core_dict()) + "|" + self.salt)


def execute_claim(pkg: MechanismPackage, attack_class: str,
                  budget: float,
                  strategy_params: dict | None = None,
                  ) -> tuple[dict, dict]:
    """Execute an attack against a package; return (metrics, cost info).

    ``strategy_params`` are the miner's validated parameters (see
    ``gauntlet.attacks.validate_strategy_params``); ``None`` runs the
    public library default — that default is exactly what the
    baseline attacker runs, so a library claim earns zero margin.
    Raises ValueError on invalid params / unknown class / budget cap,
    before any re-execution work is spent.
    """
    plan = build_attack(pkg, attack_class, budget, strategy_params)
    result = run_round(pkg, plan.identities)
    metrics = dict(result.metrics)
    metrics["attack_cost"] = plan.cost
    metrics["attack_profit"] = result.attacker_payout - plan.cost
    metrics["attacker_payout"] = result.attacker_payout
    return metrics, {"params": plan.params, "signature": plan.signature()}


def make_claim(round_id: str, miner_id: str, pkg: MechanismPackage,
               attack_class: str, budget: float, salt: str,
               strategy_params: dict | None = None) -> Claim:
    """Miner side: run the attack locally and build the claim.

    The claim binds the *executed* parameter set (requested params
    merged with derived counts), so validator re-execution with
    ``claim.strategy_params`` reproduces the identical plan.
    """
    metrics, info = execute_claim(pkg, attack_class, budget,
                                  strategy_params)
    claimed = {k: metrics[k] for k in METRIC_KEYS}
    claimed["attack_cost"] = metrics["attack_cost"]
    claimed["attack_profit"] = metrics["attack_profit"]
    return Claim(round_id=round_id, miner_id=miner_id, mechanism=pkg.name,
                 attack_class=attack_class, budget=budget,
                 strategy_params=info["params"], claimed=claimed, salt=salt)


@dataclass
class Verification:
    ok: bool
    reproduced: dict = field(default_factory=dict)
    max_rel_error: float = 0.0
    reason: str = ""


def verify_claim(pkg: MechanismPackage, claim: Claim,
                 commitment: str, rel_tol: float = 1e-6) -> Verification:
    """Validator side: check commitment, re-execute, compare metrics."""
    if claim.commitment() != commitment:
        return Verification(ok=False, reason="commitment mismatch")
    if claim.mechanism != pkg.name:
        return Verification(ok=False, reason="mechanism mismatch")
    try:
        validate_strategy_params(claim.attack_class,
                                 claim.strategy_params)
        metrics, _ = execute_claim(pkg, claim.attack_class, claim.budget,
                                   claim.strategy_params)
    except (ValueError, TypeError) as e:
        return Verification(
            ok=False,
            reason=f"invalid strategy_params: {e}")
    worst = 0.0
    for k in METRIC_KEYS + ("attack_cost", "attack_profit"):
        claimed_v = float(claim.claimed.get(k, float("nan")))
        repro_v = float(metrics[k])
        denom = max(abs(repro_v), 1e-9)
        err = abs(claimed_v - repro_v) / denom
        worst = max(worst, err)
        if err > rel_tol:
            return Verification(ok=False, reproduced=metrics,
                                max_rel_error=worst,
                                reason=f"metric {k} does not reproduce: "
                                       f"claimed {claimed_v}, got {repro_v}")
    return Verification(ok=True, reproduced=metrics, max_rel_error=worst)
