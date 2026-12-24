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
import math
from dataclasses import dataclass, field

from .attacks import (MAX_CLAIM_BUDGET, build_attack,
                      validate_strategy_params)
from .harness import run_round
from .mechanisms import MechanismPackage

METRIC_KEYS = ("emission_drain_pct", "honest_loss_pct", "distortion_tv",
               "capture_share_top10")
# Every claimed key an honest claim carries. All are required and must
# be finite numbers: before 24 Dec 2026 (fix round 3) a missing key
# became NaN, ``NaN > rel_tol`` is False, and an empty/NaN ``claimed``
# copied from another hotkey verified valid and took full weight.
REQUIRED_CLAIMED_KEYS = METRIC_KEYS + ("attack_cost", "attack_profit")


def is_finite_number(value) -> bool:
    """True for int/float (not bool) with a finite value."""
    return (isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(float(value)))


def validate_claim_structure(claim) -> str | None:
    """Structural validation of an untrusted revealed claim.

    Returns an error string, or None when the claim is well-formed.
    This runs before commitment/re-execution so a malformed claim is
    zeroed with a recorded reason instead of crashing the validator
    (fix round 3: ``claimed={"emission_drain_pct": "x"}`` raised
    ValueError out of the round, ``claimed=[1]`` AttributeError,
    ``budget="x"`` crashed commitment keying). Types are strict:
    strings bounded, budget a finite number in range, ``claimed`` a
    dict carrying exactly the required finite numeric metrics,
    ``strategy_params`` a dict (key/range whitelist is enforced by
    ``validate_strategy_params`` during verification).
    """
    for name, limit in (("round_id", 128), ("miner_id", 128),
                        ("mechanism", 128), ("attack_class", 64),
                        ("salt", 512)):
        value = getattr(claim, name, None)
        if not isinstance(value, str) or len(value) > limit:
            return f"{name} must be a string of at most {limit} chars"
        if name != "salt" and not value:
            return f"{name} must be non-empty"
    budget = getattr(claim, "budget", None)
    if not is_finite_number(budget):
        return f"budget must be a finite number, got {budget!r:.80}"
    if not (0.0 <= float(budget) <= MAX_CLAIM_BUDGET):
        return (f"budget {float(budget)} outside "
                f"[0, {MAX_CLAIM_BUDGET}]")
    params = getattr(claim, "strategy_params", None)
    if not isinstance(params, dict):
        return "strategy_params must be an object"
    claimed = getattr(claim, "claimed", None)
    if not isinstance(claimed, dict):
        return "claimed must be an object"
    for key in REQUIRED_CLAIMED_KEYS:
        if key not in claimed:
            return f"claimed missing required metric {key}"
        if not is_finite_number(claimed[key]):
            return (f"claimed {key} must be a finite number, "
                    f"got {claimed[key]!r:.80}")
    extra = sorted(str(k) for k in claimed
                   if k not in REQUIRED_CLAIMED_KEYS)
    if extra:
        return f"claimed has unknown keys {extra}"
    return None


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _commitment_safe(value, depth: int = 0):
    if value is None or isinstance(value, (bool, str, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else {
            "__nonfinite__": repr(value)}
    if depth > 6:
        return {"__type__": type(value).__name__,
                "repr": repr(value)[:128]}
    if isinstance(value, dict):
        return {str(k)[:128]: _commitment_safe(v, depth + 1)
                for k, v in list(value.items())[:64]}
    if isinstance(value, (list, tuple)):
        return [_commitment_safe(v, depth + 1)
                for v in list(value)[:64]]
    return {"__type__": type(value).__name__, "repr": repr(value)[:128]}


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
        # Canonical encoding renders non-finite floats / exotic
        # types as typed markers (same markers as the round log),
        # so a malformed claim and its log reconstruction hash
        # identically and adjudicate with the same reason. Finite
        # honest claims hash exactly as before.
        return _hash(canonical_json(_commitment_safe(self.core_dict()))
                     + "|" + (self.salt if isinstance(self.salt, str)
                              else repr(self.salt)))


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
    # Parameter set the validator actually executed (defaults filled,
    # compute floored, identity counts capped by budget). The claim
    # fingerprint is taken from this — not from claimed metrics — so
    # jittering/emptying claimed numbers cannot mint a new identity
    # for a copied strategy (fix round 3).
    executed_params: dict = field(default_factory=dict)


def verify_claim(pkg: MechanismPackage, claim: Claim,
                 commitment: str, rel_tol: float = 1e-6) -> Verification:
    """Validator side: validate structure, check commitment,
    re-execute, compare metrics. Never raises on malformed input:
    every failure is a recorded zero reason."""
    structure_error = validate_claim_structure(claim)
    if structure_error is not None:
        return Verification(ok=False,
                            reason=f"invalid claim: {structure_error}")
    if not isinstance(commitment, str) or len(commitment) != 64:
        return Verification(ok=False, reason="commitment mismatch")
    try:
        actual_commitment = claim.commitment()
    except ValueError as e:
        return Verification(ok=False, reason=f"invalid claim: {e}")
    if actual_commitment != commitment:
        return Verification(ok=False, reason="commitment mismatch")
    if claim.mechanism != pkg.name:
        return Verification(ok=False, reason="mechanism mismatch")
    try:
        validate_strategy_params(claim.attack_class,
                                 claim.strategy_params)
        metrics, info = execute_claim(pkg, claim.attack_class,
                                      claim.budget,
                                      claim.strategy_params)
    except (ValueError, TypeError) as e:
        return Verification(
            ok=False,
            reason=f"invalid strategy_params: {e}")
    executed_params = dict(info.get("params") or {})
    worst = 0.0
    for k in REQUIRED_CLAIMED_KEYS:
        claimed_v = float(claim.claimed[k])  # structure-checked finite
        repro_v = float(metrics[k])
        if not math.isfinite(repro_v):
            return Verification(
                ok=False, reproduced=metrics,
                executed_params=executed_params,
                reason=f"metric {k} reproduced non-finite: {repro_v}")
        denom = max(abs(repro_v), 1e-9)
        err = abs(claimed_v - repro_v) / denom
        if not math.isfinite(err):
            return Verification(
                ok=False, reproduced=metrics,
                executed_params=executed_params,
                reason=f"metric {k} does not reproduce: "
                       f"claimed {claimed_v}, got {repro_v}")
        worst = max(worst, err)
        if err > rel_tol:
            return Verification(ok=False, reproduced=metrics,
                                max_rel_error=worst,
                                executed_params=executed_params,
                                reason=f"metric {k} does not reproduce: "
                                       f"claimed {claimed_v}, got {repro_v}")
    return Verification(ok=True, reproduced=metrics, max_rel_error=worst,
                        executed_params=executed_params)
