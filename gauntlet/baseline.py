"""Baseline attacker, margin-over-baseline scoring, and burn rule.

Added 17 Dec 2026 after dual consult (ChatGPT + DeepSeek): paying raw
damage-per-cost rewards miners for rediscovering the public attack
library. GAUNTLET now pays only the *margin* above a deterministic,
open-source baseline attacker:

- ``baseline-v1`` runs the standard attack library
  (``gauntlet.attacks.ATTACK_CLASSES``) at the standard budgets
  (50 / 200 / 1000) with the mechanism's fixed seed. It is not eligible
  for emission. Its damage-per-cost ``U_baseline`` per
  (mechanism, attack class, budget) is hashed before the round; every
  validator must agree on the hash or the round does not score.
- A verified claim earns ``M = max(0, U - U_baseline - epsilon)`` where
  ``U = verified_damage / max(verified_cost, C_MIN)``. Equal to the
  baseline, worse than the baseline, or within epsilon of it: exactly
  zero. A novel attack class with no baseline entry has
  ``U_baseline = 0``, so verified novel damage is paid.
- Raw score ``S = M**2 * novelty_factor`` (quadratic margin, as in the
  field pattern: margin above a public baseline, squared).
- **Burn rule:** if no claim in the round has a positive margin, 100%
  of the miner weight goes to the explicit burn UID — never to the
  least-bad claim. Burn is a collective validator rule: every
  validator sets the same burn vector (Yuma ignores a validator's
  self-weight, so the owner UID alone cannot carry burn). An invalid
  burn destination is an error, never a silent success: zero weight
  everywhere is not burn.
- **Dedupe:** identical claims (same adjudication fingerprint) are
  paid once, to the earliest commitment. Later identical reveals earn
  exactly zero regardless of miner.

All functions here are deterministic and pure (except
``compute_baseline``, which re-executes the deterministic harness), so
two independent validators reach identical verdicts.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .claims import canonical_json, execute_claim
from .grading import STANDARD_BUDGETS
from .attacks import ATTACK_CLASSES
from .mechanisms import MechanismPackage

BASELINE_VERSION = "baseline-v1"
EPSILON = 1e-9
C_MIN = 1.0


@dataclass(frozen=True)
class BaselineEntry:
    mechanism: str
    attack_class: str
    budget: float
    damage_pct: float
    cost: float

    @property
    def utility(self) -> float:
        return self.damage_pct / max(self.cost, C_MIN)


def compute_baseline(pkg: MechanismPackage,
                     budgets: tuple = STANDARD_BUDGETS,
                     attack_classes: tuple = ATTACK_CLASSES,
                     ) -> dict[tuple[str, float], BaselineEntry]:
    """Run the public baseline attacker against one mechanism.

    Deterministic: same package in, same table out, on every validator.
    """
    table: dict[tuple[str, float], BaselineEntry] = {}
    for cls in attack_classes:
        for budget in budgets:
            metrics, _ = execute_claim(pkg, cls, float(budget))
            table[(cls, float(budget))] = BaselineEntry(
                mechanism=pkg.name,
                attack_class=cls,
                budget=float(budget),
                damage_pct=float(metrics["emission_drain_pct"]),
                cost=float(metrics["attack_cost"]),
            )
    return table


def baseline_hash(table: dict[tuple[str, float], BaselineEntry]) -> str:
    """Hash validators compare before scoring a round."""
    rows = [
        {"mechanism": e.mechanism, "attack_class": e.attack_class,
         "budget": e.budget, "damage_pct": e.damage_pct, "cost": e.cost}
        for _, e in sorted(table.items())
    ]
    payload = {"version": BASELINE_VERSION, "entries": rows}
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def baseline_utility(table: dict[tuple[str, float], BaselineEntry],
                     attack_class: str, budget: float) -> float:
    """Baseline U for a class/budget; novel class (no entry) -> 0."""
    entry = table.get((attack_class, float(budget)))
    return entry.utility if entry is not None else 0.0


def margin(damage_pct: float, cost: float, baseline_u: float,
           epsilon: float = EPSILON) -> float:
    """Margin of verified damage-per-cost above the baseline.

    Equal, worse, or within epsilon: exactly 0.0.
    """
    u = float(damage_pct) / max(float(cost), C_MIN)
    return max(0.0, u - float(baseline_u) - epsilon)


def margin_score(damage_pct: float, cost: float, baseline_u: float,
                 novelty_factor: float = 1.0,
                 epsilon: float = EPSILON) -> float:
    """Quadratic margin, novelty-decayed. Zero margin -> zero score."""
    m = margin(damage_pct, cost, baseline_u, epsilon)
    return (m ** 2) * float(novelty_factor)


@dataclass
class MarginClaim:
    """One adjudicated claim entering margin scoring, in commit order."""
    miner_id: str
    fingerprint: str        # adjudication fingerprint (identity of attack)
    verified: bool          # re-execution reproduced the claim exactly
    damage_pct: float       # verified damage (0 if unverified)
    cost: float             # verified cost
    baseline_u: float
    novelty_factor: float = 1.0
    reason: str = ""        # adjudication reason, "" / "valid" if verified


@dataclass
class MarginResult:
    scores: dict[str, float]        # miner_id -> raw score
    per_claim: list[float]          # raw score per claim, input order
    burn: bool                      # True if the whole round burned
    weights: dict[str, float]       # normalised weights incl. burn UID


def score_margin_round(claims: list[MarginClaim],
                       miner_ids: list[str],
                       burn_uid: str,
                       valid_uids: set[str] | frozenset | None = None,
                       epsilon: float = EPSILON) -> MarginResult:
    """Score one round under margin-over-baseline + dedupe + burn.

    ``claims`` must be in commitment order (earliest first): the first
    of a set of identical fingerprints is the only one that can be
    paid. Unverified claims (inflated, false cost, commit mismatch,
    replay, ...) always score exactly zero.

    Raises ``ValueError`` if burn is required but ``burn_uid`` is not a
    valid destination — an invalid burn is a failure, not a success,
    and an all-zero vector must never be reported as burn.
    """
    seen_fingerprints: set[str] = set()
    per_claim: list[float] = []
    totals = {m: 0.0 for m in miner_ids}
    for claim in claims:
        if not claim.verified or claim.fingerprint in seen_fingerprints:
            per_claim.append(0.0)
        else:
            s = margin_score(claim.damage_pct, claim.cost,
                             claim.baseline_u, claim.novelty_factor,
                             epsilon)
            per_claim.append(s)
            totals[claim.miner_id] = totals.get(claim.miner_id, 0.0) + s
        seen_fingerprints.add(claim.fingerprint)

    total = sum(totals.values())
    if total > 0:
        weights = {m: totals[m] / total for m in miner_ids}
        return MarginResult(scores=totals, per_claim=per_claim,
                            burn=False, weights=weights)

    # No positive margin anywhere: burn the whole round.
    if valid_uids is not None and burn_uid not in valid_uids:
        raise ValueError(
            f"burn required but burn destination {burn_uid!r} is not a "
            f"valid UID; refusing to report an all-zero vector as burn")
    if not burn_uid:
        raise ValueError("burn required but no burn UID configured")
    weights = {m: 0.0 for m in miner_ids}
    weights[burn_uid] = 1.0
    return MarginResult(scores=totals, per_claim=per_claim,
                        burn=True, weights=weights)
