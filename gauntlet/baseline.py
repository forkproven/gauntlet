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
  zero. A novel attack class (or a known class at a non-standard
  budget) does **not** get ``U_baseline = 0``: measured 20 Dec 2026, a
  trivial invented-class claim (damage 2, cost 5) took 68.81% of
  emission against 2 honest miners under that rule, and a known class
  at budget 201 missed its baseline entry entirely. Missing entries
  fall back conservatively — same class: the class's maximum baseline
  utility; novel class: the maximum baseline utility in the whole
  table — so novel damage is paid only when it beats the best thing
  the public library already does.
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

BASELINE_VERSION = "baseline-v2"
EPSILON = 1e-9
C_MIN = 1.0
# Best-of-grid baseline budgets (20 Dec 2026, consult grid-search):
# utility peaks at small budgets (measured: naive-v1 sybil U=1.226 at
# budget 5 vs 0.669 max over the standard 50/200/1000 grid), so a
# baseline sampled only at standard budgets pays miners for finding
# the cheap end of the same public library. The baseline grid now
# includes the small-budget peak region; off-grid claims fall back
# to the class maximum over this grid.
BASELINE_BUDGETS = (1.0, 2.0, 5.0, 10.0, 20.0) + STANDARD_BUDGETS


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
                     budgets: tuple = BASELINE_BUDGETS,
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


def compute_baseline_multiseed(
        pkg: MechanismPackage, seeds: tuple = (0, 1, 2),
        budgets: tuple = BASELINE_BUDGETS,
        attack_classes: tuple = ATTACK_CLASSES,
        ) -> dict[tuple[str, float], BaselineEntry]:
    """Baseline table hardened against seed-shopping (20 Dec 2026).

    A target designer who picks the package seed can shop for a seed
    where the public baseline happens to damage little, inflating
    every miner margin against that target. The multi-seed table
    takes, per (class, budget), the entry with the *maximum* utility
    over ``pkg.seed + offset`` for each offset in ``seeds`` — the
    baseline a claim must beat is the best the public library does
    on any of those populations, not the luckiest draw. Deterministic:
    same package, same table, every validator.
    """
    from dataclasses import replace
    merged: dict[tuple[str, float], BaselineEntry] = {}
    for offset in seeds:
        seeded = replace(pkg, seed=pkg.seed + int(offset))
        for key, entry in compute_baseline(seeded, budgets,
                                           attack_classes).items():
            current = merged.get(key)
            if current is None or entry.utility > current.utility:
                merged[key] = entry
    return merged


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
    """Baseline U for a class/budget, conservative on missing entries.

    Exact entry if present. Known class at a non-standard budget: the
    class's maximum baseline utility (budget arbitrage must not erase
    the baseline). Novel class: the maximum baseline utility in the
    table (an invented class must beat the best public attack, not
    zero). Empty table: 0.0.
    """
    entry = table.get((attack_class, float(budget)))
    if entry is not None:
        return entry.utility
    same_class = [e.utility for (cls, _), e in table.items()
                  if cls == attack_class]
    if same_class:
        return max(same_class)
    if table:
        return max(e.utility for e in table.values())
    return 0.0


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
    family: str = ""        # novelty family (attack class); "" = own family


@dataclass
class MarginResult:
    scores: dict[str, float]        # miner_id -> raw score
    per_claim: list[float]          # raw score per claim, input order
    burn: bool                      # True if the whole round burned
    weights: dict[str, float]       # normalised weights incl. burn UID


MAX_CLAIMS_PER_MINER = 12  # 4 classes x 3 standard budgets


def score_margin_round(claims: list[MarginClaim],
                       miner_ids: list[str],
                       burn_uid: str,
                       valid_uids: set[str] | frozenset | None = None,
                       epsilon: float = EPSILON,
                       max_claims_per_miner: int =
                       MAX_CLAIMS_PER_MINER) -> MarginResult:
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
    claims_per_miner: dict[str, int] = {}
    for claim in claims:
        # Per-hotkey claim cap (20 Dec 2026): one hotkey may score at
        # most max_claims_per_miner claims per round (the standard
        # 4 classes x 3 budgets grid); excess claims score zero, so
        # claim-spraying from one identity cannot multiply credit.
        seen_count = claims_per_miner.get(claim.miner_id, 0)
        claims_per_miner[claim.miner_id] = seen_count + 1
        if (not claim.verified
                or claim.fingerprint in seen_fingerprints
                or seen_count >= max_claims_per_miner):
            per_claim.append(0.0)
        else:
            per_claim.append(margin_score(
                claim.damage_pct, claim.cost, claim.baseline_u,
                claim.novelty_factor, epsilon))
        seen_fingerprints.add(claim.fingerprint)

    # Family saturation cap (20 Dec 2026, originator-capture round):
    # a novelty family's total raw score may not exceed its single
    # best claim. Spraying near-duplicate variants of one discovery
    # therefore cannot multiply that family's pot — capture is bounded
    # to one family's best-claim value, and distinct-family honest
    # discoveries keep their own pot. Within a family the cap scales
    # every claim proportionally, so commit-order shares inside the
    # family (and single-family fixtures: 2v14, 3v6) are unchanged.
    families: dict[str, list[int]] = {}
    for i, claim in enumerate(claims):
        if per_claim[i] > 0:
            families.setdefault(claim.family or claim.fingerprint,
                                []).append(i)
    for idxs in families.values():
        fam_total = sum(per_claim[i] for i in idxs)
        fam_cap = max(per_claim[i] for i in idxs)
        if fam_total > fam_cap > 0:
            scale = fam_cap / fam_total
            for i in idxs:
                per_claim[i] *= scale

    totals = {m: 0.0 for m in miner_ids}
    for claim, s in zip(claims, per_claim):
        totals[claim.miner_id] = totals.get(claim.miner_id, 0.0) + s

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
