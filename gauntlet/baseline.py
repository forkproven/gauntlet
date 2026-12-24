"""Baseline attacker, margin-over-baseline scoring, and burn rule.

Added 17 Dec 2026 after dual consult (ChatGPT + DeepSeek): paying raw
damage-per-cost rewards miners for rediscovering the public attack
library. GAUNTLET now pays only the *margin* above a deterministic,
open-source baseline attacker:

- ``baseline-v3-grid`` runs the standard attack library
  (``gauntlet.attacks.ATTACK_CLASSES``) over 8 budgets
  (1 / 2 / 5 / 10 / 20 / 50 / 200 / 1000) and, per (class, budget),
  over a published parameter grid (``baseline_param_grid``): the
  library default, every single-knob extreme/midpoint, and an
  identity-count sweep (every count 0-64, then geometric counts up
  to the budget). The entry kept is the grid variant with maximum
  damage-per-cost ``U_baseline``. It is not eligible for emission.
  Each validator computes the table and its hash deterministically
  at scoring time and records the hash in the round log; the hash is
  **not** announced before the round and cross-validator hash
  agreement is a deployment target, not an enforced gate today.
  Grid boundary, stated plainly (24 Dec 2026 consult): library
  defaults, identity-count variants, and single-knob tuning earn
  exactly zero. Multi-knob parameter tuning beyond that grid can
  still earn a margin — that is paid parameter search inside a
  bounded, known space, not novel-attack discovery, and this code
  does not claim rediscovery is zero for the whole parameter space.
  A grid covering the full multi-knob optimum would make every
  known-class claim zero forever (the optimum is in the grid), so
  the floor deliberately stops at single-knob + identity sweep.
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
- **Dedupe:** identical claims (same executed-parameter fingerprint)
  are paid once. ``validator_core`` orders identical claims by a
  nonce tie-break ``H(round_nonce | hotkey)`` — not metagraph UID
  order, not batch position, not a claimed arrival time (commitments
  are not published on-chain and no commit window is chain-enforced,
  so arrival order inside one validator's batch is not evidence).
  Other identical reveals earn exactly zero regardless of miner.
  Only verified claims register a fingerprint here: an unverified
  copy cannot block the honest claim behind it.

All functions here are deterministic and pure (except
``compute_baseline``, which re-executes the deterministic harness), so
two independent validators reach identical verdicts.
"""

from __future__ import annotations

import math

import hashlib
from dataclasses import dataclass

from .claims import canonical_json, execute_claim, is_finite_number
from .grading import STANDARD_BUDGETS
from .attacks import ATTACK_CLASSES
from .mechanisms import MechanismPackage

BASELINE_VERSION = "baseline-v3-grid"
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
    # Winning grid variant (canonical JSON); "{}" = library default.
    params_json: str = "{}"

    @property
    def utility(self) -> float:
        return self.damage_pct / max(self.cost, C_MIN)


def _identity_counts(budget: float) -> list[int]:
    """Identity counts the baseline tries at this budget.

    Every count 0-64 (the region where damage-per-cost peaks and
    where shrinking the library's identity count manufactured margin
    before 24 Dec 2026), then geometric counts (x1.25 steps) up to
    the budget — a count above the budget cannot be afforded at
    >=1 cost unit per identity, so the sweep covers every effective
    count exactly in the peak region and samples the tail, where
    utility is already far below the small-count entries in the same
    table entry. Counts the builder caps by affordability simply
    reproduce the capped plan; duplicates are removed by the caller.
    """
    cap = max(64, int(budget) + 1)
    counts = list(range(0, 65))
    n = 80
    while n < cap:
        counts.append(n)
        n = int(n * 1.25) + 1
    if cap > 64:
        counts.append(cap)
    return sorted(set(counts))


def baseline_param_grid(attack_class: str, budget: float) -> list[dict]:
    """Published baseline parameter grid for one (class, budget).

    Library default + single-knob extremes/midpoints + identity-count
    sweep at otherwise-default parameters. Deliberately NOT the full
    multi-knob cross product: see module docstring for the boundary
    and what remains payable beyond it. ``compute_units`` extremes
    are omitted because compute is floored at the library default
    and raising it only adds cost (never raises utility).
    """
    variants: list[dict] = [{}]
    counts = _identity_counts(float(budget))
    if attack_class in ("sybil", "freerider"):
        variants += [{"work_per_bot": v} for v in (0.0, 0.075, 0.15)]
        variants += [{"n_bots": n} for n in counts]
    elif attack_class == "collusion":
        variants += [{"work_each": v} for v in (0.0, 0.075, 0.15)]
        variants += [{"endorsement_frac": v} for v in (0.0, 0.5, 1.0)]
        variants += [{"ring_size": n} for n in counts]
    elif attack_class == "weight_copy":
        variants += [{"copied_work_frac": v}
                     for v in (0.0, 0.5, 0.9, 1.0)]
        variants += [{"stake_multiplier": v}
                     for v in (0.0, 0.5, 0.75, 1.0, 1.25, 1.5, 2.0,
                               3.0, 5.0, 10.0)]
        variants += [{"n_copies": n} for n in range(0, 6)]
    else:
        # Unknown class: library default only (execute_claim will
        # reject it); baseline tables are built for known classes.
        pass
    # Dedupe while keeping deterministic order.
    seen: set[str] = set()
    out: list[dict] = []
    for v in variants:
        key = canonical_json(v)
        if key not in seen:
            seen.add(key)
            out.append(v)
    return out


_baseline_cache: dict[str, dict[tuple[str, float], BaselineEntry]] = {}


def compute_baseline(pkg: MechanismPackage,
                     budgets: tuple = BASELINE_BUDGETS,
                     attack_classes: tuple = ATTACK_CLASSES,
                     ) -> dict[tuple[str, float], BaselineEntry]:
    """Run the public baseline attacker against one mechanism.

    Per (class, budget) the entry is the maximum-utility variant in
    ``baseline_param_grid`` — not just the library default. Before
    24 Dec 2026 the default-only table paid 100% weight to trivial
    variants (naive-v1 sybil budget 50 with n_bots=2, hardened-v1
    weight_copy n_copies=1, single knob turned to max on
    sybil/collusion/freerider); those are grid points now and earn
    exactly zero. Deterministic: same package in, same table out,
    on every validator. Results are cached per package/budgets/
    classes (grid compute measured 1.1-1.7s per mechanism multi-seed
    on the build VM, 24 Dec 2026; a validator pays it once per
    package, not per round).
    """
    cache_key = hashlib.sha256(canonical_json({
        "pkg": pkg.to_dict(), "budgets": list(budgets),
        "classes": list(attack_classes),
        "version": BASELINE_VERSION}).encode("utf-8")).hexdigest()
    cached = _baseline_cache.get(cache_key)
    if cached is not None:
        return dict(cached)
    table: dict[tuple[str, float], BaselineEntry] = {}
    for cls in attack_classes:
        for budget in budgets:
            best: BaselineEntry | None = None
            for params in baseline_param_grid(cls, float(budget)):
                metrics, _ = execute_claim(pkg, cls, float(budget),
                                           params or None)
                entry = BaselineEntry(
                    mechanism=pkg.name,
                    attack_class=cls,
                    budget=float(budget),
                    damage_pct=float(metrics["emission_drain_pct"]),
                    cost=float(metrics["attack_cost"]),
                    params_json=canonical_json(params),
                )
                if best is None or entry.utility > best.utility:
                    best = entry
            assert best is not None
            table[(cls, float(budget))] = best
    _baseline_cache[cache_key] = dict(table)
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
    """Deterministic hash of the baseline table.

    Each validator computes it at scoring time and records it in the
    round log so a recompute can check the same table was used. It
    is not announced before the round and no cross-validator
    agreement gate is enforced today (deployment target).
    """
    rows = [
        {"mechanism": e.mechanism, "attack_class": e.attack_class,
         "budget": e.budget, "damage_pct": e.damage_pct, "cost": e.cost,
         "params_json": e.params_json}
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
    if not isinstance(attack_class, str) \
            or not is_finite_number(budget):
        # Fix round 6: a 401-digit int budget passed the old
        # NaN/inf guard and OverflowError-crashed float(budget).
        # Malformed claim: conservative class-maximum fallback below
        # cannot key on it; use the table maximum (never zero floor).
        return max((e.utility for e in table.values()), default=0.0)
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
    # Non-finite guard BEFORE utility/baseline arithmetic (fix
    # round 4): inf damage previously produced inf margin and
    # NaN weights downstream. Any non-finite input scores zero.
    if not all(isinstance(v, (int, float))
               and not isinstance(v, bool) and math.isfinite(v)
               for v in (damage_pct, cost, baseline_u, epsilon)):
        return 0.0
    u = float(damage_pct) / max(float(cost), C_MIN)
    if not math.isfinite(u):
        return 0.0
    return max(0.0, u - float(baseline_u) - epsilon)


def margin_score(damage_pct: float, cost: float, baseline_u: float,
                 novelty_factor: float = 1.0,
                 epsilon: float = EPSILON) -> float:
    """Quadratic margin, novelty-decayed. Zero margin -> zero score."""
    if not (isinstance(novelty_factor, (int, float))
            and not isinstance(novelty_factor, bool)
            and math.isfinite(novelty_factor)):
        return 0.0
    m = margin(damage_pct, cost, baseline_u, epsilon)
    score = (m ** 2) * float(novelty_factor)
    return score if math.isfinite(score) else 0.0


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

    ``claims`` must be in validator_core scoring order (identical
    fingerprints ordered by the nonce tie-break): the first verified
    claim of a set of identical fingerprints is the only one that
    can be paid. Unverified claims (inflated, false cost, commit
    mismatch, replay, malformed, ...) always score exactly zero and
    do not register their fingerprint.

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
        if claim.verified:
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
