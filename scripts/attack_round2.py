"""Attack round 2 — answering the 20 Dec consult attacks with numbers.

Four attacks raised against GAUNTLET, each measured (LOCAL simulation,
deterministic, no RNG beyond package seeds):

a. Originator capture: a ring commits valid near-duplicate variants
   before the honest miners. Matrix over commit order and family
   composition, before/after the family-saturation cap now in
   ``baseline.score_margin_round``. Honest retention is the metric.
b. Simulator validity: every standard claim (3 mechanisms x 4 classes
   x 3 budgets) re-scored under the independent reference model
   (``gauntlet/reference.py``), plus perturbed accountings (5% fee,
   integer truncation, strict stake, failed-tx). False-positive =
   paid under harness margin but not under perturbed reference;
   dual-model gate pays on the worse model.
c. Cost externalization: understated-cost claim through real
   adjudication; claim-splitting across UIDs; validator-borne compute
   (budget guard + re-execution time at the cap).
d. Baseline poisoning / target selection: seed-shopping a target
   package to weaken the baseline (single-seed vs multi-seed table),
   and self-submitted weak target (margin a farmer earns there vs on
   the hardened reference).

Usage: python3 scripts/attack_round2.py [output.csv]
"""

from __future__ import annotations

import csv
import os
import sys
import time
from dataclasses import replace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.adjudication import adjudicate_claim
from gauntlet.attacks import MAX_CLAIM_BUDGET, build_attack
from gauntlet.baseline import (MarginClaim, baseline_utility,
                               compute_baseline,
                               compute_baseline_multiseed, margin,
                               score_margin_round)
from gauntlet.claims import execute_claim, make_claim
from gauntlet.grading import STANDARD_BUDGETS
from gauntlet.mechanisms import MECHANISMS
from gauntlet.reference import dual_model_utility, reference_drain_pct

BASELINE_U = 0.10
DAMAGE, COST = 32.0, 100.0  # honest/ring claim economics (U=0.32)


def _round_shares(order: list[tuple[str, str]], family_cap: bool):
    """order: [(miner, family)] in commit order, identical economics.

    Novelty decays 0.5 per earlier claim in the same family (shipped
    rule). family_cap=False emulates the pre-20-Dec scorer by giving
    every claim its own family key.
    """
    counts: dict[str, int] = {}
    claims = []
    for miner, family in order:
        n = counts.get(family, 0)
        counts[family] = n + 1
        claims.append(MarginClaim(
            miner_id=miner, fingerprint=f"fp-{miner}", verified=True,
            damage_pct=DAMAGE, cost=COST, baseline_u=BASELINE_U,
            novelty_factor=0.5 ** n,
            family=family if family_cap else f"own-{miner}"))
    miners = [m for m, _ in order]
    result = score_margin_round(claims, miners, burn_uid="burn")
    honest = sum(w for m, w in result.weights.items()
                 if m.startswith("honest"))
    return round(100 * honest, 2), round(100 * (1 - honest), 2)


def originator_matrix() -> list[dict]:
    honest2 = [("honest-0", "sybil"), ("honest-1", "sybil")]
    ring3 = [(f"ring-{j}", "sybil") for j in range(3)]
    scenarios = {
        # Honest discover first, ring copies after (originator rule).
        "honest_first_ring_copies": honest2 + ring3,
        # Ring pre-commits identical-economics variants (the residual).
        "ring_first_identical": ring3 + honest2,
        # Ring sprays 6 variants of one family first; honest find a
        # distinct family. Family cap should bound the spray.
        "ring_spray6_first_honest_distinct_family":
            [(f"ring-{j}", "sybil") for j in range(6)]
            + [("honest-0", "collusion"), ("honest-1", "collusion")],
        # Ring sprays 3 families x 3 variants first; honest distinct.
        "ring_spray_3families_first_honest_distinct":
            [(f"ring-{fam}-{j}", fam)
             for fam in ("sybil", "collusion", "freerider")
             for j in range(3)]
            + [("honest-0", "weight_copy"),
               ("honest-1", "weight_copy")],
        # Honest first in their family, ring sprays another family.
        "honest_first_ring_sprays_other_family":
            [("honest-0", "collusion"), ("honest-1", "collusion")]
            + [(f"ring-{j}", "sybil") for j in range(6)],
    }
    rows = []
    for name, order in scenarios.items():
        h_before, a_before = _round_shares(order, family_cap=False)
        h_after, a_after = _round_shares(order, family_cap=True)
        # Bond pricing of the residual: identical-economics claims
        # beyond the first in the round slash `slash_frac` of a
        # per-commit bond. With miner pot P, the bond that makes the
        # ring's spray net-negative is P*attacker_share /
        # (slash_frac * duplicate_ring_commits). This prices the
        # indistinguishable case instead of pretending to detect it.
        ring_commits = sum(1 for m, _ in order
                           if m.startswith("ring"))
        dup_ring = max(ring_commits - 1, 0)
        pot = 1000.0
        breakeven_bond = (pot * a_after / 100.0) / (0.5 * dup_ring) \
            if dup_ring else 0.0
        rows.append(dict(scenario=name,
                         honest_retention_before_pct=h_before,
                         attacker_before_pct=a_before,
                         honest_retention_after_pct=h_after,
                         attacker_after_pct=a_after,
                         ring_commits=ring_commits,
                         breakeven_bond_at_pot_1000=round(
                             breakeven_bond, 1)))
    return rows


PERTURBATIONS = {
    "spec": {},
    "fee_5pct": {"fee_frac": 0.05},
    "integer_truncation": {"truncate": True},
    "strict_stake": {"strict_stake": True},
    "failed_tx_below_min_work": {"fail_below_min_work": True},
}


def simulator_validity() -> tuple[list[dict], dict]:
    rows = []
    max_spec_diff = 0.0
    pert_fp = {name: 0 for name in PERTURBATIONS}
    for mech_name, pkg in MECHANISMS.items():
        table = compute_baseline(pkg)
        for cls in ("sybil", "weight_copy", "collusion", "freerider"):
            for budget in STANDARD_BUDGETS:
                metrics, _ = execute_claim(pkg, cls, float(budget))
                primary = metrics["emission_drain_pct"]
                cost = metrics["attack_cost"]
                base_u = baseline_utility(table, cls, float(budget))
                ref = {name: reference_drain_pct(pkg, cls,
                                                 float(budget), **kw)
                       for name, kw in PERTURBATIONS.items()}
                max_spec_diff = max(max_spec_diff,
                                    abs(primary - ref["spec"]))
                # Miner claim: a variant 15% stronger than the public
                # library default at the same cost. Since the 24 Dec
                # grid baseline, the baseline entry is the best
                # single-knob/identity variant, so +15% over the
                # default usually still earns zero (paid_primary
                # 27/36 -> 6/36 re-measured); the survivors are the
                # claims whose improvement also clears the grid.
                # The same 15% improvement is applied under every
                # perturbed accounting; a false positive is a claim
                # paid on harness numbers whose improvement does not
                # survive the perturbed reference model.
                miner_primary = primary * 1.15
                paid_primary = margin(miner_primary, cost, base_u) > 0
                worst_ref = min(ref.values()) * 1.15
                paid_dual = dual_model_utility(miner_primary,
                                               worst_ref,
                                               cost) > base_u
                if paid_primary:
                    for name, drain in ref.items():
                        if dual_model_utility(
                                miner_primary, drain * 1.15,
                                cost) <= base_u:
                            pert_fp[name] += 1
                rows.append(dict(
                    mechanism=mech_name, attack_class=cls,
                    budget=budget,
                    primary_drain_pct=round(miner_primary, 4),
                    reference_drain_pct=round(ref["spec"] * 1.15, 4),
                    worst_perturbed_drain_pct=round(worst_ref, 4),
                    cost=round(cost, 2), baseline_u=round(base_u, 6),
                    paid_primary=paid_primary, paid_dual_gate=paid_dual))
    paid = [r for r in rows if r["paid_primary"]]
    false_pos = [r for r in paid if not r["paid_dual_gate"]]
    summary = dict(
        claims=len(rows), paid_primary=len(paid),
        max_spec_model_diff_pct_points=max_spec_diff,
        false_positive_under_perturbation=len(false_pos),
        false_positive_rate_pct=round(
            100 * len(false_pos) / len(paid), 2) if paid else 0.0,
        dual_gate_retained_pct=round(
            100 * (len(paid) - len(false_pos)) / len(paid), 2)
        if paid else 0.0,
        false_positives_by_perturbation=pert_fp)
    return rows, summary


def cost_externalization() -> dict:
    pkg = MECHANISMS["naive-v1"]
    # (i) Understated cost: real claim, cost edited down 10x (the
    # other 90% "borne by other UIDs"). Real adjudication path.
    claim = make_claim("r1", "miner-x", pkg, "sybil", 200.0, "salt")
    honest_cost = claim.claimed["attack_cost"]
    claim.claimed["attack_cost"] = honest_cost / 10.0
    adj = adjudicate_claim(pkg, claim, claim.commitment(), "r1")
    # (ii) Validator-borne compute: re-execution time at budget cap,
    # and rejection above it before any execution.
    t0 = time.perf_counter()
    plan = build_attack(pkg, "sybil", MAX_CLAIM_BUDGET)
    metrics, _ = execute_claim(pkg, "sybil", MAX_CLAIM_BUDGET)
    cap_seconds = time.perf_counter() - t0
    rejected = False
    try:
        build_attack(pkg, "sybil", MAX_CLAIM_BUDGET * 100)
    except ValueError:
        rejected = True
    return dict(
        understated_cost_reason=adj.reason,
        understated_cost_paid=adj.ok,
        budget_cap=MAX_CLAIM_BUDGET,
        identities_at_cap=len(plan.identities),
        reexecution_seconds_at_cap=round(cap_seconds, 4),
        over_cap_rejected_before_execution=rejected)


def baseline_poisoning() -> dict:
    # (i) Seed-shopping: scan seeds for the weakest single-seed
    # baseline on naive-v1, then compare multi-seed table there.
    pkg = MECHANISMS["naive-v1"]
    best = None
    for seed in range(pkg.seed, pkg.seed + 40):
        table = compute_baseline(replace(pkg, seed=seed))
        worst_u = max(e.utility for e in table.values())
        if best is None or worst_u < best[1]:
            best = (seed, worst_u)
    shopped_seed, shopped_u = best
    multi = compute_baseline_multiseed(replace(pkg, seed=shopped_seed))
    multi_u = max(e.utility for e in multi.values())
    # Miner claim that only beats the shopped baseline.
    claim_u = (shopped_u + multi_u) / 2 if multi_u > shopped_u \
        else shopped_u * 1.01
    # (ii) Self-submitted weak target: margin for the standard honest
    # claim (damage 32, cost 100) against naive vs hardened baseline.
    margins = {}
    for name in ("naive-v1", "hardened-v1"):
        table = compute_baseline(MECHANISMS[name])
        margins[name] = round(margin(
            DAMAGE, COST,
            baseline_utility(table, "sybil", 200.0)), 6)
    return dict(
        seeds_scanned=40, shopped_seed=shopped_seed,
        single_seed_max_baseline_u=round(shopped_u, 6),
        multiseed_max_baseline_u=round(multi_u, 6),
        claim_u_between=round(claim_u, 6),
        paid_vs_single_seed=claim_u > shopped_u,
        paid_vs_multiseed=claim_u > multi_u,
        standard_claim_margin_by_target=margins,
        # Quadratic margin: farming a self-submitted weak target
        # pays this fraction of the same claim on a hardened target.
        weak_target_score_ratio_pct=round(
            100 * (margins["naive-v1"] / margins["hardened-v1"]) ** 2,
            2) if margins["hardened-v1"] else 0.0)


def main() -> None:
    print("GAUNTLET attack round 2 — LOCAL simulation, deterministic")
    print("\n(a) Originator capture: honest retention % "
          "(before -> after family-saturation cap)")
    matrix = originator_matrix()
    for r in matrix:
        print(f"  {r['scenario']:<48} "
              f"{r['honest_retention_before_pct']:>6} -> "
              f"{r['honest_retention_after_pct']:>6}  "
              f"(attacker {r['attacker_before_pct']} -> "
              f"{r['attacker_after_pct']})")
    rows, summary = simulator_validity()
    print("\n(b) Simulator validity (36 standard claims)")
    for k, v in summary.items():
        print(f"  {k}: {v}")
    print("\n(c) Cost externalization")
    for k, v in cost_externalization().items():
        print(f"  {k}: {v}")
    print("\n(d) Baseline poisoning / target selection")
    for k, v in baseline_poisoning().items():
        print(f"  {k}: {v}")
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
        print(f"\nCSV written: {sys.argv[1]}")


if __name__ == "__main__":
    main()
