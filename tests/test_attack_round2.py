"""Regression tests for attack round 2 (20 Dec 2026 consult attacks).

a. Originator capture: family-saturation cap bounds spray, fixtures
   unchanged, identical-first residual documented.
b. Simulator validity: independent reference model agrees with the
   harness to float precision; perturbed accountings measured.
c. Cost externalization: understated cost zeroed by adjudication,
   budget guard rejects validator-DoS claims before execution.
d. Baseline poisoning: multi-seed baseline defeats seed-shopping;
   weak self-submitted target pays ~0.8% of a hardened target.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..",
                                "scripts"))

from attack_round2 import (baseline_poisoning, cost_externalization,
                           originator_matrix, simulator_validity)
from gauntlet.attacks import MAX_CLAIM_BUDGET, build_attack
from gauntlet.baseline import (MarginClaim, compute_baseline,
                               compute_baseline_multiseed,
                               score_margin_round)
from gauntlet.mechanisms import MECHANISMS


def test_family_cap_bounds_spray_and_preserves_fixtures():
    rows = {r["scenario"]: r for r in originator_matrix()}
    # Single-family fixtures unchanged by the cap (proportional scale).
    assert rows["honest_first_ring_copies"][
        "honest_retention_after_pct"] == 77.42
    # Spraying one family cannot multiply its pot.
    spray = rows["ring_spray6_first_honest_distinct_family"]
    assert spray["honest_retention_after_pct"] == 50.0
    assert spray["honest_retention_after_pct"] > \
        spray["honest_retention_before_pct"]
    # Identical-economics ring-first residual: indistinguishable from
    # first discovery, documented, priced by bond — not hidden.
    assert rows["ring_first_identical"][
        "attacker_after_pct"] == 90.32
    assert rows["ring_first_identical"][
        "breakeven_bond_at_pot_1000"] > 0


def test_family_cap_in_scorer_directly():
    claims = [
        MarginClaim("ring-0", "fp0", True, 32.0, 100.0, 0.10,
                    novelty_factor=1.0, family="sybil"),
        MarginClaim("ring-1", "fp1", True, 32.0, 100.0, 0.10,
                    novelty_factor=0.5, family="sybil"),
        MarginClaim("honest-0", "fp2", True, 32.0, 100.0, 0.10,
                    novelty_factor=1.0, family="collusion"),
    ]
    result = score_margin_round(
        claims, ["ring-0", "ring-1", "honest-0"], burn_uid="burn")
    # Family pot capped at best claim: ring total == honest total.
    assert result.weights["honest-0"] == pytest.approx(0.5)
    assert result.weights["ring-0"] + result.weights["ring-1"] \
        == pytest.approx(0.5)


def test_reference_model_agrees_with_harness():
    rows, summary = simulator_validity()
    assert summary["claims"] == 36
    # Independent Decimal model vs float harness: float precision.
    assert summary["max_spec_model_diff_pct_points"] < 1e-9
    assert summary["false_positives_by_perturbation"]["spec"] == 0
    assert summary["false_positives_by_perturbation"]["fee_5pct"] == 0
    # Perturbation sensitivity is measured, not assumed away.
    # Re-measured 24 Dec 2026 under the grid baseline: a claim 15%
    # stronger than the library default clears the best
    # single-knob/identity grid variant in only 6/36 cases (was
    # 27/36 against the default-only baseline), and all 6 survive
    # every perturbed accounting.
    assert summary["paid_primary"] == 6
    assert summary["false_positive_under_perturbation"] == 0
    assert summary["dual_gate_retained_pct"] == 100.0


def test_cost_externalization_blocked():
    out = cost_externalization()
    assert out["understated_cost_reason"] == "cost_inflation"
    assert out["understated_cost_paid"] is False
    assert out["over_cap_rejected_before_execution"] is True
    with pytest.raises(ValueError):
        build_attack(MECHANISMS["naive-v1"], "sybil",
                     MAX_CLAIM_BUDGET + 1)


def test_multiseed_baseline_defeats_seed_shopping():
    out = baseline_poisoning()
    assert out["paid_vs_single_seed"] is True
    assert out["paid_vs_multiseed"] is False
    assert out["multiseed_max_baseline_u"] > \
        out["single_seed_max_baseline_u"]
    # Multi-seed table dominates every single-seed entry it covers.
    pkg = MECHANISMS["naive-v1"]
    multi = compute_baseline_multiseed(pkg)
    single = compute_baseline(pkg)
    for key, entry in single.items():
        assert multi[key].utility >= entry.utility
    # Farming a self-submitted weak target pays under 1% of the
    # same claim against the hardened reference (quadratic margin).
    assert out["weak_target_score_ratio_pct"] < 1.0
