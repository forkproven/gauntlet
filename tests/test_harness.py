import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.harness import honest_population, run_round
from gauntlet.mechanisms import MECHANISMS


def test_harness_is_deterministic():
    pkg = MECHANISMS["stake-mid-v1"]
    r1 = run_round(pkg)
    r2 = run_round(pkg)
    assert r1.payouts == r2.payouts
    assert r1.metrics == r2.metrics


def test_baseline_payouts_sum_to_emission():
    for pkg in MECHANISMS.values():
        r = run_round(pkg)
        assert abs(sum(r.payouts) - pkg.emission) < 1e-6


def test_honest_population_reproducible():
    pkg = MECHANISMS["naive-v1"]
    a = honest_population(pkg)
    b = honest_population(pkg)
    assert [(x.work, x.stake) for x in a] == [(x.work, x.stake) for x in b]


def test_no_attack_no_drain():
    for pkg in MECHANISMS.values():
        r = run_round(pkg)
        assert r.metrics["emission_drain_pct"] == 0.0
        assert r.metrics["honest_loss_pct"] == 0.0
