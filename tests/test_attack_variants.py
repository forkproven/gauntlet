"""Regression tests for the 20 Dec 2026 attacker-variant round.

New variants measured in scripts/ablation_fixtures.py against 2 honest
miners under full defenses (LOCAL simulation, 30 rounds):
  signature_jitter_ring  was 80.0% attacker (param-keyed novelty
                         family); class-keyed family collapses it
  novel_class_trivial    was 68.81% attacker (baseline_u = 0 rule);
                         conservative baseline fallback zeroes it
  claim_splitting        bounded by geometric novelty (< 2x family)
  ring_commits_first     residual by design: fixture order defines the
                         originator; identical valid variants that
                         commit first ARE the first discovery
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from ablation_fixtures import run_fixtures, run_variants
from gauntlet.attacks import AttackPlan


def test_signature_jitter_cannot_escape_novelty_family():
    sigs = {AttackPlan("sybil", {"n_bots": 10 + j,
                                 "work_per_bot": 0.05 + 0.1 * j},
                       [], 100.0).signature() for j in range(6)}
    assert sigs == {("sybil",)}


def test_variant_shares_after_fixes():
    rows = {r["variant"]: r for r in run_variants()}
    # Jitter ring now decays inside one family.
    assert rows["signature_jitter_ring"]["attacker_share_pct"] < 30.0
    # Trivial novel class earns exactly nothing.
    assert rows["novel_class_trivial"]["attacker_share_pct"] == 0.0
    assert rows["novel_class_trivial"]["honest_share_pct"] == 100.0
    # Splitting is bounded, not multiplicative.
    assert rows["claim_splitting"]["attacker_share_pct"] < 30.0
    # Residual, documented: ring committing first with identical valid
    # variants is indistinguishable from being the originator.
    assert rows["ring_commits_first"]["attacker_share_pct"] > 50.0


def test_fixture_2v14_replicates_headline_ablation():
    rows = {(r["fixture"], r["config"]): r for r in run_fixtures()}
    full = rows[("2v14", "full")]
    assert full["honest_share_pct"] == 77.42
    assert full["attacker_share_pct"] == 22.58
    assert full["cheat_proper_claims_paid_pct"] == 0.0


def test_fixture_3v6_rival_ratio():
    rows = {(r["fixture"], r["config"]): r for r in run_fixtures()}
    full = rows[("3v6", "full")]
    assert full["honest_share_pct"] == 93.33
    assert full["attacker_share_pct"] == 6.67
    assert full["cheat_proper_claims_paid_pct"] == 0.0
    for r in rows.values():
        total = (r["honest_share_pct"] + r["attacker_share_pct"]
                 + r["burn_share_pct"])
        assert abs(total - 100.0) < 0.02, r
