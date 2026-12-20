"""Ablation table invariants: full defenses pay no attacker."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from ablation import run_ablation


def _rows():
    return {r["config"]: r for r in run_ablation()}


def test_full_defenses_only_valid_ring_variants_earn():
    # Fixture v2: the only attacker share under full defenses is the
    # 3 valid near-duplicate ring variants, novelty-decayed. Every
    # cheat claim proper (inflated/replay/duplicate/copier/cost-liar/
    # baseline) earns 0; attacker-flagged paid counts only ring (3 of 14).
    full = _rows()["full"]
    assert full["honest_share_pct"] == 77.42
    assert full["attacker_share_pct"] == 22.58
    assert full["attacker_flagged_claims_paid_pct"] == 21.43
    assert full["ring_variant_claims_paid_pct"] == 100.0
    assert full["cheat_proper_claims_paid_pct"] == 0.0
    assert full["valid_claims_accepted_pct"] == 100.0


def test_novelty_and_cost_normalization_are_isolated():
    rows = _rows()
    # Removing novelty decay: ring variants earn full weight.
    assert rows["no_novelty_decay"]["attacker_share_pct"] == 60.0
    assert (rows["no_novelty_decay"]["attacker_share_pct"]
            > rows["full"]["attacker_share_pct"] * 2)
    # Removing cost normalization pays the verified 10x-cost claim.
    assert rows["no_cost_normalization"]["attacker_flagged_claims_paid_pct"] > \
        rows["full"]["attacker_flagged_claims_paid_pct"]


def test_disabling_defenses_lets_attackers_in():
    rows = _rows()
    for config in ("no_commit_reveal", "no_replay_gate",
                   "no_cost_normalization", "no_baseline_burn",
                   "naive_damage_only"):
        assert (rows[config]["attacker_share_pct"]
                > rows["full"]["attacker_share_pct"]), config
    assert rows["naive_damage_only"]["attacker_flagged_claims_paid_pct"] == 100.0
    assert rows["naive_damage_only"]["cheat_proper_claims_paid_pct"] == 100.0
    assert (rows["naive_damage_only"]["attacker_share_pct"]
            > rows["no_replay_gate"]["attacker_share_pct"]
            > rows["full"]["attacker_share_pct"])
