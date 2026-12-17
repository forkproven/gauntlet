"""Ablation table invariants: full defenses pay no attacker."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from ablation import run_ablation


def _rows():
    return {r["config"]: r for r in run_ablation()}


def test_full_defenses_honest_share_100_attacker_0():
    full = _rows()["full"]
    assert full["honest_share_pct"] == 100.0
    assert full["attacker_share_pct"] == 0.0
    assert full["cheat_claims_paid_pct"] == 0.0
    assert full["valid_claims_accepted_pct"] == 100.0


def test_disabling_defenses_lets_attackers_in():
    rows = _rows()
    for config in ("no_commit_reveal", "no_replay_gate",
                   "no_cost_normalization", "no_baseline_burn",
                   "naive_damage_only"):
        assert rows[config]["attacker_share_pct"] > 0, config
    assert rows["naive_damage_only"]["cheat_claims_paid_pct"] == 100.0
    assert (rows["naive_damage_only"]["attacker_share_pct"]
            > rows["no_replay_gate"]["attacker_share_pct"]
            > rows["full"]["attacker_share_pct"])
