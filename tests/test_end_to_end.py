"""End-to-end: the headline claims of the project, as tests.

1. A naive mechanism is drained, profitably, by a Sybil attack.
2. Against the hardened mechanism the same attacks are uneconomic or
   near-zero — attack cost exceeds attack profit at equal budgets.
3. A full local round verifies every honest claim and grades the naive
   mechanism strictly worse than the hardened one.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.claims import execute_claim
from gauntlet.grading import STANDARD_BUDGETS
from gauntlet.mechanisms import MECHANISMS
from gauntlet.round import run_local_round


def test_naive_sybil_drains_profitably():
    pkg = MECHANISMS["naive-v1"]
    metrics, _ = execute_claim(pkg, "sybil", 200.0)
    assert metrics["emission_drain_pct"] > 20.0
    assert metrics["attack_profit"] > 0.0


def test_hardened_attacks_uneconomic_or_negligible():
    pkg = MECHANISMS["hardened-v1"]
    for attack_class in ("sybil", "freerider", "collusion"):
        for budget in STANDARD_BUDGETS:
            metrics, _ = execute_claim(pkg, attack_class, budget)
            assert metrics["attack_profit"] < 0.0, (attack_class, budget)
            assert metrics["emission_drain_pct"] < 2.0, (attack_class, budget)


def test_full_round_verifies_and_grades():
    grades = {}
    for name, pkg in MECHANISMS.items():
        result = run_local_round(pkg, round_id=f"t-{name}",
                                 miner_ids=[f"miner-{i}" for i in range(4)])
        assert all(v.ok for v in result.verifications)
        assert abs(sum(result.weights.values()) - 1.0) < 1e-9
        grades[name] = result.grade["overall_grade"]
    order = {"A": 0, "B": 1, "C": 2, "D": 3, "F": 4}
    assert order[grades["naive-v1"]] > order[grades["hardened-v1"]]
    assert grades["naive-v1"] in ("D", "F")
    assert grades["hardened-v1"] in ("A", "B", "C")
