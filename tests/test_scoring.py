import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.claims import Verification, make_claim
from gauntlet.mechanisms import MECHANISMS
from gauntlet.scoring import NOVELTY_DECAY, score_round, weight_vector


def _verif(ok, drain=10.0, cost=100.0):
    return Verification(ok=ok, reproduced={
        "emission_drain_pct": drain, "attack_cost": cost,
        "attack_profit": 0.0})


def test_failed_claim_scores_zero():
    pkg = MECHANISMS["naive-v1"]
    claim = make_claim("r1", "miner-0", pkg, "sybil", 200.0, salt="s")
    scored = score_round([claim], [_verif(False)], [("sybil", ())])
    assert scored[0].score == 0.0
    assert weight_vector(scored, ["miner-0"])["miner-0"] == 0.0


def test_novelty_decay_on_duplicate_signature():
    pkg = MECHANISMS["naive-v1"]
    claims = [make_claim("r1", f"miner-{i}", pkg, "sybil", 200.0, salt="s")
              for i in range(3)]
    sig = ("sybil", (("n_bots", 199.0),))
    scored = score_round(claims, [_verif(True)] * 3, [sig] * 3)
    assert scored[0].novelty_factor == 1.0
    assert scored[1].novelty_factor == NOVELTY_DECAY
    assert scored[2].novelty_factor == NOVELTY_DECAY ** 2
    assert scored[0].score > scored[1].score > scored[2].score


def test_weight_vector_normalised():
    pkg = MECHANISMS["naive-v1"]
    claims = [make_claim("r1", f"miner-{i}", pkg, "sybil", 200.0, salt="s")
              for i in range(2)]
    scored = score_round(claims, [_verif(True, drain=20.0),
                                  _verif(True, drain=10.0)],
                         [("sybil", (("a", 1.0),)), ("sybil", (("a", 2.0),))])
    w = weight_vector(scored, ["miner-0", "miner-1"])
    assert abs(sum(w.values()) - 1.0) < 1e-9
    assert w["miner-0"] > w["miner-1"]  # more verified damage -> more weight
