import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.claims import make_claim, verify_claim
from gauntlet.mechanisms import MECHANISMS


def test_honest_claim_verifies_exactly():
    pkg = MECHANISMS["naive-v1"]
    claim = make_claim("r1", "miner-0", pkg, "sybil", 200.0, salt="s1")
    v = verify_claim(pkg, claim, claim.commitment())
    assert v.ok
    assert v.max_rel_error == 0.0  # deterministic harness: exact reproduction


def test_inflated_claim_fails_reproduction():
    pkg = MECHANISMS["naive-v1"]
    claim = make_claim("r1", "miner-0", pkg, "sybil", 200.0, salt="s1")
    claim.claimed["emission_drain_pct"] *= 2.0  # lie about the damage
    # commitment must be recomputed for the tampered claim to even reach
    # the reproduction stage — a cheating miner can do that; it still fails
    v = verify_claim(pkg, claim, claim.commitment())
    assert not v.ok
    assert "does not reproduce" in v.reason


def test_wrong_commitment_fails():
    pkg = MECHANISMS["naive-v1"]
    claim = make_claim("r1", "miner-0", pkg, "sybil", 200.0, salt="s1")
    v = verify_claim(pkg, claim, "0" * 64)
    assert not v.ok
    assert v.reason == "commitment mismatch"


def test_wrong_salt_fails_commitment():
    pkg = MECHANISMS["naive-v1"]
    claim = make_claim("r1", "miner-0", pkg, "sybil", 200.0, salt="s1")
    commitment = claim.commitment()
    claim.salt = "other"
    v = verify_claim(pkg, claim, commitment)
    assert not v.ok
