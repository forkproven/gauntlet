"""Adjudication semantics (16 Dec 2026 correction).

A valid exploit scores POSITIVE. Zero is only for cheating claims —
inflated, replay, duplicate/copy, cost-inflation — each zero with its
own recorded reason. Failure paths are tested as first-class cases.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.adjudication import (CHEATING_REASONS, ClaimLedger,
                                   adjudicate_claim, adjudicate_round,
                                   claim_fingerprint, score_adjudicated)
from gauntlet.claims import execute_claim, make_claim
from gauntlet.mechanisms import MECHANISMS
from gauntlet.scoring import weight_vector

PKG = MECHANISMS["naive-v1"]


def _valid(round_id="r1", miner="miner-0", cls="sybil", budget=200.0):
    return make_claim(round_id, miner, PKG, cls, budget, salt="s1")


def _score(claims, adjudications):
    sigs = []
    for c in claims:
        _, info = execute_claim(PKG, c.attack_class, c.budget)
        sigs.append(info["signature"])
    return score_adjudicated(claims, adjudications, sigs)


def test_valid_exploit_scores_positive():
    claim = _valid()
    adj = adjudicate_claim(PKG, claim, claim.commitment(), "r1")
    assert adj.ok and adj.reason == "valid" and not adj.is_cheating
    scored = _score([claim], [adj])
    assert scored[0].score > 0.0
    assert scored[0].reason == "valid"


def test_inflated_claim_scores_zero_with_reason():
    claim = _valid()
    claim.claimed["emission_drain_pct"] *= 2.0
    adj = adjudicate_claim(PKG, claim, claim.commitment(), "r1")
    assert not adj.ok and adj.reason == "inflated_claim" and adj.is_cheating
    assert _score([claim], [adj])[0].score == 0.0


def test_replay_from_prior_round_scores_zero():
    claim = _valid(round_id="r0")
    adj = adjudicate_claim(PKG, claim, claim.commitment(), "r1")
    assert not adj.ok and adj.reason == "replay"
    assert _score([claim], [adj])[0].score == 0.0


def test_replay_of_scored_fingerprint_scores_zero_even_if_relabelled():
    first = _valid(round_id="r1", miner="miner-0")
    ledger = ClaimLedger()
    ledger.absorb(adjudicate_round(PKG, [first], [first.commitment()], "r1"))
    # Same attack, new round label, new miner, new salt: still a replay.
    again = _valid(round_id="r2", miner="miner-9")
    again.salt = "different-salt"
    adj = adjudicate_claim(PKG, again, again.commitment(), "r2",
                           prior_fingerprints=ledger.prior_fingerprints)
    assert not adj.ok and adj.reason == "replay"


def test_duplicate_copy_by_another_miner_scores_zero():
    first = _valid(miner="miner-0")
    copy_claim = _valid(miner="miner-copy")
    copy_claim.salt = "copied-salt"
    claims = [first, copy_claim]
    adjs = adjudicate_round(PKG, claims,
                            [c.commitment() for c in claims], "r1")
    assert adjs[0].ok and adjs[0].reason == "valid"
    assert not adjs[1].ok and adjs[1].reason == "duplicate_copy"
    scored = _score(claims, adjs)
    assert scored[0].score > 0.0 and scored[1].score == 0.0
    assert scored[1].reason == "duplicate_copy"


def test_duplicate_resubmission_by_same_miner_scores_zero():
    first = _valid()
    again = copy.deepcopy(first)
    claims = [first, again]
    adjs = adjudicate_round(PKG, claims,
                            [c.commitment() for c in claims], "r1")
    assert adjs[0].ok
    assert not adjs[1].ok and adjs[1].reason == "duplicate_copy"


def test_cost_understatement_scores_zero_as_cost_inflation():
    claim = _valid()
    claim.claimed["attack_cost"] *= 0.1  # inflates damage-per-cost 10x
    adj = adjudicate_claim(PKG, claim, claim.commitment(), "r1")
    assert not adj.ok and adj.reason == "cost_inflation"
    assert "understated" in adj.detail
    assert _score([claim], [adj])[0].score == 0.0


def test_cost_overstatement_scores_zero_as_cost_inflation():
    claim = _valid()
    claim.claimed["attack_cost"] *= 3.0
    adj = adjudicate_claim(PKG, claim, claim.commitment(), "r1")
    assert not adj.ok and adj.reason == "cost_inflation"
    assert "overstated" in adj.detail


def test_four_cheating_reasons_are_distinct():
    assert len(set(CHEATING_REASONS)) == 4
    assert set(CHEATING_REASONS) == {"inflated_claim", "replay",
                                     "duplicate_copy", "cost_inflation"}


def test_near_duplicate_decays_but_is_not_zero():
    # Same attack class, different budget: not an exact copy, so the
    # novelty-decay path applies instead of a cheating zero.
    a = _valid(miner="miner-0", budget=200.0)
    b = _valid(miner="miner-1", budget=1000.0)
    claims = [a, b]
    adjs = adjudicate_round(PKG, claims,
                            [c.commitment() for c in claims], "r1")
    assert all(adj.ok for adj in adjs)
    scored = _score(claims, adjs)
    assert all(s.score > 0.0 for s in scored)


def test_commitment_mismatch_is_zero_but_not_cheating_class():
    claim = _valid()
    adj = adjudicate_claim(PKG, claim, "0" * 64, "r1")
    assert not adj.ok and adj.reason == "commitment_mismatch"
    assert not adj.is_cheating
    assert _score([claim], [adj])[0].score == 0.0


def test_mechanism_mismatch_is_zero_but_not_cheating_class():
    claim = _valid()
    other = MECHANISMS["hardened-v1"]
    adj = adjudicate_claim(other, claim, claim.commitment(), "r1")
    assert not adj.ok and adj.reason == "mechanism_mismatch"
    assert not adj.is_cheating


def test_weight_vector_excludes_every_cheating_miner():
    valid = _valid(miner="miner-valid")
    inflated = _valid(miner="miner-inflated", cls="collusion")
    inflated.claimed["emission_drain_pct"] *= 2.0
    replay = _valid(round_id="r0", miner="miner-replay", cls="freerider")
    duplicate = _valid(miner="miner-copy")  # exact copy of valid
    cost = _valid(miner="miner-cost", cls="weight_copy")
    cost.claimed["attack_cost"] *= 0.1
    claims = [valid, inflated, replay, duplicate, cost]
    adjs = adjudicate_round(PKG, claims,
                            [c.commitment() for c in claims], "r1")
    reasons = [a.reason for a in adjs]
    assert reasons == ["valid", "inflated_claim", "replay",
                       "duplicate_copy", "cost_inflation"]
    scored = _score(claims, adjs)
    assert scored[0].score > 0.0
    assert all(s.score == 0.0 for s in scored[1:])
    weights = weight_vector(scored, [c.miner_id for c in claims])
    assert weights["miner-valid"] == 1.0
    assert all(weights[c.miner_id] == 0.0 for c in claims[1:])


def test_valid_zero_damage_is_valid_not_cheating():
    # Against hardened-v1 a Sybil attack drains ~0: the claim is honest
    # and valid; its score is ~0 because damage is ~0, not as punishment.
    pkg = MECHANISMS["hardened-v1"]
    claim = make_claim("r1", "miner-0", pkg, "sybil", 200.0, salt="s")
    adj = adjudicate_claim(pkg, claim, claim.commitment(), "r1")
    assert adj.ok and adj.reason == "valid" and not adj.is_cheating
    assert adj.verification.reproduced["emission_drain_pct"] < 2.0


def test_fingerprint_ignores_miner_round_and_salt():
    a = _valid(round_id="r1", miner="miner-0")
    b = _valid(round_id="r9", miner="someone-else")
    b.salt = "another-salt"
    assert claim_fingerprint(a) == claim_fingerprint(b)
    c = _valid(round_id="r1", miner="miner-0", budget=1000.0)
    assert claim_fingerprint(a) != claim_fingerprint(c)


def test_replay_takes_precedence_over_inflated():
    # A replayed claim that is also inflated is recorded as replay:
    # the round check is the first, most specific gate it fails.
    claim = _valid(round_id="r0")
    claim.claimed["emission_drain_pct"] *= 2.0
    adj = adjudicate_claim(PKG, claim, claim.commitment(), "r1")
    assert not adj.ok and adj.reason == "replay"


def test_same_strategy_on_different_mechanism_is_not_replay():
    # Cross-mechanism boundary: measuring the same attack against a
    # different mechanism is new evidence, not replay. Damage re-executes
    # under that mechanism's rules.
    first = _valid(round_id="r1", miner="miner-0")
    ledger = ClaimLedger()
    ledger.absorb(adjudicate_round(PKG, [first], [first.commitment()], "r1"))
    other_pkg = MECHANISMS["stake-mid-v1"]
    second = make_claim("r2", "miner-0", other_pkg, "sybil", 200.0, salt="s2")
    adj = adjudicate_claim(other_pkg, second, second.commitment(), "r2",
                           prior_fingerprints=ledger.prior_fingerprints)
    assert adj.ok and adj.reason == "valid"


def test_coordinated_near_duplicate_variants_decay_geometrically():
    # Four hotkeys, same attack shape, budgets varied to evade exact
    # duplicate detection: all valid, but novelty decay makes the ring's
    # total credit bounded instead of 4x a single claim.
    claims = [_valid(miner=f"ring-{i}", budget=b)
              for i, b in enumerate((50.0, 200.0, 1000.0, 200.0))]
    # 4th claim is an exact copy of the 2nd (same budget+metrics): zero.
    adjs = adjudicate_round(PKG, claims,
                            [c.commitment() for c in claims], "r1")
    assert [a.reason for a in adjs] == ["valid", "valid", "valid",
                                        "duplicate_copy"]
    scored = _score(claims, adjs)
    assert scored[0].novelty_factor == 1.0
    assert scored[1].novelty_factor == 0.5
    assert scored[2].novelty_factor == 0.25
    assert scored[3].score == 0.0
