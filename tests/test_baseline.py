"""Baseline / margin / burn / dedupe transitions (dual consult 17 Dec).

Every transition the consultants named, as an executable test:
equal baseline = 0, worse = 0, above epsilon positive, all fail =
burn, one positive only paid, identical only dedupe winner paid,
false damage/cost = 0, commit != reveal rejected, two validators
identical verdict, invalid burn destination is not success.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.adjudication import adjudicate_round
from gauntlet.baseline import (MarginClaim, baseline_hash,
                               baseline_utility, compute_baseline, margin,
                               margin_score, score_margin_round)
from gauntlet.claims import make_claim
from gauntlet.mechanisms import MECHANISMS

BASE_U = 0.10  # damage 10 at cost 100


def _claim(miner, fingerprint, damage, cost=100.0, verified=True,
           baseline_u=BASE_U, novelty=1.0, reason="valid"):
    return MarginClaim(miner_id=miner, fingerprint=fingerprint,
                       verified=verified, damage_pct=damage, cost=cost,
                       baseline_u=baseline_u, novelty_factor=novelty,
                       reason=reason)


def test_equal_to_baseline_scores_zero():
    assert margin(10.0, 100.0, BASE_U) == 0.0
    assert margin_score(10.0, 100.0, BASE_U) == 0.0


def test_worse_than_baseline_scores_zero():
    assert margin(5.0, 100.0, BASE_U) == 0.0
    assert margin_score(0.0, 100.0, BASE_U) == 0.0


def test_within_epsilon_scores_zero():
    # U = baseline + epsilon/2 must not be paid.
    damage = (BASE_U + 5e-10) * 100.0
    assert margin(damage, 100.0, BASE_U) == 0.0


def test_above_epsilon_scores_positive():
    assert margin(20.0, 100.0, BASE_U) > 0
    assert margin_score(20.0, 100.0, BASE_U) > 0
    # Quadratic: double the margin, quadruple the score.
    s1 = margin_score(20.0, 100.0, BASE_U)
    s2 = margin_score(30.0, 100.0, BASE_U)
    assert abs(s2 / s1 - 4.0) < 1e-6


def test_novel_class_must_beat_best_public_baseline():
    # Fixed 20 Dec 2026: novel class previously got baseline_u = 0, so
    # a trivial invented-class claim (damage 2, cost 5) took 68.81% of
    # emission vs 2 honest miners. Now it must beat the maximum
    # baseline utility in the table; genuinely stronger novel damage
    # is still paid.
    pkg = MECHANISMS["naive-v1"]
    table = compute_baseline(pkg)
    floor = baseline_utility(table, "brand_new_class", 200.0)
    assert floor == max(e.utility for e in table.values())
    assert floor > 0
    assert margin_score(2.0, 5.0, floor) == 0.0      # trivial: zero
    assert margin_score(90.0, 10.0, floor) > 0       # strong: paid


def test_nonstandard_budget_keeps_class_baseline():
    # Budget arbitrage: known class at budget 201 previously missed
    # its baseline entry and scored against 0.
    pkg = MECHANISMS["naive-v1"]
    table = compute_baseline(pkg)
    u = baseline_utility(table, "sybil", 201.0)
    assert u == max(e.utility for (cls, _), e in table.items()
                    if cls == "sybil")
    assert u > 0


def test_all_fail_burns_whole_round():
    claims = [_claim("miner-0", "fp-a", 10.0),   # equal to baseline
              _claim("miner-1", "fp-b", 5.0)]    # worse
    result = score_margin_round(claims, ["miner-0", "miner-1"],
                                burn_uid="burn",
                                valid_uids={"miner-0", "miner-1", "burn"})
    assert result.burn is True
    assert result.weights["burn"] == 1.0
    assert result.weights["miner-0"] == 0.0
    assert result.weights["miner-1"] == 0.0
    assert abs(sum(result.weights.values()) - 1.0) < 1e-12


def test_one_positive_only_that_miner_paid():
    claims = [_claim("miner-0", "fp-a", 10.0),
              _claim("miner-1", "fp-b", 40.0),
              _claim("miner-2", "fp-c", 5.0)]
    result = score_margin_round(
        claims, ["miner-0", "miner-1", "miner-2"], burn_uid="burn",
        valid_uids={"miner-0", "miner-1", "miner-2", "burn"})
    assert result.burn is False
    assert result.weights["miner-1"] == 1.0
    assert result.weights["miner-0"] == 0.0
    assert result.weights["miner-2"] == 0.0
    assert "burn" not in result.weights


def test_identical_claims_only_first_in_scoring_order_paid():
    # Scoring order is set by validator_core (nonce tie-break for
    # identical fingerprints); margin layer pays the first verified
    # identical claim in that order and zeroes the rest.
    claims = [_claim("miner-0", "fp-same", 40.0),
              _claim("miner-1", "fp-same", 40.0),
              _claim("miner-2", "fp-same", 40.0)]
    result = score_margin_round(
        claims, ["miner-0", "miner-1", "miner-2"], burn_uid="burn",
        valid_uids={"miner-0", "miner-1", "miner-2", "burn"})
    assert result.per_claim[0] > 0
    assert result.per_claim[1] == 0.0
    assert result.per_claim[2] == 0.0
    assert result.weights["miner-0"] == 1.0


def test_false_damage_and_false_cost_score_zero():
    # Unverified claims never score, whatever damage/cost they claim:
    # inflated damage and understated cost both arrive unverified from
    # adjudication (inflated_claim / cost_inflation).
    claims = [_claim("miner-0", "fp-inflated", 90.0, verified=False,
                     reason="inflated_claim"),
              _claim("miner-1", "fp-cheap", 40.0, cost=1.0,
                     verified=False, reason="cost_inflation")]
    result = score_margin_round(claims, ["miner-0", "miner-1"],
                                burn_uid="burn",
                                valid_uids={"miner-0", "miner-1", "burn"})
    assert result.per_claim == [0.0, 0.0]
    assert result.burn is True
    assert result.weights["burn"] == 1.0


def test_commit_mismatch_rejected_end_to_end():
    pkg = MECHANISMS["naive-v1"]
    claim = make_claim("r1", "miner-0", pkg, "sybil", 200.0, salt="s1")
    # Reveal does not match the published commitment.
    adjudications = adjudicate_round(pkg, [claim], ["0" * 64], "r1")
    assert adjudications[0].ok is False
    assert adjudications[0].reason == "commitment_mismatch"
    margin_claim = _claim("miner-0", adjudications[0].fingerprint,
                          damage=90.0, verified=adjudications[0].ok,
                          reason=adjudications[0].reason)
    result = score_margin_round([margin_claim], ["miner-0"],
                                burn_uid="burn",
                                valid_uids={"miner-0", "burn"})
    assert result.per_claim == [0.0]
    assert result.burn is True


def test_two_validators_identical_verdict():
    pkg = MECHANISMS["stake-mid-v1"]
    table_a = compute_baseline(pkg)
    table_b = compute_baseline(pkg)
    assert baseline_hash(table_a) == baseline_hash(table_b)
    claims = [_claim("miner-0", "fp-a", 40.0),
              _claim("miner-1", "fp-a", 40.0),
              _claim("miner-2", "fp-b", 5.0)]
    miners = ["miner-0", "miner-1", "miner-2"]
    valid = set(miners) | {"burn"}
    r_a = score_margin_round(list(claims), miners, "burn", valid)
    r_b = score_margin_round(list(claims), miners, "burn", valid)
    assert r_a.per_claim == r_b.per_claim
    assert r_a.weights == r_b.weights
    assert r_a.burn == r_b.burn


def test_invalid_burn_destination_is_not_success():
    claims = [_claim("miner-0", "fp-a", 5.0)]  # all fail -> burn needed
    with pytest.raises(ValueError):
        score_margin_round(claims, ["miner-0"], burn_uid="ghost-uid",
                           valid_uids={"miner-0", "burn"})
    with pytest.raises(ValueError):
        score_margin_round(claims, ["miner-0"], burn_uid="",
                           valid_uids={"miner-0", "burn"})


def test_baseline_table_covers_standard_grid():
    pkg = MECHANISMS["hardened-v1"]
    table = compute_baseline(pkg)
    assert len(table) == 32  # 4 classes x 8 best-of-grid budgets
    for entry in table.values():
        assert entry.mechanism == "hardened-v1"
        assert entry.utility >= 0.0
    # A miner running exactly the baseline library earns exactly zero.
    entry = table[("sybil", 200.0)]
    assert margin_score(entry.damage_pct, entry.cost,
                        entry.utility) == 0.0
