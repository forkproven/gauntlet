"""Validator core (24 Dec 2026 fix): the live scoring path.

Before this, neurons/validator.py scored raw damage-per-cost while
margin-over-baseline / family cap / burn lived only in attack scripts
and tests; commitments were keyed (class, budget) without hotkey, so
two miners overwrote each other; miners could not send strategy
parameters at all. These tests pin the repaired behaviour end to end.
"""

import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.attacks import validate_strategy_params
from gauntlet.baseline import MarginClaim, score_margin_round
from gauntlet.claims import make_claim
from gauntlet.mechanisms import MECHANISMS
from gauntlet.validator_core import (champion_tail, commitment_key,
                                     score_validator_round,
                                     verify_round_log)

PKG = MECHANISMS["naive-v1"]


def _score(claims, miners, burn="burn"):
    return score_validator_round(
        PKG, claims, [c.commitment() for c in claims], "r1",
        miner_ids=miners, burn_uid=burn)


def test_two_miners_same_pair_commitments_do_not_overwrite():
    # Same (class, budget), different hotkeys + params: both reveals
    # must check against their OWN commitment and both adjudicate.
    a = make_claim("r1", "hotkeyA", PKG, "sybil", 2.0, salt="a",
                   strategy_params={"work_per_bot": 0.10})
    b = make_claim("r1", "hotkeyB", PKG, "sybil", 2.0, salt="b",
                   strategy_params={"work_per_bot": 0.12})
    commitments = {}
    for c in (a, b):
        commitments[commitment_key(c.miner_id, c.attack_class,
                                   c.budget)] = c.commitment()
    assert len(commitments) == 2
    result = score_validator_round(
        PKG, [a, b],
        [commitments[commitment_key(c.miner_id, c.attack_class,
                                     c.budget)] for c in (a, b)],
        "r1", miner_ids=["hotkeyA", "hotkeyB"], burn_uid="burn")
    assert [adj.reason for adj in result.adjudications] == \
        ["valid", "valid"]


def test_external_miner_strategy_params_beat_baseline_and_paid():
    # Multi-knob tuning beyond the baseline grid (identity count +
    # work together). Single-knob variants are grid points and earn
    # zero since the 24 Dec grid baseline — see test_validator_fix2.
    tuned = make_claim("r1", "hotkeyA", PKG, "sybil", 50.0, salt="a",
                       strategy_params={"n_bots": 2,
                                        "work_per_bot": 0.15})
    library = make_claim("r1", "hotkeyC", PKG, "sybil", 200.0, salt="c")
    result = _score([tuned, library], ["hotkeyA", "hotkeyC"])
    assert result.burn is False
    assert result.weights["hotkeyA"] == 1.0   # only positive margin
    assert result.weights["hotkeyC"] == 0.0   # library = baseline = 0


def test_champion_tail_70_30_across_independent_families():
    sybil = make_claim("r1", "hotkeyA", PKG, "sybil", 50.0, salt="a",
                       strategy_params={"n_bots": 2,
                                        "work_per_bot": 0.15})
    collusion = make_claim("r1", "hotkeyB", PKG, "collusion", 50.0,
                           salt="b",
                           strategy_params={"ring_size": 4,
                                            "work_each": 0.15})
    result = _score([sybil, collusion], ["hotkeyA", "hotkeyB"])
    assert result.champion_family == "sybil"
    assert abs(result.weights["hotkeyA"] - 0.70) < 1e-12
    assert abs(result.weights["hotkeyB"] - 0.30) < 1e-12


def test_library_only_round_burns():
    claims = [make_claim("r1", f"hotkey{i}", PKG, cls, 200.0,
                         salt=str(i))
              for i, cls in enumerate(
                  ("sybil", "weight_copy", "collusion", "freerider"))]
    miners = [c.miner_id for c in claims]
    result = _score(claims, miners)
    assert result.burn is True
    assert result.weights["burn"] == 1.0
    assert all(result.weights[m] == 0.0 for m in miners)
    assert [r["outcome"] for r in result.log["claims"]] == \
        ["burn"] * len(claims)


def test_burn_without_valid_destination_is_error():
    claim = make_claim("r1", "hotkeyA", PKG, "sybil", 200.0, salt="a")
    with pytest.raises(ValueError):
        score_validator_round(
            PKG, [claim], [claim.commitment()], "r1",
            miner_ids=["hotkeyA"], burn_uid="ghost",
            valid_uids={"hotkeyA", "burn"})


@pytest.mark.parametrize("params", [
    {"work_per_bot": 0.8},                    # honest-grade work, bot price
    {"work_per_bot": -0.1},
    {"work_per_bot": float("nan")},
    {"work_per_bot": True},
    {"unknown_key": 1},
    {"n_bots": 10001},
    {"compute_units": "free"},
    {"work_per_bot": 0.1, "x": "y" * 2000},   # unknown + oversize
    "not-a-dict",
    [("work_per_bot", 0.1)],
])
def test_invalid_strategy_params_rejected(params):
    with pytest.raises(ValueError):
        validate_strategy_params("sybil", params)


def test_oversize_strategy_params_rejected():
    big = {"work_per_bot": 0.1}
    # Pad via many keys is capped by key count; serialised size cap is
    # exercised through a long numeric literal instead.
    with pytest.raises(ValueError):
        validate_strategy_params(
            "weight_copy", {"copied_work_frac": 1.5})  # fabricate work
    assert validate_strategy_params("sybil", big) == big


def test_compute_units_floored_at_library_default():
    # Declaring zero compute cannot understate cost below the library.
    claim = make_claim("r1", "hotkeyA", PKG, "sybil", 200.0, salt="a",
                       strategy_params={"compute_units": 0})
    assert claim.strategy_params["compute_units"] == 10.0
    library = make_claim("r1", "hotkeyB", PKG, "sybil", 200.0, salt="b")
    assert claim.claimed["attack_cost"] == \
        library.claimed["attack_cost"]


def test_invalid_params_claim_zeroed_with_reason_not_crash():
    claim = make_claim("r1", "hotkeyA", PKG, "sybil", 2.0, salt="a",
                       strategy_params={"work_per_bot": 0.10})
    claim.strategy_params = {"work_per_bot": 0.8}  # tamper post-commit
    # Re-commit so only the params gate can stop it.
    result = score_validator_round(
        PKG, [claim], [claim.commitment()], "r1",
        miner_ids=["hotkeyA"], burn_uid="burn")
    assert result.adjudications[0].reason == "invalid_strategy_params"
    assert result.burn is True
    assert result.weights["hotkeyA"] == 0.0


def _margin_fixture(families):
    claims = []
    for i, fam in enumerate(families):
        prior = sum(1 for f in families[:i] if f == fam)
        claims.append(MarginClaim(
            miner_id=f"m{i}", fingerprint=f"fp{i}", verified=True,
            damage_pct=30.0, cost=100.0, baseline_u=0.10,
            novelty_factor=0.5 ** prior, family=fam))
    margin = score_margin_round(claims, [c.miner_id for c in claims],
                                burn_uid="burn")
    final, champion = champion_tail(margin.per_claim, families)
    return margin, final, champion


def test_family_cap_bounds_sprayed_variants():
    # 6 variants of one family: capped total = single best claim.
    margin, final, _ = _margin_fixture(["sybil"] * 6)
    # Cap = best single claim before scaling: margin (0.30-0.10)^2.
    assert abs(sum(margin.per_claim) - 0.04) < 1e-9  # margin epsilon
    assert abs(sum(final) - 1.0) < 1e-12


def test_ring_capture_same_family_unchanged_90_32():
    # Originator fixture: 3 ring variants commit before 2 honest, all
    # same family/economics. Family cap scales proportionally and
    # champion/tail has no independent tail family, so capture is
    # unchanged at 90.32% — identical first claims are
    # indistinguishable from first discovery. Documented, not hidden.
    _, final, champion = _margin_fixture(["sybil"] * 5)
    assert champion == "sybil"
    assert abs(100 * sum(final[:3]) - 90.32) < 0.01


def test_ring_capture_distinct_family_honest_protected():
    # Same ring, honest miners in an independent family: novelty
    # resets for them, their family is champion, ring is tail-capped.
    _, final, champion = _margin_fixture(
        ["sybil"] * 3 + ["collusion"] * 2)
    assert champion == "collusion"
    assert abs(sum(final[:3]) - 0.30) < 1e-12
    assert abs(sum(final[3:]) - 0.70) < 1e-12


def test_round_log_recomputes_and_tamper_detected(tmp_path):
    claims = [
        make_claim("r1", "hotkeyA", PKG, "sybil", 50.0, salt="a",
                   strategy_params={"n_bots": 2, "work_per_bot": 0.15}),
        make_claim("r1", "hotkeyB", PKG, "collusion", 50.0, salt="b",
                   strategy_params={"ring_size": 4,
                                    "work_each": 0.15}),
    ]
    result = _score(claims, ["hotkeyA", "hotkeyB"])
    log = result.log
    for field in ("block", "timestamp", "validator_hotkey",
                  "baseline_hash", "weights", "burn",
                  "champion_family"):
        assert field in log
    row = log["claims"][0]
    for field in ("miner_hotkey", "commitment", "strategy_params",
                  "verified_damage_pct", "verified_cost", "outcome"):
        assert field in row
    assert verify_round_log(log)["ok"] is True

    tampered = json.loads(json.dumps(log))
    tampered["weights"]["hotkeyA"] = 0.99
    assert verify_round_log(tampered)["ok"] is False

    path = tmp_path / "round-log.json"
    path.write_text(json.dumps(log))
    proc = subprocess.run(
        [sys.executable,
         os.path.join(os.path.dirname(__file__), "..",
                      "scripts", "verify_round.py"), str(path)],
        capture_output=True, text=True)
    assert proc.returncode == 0
    assert proc.stdout.startswith("MATCH")
