"""Validator fix round 3 regressions (24 Dec 2026, Claude round-2 PoC).

Reproduced against b2bd1d4 before the fix, exact numbers:
C. Other-hotkey copy with claimed jittered x(1+1e-9), claimed={},
   or one metric NaN: all valid, weight 1.0. work_per_bot
   0.15 -> 0.1499 copy: valid 1.0 (near-copy boundary, disclosed).
   Same-round empty-claimed copier committing later: 0.3333.
D. Identical claims in one batch: first in axon/UID order always
   won (uid1 first -> uid1 1.0; uid9 first -> uid9 1.0).
E. NaN tamper of weights / verified_damage_pct / final_score:
   verify_round_log ok=True.
F. claimed={"emission_drain_pct": "x"} ValueError crash,
   claimed=[1] AttributeError crash, budget="x" ValueError crash
   (commitment_key and scoring).
G. Replay ledger memory-only: restart erased ownership.

Fixes pinned here: required finite claimed keys; fingerprint from
executed params without budget/claimed; nonce hash tie-break for
identical claims (core + neuron batch path); non-finite rejection
in log verify; structural claim validation so malformed claims
zero with a recorded reason and never crash/skip the round;
atomic persistent ledger; p0 live-transaction opt-in gate.
"""

import copy
import importlib.util
import json
import math
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.adjudication import ClaimLedger, claim_fingerprint
from gauntlet.claims import Claim, make_claim
from gauntlet.mechanisms import MECHANISMS
from gauntlet.validator_core import (commitment_key,
                                     score_validator_round, tie_break_key,
                                     verify_round_log)

NAIVE = MECHANISMS["naive-v1"]
COMBO = {"n_bots": 2, "work_per_bot": 0.15}
NONCE = "fix3-test-nonce"


def _score(claims, miners, ledger=None, round_id="r1", order=None,
           nonce=NONCE):
    return score_validator_round(
        NAIVE, claims, [c.commitment() for c in claims], round_id,
        miner_ids=miners, burn_uid="burn", ledger=ledger,
        commit_order=order, round_nonce=nonce)


def _owned_ledger():
    ledger = ClaimLedger()
    owner = make_claim("r1", "hotkeyA", NAIVE, "sybil", 50.0, salt="a",
                       strategy_params=COMBO)
    result = _score([owner], ["hotkeyA"], ledger=ledger)
    assert result.weights["hotkeyA"] == 1.0
    ledger.absorb(result.adjudications, only_paid=True)
    assert list(ledger.owners.values()) == ["hotkeyA"]
    return ledger


def _copy_claim(round_id="r2", miner="hotkeyB", budget=50.0,
                params=None):
    return make_claim(round_id, miner, NAIVE, "sybil", budget,
                      salt="b", strategy_params=params or COMBO)


# --- C: copy evasion via claimed numbers -----------------------------

@pytest.mark.parametrize("mutate,reason", [
    (lambda c: c.claimed.update(
        {k: v * (1 + 1e-9) for k, v in c.claimed.items()}), "replay"),
    (lambda c: setattr(c, "claimed", {}), "invalid_claim"),
    (lambda c: c.claimed.update(
        {"emission_drain_pct": float("nan")}), "invalid_claim"),
    (lambda c: c.claimed.update(
        {"attack_cost": float("inf")}), "invalid_claim"),
    (lambda c: c.claimed.pop("honest_loss_pct"), "invalid_claim"),
    (lambda c: c.claimed.update({"note": "original"}),
     "invalid_claim"),
])
def test_c_other_hotkey_copy_claimed_tamper_zero(mutate, reason):
    ledger = _owned_ledger()
    cp = _copy_claim()
    mutate(cp)
    result = _score([cp], ["hotkeyB"],
                    ledger=ClaimLedger.from_dict(ledger.to_dict()),
                    round_id="r2")
    assert result.adjudications[0].reason == reason
    assert result.weights["hotkeyB"] == 0.0
    assert result.burn is True
    assert verify_round_log(copy.deepcopy(result.log))["ok"] is True


def test_c_copy_at_different_budget_same_executed_params_replay():
    # Budget excluded from fingerprint: same executed plan
    # (n_bots=2, work=0.15, compute floored) at budget 200 is the
    # same discovery, owned by hotkeyA.
    ledger = _owned_ledger()
    cp = _copy_claim(budget=200.0)
    assert cp.strategy_params["n_bots"] == 2
    result = _score([cp], ["hotkeyB"],
                    ledger=ClaimLedger.from_dict(ledger.to_dict()),
                    round_id="r2")
    assert result.adjudications[0].reason == "replay"
    assert result.weights["hotkeyB"] == 0.0


def test_c_fingerprint_excludes_budget_and_claimed():
    a = _copy_claim(round_id="r1", miner="hotkeyA")
    b = _copy_claim(round_id="r9", miner="hotkeyB", budget=1000.0)
    b.claimed = {k: v * (1 + 1e-9) for k, v in b.claimed.items()}
    assert claim_fingerprint(a, pkg=NAIVE) == \
        claim_fingerprint(b, pkg=NAIVE)


def test_c_near_copy_different_executed_params_paid_disclosed():
    # SUPERSEDED by fix round 6: this boundary (work 0.1499 paid
    # as disclosed tuning) was the near-copy jitter hole consult
    # Claude quantified. A different hotkey whose measured U does
    # not beat the best paid U by >=1% now zeroes as
    # near_copy_below_record; >=1% measured improvement still
    # pays (tests/test_validator_fix6.py).
    ledger = _owned_ledger()
    cp = _copy_claim(params={"n_bots": 2, "work_per_bot": 0.1499})
    result = _score([cp], ["hotkeyB"],
                    ledger=ClaimLedger.from_dict(ledger.to_dict()),
                    round_id="r2")
    assert result.adjudications[0].reason == \
        "near_copy_below_record"
    assert result.weights["hotkeyB"] == 0.0


def test_c_same_miner_paid_rounds_1_2_3():
    ledger = ClaimLedger()
    for i in (1, 2, 3):
        claim = make_claim(f"r{i}", "hotkeyA", NAIVE, "sybil", 50.0,
                           salt=f"s{i}", strategy_params=COMBO)
        result = _score([claim], ["hotkeyA"], ledger=ledger,
                        round_id=f"r{i}")
        assert result.adjudications[0].reason == "valid"
        assert result.weights["hotkeyA"] == 1.0
        assert verify_round_log(
            copy.deepcopy(result.log))["ok"] is True
        ledger.absorb(result.adjudications, only_paid=True)


@pytest.mark.parametrize("mutate,reason", [
    (lambda c: setattr(c, "claimed", {}), "invalid_claim"),
    (lambda c: c.claimed.update(
        {"distortion_tv": float("nan")}), "invalid_claim"),
])
def test_c_same_round_copier_takes_nothing(mutate, reason):
    # Before fix: empty-claimed copier took 0.3333 of the round.
    originator = make_claim("r1", "hotkeyA", NAIVE, "sybil", 50.0,
                            salt="a", strategy_params=COMBO)
    copier = _copy_claim(round_id="r1")
    mutate(copier)
    result = _score([originator, copier], ["hotkeyA", "hotkeyB"],
                    order=[{"sequence": 0}, {"sequence": 1}])
    by_miner = {c.miner_id: (a.reason, f) for c, a, f in zip(
        result.claims, result.adjudications, result.per_claim_final)}
    assert by_miner["hotkeyA"] == ("valid", 1.0)
    assert by_miner["hotkeyB"] == (reason, 0.0)
    assert result.weights == {"hotkeyA": 1.0, "hotkeyB": 0.0}


def test_c_same_round_jitter_copy_exactly_one_paid_by_tie_break():
    # Jittered claimed = identical executed fingerprint: exactly one
    # of the pair is paid (nonce tie-break winner), the other is
    # duplicate_copy zero — never both, never 2/3-1/3.
    originator = make_claim("r1", "hotkeyA", NAIVE, "sybil", 50.0,
                            salt="a", strategy_params=COMBO)
    copier = _copy_claim(round_id="r1")
    copier.claimed = {k: v * (1 + 1e-9)
                      for k, v in copier.claimed.items()}
    result = _score([originator, copier], ["hotkeyA", "hotkeyB"],
                    order=[{"sequence": 0}, {"sequence": 1}])
    winner = min(("hotkeyA", "hotkeyB"),
                 key=lambda h: tie_break_key(NONCE, h))
    loser = "hotkeyB" if winner == "hotkeyA" else "hotkeyA"
    assert result.weights[winner] == 1.0
    assert result.weights[loser] == 0.0
    reasons = {c.miner_id: a.reason for c, a in zip(
        result.claims, result.adjudications)}
    assert reasons[winner] == "valid"
    assert reasons[loser] == "duplicate_copy"


# --- D: identical-claim winner independent of UID/batch order --------

def _identical_pair():
    return [
        make_claim("r1", "uid1", NAIVE, "sybil", 50.0, salt="one",
                   strategy_params=COMBO),
        make_claim("r1", "uid9", NAIVE, "sybil", 50.0, salt="nine",
                   strategy_params=COMBO),
    ]


def test_d_winner_same_both_orders_and_owns_ledger():
    winner = min(("uid1", "uid9"),
                 key=lambda h: tie_break_key(NONCE, h))
    loser = "uid9" if winner == "uid1" else "uid1"
    for claims in (_identical_pair(), _identical_pair()[::-1]):
        ledger = ClaimLedger()
        order = [{"sequence": i} for i in range(len(claims))]
        result = _score(claims, ["uid1", "uid9"], ledger=ledger,
                        order=order)
        assert result.weights[winner] == 1.0
        assert result.weights[loser] == 0.0
        reasons = {c.miner_id: a.reason for c, a in zip(
            result.claims, result.adjudications)}
        assert reasons[winner] == "valid"
        assert reasons[loser] == "duplicate_copy"
        ledger.absorb(result.adjudications, only_paid=True)
        assert list(ledger.owners.values()) == [winner]
        assert result.log["round_nonce"] == NONCE
        assert verify_round_log(
            copy.deepcopy(result.log))["ok"] is True


def test_d_champion_tail_family_cap_consistent_with_tie_break():
    # Identical sybil pair + independent collusion family:
    # tie-break winner takes champion 0.70, collusion tail 0.30,
    # duplicate 0 — in both input orders.
    winner = min(("uid1", "uid9"),
                 key=lambda h: tie_break_key(NONCE, h))
    loser = "uid9" if winner == "uid1" else "uid1"
    for pair in (_identical_pair(), _identical_pair()[::-1]):
        collusion = make_claim(
            "r1", "hotkeyC", NAIVE, "collusion", 50.0, salt="c",
            strategy_params={"ring_size": 4, "work_each": 0.15})
        claims = pair + [collusion]
        result = _score(claims, ["uid1", "uid9", "hotkeyC"],
                        order=[{"sequence": i}
                               for i in range(len(claims))])
        assert result.champion_family == "sybil"
        assert abs(result.weights[winner] - 0.70) < 1e-12
        assert abs(result.weights["hotkeyC"] - 0.30) < 1e-12
        assert result.weights[loser] == 0.0
        assert abs(sum(result.weights.values()) - 1.0) < 1e-12


def _load_module(name, relpath):
    path = os.path.join(os.path.dirname(__file__), "..", relpath)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_d_neuron_batch_path_winner_independent_of_axon_order():
    # Through the functions neurons/validator.py actually runs:
    # axons in UID order vs reversed must crown the same winner.
    validator = _load_module("gauntlet_validator_neuron",
                             "neurons/validator.py")
    winner = min(("uid1", "uid9"),
                 key=lambda h: tie_break_key(NONCE, h))
    loser = "uid9" if winner == "uid1" else "uid1"
    pair = {c.miner_id: c for c in _identical_pair()}
    for axon_order in (("uid1", "uid9"), ("uid9", "uid1")):
        axons = [SimpleNamespace(hotkey=h) for h in axon_order]
        commitments, commit_meta = {}, {}
        seq = validator.process_commit_batch(
            axons,
            [SimpleNamespace(commitment=pair[h].commitment(),
                             attack_class="sybil", budget=50.0)
             for h in axon_order],
            "sybil", 50.0, commitments, commit_meta, 0,
            block=100, timestamp="t")
        assert seq == 2
        claims, claim_commitments, claim_order = [], [], []
        validator.process_reveal_batch(
            axons,
            [SimpleNamespace(
                claim_json=json.dumps(pair[h].core_dict()),
                salt=pair[h].salt) for h in axon_order],
            "sybil", 50.0, commitments, commit_meta, claims,
            claim_commitments, claim_order, mechanism=NAIVE.name,
            round_id="r1", block=100, timestamp="t")
        result = score_validator_round(
            NAIVE, claims, claim_commitments, "r1",
            miner_ids=["uid1", "uid9"], burn_uid="burn",
            commit_order=claim_order, round_nonce=NONCE)
        assert result.weights[winner] == 1.0, axon_order
        assert result.weights[loser] == 0.0, axon_order


# --- E: non-finite log tamper rejected per field ---------------------

def _paid_log():
    claim = make_claim("r1", "hotkeyA", NAIVE, "sybil", 50.0, salt="a",
                       strategy_params=COMBO)
    return _score([claim], ["hotkeyA"]).log


@pytest.mark.parametrize("path", [
    ("weights", "hotkeyA"),
    ("claims", 0, "verified_damage_pct"),
    ("claims", 0, "verified_cost"),
    ("claims", 0, "final_score"),
    ("claims", 0, "margin_score_raw"),
    ("claims", 0, "novelty_factor"),
    ("claims", 0, "budget"),
    ("claims", 0, "claim", "budget"),
    ("claims", 0, "claim", "claimed", "emission_drain_pct"),
    ("claims", 0, "strategy_params", "work_per_bot"),
])
@pytest.mark.parametrize("bad", [float("nan"), float("inf"),
                                 float("-inf")])
def test_e_nonfinite_tamper_rejected(path, bad):
    log = _paid_log()
    assert verify_round_log(copy.deepcopy(log))["ok"] is True
    tampered = copy.deepcopy(log)
    node = tampered
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = bad
    verdict = verify_round_log(tampered)
    assert verdict["ok"] is False, path
    assert any("non-finite" in m for m in verdict["mismatches"])


# --- F: malformed claims zero, round never dies ----------------------

def _honest():
    return make_claim("r1", "hotkeyA", NAIVE, "collusion", 50.0,
                      salt="a", strategy_params={"ring_size": 4,
                                                 "work_each": 0.15})


MALFORMED = [
    ("claimed_str_value",
     lambda c: setattr(c, "claimed", {"emission_drain_pct": "x"})),
    ("claimed_list", lambda c: setattr(c, "claimed", [1])),
    ("claimed_none", lambda c: setattr(c, "claimed", None)),
    ("claimed_empty", lambda c: setattr(c, "claimed", {})),
    ("claimed_nan", lambda c: c.claimed.update(
        {"attack_profit": float("nan")})),
    ("claimed_inf", lambda c: c.claimed.update(
        {"attack_cost": float("inf")})),
    ("claimed_bool", lambda c: c.claimed.update(
        {"attack_cost": True})),
    ("budget_str", lambda c: setattr(c, "budget", "x")),
    ("budget_list", lambda c: setattr(c, "budget", [50])),
    ("budget_none", lambda c: setattr(c, "budget", None)),
    ("budget_nan", lambda c: setattr(c, "budget", float("nan"))),
    ("budget_inf", lambda c: setattr(c, "budget", float("inf"))),
    ("budget_bool", lambda c: setattr(c, "budget", True)),
    ("budget_negative", lambda c: setattr(c, "budget", -5.0)),
    ("budget_huge", lambda c: setattr(c, "budget", 1e12)),
    ("params_list", lambda c: setattr(c, "strategy_params", [1])),
    ("params_str", lambda c: setattr(c, "strategy_params", "x")),
    ("params_nan", lambda c: setattr(
        c, "strategy_params", {"work_per_bot": float("nan")})),
    ("params_unknown", lambda c: setattr(
        c, "strategy_params", {"nonce": 1})),
    ("params_oversize", lambda c: setattr(
        c, "strategy_params", {"work_per_bot": 0.1, "x": "y" * 5000})),
    ("salt_list", lambda c: setattr(c, "salt", ["s"])),
    ("salt_int", lambda c: setattr(c, "salt", 7)),
    ("miner_list", lambda c: setattr(c, "miner_id", ["hotkeyB"])),
    ("class_list", lambda c: setattr(c, "attack_class", ["sybil"])),
    ("mechanism_list", lambda c: setattr(c, "mechanism", ["naive"])),
    ("round_int", lambda c: setattr(c, "round_id", 7)),
    ("claimed_set_value", lambda c: c.claimed.update(
        {"attack_cost": {1, 2}})),
]


@pytest.mark.parametrize("name,mutate", MALFORMED,
                         ids=[n for n, _ in MALFORMED])
def test_f_malformed_claim_zeroed_honest_paid(name, mutate):
    bad = _copy_claim(round_id="r1")
    mutate(bad)
    # Commitment recomputed where possible so only the malformed
    # field can stop it; where commitment itself cannot be built,
    # a bogus commitment stands in (validator must still not crash).
    try:
        bad_commitment = bad.commitment()
    except Exception:
        bad_commitment = "0" * 64
    honest = _honest()
    result = score_validator_round(
        NAIVE, [honest, bad],
        [honest.commitment(), bad_commitment], "r1",
        miner_ids=["hotkeyA", "hotkeyB"], burn_uid="burn",
        round_nonce=NONCE)
    by_reason = {a.miner_id: (a.reason, f) for a, f in zip(
        result.adjudications, result.per_claim_final)}
    assert by_reason["hotkeyA"] == ("valid", 1.0), name
    bad_rows = [(a.reason, f) for a, f in zip(
        result.adjudications, result.per_claim_final)
        if a.miner_id != "hotkeyA"]
    assert len(bad_rows) == 1
    assert bad_rows[0][1] == 0.0, name
    assert bad_rows[0][0] in ("invalid_claim",
                              "invalid_strategy_params",
                              "commitment_mismatch",
                              "mechanism_mismatch"), (name, bad_rows)
    assert result.weights["hotkeyA"] == 1.0
    # Log serialises strict-JSON and recomputes exactly.
    json.dumps(result.log, allow_nan=False)
    assert verify_round_log(copy.deepcopy(result.log))["ok"] is True


@pytest.mark.parametrize("bad_commitment",
                         [None, 7, "", "short", ["x"], {"x": 1}])
def test_f_malformed_commitment_zeroed_not_crash(bad_commitment):
    honest = _honest()
    bad = _copy_claim(round_id="r1")
    result = score_validator_round(
        NAIVE, [honest, bad], [honest.commitment(), bad_commitment],
        "r1", miner_ids=["hotkeyA", "hotkeyB"], burn_uid="burn",
        round_nonce=NONCE)
    assert result.weights["hotkeyA"] == 1.0
    reasons = {a.miner_id: a.reason for a in result.adjudications}
    assert reasons["hotkeyB"] == "commitment_mismatch"


def test_f_commitment_key_malformed_budget_no_crash():
    key = commitment_key("hk", "sybil", "x")
    assert key[0] == "hk"
    assert commitment_key("hk", ["sybil"], [50]) is not None
    assert commitment_key("hk", "sybil", float("nan")) is not None
    assert commitment_key("hk", "sybil", 50) == \
        commitment_key("hk", "sybil", 50.0)


def test_f_neuron_reveal_batch_malformed_payloads_recorded_zero():
    validator = _load_module("gauntlet_validator_neuron_f",
                             "neurons/validator.py")
    honest = _honest()
    axons = [SimpleNamespace(hotkey="hotkeyA"),
             SimpleNamespace(hotkey="hotkeyB"),
             SimpleNamespace(hotkey="hotkeyC"),
             SimpleNamespace(hotkey="hotkeyD")]
    commitments = {commitment_key("hotkeyA", "collusion", 50.0):
                   honest.commitment()}
    bad_core = _copy_claim(round_id="r1").core_dict()
    bad_core["budget"] = "x"
    bad_core["claimed"] = {"emission_drain_pct": "x"}
    responses = [
        SimpleNamespace(claim_json=json.dumps(honest.core_dict()),
                        salt=honest.salt),
        SimpleNamespace(claim_json=json.dumps(bad_core), salt="b"),
        SimpleNamespace(claim_json="not json{", salt="c"),
        SimpleNamespace(claim_json=json.dumps(
            dict(honest.core_dict(), miner_id="hotkeyA")), salt="d"),
    ]
    claims, claim_commitments, claim_order = [], [], []
    validator.process_reveal_batch(
        axons, responses, "collusion", 50.0, commitments, {},
        claims, claim_commitments, claim_order, mechanism=NAIVE.name,
        round_id="r1", block=100, timestamp="t")
    assert len(claims) == 4  # nothing silently dropped, no crash
    result = score_validator_round(
        NAIVE, claims, claim_commitments, "r1",
        miner_ids=["hotkeyA", "hotkeyB", "hotkeyC", "hotkeyD"],
        burn_uid="burn", commit_order=claim_order, round_nonce=NONCE)
    assert result.weights["hotkeyA"] == 1.0
    for miner in ("hotkeyB", "hotkeyC", "hotkeyD"):
        assert result.weights[miner] == 0.0
    reasons = {a.miner_id: a.reason for a in result.adjudications}
    assert reasons["hotkeyB"] == "invalid_claim"
    assert reasons["hotkeyC"] == "invalid_claim"
    assert reasons["hotkeyD"] == "invalid_claim"  # impersonation


# --- G: persistent ledger survives restart ---------------------------

def test_g_ledger_persists_across_restart_hash_chain(tmp_path):
    path = str(tmp_path / "state" / "claim-ledger.json")
    ledger = ClaimLedger()
    owner = make_claim("r1", "hotkeyA", NAIVE, "sybil", 50.0, salt="a",
                       strategy_params=COMBO)
    r1 = _score([owner], ["hotkeyA"], ledger=ledger)
    ledger.absorb(r1.adjudications, only_paid=True)
    ledger.save(path)
    # Atomic save leaves no temp files behind.
    assert os.listdir(os.path.dirname(path)) == ["claim-ledger.json"]
    with open(path) as f:
        assert json.load(f) == ledger.to_dict()

    # Simulated restart: fresh object from disk only.
    restored = ClaimLedger.load(path)
    assert restored.owners == ledger.owners
    # Fix round 7 split: manual absorb incl. best_paid simulates
    # a paid round, so the persisted ledger equals
    # ledger_after_payment; the log's ledger_after is
    # ownership-only (written before payment).
    assert restored.ledger_hash() == ClaimLedger.from_dict(
        r1.ledger_after_payment).ledger_hash()
    assert "best_paid" not in r1.log["ledger_after"]

    # Copy by other hotkey after restart: still replay.
    cp = _copy_claim()
    r2 = _score([cp], ["hotkeyB"], ledger=restored, round_id="r2")
    assert r2.adjudications[0].reason == "replay"
    assert r2.weights["hotkeyB"] == 0.0
    assert r2.log["ledger_before_hash"] == ClaimLedger.from_dict(
        r1.ledger_after_payment).ledger_hash()
    assert verify_round_log(copy.deepcopy(r2.log))["ok"] is True

    # Owner after restart: still paid, chain continues.
    again = make_claim("r3", "hotkeyA", NAIVE, "sybil", 50.0,
                       salt="a3", strategy_params=COMBO)
    r3 = _score([again], ["hotkeyA"], ledger=restored, round_id="r3")
    assert r3.weights["hotkeyA"] == 1.0
    assert r3.log["ledger_before_hash"] == r2.log["ledger_after_hash"]


def test_g_ledger_load_missing_fresh_corrupt_raises(tmp_path):
    missing = str(tmp_path / "nope.json")
    assert ClaimLedger.load(missing).owners == {}
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not json")
    with pytest.raises(ValueError):
        ClaimLedger.load(str(corrupt))
    wrong_shape = tmp_path / "wrong.json"
    wrong_shape.write_text(json.dumps({"owners": [1, 2]}))
    with pytest.raises(ValueError):
        ClaimLedger.load(str(wrong_shape))


# --- p0 live-transaction gate ----------------------------------------

def test_p0_defaults_dry_no_live_transactions():
    p0 = _load_module("gauntlet_p0", "scripts/p0_live_rounds.py")
    args = p0.build_parser().parse_args([])
    # Historical stake/move defaults remain visible but gated.
    assert args.stake_validator1_tao == 0.005
    assert args.move_alpha_to_validator1 == 1500.0
    assert p0.live_transactions_allowed(args) is False
    opted = p0.build_parser().parse_args(["--i-understand-live-stake"])
    assert p0.live_transactions_allowed(opted) is True


def test_claim_structure_rejects_nonfinite_everywhere():
    # Direct structural gate behind F, incl. bool budget/claimed.
    from gauntlet.claims import validate_claim_structure
    good = _copy_claim(round_id="r1")
    assert validate_claim_structure(good) is None
    for mutate in (lambda c: setattr(c, "budget", math.nan),
                   lambda c: c.claimed.update({"attack_cost": True}),
                   lambda c: setattr(c, "claimed", {})):
        bad = _copy_claim(round_id="r1")
        mutate(bad)
        assert validate_claim_structure(bad) is not None
