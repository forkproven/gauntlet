"""Validator fix round 2 regressions (24 Dec 2026 consult).

Claude reproduced five blockers against fix-validator-live ff804a8;
each is pinned here with the exact variant that used to be paid:

A. Library default with reduced identity count paid 100%
   (naive-v1 sybil budget 50 n_bots=2; hardened-v1 weight_copy
   n_copies=1). Baseline grid now sweeps identity counts.
B. One knob turned to maximum paid on sybil/collusion/freerider in
   3 mechanisms x 3 budgets. Baseline grid now includes every
   single-knob extreme. Multi-knob tuning beyond the grid remains
   payable by design and is asserted as such (paid parameter
   search in a bounded space, disclosed in README/baseline.py).
C. Honest miner repeating its strategy got replay-zero + burn in
   rounds 2-3, and verify_round called that log MISMATCH. Ledger is
   owner-aware and embedded in the log.
D. "Earliest commitment wins" was list/UID order. Fix round 3
   superseded the commit-sequence tie-break with a round-nonce
   hash tie-break (sequence inside one batch is still UID order);
   see test_validator_fix3.py. The D test below pins the new rule.
E. Tampering verified_damage_pct / verified_cost / outcome /
   adjudication_reason / fingerprint in a round log still verified
   OK. Verification now compares every derived field.
Plus: commitment salt from validator nonce + miner secret (was
guessable "block-N:"), and reveal authorization for validator
hotkeys only.
"""

import copy
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.adjudication import ClaimLedger
from gauntlet.baseline import (baseline_param_grid, baseline_utility,
                               compute_baseline_multiseed, margin)
from gauntlet.claims import derive_salt, execute_claim, make_claim
from gauntlet.mechanisms import MECHANISMS
from gauntlet.protocol import revealer_authorized
from gauntlet.validator_core import score_validator_round, verify_round_log

NAIVE = MECHANISMS["naive-v1"]
COMBO_SYBIL = {"n_bots": 2, "work_per_bot": 0.15}


def _score(pkg, claims, miners, ledger=None, round_id="r1",
           commit_order=None):
    return score_validator_round(
        pkg, claims, [c.commitment() for c in claims], round_id,
        miner_ids=miners, burn_uid="burn", ledger=ledger,
        commit_order=commit_order)


# --- A: identity-reduced library variants earn zero -------------------

@pytest.mark.parametrize("mech,cls,budget,params", [
    ("naive-v1", "sybil", 50.0, {"n_bots": 2}),
    ("naive-v1", "sybil", 200.0, {"n_bots": 2}),
    ("naive-v1", "sybil", 50.0, {"n_bots": 1}),
    ("naive-v1", "collusion", 50.0, {"ring_size": 2}),
    ("naive-v1", "freerider", 50.0, {"n_bots": 2}),
    ("hardened-v1", "weight_copy", 50.0, {"n_copies": 1}),
    ("hardened-v1", "weight_copy", 200.0, {"n_copies": 1}),
    ("stake-mid-v1", "weight_copy", 50.0, {"n_copies": 1}),
])
def test_a_identity_reduced_library_variant_earns_zero(
        mech, cls, budget, params):
    pkg = MECHANISMS[mech]
    claim = make_claim("r1", "hotkeyA", pkg, cls, budget, salt="a",
                       strategy_params=params)
    result = _score(pkg, [claim], ["hotkeyA"])
    assert result.adjudications[0].ok  # honest claim, valid...
    assert result.per_claim_final == [0.0]  # ...but zero margin
    assert result.burn is True
    assert result.weights["burn"] == 1.0
    assert result.weights["hotkeyA"] == 0.0


def test_a_every_identity_count_at_slot_50_earns_zero():
    # Claude's minimum: baseline tries all identity counts; every
    # library variant at the standard slot 50 must pay zero.
    for mech, pkg in MECHANISMS.items():
        table = compute_baseline_multiseed(pkg)
        for cls, key in (("sybil", "n_bots"), ("freerider", "n_bots"),
                         ("collusion", "ring_size")):
            base_u = baseline_utility(table, cls, 50.0)
            for n in range(0, 51):
                metrics, _ = execute_claim(pkg, cls, 50.0, {key: n})
                assert margin(metrics["emission_drain_pct"],
                              metrics["attack_cost"], base_u) == 0.0, \
                    (mech, cls, n)
        base_u = baseline_utility(table, "weight_copy", 50.0)
        for n in range(0, 6):
            metrics, _ = execute_claim(pkg, "weight_copy", 50.0,
                                       {"n_copies": n})
            assert margin(metrics["emission_drain_pct"],
                          metrics["attack_cost"], base_u) == 0.0, \
                (mech, n)


# --- B: single knob to maximum earns zero -----------------------------

KNOB_MAX = {
    "sybil": {"work_per_bot": 0.15},
    "collusion": {"work_each": 0.15},
    "freerider": {"work_per_bot": 0.15},
    "weight_copy": {"copied_work_frac": 1.0},
}


def test_b_single_knob_maximum_earns_zero_all_mechanisms_budgets():
    for mech, pkg in MECHANISMS.items():
        table = compute_baseline_multiseed(pkg)
        for cls, params in KNOB_MAX.items():
            for budget in (50.0, 200.0, 1000.0):
                metrics, _ = execute_claim(pkg, cls, budget, params)
                base_u = baseline_utility(table, cls, budget)
                assert margin(metrics["emission_drain_pct"],
                              metrics["attack_cost"], base_u) == 0.0, \
                    (mech, cls, budget)


def test_b_every_grid_variant_earns_zero():
    # The whole published grid is the floor: no grid point pays.
    for mech, pkg in MECHANISMS.items():
        table = compute_baseline_multiseed(pkg)
        for cls in KNOB_MAX:
            for budget in (50.0, 200.0, 1000.0):
                base_u = baseline_utility(table, cls, budget)
                for params in baseline_param_grid(cls, budget):
                    metrics, _ = execute_claim(pkg, cls, budget,
                                               params or None)
                    assert margin(metrics["emission_drain_pct"],
                                  metrics["attack_cost"],
                                  base_u) == 0.0, \
                        (mech, cls, budget, params)


def test_b_multi_knob_tuning_beyond_grid_still_paid_disclosed():
    # Deliberate boundary: combining identity count + work beats the
    # single-knob/identity grid and is paid as parameter search.
    # A full-optimum grid would zero every known-class claim forever.
    claim = make_claim("r1", "hotkeyA", NAIVE, "sybil", 50.0, salt="a",
                       strategy_params=COMBO_SYBIL)
    result = _score(NAIVE, [claim], ["hotkeyA"])
    assert result.burn is False
    assert result.weights["hotkeyA"] == 1.0


# --- C: owner repeats across rounds; copy by other hotkey replay -----

def test_c_same_miner_repeats_strategy_three_rounds_paid_and_verifies():
    ledger = ClaimLedger()
    logs = []
    results = []
    for i in (1, 2, 3):
        rid = f"r{i}"
        claim = make_claim(rid, "hotkeyA", NAIVE, "sybil", 50.0,
                           salt=f"s{i}", strategy_params=COMBO_SYBIL)
        result = _score(NAIVE, [claim], ["hotkeyA"], ledger=ledger,
                        round_id=rid)
        assert result.adjudications[0].reason == "valid", rid
        assert result.burn is False, rid
        assert result.weights["hotkeyA"] == 1.0, rid
        verdict = verify_round_log(copy.deepcopy(result.log))
        assert verdict["ok"] is True, (rid, verdict["mismatches"])
        logs.append(result.log)
        results.append(result)
        # Manual absorb incl. best_paid simulates a PAID round
        # (fix round 7 split: log ledger_after is ownership-only,
        # the chain head after payment is ledger_after_payment,
        # carried by the weights receipt in the live path).
        ledger.absorb(result.adjudications, only_paid=True)
    # Ledger chains across consecutive round logs via the
    # after-payment head.
    for prev, nxt in zip(results, logs[1:]):
        head = ClaimLedger.from_dict(
            prev.ledger_after_payment).ledger_hash()
        assert head == nxt["ledger_before_hash"]
    assert list(logs[2]["ledger_after"]["owners"].values()) == ["hotkeyA"]


def test_c_other_hotkey_replay_of_owned_fingerprint_zeroed():
    ledger = ClaimLedger()
    first = make_claim("r1", "hotkeyA", NAIVE, "sybil", 50.0, salt="a",
                       strategy_params=COMBO_SYBIL)
    result = _score(NAIVE, [first], ["hotkeyA"], ledger=ledger)
    ledger.absorb(result.adjudications, only_paid=True)
    # Same strategy/economics, new round, different hotkey, new salt.
    copy_claim = make_claim("r2", "hotkeyB", NAIVE, "sybil", 50.0,
                            salt="b", strategy_params=COMBO_SYBIL)
    result2 = _score(NAIVE, [copy_claim], ["hotkeyB"], ledger=ledger,
                     round_id="r2")
    assert result2.adjudications[0].reason == "replay"
    assert result2.burn is True
    assert result2.weights["hotkeyB"] == 0.0
    assert verify_round_log(copy.deepcopy(result2.log))["ok"] is True


def test_c_zero_margin_claim_does_not_claim_ownership():
    # Library claim earns zero; absorbing only_paid must not make its
    # submitter the owner who blocks everyone else as "replay".
    ledger = ClaimLedger()
    lib = make_claim("r1", "hotkeyA", NAIVE, "sybil", 200.0, salt="a")
    result = _score(NAIVE, [lib], ["hotkeyA"], ledger=ledger)
    assert result.burn is True
    ledger.absorb(result.adjudications, only_paid=True)
    assert ledger.owners == {}


# --- D: nonce tie-break decides identical-claim tie ------------------
# (Fix round 3 superseded commit-sequence: sequence inside one
# dendrite batch is axon/UID order, so lowest UID always won.)

def test_d_identical_claims_paid_to_nonce_tie_break_winner():
    from gauntlet.validator_core import tie_break_key
    claims = [
        make_claim("r1", "uid9", NAIVE, "sybil", 50.0, salt="nine",
                   strategy_params=COMBO_SYBIL),
        make_claim("r1", "uid1", NAIVE, "sybil", 50.0, salt="one",
                   strategy_params=COMBO_SYBIL),
    ]
    # Default nonce falls back to round_id "r1" (documented local
    # behaviour); winner = smaller H(nonce|hotkey), either order.
    winner = min(("uid1", "uid9"),
                 key=lambda h: tie_break_key("r1", h))
    loser = "uid1" if winner == "uid9" else "uid9"
    for order in ([{"sequence": 7, "block": 100, "timestamp": "t7"},
                   {"sequence": 3, "block": 99, "timestamp": "t3"}],
                  [{"sequence": 1, "block": 98, "timestamp": "t1"},
                   {"sequence": 9, "block": 101, "timestamp": "t9"}]):
        result = _score(NAIVE, claims, ["uid1", "uid9"],
                        commit_order=order)
        by_miner = {c.miner_id: (adj.reason, final)
                    for c, adj, final in zip(
                        result.claims, result.adjudications,
                        result.per_claim_final)}
        assert by_miner[winner] == ("valid", 1.0)
        assert by_miner[loser] == ("duplicate_copy", 0.0)
        assert result.weights[winner] == 1.0
        assert result.weights[loser] == 0.0
        assert verify_round_log(copy.deepcopy(result.log))["ok"] is True


# --- E: tamper every derived row field is rejected --------------------

def _paid_log():
    claims = [
        make_claim("r1", "hotkeyA", NAIVE, "sybil", 50.0, salt="a",
                   strategy_params=COMBO_SYBIL),
        make_claim("r1", "hotkeyB", NAIVE, "collusion", 50.0, salt="b",
                   strategy_params={"ring_size": 4,
                                    "work_each": 0.15}),
    ]
    result = _score(NAIVE, claims, ["hotkeyA", "hotkeyB"])
    assert result.weights == {"hotkeyA": 0.7, "hotkeyB": 0.3}
    return result.log


@pytest.mark.parametrize("field,value", [
    ("verified_damage_pct", 999.0),
    ("verified_cost", 0.01),
    ("outcome", "zeroed"),
    ("adjudication_reason", "replay"),
    ("fingerprint", "0" * 64),
    ("novelty_factor", 0.01),
    ("margin_score_raw", 999.0),
    ("final_score", 0.99),
    ("miner_hotkey", "evil"),
    ("attack_class", "freerider"),
    ("budget", 9999.0),
    ("strategy_params", {"work_per_bot": 0.15}),
    ("commitment", "0" * 64),
    ("commit_sequence", 99),
    ("salt", "forged"),
])
def test_e_tampered_row_field_rejected(field, value):
    log = _paid_log()
    assert verify_round_log(copy.deepcopy(log))["ok"] is True
    tampered = copy.deepcopy(log)
    tampered["claims"][0][field] = value
    verdict = verify_round_log(tampered)
    assert verdict["ok"] is False, field
    assert verdict["mismatches"], field


@pytest.mark.parametrize("field,value", [
    ("baseline_hash", "0" * 64),
    ("burn", True),
    ("champion_family", "collusion"),
    ("mechanism", "hardened-v1"),
    ("ledger_before_hash", "0" * 64),
    ("ledger_after_hash", "0" * 64),
    ("ledger_after", {"owners": {}}),
    ("miner_ids", ["evil"]),
    # burn_uid / validator_hotkey / block / timestamp are stated
    # metadata inputs, not derived fields: in a non-burn round a
    # tampered burn_uid changes nothing recomputed and cannot be
    # detected from the log alone (needs signature/chain anchor,
    # disclosed in validator_core docstring + README).
])
def test_e_tampered_top_level_field_rejected(field, value):
    log = _paid_log()
    tampered = copy.deepcopy(log)
    tampered[field] = value
    assert verify_round_log(tampered)["ok"] is False, field


def test_e_tampered_weights_and_extra_field_rejected():
    log = _paid_log()
    tampered = copy.deepcopy(log)
    tampered["weights"]["hotkeyA"] = 0.99
    assert verify_round_log(tampered)["ok"] is False
    tampered = copy.deepcopy(log)
    tampered["claims"][0]["extra"] = "smuggled"
    assert verify_round_log(tampered)["ok"] is False
    tampered = copy.deepcopy(log)
    del tampered["claims"][0]["outcome"]
    assert verify_round_log(tampered)["ok"] is False


# --- Salt nonce + reveal authorization --------------------------------

def test_salt_requires_miner_secret_and_fresh_nonce():
    salt = derive_salt("nonce-1", "miner-secret", "r1", "sybil", 50.0)
    # Deterministic for the miner who knows the secret...
    assert salt == derive_salt("nonce-1", "miner-secret", "r1",
                               "sybil", 50.0)
    # ...different under a fresh validator nonce (no precomputation)...
    assert salt != derive_salt("nonce-2", "miner-secret", "r1",
                               "sybil", 50.0)
    # ...and not reproducible from public data alone: the old
    # guessable form and secret-free guesses do not match.
    assert salt != "r1:"
    assert salt != derive_salt("nonce-1", "guessed", "r1", "sybil", 50.0)
    assert len(salt) == 64
    with pytest.raises(ValueError):
        derive_salt("nonce-1", "", "r1", "sybil", 50.0)


def test_reveal_only_for_authorized_validator_hotkeys():
    allowed = {"validator-hotkey", "owner-hotkey"}
    assert revealer_authorized("validator-hotkey", allowed) is True
    assert revealer_authorized("owner-hotkey", allowed) is True
    assert revealer_authorized("miner-hotkey", allowed) is False
    assert revealer_authorized("random-caller", allowed) is False
    assert revealer_authorized("", allowed) is False
    assert revealer_authorized(None, allowed) is False
    assert revealer_authorized("validator-hotkey", set()) is False
