"""Validator fix round 6 regressions (24 Dec 2026, consult Claude).

Blockers, all reproduced before the fix:
1. Miner crash payloads: reveal "["*100000 RecursionError out of
   process_reveal_batch; 401-digit integer budget OverflowError in
   is_finite_number (and again in baseline_utility). One bad miner
   killed the round/process.
2. set_weights rate limit: SDK success=False with NO attempt made
   (blocks_since_last_update <= weights_rate_limit) was treated as
   unknown outcome -> SystemExit(4) + startup refusal pending
   manual acknowledgement, for a round that provably never paid.
3. Near-copy jitter: compute_units +0.000001 from the originator's
   round-log params minted a fresh fingerprint, valid weight 1.0;
   10 jitter copies in initial position took 99.95%.
Plus: --log-dir "" paid with no round log and no receipt.
"""

import copy
import importlib.util
import json
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.adjudication import (ClaimLedger, claim_fingerprint,
                                   record_key)
from gauntlet.claims import make_claim
from gauntlet.mechanisms import MECHANISMS
from gauntlet.validator_core import score_validator_round, \
    verify_round_log

NAIVE = MECHANISMS["naive-v1"]
COMBO = {"n_bots": 2, "work_per_bot": 0.15}
HUGE = int("9" * 401)


def _load_validator():
    path = os.path.join(os.path.dirname(__file__), "..",
                        "neurons", "validator.py")
    spec = importlib.util.spec_from_file_location(
        "gauntlet_validator_neuron_fix6", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


V = _load_validator()


def _claim(miner="hotkeyA", round_id="r1", params=None, salt="a"):
    return make_claim(round_id, miner, NAIVE, "sybil", 50.0,
                      salt=salt, strategy_params=params or COMBO)


def _score(claims, miners, ledger=None, round_id="r1"):
    return score_validator_round(
        NAIVE, claims, [c.commitment() for c in claims], round_id,
        miner_ids=miners, burn_uid="burn", ledger=ledger,
        round_nonce="fix6-nonce")


def _reveal_batch(payloads):
    """payloads: list of (hotkey, claim_json, salt)."""
    axons = [SimpleNamespace(hotkey=h) for h, _, _ in payloads]
    responses = [SimpleNamespace(claim_json=j, salt=s)
                 for _, j, s in payloads]
    claims, commitments, order = [], [], []
    V.process_reveal_batch(
        axons, responses, "sybil", 50.0, {}, {}, claims,
        commitments, order, mechanism="naive-v1", round_id="r1",
        block=1, timestamp="t")
    return claims, commitments


# --- Blocker 1: crash payloads --------------------------------------

def test_recursion_reveal_isolated_honest_paid_verify_match():
    honest = _claim("hotkeyH")
    claims, commitments = _reveal_batch([
        ("evil", "[" * 100000, "s"),
        ("hotkeyH", json.dumps(honest.core_dict()), "a"),
    ])
    commitments[1] = honest.commitment()
    result = score_validator_round(
        NAIVE, claims, commitments, "r1",
        miner_ids=["evil", "hotkeyH"], burn_uid="burn",
        ledger=ClaimLedger(), round_nonce="fix6-nonce")
    reasons = {a.miner_id: a.reason for a in result.adjudications}
    assert reasons == {"evil": "invalid_claim", "hotkeyH": "valid"}
    assert result.weights["hotkeyH"] == 1.0
    assert result.weights["evil"] == 0.0
    json.dumps(result.log, allow_nan=False)  # strict JSON
    assert verify_round_log(result.log)["ok"]


def test_huge_int_budget_reveal_isolated_honest_paid():
    evil = _claim("evil")
    core = evil.core_dict()
    core["budget"] = HUGE
    honest = _claim("hotkeyH")
    claims, commitments = _reveal_batch([
        ("evil", json.dumps(core), "a"),
        ("hotkeyH", json.dumps(honest.core_dict()), "a"),
    ])
    commitments[1] = honest.commitment()
    result = score_validator_round(
        NAIVE, claims, commitments, "r1",
        miner_ids=["evil", "hotkeyH"], burn_uid="burn",
        ledger=ClaimLedger(), round_nonce="fix6-nonce")
    reasons = {a.miner_id: a.reason for a in result.adjudications}
    assert reasons["evil"] == "invalid_claim"
    assert result.weights["hotkeyH"] == 1.0
    assert verify_round_log(result.log)["ok"]


def test_crash_payload_variations_all_zero_honest_paid():
    honest = _claim("hotkeyH")
    evils = []

    def mutated(miner, fn):
        c = _claim(miner)
        fn(c)
        evils.append(c)

    mutated("e-budget", lambda c: setattr(c, "budget", 10 ** 400))
    mutated("e-metric", lambda c: c.claimed.update(
        {"emission_drain_pct": 10 ** 400}))
    mutated("e-param-int", lambda c: setattr(
        c, "strategy_params", {"compute_units": 10 ** 400}))
    nested = []
    cursor = nested
    for _ in range(2000):
        cursor.append([])
        cursor = cursor[0]
    mutated("e-nested", lambda c: setattr(
        c, "strategy_params", {"n_bots": nested}))
    mutated("e-giant-str", lambda c: setattr(
        c, "miner_id", "x" * 100000))
    mutated("e-giant-list", lambda c: setattr(
        c, "claimed", [0] * 100000))
    mutated("e-salt", lambda c: setattr(c, "salt", ["[" * 5000]))
    claims = evils + [honest]
    miners = [c.miner_id[:128] for c in evils] + ["hotkeyH"]
    result = _score(claims, miners, ledger=ClaimLedger())
    assert result.weights["hotkeyH"] == 1.0
    for adj in result.adjudications:
        if adj.miner_id != "hotkeyH":
            assert not adj.ok, (adj.miner_id, adj.reason)
    json.dumps(result.log, allow_nan=False)
    assert verify_round_log(result.log)["ok"]


def test_oversize_claim_json_never_parsed():
    honest = _claim("hotkeyH")
    padded = json.dumps(honest.core_dict())
    padded = padded + " " * (V.MAX_CLAIM_JSON_BYTES + 1)
    claims, _ = _reveal_batch([("hotkeyH", padded, "a")])
    assert len(claims) == 1
    assert claims[0].claimed == {}  # placeholder invalid_claim


def test_verify_log_huge_int_tamper_rejected_not_crash():
    result = _score([_claim()], ["hotkeyA"], ledger=ClaimLedger())
    log = copy.deepcopy(result.log)
    log["weights"]["hotkeyA"] = 10 ** 400
    verdict = verify_round_log(log)
    assert verdict["ok"] is False


# --- Blocker 3: near-copy jitter / record gate ----------------------

def test_fingerprint_excludes_compute_units_only():
    a = _claim(params={**COMBO, "compute_units": 10.0})
    b = _claim("hotkeyB", params={**COMBO,
                                  "compute_units": 10.000001})
    assert claim_fingerprint(a, pkg=NAIVE) == \
        claim_fingerprint(b, pkg=NAIVE)
    c = _claim("hotkeyB", params={"n_bots": 2,
                                  "work_per_bot": 0.1499})
    assert claim_fingerprint(a, pkg=NAIVE) != \
        claim_fingerprint(c, pkg=NAIVE)


def test_ten_jitter_copies_originator_keeps_weight():
    ledger = ClaimLedger()
    origin = _claim("hotkeyA", round_id="r1")
    r1 = _score([origin], ["hotkeyA"], ledger=ledger, round_id="r1")
    assert r1.weights["hotkeyA"] == 1.0
    ledger.absorb(r1.adjudications, only_paid=True)
    copies = [_claim(f"copy{i}", round_id="r2", salt=f"s{i}",
                     params={**COMBO,
                             "compute_units": 10.0 + (i + 1) * 1e-6})
              for i in range(10)]
    again = _claim("hotkeyA", round_id="r2", salt="a2")
    claims = copies + [again]  # copies in initial position
    miners = [c.miner_id for c in claims]
    r2 = _score(claims, miners, ledger=ledger, round_id="r2")
    assert r2.weights["hotkeyA"] >= 0.99
    for i in range(10):
        assert r2.weights[f"copy{i}"] == 0.0
    assert verify_round_log(r2.log)["ok"]


def _measured_u():
    result = _score([_claim()], ["hotkeyA"], ledger=ClaimLedger())
    return result.adjudications[0].utility_u


def _ledger_with_record(u, holder):
    ledger = ClaimLedger()
    ledger.best_paid[record_key(NAIVE, "sybil")] = {
        "u": u, "hotkey": holder}
    return ledger


def test_record_gate_half_percent_improvement_zero():
    u = _measured_u()
    ledger = _ledger_with_record(u / 1.005, "hotkeyA")
    claim = _claim("hotkeyB", round_id="r2", salt="b")
    result = _score([claim], ["hotkeyB"], ledger=ledger,
                    round_id="r2")
    assert result.adjudications[0].reason == "near_copy_below_record"
    assert result.weights["hotkeyB"] == 0.0
    assert verify_round_log(result.log)["ok"]


def test_record_gate_two_percent_improvement_paid_record_updates():
    u = _measured_u()
    ledger = _ledger_with_record(u / 1.02, "hotkeyA")
    claim = _claim("hotkeyB", round_id="r2", salt="b")
    result = _score([claim], ["hotkeyB"], ledger=ledger,
                    round_id="r2")
    assert result.adjudications[0].reason == "valid"
    assert result.weights["hotkeyB"] == 1.0
    ledger.absorb(result.adjudications, only_paid=True)
    record = ledger.best_paid[record_key(NAIVE, "sybil")]
    assert record["hotkey"] == "hotkeyB"
    assert record["u"] == pytest.approx(u)


def test_record_holder_resubmission_exempt():
    u = _measured_u()
    # Record far above this claim's U, but holder == claimant.
    ledger = _ledger_with_record(u * 2, "hotkeyA")
    claim = _claim("hotkeyA", round_id="r2", salt="a2")
    result = _score([claim], ["hotkeyA"], ledger=ledger,
                    round_id="r2")
    assert result.adjudications[0].reason == "valid"
    assert result.weights["hotkeyA"] == 1.0


def test_best_paid_record_persists_restart(tmp_path):
    ledger = ClaimLedger()
    result = _score([_claim()], ["hotkeyA"], ledger=ledger)
    ledger_path = str(tmp_path / "claim-ledger.json")
    V.finalize_round(result, ledger, ledger_path, str(tmp_path),
                     "r1", lambda w: "ok")
    loaded = ClaimLedger.load(ledger_path)
    assert loaded.best_paid == ledger.best_paid
    assert loaded.best_paid[record_key(NAIVE, "sybil")]["hotkey"] \
        == "hotkeyA"
    assert V.reconcile_startup(loaded, ledger_path,
                               str(tmp_path))["reconcile"] == "clean"


# --- Blocker 2: rate limit ------------------------------------------

class _FakeSubtensor:
    def __init__(self, bslu, wrl):
        self._bslu, self._wrl = bslu, wrl

    def blocks_since_last_update(self, netuid, uid):
        return self._bslu

    def weights_rate_limit(self, netuid):
        return self._wrl


def test_rate_limit_state_mirrors_sdk_attempt_condition():
    limited = V.weights_rate_limit_state(_FakeSubtensor(100, 100),
                                         688, 2)
    assert limited["rate_limited"] is True   # SDK attempts iff >
    free = V.weights_rate_limit_state(_FakeSubtensor(101, 100),
                                      688, 2)
    assert free["rate_limited"] is False
    assert V.weights_rate_limit_state(_FakeSubtensor(None, 100),
                                      688, 2) is None

    class Boom:
        def blocks_since_last_update(self, n, u):
            raise RuntimeError("rpc down")

        def weights_rate_limit(self, n):
            return 100
    assert V.weights_rate_limit_state(Boom(), 688, 2) is None


def test_rate_limited_round_completes_receipt_restart_clean(tmp_path):
    ledger = ClaimLedger()
    result = _score([_claim()], ["hotkeyA"], ledger=ledger)
    ledger_path = str(tmp_path / "claim-ledger.json")
    state = {"blocks_since_last_update": 42,
             "weights_rate_limit": 100, "rate_limited": True}

    def not_sent(weights):
        raise V.RateLimitedNotSent(state)

    outcome = V.finalize_round(result, ledger, ledger_path,
                               str(tmp_path), "r1", not_sent)
    assert outcome["status"] == "rate_limited_not_sent"
    assert outcome["weights_set"] is False
    receipt = json.loads(
        (tmp_path / "r1.weights.json").read_text())
    assert receipt["status"] == "rate_limited_not_sent"
    assert receipt["rate_limit_state"] == state
    # Ownership deliberately stays recorded (revealed claim;
    # cancelling would let a copycat steal the fingerprint during
    # the rate-limit window). SUPERSEDED fix round 7: the
    # best-paid record no longer stays — nobody was paid, so no
    # paid record is born (stale-record griefing); it is recorded
    # only after a successful set_weights. See
    # tests/test_validator_fix7.py.
    loaded = ClaimLedger.load(ledger_path)
    assert list(loaded.owners.values()) == ["hotkeyA"]
    assert loaded.best_paid == {}
    assert receipt["best_paid_recorded"] is False
    # Next startup: clean, no acknowledgement needed.
    assert V.reconcile_startup(loaded, ledger_path,
                               str(tmp_path))["reconcile"] == "clean"


def test_unknown_set_weights_failure_still_propagates(tmp_path):
    ledger = ClaimLedger()
    result = _score([_claim()], ["hotkeyA"], ledger=ledger)
    ledger_path = str(tmp_path / "claim-ledger.json")

    def unknown(weights):
        raise RuntimeError("set_weights rejected: success=False")

    with pytest.raises(RuntimeError, match="rejected"):
        V.finalize_round(result, ledger, ledger_path,
                         str(tmp_path), "r1", unknown)
    assert not (tmp_path / "r1.weights.json").exists()
    # Startup refuses pending operator chain verification.
    with pytest.raises(SystemExit, match="no weights receipt"):
        V.reconcile_startup(ClaimLedger.load(ledger_path),
                            ledger_path, str(tmp_path))


# --- --log-dir "" fail-closed ----------------------------------------

def test_empty_log_dir_never_pays(tmp_path):
    ledger = ClaimLedger()
    result = _score([_claim()], ["hotkeyA"], ledger=ledger)
    calls = []
    with pytest.raises(V.PersistenceError, match="no log dir"):
        V.finalize_round(result, ledger,
                         str(tmp_path / "claim-ledger.json"), "",
                         "r1", lambda w: calls.append(w))
    assert calls == []
