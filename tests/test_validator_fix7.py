"""Validator fix round 7 regressions (24 Dec 2026, consult round 5
ChatGPT + DeepSeek on fix6 5f1bd13).

1. baseline_utility huge budget (DeepSeek unverified): invalid and
   huge-budget claims through the full score path zero recorded,
   honest paid, verify MATCH — no OverflowError.
2. Rate-limit pre-check call site (DeepSeek tail-of-file gap):
   extracted set_weights_with_precheck; race state-changed-between
   -precheck-and-SDK (ChatGPT) stays unknown, never not-sent.
3. best_paid semantics split (DeepSeek stale-record griefing):
   ownership recorded on rate-limited round, paid record born
   only after set_weights success; copycat +0.015% not blocked by
   a phantom record; originator resubmit paid, record born then;
   receipt-carried ledger_after_payment chain + crash recovery.
4. Intra-round spray measured exactly (known limitation, no gate
   implemented this round): originator-first 50.13/49.87,
   spray-first 99.95/0.049.
5. Aggregate batch caps (ChatGPT): 600-payload batch, byte cap,
   honest inside cap paid, excess placeholder invalid_claim.
6. json.loads deep nesting inside the 8 KB cap (DeepSeek):
   "["*4000 and max-depth variants isolated, honest paid.
"""

import importlib.util
import json
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.adjudication import ClaimLedger, record_key
from gauntlet.baseline import baseline_utility, \
    compute_baseline_multiseed
from gauntlet.claims import make_claim
from gauntlet.mechanisms import MECHANISMS
from gauntlet.validator_core import score_validator_round, \
    verify_round_log

NAIVE = MECHANISMS["naive-v1"]
COMBO = {"n_bots": 2, "work_per_bot": 0.15}
# U measured: COMBO 1.475652, work 0.1499 variant 1.475427
# (+0.015% — inside the 1% δ gate if a record existed).
VARIANT = {"n_bots": 2, "work_per_bot": 0.1499}
HUGE = 10 ** 400


def _load_validator():
    path = os.path.join(os.path.dirname(__file__), "..",
                        "neurons", "validator.py")
    spec = importlib.util.spec_from_file_location(
        "gauntlet_validator_neuron_fix7", path)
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
        round_nonce="fix7-nonce")


def _reveal_batch(payloads, batch_budget=None, claims=None):
    axons = [SimpleNamespace(hotkey=h) for h, _, _ in payloads]
    responses = [SimpleNamespace(claim_json=j, salt=s)
                 for _, j, s in payloads]
    claims = [] if claims is None else claims
    commitments, order = [], []
    V.process_reveal_batch(
        axons, responses, "sybil", 50.0, {}, {}, claims,
        commitments, order, mechanism="naive-v1", round_id="r1",
        block=1, timestamp="t", batch_budget=batch_budget)
    return claims, commitments


# --- 1. baseline_utility / huge budget full score path --------------

def test_baseline_utility_huge_budget_conservative_no_overflow():
    table = compute_baseline_multiseed(NAIVE)
    value = baseline_utility(table, "sybil", HUGE)
    # Table maximum fallback, never zero floor, never OverflowError.
    assert value == max(e.utility for e in table.values())
    assert baseline_utility(table, "sybil", float("inf")) == value
    assert baseline_utility(table, None, HUGE) == value


def test_huge_budget_claims_full_score_path_zero_honest_paid():
    honest = _claim("hotkeyH")
    # (a) claim object mutated to a 401-digit budget after
    # construction (the validator score path; make_claim itself
    # is miner-side and rejects it there).
    evil = _claim("evil")
    evil.budget = HUGE
    result = _score([evil, honest], ["evil", "hotkeyH"],
                    ledger=ClaimLedger())
    reasons = {a.miner_id: a.reason for a in result.adjudications}
    assert reasons == {"evil": "invalid_claim", "hotkeyH": "valid"}
    assert result.weights["hotkeyH"] == 1.0
    assert verify_round_log(result.log)["ok"]
    # (b) huge budget arriving as reveal JSON (401 digits fits the
    # 8 KB cap): parsed, keyed, adjudicated invalid, no crash.
    core = _claim("evil2").core_dict()
    core["budget"] = int("9" * 401)
    claims, commitments = _reveal_batch([
        ("evil2", json.dumps(core), "a"),
        ("hotkeyH", json.dumps(honest.core_dict()), "a"),
    ])
    commitments[1] = honest.commitment()
    result2 = score_validator_round(
        NAIVE, claims, commitments, "r1",
        miner_ids=["evil2", "hotkeyH"], burn_uid="burn",
        ledger=ClaimLedger(), round_nonce="fix7-nonce")
    reasons2 = {a.miner_id: a.reason
                for a in result2.adjudications}
    assert reasons2["evil2"] == "invalid_claim"
    assert result2.weights["hotkeyH"] == 1.0
    assert verify_round_log(result2.log)["ok"]


# --- 2. pre-check call site + race -----------------------------------

class _FakeSubtensor:
    def __init__(self, bslu, wrl, success=True):
        self._bslu, self._wrl, self._success = bslu, wrl, success
        self.set_calls = []

    def blocks_since_last_update(self, netuid, uid):
        return self._bslu

    def weights_rate_limit(self, netuid):
        return self._wrl

    def set_weights(self, wallet, netuid, uids, weights,
                    wait_for_inclusion=False):
        self.set_calls.append((uids, weights))
        return SimpleNamespace(success=self._success)


def test_precheck_rate_limited_never_attempts_extrinsic():
    fake = _FakeSubtensor(bslu=42, wrl=100)
    with pytest.raises(V.RateLimitedNotSent):
        V.set_weights_with_precheck(fake, None, 688, 2, [1], [1.0])
    assert fake.set_calls == []


def test_precheck_race_success_false_stays_unknown(tmp_path):
    # State changed between pre-check and SDK: pre-check passes
    # (101 > 100), SDK still returns success=False. That is an
    # UNKNOWN outcome — RuntimeError, never RateLimitedNotSent —
    # and finalize leaves no receipt, startup refuses.
    fake = _FakeSubtensor(bslu=101, wrl=100, success=False)
    with pytest.raises(RuntimeError, match="rejected"):
        V.set_weights_with_precheck(fake, None, 688, 2, [1], [1.0])
    assert len(fake.set_calls) == 1

    ledger = ClaimLedger()
    result = _score([_claim()], ["hotkeyA"], ledger=ledger)
    ledger_path = str(tmp_path / "claim-ledger.json")

    def race(weights):
        return V.set_weights_with_precheck(
            _FakeSubtensor(101, 100, success=False),
            None, 688, 2, [1], [1.0])

    with pytest.raises(RuntimeError, match="rejected"):
        V.finalize_round(result, ledger, ledger_path,
                         str(tmp_path), "r1", race)
    assert not (tmp_path / "r1.weights.json").exists()
    with pytest.raises(SystemExit, match="no weights receipt"):
        V.reconcile_startup(ClaimLedger.load(ledger_path),
                            ledger_path, str(tmp_path))


def test_precheck_no_payable_uids_not_sent_receipt(tmp_path):
    fake = _FakeSubtensor(bslu=10 ** 6, wrl=100)
    with pytest.raises(V.NoPayableUidsNotSent):
        V.set_weights_with_precheck(fake, None, 688, 2, [], [])
    assert fake.set_calls == []
    ledger = ClaimLedger()
    result = _score([_claim()], ["hotkeyA"], ledger=ledger)
    ledger_path = str(tmp_path / "claim-ledger.json")
    outcome = V.finalize_round(
        result, ledger, ledger_path, str(tmp_path), "r1",
        lambda w: V.set_weights_with_precheck(
            fake, None, 688, 2, [], []))
    assert outcome["status"] == "not_sent_no_payable_uids"
    assert outcome["weights_set"] is False
    loaded = ClaimLedger.load(ledger_path)
    assert list(loaded.owners.values()) == ["hotkeyA"]
    assert loaded.best_paid == {}
    assert V.reconcile_startup(loaded, ledger_path,
                               str(tmp_path))["reconcile"] == "clean"


# --- 3. best_paid split ----------------------------------------------

def _rate_limited_origin(tmp_path):
    """r1: originator variant claim, rate-limited, unpaid."""
    ledger = ClaimLedger()
    origin = _claim("hotkeyA", round_id="r1", params=VARIANT)
    r1 = _score([origin], ["hotkeyA"], ledger=ledger, round_id="r1")
    assert r1.weights["hotkeyA"] == 1.0
    origin_u = r1.adjudications[0].utility_u
    ledger_path = str(tmp_path / "claim-ledger.json")
    state = {"blocks_since_last_update": 42,
             "weights_rate_limit": 100, "rate_limited": True}

    def not_sent(weights):
        raise V.RateLimitedNotSent(state)

    outcome = V.finalize_round(r1, ledger, ledger_path,
                               str(tmp_path), "r1", not_sent)
    assert outcome["status"] == "rate_limited_not_sent"
    assert outcome["best_paid_recorded"] is False
    return ledger, ledger_path, origin_u


def test_rate_limited_no_phantom_record_copycat_not_blocked(tmp_path):
    ledger, ledger_path, origin_u = _rate_limited_origin(tmp_path)
    loaded = ClaimLedger.load(ledger_path)
    # Ownership recorded, paid record NOT born.
    assert list(loaded.owners.values()) == ["hotkeyA"]
    assert loaded.best_paid == {}
    receipt = json.loads((tmp_path / "r1.weights.json").read_text())
    assert receipt["best_paid_recorded"] is False
    assert receipt["ownership_recorded"] is True
    assert V.reconcile_startup(loaded, ledger_path,
                               str(tmp_path))["reconcile"] == "clean"
    # r2 copycat COMBO: U = origin_u x 1.00015, different
    # fingerprint. A phantom record at origin_u would gate it
    # near_copy_below_record (< +1%); with the split there is no
    # record, so it is judged by the normal mechanism and paid.
    copycat = _claim("hotkeyB", round_id="r2", salt="b")
    r2 = _score([copycat], ["hotkeyB"], ledger=loaded, round_id="r2")
    assert r2.adjudications[0].utility_u == pytest.approx(
        origin_u * 1.00015, rel=1e-3)
    assert r2.adjudications[0].reason == "valid"
    assert r2.weights["hotkeyB"] == 1.0
    assert verify_round_log(r2.log)["ok"]


def test_originator_resubmit_after_rate_limit_paid_record_born(
        tmp_path):
    ledger, ledger_path, origin_u = _rate_limited_origin(tmp_path)
    # Branch from the post-r1 ledger state (copycat branch above
    # is the alternative history): originator resubmits its own
    # fingerprint, paid this time, record born at payment.
    loaded = ClaimLedger.load(ledger_path)
    again = _claim("hotkeyA", round_id="r2", params=VARIANT,
                   salt="a2")
    r2 = _score([again], ["hotkeyA"], ledger=loaded, round_id="r2")
    assert r2.adjudications[0].reason == "valid"
    assert r2.weights["hotkeyA"] == 1.0
    # Log ledger_after is ownership-only; payment ledger carries
    # the record.
    assert "best_paid" not in r2.log["ledger_after"]
    outcome = V.finalize_round(r2, loaded, ledger_path,
                               str(tmp_path), "r2", lambda w: "ok")
    assert outcome["status"] == "set"
    assert outcome["best_paid_recorded"] is True
    after = ClaimLedger.load(ledger_path)
    record = after.best_paid[record_key(NAIVE, "sybil")]
    assert record["hotkey"] == "hotkeyA"
    assert record["u"] == pytest.approx(origin_u)
    receipt = json.loads((tmp_path / "r2.weights.json").read_text())
    assert receipt["ledger_after_payment_hash"] == \
        after.ledger_hash()
    assert V.reconcile_startup(after, ledger_path,
                               str(tmp_path))["reconcile"] == "clean"
    # Chain: r3 ledger_before == r2 receipt after-payment head,
    # and now the copycat +0.015% IS gated by the real record.
    copycat = _claim("hotkeyB", round_id="r3", salt="b")
    r3 = _score([copycat], ["hotkeyB"], ledger=after, round_id="r3")
    assert r3.log["ledger_before_hash"] == \
        receipt["ledger_after_payment_hash"]
    assert r3.adjudications[0].reason == "near_copy_below_record"
    assert r3.weights["hotkeyB"] == 0.0
    assert verify_round_log(r3.log)["ok"]


def test_paid_round_record_and_receipt_crash_recovery(tmp_path):
    ledger = ClaimLedger()
    result = _score([_claim()], ["hotkeyA"], ledger=ledger)
    ledger_path = str(tmp_path / "claim-ledger.json")
    V.finalize_round(result, ledger, ledger_path, str(tmp_path),
                     "r1", lambda w: "ok")
    after = ClaimLedger.load(ledger_path)
    assert after.best_paid[record_key(NAIVE, "sybil")]["hotkey"] \
        == "hotkeyA"
    assert V.reconcile_startup(after, ledger_path,
                               str(tmp_path))["reconcile"] == "clean"
    # Crash window: weights set + receipt written, best-paid save
    # lost (ledger back at ownership-only ledger_after).
    ownership_only = ClaimLedger.from_dict(result.log["ledger_after"])
    ownership_only.save(ledger_path)
    recovered = V.reconcile_startup(
        ClaimLedger.load(ledger_path), ledger_path, str(tmp_path))
    assert recovered["reconcile"] == \
        "recovered_best_paid_from_receipt"
    assert recovered["weights_were_set"] is True
    assert ClaimLedger.load(ledger_path).ledger_hash() == \
        after.ledger_hash()


# --- 4. intra-round spray measured (known limitation) ----------------

def _spray_claims(spray_first=False):
    origin = _claim("origin", params=COMBO, salt="o")
    spray = [_claim(f"spray{i}", salt=f"s{i}",
                    params={"n_bots": 2,
                            "work_per_bot": 0.15 - (i + 1) * 0.0001})
             for i in range(10)]
    return (spray + [origin]) if spray_first else ([origin] + spray)


def test_intra_round_spray_measured_both_orders():
    claims = _spray_claims()
    result = _score(claims, [c.miner_id for c in claims],
                    ledger=ClaimLedger())
    spray_share = sum(v for k, v in result.weights.items()
                      if k.startswith("spray"))
    # Measured 24 Dec fix7 probe; novelty 1, 0.5, 0.25, ... over
    # near-identical U, family cap proportional.
    assert result.weights["origin"] == pytest.approx(
        0.501273, abs=1e-6)
    assert spray_share == pytest.approx(0.498727, abs=1e-6)
    assert verify_round_log(result.log)["ok"]

    claims2 = _spray_claims(spray_first=True)
    result2 = _score(claims2, [c.miner_id for c in claims2],
                     ledger=ClaimLedger())
    spray_share2 = sum(v for k, v in result2.weights.items()
                       if k.startswith("spray"))
    # First-discovery capture: variants first, originator last.
    assert spray_share2 == pytest.approx(0.999509, abs=1e-6)
    assert result2.weights["origin"] == pytest.approx(
        0.000491, abs=1e-6)


# --- 5. aggregate batch caps ------------------------------------------

def test_batch_cap_600_payloads_honest_inside_cap_paid():
    honest = _claim("hotkeyH")
    payloads = [("hotkeyH", json.dumps(honest.core_dict()), "a")]
    payloads += [(f"evil{i}", "x" * 8000, "s") for i in range(599)]
    budget = {"processed": 0, "bytes": 0, "ignored_excess": 0}
    claims, commitments = _reveal_batch(payloads,
                                        batch_budget=budget)
    assert len(claims) == 600  # excess recorded, not dropped
    assert budget["processed"] == V.MAX_CLAIMS_PER_ROUND == 512
    assert budget["ignored_excess"] == 600 - 512
    assert budget["bytes"] <= V.MAX_REVEAL_BYTES_PER_ROUND
    # Excess rows are placeholder invalid_claim (claimed == {}).
    assert all(c.claimed == {} for c in claims[512:])
    commitments[0] = honest.commitment()
    miners = [c.miner_id for c in claims]
    result = score_validator_round(
        NAIVE, claims, commitments, "r1", miner_ids=miners,
        burn_uid="burn", ledger=ClaimLedger(),
        round_nonce="fix7-nonce")
    assert result.weights["hotkeyH"] == 1.0
    assert verify_round_log(result.log)["ok"]


def test_batch_byte_cap_and_round_shared_budget():
    # Byte cap binds before claim cap when payloads are max-size:
    # 512 x 8192 = cap; the 513th max-size reveal is excess even
    # in a later (class, budget) batch sharing the round budget.
    budget = {"processed": 0, "bytes": 0, "ignored_excess": 0}
    claims = []
    payload = "x" * V.MAX_CLAIM_JSON_BYTES
    for batch in range(2):
        _reveal_batch(
            [(f"h{batch}-{i}", payload, "s") for i in range(300)],
            batch_budget=budget, claims=claims)
    assert budget["processed"] == 512
    assert budget["bytes"] == V.MAX_REVEAL_BYTES_PER_ROUND
    assert budget["ignored_excess"] == 88
    assert len(claims) == 600


# --- 6. deep nesting inside 8 KB cap ----------------------------------

@pytest.mark.parametrize("payload", [
    "[" * 4000,
    "[" * 4000 + "]" * 4000,          # exactly 8000 bytes, deep
    '{"a":' * 1000 + "1" + "}" * 1000,
    "[" * 8192,                        # at cap, unclosed
])
def test_deep_nesting_within_cap_isolated_honest_paid(payload):
    assert len(payload) <= V.MAX_CLAIM_JSON_BYTES
    honest = _claim("hotkeyH")
    claims, commitments = _reveal_batch([
        ("evil", payload, "s"),
        ("hotkeyH", json.dumps(honest.core_dict()), "a"),
    ])
    commitments[1] = honest.commitment()
    result = score_validator_round(
        NAIVE, claims, commitments, "r1",
        miner_ids=["evil", "hotkeyH"], burn_uid="burn",
        ledger=ClaimLedger(), round_nonce="fix7-nonce")
    reasons = {a.miner_id: a.reason for a in result.adjudications}
    assert reasons == {"evil": "invalid_claim", "hotkeyH": "valid"}
    assert result.weights["hotkeyH"] == 1.0
    json.dumps(result.log, allow_nan=False)
    assert verify_round_log(result.log)["ok"]
