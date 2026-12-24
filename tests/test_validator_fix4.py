"""Validator fix round 4 regressions (24 Dec 2026, ChatGPT round-3).

Blocker G fail-open: neurons/validator.py absorbed the ledger,
caught ledger.save() OSError, printed it, and still called
set_weights on chain — paid miners, ownership lost on restart.
Fix pinned here: finalize_round persists round log -> ledger ->
set_weights -> receipt, fail-closed; startup reconciliation
verifies/recovers the log<->ledger hash chain; exclusive ledger
flock refuses a second writer; absolute paths resolved at startup.

Also pinned: fingerprint covers full mechanism package (seed/cost
config), float normalisation (2==2.0, -0.0==0.0, 1e-10 jitter),
non-finite guards before utility/weights, per-claim adjudication
isolation, concurrent absorb first-owner atomicity.
"""

import importlib.util
import json
import math
import os
import subprocess
import sys
import threading
from dataclasses import replace

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.adjudication import (ClaimLedger, adjudicate_round,
                                   claim_fingerprint)
from gauntlet.baseline import MarginClaim, margin, margin_score, \
    score_margin_round
from gauntlet.claims import make_claim
from gauntlet.mechanisms import MECHANISMS
from gauntlet.validator_core import champion_tail, score_validator_round

NAIVE = MECHANISMS["naive-v1"]
COMBO = {"n_bots": 2, "work_per_bot": 0.15}


def _load_validator():
    path = os.path.join(os.path.dirname(__file__), "..",
                        "neurons", "validator.py")
    spec = importlib.util.spec_from_file_location(
        "gauntlet_validator_neuron_fix4", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


V = _load_validator()


def _result(ledger=None, round_id="block-1", miner="hotkeyA"):
    claim = make_claim(round_id, miner, NAIVE, "sybil", 50.0,
                       salt="a", strategy_params=COMBO)
    result = score_validator_round(
        NAIVE, [claim], [claim.commitment()], round_id,
        miner_ids=[miner], burn_uid="burn", ledger=ledger,
        round_nonce="fix4-nonce")
    assert result.weights[miner] == 1.0
    return result


class _Spy:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def __call__(self, weights):
        self.calls.append(dict(weights))
        if self.fail:
            raise RuntimeError("chain rejected")
        return "ok"


# --- G fail-closed ----------------------------------------------------

def test_ledger_save_failure_never_sets_weights(tmp_path, monkeypatch):
    ledger = ClaimLedger()
    result = _result(ledger)
    spy = _Spy()

    def boom(self, path):
        raise OSError("disk full")

    monkeypatch.setattr(ClaimLedger, "save", boom)
    with pytest.raises(V.PersistenceError, match="weights NOT set"):
        V.finalize_round(result, ledger,
                         str(tmp_path / "claim-ledger.json"),
                         str(tmp_path), "block-1", spy)
    assert spy.calls == []  # nobody was paid


def test_log_write_failure_never_sets_weights(tmp_path):
    ledger = ClaimLedger()
    result = _result(ledger)
    spy = _Spy()
    not_a_dir = tmp_path / "file"
    not_a_dir.write_text("x")
    with pytest.raises(V.PersistenceError, match="weights NOT set"):
        V.finalize_round(result, ledger,
                         str(tmp_path / "claim-ledger.json"),
                         str(not_a_dir / "logs"), "block-1", spy)
    assert spy.calls == []


def test_finalize_happy_path_persists_then_pays(tmp_path):
    ledger = ClaimLedger()
    result = _result(ledger)
    spy = _Spy()
    ledger_path = str(tmp_path / "claim-ledger.json")
    out = V.finalize_round(result, ledger, ledger_path,
                           str(tmp_path), "block-1", spy)
    assert spy.calls == [{"hotkeyA": 1.0}]
    assert ClaimLedger.load(ledger_path).owners == ledger.owners
    assert list(ledger.owners.values()) == ["hotkeyA"]
    assert os.path.exists(tmp_path / "block-1.json")
    assert os.path.exists(tmp_path / "block-1.weights.json")
    rec = V.reconcile_startup(ClaimLedger.load(ledger_path),
                              ledger_path, str(tmp_path))
    assert rec["reconcile"] == "clean"
    assert out["weights_set"] is True


def test_crash_after_log_before_ledger_recovers(tmp_path):
    # Simulate crash between step 1 (log) and step 2 (ledger):
    # log on disk, ledger file still at ledger_before state.
    ledger = ClaimLedger()
    result = _result(ledger)
    ledger_path = str(tmp_path / "claim-ledger.json")
    ClaimLedger().save(ledger_path)  # ledger_before persisted state
    V.atomic_write_json(str(tmp_path / "block-1.json"), result.log)
    fresh = ClaimLedger.load(ledger_path)
    assert fresh.owners == {}
    rec = V.reconcile_startup(fresh, ledger_path, str(tmp_path))
    assert rec["reconcile"] == "recovered_ledger_from_log"
    assert rec["weights_were_set"] is False
    assert list(fresh.owners.values()) == ["hotkeyA"]
    assert ClaimLedger.load(ledger_path).owners == fresh.owners


def test_crash_after_ledger_before_receipt_refuses_start(tmp_path):
    ledger = ClaimLedger()
    result = _result(ledger)
    ledger_path = str(tmp_path / "claim-ledger.json")
    spy = _Spy(fail=True)  # set_weights outcome unknown/failed
    with pytest.raises(RuntimeError, match="chain rejected"):
        V.finalize_round(result, ledger, ledger_path,
                         str(tmp_path), "block-1", spy)
    # Log+ledger persisted, no receipt: startup must refuse...
    with pytest.raises(SystemExit, match="no weights receipt"):
        V.reconcile_startup(ClaimLedger.load(ledger_path),
                            ledger_path, str(tmp_path))
    # ...until the operator acknowledges after checking the chain.
    rec = V.reconcile_startup(ClaimLedger.load(ledger_path),
                              ledger_path, str(tmp_path),
                              acknowledge_unreceipted=True)
    assert rec["reconcile"] == "unreceipted_acknowledged"


def test_diverged_ledger_refuses_start(tmp_path):
    ledger = ClaimLedger()
    result = _result(ledger)
    ledger_path = str(tmp_path / "claim-ledger.json")
    V.finalize_round(result, ledger, ledger_path, str(tmp_path),
                     "block-1", _Spy())
    diverged = ClaimLedger(owners={"deadbeef": "someoneElse"})
    with pytest.raises(SystemExit, match="diverged"):
        V.reconcile_startup(diverged, ledger_path, str(tmp_path))


def test_broken_log_chain_refuses_start(tmp_path):
    ledger = ClaimLedger()
    r1 = _result(ledger, round_id="block-1")
    ledger_path = str(tmp_path / "claim-ledger.json")
    V.finalize_round(r1, ledger, ledger_path, str(tmp_path),
                     "block-1", _Spy())
    # Second log whose ledger_before does not chain from r1.
    r2 = _result(ClaimLedger(), round_id="block-2")
    V.atomic_write_json(str(tmp_path / "block-2.json"), r2.log)
    # Make mtime order deterministic: block-2 newest.
    os.utime(tmp_path / "block-2.json",
             (os.path.getmtime(tmp_path / "block-1.json") + 10,) * 2)
    with pytest.raises(SystemExit, match="chain broken"):
        V.reconcile_startup(ClaimLedger.load(ledger_path),
                            ledger_path, str(tmp_path))


def test_second_writer_lock_refused_same_process(tmp_path):
    ledger_path = str(tmp_path / "claim-ledger.json")
    fd = V.acquire_ledger_lock(ledger_path)
    try:
        with pytest.raises(SystemExit, match="already locked"):
            V.acquire_ledger_lock(ledger_path)
    finally:
        os.close(fd)
    fd2 = V.acquire_ledger_lock(ledger_path)  # released: ok again
    os.close(fd2)


def test_second_writer_lock_refused_other_process(tmp_path):
    ledger_path = str(tmp_path / "claim-ledger.json")
    fd = V.acquire_ledger_lock(ledger_path)
    code = (
        "import importlib.util,sys;"
        "spec=importlib.util.spec_from_file_location('v',"
        f"{os.path.join(os.path.dirname(__file__), '..', 'neurons', 'validator.py')!r});"
        "m=importlib.util.module_from_spec(spec);"
        "spec.loader.exec_module(m);"
        f"m.acquire_ledger_lock({ledger_path!r})")
    try:
        proc = subprocess.run([sys.executable, "-c", code],
                              capture_output=True, text=True,
                              timeout=60)
    finally:
        os.close(fd)
    assert proc.returncode != 0
    assert "already locked" in (proc.stderr + proc.stdout)


def test_ledger_path_absolute_despite_cwd(tmp_path, monkeypatch):
    # Relative ledger/log paths resolve once to absolute; changing
    # cwd afterwards cannot redirect persistence to a fresh ledger.
    monkeypatch.chdir(tmp_path)
    ledger_path = os.path.abspath("logs/claim-ledger.json")
    log_dir = os.path.abspath("logs")
    ledger = ClaimLedger()
    result = _result(ledger)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    V.finalize_round(result, ledger, ledger_path, log_dir,
                     "block-1", _Spy())
    assert os.path.exists(tmp_path / "logs" / "claim-ledger.json")
    assert not os.path.exists(elsewhere / "logs")


# --- ChatGPT follow-up questions --------------------------------------

def test_fingerprint_covers_mechanism_seed_and_cost_config():
    claim = make_claim("r1", "hotkeyA", NAIVE, "sybil", 50.0,
                       salt="a", strategy_params=COMBO)
    base = claim_fingerprint(claim, pkg=NAIVE)
    assert claim_fingerprint(claim, pkg=replace(NAIVE, seed=9999)) \
        != base
    assert claim_fingerprint(
        claim, pkg=replace(NAIVE, stake_required=9.0)) != base
    assert claim_fingerprint(
        claim, pkg=replace(NAIVE, work_weight=9.0)) != base
    assert claim_fingerprint(claim, pkg=NAIVE) == base


def test_float_normalisation_identical_execution_same_fingerprint():
    def fp(params):
        claim = make_claim("r1", "hotkeyA", NAIVE, "sybil", 50.0,
                           salt="a", strategy_params=COMBO)
        return claim_fingerprint(claim, pkg=NAIVE,
                                 executed_params=params)
    a = fp({"n_bots": 2, "work_per_bot": 0.15,
            "compute_units": 10})
    assert fp({"n_bots": 2.0, "work_per_bot": 0.1500000001,
               "compute_units": 10.0}) == a
    assert fp({"n_bots": 2, "work_per_bot": 0.1499,
               "compute_units": 10}) != a  # genuine near-copy
    neg_zero = fp({"n_bots": 2, "work_per_bot": -0.0,
                   "compute_units": 10})
    pos_zero = fp({"n_bots": 2, "work_per_bot": 0.0,
                   "compute_units": 10})
    assert neg_zero == pos_zero


@pytest.mark.parametrize("damage,cost,base,novelty", [
    (float("inf"), 1.0, 0.0, 1.0),
    (float("nan"), 1.0, 0.0, 1.0),
    (10.0, float("inf"), 0.0, 1.0),
    (10.0, 1.0, float("nan"), 1.0),
    (10.0, 1.0, 0.0, float("inf")),
    (10.0, 1.0, 0.0, float("nan")),
])
def test_nonfinite_never_reaches_utility_or_weights(
        damage, cost, base, novelty):
    assert margin(damage, cost, base) == 0.0 or novelty != novelty \
        or not math.isfinite(novelty)
    assert margin_score(damage, cost, base, novelty) == 0.0
    claim = MarginClaim(miner_id="m", fingerprint="f", verified=True,
                        damage_pct=damage, cost=cost, baseline_u=base,
                        novelty_factor=novelty, family="sybil")
    result = score_margin_round([claim], ["m"], "burn")
    assert result.burn is True
    assert all(math.isfinite(w) for w in result.weights.values())
    finals, _ = champion_tail([float("inf"), float("nan"), 1.0],
                              ["a", "b", "c"])
    assert finals[0] == 0.0 and finals[1] == 0.0
    assert all(math.isfinite(f) for f in finals)


def test_per_claim_isolation_adjudication_error(monkeypatch):
    honest = make_claim("r1", "hotkeyA", NAIVE, "sybil", 50.0,
                        salt="a", strategy_params=COMBO)
    bad = make_claim("r1", "hotkeyB", NAIVE, "collusion", 50.0,
                     salt="b",
                     strategy_params={"ring_size": 3,
                                      "work_each": 0.15})
    import gauntlet.adjudication as adj_mod
    real = adj_mod.adjudicate_claim

    def exploding(pkg, claim, commitment, round_id, **kw):
        if claim.miner_id == "hotkeyB":
            raise RuntimeError("unanticipated per-claim breakage")
        return real(pkg, claim, commitment, round_id, **kw)

    monkeypatch.setattr(adj_mod, "adjudicate_claim", exploding)
    out = adjudicate_round(
        NAIVE, [bad, honest],
        [bad.commitment(), honest.commitment()], "r1",
        ledger=ClaimLedger())
    assert out[0].ok is False and out[0].reason == "invalid_claim"
    assert "isolated per claim" in out[0].detail
    assert out[1].ok is True  # honest claim unaffected


def test_concurrent_absorb_first_owner_atomic():
    ledger = ClaimLedger()
    result = _result(ClaimLedger())
    adj = result.adjudications[0]
    # 16 threads race to absorb the same fingerprint for different
    # miners: exactly one owner, never torn/duplicated.
    adjs = []
    for i in range(16):
        clone = replace(adj, miner_id=f"miner-{i}")
        adjs.append(clone)
    threads = [threading.Thread(
        target=ledger.absorb, args=([a],), kwargs={"only_paid": True})
        for a in adjs]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(ledger.owners) == 1
    assert list(ledger.owners.values())[0].startswith("miner-")
