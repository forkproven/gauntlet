"""Validator fix round 5 regressions (24 Dec 2026, ChatGPT round-4).

Blocker: reconcile_startup with a NON-EMPTY ledger and NO round
logs only warned and let the validator score on — deleting every
log (or pointing --log-dir at an empty/wrong directory) silently
skipped weights-receipt and hash-chain verification while
fingerprint ownership persisted. Reproduced before the fix:
ledger with 1 owner + empty log dir -> startup allowed with
{"reconcile": "no_round_logs", "warning": ...}.

Fix pinned here: non-empty ledger + no logs refuses startup;
empty ledger + no logs is a fresh install; the only way past is
the explicit --acknowledge-missing-round-history "<reason>"
(no env/config default), recorded in startup output. Also:
round logs are ordered by their contents (block / block-<n>
round id / timestamp), mtime only last-resort, and content
order disagreeing with the hash chain refuses; ledger lock and
save canonicalise via realpath so symlink aliases share one
lock and one physical ledger.
"""

import importlib.util
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.adjudication import ClaimLedger
from gauntlet.claims import make_claim
from gauntlet.mechanisms import MECHANISMS
from gauntlet.validator_core import score_validator_round

NAIVE = MECHANISMS["naive-v1"]
COMBO = {"n_bots": 2, "work_per_bot": 0.15}


def _load_validator():
    path = os.path.join(os.path.dirname(__file__), "..",
                        "neurons", "validator.py")
    spec = importlib.util.spec_from_file_location(
        "gauntlet_validator_neuron_fix5", path)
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
        round_nonce="fix5-nonce")
    assert result.weights[miner] == 1.0
    return result


class _Spy:
    def __init__(self):
        self.calls = []

    def __call__(self, weights):
        self.calls.append(dict(weights))
        return "ok"


def _paid_round(tmp_path, round_id="block-1"):
    """One finalized paid round: log + ledger + receipt on disk."""
    ledger = ClaimLedger()
    result = _result(ledger, round_id=round_id)
    ledger_path = str(tmp_path / "claim-ledger.json")
    V.finalize_round(result, ledger, ledger_path, str(tmp_path),
                     round_id, _Spy())
    assert len(ledger.owners) == 1
    return ledger, ledger_path


# --- missing-history blocker -------------------------------------------

def test_nonempty_ledger_all_logs_deleted_refuses_start(tmp_path):
    ledger, ledger_path = _paid_round(tmp_path)
    os.unlink(tmp_path / "block-1.json")
    os.unlink(tmp_path / "block-1.weights.json")
    with pytest.raises(SystemExit, match="no round logs"):
        V.reconcile_startup(ClaimLedger.load(ledger_path),
                            ledger_path, str(tmp_path))


def test_missing_history_refusal_never_sets_weights(tmp_path):
    # DeepSeek round-4 condition: the missing-history scenario
    # must prove set_weights is NOT called (spy 0 calls), not
    # merely that startup raises. Mirror the live startup gate:
    # reconcile first, finalize/pay only if reconcile returns.
    ledger, ledger_path = _paid_round(tmp_path)
    os.unlink(tmp_path / "block-1.json")
    os.unlink(tmp_path / "block-1.weights.json")
    spy = _Spy()
    result = _result(ClaimLedger.load(ledger_path),
                     round_id="block-2")
    with pytest.raises(SystemExit, match="no round logs"):
        V.reconcile_startup(ClaimLedger.load(ledger_path),
                            ledger_path, str(tmp_path))
        V.finalize_round(result, ledger, ledger_path,
                         str(tmp_path), "block-2", spy)
    assert spy.calls == []  # nobody was paid on missing history


def test_nonempty_ledger_wrong_empty_log_dir_refuses_start(tmp_path):
    # Operator misconfiguration: --log-dir points at a fresh empty
    # directory while the real ledger holds ownership.
    ledger, ledger_path = _paid_round(tmp_path)
    wrong = tmp_path / "wrong-logs"
    wrong.mkdir()
    with pytest.raises(SystemExit, match="wrong directory"):
        V.reconcile_startup(ClaimLedger.load(ledger_path),
                            ledger_path, str(wrong))


def test_nonempty_ledger_missing_log_dir_refuses_start(tmp_path):
    ledger, ledger_path = _paid_round(tmp_path)
    with pytest.raises(SystemExit, match="no round logs"):
        V.reconcile_startup(ClaimLedger.load(ledger_path),
                            ledger_path,
                            str(tmp_path / "does-not-exist"))


def test_empty_ledger_no_logs_is_fresh_install(tmp_path):
    ledger_path = str(tmp_path / "claim-ledger.json")
    ClaimLedger().save(ledger_path)
    rec = V.reconcile_startup(ClaimLedger.load(ledger_path),
                              ledger_path, str(tmp_path))
    assert rec["reconcile"] == "no_round_logs_fresh_install"
    assert rec["ledger_owners"] == 0
    assert rec["warning"] is None


def test_missing_history_explicit_acknowledgement_with_reason(tmp_path):
    ledger, ledger_path = _paid_round(tmp_path)
    os.unlink(tmp_path / "block-1.json")
    os.unlink(tmp_path / "block-1.weights.json")
    rec = V.reconcile_startup(
        ClaimLedger.load(ledger_path), ledger_path, str(tmp_path),
        acknowledge_missing_history="logs lost in disk failure "
        "2026-12-24; on-chain weights verified manually")
    assert rec["reconcile"] == "missing_history_acknowledged"
    assert rec["ledger_owners"] == 1
    assert "WITHOUT" in rec["warning"]
    assert "disk failure" in \
        rec["acknowledge_missing_history_reason"]


def test_missing_history_blank_reason_still_refuses(tmp_path):
    ledger, ledger_path = _paid_round(tmp_path)
    os.unlink(tmp_path / "block-1.json")
    os.unlink(tmp_path / "block-1.weights.json")
    for blank in ("", "   "):
        with pytest.raises(SystemExit, match="no round logs"):
            V.reconcile_startup(
                ClaimLedger.load(ledger_path), ledger_path,
                str(tmp_path), acknowledge_missing_history=blank)


def test_nonempty_ledger_with_intact_history_still_clean(tmp_path):
    # No regression: logs present + chain matches + receipt = clean.
    ledger, ledger_path = _paid_round(tmp_path)
    rec = V.reconcile_startup(ClaimLedger.load(ledger_path),
                              ledger_path, str(tmp_path))
    assert rec["reconcile"] == "clean"
    assert rec["ledger_owners"] == 1


# --- content order, not mtime ------------------------------------------

def test_log_order_from_contents_survives_mtime_reversal(tmp_path):
    # Two chained rounds; then scramble mtimes as a backup restore
    # would. Content order (block-1 -> block-2) must still win.
    ledger = ClaimLedger()
    ledger_path = str(tmp_path / "claim-ledger.json")
    r1 = _result(ledger, round_id="block-1")
    V.finalize_round(r1, ledger, ledger_path, str(tmp_path),
                     "block-1", _Spy())
    r2 = _result(ledger, round_id="block-2")
    V.finalize_round(r2, ledger, ledger_path, str(tmp_path),
                     "block-2", _Spy())
    t1 = os.path.getmtime(tmp_path / "block-1.json")
    os.utime(tmp_path / "block-2.json", (t1 - 3600,) * 2)
    os.utime(tmp_path / "block-1.json", (t1 + 3600,) * 2)
    rec = V.reconcile_startup(ClaimLedger.load(ledger_path),
                              ledger_path, str(tmp_path))
    assert rec["reconcile"] == "clean"
    assert rec["round_id"] == "block-2"


def test_content_order_disagreeing_with_chain_refuses(tmp_path):
    # Chain order on disk is block-2 then block-1 (mtime agrees),
    # but content order says block-1 first and the hash chain does
    # not hold in that order: refuse, never reorder by mtime to
    # make it look consistent.
    ledger = ClaimLedger()
    ledger_path = str(tmp_path / "claim-ledger.json")
    r_first = _result(ledger, round_id="block-2")
    V.finalize_round(r_first, ledger, ledger_path, str(tmp_path),
                     "block-2", _Spy())
    r_second = _result(ledger, round_id="block-1")
    V.finalize_round(r_second, ledger, ledger_path, str(tmp_path),
                     "block-1", _Spy())
    with pytest.raises(SystemExit, match="chain broken"):
        V.reconcile_startup(ClaimLedger.load(ledger_path),
                            ledger_path, str(tmp_path))


# --- realpath: symlink alias = same lock, same physical ledger ---------

def test_symlink_alias_shares_ledger_lock(tmp_path):
    real = tmp_path / "claim-ledger.json"
    ClaimLedger(owners={"fp": "hotkeyA"}).save(str(real))
    alias = tmp_path / "alias-ledger.json"
    os.symlink(real, alias)
    fd = V.acquire_ledger_lock(str(real))
    try:
        with pytest.raises(SystemExit, match="already locked"):
            V.acquire_ledger_lock(str(alias))
    finally:
        os.close(fd)


def test_save_through_symlink_updates_physical_ledger(tmp_path):
    real = tmp_path / "claim-ledger.json"
    ClaimLedger().save(str(real))
    alias = tmp_path / "alias-ledger.json"
    os.symlink(real, alias)
    ClaimLedger(owners={"fp": "hotkeyA"}).save(str(alias))
    assert os.path.islink(alias)  # symlink not replaced by a file
    assert ClaimLedger.load(str(real)).owners == {"fp": "hotkeyA"}
