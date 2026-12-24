"""Regression tests for attack round 3 (DeepSeek + Claude consults).

DeepSeek: off-grid budget baseline bypass; exact-copy metadata nonce.
Claude: grid-search vs best-of-grid baseline, budget sweep peaks,
seed-overfitting retention, lazy-validator honeypot, per-hotkey
claim cap, float tolerance.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..",
                                "scripts"))

from attack_round3 import (budget_sweep, claim_cap, float_tolerance,
                           grid_search, lazy_validator_honeypot,
                           nonce_copy, off_grid, seed_overfitting)


def test_off_grid_budget_keeps_positive_class_baseline():
    out = off_grid()
    assert out["all_positive"] is True
    # Class maximum over the best-of-grid table, not zero.
    assert out["baseline_u_by_offgrid_budget"][201.0] > 1.0


def test_nonce_metadata_copy_is_duplicate():
    # Fix round 3: claimed-jitter copy is duplicate_copy via the
    # executed-parameter fingerprint; metadata-nonce copy is
    # rejected invalid_claim (unknown claimed key / params key).
    out = nonce_copy()
    assert out["fingerprints_equal"] is True
    assert out["reasons"] == ["valid", "duplicate_copy"]
    assert out["metadata_reasons"] == ["valid", "invalid_claim"]


def test_grid_search_cannot_beat_best_of_grid_baseline():
    out = grid_search()
    assert out["grid_points"] == 800
    # Within the public library, no grid point earns a margin on
    # hardened-v1: the baseline is the best of the same grid.
    assert out["best"]["margin"] == 0.0


def test_budget_sweep_peaks_earn_no_margin():
    for row in budget_sweep():
        assert row["margin_at_peak"] == 0.0, row


def test_seed_overfitting_retention_high():
    for mech, row in seed_overfitting().items():
        assert row["retention_pct"] > 90.0, (mech, row)


def test_lazy_validator_honeypot_detects():
    out = lazy_validator_honeypot()
    assert out["honest_validator_zeroed"] == out["canaries"] == 12
    assert out["detection_rate_pct"] == 100.0


def test_claim_cap_per_hotkey():
    out = claim_cap()
    assert out["sprayed"] == 100
    assert out["scored"] == out["cap"] == 12


def test_float_tolerance_not_exact_zero():
    out = float_tolerance()
    assert out["1e-07"]["accepted"] is True
    assert out["1e-06"]["accepted"] is True
    assert out["0.0001"]["accepted"] is False
