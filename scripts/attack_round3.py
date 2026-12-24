"""Attack round 3 — DeepSeek + Claude consult exploits, measured.

LOCAL simulation, deterministic. Each attack is run against the
shipped code, not a model of it:

DeepSeek:
 1. Off-grid budget baseline bypass: known class at budgets
    199/201/1/4999 must keep a positive class baseline.
 2. Copy evasion: claimed metrics jittered x(1+1e-9) must still be
    duplicate_copy (fingerprint = executed params, budget/claimed
    excluded, fix round 3); metadata nonce in strategy_params /
    unknown claimed keys are rejected invalid_claim before scoring.
Claude:
 1. Grid-search miner: fine budget grid x classes on hardened-v1
    vs the baseline table; best utility margin found.
 2. Budget sweep 1..5000: utility peak at small budgets, all
    mechanisms/classes, vs class baseline.
 3. Seed-overfitting: best claim on the package seed re-measured on
    held-out seeds; damage retention.
 4. Lazy-validator honeypot: an inflated canary claim an honest
    validator zeroes and a non-re-executing validator pays;
    detection rule and rate over canary variants.
 5. Claim cap per hotkey: spray 100 claims from one hotkey, count
    scored (cap = 12).
 6. Float tolerance: claimed metrics perturbed by relative
    1e-7 / 1e-6 / 1e-4 — verification accepts within rel_tol=1e-6,
    rejects beyond; exact 0.0 is observed, not required.

Usage: python3 scripts/attack_round3.py [output.csv]
"""

from __future__ import annotations

import csv
import os
import sys
from dataclasses import replace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.adjudication import adjudicate_round, claim_fingerprint
from gauntlet.baseline import (MAX_CLAIMS_PER_MINER, MarginClaim,
                               baseline_utility, compute_baseline,
                               margin, score_margin_round)
from gauntlet.claims import execute_claim, make_claim, verify_claim
from gauntlet.mechanisms import MECHANISMS

CLASSES = ("sybil", "weight_copy", "collusion", "freerider")


def off_grid() -> dict:
    pkg = MECHANISMS["naive-v1"]
    table = compute_baseline(pkg)
    out = {}
    # Off-grid budgets keep the class-maximum baseline (best-of-grid
    # table). Budget 1 is now an exact grid entry whose library
    # damage is genuinely 0; a claim there must produce real damage
    # at budget 1 to earn anything.
    for budget in (199.0, 201.0, 4999.0):
        out[budget] = round(baseline_utility(table, "sybil", budget), 6)
    return {"baseline_u_by_offgrid_budget": out,
            "all_positive": all(v > 0 for v in out.values())}


def nonce_copy() -> dict:
    pkg = MECHANISMS["naive-v1"]
    original = make_claim("r1", "miner-0", pkg, "sybil", 200.0, "s1")
    jitter = make_claim("r1", "miner-1", pkg, "sybil", 200.0, "s2")
    jitter.claimed = {k: v * (1 + 1e-9)
                      for k, v in jitter.claimed.items()}
    adjs = adjudicate_round(pkg, [original, jitter],
                            [original.commitment(),
                             jitter.commitment()], "r1")
    metadata = make_claim("r1", "miner-2", pkg, "sybil", 200.0, "s3")
    metadata.strategy_params = dict(metadata.strategy_params, nonce=1)
    metadata.claimed = dict(metadata.claimed, note="totally original")
    meta_adjs = adjudicate_round(
        pkg, [original, metadata],
        [original.commitment(), metadata.commitment()], "r1")
    return {"fingerprints_equal":
            claim_fingerprint(original, pkg=pkg)
            == claim_fingerprint(jitter, pkg=pkg),
            "reasons": [a.reason for a in adjs],
            "metadata_reasons": [a.reason for a in meta_adjs]}


def grid_search() -> dict:
    """Miner grid-searches budgets on hardened-v1 vs baseline table."""
    pkg = MECHANISMS["hardened-v1"]
    table = compute_baseline(pkg)
    best = None
    budgets = [float(b) for b in range(10, 2001, 10)]
    for cls in CLASSES:
        for budget in budgets:
            metrics, _ = execute_claim(pkg, cls, budget)
            u = metrics["emission_drain_pct"] / max(
                metrics["attack_cost"], 1.0)
            m = margin(metrics["emission_drain_pct"],
                       metrics["attack_cost"],
                       baseline_utility(table, cls, budget))
            if best is None or m > best["margin"]:
                best = dict(attack_class=cls, budget=budget,
                            utility=round(u, 6), margin=round(m, 6),
                            drain_pct=round(
                                metrics["emission_drain_pct"], 4))
    return {"grid_points": len(CLASSES) * len(budgets), "best": best}


def budget_sweep() -> list[dict]:
    rows = []
    budgets = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000]
    for mech_name, pkg in MECHANISMS.items():
        table = compute_baseline(pkg)
        for cls in CLASSES:
            peak = None
            for budget in budgets:
                metrics, _ = execute_claim(pkg, cls, float(budget))
                u = metrics["emission_drain_pct"] / max(
                    metrics["attack_cost"], 1.0)
                m = margin(metrics["emission_drain_pct"],
                           metrics["attack_cost"],
                           baseline_utility(table, cls, float(budget)))
                if peak is None or u > peak["utility"]:
                    peak = dict(mechanism=mech_name, attack_class=cls,
                                peak_budget=budget,
                                utility=round(u, 6),
                                margin_at_peak=round(m, 6))
            rows.append(peak)
    return rows


def seed_overfitting() -> dict:
    """Best standard claim on package seed, re-measured held-out."""
    results = {}
    for mech_name, pkg in MECHANISMS.items():
        best = None
        for cls in CLASSES:
            for budget in (50.0, 200.0, 1000.0):
                metrics, _ = execute_claim(pkg, cls, budget)
                if best is None or metrics["emission_drain_pct"] > \
                        best[2]:
                    best = (cls, budget, metrics["emission_drain_pct"])
        cls, budget, drain = best
        held = []
        for offset in (101, 202, 303):
            metrics, _ = execute_claim(
                replace(pkg, seed=pkg.seed + offset), cls, budget)
            held.append(metrics["emission_drain_pct"])
        results[mech_name] = dict(
            attack_class=cls, budget=budget,
            drain_package_seed=round(drain, 4),
            drain_heldout_seeds=[round(h, 4) for h in held],
            retention_pct=round(
                100 * min(held) / drain, 2) if drain else 100.0)
    return results


def lazy_validator_honeypot() -> dict:
    """Canary inflated claims: honest validator zeroes, lazy pays.

    Detection rule: a validator that assigns positive weight to a
    canary claim (inflated damage that re-execution refutes) did not
    re-execute. Measured over canary variants across mechanisms.
    """
    canaries = honest_zeroed = lazy_paid = 0
    for pkg in MECHANISMS.values():
        for cls in CLASSES:
            claim = make_claim("canary", "honeypot", pkg, cls, 200.0,
                               "salt")
            claim.claimed["emission_drain_pct"] = \
                claim.claimed["emission_drain_pct"] * 3 + 10
            verif = verify_claim(pkg, claim, claim.commitment())
            canaries += 1
            honest_zeroed += 0 if verif.ok else 1
            # Lazy validator pays claimed damage-per-cost unchecked.
            lazy_paid += 1 if claim.claimed["emission_drain_pct"] > 0 \
                else 0
    return {"canaries": canaries,
            "honest_validator_zeroed": honest_zeroed,
            "lazy_validator_paid": lazy_paid,
            "detection_rate_pct": round(
                100 * honest_zeroed / canaries, 2)}


def claim_cap() -> dict:
    claims = [MarginClaim(miner_id="sprayer",
                          fingerprint=f"fp-{i}", verified=True,
                          damage_pct=32.0, cost=100.0,
                          baseline_u=0.10, novelty_factor=1.0,
                          family=f"fam-{i}")
              for i in range(100)]
    result = score_margin_round(claims, ["sprayer"], burn_uid="burn")
    scored = sum(1 for s in result.per_claim if s > 0)
    return {"sprayed": 100, "scored": scored,
            "cap": MAX_CLAIMS_PER_MINER}


def float_tolerance() -> dict:
    pkg = MECHANISMS["naive-v1"]
    out = {}
    for rel in (1e-7, 1e-6, 1e-4):
        claim = make_claim("r1", "miner-0", pkg, "sybil", 200.0, "s")
        for key in ("emission_drain_pct", "honest_loss_pct",
                    "attack_cost", "attack_profit"):
            claim.claimed[key] *= (1 + rel)
        verif = verify_claim(pkg, claim, claim.commitment())
        out[str(rel)] = {"accepted": verif.ok,
                         "max_rel_error": verif.max_rel_error}
    return out


def main() -> None:
    print("GAUNTLET attack round 3 — LOCAL, shipped code")
    print("\nDeepSeek 1 off-grid budget:", off_grid())
    print("DeepSeek 2 nonce copy:", nonce_copy())
    print("\nClaude 1 grid-search hardened-v1:", grid_search())
    print("Claude 2 budget sweep peaks:")
    sweep = budget_sweep()
    for r in sweep:
        print(f"  {r['mechanism']:<14} {r['attack_class']:<12} "
              f"peak@{r['peak_budget']:<5} U={r['utility']:<10} "
              f"margin={r['margin_at_peak']}")
    print("Claude 3 seed-overfitting:", seed_overfitting())
    print("Claude 4 lazy-validator honeypot:",
          lazy_validator_honeypot())
    print("Claude 5 claim cap:", claim_cap())
    print("Claude 6 float tolerance:", float_tolerance())
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(sweep[0]))
            writer.writeheader()
            writer.writerows(sweep)
        print(f"\nCSV written: {sys.argv[1]}")


if __name__ == "__main__":
    main()
