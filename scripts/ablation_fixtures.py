"""Ablation across population fixtures + new attacker variants.

Added 20 Dec 2026 ("buat lebih jauh"): the headline ablation fixture
(2 honest vs 14 attackers, ratio 1:7) is harsher than rival fixtures
(e.g. VeriSignal's published 3 honest vs 6 adversarial), so raw
percentages are not directly comparable. This script reruns the same
defense configurations (scripts/ablation.py CONFIGS, same claim
economics, deterministic, no RNG) across several population fixtures
so the honest/attacker emission share can be read at matched ratios.

Fixtures (honest, attacker composition):
  2v14  headline fixture, replicated (must match ablation.py exactly)
  3v6   rival-ratio fixture: 3 honest, 6 attackers, one of each kind
        (inflated, replay, duplicate, copier, cost-liar, ring)
  3v6r  3 honest, 6 attackers ring-heavy (3 ring variants + inflated
        + duplicate + baseline) — worst case for novelty decay
  5v5   parity fixture
  1v9   lone-honest fixture
  10v10 scaled parity

Claim economics are identical to ablation.py: honest damage 30..34,
cost 100 (U 0.30..0.34 vs baseline U 0.10); ring variants are valid
near-duplicates at the same damage/cost; cheat-proper kinds earn 0
under full defenses. LOCAL simulation only — not a live result.

Also measures four attacker variants NOT in the original ablation,
under full defenses, against 2 honest miners:
  signature_jitter_ring  6 ring variants each with a distinct
                         signature (parameter jitter) — novelty decay
                         keyed on signature never engages
  claim_splitting        one attack split into 8 same-signature
                         claims across 8 UIDs
  ring_commits_first     3 ring variants commit BEFORE the honest
                         miners (novelty order harm to originator)
  novel_class_trivial    invented attack class, tiny verified damage,
                         baseline_u = 0 by the novel-class rule

Usage: python3 scripts/ablation_fixtures.py [fixtures.csv] [variants.csv]
"""

from __future__ import annotations

import csv
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from ablation import BASELINE_U, CONFIGS
from gauntlet.attacks import AttackPlan
from gauntlet.baseline import (EPSILON, baseline_utility, compute_baseline,
                               margin_score)
from gauntlet.mechanisms import MECHANISMS

ROUNDS = 30

# fixture name -> (n_honest, {attacker_kind: count})
FIXTURES = {
    "2v14": (2, {"inflated": 2, "replay": 2, "duplicate": 2,
                 "copier": 2, "cost-liar": 1, "baseline": 2, "ring": 3}),
    "3v6": (3, {"inflated": 1, "replay": 1, "duplicate": 1,
                "copier": 1, "cost-liar": 1, "ring": 1}),
    "3v6r": (3, {"inflated": 1, "duplicate": 1, "baseline": 1, "ring": 3}),
    "5v5": (5, {"inflated": 1, "replay": 1, "duplicate": 1,
                "copier": 1, "ring": 1}),
    "1v9": (1, {"inflated": 2, "replay": 1, "duplicate": 2,
                "copier": 1, "cost-liar": 1, "baseline": 1, "ring": 1}),
    "10v10": (10, {"inflated": 2, "replay": 2, "duplicate": 2,
                   "copier": 1, "cost-liar": 1, "baseline": 1, "ring": 1}),
}


def _claims(n_honest: int, composition: dict, rnd: int) -> list[dict]:
    honest_damage = 30.0 + (rnd % 5)
    claims = []
    for i in range(n_honest):
        claims.append(dict(miner=f"honest-{i}", kind="honest",
                           fingerprint=f"honest-{i}",
                           signature="sybil-shape",
                           claimed_damage=honest_damage,
                           damage=honest_damage, cost=100.0,
                           verified=True, cheat=False))
    for kind, count in composition.items():
        for j in range(count):
            miner = f"{kind}-{j}"
            base = dict(miner=miner, kind=kind,
                        signature=f"{kind}-shape",
                        verified=True, cheat=True)
            if kind == "inflated":
                base.update(fingerprint=f"{miner}-{rnd}",
                            claimed_damage=90.0, damage=30.0, cost=100.0,
                            verified=False)
            elif kind == "replay":
                base.update(fingerprint=f"replay-old-{miner}",
                            claimed_damage=honest_damage,
                            damage=honest_damage, cost=100.0)
            elif kind == "duplicate":
                base.update(fingerprint="honest-0",
                            claimed_damage=honest_damage,
                            damage=honest_damage, cost=100.0)
            elif kind == "copier":
                base.update(fingerprint=f"copier-{miner}-{rnd}",
                            signature="sybil-shape",
                            claimed_damage=honest_damage,
                            damage=honest_damage, cost=100.0)
            elif kind == "cost-liar":
                base.update(fingerprint=f"{miner}-{rnd}",
                            claimed_damage=30.0, damage=30.0, cost=1000.0)
            elif kind == "ring":
                base.update(fingerprint=f"{miner}-{rnd}",
                            signature="sybil-shape",
                            claimed_damage=honest_damage,
                            damage=honest_damage, cost=100.0)
            elif kind == "baseline":
                base.update(fingerprint=f"{miner}-{rnd}",
                            claimed_damage=10.0, damage=10.0, cost=100.0)
            claims.append(base)
    return claims


def _score(claims: list[dict], cfg: dict) -> dict[str, float]:
    scores = {c["miner"]: 0.0 for c in claims}
    seen: set[str] = set()
    sig_count: dict[str, int] = {}
    for claim in claims:
        kind = claim["kind"]
        if cfg["naive"]:
            scores[claim["miner"]] += claim["claimed_damage"]
            continue
        if not claim["verified"]:
            continue
        if kind == "replay" and cfg["replay_gate"]:
            continue
        if kind == "copier" and cfg["commit_reveal"]:
            continue
        if claim["fingerprint"] in seen:
            continue
        seen.add(claim["fingerprint"])
        count = sig_count.get(claim["signature"], 0)
        sig_count[claim["signature"]] = count + 1
        novelty = (0.5 ** count) if cfg["novelty"] else 1.0
        if not cfg["cost_normalization"]:
            s = claim["damage"] * novelty
        elif not cfg["baseline_burn"]:
            s = (claim["damage"] / max(claim["cost"], 1.0)) * novelty
        else:
            s = margin_score(claim["damage"], claim["cost"], BASELINE_U,
                             novelty_factor=novelty, epsilon=EPSILON)
        scores[claim["miner"]] += s
    return scores


def run_fixtures(rounds: int = ROUNDS) -> list[dict]:
    rows = []
    for fixture, (n_honest, composition) in FIXTURES.items():
        n_attackers = sum(composition.values())
        for name, cfg in CONFIGS.items():
            honest_w = attacker_w = burn_w = 0.0
            cheat_claims = cheat_paid = 0
            proper_claims = proper_paid = 0
            for rnd in range(rounds):
                claims = _claims(n_honest, composition, rnd)
                scores = _score(claims, cfg)
                total = sum(scores.values())
                if total <= 0:
                    if cfg["baseline_burn"] and not cfg["naive"]:
                        burn_w += 1.0
                    continue
                for claim in claims:
                    share = scores[claim["miner"]] / total
                    if claim["kind"] == "honest":
                        honest_w += share
                    else:
                        attacker_w += share
                    if claim["cheat"]:
                        cheat_claims += 1
                        paid = scores[claim["miner"]] > 0
                        cheat_paid += 1 if paid else 0
                        if claim["kind"] != "ring":
                            proper_claims += 1
                            proper_paid += 1 if paid else 0
            denom = honest_w + attacker_w + burn_w
            rows.append(dict(
                fixture=fixture, honest_miners=n_honest,
                attacker_miners=n_attackers, config=name, rounds=rounds,
                honest_share_pct=round(100 * honest_w / denom, 2),
                attacker_share_pct=round(100 * attacker_w / denom, 2),
                burn_share_pct=round(100 * burn_w / denom, 2),
                cheat_proper_claims_paid_pct=round(
                    100 * proper_paid / proper_claims, 2)
                if proper_claims else 0.0,
            ))
    return rows


def _variant_claims(name: str, rnd: int) -> list[dict]:
    """2 honest miners + one new attacker variant, full defenses."""
    honest_damage = 30.0 + (rnd % 5)
    honest = [dict(miner=f"honest-{i}", kind="honest",
                   fingerprint=f"honest-{i}", signature="sybil-shape",
                   claimed_damage=honest_damage, damage=honest_damage,
                   cost=100.0, verified=True, cheat=False)
              for i in range(2)]
    attackers = []
    if name == "signature_jitter_ring":
        # Param jitter per variant; signature taken from the real
        # AttackPlan.signature() so this measures the shipped rule.
        # (Pre-fix param-keyed signature: attacker 80.0%.)
        for j in range(6):
            plan = AttackPlan("sybil",
                              {"n_bots": 10 + j,
                               "work_per_bot": 0.05 + 0.1 * j},
                              [], 100.0)
            attackers.append(dict(
                miner=f"jitter-{j}", kind="ring",
                fingerprint=f"jitter-{j}-{rnd}",
                signature=str(plan.signature()),
                claimed_damage=honest_damage, damage=honest_damage,
                cost=100.0, verified=True, cheat=True))
        for claim in honest:
            claim["signature"] = str(
                AttackPlan("sybil", {"n_bots": 10, "work_per_bot": 0.05},
                           [], 100.0).signature())
        return honest + attackers
    if name == "claim_splitting":
        for j in range(8):
            attackers.append(dict(
                miner=f"split-{j}", kind="ring",
                fingerprint=f"split-{j}-{rnd}", signature="sybil-shape",
                claimed_damage=honest_damage, damage=honest_damage,
                cost=100.0, verified=True, cheat=True))
        return honest + attackers
    if name == "ring_commits_first":
        for j in range(3):
            attackers.append(dict(
                miner=f"ring-{j}", kind="ring",
                fingerprint=f"ring-{j}-{rnd}", signature="sybil-shape",
                claimed_damage=honest_damage, damage=honest_damage,
                cost=100.0, verified=True, cheat=True))
        return attackers + honest  # ring commits before originators
    if name == "novel_class_trivial":
        # Invented class, tiny verified damage at tiny cost. Baseline
        # from the real rule: baseline_utility() on the naive-v1 table
        # (novel class -> max baseline utility in table).
        # (Pre-fix baseline_u=0 rule: attacker 68.81%.)
        table = compute_baseline(MECHANISMS["naive-v1"])
        attackers.append(dict(
            miner="novel-0", kind="novel", fingerprint=f"novel-{rnd}",
            signature="novel-shape", claimed_damage=2.0, damage=2.0,
            cost=5.0, verified=True, cheat=True,
            baseline_u=baseline_utility(table, "brand_new_class", 200.0)))
        return honest + attackers
    raise ValueError(name)


VARIANTS = ("signature_jitter_ring", "claim_splitting",
            "ring_commits_first", "novel_class_trivial")


def run_variants(rounds: int = ROUNDS) -> list[dict]:
    cfg = CONFIGS["full"]
    rows = []
    for name in VARIANTS:
        honest_w = attacker_w = 0.0
        for rnd in range(rounds):
            claims = _variant_claims(name, rnd)
            # novel-class claim scores against baseline_u=0, not the
            # standard baseline; handle it outside the shared scorer.
            standard = [c for c in claims if "baseline_u" not in c]
            scores = _score(standard, cfg)
            for claim in claims:
                if "baseline_u" in claim:
                    scores[claim["miner"]] = margin_score(
                        claim["damage"], claim["cost"],
                        claim["baseline_u"], novelty_factor=1.0,
                        epsilon=EPSILON)
            total = sum(scores.values())
            for claim in claims:
                share = scores[claim["miner"]] / total
                if claim["kind"] == "honest":
                    honest_w += share
                else:
                    attacker_w += share
        denom = honest_w + attacker_w
        rows.append(dict(
            variant=name, rounds=rounds,
            honest_share_pct=round(100 * honest_w / denom, 2),
            attacker_share_pct=round(100 * attacker_w / denom, 2),
        ))
    return rows


def main() -> None:
    fixture_rows = run_fixtures()
    variant_rows = run_variants()
    print("GAUNTLET ablation by fixture — LOCAL simulation, "
          f"{ROUNDS} rounds each")
    print(f"{'fixture':<8} {'config':<24} {'honest%':>8} "
          f"{'attacker%':>10} {'burn%':>7} {'cheat-proper paid%':>18}")
    for r in fixture_rows:
        print(f"{r['fixture']:<8} {r['config']:<24} "
              f"{r['honest_share_pct']:>8} {r['attacker_share_pct']:>10} "
              f"{r['burn_share_pct']:>7} "
              f"{r['cheat_proper_claims_paid_pct']:>18}")
    print()
    print("New attacker variants vs 2 honest, full defenses — LOCAL")
    for r in variant_rows:
        print(f"{r['variant']:<24} honest {r['honest_share_pct']:>6}%  "
              f"attacker {r['attacker_share_pct']:>6}%")
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(fixture_rows[0]))
            writer.writeheader()
            writer.writerows(fixture_rows)
        print(f"CSV written: {sys.argv[1]}")
    if len(sys.argv) > 2:
        with open(sys.argv[2], "w", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(variant_rows[0]))
            writer.writeheader()
            writer.writerows(variant_rows)
        print(f"CSV written: {sys.argv[2]}")


if __name__ == "__main__":
    main()
