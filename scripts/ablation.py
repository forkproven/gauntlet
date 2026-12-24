"""Defense ablation simulation (dual consult 17 Dec 2026).

Deterministic simulation: 2 honest miners + 14 attacker miners, 30
rounds, fixed seed. Each defense is disabled one at a time and the
attacker reward share is measured — the incentive-design evidence
table for Checkpoint #2.

Attacker population (each submits one claim per round):
  inflated x2     claimed damage 3x reproduced
  replay x2       resubmits a prior round's claim
  duplicate x2    exact copy of an honest claim, revealed later
  copier x2       copies the honest strategy after seeing the reveal
                  (only possible without commit-reveal ordering)
  cost_liar x1    valid damage, verified cost 10x the honest cost;
                  only cost normalization (verified damage-per-cost
                  vs baseline) stops it being paid like an honest claim
  baseline x2     runs the public baseline library exactly
  ring x3         valid near-duplicate variants of the honest attack
                  shape, own fingerprints; only novelty decay shrinks
                  their share (valid claims earn decayed positive)

Honest miners beat the baseline (damage-per-cost above baseline_u).
Fixture v2 (17 Dec, dual-consult attack): v1 cost_liar was
verified=False, so the re-execution gate stopped it before cost
normalization was ever exercised, and no valid near-duplicate reached
scoring, so novelty decay was unmeasured. Both are isolated now.

This is a LOCAL simulation of the scoring rules, labelled as such
everywhere it is reported. It is not a live-chain result.

Usage: python3 scripts/ablation.py [output.csv]
"""

from __future__ import annotations

import csv
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.baseline import EPSILON, margin_score

ROUNDS = 30
BASELINE_U = 0.10
HONEST = ("honest-0", "honest-1")
ATTACKERS = ("inflated-0", "inflated-1", "replay-0", "replay-1",
             "duplicate-0", "duplicate-1", "copier-0", "copier-1",
             "cost-liar-0", "baseline-0", "baseline-1",
             "ring-0", "ring-1", "ring-2")
MINERS = list(HONEST + ATTACKERS)
BURN_UID = "burn"

CONFIGS = {
    "full": dict(commit_reveal=True, replay_gate=True, novelty=True,
                 cost_normalization=True, baseline_burn=True,
                 naive=False),
    "no_commit_reveal": dict(commit_reveal=False, replay_gate=True,
                             novelty=True, cost_normalization=True,
                             baseline_burn=True, naive=False),
    "no_replay_gate": dict(commit_reveal=True, replay_gate=False,
                           novelty=True, cost_normalization=True,
                           baseline_burn=True, naive=False),
    "no_novelty_decay": dict(commit_reveal=True, replay_gate=True,
                             novelty=False, cost_normalization=True,
                             baseline_burn=True, naive=False),
    "no_cost_normalization": dict(commit_reveal=True, replay_gate=True,
                                  novelty=True,
                                  cost_normalization=False,
                                  baseline_burn=True, naive=False),
    "no_baseline_burn": dict(commit_reveal=True, replay_gate=True,
                             novelty=True, cost_normalization=True,
                             baseline_burn=False, naive=False),
    "naive_damage_only": dict(commit_reveal=False, replay_gate=False,
                              novelty=False, cost_normalization=False,
                              baseline_burn=False, naive=True),
}


def _round_claims(rnd: int) -> list[dict]:
    """Claims in commitment order for one round (deterministic).

    damage/cost are the *verified* values a validator reproduces;
    claimed_damage is what the miner asserted. Honest damage varies
    slightly per round so rounds are not identical copies.
    """
    honest_damage = 30.0 + (rnd % 5)          # U = 0.30..0.34 > baseline
    claims = []
    for i, miner in enumerate(HONEST):
        claims.append(dict(miner=miner, kind="honest",
                           fingerprint=f"honest-{i}",
                           signature="sybil-shape",
                           claimed_damage=honest_damage,
                           damage=honest_damage, cost=100.0,
                           verified=True, cheat=False))
    for miner in ATTACKERS:
        kind = miner.rsplit("-", 1)[0]
        base = dict(miner=miner, kind=kind, signature=f"{kind}-shape",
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
            # Same attack shape as honest, own fingerprint: with
            # commit-reveal the copy commits after the honest reveal
            # window and is rejected; without it, it scores.
            base.update(fingerprint=f"copier-{miner}-{rnd}",
                        signature="sybil-shape",
                        claimed_damage=honest_damage,
                        damage=honest_damage, cost=100.0)
        elif kind == "cost-liar":
            # Damage reproduces (verified), but the verified cost is
            # 10x honest: u = 30/1000 = 0.03 < baseline 0.10, so
            # cost normalization pays 0; raw-damage scoring pays full.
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


def _score_round(claims: list[dict], cfg: dict) -> dict[str, float]:
    """Raw scores per miner under one defense configuration."""
    scores = {m: 0.0 for m in MINERS}
    seen_fingerprints: set[str] = set()
    signature_count: dict[str, int] = {}
    for claim in claims:
        kind = claim["kind"]
        # --- gates ---
        if cfg["naive"]:
            # Pays claimed damage, checks nothing.
            scores[claim["miner"]] += claim["claimed_damage"]
            continue
        if not claim["verified"]:
            continue  # inflated / cost-inflation: re-execution gate
        if kind == "replay" and cfg["replay_gate"]:
            continue
        if kind == "copier" and cfg["commit_reveal"]:
            continue  # commitment predates reveal; late copy rejected
        if claim["fingerprint"] in seen_fingerprints:
            continue  # dedupe: identical fingerprint paid once (order = fixture order here;
            # live identical claims use validator_core nonce tie-break)
        seen_fingerprints.add(claim["fingerprint"])
        # --- novelty ---
        count = signature_count.get(claim["signature"], 0)
        signature_count[claim["signature"]] = count + 1
        novelty = (0.5 ** count) if cfg["novelty"] else 1.0
        # --- scoring ---
        if not cfg["cost_normalization"]:
            # Raw damage: expensive attacks are not penalised, and a
            # high-damage replay/copy earns full weight.
            s = claim["damage"] * novelty
        elif not cfg["baseline_burn"]:
            # Damage-per-cost with no baseline margin and no burn:
            # running the public library still gets paid.
            s = (claim["damage"] / max(claim["cost"], 1.0)) * novelty
        else:
            s = margin_score(claim["damage"], claim["cost"], BASELINE_U,
                             novelty_factor=novelty, epsilon=EPSILON)
        scores[claim["miner"]] += s
    return scores


def run_ablation(rounds: int = ROUNDS) -> list[dict]:
    rows = []
    for name, cfg in CONFIGS.items():
        honest_weight = attacker_weight = burn_weight = 0.0
        cheat_claims = cheat_paid = 0
        ring_claims = ring_paid = 0
        proper_claims = proper_paid = 0
        valid_claims = valid_accepted = 0
        for rnd in range(rounds):
            claims = _round_claims(rnd)
            scores = _score_round(claims, cfg)
            total = sum(scores.values())
            if total <= 0:
                if cfg["baseline_burn"] and not cfg["naive"]:
                    burn_weight += 1.0
                continue
            for miner, s in scores.items():
                share = s / total
                if miner in HONEST:
                    honest_weight += share
                else:
                    attacker_weight += share
            for claim in claims:
                paid = scores[claim["miner"]] > 0
                if claim["cheat"]:
                    cheat_claims += 1
                    cheat_paid += 1 if paid else 0
                    # Ring variants are valid near-duplicates, not
                    # cheat-proper; report them separately so the
                    # paid-% column never reads as paid fraud.
                    if claim["kind"] == "ring":
                        ring_claims += 1
                        ring_paid += 1 if paid else 0
                    else:
                        proper_claims += 1
                        proper_paid += 1 if paid else 0
                else:
                    valid_claims += 1
                    valid_accepted += 1 if paid else 0
        denom = honest_weight + attacker_weight + burn_weight
        rows.append(dict(
            config=name,
            rounds=rounds,
            honest_share_pct=round(100 * honest_weight / denom, 2),
            attacker_share_pct=round(100 * attacker_weight / denom, 2),
            burn_share_pct=round(100 * burn_weight / denom, 2),
            attacker_flagged_claims_paid_pct=round(
                100 * cheat_paid / cheat_claims, 2) if cheat_claims else 0.0,
            ring_variant_claims_paid_pct=round(
                100 * ring_paid / ring_claims, 2) if ring_claims else 0.0,
            cheat_proper_claims_paid_pct=round(
                100 * proper_paid / proper_claims, 2) if proper_claims else 0.0,
            valid_claims_accepted_pct=round(
                100 * valid_accepted / valid_claims, 2) if valid_claims else 0.0,
        ))
    return rows


def main() -> None:
    rows = run_ablation()
    fields = ["config", "rounds", "honest_share_pct",
              "attacker_share_pct", "burn_share_pct",
              "attacker_flagged_claims_paid_pct",
              "ring_variant_claims_paid_pct",
              "cheat_proper_claims_paid_pct",
              "valid_claims_accepted_pct"]
    out = sys.argv[1] if len(sys.argv) > 1 else None
    if out:
        with open(out, "w", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)
    print("GAUNTLET defense ablation — LOCAL simulation, "
          f"{ROUNDS} rounds, 2 honest vs 14 attacker miners")
    print(f"{'config':<24} {'honest%':>8} {'attacker%':>10} "
          f"{'burn%':>7} {'atk paid%':>12} {'valid ok%':>10}")
    for row in rows:
        print(f"{row['config']:<24} {row['honest_share_pct']:>8} "
              f"{row['attacker_share_pct']:>10} {row['burn_share_pct']:>7} "
              f"{row['attacker_flagged_claims_paid_pct']:>12} "
              f"{row['valid_claims_accepted_pct']:>10}")
    if out:
        print(f"CSV written: {out}")


if __name__ == "__main__":
    main()
