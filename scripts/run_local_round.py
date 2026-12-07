#!/usr/bin/env python3
"""One-command local GAUNTLET run — no chain, no SDK needed.

Runs a full round (attack -> commit -> reveal -> re-execution -> scoring
-> grading) against every reference mechanism, writes the measured results
to results/local_round_results.json and the public robustness reports to
results/reports/, and prints the headline table.

    python scripts/run_local_round.py
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.grading import render_report
from gauntlet.mechanisms import MECHANISMS
from gauntlet.round import run_local_round

OUT_DIR = os.path.join(os.path.dirname(__file__), "..", "results")


def main() -> None:
    os.makedirs(os.path.join(OUT_DIR, "reports"), exist_ok=True)
    all_results = {}
    print(f"{'mechanism':<14} {'grade':<6} {'worst class':<12} "
          f"{'worst drain':>11} {'claims ok':>9}")
    print("-" * 60)
    for name, pkg in MECHANISMS.items():
        result = run_local_round(pkg, round_id=f"local-{name}",
                                 miner_ids=[f"miner-{i}" for i in range(4)])
        per_class = result.grade["per_class"]
        worst_cls = max(per_class.items(),
                        key=lambda kv: kv[1]["worst_drain_pct"])
        ok = sum(1 for v in result.verifications if v.ok)
        print(f"{name:<14} {result.grade['overall_grade']:<6} "
              f"{worst_cls[0]:<12} {worst_cls[1]['worst_drain_pct']:>10.2f}% "
              f"{ok:>6}/{len(result.claims)}")
        all_results[name] = {
            "grade": result.grade,
            "weights": result.weights,
            "claims": [
                {
                    "miner": c.miner_id,
                    "attack_class": c.attack_class,
                    "budget": c.budget,
                    "claimed": c.claimed,
                    "verified": v.ok,
                    "score": s.score,
                }
                for c, v, s in zip(result.claims, result.verifications,
                                   result.scored)
            ],
        }
        with open(os.path.join(OUT_DIR, "reports", f"{name}.md"),
                  "w") as f:
            f.write(render_report(name, result.grade))
    out = os.path.normpath(os.path.join(OUT_DIR, "local_round_results.json"))
    with open(out, "w") as f:
        json.dump(all_results, f, indent=2)
    print(f"\nfull results -> {out}")


if __name__ == "__main__":
    main()
