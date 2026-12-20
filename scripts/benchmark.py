"""Validator throughput benchmark (LOCAL, this machine).

Measures what a validator pays per round: re-execution time per claim
per mechanism, claims/second, a full 64-miner round, and population
scaling. Pure stdlib harness, single thread, wall-clock on the build
VM — labelled local everywhere it is reported; a validator on other
hardware gets different absolute numbers, the scaling shape is the
claim.

Usage: python3 scripts/benchmark.py [output.csv]
"""

from __future__ import annotations

import csv
import os
import platform
import statistics
import sys
import time
from dataclasses import replace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.claims import execute_claim
from gauntlet.grading import STANDARD_BUDGETS
from gauntlet.mechanisms import MECHANISMS

CLASSES = ("sybil", "weight_copy", "collusion", "freerider")
REPS = 20


def _time_claim(pkg, cls, budget, reps=REPS):
    times = []
    for _ in range(reps):
        t0 = time.perf_counter()
        execute_claim(pkg, cls, float(budget))
        times.append(time.perf_counter() - t0)
    return statistics.median(times)


def main() -> None:
    print("GAUNTLET validator benchmark — LOCAL, single thread, "
          f"{platform.machine()} python {platform.python_version()}")
    rows = []
    for mech_name, pkg in MECHANISMS.items():
        for cls in CLASSES:
            for budget in STANDARD_BUDGETS:
                sec = _time_claim(pkg, cls, budget)
                rows.append(dict(mechanism=mech_name, attack_class=cls,
                                 budget=budget,
                                 ms_per_claim=round(sec * 1000, 3),
                                 claims_per_second=round(1 / sec)))
    worst = max(rows, key=lambda r: r["ms_per_claim"])
    median_ms = statistics.median(r["ms_per_claim"] for r in rows)
    print(f"  standard claims measured: {len(rows)} "
          f"(median of {REPS} reps each)")
    print(f"  median ms/claim: {median_ms:.3f} "
          f"({round(1000 / median_ms)} claims/s)")
    print(f"  worst ms/claim: {worst['ms_per_claim']} "
          f"({worst['mechanism']}/{worst['attack_class']}"
          f"@{worst['budget']})")
    # Full round: 64 miners, one claim each, worst mechanism mix.
    pkg = MECHANISMS["hardened-v1"]
    t0 = time.perf_counter()
    for i in range(64):
        execute_claim(pkg, CLASSES[i % 4],
                      float(STANDARD_BUDGETS[i % 3]))
    round_sec = time.perf_counter() - t0
    print(f"  64-miner round re-execution: {round_sec:.3f}s "
          f"({round_sec * 1000 / 64:.2f} ms/claim)")
    # Population scaling: honest_count 40 -> 400 -> 4000.
    for honest in (40, 400, 4000):
        scaled = replace(MECHANISMS["naive-v1"], honest_count=honest)
        sec = _time_claim(scaled, "sybil", 200, reps=5)
        print(f"  population honest={honest}: "
              f"{sec * 1000:.2f} ms/claim")
        rows.append(dict(mechanism=f"naive-v1-honest{honest}",
                         attack_class="sybil", budget=200,
                         ms_per_claim=round(sec * 1000, 3),
                         claims_per_second=round(1 / sec)))
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
        print(f"CSV written: {sys.argv[1]}")


if __name__ == "__main__":
    main()
