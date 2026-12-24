#!/usr/bin/env python3
"""Recompute a published GAUNTLET round log — one command.

    python3 scripts/verify_round.py round-log.json

Exit 0 and prints MATCH when adjudication + margin-over-baseline +
novelty + family cap + champion/tail + burn recompute to the exact
published weight vector from the log's embedded package and claims.
No SDK, no chain, stdlib only.
"""

import json
import os
import sys

sys.path.insert(0, os.path.normpath(
    os.path.join(os.path.dirname(__file__), "..")))

from gauntlet.validator_core import verify_round_log  # noqa: E402


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    with open(sys.argv[1]) as f:
        log = json.load(f)
    result = verify_round_log(log)
    if result["ok"]:
        print(f"MATCH round={log['round_id']} burn={result['burn']} "
              f"weights={json.dumps(result['weights'], sort_keys=True)}")
        return 0
    print("MISMATCH")
    for m in result["mismatches"]:
        print(f"  {m}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
