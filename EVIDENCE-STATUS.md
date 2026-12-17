# GAUNTLET evidence status — 17 Dec 2026

Every claim labelled: **VERIFIED LIVE** (current chain evidence),
**VERIFIED LOCAL** (reproducible from this repo), **HISTORICAL**
(true when measured, not re-verified since), **BLOCKED** (attempted,
exact failure recorded), **PLANNED** (not done yet). No number in the
Checkpoint #2 report may carry a stronger label than it has here.

| Claim | Label | Evidence |
|---|---|---|
| Subnet NetUID 688 exists on Bittensor testnet, miner1 UID 1, validator1 UID 2 | HISTORICAL (8 Dec) | Created block 8,611,008; `CHECKLIST-SUBMIT.md` |
| Owner weights committed/revealed and effective on-chain (`Weights[688] = [(0, [(1, 65535)])]`, miner1 incentive/consensus 65535) | HISTORICAL (8 Dec, blocks 8,615,398–8,616,920) | README "Live status"; chain storage + consensus outputs |
| Current-build (adjudication + baseline/burn) live rounds on NetUID 688, 2 validator rows, hyperparameter snapshot | **BLOCKED** — 0/3 rounds run | 16 Dec: testnet chain TLS timeout on every attempt from the build VM (60/60 connect failures, then retry loops); no hyperparams read, no stake moved, no live table. Do not claim live for the current build |
| Deterministic harness, commit–reveal, validator re-execution (max relative error 0.0) | VERIFIED LOCAL | `tests/` — 47/47 passing, 0 skipped (17 Dec) |
| Adjudication semantics: valid exploit positive; inflated / replay / duplicate-copy / cost-inflation zero with distinct reasons | VERIFIED LOCAL | `gauntlet/adjudication.py`, `tests/test_adjudication.py` |
| Baseline attacker + margin-over-baseline + dedupe + burn rule (equal/worse/within-epsilon = 0, above epsilon positive, all-fail = burn, identical paid once to earliest commitment, invalid burn destination = error) | VERIFIED LOCAL (17 Dec) | `gauntlet/baseline.py`, `tests/test_baseline.py` (13 tests) |
| Defense ablation: full honest 100% / attacker 0% / cheat paid 0%; naive damage-only attacker 86.84% | VERIFIED LOCAL simulation (17 Dec) — **not** a live result | `scripts/ablation.py`, `results/ablation-2026-12-17.csv`, `tests/test_ablation.py` |
| Mechanism grades naive-v1 F / stake-mid-v1 F / hardened-v1 B, 12/12 claims verified per mechanism | VERIFIED LOCAL | `scripts/run_local_round.py`, `results/local_round_results.json`, `results/reports/` |
| Local dry-run of P0 logic: 3 rounds, 12 honest + 4 injected cheats each, two validator identities identical verdicts | VERIFIED LOCAL (16 Dec) — explicitly not live | P0 status record, 16 Dec |
| Coldkey balance τ0.010664127 | HISTORICAL (8 Dec) | README "Live status" |
| Live table with block refs + validator1 permit + Weights storage readback for the current build | PLANNED (P0, gate 18 Dec 12:00 WIB; localnet fallback labelled as such if chain stays unreachable) | `scripts/p0_live_rounds.py` ready |
| Deck (9 slides) + 3-minute video + Checkpoint #2 report | PLANNED (deck/video 20 Dec, freeze 21 Dec, submit 22 Dec before 12:00 WIB) | — |

Reproduce the local evidence:

```bash
python3 scripts/run_local_round.py
python3 scripts/ablation.py results/ablation-2026-12-17.csv
python3 -m pytest tests/               # 47 tests
```
