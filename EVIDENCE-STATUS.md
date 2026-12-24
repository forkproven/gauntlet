# GAUNTLET evidence status — 24 Dec 2026

Every claim labelled: **VERIFIED LIVE** (current chain evidence),
**VERIFIED LOCAL** (reproducible from this repo), **HISTORICAL**
(true when measured, not re-verified since), **BLOCKED** (attempted,
exact failure recorded), **PLANNED** (not done yet). No number in the
Checkpoint #2 report may carry a stronger label than it has here.

| Claim | Label | Evidence |
|---|---|---|
| Subnet NetUID 688 exists on Bittensor testnet, miner1 UID 1, validator1 UID 2 | HISTORICAL (8 Dec) | Created block 8,611,008; `CHECKLIST-SUBMIT.md` |
| Owner weights committed/revealed and effective on-chain (`Weights[688] = [(0, [(1, 65535)])]`, miner1 incentive/consensus 65535) | HISTORICAL (8 Dec, blocks 8,615,398–8,616,920) | README "Live status"; chain storage + consensus outputs |
| Current-build (adjudication + baseline/burn) live rounds on NetUID 688, 2 validator rows | **BLOCKED** — 0/3 rounds run | 16/17/19 Dec TLS timeouts; 20 Dec probe reached block 8,699,164, P0 connected block 8,699,184 and read hyperparams (tempo 360, commit-reveal weights enabled, min_allowed_weights 1, immunity 5000, weights_rate_limit 100, max_validators 64, subnet_is_active False), then tunnel died; stake skipped, move failed, no funds moved, retry 20/20 timeout. Do not claim live for the current build |
| Deterministic harness, commit–reveal, validator re-execution (max relative error 0.0) | VERIFIED LOCAL | `tests/` — 88/88 passing, 0 failed, 0 skipped (re-run 24 Dec; 66 pre-fix + 22 validator-core) |
| Validator mechanism wired into live path: margin over multi-seed baseline + novelty ×0.5 + family cap + champion/tail 70/30 + burn in `gauntlet/validator_core.py`, used by `neurons/validator.py`, `scripts/p0_live_rounds.py`, local round; miner `strategy_params` whitelisted/bounded (work ≤0.15, copied frac ≤1.0, compute floored at library default); commitments keyed per hotkey; axon loopback opt-in only; recomputable round log + `scripts/verify_round.py` MATCH/tamper tests | VERIFIED LOCAL (24 Dec) — **not** live | `tests/test_validator_core.py` (22 tests); library-only round burns, tuned params paid, champion/tail 0.70/0.30 measured |
| Ring originator capture re-measured after fix: same-family ring-commits-first fixture unchanged 90.32% (family cap scales proportionally; no independent tail family — identical first claims indistinguishable from first discovery); honest miners in an independent family: ring tail-capped at 30.00%, honest champion 70.00% | VERIFIED LOCAL simulation (24 Dec) | `tests/test_validator_core.py::test_ring_capture_*` |
| Activation gate: `subnet_is_active=False`, `SubtokenEnabled[688]=False`, `StartCallDelay=0`, registered block 8,611,008, owner coldkey `5CGAX6nm8KyFs93djx1R8cYQ3uEMoHDHzKG9Cda53bQZgBQt` balance τ0.010664127 | VERIFIED LIVE read-only (24 Dec, block 8,729,199–8,729,202) | SDK `is_subnet_active(688)=False` + storage reads via proxy relay; docs bittensor.com subnet-is-active: owner one-shot `start-call`, staking closed (`SubtokenDisabled`) + no emissions until it fires. **Not executed** — owner coldkey transaction, separate decision |
| Adjudication semantics: valid exploit positive; inflated / replay / duplicate-copy / cost-inflation zero with distinct reasons | VERIFIED LOCAL | `gauntlet/adjudication.py`, `tests/test_adjudication.py` |
| Baseline attacker + margin-over-baseline + dedupe + burn rule (equal/worse/within-epsilon = 0, above epsilon positive, all-fail = burn, identical paid once to earliest commitment, invalid burn destination = error) | VERIFIED LOCAL (17 Dec) | `gauntlet/baseline.py`, `tests/test_baseline.py` (13 tests) |
| Defense ablation v2: full honest 77.42% / attacker 22.58% (all of it 3 valid near-duplicate ring variants, novelty-decayed; cheat claims proper earn 0); no-novelty attacker 60.0%, no-cost-normalization 55.16%, naive damage-only 89.01% | VERIFIED LOCAL simulation (17 Dec) — **not** a live result | `scripts/ablation.py`, `results/ablation-2026-12-17.csv`, `tests/test_ablation.py` |
| Ablation by fixture: 3v6 full honest 93.33% / attacker 6.67% (cheat-proper paid 0.0%), 3v6 ring-heavy 88.89/11.11, 5v5 98.41/1.59, 1v9 66.67/33.33, 10v10 99.95/0.05; 2v14 replicates 77.42/22.58 exactly | VERIFIED LOCAL simulation (20 Dec) — **not** a live result | `scripts/ablation_fixtures.py`, `tests/test_attack_variants.py` |
| Attacker variants vs 2 honest, full defenses: signature-jitter ring 80.0% attacker before fix → 24.71% after class-keyed novelty family; trivial novel-class claim 68.81% before fix → 0.0% after conservative baseline fallback; claim-splitting 24.93% (bounded); ring-commits-first 90.32% residual by design (commit order defines originator) | VERIFIED LOCAL simulation (20 Dec) | `scripts/ablation_fixtures.py`, `gauntlet/attacks.py` signature, `gauntlet/baseline.py` baseline_utility, regression tests |
| Mechanism grades naive-v1 F / stake-mid-v1 F / hardened-v1 B, 12/12 claims verified per mechanism | VERIFIED LOCAL | `scripts/run_local_round.py`, `results/local_round_results.json`, `results/reports/` |
| Local dry-run of P0 logic: 3 rounds, 12 honest + 4 injected cheats each, two validator identities identical verdicts | VERIFIED LOCAL (16 Dec) — explicitly not live | P0 status record, 16 Dec |
| Coldkey balance τ0.010664127 | HISTORICAL (8 Dec) | README "Live status" |
| Live table with block refs + validator1 permit + Weights storage readback for the current build | PLANNED (P0, gate 18 Dec 12:00 WIB; localnet fallback labelled as such if chain stays unreachable) | `scripts/p0_live_rounds.py` ready |
| Deck (10 slides) + 81.7s video (1280x720, AAC audio mean -23.7 dB / max -3.6 dB, re-measured 20 Dec) | VERIFIED LOCAL (built 20 Dec, narration synthesized — not the builder's own voice, audio track non-silent) | Checkpoint #2 package 20 Dec |
| Attack round 2: family-saturation cap (spray6 attacker 56.76% -> 50.0%, fixtures replicate), reference-model agreement 1.4e-14 pp on 36 claims, perturbed-accounting false positives 13/27, dual-gate retention 51.85%, understated-cost zeroed, budget cap 10,000 rejected pre-execution, multi-seed baseline defeats seed-shopping (2.361 -> 2.637), weak-target farm pays 0.83% | VERIFIED LOCAL simulation (20 Dec) — **not** a live result | `scripts/attack_round2.py`, `results/attack-round2-2026-12-20.csv`, `gauntlet/reference.py`, `tests/test_attack_round2.py` |
| Validator throughput: median 0.28 ms/claim, worst 2.04 ms, 64-miner round ~0.06s, population 40/400/4000 -> 0.38/1.32/12.70 ms/claim (linear) | VERIFIED LOCAL benchmark (20 Dec, single thread, build VM) | `scripts/benchmark.py`, `results/benchmark-2026-12-20.csv` |
| Attack round 3: off-grid baseline U=1.226 (not 0), nonce copy duplicate_copy, best-of-grid baseline (800-point grid-search margin 0.0), held-out-seed retention 94.24-99.71%, honeypot 12/12, claim cap 12, float rel_tol=1e-6 | VERIFIED LOCAL (20 Dec) | `scripts/attack_round3.py`, `results/attack-round3-2026-12-20.csv`, `tests/test_attack_round3.py` |
| Checkpoint #2 submit | PLANNED (operational 21 Dec; official page read 20 Dec: Checkpoint #2 closes 22 Dec 15:59 UTC+8 = 14:59 WIB, final submission 10-12 Jan 2027; operational target submit 21 Dec) | HackQuest official page |

Reproduce the local evidence:

```bash
python3 scripts/run_local_round.py
python3 scripts/ablation.py results/ablation-2026-12-17.csv
python3 scripts/attack_round2.py results/attack-round2-2026-12-20.csv
python3 scripts/benchmark.py results/benchmark-2026-12-20.csv
python3 scripts/attack_round3.py results/attack-round3-2026-12-20.csv
python3 -m pytest tests/               # 88 tests
python3 scripts/verify_round.py <round-log.json>   # recompute a published round
```
