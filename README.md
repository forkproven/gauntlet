# GAUNTLET — the adversarial integrity subnet

**Every Bittensor subnet is an economy launched into a crowd of adversaries — and today, designers find out their incentive mechanism is broken when real TAO is drained. GAUNTLET breaks it first: on testnet, in public, with numbers.** GAUNTLET is a Bittensor subnet whose commodity is *measured adversarial testing of incentive mechanisms*. The target today is one of three shipped reference mechanisms (`naive-v1`, `stake-mid-v1`, `hardened-v1`); there is no designer intake, automated grading service, or attack-report pipeline yet — that is the product direction, not current state. Miners compete to break the target mechanism (Sybil clusters, weight-copying, colluding rings, free-riders) inside a bounded parameter space; validators independently **re-execute** every attack claim in a deterministic sandbox and score it by *measured margin over a public baseline grid*. A robustness grade + attack report for a real designer mechanism is the intended output once intake exists; today the grade is computed locally for the reference mechanisms (`gauntlet/grading.py`).

- **Event:** Bittensor Global Hackathon (HackQuest), Track 1 — Build a Subnet
- **Repository:** https://github.com/forkproven/gauntlet
- **Network:** Bittensor **testnet — NetUID 688, ACTIVE** (subnet created 8 Dec 2026, block 8,611,008; owner/burn UID 0, miner1 UID 1, validator1 UID 2; activated 24 Dec 2026 — see status below)
- **Current-build status (24 Dec, after fix round 2):** NetUID 688 is **active**: owner `start_call` executed 24 Dec 2026, tx `0x61fe838806589f60880feccb27253678851c2c7739cdf3dc84ed4768d3e0d395`, block 8,729,239, fee τ0.000172344; `SubtokenEnabled[688]=True`, `subnet_is_active=True`. Validator1 (UID 2) staked τ0.003 -> 1.454268393 α (tx block 8,729,261); its validator permit was still pending the next epoch (block 8,729,480) at last check. Burn destination is the owner hotkey UID 0 (`5FKzTnL6zhgNgQuVDEWQsCmcBKg2hhYHeqRkSxyw2pFjRaRs`). The current build has **not yet completed live testnet rounds (0/5 target)** — activation and stake are live, rounds are not claimed. The 24 Dec validator fixes wire the pitched mechanism into the live path (`gauntlet/validator_core.py`: margin over a multi-seed baseline **grid**, novelty ×0.5, family cap, champion/tail 70/30, burn; miner `strategy_params` validated; commitments keyed per hotkey and sorted by recorded commit sequence; owner-aware replay ledger embedded in recomputable round logs; nonce+secret commitment salts; reveals served only to validator hotkeys). Those fixes are **VERIFIED LOCAL** (see test count in Quick start), not live. See `EVIDENCE-STATUS.md` and `MINER-GUIDE.md` (external miner onboarding).

## Why this has to be a subnet

A centralised audit firm reviews code, not economics — it cannot tell you whether the payout game your code implements survives contact with attackers who are *paid* to break it, and it cannot recruit a standing, permissionless adversarial crowd. Only an incentivised subnet keeps attackers honest, current, and competing — and only deterministic re-execution makes their claims falsifiable instead of theatrical.

## Measured results (reproduce them yourself — see below)

Full rounds run locally against three reference mechanisms, 4 attack classes × 3 standard budgets (50 / 200 / 1000 cost units), every claim re-executed and verified by the validator path (12/12 claims verified per mechanism):

| Mechanism | Overall grade | Sybil | Weight-copy | Collusion | Free-rider |
|---|---|---|---|---|---|
| `naive-v1` (base share + raw work, no stake) | **F** | 57.9% drain, attacker profit **+380** @ budget 200 | 13.8% drain, profit +133 | 63.4% drain, profit **+435** @ 200 | 42.1% drain, profit +222 @ 200 |
| `stake-mid-v1` (small stake, sqrt weighting, endorsements) | **F** | 6.7% profitable drain (stake works — grade C) | 13.1% (C) | **42.8% profitable drain — the hole** | uneconomic (A) |
| `hardened-v1` (no base share, higher stake, dust filter, duplicate-split, capped endorsements, payout cap) | **B** | **0.00% drain — attacker loses −200 @ 200** | 4.7% (B) — the residual surface | **0.00% — uneconomic** | **0.00% — uneconomic** |

The equilibrium claim, measured: against `hardened-v1`, at every standard budget, Sybil / collusion / free-rider attacks **cost more than they earn** (e.g. a 200-unit Sybil spends 199.6 and captures 0.00). Against `naive-v1` the same harness shows the opposite sign. Full data: `results/local_round_results.json`; per-mechanism reports: `results/reports/`.

## How it works

1. **Target (no designer intake yet).** The validator currently runs one of three shipped reference mechanisms packaged as data: payout rules + simulated population + fixed seeds (`gauntlet/mechanisms.py`). There is no submission/intake path for an external designer's mechanism today; the same reference package goes to all miners and validators.
2. **Attack phase (miners = attack agents).** Each miner builds attacks from the attack library (`gauntlet/attacks.py`) parameterised by its own validated `strategy_params` (whitelisted keys/ranges; attacker work capped below the honest floor, compute floored at the library default — declaring honest-grade work or zero compute is rejected, not paid), runs them locally in the sandbox (`gauntlet/harness.py`), and publishes a **commitment** — SHA256 of the claim (strategy + claimed damage + cost) and a salt derived from the validator's fresh per-round nonce plus a miner-only secret (never sent), keyed per miner hotkey + class + budget. The validator records the receipt sequence/block/timestamp of each commitment.
3. **Reveal.** The validator then requests reveals; miners serve them only to authorized validator hotkeys (permit holders + owner UID 0 + operator allowlist). Honest boundary: commitments are **not published on-chain and no commit window is chain-enforced today** — commit order is the validator's local receipt-processing sequence recorded in the round log (within one batched dendrite query it follows response-processing order, not network arrival). A copied claim revealed in the same round is `duplicate_copy` zero; the earliest recorded commitment wins identical claims.
4. **Verification (validators = referees).** Each validator **re-executes** every revealed attack under identical conditions (`gauntlet/claims.py`). The harness is deterministic — pure stdlib Python, fixed seeds, no wall-clock, no network — so an honest claim reproduces *exactly* (verified in tests: max relative error = 0.0) and an inflated claim fails outright.
5. **Scoring — margin over a public baseline grid, or burn.** A deterministic open-source baseline attacker (`baseline-v3-grid`, `gauntlet/baseline.py`) runs, per attack class and per budget (8 budgets: 1/2/5/10/20/50/200/1000), a published parameter grid: library default + every single-knob extreme/midpoint + identity-count sweep (every count 0-64, then geometric counts to the budget), multi-seed (max utility over 3 seed offsets). The best grid variant is the floor. Each validator computes the table and its hash deterministically at scoring time and records the hash in the round log; the hash is **not announced before the round and cross-validator hash agreement is a deployment target, not an enforced gate**. A verified claim is paid only its **quadratic margin above that floor**: library defaults, identity-count variants, and single-knob tuning earn exactly zero. **Boundary, stated plainly:** multi-knob parameter tuning beyond the grid can still earn a margin — that is paid parameter search inside a bounded known space, not novel-attack discovery; we do not claim rediscovery is zero for the whole parameter space (a full-optimum grid would zero every known-class claim forever). Identical claims are paid once, to the earliest recorded commitment sequence; near-duplicates novelty-decay ×0.5 per prior verified claim in the family (family = attack class); each family's capped total cannot exceed its best claim; the champion family takes 70% of miner weight and independent tail families that beat the baseline share 30% (single positive family: 100%). The first hotkey paid for a claim fingerprint owns it in the replay ledger and may resubmit its standing strategy in later rounds; the same fingerprint from another hotkey is `replay` zero. If **no** claim beats the baseline, 100% of the miner weight goes to the burn hotkey (collectively, all validators — never to the least-bad claim; an invalid burn destination is an error, not a silent all-zero vector). Zero is also reserved for cheating claims, each with its own recorded reason (`gauntlet/adjudication.py`): **inflated** damage, **replay** by another hotkey, exact **duplicate/copy**, and **cost-inflation** (claimed attack cost that does not reproduce). Validators set weights on-chain per tempo; Yuma consensus turns them into emissions. Every round emits a self-contained log (package, claims, commitments, commit order, prior-ledger snapshot + hash, baseline hash, verdicts, weights, resulting ledger) that anyone recomputes with `python3 scripts/verify_round.py <round-log.json>` — MATCH or the exact field mismatches. Stated metadata (validator hotkey/block/timestamp/prior ledger) is consistency- and hash-checked, not authenticated; that needs a signature/chain anchor, not implemented today.

   Defense ablation (local simulation script **without champion/tail** — it exercises `scoring.score_round` defenses, not the live validator_core path; 30 rounds, 2 honest vs 14 attacker miners — `python3 scripts/ablation.py`, data `results/ablation-2026-12-17.csv`): full defenses honest share **77.42%**, attacker **22.58%** — the entire attacker share is 3 valid near-duplicate "ring" variants earning novelty-decayed positive scores (valid claims are paid, decayed; every cheat claim — inflated/replay/duplicate/copier/cost-liar/baseline — earns 0). Marginal contributions: novelty decay alone cuts attacker share 60.0% -> 22.58% (37.42pp), cost normalization 55.16% -> 22.58% (32.58pp); removing commit-reveal 24.41%, the replay gate 56.36%, baseline+burn 40.02%; naive damage-only pays attackers 89.01% with 100% of cheat-proper claims paid. The CSV reports attacker-flagged, ring-variant and cheat-proper paid percentages separately (full config: 21.43% / 100% / 0.0%) so valid ring variants never read as paid fraud. Defenses reduce attacker share; they do not eliminate economically similar ring variants — that residual is the known open problem. Fixture v2 note: v1's cost-liar was unverified, so the re-execution gate stopped it before cost normalization was exercised, and no valid near-duplicate reached scoring, leaving novelty decay unmeasured; v2 isolates both defenses (dual-consult attack, 17 Dec).
   Denominator definition: honest/attacker/burn shares are percentages of the total miner weight in a round, averaged over the 30 rounds (a burn round counts as 100% burn); the three shares sum to 100% in every row of the CSV. Paid percentages are claims paid divided by claims submitted in that class.
   Fixture sensitivity + attacker variants (local simulation, 30 rounds each — `python3 scripts/ablation_fixtures.py`): the headline fixture is deliberately harsh (2 honest vs 14 attackers, 1:7). At a rival-comparable 3 honest vs 6 attackers, full defenses give honest **93.33%** / attacker **6.67%** (the entire attacker share is one valid ring variant; cheat-proper paid 0.0%); ring-heavy 3v6 gives 88.89% / 11.11%; parity 5v5 gives 98.41% / 1.59%; lone-honest 1v9 gives 66.67% / 33.33%. Four attacker variants not in the original ablation were measured against 2 honest miners and two real holes were found and fixed the same day: a signature-jitter ring (one strategy param jittered per variant so novelty decay never engaged) took **80.0%** — the novelty family is now the attack class alone, and the same variant takes **24.71%**; a trivial invented-class claim (damage 2, cost 5) took **68.81%** under the old novel-class baseline of zero — missing baseline entries now fall back conservatively (novel class must beat the maximum baseline utility in the table; known class at a non-standard budget keeps its class baseline), and the same claim earns **0.0%**. Claim-splitting across 8 UIDs is bounded by geometric novelty at **24.93%**. One residual is documented, not hidden: ring variants that commit *before* the honest miners with identical valid economics take **90.32%** in that ablation fixture (script without champion/tail; the same-family fixture re-measured through validator_core also gives 90.32%, honest miners in an independent family cap the ring at the 30% tail) — commit order defines the originator, and identical valid claims that commit first are indistinguishable from the first discovery; the originator rule protects whoever commits first, by design.
   Attack round 2 (20 Dec, consult attacks answered with measurements — `python3 scripts/attack_round2.py`, data `results/attack-round2-2026-12-20.csv`, all LOCAL): **originator capture** — a family-saturation cap now bounds each novelty family's total score at its single best claim, so spraying 6 variants of one family before an honest distinct-family discovery drops attacker share 56.76% -> 50.0% and single-family fixtures are unchanged (2v14 77.42/22.58, 3v6 93.33/6.67 replicate exactly); identical-economics ring-first remains 90.32% in the same-family fixture — indistinguishable from first discovery, documented, not hidden (no bond is implemented today). **Simulator validity** — an independent Decimal reference model (`gauntlet/reference.py`, reverse-order ledger) agrees with the float harness on all 36 standard claims to 1.4e-14 percentage points; under perturbed accountings (5% fee, integer truncation, strict stake threshold, failed-tx), re-measured 24 Dec under the grid baseline, only 6 of 36 claims 15%-stronger-than-library-default clear the grid floor at all (was 27/36 against the default-only baseline; 13 of those 27 would not survive perturbation, dual-gate retention 51.85% in the 20 Dec CSV), and all 6 survivors survive every perturbation (retention 100%). **Cost externalization** — an understated-cost claim (90% of cost shifted to other UIDs) is zeroed as `cost_inflation` by adjudication, and claims above budget 10,000 are rejected before re-execution so validator compute cannot be externalized (re-execution at the cap: 9,999 identities, ~0.03s). **Baseline poisoning** — seed-shopping a target package over 40 seeds weakens the single-seed baseline (max U 2.396 re-measured 24 Dec under the grid; 2.361 in the 20 Dec CSV); the multi-seed baseline table (max over seed offsets) restores 2.688 (2.637 in the CSV) and zeroes a claim that only beat the shopped seed; farming a self-submitted weak target pays 0.0% of the same claim on the hardened reference under the grid baseline (0.83% in the 20 Dec CSV).
   Attack round 3 (20 Dec, DeepSeek + Claude consult exploits — `python3 scripts/attack_round3.py`, LOCAL): off-grid budgets 199/201/4999 keep the class-maximum baseline (U=1.481 on naive-v1 sybil re-measured 24 Dec under the grid, 1.226 in the 20 Dec CSV, not 0); an exact copy carrying a metadata nonce is still `duplicate_copy` (fingerprint covers verified economic fields only); the baseline is best-of-grid over budgets 1/2/5/10/20/50/200/1000 after a budget sweep showed utility peaks at small budgets, and since 24 Dec also over the published single-knob/identity-count parameter grid per (class, budget) — an 800-point budget grid-search of library defaults on hardened-v1 earns margin 0.0, as does every grid variant; multi-knob tuning beyond the grid remains payable parameter search (see Scoring boundary); held-out-seed damage retention 94.24-99.71%; lazy-validator honeypot canaries detected 12/12; per-hotkey claim cap 12/round (100 sprayed, 12 scored); float verification tolerance rel_tol=1e-6 (1e-7 and 1e-6 accepted, 1e-4 rejected — exact 0.0 is observed on one platform, not required).
   Validator throughput (LOCAL benchmark, single thread, build VM — `python3 scripts/benchmark.py`): median 0.28 ms/claim (~3,500 claims/s), worst standard claim 2.04 ms, a 64-miner round re-executes in ~0.06s, and population scaling is linear after an O(n^2) fix (honest population 40/400/4000 -> 0.38/1.32/12.70 ms per claim).
6. **Grading (local, reference mechanisms).** The mechanism is graded per attack class by its worst *profitable* verified drain (a mechanism that falls only to attacks costing more than they earn is scored as surviving at that budget), A–F, worst class governs (`gauntlet/grading.py`). Today this runs locally on the three reference mechanisms; a designer-facing grade + attack report service does not exist yet — it is the intended product once intake exists, and an "attack report" before then means a locally generated report on a reference mechanism, not a customer deliverable.

Anti-collusion note: a validator ring cannot inflate a friendly miner — inflated numbers fail re-execution by any validator outside the ring. On testnet, stake is cheap, so GAUNTLET does **not** claim Yuma consensus itself as the anti-collusion layer; the layer is commit–reveal + deterministic replay. (Yuma's weight-clipping and bond penalties still punish validators who overweight non-reproducing claims — a free second enforcer.)

## Quick start (judges: reproduce the headline numbers in minutes)

```bash
git clone https://github.com/forkproven/gauntlet
cd gauntlet
python3 scripts/run_local_round.py     # no SDK, no chain — stdlib only
python3 -m pytest tests/               # 130 tests
```

Expected output of the local run:

```
mechanism      grade  worst class  worst drain claims ok
------------------------------------------------------------
naive-v1       F      collusion         87.83%     12/12
stake-mid-v1   F      collusion         70.97%     12/12
hardened-v1    B      weight_copy        4.66%     12/12
```

(Raw worst drains shown here include uneconomic high-budget attacks; grades use worst *profitable* drain — see `gauntlet/grading.py`.)

Mock neurons (full loop, no chain):

```bash
python3 -m venv .venv && .venv/bin/pip install --index-url https://pypi.org/simple -r requirements.txt
.venv/bin/python neurons/miner.py --mock --mechanism naive-v1
.venv/bin/python neurons/validator.py --mock --mechanism hardened-v1
```

## Testnet deployment

```bash
.venv/bin/python scripts/make_keys.py            # testnet wallet + hotkeys (keys/ is gitignored)
# fund the coldkey with testnet TAO (the taoswap testnet faucet claim needs
# a captcha, so this one step is a browser pass — see CHECKLIST-SUBMIT.md), then:
btcli subnet create --network test --wallet.name gauntlet --wallet.hotkey owner
btcli wallet transfer --network test ...          # fund hotkeys
btcli subnet register --network test --netuid <NETUID> --wallet.name gauntlet --wallet.hotkey miner1
btcli subnet register --network test --netuid <NETUID> --wallet.name gauntlet --wallet.hotkey validator1
.venv/bin/python neurons/miner.py --network test --netuid <NETUID> --wallet_hotkey miner1
.venv/bin/python neurons/validator.py --network test --netuid <NETUID> --wallet_hotkey validator1 --mechanism naive-v1 --burn-hotkey <REGISTERED_BURN_HOTKEY>
# owner activation (once, after registration; StartCallDelay is 0 on testnet):
# btcli tx start-call --netuid <NETUID> -w <owner_coldkey>   # staking/emissions closed until this fires
# same-host sandbox only: add --loopback-axons (breaks external miners; default queries advertised IPs)
```

From an environment whose only egress is an HTTP proxy (like our build VM), prefix the neuron commands with `GAUNTLET_VIA_PROXY=1`: the SDK's chain client has no proxy support and direct TLS egress is intercepted there, so the repo ships a small routing shim (`gauntlet/netfix.py` + `scripts/testnet_relay.py`) that tunnels the connection through the local proxy with TLS still end-to-end. `scripts/testnet_probe.py` verifies the route and prints wallet balances.

Current deployment status and blockers are tracked honestly in `CHECKLIST-SUBMIT.md`; every claim's evidence label (live / local / historical / blocked / planned) is in `EVIDENCE-STATUS.md`.

**Live status:** subnet NetUID 688 on testnet, created block 8,611,008, owned by coldkey `5CGAX6nm8KyFs93djx1R8cYQ3uEMoHDHzKG9Cda53bQZgBQt`; owner/burn UID 0 (`5FKzTnL6zhgNgQuVDEWQsCmcBKg2hhYHeqRkSxyw2pFjRaRs`), miner1 UID 1, validator1 UID 2. HISTORICAL (8 Dec 2026): live loop ran (12/12 claims verified per round); owner weights committed (epoch 13, block 8,615,398) and revealed (epoch 14, block 8,615,800) — `Weights[688] = [(0, [(1, 65535)])]` in chain storage, consensus outputs effective (miner1 incentive/consensus 65535). ACTIVATION (24 Dec 2026): owner `start_call` tx `0x61fe838806589f60880feccb27253678851c2c7739cdf3dc84ed4768d3e0d395`, block 8,729,239, fee τ0.000172344, `SubtokenEnabled[688]=True`, `subnet_is_active=True`; validator1 staked τ0.003 -> 1.454268393 α at block 8,729,261, permit pending epoch block 8,729,480 at last check. Current-build live rounds: **0/5, not claimed**. External miners: see `MINER-GUIDE.md`.

## Layout

```
gauntlet/            deterministic core (stdlib only)
  mechanisms.py      mechanism-under-test packages (the designer's submission format)
  harness.py         deterministic sandbox: population, payout rules, damage metrics
  attacks.py         attack library: sybil, weight_copy, collusion, freerider + cost model
  claims.py          claim format, commit–reveal, validator re-execution/verification
  scoring.py         damage-per-cost scoring, novelty decay, EMA scoreboard, weight vectors
  adjudication.py    valid exploit positive; inflated/replay/duplicate/cost-inflation zero, distinct reasons
  baseline.py        baseline attacker, margin-over-baseline scoring, dedupe, burn rule, family cap, multi-seed baseline
  validator_core.py  live scoring path: adjudication -> margin -> novelty -> family cap -> champion/tail 70/30 -> burn, recomputable round log + verify
  reference.py       independent Decimal reference model (simulator-validity cross-check)
  grading.py         robustness grades + public report rendering
  round.py           full round loop (intake -> attack -> commit -> reveal -> replay -> weights -> grade)
  protocol.py        axon/dendrite synapses for the live subnet
neurons/             miner.py (attack agent), validator.py (replay referee)
scripts/             run_local_round.py (one-command demo), ablation.py (defense ablation), make_keys.py (testnet keys)
tests/               determinism, commit–reveal, scoring, end-to-end headline claims
results/             measured outputs of real runs + per-mechanism reports
```

## Differentiation

The closest mainnet project is SN61 RedTeam (Innerworks), which runs browser/bot-detection coding challenges whose output feeds Innerworks' own detection product. GAUNTLET differs on **target** (economic incentive mechanisms, graded by measured damage — not detection code graded against hidden ground truth) and **buyer** (any subnet designer, validator, or investor — not one company). GAUNTLET is not "the first adversarial subnet" and does not claim to be; the unoccupied claim is narrower: no subnet sells measured adversarial testing of incentive mechanisms as its commodity.

## Post-hackathon sketch

Revenue beyond emissions (pricing is a hypothesis to validate with pilots — no customers or traction are claimed): a pilot grade for a pre-mainnet subnet team at $2,500 per mechanism, a private deep-audit (larger budgets, more attack classes, private report) at $10,000, and a continuous-monitoring tier at $1,500/month that re-grades a live subnet as its mechanism changes; validators and TAO investors are the second buyer category, paying for the same grade as diligence. Emissions only bootstrap the attacker crowd. During the judging window we run the gauntlet free against real open-source subnet mechanisms and publish the leaderboard — the free grades are the pilot funnel, not revenue.

## License

MIT. Builder: Muhammad Ikhsan (solo).
