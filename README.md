# GAUNTLET — the adversarial integrity subnet

**Every Bittensor subnet is an economy launched into a crowd of adversaries — and today, designers find out their incentive mechanism is broken when real TAO is drained. GAUNTLET breaks it first: on testnet, in public, with numbers.** GAUNTLET is a Bittensor subnet whose commodity is *measured adversarial testing of incentive mechanisms*. Designers submit a mechanism; miners compete to break it (Sybil clusters, weight-copying, colluding validator rings, free-riders); validators independently **re-execute** every attack claim in a deterministic sandbox and score it by *measured damage per unit attack cost*. The designer receives a public **robustness grade + attack report** — which attack classes succeeded, at what budget, with what measured effect — before risking a mainnet slot.

- **Event:** Bittensor Global Hackathon (HackQuest), Track 1 — Build a Subnet
- **Repository:** https://github.com/forkproven/gauntlet
- **Network:** Bittensor **testnet — LIVE: NetUID 688** (subnet created 8 Dec 2026 03:11 WIB, block 8,611,008; miner1 UID 1, validator1 UID 2; weights set and effective on-chain — see `CHECKLIST-SUBMIT.md`)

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

1. **Target intake.** A mechanism under test is packaged as data: payout rules + simulated population + fixed seeds (`gauntlet/mechanisms.py`). The same package goes to all miners and validators.
2. **Attack phase (miners = attack agents).** Each miner builds attacks from the attack library (`gauntlet/attacks.py`), runs them locally in the sandbox (`gauntlet/harness.py`), and publishes a **commitment** — SHA256 of the claim (strategy + claimed damage + cost) and a salt.
3. **Reveal.** After the commit window, miners reveal claims and salts. Committing first makes copied attacks worthless: your commitment predates their reveal.
4. **Verification (validators = referees).** Each validator **re-executes** every revealed attack under identical conditions (`gauntlet/claims.py`). The harness is deterministic — pure stdlib Python, fixed seeds, no wall-clock, no network — so an honest claim reproduces *exactly* (verified in tests: max relative error = 0.0) and an inflated claim fails outright.
5. **Scoring — margin over a public baseline, or burn.** A deterministic open-source baseline attacker (`baseline-v1`, `gauntlet/baseline.py`) runs the standard attack library at the standard budgets; its damage-per-cost per attack class is hashed before the round and every validator must agree on the hash. A verified claim is paid only its **quadratic margin above that baseline**: equal to the baseline, worse, or within epsilon scores exactly zero — rediscovering the public library earns nothing. Identical claims are paid once, to the earliest commitment; near-duplicates novelty-decay. If **no** claim beats the baseline, 100% of the miner weight goes to the burn UID (collectively, all validators — never to the least-bad claim; an invalid burn destination is an error, not a silent all-zero vector). Zero is also reserved for cheating claims, each with its own recorded reason (`gauntlet/adjudication.py`): **inflated** damage, **replay** of a prior round, exact **duplicate/copy**, and **cost-inflation** (claimed attack cost that does not reproduce). Validators set weights on-chain per tempo; Yuma consensus turns them into emissions.

   Defense ablation (local simulation, 30 rounds, 2 honest vs 11 attacker miners — `python3 scripts/ablation.py`, data `results/ablation-2026-12-17.csv`): full defenses honest share **100%**, attacker **0%**, cheat claims paid **0%**; removing commit-reveal lets attackers take 20.0%, removing the replay gate 50.0%, removing baseline+burn 23.84%, and naive damage-only scoring pays attackers 86.84% with 100% of cheat claims paid. (Novelty decay's row is unchanged in this simulation because exact-duplicate dedupe + commit-reveal already zero the copies; decay governs near-duplicate splits.)
6. **Grading.** The mechanism is graded per attack class by its worst *profitable* verified drain (a mechanism that falls only to attacks costing more than they earn is scored as surviving at that budget), A–F, worst class governs (`gauntlet/grading.py`). The grade + full attack report is the product a designer buys.

Anti-collusion note: a validator ring cannot inflate a friendly miner — inflated numbers fail re-execution by any validator outside the ring. On testnet, stake is cheap, so GAUNTLET does **not** claim Yuma consensus itself as the anti-collusion layer; the layer is commit–reveal + deterministic replay. (Yuma's weight-clipping and bond penalties still punish validators who overweight non-reproducing claims — a free second enforcer.)

## Quick start (judges: reproduce the headline numbers in minutes)

```bash
git clone https://github.com/forkproven/gauntlet
cd gauntlet
python3 scripts/run_local_round.py     # no SDK, no chain — stdlib only
python3 -m pytest tests/               # 47 tests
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
.venv/bin/python neurons/validator.py --network test --netuid <NETUID> --wallet_hotkey validator1 --mechanism naive-v1
```

From an environment whose only egress is an HTTP proxy (like our build VM), prefix the neuron commands with `GAUNTLET_VIA_PROXY=1`: the SDK's chain client has no proxy support and direct TLS egress is intercepted there, so the repo ships a small routing shim (`gauntlet/netfix.py` + `scripts/testnet_relay.py`) that tunnels the connection through the local proxy with TLS still end-to-end. `scripts/testnet_probe.py` verifies the route and prints wallet balances.

Current deployment status and blockers are tracked honestly in `CHECKLIST-SUBMIT.md`; every claim's evidence label (live / local / historical / blocked / planned) is in `EVIDENCE-STATUS.md`.

**Live status (verified 8 Dec 2026, 22:55 WIB): subnet NetUID 688 on testnet** — created block 8,611,008, owned by coldkey `5CGAX6nm8KyFs93djx1R8cYQ3uEMoHDHzKG9Cda53bQZgBQt`; miner1 UID 1, validator1 UID 2; live loop ran (12/12 claims verified per round); owner weights committed (epoch 13, block 8,615,398) and revealed (epoch 14, block 8,615,800) — `Weights[688] = [(0, [(1, 65535)])]` in chain storage, and the pallet's consensus outputs prove the weights are effective (miner1 incentive 65535, consensus 65535, owner dividends 65535; runtime API block 8,616,920). Note: the SDK metagraph `W` display stays empty because this testnet runtime's `get_subnet_state` returns no weights/bonds keys — a display gap, not a chain failure; the storage + consensus numbers are the authoritative proof. Coldkey balance τ0.010664127.

## Layout

```
gauntlet/            deterministic core (stdlib only)
  mechanisms.py      mechanism-under-test packages (the designer's submission format)
  harness.py         deterministic sandbox: population, payout rules, damage metrics
  attacks.py         attack library: sybil, weight_copy, collusion, freerider + cost model
  claims.py          claim format, commit–reveal, validator re-execution/verification
  scoring.py         damage-per-cost scoring, novelty decay, EMA scoreboard, weight vectors
  adjudication.py    valid exploit positive; inflated/replay/duplicate/cost-inflation zero, distinct reasons
  baseline.py        baseline attacker, margin-over-baseline scoring, dedupe, burn rule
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

Revenue beyond emissions: paid deep-audits (private mechanisms, larger budgets, more attack classes) and a continuous-monitoring tier that re-grades live subnets as their mechanisms change. Emissions only bootstrap the attacker crowd. During the judging window we run the gauntlet free against real open-source subnet mechanisms and publish the leaderboard.

## License

MIT. Builder: Muhammad Ikhsan (solo).
