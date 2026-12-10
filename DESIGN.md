# GAUNTLET — Design Document

**Project:** GAUNTLET — the adversarial integrity subnet
**Event:** Bittensor Global Hackathon (HackQuest)
**Track:** Track 1 — Build a Subnet
**Status:** Design document for Checkpoint #1. Build window: 10 Dec 2026 – 12 Jan 2027. All deployment is on Bittensor **testnet**.

---

## 1. Problem

Every Bittensor subnet is an economy: an incentive mechanism decides who gets paid for what, and that mechanism goes live in front of a permissionless crowd of rational, adversarial participants. Today, a subnet designer has no way to adversarially test a mechanism before launch. The standard outcomes are:

- A mechanism ships untested and is gamed in production — Sybil clusters inflate apparent participation, weight-copying free-riders harvest emissions without producing value, and colluding validators distort scores — with real TAO drained before anyone notices.
- Or the designer pays for a conventional audit, which reviews code, not economics. An audit can confirm a contract does what it says; it cannot tell you whether the payout game the contract implements survives contact with attackers who are paid to break it.

The missing piece is a standing, incentivized adversarial proving ground for incentive mechanisms: a place where breaking a mechanism is the job, damage is measured rather than asserted, and a designer gets a defensible robustness verdict before risking a mainnet slot.

## 2. Proposed solution

GAUNTLET is a Bittensor subnet whose commodity is **measured adversarial testing of incentive mechanisms**.

- A designer submits an incentive mechanism (their own, or a target configuration) to be tested in a given round.
- **Miners are attack agents.** They compete to break the mechanism inside a deterministic sandbox harness — Sybil clusters, weight-copying, colluding validator rings, free-rider strategies — and submit attack strategies (code + parameters) with a claim of the damage inflicted.
- **Validators are referees.** They independently re-execute each attack claim under identical conditions, verify or refute the claimed damage, and score miners by *measured* damage per unit of attack cost. The mechanism under test is scored by *measured survival*.
- The output for the designer is a **public robustness grade + attack report**: which attack classes succeeded, at what attacker budget, with what measured effect — e.g. "survives Sybil attack with ≤ X% emission drain at a 100-bot budget; fails validator collusion at ring size ≥ N."

Attackers are paid to attack, validators are paid to measure honestly, and the buyer receives numbers, not opinions.

## 3. How it works

### The round loop

1. **Target intake.** A mechanism under test is packaged as a harness configuration: the mechanism's scoring/payout rules, a simulated participant population, and a fixed random seed set. The same package is distributed to all miners and validators.
2. **Attack phase (miners).** Each miner develops an attack strategy against the target — code plus parameters — and runs it locally against the sandbox harness. The miner submits the strategy and a **commitment** (hash) of its claimed result: damage metrics (emissions drained, weight share captured, score distortion) and the attack's cost (number of fake identities, stake simulated, compute).
3. **Reveal.** After the commit window closes, miners reveal their strategies and claimed results. Committing before revealing prevents a miner from copying another miner's revealed attack and claiming it as their own.
4. **Verification phase (validators).** Each validator **re-executes** every revealed attack in the same deterministic harness, with the same seeds. Because the harness is deterministic, an honest claim reproduces exactly; an inflated or fabricated claim does not. Validators record reproduced damage per attack.
5. **Scoring.** Miner score ∝ verified damage inflicted per unit of attack cost, with a novelty weighting so that near-duplicate attacks earn decaying rewards (the subnet applies anti-weight-copying logic to its own attackers). Validator scores follow Bittensor's standard consensus over their weight vectors (see §5). The target mechanism receives a robustness grade derived from the best verified attacks against it: damage achieved at standardized attacker budgets, per attack class.

### Damage-based scoring

"Damage" is defined per mechanism under test, in the mechanism's own terms, and always measured by re-execution — never taken from the miner's word:

- **Emission drain:** share of the round's payout captured by the attacker's controlled identities.
- **Weight/score distortion:** divergence between the scores the mechanism assigns under attack and the scores it assigns to the same honest work without the attack.
- **Capture share:** fraction of top-ranked positions held by attacker identities.
- **Attack cost:** identities created, simulated stake, and strategy complexity — so a mechanism that falls only to an attack costing more than the attack can earn is scored as surviving at that budget.

The headline equilibrium claim the subnet is designed to demonstrate with measured numbers: for a hardened mechanism, at equal budgets, **attack cost exceeds attack profit**; for a naive mechanism, the same harness shows the opposite, in percentages.

### Why commit-reveal + deterministic replay

- **Commit-reveal** stops copy attacks: you cannot claim another miner's strategy because your commitment predates their reveal.
- **Deterministic replay** makes damage claims falsifiable: a validator does not vote on plausibility, it re-runs the attack and reads the same numbers. Disagreement between validators is therefore about execution, not opinion, and is resolvable.
- Together they are the anti-collusion layer: a validator ring cannot inflate a friendly miner's score without the inflated numbers failing re-execution by validators outside the ring.

## 4. Technical architecture

GAUNTLET is four components, one codebase:

1. **Mechanism sandbox / harness.** A deterministic simulation environment that loads a mechanism-under-test package (scoring rules + population model + seeds), executes participant strategies, and emits a standard result record (per-identity scores, payouts, and the damage metrics of §3). Determinism is a hard requirement: fixed seeds, no wall-clock or network inputs, pinned dependencies — the same package + same strategy must produce bit-identical results on any machine. This harness is also the local demo: one command runs a full round locally with no chain involved.
2. **Attack-agent miner.** A template + runtime for miners: load the round's target package, develop/select a strategy from the attack library (Sybil cluster, weight-copying, collusion ring, free-rider), execute locally, compute the claim, submit commitment then reveal via the chain (see §5). The attack library ships with the repo so a new miner can run a baseline attack in minutes and iterate from there.
3. **Replay validator.** Loads the same target package, receives revealed strategies, re-executes each one in the harness, compares reproduced damage against claimed damage, and builds its weight vector: weight ∝ verified damage-per-cost with novelty decay; zero weight for claims that fail to reproduce. Validators set weights on testnet each tempo as in a standard Bittensor subnet.
4. **Grading / report service.** Aggregates validator-verified results per mechanism into the public output: a robustness grade per attack class at standardized budgets, the full attack report (strategies that succeeded, reproduced metrics, validator agreement), and a public results leaderboard across all mechanisms tested. This service reads chain state and validator outputs; it does not participate in scoring.

**Bittensor stack.** Subtensor testnet for the live subnet; standard miner/validator protocol over the Bittensor SDK (axon/dendrite); Yuma consensus for validator agreement and emission distribution (see §5); localnet (local subtensor chain) for development and for the reproducible judge demo.

## 5. Bittensor integration plan

- **Phase 1 — localnet.** Full round loop (intake → attack → commit/reveal → replay → weights) running against a local subtensor chain with a pre-funded dev account. Success criterion: an end-to-end round where a naive mechanism shows large measured drain and the same attacks reproduce identically on a second machine.
- **Phase 2 — testnet registration.** Register the subnet on Bittensor testnet using test TAO from the public faucet (testnet registration is free/minimal-cost); obtain a testnet NetUID. Register miner and validator hotkeys.
- **Phase 3 — live testnet loop.** Miners submit commitments and reveals as on-chain-adjacent protocol messages each round; validators re-execute and set weights on-chain per tempo; Yuma consensus converts validator weights into emissions to miners, so honest measurement is what validators are paid for and verified damage is what miners are paid for. The grading service publishes grades keyed to the testnet NetUID and round.
- **Emission / scoring flow (summary).** Designer submits mechanism → miners attack in sandbox → commitments on protocol → reveals → validators replay deterministically → validators set weights ∝ verified damage-per-cost (novelty-decayed) → Yuma consensus aggregates weights → emissions flow to miners with verified, reproduced damage; the mechanism's robustness grade is computed from the verified results and published.
- **Consistency rule.** The harness that runs in the demo is the same code validators run in production rounds; the mechanism paper, the harness, and the deployed subnet describe one system.

## 6. Initial roadmap

- **10–20 Dec 2026 — Harness first.** Mechanism sandbox + attack library (Sybil, weight-copy, collusion, free-rider) + miner/validator loop on localnet. Milestone: a naive baseline mechanism drained on camera, end-to-end, reproducibly. This harness is the core artifact regardless of what follows.
- **~20 Dec 2026 — Go/no-go checkpoint.** If the testnet loop (registration, miner/validator round, weight-setting) is demonstrably alive, continue as a Track 1 subnet submission. If not, the same codebase is submitted as a Track 2 testing-framework entry instead — one project, one track; the pivot replaces, never duplicates.
- **22 Dec 2026 — Checkpoint #2.** Working prototype: harness + testnet (or localnet) round loop, repository, and documentation.
- **21 Dec 2026 – 5 Jan 2027 — Testnet hardening + public runs.** Testnet deployment hardened; free gauntlet runs against several real open-source subnet mechanisms; public leaderboard and attack reports published as the runs complete.
- **6–10 Jan 2027 — Submission package.** Demo video (attack runs live, leaderboard, validator re-execution on testnet), pitch write-up, repo polish with judge reproduction instructions.
- **10–12 Jan 2027 — Final submission window.** Submit with margin before the 12 Jan 2027 deadline.

## 7. Differentiation

The closest existing project is **SN61 RedTeam** (by Innerworks) on Bittensor mainnet. Verified scope (checked 5 Dec 2026): RedTeam runs browser- and bot-detection coding challenges — its miners produce detection code that is graded against hidden ground truth, and the output feeds Innerworks' own bot-detection product. It does not test incentive mechanisms.

GAUNTLET differs on **target** and **buyer**:

- **Target:** RedTeam grades *detection code against hidden ground truth*. GAUNTLET grades *economic incentive mechanisms by measured damage* — the payout game itself is the thing under attack.
- **Buyer:** RedTeam's output serves one company's detection product. GAUNTLET's output — a robustness grade + attack report — serves any subnet designer, validator, or investor evaluating any mechanism.
- **Method:** GAUNTLET's scoring rests on deterministic re-execution of attack claims by independent validators, so every grade is reproducible by a third party from the published packages.

GAUNTLET is not "the first adversarial subnet," and does not claim to be — adversarial testing exists on mainnet today. The claim is narrower and, we believe, unoccupied: no subnet currently sells measured adversarial testing of incentive mechanisms as its commodity.

---

*Builder: Muhammad Ikhsan (solo). This document will be updated as the build progresses; the repository, harness, and published grades are the canonical artifacts.*
