# GAUNTLET — Submission checklist

Event: Bittensor Global Hackathon (HackQuest), Track 1 — Build a Subnet.
Repo: https://github.com/forkproven/gauntlet
Deadlines (WIB): **Checkpoint #2 — 22 Dec 2026, 22:59** · **Final submission — 12 Jan 2027, 22:59**.

## Ready now (7 Dec 2026)

- [x] Concept locked: GAUNTLET, Track 1 (one participant → one project; no dual-track entry)
- [x] Design document (mechanism game, commit–reveal + deterministic replay, damage-based scoring)
- [x] Deterministic harness (stdlib-only core) — bit-identical re-execution, proven by tests (max rel. error 0.0)
- [x] Attack library: Sybil, weight-copy, collusion ring, free-rider — with explicit cost model
- [x] Claim format + commit–reveal + validator re-execution/verification path
- [x] Scoring: verified damage-per-cost, novelty decay, EMA scoreboard, weight vectors
- [x] Grading service: per-class A–F grades + public report rendering
- [x] Miner + validator neurons (mock mode runs the full loop with no chain; live mode attaches to a registered netuid)
- [x] Measured results on 3 reference mechanisms × 4 attack classes × 3 budgets — `results/local_round_results.json`, reports in `results/reports/`
- [x] Test suite: 14/14 passing (determinism, commit–reveal tamper cases, novelty decay, end-to-end headline claims)
- [x] README with pitch, measured numbers, reproduction commands (< 15 min for a judge)
- [x] Demo script ≤ 3 min (`DEMO-SCRIPT.md`) — recording waits for the live testnet scenes
- [x] Testnet chain connection from the build VM — direct TLS egress is intercepted (handshake timeouts) and the SDK's substrate client has no proxy support, so the repo ships a documented routing shim (`gauntlet/netfix.py` + `scripts/testnet_relay.py`): an in-process CONNECT relay via the local proxy; TLS stays end-to-end. Verified live: testnet block 8,607,351 read, all wallet balances read (τ0).
- [x] Testnet wallet + hotkeys created locally (`keys/`, chmod 600, gitignored — never committed): coldkey `5CGAX6nm8KyFs93djx1R8cYQ3uEMoHDHzKG9Cda53bQZgBQt`, hotkeys owner/miner1/validator1.

## Waiting / blocked (honest status)

- [ ] **Testnet TAO for the coldkey — THE blocker.** The on-chain PoW faucet extrinsic is disabled on testnet (`FaucetDisabled`). The working faucet is the taoswap API (`POST https://api.taoswap.org/testnet-faucet/`, 1 tTAO per claim, faucet balance 20,614.3 tTAO when checked 7 Dec) — but the claim requires a **captcha token** (`CAPTCHA_FAILED` without one), so it must be completed once from a browser session. Needed: one browser pass claiming tTAO to the coldkey above (a handful of 1-tTAO claims), or a Discord-faucet grant to the same address.
- [ ] **Subnet registration on testnet** (`btcli subnet create --network test`) — waits for the faucet funding above; produces the **Testnet NetUID** that Track 1 requires in the submission. The moment funding lands, registration + the live loop are unblocked: connection, keys, neurons and SDK are all verified ready.
- [ ] **Miner/validator hotkey registration + live loop on testnet** — waits for the NetUID; neurons are ready and mock-verified.
- [ ] **Checkpoint #2 (22 Dec 22:59 WIB)** — submit the working prototype state: repo + design + local results (+ testnet status as it stands).
- [ ] **Free gauntlet runs on 3–5 real open-source subnet mechanisms** + public leaderboard (GTM evidence) — build window 21 Dec – 5 Jan.
- [ ] **Demo video recording** — after testnet loop is live (scenes 5–6 use the explorer).
- [ ] **Per-track judging criteria re-check** on the HackQuest Judging page (logged-in) before final submission.
- [ ] **Final submission (10–12 Jan 2027)** — submit with days of margin before 12 Jan 22:59 WIB.

## Fallback (decided in CONCEPT-V2, checkpoint ~20 Dec)

If the testnet loop (registration + miner/validator round + weight-setting) is not demonstrably alive by ~20 Dec, the same codebase is submitted as a **Track 2** testing-framework entry instead. One project, one track — the pivot replaces, never duplicates.
