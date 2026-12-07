# GAUNTLET — Demo video script (≤ 3 minutes)

Format: screen recording of the local round + testnet explorer, voice-over.
Every number spoken is a measured output of `scripts/run_local_round.py`
(reproduce: `results/local_round_results.json`). Record after the testnet
loop is live so scenes 5–6 can use the explorer; until then, scene 5 falls
back to the mock-neuron output (label it "local mock" on screen — do not
present local output as testnet).

---

**Scene 1 — The problem (0:00–0:20)**
*On screen: title card, then the naive-v1 row of the results table.*
> "Every Bittensor subnet is an economy launched into a crowd of
> adversaries. Designers find out their mechanism is broken when real TAO
> is drained. This is GAUNTLET — the subnet that breaks mechanisms first,
> on testnet, in public, with numbers."

**Scene 2 — A Sybil attack drains a naive mechanism (0:20–1:05)**
*On screen: terminal — `python3 scripts/run_local_round.py`; zoom to the
naive-v1 claims: sybil @ budget 200.*
> "A designer submits a mechanism. Our miners — attack agents — go to work.
> This Sybil cluster: 199 fake identities, each doing almost nothing. The
> naive mechanism pays a per-identity base share, so the cluster captures
> **57.9% of the round's emission** — and the attacker *profits* 380 units
> on a 199-unit spend. A collusion ring does worse: 63.4%."

**Scene 3 — Validators don't vote. They re-run. (1:05–1:40)**
*On screen: test_claims output / validator mock JSON — 12/12 verified;
then the tampered-claim test failing.*
> "Miners commit to their claims before revealing them, so attacks can't
> be copied. Then validators re-execute every attack in a deterministic
> sandbox. An honest claim reproduces *exactly* — this one, a claim
> inflated two-fold, fails outright and scores zero. No opinions, no
> plausibility votes: re-run it and read the numbers."

**Scene 4 — The leaderboard (1:40–2:10)**
*On screen: the three-mechanism grade table from the README.*
> "The product is a grade. Naive mechanism: F. A staked mechanism survives
> Sybils — its profitable drain falls to 6.7% — but a collusion ring still
> takes 42.8%, so it fails too, and now the designer knows *where*. The
> hardened mechanism: B."

**Scene 5 — The hardened mechanism survives the same budget (2:10–2:40)**
*On screen: hardened-v1 claims — sybil @ 200: drain 0.00%, profit −199.6.*
> "Same attacker, same 200-unit budget, hardened mechanism: drain is
> **zero point zero percent**, and the attacker *loses* 200 units.
> Attack cost exceeds attack profit at every budget we test. The one
> residual surface is weight-copying at 4.7% — published, not hidden,
> because a grade you can't reproduce is worth nothing."

**Scene 6 — Live on testnet + the offer (2:40–3:00)**
*On screen: testnet explorer showing the GAUNTLET netuid, validator
weights updating; then the repo URL.*
> "This runs live on Bittensor testnet — miners attacking, validators
> re-executing and setting weights every tempo. If you're launching a
> subnet: submit your mechanism to GAUNTLET before mainnet does it
> for you. Repo: github.com/forkproven/gauntlet."
