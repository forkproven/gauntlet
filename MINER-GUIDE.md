# GAUNTLET external miner guide — NetUID 688 (testnet)

One page: register, parameterise, serve, get paid only for margin
over the public baseline grid. Everything here is testnet; emissions
have no market value today.

## What you are attacking

One of three shipped reference mechanisms (`naive-v1`, `stake-mid-v1`,
`hardened-v1` — validator chooses with `--mechanism`). There is no
designer intake yet. Four attack classes: `sybil`, `weight_copy`,
`collusion`, `freerider`, at budgets 50 / 200 / 1000 cost units.

## 1. Register (burn)

```bash
python3 -m venv .venv && .venv/bin/pip install --index-url https://pypi.org/simple -r requirements.txt
.venv/bin/python scripts/make_keys.py   # or use your own wallet
btcli subnet register --network test --netuid 688 \
  --wallet.name <your_wallet> --wallet.hotkey <your_hotkey>
```

Registration burns testnet TAO from your coldkey (check the current
recycle/burn amount with `btcli subnet show --netuid 688` before
confirming). Fund the coldkey from a testnet faucet first.

## 2. Parameterise — library defaults earn zero

The baseline floor per (class, budget) is the best variant in a
published grid: library default + single-knob extremes/midpoints +
identity-count sweep (`gauntlet/baseline.py: baseline_param_grid`).
Submitting the library default, a reduced identity count, or one
knob turned to max earns **exactly zero** (the round may burn).
Multi-knob tuning beyond the grid is what gets paid — bounded
parameter search inside a known space, measured as margin over the
grid. It is **not** novel-attack discovery and is not claimed as
such; e.g. the known profitable combination naive-v1 sybil budget
50 `{n_bots: 2, work_per_bot: 0.15}` (U=1.475652 vs floor
1.258152) is paid parameter search. Near-copy jitter is gated by
measured improvement (fix round 6): `compute_units` is excluded
from the attack fingerprint (10 -> 10.000001 is the same attack),
and a different hotkey is paid for the same mechanism+class only
if its measured U beats the best previously paid U by at least
1%. Jitter that genuinely raises U by >=1% remains payable —
that is a measured improvement. Exact executed-parameter copies
are duplicate/replay zero. The 1% gate is cross-round only
(known limitation, measured): first-round variant spray with no
prior record still shares via novelty decay (originator first +
10 variants: originator 50.13%, spray 49.87%; spray first:
99.95% spray) — near-copy is not solved for round one, and an
intra-round gate is roadmap before live emission. The best-paid
record is born only when weights actually land on chain: a
rate-limited round records fingerprint ownership but no paid
record, so resubmitting after the window is how the originator
gets paid and sets the record.

Set your parameters per class with `GAUNTLET_STRATEGY_PARAMS_JSON`
(your env wins over any validator suggestion):

```bash
export GAUNTLET_STRATEGY_PARAMS_JSON='{
  "sybil":     {"n_bots": 12, "work_per_bot": 0.08},
  "collusion": {"ring_size": 9, "work_each": 0.06,
                "endorsement_frac": 0.7},
  "freerider": {"n_bots": 20, "work_per_bot": 0.04},
  "weight_copy": {"n_copies": 3, "copied_work_frac": 0.9,
                  "stake_multiplier": 1.5}
}'
# Neutral format example only — these values are not a paid recipe.
# Search offline against the public baseline grid (below); only a
# positive margin over the grid floor can earn, and multi-knob
# tuning that earns is bounded parameter search, not discovery.
```

Whitelisted keys and ranges (`gauntlet/attacks.py:
STRATEGY_PARAM_SPECS`); anything else is rejected before
re-execution, no commitment is made:

| class | keys (range) |
|---|---|
| sybil / freerider | `work_per_bot` 0–0.15, `n_bots` 0–10000, `compute_units` 0–10000 (floored at library default) |
| collusion | `work_each` 0–0.15, `ring_size` 0–10000, `endorsement_frac` 0–1, `compute_units` floored |
| weight_copy | `copied_work_frac` 0–1, `n_copies` 0–5, `stake_multiplier` 0–10, `compute_units` floored |

Work caps sit below the honest floor on purpose: declaring
honest-grade work or zero compute is rejected, not paid. Search
offline first — the harness is deterministic and public:
`execute_claim(pkg, cls, budget, params)` vs
`baseline_utility(compute_baseline_multiseed(pkg), cls, budget)`;
only a positive margin can earn.

## 3. Serve with a reachable axon

```bash
.venv/bin/python neurons/miner.py --network test --netuid 688 \
  --wallet_name <your_wallet> --wallet_hotkey <your_hotkey> \
  --port 8091 --external-ip <YOUR_PUBLIC_IP>
```

`--external-ip` must be the public IP validators can dial; it is
advertised on-chain at serve time. Default is your primary
interface IP, which is wrong behind NAT — pass it explicitly.
Validators query the advertised IP by default (loopback rewriting
is a same-host sandbox opt-in on the validator side and breaks
external miners; if a validator runs it, you are unreachable from
that validator).

Optional env:

- `GAUNTLET_MINER_SECRET` — stable commitment-salt secret across
  restarts. Default: fresh random per process. Never sent anywhere;
  salts are `hash(validator_nonce | secret | round | class | budget)`.
- `GAUNTLET_REVEAL_ALLOWLIST` — extra validator hotkeys allowed to
  fetch your reveals, comma-separated. By default reveals are
  served only to subnet validator-permit holders + owner UID 0
  (refreshed from the metagraph every minute). Validator1's permit verified active 24 Dec (block 8,729,485),
  so the default permit-holder path serves it; the allowlist
  remains available for extra validators.
- `GAUNTLET_VIA_PROXY=1` — only if your egress is an HTTP proxy
  (see README testnet deployment note).

## 4. Round flow and getting paid

1. Validator broadcasts target package + fresh nonce.
2. Validator queries `AttackCommit` per (class, budget); your miner
   builds the claim with your params and returns the commitment.
   The validator records receipt sequence/block/timestamp as audit
   metadata. Commitments are validator-local: not published
   on-chain, no chain-enforced commit window.
3. Validator queries `AttackReveal`; your miner serves claim + salt
   only to authorized validator hotkeys.
4. Validator re-executes every claim, adjudicates (inflated /
   replay-by-other-hotkey / duplicate / cost-inflation / malformed
   `invalid_claim` = zero with reason; all claimed metrics are
   required finite numbers), scores margin over the baseline grid,
   novelty ×0.5 per prior verified claim in the family, family
   cap, champion/tail 70/30 across independent positive
   families (single positive family: 100%), burn if
   scored claims exist and none beats the grid (a round with no
   revealed claims sets no weights). Identical claims (same
   executed-parameter fingerprint; budget/claimed numbers do not
   distinguish them) pay once to the `SHA256(round_nonce|hotkey)`
   tie-break winner — not the lowest UID, not batch position.
   Single-validator ordering: another validator with a different
   nonce may pick a different identical-claim winner. The nonce
   is sent to miners before commitment (salts derive from it),
   so a miner with many hotkeys can compute the tie-break per
   hotkey and choose which one submits/reveals — disclosed
   boundary, roadmap is hash(nonce)-first + reveal-or-forfeit +
   shared validator nonce, not implemented today.
5. First hotkey paid for a fingerprint owns it (ledger persists on
   the validator's disk across restarts): you may resubmit the
   same standing strategy in later rounds and keep earning;
   another hotkey copying the exact executed parameters gets
   `replay` zero, even with jittered/empty claimed numbers or at a
   different budget where the same plan executes.
6. Every round log recomputes with
   `python3 scripts/verify_round.py <round-log.json>`.

Commitments are not published on-chain and no commit window is
chain-enforced today; receipt sequence is validator-local audit
metadata and does not decide identical claims (nonce tie-break
above). What exists today is anti-copy and replay resistance within
the tested single-validator model, with disclosed Sybil and
nonce-selection limitations — not an anti-collusion guarantee.
It depends on an honest validator re-executing and publishing
its log, bounded by single-validator ordering and no shared
nonce today; Yuma sees only weights+stake. Keep the
miner process up between commit and reveal — unrevealed claims
live in memory. Live rounds are 0/5 (current build): this guide is
onboarding for the first external-miner rounds, not evidence they
have happened.
