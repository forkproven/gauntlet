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
Multi-knob tuning beyond the grid is what gets paid — parameter
search inside a bounded space, measured as margin over the grid.

Set your parameters per class with `GAUNTLET_STRATEGY_PARAMS_JSON`
(your env wins over any validator suggestion):

```bash
export GAUNTLET_STRATEGY_PARAMS_JSON='{
  "sybil":     {"n_bots": 2, "work_per_bot": 0.15},
  "collusion": {"ring_size": 4, "work_each": 0.15},
  "freerider": {"n_bots": 2, "work_per_bot": 0.15},
  "weight_copy": {"n_copies": 1, "copied_work_frac": 1.0,
                  "stake_multiplier": 1.0}
}'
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
  (refreshed from the metagraph every minute). Add a validator here
  if its permit is still pending its first epoch.
- `GAUNTLET_VIA_PROXY=1` — only if your egress is an HTTP proxy
  (see README testnet deployment note).

## 4. Round flow and getting paid

1. Validator broadcasts target package + fresh nonce.
2. Validator queries `AttackCommit` per (class, budget); your miner
   builds the claim with your params and returns the commitment.
   The validator records receipt sequence/block/timestamp.
3. Validator queries `AttackReveal`; your miner serves claim + salt
   only to authorized validator hotkeys.
4. Validator re-executes every claim, adjudicates (inflated /
   replay-by-other-hotkey / duplicate / cost-inflation = zero with
   reason), scores margin over the baseline grid, novelty ×0.5 per
   prior verified claim in the family, family cap, champion/tail
   70/30 across independent families, burn if nothing beats the
   grid. Identical claims pay the earliest recorded commitment.
5. First hotkey paid for a claim fingerprint owns it: you may
   resubmit the same standing strategy in later rounds and keep
   earning; another hotkey copying it gets `replay` zero.
6. Every round log recomputes with
   `python3 scripts/verify_round.py <round-log.json>`.

Commitments are not published on-chain and no commit window is
chain-enforced today; commit order is the validator's recorded
receipt sequence. Keep the miner process up between commit and
reveal — unrevealed claims live in memory.
