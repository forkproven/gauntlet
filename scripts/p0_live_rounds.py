#!/usr/bin/env python3
"""GAUNTLET P0 rounds anchored to testnet NetUID 688 (16 Dec 2026).

SAFETY GATE (24 Dec 2026 fix round 3): by default this script is
DRY — it reads chain state and scores rounds locally, but sends NO
chain transaction: no add_stake, no move_stake, no set_weights.
The historical defaults (stake 0.005 TAO to validator1, move 1500
alpha owner->validator1) only execute with the explicit opt-in
``--i-understand-live-stake``. This script queries its OWN same-host
miner1 axon over loopback and injects labelled cheat claims; it is
not evidence of an external miner, external validator, or live
round — external-miner evidence needs MINER-GUIDE onboarding plus
published round logs and on-chain weights from the neuron path.

Runs >=3 sequential rounds anchored to live chain blocks. Each round:

- honest claims are requested from the miner1 axon (commit -> reveal);
  if axon transport fails in this environment, claims fall back to the
  identical in-process miner code path and are labelled as such per row;
- four adversarial test claims are injected and labelled as injected:
  inflated, replay (prior round), duplicate/copy, cost-inflation;
- TWO validators (owner UID 0 and validator1 UID 2) independently
  adjudicate the identical claim set, score it, and submit weights;
- a valid exploit scores positive; every zero carries its distinct
  adjudication reason.

Outputs (results/p0_<ts>/): rounds.json, rounds.csv, hyperparams.json,
chain_snapshots.json, run.log. Every row carries the chain block the
round was anchored to, so the table can be traced to chain reads.

    env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy \
        -u ALL_PROXY -u all_proxy \
        .venv/bin/python scripts/p0_live_rounds.py --netuid 688
"""

from __future__ import annotations

import argparse
import copy
import csv
import json
import os
import signal
import socket
import subprocess
import sys
import time

ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

from gauntlet.adjudication import ClaimLedger  # noqa: E402
from gauntlet.attacks import ATTACK_CLASSES  # noqa: E402
from gauntlet.claims import Claim, derive_salt, make_claim  # noqa: E402
from gauntlet.mechanisms import MECHANISMS  # noqa: E402
from gauntlet.netfix import apply_proxy_route  # noqa: E402
from gauntlet.validator_core import commitment_key, score_validator_round  # noqa: E402

CLEAN_ENV = {k: v for k, v in os.environ.items()
             if k.lower() not in ("https_proxy", "http_proxy", "all_proxy")}
CLEAN_ENV["GAUNTLET_VIA_PROXY"] = "1"

VALIDATORS = (("owner", "validator-owner"), ("validator1", "validator1"))
BUDGETS = (50.0, 200.0, 1000.0)


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def connect(retries: int, wait_s: int):
    import bittensor as bt
    last = None
    for attempt in range(1, retries + 1):
        try:
            st = bt.Subtensor(network="test")
            block = st.block
            log(f"connected testnet block={block} attempt={attempt}")
            return st
        except Exception as e:  # noqa: BLE001 - egress flap is expected here
            last = e
            log(f"connect attempt {attempt}/{retries} failed: {type(e).__name__}: {e}")
            if attempt < retries:
                time.sleep(wait_s)
    raise SystemExit(f"could not connect to testnet after {retries} attempts: {last!r}")


def snapshot(st, netuid: int, label: str) -> dict:
    snap: dict = {"label": label, "block": None}
    try:
        snap["block"] = st.block
    except Exception as e:  # noqa: BLE001
        snap["block_error"] = repr(e)
    try:
        hp = st.get_subnet_hyperparameters(netuid)
        snap["hyperparameters"] = dict(hp.items()) if hp is not None else None
    except Exception as e:  # noqa: BLE001
        snap["hyperparameters_error"] = repr(e)
    for name, fn in (
        ("commit_reveal_enabled", lambda: st.commit_reveal_enabled(netuid)),
        ("tempo", lambda: st.tempo(netuid)),
        ("weights_rate_limit", lambda: st.weights_rate_limit(netuid)),
        ("immunity_period", lambda: st.immunity_period(netuid)),
        ("registration_burn_tao", lambda: float(st.recycle(netuid).tao)
         if st.recycle(netuid) is not None else None),
        ("validator_permits", lambda: st.get_subnet_validator_permits(netuid)),
    ):
        try:
            snap[name] = fn()
        except Exception as e:  # noqa: BLE001
            snap[f"{name}_error"] = repr(e)
    try:
        mg = st.metagraph(netuid)
        snap["metagraph"] = [{
            "uid": i, "hotkey": mg.hotkeys[i],
            "validator_permit": bool(mg.validator_permit[i]),
            "stake_tao": float(mg.S[i]),
            "incentive": float(mg.I[i]), "dividends": float(mg.D[i]),
            "consensus": float(mg.C[i]),
            "last_update": int(mg.last_update[i]),
            "axon_ip": mg.axons[i].ip, "axon_port": mg.axons[i].port,
            "axon_is_serving": bool(mg.axons[i].is_serving),
        } for i in range(len(mg.hotkeys))]
    except Exception as e:  # noqa: BLE001
        snap["metagraph_error"] = repr(e)
    try:
        rows = list(st.query_map_subtensor("Weights", params=[netuid]))
        snap["weights_storage"] = [
            {"validator_uid": int(uid),
             "weights": [[int(u), int(w)] for u, w in row]}
            for uid, row in rows]
    except Exception as e:  # noqa: BLE001
        snap["weights_storage_error"] = repr(e)
    try:
        commits = st.get_timelocked_weight_commits(netuid)
        snap["timelocked_weight_commits"] = json.loads(
            json.dumps(commits, default=str)) if commits else []
    except Exception as e:  # noqa: BLE001
        snap["timelocked_weight_commits_error"] = repr(e)
    return snap


def response_dict(resp) -> dict:
    out = {"repr": repr(resp)}
    for attr in ("success", "message", "extrinsic_fee"):
        try:
            out[attr] = json.loads(json.dumps(getattr(resp, attr), default=str))
        except Exception:  # noqa: BLE001
            pass
    receipt = getattr(resp, "extrinsic_receipt", None)
    if receipt is not None:
        for attr in ("block_number", "extrinsic_index", "extrinsic_hash",
                     "block_hash"):
            try:
                out[f"receipt_{attr}"] = str(getattr(receipt, attr))
            except Exception:  # noqa: BLE001
                pass
    return out


def start_miner(netuid: int, outdir: str):
    py = os.path.join(ROOT, ".venv", "bin", "python")
    lf = open(os.path.join(outdir, "miner.log"), "w")
    proc = subprocess.Popen(
        [py, os.path.join(ROOT, "neurons", "miner.py"), "--network", "test",
         "--netuid", str(netuid), "--wallet_hotkey", "miner1",
         "--port", "8091"],
        cwd=ROOT, env=CLEAN_ENV, stdout=lf, stderr=subprocess.STDOUT,
        start_new_session=True)
    log(f"miner subprocess pid={proc.pid}, waiting for axon serve")
    return proc, lf


def axon_claims(st, netuid: int, pkg, round_id: str, miner_hotkey: str):
    """Commit->reveal against the miner axon. Returns (claims,
    commitments, commit_order) or ([], [], []) if transport fails;
    caller labels the fallback honestly. A fresh nonce is sent so
    the miner derives salts from nonce + its own secret; commit
    receipt sequence/block/timestamp are recorded per commitment."""
    import bittensor as bt
    import bittensor.utils.networking as nw
    from gauntlet.protocol import AttackCommit, AttackReveal, RoundTarget

    def _primary_ip() -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except OSError:
            return "198.19.0.2"

    nw.get_external_ip = _primary_ip
    wallet = bt.Wallet(name="gauntlet", hotkey="validator1")
    dendrite = bt.Dendrite(wallet=wallet)
    mg = st.metagraph(netuid)
    axons = []
    for uid in range(len(mg.hotkeys)):
        if mg.hotkeys[uid] == miner_hotkey and mg.axons[uid].is_serving:
            ax = mg.axons[uid]
            # p0 queries its own same-host miner1 axon: loopback opt-in
            # for this script only (external miners use advertised IPs
            # in neurons/validator.py unless --loopback-axons is set).
            ax.ip = "127.0.0.1"
            axons.append(ax)
    if not axons:
        log("axon transport: miner axon not serving in metagraph")
        return [], [], []
    import secrets as _secrets
    nonce = _secrets.token_hex(16)
    dendrite.query(axons, RoundTarget(
        round_id=round_id, nonce=nonce,
        package_json=json.dumps(pkg.to_dict())),
        deserialize=False, timeout=20)
    commitments, commit_meta, sequence = {}, {}, 0
    for cls in ATTACK_CLASSES:
        for budget in BUDGETS:
            resps = dendrite.query(axons, AttackCommit(
                round_id=round_id, attack_class=cls, budget=budget,
                nonce=nonce),
                deserialize=False, timeout=20)
            for ax, resp in zip(axons, resps or []):
                if getattr(resp, "commitment", ""):
                    key = commitment_key(ax.hotkey, cls, budget)
                    commitments[key] = resp.commitment
                    commit_meta[key] = {
                        "sequence": sequence, "block": st.block,
                        "timestamp": time.strftime(
                            "%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                    sequence += 1
    claims, claim_commitments, claim_order = [], [], []
    for cls in ATTACK_CLASSES:
        for budget in BUDGETS:
            resps = dendrite.query(axons, AttackReveal(
                round_id=round_id, attack_class=cls, budget=budget),
                deserialize=False, timeout=20)
            for ax, resp in zip(axons, resps or []):
                if getattr(resp, "claim_json", ""):
                    try:
                        core = json.loads(resp.claim_json)
                        claim = Claim(salt=resp.salt, **core)
                    except (ValueError, TypeError, KeyError):
                        continue  # malformed own-miner reveal: skip pair
                    if claim.miner_id != ax.hotkey:
                        continue
                    claims.append(claim)
                    key = commitment_key(ax.hotkey, cls, budget)
                    claim_commitments.append(commitments.get(key, ""))
                    claim_order.append(commit_meta.get(key, {
                        "sequence": 10 ** 9 + len(claims),
                        "block": st.block,
                        "timestamp": time.strftime(
                            "%Y-%m-%dT%H:%M:%SZ", time.gmtime())}))
    log(f"axon transport: {len(claims)} claims, {len(commitments)} commitments")
    return claims, claim_commitments, claim_order


def injected_cheats(pkg, round_id: str, valid_claim: Claim,
                    prior_round_claim: Claim | None):
    """Four labelled adversarial test claims derived from a valid claim."""
    cheats = []
    inflated = copy.deepcopy(valid_claim)
    inflated.miner_id = "injected-inflated"
    inflated.claimed = dict(inflated.claimed)
    # +5 points as well as x2: against hardened-v1 the honest drain can
    # be exactly 0.00, and 0 x 2 would make the cheat an exact duplicate
    # instead of an inflated claim.
    inflated.claimed["emission_drain_pct"] = (
        inflated.claimed["emission_drain_pct"] * 2.0 + 5.0)
    inflated.salt = f"{round_id}:injected-inflated"
    cheats.append(("injected_inflated", inflated))

    if prior_round_claim is not None:
        replay = copy.deepcopy(prior_round_claim)
        replay.miner_id = "injected-replay"
        # round_id deliberately left at the prior round: that is the cheat.
        cheats.append(("injected_replay", replay))
    else:
        replay = make_claim("p0-prior-round", "injected-replay", pkg,
                            valid_claim.attack_class, valid_claim.budget,
                            salt="prior")
        cheats.append(("injected_replay", replay))

    duplicate = copy.deepcopy(valid_claim)
    duplicate.miner_id = "injected-duplicate-copy"
    duplicate.salt = f"{round_id}:injected-duplicate"
    cheats.append(("injected_duplicate_copy", duplicate))

    cost = make_claim(round_id, "injected-cost-inflation", pkg,
                      "weight_copy", 200.0, salt=f"{round_id}:cost")
    cost.claimed = dict(cost.claimed)
    cost.claimed["attack_cost"] *= 0.1  # understated: inflates damage/cost
    cheats.append(("injected_cost_inflation", cost))
    return cheats


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser()
    ap.add_argument("--netuid", type=int, default=688)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--mechanisms", default="naive-v1,stake-mid-v1,hardened-v1")
    ap.add_argument("--round-gap-seconds", type=int, default=75)
    ap.add_argument("--connect-retries", type=int, default=20)
    ap.add_argument("--connect-wait-seconds", type=int, default=30)
    ap.add_argument("--stake-validator1-tao", type=float, default=0.005,
                    help="stake coldkey->validator1 to seek validator permit; 0 skips")
    ap.add_argument("--move-alpha-to-validator1", type=float, default=1500.0,
                    help="move alpha stake owner hotkey->validator1 (same coldkey) "
                         "to clear the ~1000 stake-weight validator threshold; "
                         "owner UID is permit-exempt. 0 skips")
    ap.add_argument("--no-miner-subprocess", action="store_true")
    ap.add_argument("--i-understand-live-stake", action="store_true",
                    help="explicit opt-in for chain transactions "
                         "(add_stake / move_stake / set_weights). "
                         "Without it this script is dry: chain reads "
                         "+ local scoring only, no transaction sent")
    return ap


def live_transactions_allowed(args) -> bool:
    return bool(getattr(args, "i_understand_live_stake", False))


def main() -> None:
    args = build_parser().parse_args()
    live_tx = live_transactions_allowed(args)
    if not live_tx:
        log("DRY RUN: no add_stake/move_stake/set_weights will be "
            "sent (pass --i-understand-live-stake to opt in)")

    if not apply_proxy_route():
        raise SystemExit("proxy route failed to initialise")
    for _ in range(30):
        try:
            s = socket.create_connection(("127.0.0.1", 443), timeout=2)
            s.close()
            break
        except OSError:
            time.sleep(1)

    ts = int(time.time())
    outdir = os.path.join(ROOT, "results", f"p0_live_rounds_{ts}")
    os.makedirs(outdir, exist_ok=True)
    log(f"outdir={outdir}")

    import bittensor as bt
    st = connect(args.connect_retries, args.connect_wait_seconds)
    snapshots = [snapshot(st, args.netuid, "before")]
    log(f"snapshot before: block={snapshots[0].get('block')} "
        f"hyperparams={snapshots[0].get('hyperparameters')} "
        f"weights_storage={snapshots[0].get('weights_storage')}")

    wallets = {name: bt.Wallet(name="gauntlet", hotkey=name)
               for name in ("owner", "miner1", "validator1")}
    miner_hotkey = wallets["miner1"].hotkey.ss58_address
    coldkey = wallets["owner"].coldkeypub.ss58_address
    balance_before = None
    try:
        balance_before = float(st.get_balance(coldkey).tao)
    except Exception as e:  # noqa: BLE001
        log(f"balance read failed: {e!r}")
    log(f"coldkey={coldkey} balance_tao={balance_before}")

    stake_record = {"requested_tao": args.stake_validator1_tao,
                    "attempted": False, "live_transactions": live_tx}
    mg_rows = {r["hotkey"]: r for r in snapshots[0].get("metagraph", [])}
    v1_row = mg_rows.get(wallets["validator1"].hotkey.ss58_address, {})
    if not live_tx:
        stake_record["skipped_reason"] = (
            "dry run: --i-understand-live-stake not passed")
    elif args.stake_validator1_tao > 0 and not v1_row.get("validator_permit"):
        if balance_before is not None and balance_before > args.stake_validator1_tao + 0.001:
            stake_record["attempted"] = True
            try:
                resp = st.add_stake(
                    wallet=wallets["owner"], netuid=args.netuid,
                    hotkey_ss58=wallets["validator1"].hotkey.ss58_address,
                    amount=bt.Balance.from_tao(args.stake_validator1_tao))
                stake_record["response"] = response_dict(resp)
                log(f"add_stake validator1 {args.stake_validator1_tao} tao: {resp!r}")
            except Exception as e:  # noqa: BLE001
                stake_record["error"] = repr(e)
                log(f"add_stake failed: {e!r}")
        else:
            stake_record["skipped_reason"] = (
                f"balance {balance_before} too low for stake + fees")
            log(f"stake skipped: {stake_record['skipped_reason']}")
    # Validator permit needs stake weight above the chain threshold
    # (~1000, docs 16 Dec); 0.005 tau alone cannot clear it. Owner UID
    # holds ~7326 alpha and is permit-exempt, so move part of that alpha
    # stake to validator1 (same coldkey) instead of buying anything.
    move_record = {"requested_alpha": args.move_alpha_to_validator1,
                   "attempted": False}
    try:
        mg_now = st.metagraph(args.netuid)
        uid_by_hk = {hk: i for i, hk in enumerate(mg_now.hotkeys)}
        owner_uid = uid_by_hk.get(wallets["owner"].hotkey.ss58_address)
        v1_uid = uid_by_hk.get(wallets["validator1"].hotkey.ss58_address)
        owner_stake = float(mg_now.S[owner_uid]) if owner_uid is not None else 0.0
        v1_stake = float(mg_now.S[v1_uid]) if v1_uid is not None else 0.0
        move_record.update({"owner_stake_before": owner_stake,
                            "validator1_stake_before": v1_stake})
        if not live_tx:
            move_record["skipped_reason"] = (
                "dry run: --i-understand-live-stake not passed")
        elif (args.move_alpha_to_validator1 > 0 and v1_stake < 1000.0
                and owner_stake > args.move_alpha_to_validator1 + 1000.0):
            move_record["attempted"] = True
            resp = st.move_stake(
                wallet=wallets["owner"], origin_netuid=args.netuid,
                origin_hotkey_ss58=wallets["owner"].hotkey.ss58_address,
                destination_netuid=args.netuid,
                destination_hotkey_ss58=wallets["validator1"].hotkey.ss58_address,
                amount=bt.Balance.from_tao(args.move_alpha_to_validator1))
            move_record["response"] = response_dict(resp)
            log(f"move_stake {args.move_alpha_to_validator1} alpha owner->validator1: {resp!r}")
        else:
            move_record["skipped_reason"] = (
                f"owner_stake={owner_stake} validator1_stake={v1_stake}")
            log(f"move_stake skipped: {move_record['skipped_reason']}")
    except Exception as e:  # noqa: BLE001
        move_record["error"] = repr(e)
        log(f"move_stake failed: {e!r}")
    stake_record["move_alpha"] = move_record
    snapshots.append(snapshot(st, args.netuid, "after_stake_attempt"))

    miner_proc = miner_log = None
    if not args.no_miner_subprocess:
        miner_proc, miner_log = start_miner(args.netuid, outdir)
        time.sleep(35)

    mechanisms = [m.strip() for m in args.mechanisms.split(",") if m.strip()]
    ledgers = {label: ClaimLedger() for _, label in VALIDATORS}
    rows: list[dict] = []
    rounds_meta: list[dict] = []
    prior_round_claim: Claim | None = None

    try:
        for r in range(1, args.rounds + 1):
            mechanism = mechanisms[(r - 1) % len(mechanisms)]
            pkg = MECHANISMS[mechanism]
            block_start = st.block
            round_id = f"p0-r{r}-block-{block_start}"
            log(f"=== round {r}/{args.rounds} {round_id} mechanism={mechanism}")

            claims, commitments, claim_order, sources = [], [], [], []
            try:
                claims, commitments, claim_order = axon_claims(
                    st, args.netuid, pkg, round_id, miner_hotkey)
            except Exception as e:  # noqa: BLE001
                log(f"axon transport failed, labelled fallback: {e!r}")
                claims, commitments, claim_order = [], [], []
            if len(claims) == len(ATTACK_CLASSES) * len(BUDGETS):
                sources = ["miner1_axon_commit_reveal"] * len(claims)
            else:
                # Labelled in-process fallback: same salt derivation
                # as the live miner (random nonce + local secret), so
                # fallback commitments are not guessable either.
                import secrets as _secrets
                fb_nonce = _secrets.token_hex(16)
                fb_secret = _secrets.token_hex(32)
                claims, commitments, claim_order = [], [], []
                for cls in ATTACK_CLASSES:
                    for budget in BUDGETS:
                        c = make_claim(
                            round_id, miner_hotkey, pkg, cls, budget,
                            salt=derive_salt(fb_nonce, fb_secret,
                                             round_id, cls, budget))
                        claims.append(c)
                        commitments.append(c.commitment())
                        claim_order.append({
                            "sequence": len(claim_order),
                            "block": block_start,
                            "timestamp": time.strftime(
                                "%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
                sources = ["in_process_miner_code_path_fallback"] * len(claims)
                log("using labelled in-process fallback for honest claims")

            valid_claim = next(c for c in claims
                               if c.attack_class == "sybil" and c.budget == 200.0)
            for source, cheat in injected_cheats(pkg, round_id, valid_claim,
                                                 prior_round_claim):
                claims.append(cheat)
                commitments.append(cheat.commitment())
                claim_order.append({
                    "sequence": len(claim_order), "block": block_start,
                    "timestamp": time.strftime(
                        "%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
                sources.append(source)

            mg = st.metagraph(args.netuid)
            uid_by_hotkey = {hk: i for i, hk in enumerate(mg.hotkeys)}
            round_meta = {
                "round": r, "round_id": round_id, "mechanism": mechanism,
                "block_start": block_start, "claims": len(claims),
                "validators": {},
            }
            burn_hotkey = wallets["owner"].hotkey.ss58_address
            import secrets as _secrets2
            round_nonce = _secrets2.token_hex(16)
            for hotkey_name, label in VALIDATORS:
                miner_ids = sorted({c.miner_id for c in claims})
                vresult = score_validator_round(
                    pkg, claims, commitments, round_id,
                    miner_ids=miner_ids, burn_uid=burn_hotkey,
                    ledger=ledgers[label], commit_order=claim_order,
                    validator_hotkey=wallets[hotkey_name].hotkey.ss58_address,
                    round_nonce=round_nonce,
                    block=block_start,
                    valid_uids=set(mg.hotkeys) | {burn_hotkey})
                adjudications = vresult.adjudications
                # Ownership now, best-paid record only after a
                # successful live set_weights (fix round 7 split;
                # a dry run must not birth a paid record).
                ledgers[label].absorb(adjudications, only_paid=True,
                                      include_best_paid=False)
                ledgers[label].save(os.path.join(
                    outdir, f"ledger-{label}.json"))
                weights = vresult.weights
                with open(os.path.join(
                        outdir, f"round-{r}-{label}-log.json"), "w") as f:
                    json.dump(vresult.log, f, indent=2)
                # On-chain row: only registered miners can receive weight.
                uids, w = [], []
                for miner_id, weight in sorted(weights.items()):
                    if miner_id in uid_by_hotkey and weight > 0:
                        uids.append(uid_by_hotkey[miner_id])
                        w.append(weight)
                # Normalise the on-chain row to sum 1 if anything is payable.
                if w:
                    total = sum(w)
                    w = [x / total for x in w]
                block_before_submit = st.block
                submit = {"uids": uids, "weights": w,
                          "block_before_submit": block_before_submit,
                          "live_transactions": live_tx}
                if uids and not live_tx:
                    submit["skipped_reason"] = (
                        "dry run: --i-understand-live-stake not passed")
                elif uids:
                    try:
                        resp = st.set_weights(
                            wallet=wallets[hotkey_name], netuid=args.netuid,
                            uids=uids, weights=w, wait_for_inclusion=True,
                            wait_for_finalization=False)
                        submit["response"] = response_dict(resp)
                        if getattr(resp, "success", True) is not False:
                            ledgers[label].record_best_paid(
                                adjudications)
                            ledgers[label].save(os.path.join(
                                outdir, f"ledger-{label}.json"))
                            submit["best_paid_recorded"] = True
                    except Exception as e:  # noqa: BLE001
                        submit["error"] = repr(e)
                try:
                    submit["block_after_submit"] = st.block
                except Exception as e:  # noqa: BLE001
                    submit["block_after_error"] = repr(e)
                v_uid = uid_by_hotkey.get(
                    wallets[hotkey_name].hotkey.ss58_address)
                round_meta["validators"][label] = {
                    "hotkey_name": hotkey_name, "validator_uid": v_uid,
                    "validator_permit": bool(mg.validator_permit[v_uid])
                    if v_uid is not None else None,
                    "weight_vector_all_miners": weights,
                    "onchain_submit": submit,
                    "reasons": [a.reason for a in adjudications],
                }
                log(f"{label} uid={v_uid} permit="
                    f"{round_meta['validators'][label]['validator_permit']} "
                    f"weights={weights} submit={submit.get('response', submit.get('error'))}")
                for c, adj, final, novelty, source in zip(
                        claims, adjudications, vresult.per_claim_final,
                        vresult.novelty_factors, sources):
                    rows.append({
                        "round": r, "round_id": round_id,
                        "mechanism": mechanism, "block_start": block_start,
                        "validator": label, "validator_uid": v_uid,
                        "miner_id": c.miner_id, "claim_source": source,
                        "attack_class": c.attack_class, "budget": c.budget,
                        "claimed_drain_pct": (c.claimed.get(
                            "emission_drain_pct")
                            if isinstance(c.claimed, dict) else None),
                        "claimed_attack_cost": (c.claimed.get(
                            "attack_cost")
                            if isinstance(c.claimed, dict) else None),
                        "reproduced_drain_pct": adj.verification.reproduced.get(
                            "emission_drain_pct"),
                        "reproduced_attack_cost": adj.verification.reproduced.get(
                            "attack_cost"),
                        "adjudication_reason": adj.reason,
                        "adjudication_detail": adj.detail,
                        "score": final, "novelty_factor": novelty,
                        "burn": vresult.burn,
                        "champion_family": vresult.champion_family,
                        "miner_weight": weights.get(c.miner_id, 0.0),
                        "fingerprint": adj.fingerprint,
                    })
            rounds_meta.append(round_meta)
            prior_round_claim = valid_claim
            snapshots.append(snapshot(st, args.netuid, f"after_round_{r}"))
            log(f"round {r} done block={snapshots[-1].get('block')} "
                f"weights_storage={snapshots[-1].get('weights_storage')} "
                f"permits={snapshots[-1].get('validator_permits')}")
            if r < args.rounds:
                log(f"gap {args.round_gap_seconds}s before next round")
                time.sleep(args.round_gap_seconds)
    finally:
        if miner_proc is not None and miner_proc.poll() is None:
            os.killpg(miner_proc.pid, signal.SIGTERM)
            try:
                miner_proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(miner_proc.pid, signal.SIGKILL)
                miner_proc.wait(timeout=10)
        if miner_log is not None:
            miner_log.close()

    balance_after = None
    try:
        balance_after = float(st.get_balance(coldkey).tao)
    except Exception as e:  # noqa: BLE001
        log(f"balance_after read failed: {e!r}")

    result = {
        "netuid": args.netuid, "network": "test",
        "started_at_unix": ts, "coldkey": coldkey,
        "balance_before_tao": balance_before,
        "balance_after_tao": balance_after,
        "stake_validator1": stake_record,
        "rounds": rounds_meta, "rows": rows, "snapshots": snapshots,
    }
    with open(os.path.join(outdir, "rounds.json"), "w") as f:
        json.dump(result, f, indent=2)
    with open(os.path.join(outdir, "hyperparams.json"), "w") as f:
        json.dump({k: snapshots[0].get(k) for k in (
            "block", "hyperparameters", "commit_reveal_enabled", "tempo",
            "weights_rate_limit", "immunity_period",
            "registration_burn_tao", "validator_permits")}, f, indent=2)
    with open(os.path.join(outdir, "chain_snapshots.json"), "w") as f:
        json.dump(snapshots, f, indent=2)
    if rows:
        with open(os.path.join(outdir, "rounds.csv"), "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
    print(json.dumps({"outdir": outdir, "rounds": len(rounds_meta),
                      "rows": len(rows)}))
    log(f"evidence dir: {outdir}")


if __name__ == "__main__":
    main()
