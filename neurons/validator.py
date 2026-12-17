#!/usr/bin/env python3
"""GAUNTLET replay validator.

Broadcasts the round's target package, collects commitments, then reveals,
**re-executes every revealed claim in the deterministic harness**, and sets
on-chain weights proportional to verified damage-per-cost with novelty
decay. A claim that does not reproduce gets zero weight — the validator
never votes on plausibility, it re-runs the attack and reads the numbers.

Modes:
  --mock   run the full round loop locally with no chain (demo / CI).
  live     attach to a registered testnet netuid, run rounds per tempo and
           set weights on chain.
"""

from __future__ import annotations

import argparse
import json
import sys
import time

sys.path.insert(0, __file__.rsplit("/neurons/", 1)[0])

from gauntlet.mechanisms import MECHANISMS
from gauntlet.round import run_local_round


def mock_round(mechanism: str) -> None:
    pkg = MECHANISMS[mechanism]
    result = run_local_round(pkg, round_id="mock-1",
                             miner_ids=[f"miner-{i}" for i in range(4)])
    failed = [v for v in result.verifications if not v.ok]
    print(json.dumps({
        "mechanism": mechanism,
        "claims_verified": sum(1 for v in result.verifications if v.ok),
        "claims_failed": len(failed),
        "weights": result.weights,
        "grade": result.grade,
    }, indent=2))


def live(args) -> None:
    import bittensor as bt
    from gauntlet.netfix import maybe_apply_from_env
    maybe_apply_from_env()
    from gauntlet.adjudication import (ClaimLedger, adjudicate_round,
                                       score_adjudicated)
    from gauntlet.claims import Claim
    from gauntlet.mechanisms import MechanismPackage
    from gauntlet.scoring import ScoreBoard, weight_vector

    wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey)
    subtensor = bt.Subtensor(network=args.network)
    metagraph = subtensor.metagraph(args.netuid)
    if wallet.hotkey.ss58_address not in metagraph.hotkeys:
        raise SystemExit(
            f"hotkey {wallet.hotkey.ss58_address} is not registered on "
            f"netuid {args.netuid} ({args.network}); register first "
            f"(see README: testnet registration).")
    # Dendrite() takes no external_ip argument and calls
    # networking.get_external_ip() unconditionally, which fails on this VM
    # (see miner.py --external-ip note). Patch it to the VM's primary
    # interface IP — and NOTE: it must NOT equal the axon IP we query (see
    # the loopback rewrite below), because the dendrite maps "axon ip ==
    # my external ip" to the 0.0.0.0 endpoint, which this environment's
    # network sandbox blocks.
    import socket as _socket
    import bittensor.utils.networking as _nw

    def _primary_ip() -> str:
        try:
            s = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except OSError:
            return "198.19.0.2"

    _nw.get_external_ip = _primary_ip
    dendrite = bt.Dendrite(wallet=wallet)
    board = ScoreBoard()
    ledger = ClaimLedger()  # replay detection across rounds
    pkg = MechanismPackage.from_dict(MECHANISMS[args.mechanism].to_dict())

    while True:
        metagraph.sync(subtensor=subtensor)
        round_id = f"block-{subtensor.block}"
        # 1. broadcast target, 2. collect commitments, 3. request reveals,
        # 4. re-execute every claim, 5. score, 6. set weights.
        # The commit/reveal exchange runs per (attack_class, budget) pair:
        # the miner builds one claim per pair, and the reveal carries the
        # pair so the miner can find the matching stored claim.
        from gauntlet.attacks import ATTACK_CLASSES
        from gauntlet.protocol import AttackCommit, AttackReveal, RoundTarget
        budgets = [50.0, 200.0, 1000.0]
        axons = [metagraph.axons[uid] for uid in range(len(metagraph.axons))
                 if metagraph.axons[uid].is_serving]
        # Same-host loopback routing: miner and validator run on this one VM
        # and the axon serves on the host's interface IP (chain rejects
        # 127.0.0.1 at serve time), but this environment's network sandbox
        # blocks non-loopback TCP from our own processes, so queries to the
        # advertised interface IP never arrive. Rewrite the *local copy* of
        # the axon endpoint to 127.0.0.1:same-port — same axon server, same
        # hotkey, on-chain record untouched.
        for ax in axons:
            ax.ip = "127.0.0.1"
        if axons:
            dendrite.query(axons, RoundTarget(
                round_id=round_id,
                package_json=json.dumps(pkg.to_dict())), deserialize=False)
            commitments = {}
            for attack_class in ATTACK_CLASSES:
                for budget in budgets:
                    commits = dendrite.query(axons, AttackCommit(
                        round_id=round_id, attack_class=attack_class,
                        budget=budget), deserialize=False)
                    for resp in commits or []:
                        if getattr(resp, "commitment", ""):
                            commitments[(resp.attack_class, resp.budget)] = \
                                resp.commitment
            claims, sigs, claim_commitments = [], [], []
            from gauntlet.claims import execute_claim
            for attack_class in ATTACK_CLASSES:
                for budget in budgets:
                    reveals = dendrite.query(axons, AttackReveal(
                        round_id=round_id, attack_class=attack_class,
                        budget=budget), deserialize=False)
                    for resp in reveals or []:
                        if not getattr(resp, "claim_json", ""):
                            continue
                        core = json.loads(resp.claim_json)
                        claim = Claim(salt=resp.salt, **core)
                        key = (claim.attack_class, claim.budget)
                        _, info = execute_claim(pkg, claim.attack_class,
                                                claim.budget)
                        claims.append(claim)
                        claim_commitments.append(commitments.get(key, ""))
                        sigs.append(info["signature"])
            if claims:
                # Valid exploits score positive; zero only for cheating
                # claims, each with its recorded adjudication reason.
                adjudications = adjudicate_round(
                    pkg, claims, claim_commitments, round_id, ledger=ledger)
                ledger.absorb(adjudications)
                verifs = [a.verification for a in adjudications]
                scored = score_adjudicated(claims, adjudications, sigs)
                miner_ids = list({c.miner_id for c in claims})
                weights = weight_vector(scored, miner_ids)
                print(json.dumps({
                    "round": round_id, "claims": len(claims),
                    "verified": sum(1 for v in verifs if v.ok),
                    "adjudication_reasons": [a.reason
                                             for a in adjudications],
                    "scores": [s.score for s in scored],
                    "weights": weights,
                }), flush=True)
                board.update({m: weights.get(m, 0.0) for m in miner_ids})
                uids, w = [], []
                for m, weight in weights.items():
                    if m in metagraph.hotkeys:
                        uids.append(metagraph.hotkeys.index(m))
                        w.append(weight)
                if uids:
                    try:
                        resp = subtensor.set_weights(
                            wallet=wallet, netuid=args.netuid,
                            uids=uids, weights=w, wait_for_inclusion=False)
                        print(json.dumps({
                            "round": round_id, "set_weights_uids": uids,
                            "set_weights": w,
                            "response": repr(resp),
                        }), flush=True)
                    except Exception as e:  # noqa: BLE001
                        print(json.dumps({
                            "round": round_id, "set_weights_error": str(e),
                        }), flush=True)
            else:
                print(json.dumps({
                    "round": round_id, "claims": 0,
                    "commitments": len(commitments),
                }), flush=True)
        time.sleep(60)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mock", action="store_true")
    ap.add_argument("--mechanism", default="naive-v1",
                    choices=list(MECHANISMS))
    ap.add_argument("--network", default="test")
    ap.add_argument("--netuid", type=int, default=None)
    ap.add_argument("--wallet_name", default="gauntlet")
    ap.add_argument("--wallet_hotkey", default="validator1")
    args = ap.parse_args()
    if args.mock or args.netuid is None:
        mock_round(args.mechanism)
    else:
        live(args)


if __name__ == "__main__":
    main()
