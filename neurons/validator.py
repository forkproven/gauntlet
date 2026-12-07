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
    from gauntlet.claims import Claim, verify_claim
    from gauntlet.mechanisms import MechanismPackage
    from gauntlet.scoring import ScoreBoard, score_round, weight_vector

    wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey)
    subtensor = bt.Subtensor(network=args.network)
    metagraph = subtensor.metagraph(args.netuid)
    if wallet.hotkey.ss58_address not in metagraph.hotkeys:
        raise SystemExit(
            f"hotkey {wallet.hotkey.ss58_address} is not registered on "
            f"netuid {args.netuid} ({args.network}); register first "
            f"(see README: testnet registration).")
    dendrite = bt.Dendrite(wallet=wallet)
    board = ScoreBoard()
    pkg = MechanismPackage.from_dict(MECHANISMS[args.mechanism].to_dict())

    while True:
        metagraph.sync(subtensor=subtensor)
        round_id = f"block-{subtensor.block}"
        # 1. broadcast target, 2. collect commitments, 3. request reveals,
        # 4. re-execute every claim, 5. score, 6. set weights.
        from gauntlet.protocol import AttackCommit, AttackReveal, RoundTarget
        axons = [metagraph.axons[uid] for uid in range(len(metagraph.axons))
                 if metagraph.axons[uid].is_serving]
        if axons:
            dendrite.query(axons, RoundTarget(
                round_id=round_id,
                package_json=json.dumps(pkg.to_dict())), deserialize=False)
            commits = dendrite.query(axons, AttackCommit(
                round_id=round_id), deserialize=False)
            commitments = {}
            for resp in commits or []:
                if getattr(resp, "commitment", ""):
                    commitments[(resp.attack_class, resp.budget)] = \
                        resp.commitment
            reveals = dendrite.query(axons, AttackReveal(
                round_id=round_id), deserialize=False)
            claims, verifs, sigs = [], [], []
            from gauntlet.claims import execute_claim
            for resp in reveals or []:
                if not getattr(resp, "claim_json", ""):
                    continue
                core = json.loads(resp.claim_json)
                claim = Claim(salt=resp.salt, **core)
                key = (claim.attack_class, claim.budget)
                verif = verify_claim(pkg, claim,
                                     commitments.get(key, ""))
                _, info = execute_claim(pkg, claim.attack_class,
                                        claim.budget)
                claims.append(claim)
                verifs.append(verif)
                sigs.append(info["signature"])
            if claims:
                scored = score_round(claims, verifs, sigs)
                miner_ids = list({c.miner_id for c in claims})
                weights = weight_vector(scored, miner_ids)
                board.update({m: weights.get(m, 0.0) for m in miner_ids})
                uids, w = [], []
                for m, weight in weights.items():
                    if m in metagraph.hotkeys:
                        uids.append(metagraph.hotkeys.index(m))
                        w.append(weight)
                if uids:
                    subtensor.set_weights(
                        wallet=wallet, netuid=args.netuid,
                        uids=uids, weights=w, wait_for_inclusion=False)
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
