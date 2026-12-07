#!/usr/bin/env python3
"""GAUNTLET attack-agent miner.

Loads the round's target mechanism package, develops attacks from the
attack library, and plays commit -> reveal against validators. The actual
attack execution is the shared deterministic core (``gauntlet.claims``) —
the same code validators re-execute, so an honest miner's numbers always
reproduce.

Modes:
  --mock   run the full round loop locally with no chain (demo / CI).
  live     attach to a registered testnet netuid and serve an axon.
"""

from __future__ import annotations

import argparse
import json
import sys
import time

sys.path.insert(0, __file__.rsplit("/neurons/", 1)[0])

from gauntlet.mechanisms import MECHANISMS, MechanismPackage
from gauntlet.claims import make_claim
from gauntlet.round import run_local_round


def mock_round(mechanism: str) -> None:
    pkg = MECHANISMS[mechanism]
    result = run_local_round(pkg, round_id="mock-1",
                             miner_ids=[f"miner-{i}" for i in range(4)])
    print(json.dumps({
        "mechanism": mechanism,
        "claims": len(result.claims),
        "verified": sum(1 for v in result.verifications if v.ok),
        "weights": result.weights,
        "overall_grade": result.grade["overall_grade"],
    }, indent=2))


def live(args) -> None:
    import bittensor as bt
    from gauntlet.netfix import maybe_apply_from_env
    maybe_apply_from_env()
    from gauntlet.protocol import AttackCommit, AttackReveal, RoundTarget

    wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey)
    subtensor = bt.Subtensor(network=args.network)
    metagraph = subtensor.metagraph(args.netuid)
    if wallet.hotkey.ss58_address not in metagraph.hotkeys:
        raise SystemExit(
            f"hotkey {wallet.hotkey.ss58_address} is not registered on "
            f"netuid {args.netuid} ({args.network}); register first "
            f"(see README: testnet registration).")

    state = {"pkg": None, "claims": {}}

    def forward_target(synapse: RoundTarget) -> RoundTarget:
        state["pkg"] = MechanismPackage.from_dict(
            json.loads(synapse.package_json))
        return synapse

    def forward_commit(synapse: AttackCommit) -> AttackCommit:
        pkg = state["pkg"]
        if pkg is None:
            return synapse
        claim = make_claim(synapse.round_id, wallet.hotkey.ss58_address,
                           pkg, synapse.attack_class, synapse.budget,
                           salt=f"{synapse.round_id}:{synapse.commitment}")
        # salt is bound to the validator-provided nonce field so the reveal
        # can be checked by any validator, not just the requester
        state["claims"][(synapse.round_id, synapse.attack_class,
                         synapse.budget)] = claim
        synapse.commitment = claim.commitment()
        return synapse

    def forward_reveal(synapse: AttackReveal) -> AttackReveal:
        # reveal is served from a separate query in this template: the
        # validator asks for the full claim after the commit window closes
        key = (synapse.round_id, synapse.attack_class, synapse.budget)
        claim = state["claims"].get(key)
        if claim is not None:
            synapse.claim_json = json.dumps(claim.core_dict())
            synapse.salt = claim.salt
        return synapse

    axon = bt.Axon(wallet=wallet, port=args.port)
    axon.attach(forward_fn=forward_target)
    axon.attach(forward_fn=forward_commit)
    axon.attach(forward_fn=forward_reveal)
    axon.serve(netuid=args.netuid, subtensor=subtensor)
    axon.start()
    print(f"miner serving on port {args.port}, netuid {args.netuid}")
    while True:
        time.sleep(60)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mock", action="store_true")
    ap.add_argument("--mechanism", default="naive-v1",
                    choices=list(MECHANISMS))
    ap.add_argument("--network", default="test")
    ap.add_argument("--netuid", type=int, default=None)
    ap.add_argument("--wallet_name", default="gauntlet")
    ap.add_argument("--wallet_hotkey", default="miner1")
    ap.add_argument("--port", type=int, default=8091)
    args = ap.parse_args()
    if args.mock or args.netuid is None:
        mock_round(args.mechanism)
    else:
        live(args)


if __name__ == "__main__":
    main()
