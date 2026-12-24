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

# NOTE: no `from __future__ import annotations` in this file on purpose:
# bittensor Axon.attach() reads forward_fn annotations with
# inspect.signature() and requires the *class*, not a string. The forward
# functions in live() are defined after the module-level import, so their
# parameter annotations resolve to the real Synapse classes at def time.

import argparse
import json
import os
import sys
import time

sys.path.insert(0, __file__.rsplit("/neurons/", 1)[0])

from gauntlet.mechanisms import MECHANISMS, MechanismPackage
from gauntlet.claims import make_claim
from gauntlet.round import run_local_round


def _primary_ip() -> str:
    """Primary interface IP (no traffic sent; UDP connect only)."""
    import socket
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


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

    # Miner-chosen strategy parameters: GAUNTLET_STRATEGY_PARAMS_JSON
    # maps attack_class -> params object, e.g.
    # {"sybil": {"work_per_bot": 0.2}}. A validator may also suggest
    # params in the commit synapse; the miner's own env wins. Library
    # defaults earn zero margin by design — parameterise to get paid.
    try:
        env_params = json.loads(
            os.environ.get("GAUNTLET_STRATEGY_PARAMS_JSON", "{}"))
    except json.JSONDecodeError:
        env_params = {}

    def forward_commit(synapse: AttackCommit) -> AttackCommit:
        pkg = state["pkg"]
        if pkg is None:
            return synapse
        params = env_params.get(synapse.attack_class)
        if params is None and getattr(synapse, "strategy_params_json", ""):
            try:
                params = json.loads(synapse.strategy_params_json)
            except json.JSONDecodeError:
                return synapse
        try:
            claim = make_claim(synapse.round_id,
                               wallet.hotkey.ss58_address,
                               pkg, synapse.attack_class, synapse.budget,
                               salt=f"{synapse.round_id}:{synapse.commitment}",
                               strategy_params=params)
        except ValueError:
            return synapse  # invalid params: no commitment, no crash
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

    axon = bt.Axon(wallet=wallet, port=args.port,
                   external_ip=args.external_ip)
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
    # Testnet loopback/LAN: this VM has no routable public IP
    # (bittensor's get_external_ip() curls ipinfo.io and fails behind the
    # egress proxy). Default = the VM's primary interface IP (198.19.0.2):
    # the chain REJECTS 127.0.0.1 at serve time (Custom error 11), while
    # the interface IP is a real address the same-host validator can
    # connect to directly. Override with --external-ip when needed.
    ap.add_argument("--external-ip", default=_primary_ip())
    args = ap.parse_args()
    if args.mock or args.netuid is None:
        mock_round(args.mechanism)
    else:
        live(args)


if __name__ == "__main__":
    main()
