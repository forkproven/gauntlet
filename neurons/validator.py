#!/usr/bin/env python3
"""GAUNTLET replay validator.

Broadcasts the round's target package, collects commitments, then reveals,
**re-executes every revealed claim in the deterministic harness**, and sets
on-chain weights from the validator core (``gauntlet.validator_core``):
margin over the multi-seed public baseline, novelty decay x0.5, family
saturation cap, champion/tail 70/30 across independent families, burn
when nothing beats the baseline. A claim that does not reproduce — or
only matches the public library — gets zero weight. The validator
never votes on plausibility, it re-runs the attack and reads the numbers.
Each round's recomputable log is written to --log-dir (verify with
``python3 scripts/verify_round.py <log>``).

Modes:
  --mock   run the full round loop locally with no chain (demo / CI).
  live     attach to a registered testnet netuid, poll every 60s,
           score a round when claims reveal, and set weights on
           chain after a scored round (chain tempo / weights rate
           limit still apply on chain; this loop does not claim to
           set weights exactly per tempo). A round with no revealed
           claims sets NO weights — previous weights stand; the burn
           weight vector is set only when claims were scored and none
           beat the baseline. Identical claims are ordered by the
           round-nonce tie-break in validator_core, never by axon /
           metagraph UID order. The replay ledger persists atomically
           to --ledger-path (default <log-dir>/claim-ledger.json) and
           is reloaded at startup, so restarts keep fingerprint
           ownership and the round-log hash chain.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, __file__.rsplit("/neurons/", 1)[0])

from gauntlet.adjudication import ClaimLedger
from gauntlet.claims import Claim
from gauntlet.mechanisms import MECHANISMS
from gauntlet.round import run_local_round
from gauntlet.validator_core import commitment_key, score_validator_round


def _placeholder_claim(axon_hotkey: str, mechanism: str,
                       attack_class: str, budget: float,
                       round_id: str, salt) -> Claim:
    """Recorded zero for an unparseable/impersonating reveal.

    Empty ``claimed`` adjudicates ``invalid_claim`` in the round log
    instead of the reveal silently vanishing (or crashing the
    validator)."""
    return Claim(round_id=round_id, miner_id=str(axon_hotkey),
                 mechanism=mechanism, attack_class=attack_class,
                 budget=budget, strategy_params={}, claimed={},
                 salt=salt if isinstance(salt, str) else repr(salt)[:512])


def process_commit_batch(axons, responses, attack_class: str,
                         budget: float, commitments: dict,
                         commit_meta: dict, sequence: int, *,
                         block, timestamp: str) -> int:
    """Record one (class, budget) commit batch; return next sequence.

    Keyed by axon hotkey + the *queried* pair, never by response
    fields: a miner returning ``budget="x"`` or a lying attack_class
    cannot crash keying or overwrite another pair's commitment
    (fix round 3). Sequence is audit metadata only — identical
    claims are decided by the validator_core nonce tie-break, not
    by this axon-list order."""
    for ax, resp in zip(axons, responses or []):
        commitment = getattr(resp, "commitment", "")
        if not isinstance(commitment, str) or not commitment:
            continue
        key = commitment_key(ax.hotkey, attack_class, budget)
        commitments[key] = commitment[:128]
        commit_meta[key] = {"sequence": sequence, "block": block,
                            "timestamp": timestamp}
        sequence += 1
    return sequence


def process_reveal_batch(axons, responses, attack_class: str,
                         budget: float, commitments: dict,
                         commit_meta: dict, claims: list,
                         claim_commitments: list, claim_order: list, *,
                         mechanism: str, round_id: str, block,
                         timestamp: str) -> None:
    """Collect one (class, budget) reveal batch in place.

    Every non-empty reveal becomes a claim in the round: parseable
    claims adjudicate on their merits (malformed fields zero with a
    recorded reason in validator_core), unparseable or
    impersonating reveals become placeholder ``invalid_claim``
    rows. Nothing here raises on miner-controlled payloads."""
    for ax, resp in zip(axons, responses or []):
        claim_json = getattr(resp, "claim_json", "")
        if not claim_json:
            continue
        salt = getattr(resp, "salt", "")
        claim = None
        if isinstance(claim_json, str):
            try:
                core = json.loads(claim_json)
                if isinstance(core, dict):
                    claim = Claim(
                        salt=salt if isinstance(salt, str)
                        else repr(salt)[:512], **core)
            except (ValueError, TypeError, KeyError):
                claim = None
        # A reveal must belong to the axon hotkey that committed it;
        # impersonation earns a recorded invalid_claim zero.
        if claim is None or claim.miner_id != ax.hotkey:
            claim = _placeholder_claim(ax.hotkey, mechanism,
                                       attack_class, budget,
                                       round_id, salt)
        key = commitment_key(ax.hotkey, claim.attack_class,
                             claim.budget)
        claims.append(claim)
        claim_commitments.append(commitments.get(key, ""))
        claim_order.append(commit_meta.get(key, {
            "sequence": 10 ** 9 + len(claims),
            "block": block, "timestamp": timestamp}))


def mock_round(mechanism: str) -> None:
    pkg = MECHANISMS[mechanism]
    result = run_local_round(pkg, round_id="mock-1",
                             miner_ids=[f"miner-{i}" for i in range(4)])
    failed = [v for v in result.verifications if not v.ok]
    print(json.dumps({
        "mechanism": mechanism,
        "claims_verified": sum(1 for v in result.verifications if v.ok),
        "claims_failed": len(failed),
        "burn": result.validator.burn if result.validator else None,
        "champion_family": (result.validator.champion_family
                            if result.validator else None),
        "weights": result.weights,
        "grade": result.grade,
        "note": "library-default claims earn zero margin; a "
                "library-only round burns by design",
    }, indent=2))


def live(args) -> None:
    import bittensor as bt
    from gauntlet.netfix import maybe_apply_from_env
    maybe_apply_from_env()
    from gauntlet.mechanisms import MechanismPackage
    from gauntlet.scoring import ScoreBoard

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
    ledger_path = (args.ledger_path
                   or os.path.join(args.log_dir, "claim-ledger.json"))
    try:
        ledger = ClaimLedger.load(ledger_path)
    except (OSError, ValueError) as e:
        raise SystemExit(
            f"claim ledger at {ledger_path} is unreadable/corrupt "
            f"({e}); refusing to start with reset fingerprint "
            f"ownership — fix or move the file explicitly")
    print(json.dumps({"ledger_path": ledger_path,
                      "ledger_owners": len(ledger.owners)}),
          flush=True)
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
        # Axon endpoints are queried at their advertised IP by default,
        # so external miners are reachable. Same-host deployments on a
        # sandbox that blocks non-loopback TCP to its own interface IP
        # may opt in to loopback rewriting with --loopback-axons (or
        # GAUNTLET_LOOPBACK_AXONS=1): the *local copy* of the endpoint
        # becomes 127.0.0.1:same-port, on-chain record untouched. Never
        # enable it when external miners should be queried — it would
        # point their endpoints at this host.
        if args.loopback_axons:
            for ax in axons:
                ax.ip = "127.0.0.1"
        if axons:
            # Fresh random nonce per round: miners derive commitment
            # salts from it plus their own secret (claims.derive_salt),
            # so salts are neither guessable nor precomputable.
            import secrets as _secrets
            nonce = _secrets.token_hex(16)
            dendrite.query(axons, RoundTarget(
                round_id=round_id, nonce=nonce,
                package_json=json.dumps(pkg.to_dict())), deserialize=False)
            # Commitments are recorded with a receipt sequence
            # (counter + block + timestamp) as each commit response is
            # processed — audit metadata in the round log. It does
            # NOT decide identical claims: within one batch the
            # sequence is axon-list (UID) order, so identical
            # fingerprints are ordered by the nonce tie-break in
            # validator_core. Commitments are not published on-chain
            # and no commit window is chain-enforced today; ordering
            # is single-validator (shared nonce needed for
            # multi-validator agreement, not implemented).
            commitments = {}
            commit_meta = {}
            sequence = 0
            for attack_class in ATTACK_CLASSES:
                for budget in budgets:
                    commits = dendrite.query(axons, AttackCommit(
                        round_id=round_id, attack_class=attack_class,
                        budget=budget, nonce=nonce), deserialize=False)
                    sequence = process_commit_batch(
                        axons, commits, attack_class, budget,
                        commitments, commit_meta, sequence,
                        block=subtensor.block,
                        timestamp=time.strftime(
                            "%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
            claims, claim_commitments, claim_order = [], [], []
            for attack_class in ATTACK_CLASSES:
                for budget in budgets:
                    reveals = dendrite.query(axons, AttackReveal(
                        round_id=round_id, attack_class=attack_class,
                        budget=budget), deserialize=False)
                    process_reveal_batch(
                        axons, reveals, attack_class, budget,
                        commitments, commit_meta, claims,
                        claim_commitments, claim_order,
                        mechanism=pkg.name, round_id=round_id,
                        block=subtensor.block,
                        timestamp=time.strftime(
                            "%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
            if claims:
                miner_ids = sorted({c.miner_id for c in claims})
                burn_uid = args.burn_hotkey or ""
                try:
                    result = score_validator_round(
                        pkg, claims, claim_commitments, round_id,
                        miner_ids=miner_ids, burn_uid=burn_uid,
                        ledger=ledger, commit_order=claim_order,
                        validator_hotkey=wallet.hotkey.ss58_address,
                        round_nonce=nonce,
                        block=subtensor.block,
                        timestamp=time.strftime(
                            "%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        valid_uids=set(metagraph.hotkeys))
                except ValueError as e:
                    # e.g. burn required but no valid burn destination:
                    # an error, never a silent all-zero weight vector.
                    print(json.dumps({"round": round_id,
                                      "scoring_error": str(e)}),
                          flush=True)
                    time.sleep(60)
                    continue
                ledger.absorb(result.adjudications, only_paid=True)
                try:
                    ledger.save(ledger_path)
                except OSError as e:
                    # Ownership durability failed: say so loudly, keep
                    # scoring (in-memory ledger still correct this run).
                    print(json.dumps({
                        "round": round_id,
                        "ledger_save_error": repr(e),
                        "ledger_path": ledger_path}), flush=True)
                weights = result.weights
                if args.log_dir:
                    os.makedirs(args.log_dir, exist_ok=True)
                    with open(os.path.join(
                            args.log_dir, f"{round_id}.json"), "w") as f:
                        json.dump(result.log, f, indent=2,
                                  allow_nan=False)
                print(json.dumps({
                    "round": round_id, "claims": len(claims),
                    "verified": sum(1 for a in result.adjudications
                                    if a.ok),
                    "adjudication_reasons": [a.reason
                                             for a in result.adjudications],
                    "burn": result.burn,
                    "champion_family": result.champion_family,
                    "baseline_hash": result.baseline_hash,
                    "weights": weights,
                }), flush=True)
                board.update({m: weights.get(m, 0.0) for m in miner_ids})
                uids, w = [], []
                for m, weight in weights.items():
                    if m in metagraph.hotkeys and weight > 0:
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
                # No revealed claims: set NO weights (previous weights
                # stand). Burn vector only after a scored round where
                # no claim beat the baseline — documented in README.
                print(json.dumps({
                    "round": round_id, "claims": 0,
                    "commitments": len(commitments),
                    "weights_set": False,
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
    ap.add_argument("--burn-hotkey",
                    default=os.environ.get("GAUNTLET_BURN_HOTKEY", ""),
                    help="registered hotkey receiving 100%% weight on a "
                         "burn round (required live; burn without a "
                         "valid destination is an error, not zero)")
    ap.add_argument("--loopback-axons", action="store_true",
                    default=os.environ.get("GAUNTLET_LOOPBACK_AXONS")
                    == "1",
                    help="rewrite axon endpoints to 127.0.0.1 (same-host "
                         "sandbox only; breaks external miners)")
    ap.add_argument("--log-dir", default="results/round-logs",
                    help="write recomputable round logs here")
    ap.add_argument("--ledger-path",
                    default=os.environ.get("GAUNTLET_LEDGER_PATH", ""),
                    help="persistent replay-ledger file (atomic save "
                         "after every scored round, loaded at "
                         "startup); default <log-dir>/claim-ledger.json")
    args = ap.parse_args()
    if args.mock or args.netuid is None:
        mock_round(args.mechanism)
    else:
        live(args)


if __name__ == "__main__":
    main()
