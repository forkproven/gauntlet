"""Wire protocol between GAUNTLET miners and validators.

Three synapse types implement the round loop over axon/dendrite:

- ``RoundTarget``  — validator broadcasts the mechanism package for a
  round, plus a fresh random ``nonce`` for commitment salts.
- ``AttackCommit`` — miner returns a commitment hash for its claim.
  The salt is ``derive_salt(nonce, miner_secret, ...)``: the nonce
  stops cross-round precomputation, the miner secret (never sent)
  stops a rival brute-forcing the claim from the commitment hash.
- ``AttackReveal`` — miner reveals claim + salt; validator
  re-executes. Reveals are served only to authorized validator
  hotkeys (``revealer_authorized``): before 24 Dec 2026 any caller
  could ask for the full claim at any time, including before the
  commit phase of a competing validator finished.

The Bittensor import is guarded: the deterministic core (harness, claims,
scoring, grading) must import and run with no SDK installed, because that
core is what judges reproduce locally.
"""

from __future__ import annotations


def revealer_authorized(hotkey: str | None,
                        allowed_hotkeys) -> bool:
    """True iff ``hotkey`` may be served a claim reveal.

    ``allowed_hotkeys`` is the miner's current set of subnet
    validator hotkeys (validator-permit holders + subnet owner UID 0
    + explicit operator allowlist). Missing/empty hotkey (unauthenticated
    or local call) is denied. The hotkey itself is taken from the
    synapse dendrite identity, which the Bittensor axon
    authenticates by signature; this check is the authorization
    layer on top of that authentication.
    """
    if not hotkey:
        return False
    return str(hotkey) in {str(h) for h in (allowed_hotkeys or ())}


try:
    import bittensor as bt

    class RoundTarget(bt.Synapse):
        round_id: str = ""
        package_json: str = ""
        budgets_json: str = "[50.0, 200.0, 1000.0]"
        # Fresh random per-round nonce from the validator; miners mix
        # it with their own secret to derive commitment salts.
        nonce: str = ""

    class AttackCommit(bt.Synapse):
        round_id: str = ""
        attack_class: str = ""
        budget: float = 0.0
        nonce: str = ""
        # Miner-chosen strategy parameters (JSON object, validated
        # against gauntlet.attacks.STRATEGY_PARAM_SPECS by both sides;
        # "" = public library default, which earns zero margin).
        strategy_params_json: str = ""
        commitment: str = ""

    class AttackReveal(bt.Synapse):
        round_id: str = ""
        attack_class: str = ""
        budget: float = 0.0
        claim_json: str = ""
        salt: str = ""
        verified: bool = False
        reproduced_json: str = ""

    HAS_BITTENSOR = True
except Exception:  # pragma: no cover - SDK absent
    bt = None
    RoundTarget = AttackCommit = AttackReveal = None
    HAS_BITTENSOR = False
