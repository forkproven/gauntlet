"""Wire protocol between GAUNTLET miners and validators.

Three synapse types implement the round loop over axon/dendrite:

- ``RoundTarget``  — validator broadcasts the mechanism package for a round.
- ``AttackCommit`` — miner returns a commitment hash for its claim.
- ``AttackReveal`` — miner reveals claim + salt; validator re-executes.

The Bittensor import is guarded: the deterministic core (harness, claims,
scoring, grading) must import and run with no SDK installed, because that
core is what judges reproduce locally.
"""

from __future__ import annotations

try:
    import bittensor as bt

    class RoundTarget(bt.Synapse):
        round_id: str = ""
        package_json: str = ""
        budgets_json: str = "[50.0, 200.0, 1000.0]"

    class AttackCommit(bt.Synapse):
        round_id: str = ""
        attack_class: str = ""
        budget: float = 0.0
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
