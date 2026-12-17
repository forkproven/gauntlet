"""Miner scoring and validator weight construction.

Rules (design §3):
- A miner's score for a verified claim is its **verified damage per unit
  attack cost** — breaking a mechanism cheaply is worth more than breaking
  it expensively.
- **Novelty decay:** near-duplicate attacks (same signature cluster as an
  earlier verified claim in the round) earn geometrically decaying credit —
  anti-weight-copying applied to the attackers themselves.
- A valid exploit earns a **positive** score. Zero is reserved for
  cheating / failed claims (inflated, replay, duplicate/copy,
  cost-inflation, protocol mismatch), adjudicated in
  ``gauntlet.adjudication`` with a distinct recorded reason per zero.
- Across rounds, scores are smoothed with an EMA (alpha = 0.1, per the
  validator-scoring patterns of top subnets: stability across rounds, with
  a hard liveness cutoff — a miner inactive for a round decays toward 0
  through the EMA like everyone else, and a miner with no verified claim
  in the current round contributes nothing to this round's weights).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .claims import Claim, Verification

EMA_ALPHA = 0.1
NOVELTY_DECAY = 0.5


@dataclass
class ScoredClaim:
    claim: Claim
    verification: Verification
    novelty_factor: float
    score: float
    # Adjudication reason (gauntlet.adjudication): "valid" for a scored
    # exploit, otherwise the distinct reason this claim scored zero.
    reason: str = ""


def score_round(claims: list[Claim],
                verifications: list[Verification],
                signatures: list[tuple],
                reasons: list[str] | None = None) -> list[ScoredClaim]:
    """Score one round of revealed claims, in reveal order.

    A verified exploit scores positive (damage per unit cost, novelty
    decayed for near-duplicates). Zero comes only from a failed /
    adjudicated-out claim, and ``reasons`` records why, per claim.
    """
    reasons = reasons or [""] * len(claims)
    seen: dict[tuple, int] = {}
    out: list[ScoredClaim] = []
    for claim, verif, sig, reason in zip(claims, verifications, signatures,
                                         reasons):
        if not verif.ok:
            out.append(ScoredClaim(claim, verif, 0.0, 0.0, reason))
            continue
        count = seen.get(sig, 0)
        seen[sig] = count + 1
        novelty = NOVELTY_DECAY ** count
        drain = float(verif.reproduced["emission_drain_pct"])
        cost = max(float(verif.reproduced["attack_cost"]), 1e-9)
        score = (drain / cost) * novelty
        out.append(ScoredClaim(claim, verif, novelty, score, reason))
    return out


def weight_vector(scored: list[ScoredClaim],
                  miner_ids: list[str]) -> dict[str, float]:
    """Aggregate scored claims into a normalised weight per miner."""
    totals = {m: 0.0 for m in miner_ids}
    for sc in scored:
        totals[sc.claim.miner_id] = totals.get(sc.claim.miner_id, 0.0) + sc.score
    total = sum(totals.values())
    if total <= 0:
        return {m: 0.0 for m in miner_ids}
    return {m: totals[m] / total for m in miner_ids}


@dataclass
class ScoreBoard:
    """Cross-round EMA of per-miner scores."""

    alpha: float = EMA_ALPHA
    ema: dict[str, float] = field(default_factory=dict)

    def update(self, round_totals: dict[str, float]) -> dict[str, float]:
        for miner, value in round_totals.items():
            prev = self.ema.get(miner, 0.0)
            self.ema[miner] = self.alpha * value + (1 - self.alpha) * prev
        # miners absent this round decay
        for miner in list(self.ema):
            if miner not in round_totals:
                self.ema[miner] *= (1 - self.alpha)
        return dict(self.ema)
