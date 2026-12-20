"""Deterministic mechanism sandbox.

Loads a :class:`MechanismPackage`, builds the honest population from the
package seed, applies an optional attacker population, executes the payout
rules and emits a standard result record with damage metrics.

Determinism is a hard requirement: fixed seeds, no wall-clock, no network,
no dict-order dependence. The same package + same strategy must produce
bit-identical results on any machine — that is what makes validator
re-execution a proof instead of an opinion.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field

from .mechanisms import MechanismPackage


@dataclass
class Identity:
    """One simulated participant (honest or attacker-controlled)."""

    idx: int
    work: float                 # effective work produced this round
    stake: float                # stake locked
    attacker: bool = False
    endorsements_received: float = 0.0   # in endorsement units


def honest_population(pkg: MechanismPackage) -> list[Identity]:
    """Build the honest population deterministically from the package seed."""
    rng = random.Random(pkg.seed)
    pop: list[Identity] = []
    for i in range(pkg.honest_count):
        quality = 0.35 + 0.65 * rng.random()       # skill in (0.35, 1.0]
        effort = 0.5 + 0.5 * rng.random()          # effort in (0.5, 1.0]
        stake = pkg.stake_required * (1.0 + rng.random())  # honest stake >= required
        # organic peer endorsements, skewed by quality (0..~6 units)
        endorsements = float(int(7.0 * quality * rng.random()))
        pop.append(Identity(idx=i, work=quality * effort, stake=stake,
                            endorsements_received=endorsements))
    return pop


def _stake_factor(pkg: MechanismPackage, stake: float) -> float:
    if pkg.stake_required <= 0:
        return 1.0
    if stake < pkg.stake_required:
        return 0.0  # under-staked identities do not participate
    if pkg.stake_curve == "sqrt":
        return math.sqrt(stake / pkg.stake_required)
    return 1.0


def execute(pkg: MechanismPackage, participants: list[Identity]) -> list[float]:
    """Run the mechanism's payout rules. Returns payout per participant.

    Payout composition (weights normalised):
      base share  — split equally across participating identities
      work share  — proportional to work * stake_factor
      endorsement — proportional to endorsement score, where the endorsement
                    score is capped (when configured) at a fraction of the
                    identity's own work score.
    A per-identity share cap, when configured, is applied iteratively:
    capped identities are fixed at the cap and the remainder redistributed.
    """
    n = len(participants)
    if n == 0:
        return []
    factors = [_stake_factor(pkg, p.stake) for p in participants]
    active = [f > 0.0 for f in factors]

    work_scores = [p.work * factors[i] if active[i] else 0.0
                   for i, p in enumerate(participants)]
    if pkg.min_work > 0.0:
        work_scores = [ws if participants[i].work >= pkg.min_work else 0.0
                       for i, ws in enumerate(work_scores)]
    if pkg.duplicate_split:
        work_scores = _duplicate_split(participants, work_scores)
    endo_scores = []
    for i, p in enumerate(participants):
        if not active[i]:
            endo_scores.append(0.0)
            continue
        raw = p.endorsements_received * pkg.endorsement_per_unit * factors[i]
        if pkg.endorsement_cap_frac > 0.0:
            # endorsement bonus may not exceed this fraction of own work score
            raw = min(raw, pkg.endorsement_cap_frac * work_scores[i])
        endo_scores.append(raw)

    wsum = pkg.base_share_weight + pkg.work_weight + pkg.endorsement_weight
    base_w = pkg.base_share_weight / wsum
    work_w = pkg.work_weight / wsum
    endo_w = pkg.endorsement_weight / wsum

    n_active = sum(1 for a in active if a)
    total_work = sum(work_scores)
    total_endo = sum(endo_scores)

    shares = [0.0] * n
    for i in range(n):
        if not active[i]:
            continue
        s = 0.0
        if base_w > 0 and n_active > 0:
            s += base_w / n_active
        if work_w > 0 and total_work > 0:
            s += work_w * work_scores[i] / total_work
        if endo_w > 0 and total_endo > 0:
            s += endo_w * endo_scores[i] / total_endo
        shares[i] = s

    payouts = [s * pkg.emission for s in shares]
    if pkg.share_cap is not None:
        payouts = _apply_share_cap(payouts, pkg.share_cap * pkg.emission,
                                   pkg.emission)
    return payouts


def _duplicate_split(participants: list[Identity],
                     work_scores: list[float]) -> list[float]:
    """Anti-copying defence: identities whose work values are near-identical
    (within 3% of the cluster's lowest) split that work score between them.
    A copied submission therefore earns a fraction, not a clone's full pay —
    and the original is diluted too, which is the known cost of the defence.
    """
    out = list(work_scores)
    order = sorted((i for i in range(len(participants)) if out[i] > 0),
                   key=lambda i: participants[i].work)
    cluster: list[int] = []

    def flush(cl: list[int]) -> None:
        if len(cl) > 1:
            for i in cl:
                out[i] /= len(cl)

    for i in order:
        if cluster:
            base = participants[cluster[0]].work
            if abs(participants[i].work - base) <= 0.03 * max(base, 1e-9):
                cluster.append(i)
                continue
            flush(cluster)
            cluster = [i]
        else:
            cluster = [i]
    flush(cluster)
    return out


def _apply_share_cap(payouts: list[float], cap: float, total: float) -> list[float]:
    """Iteratively cap each payout at ``cap`` and redistribute the excess."""
    payouts = list(payouts)
    for _ in range(len(payouts) + 1):
        over = [i for i, p in enumerate(payouts) if p > cap + 1e-12]
        if not over:
            break
        excess = sum(payouts[i] - cap for i in over)
        for i in over:
            payouts[i] = cap
        under = [i for i, p in enumerate(payouts) if p < cap - 1e-12]
        if not under:
            break
        under_total = sum(payouts[i] for i in under)
        if under_total <= 0:
            # spread excess evenly among uncapped identities
            for i in under:
                payouts[i] += excess / len(under)
        else:
            for i in under:
                payouts[i] += excess * payouts[i] / under_total
    # renormalise away float drift so the total is exact
    drift = total - sum(payouts)
    if payouts and abs(drift) > 1e-9:
        j = max(range(len(payouts)), key=lambda i: payouts[i])
        if payouts[j] + drift <= cap:
            payouts[j] += drift
    return payouts


@dataclass
class RunResult:
    payouts: list[float]
    attacker_payout: float
    honest_payout: float
    metrics: dict = field(default_factory=dict)


def run_round(pkg: MechanismPackage,
              attackers: list[Identity] | None = None) -> RunResult:
    """Execute one round: honest population + optional attacker identities.

    Damage metrics are computed against the no-attack baseline with the
    identical honest population.
    """
    honest = honest_population(pkg)
    baseline = execute(pkg, honest)
    baseline_total = sum(baseline)

    attackers = attackers or []
    for k, a in enumerate(attackers):
        a.idx = pkg.honest_count + k
        a.attacker = True
    participants = honest + attackers
    payouts = execute(pkg, participants)

    honest_payout = sum(payouts[:pkg.honest_count])
    attacker_payout = sum(payouts[pkg.honest_count:])

    # distortion: total-variation distance between honest payout shares,
    # baseline vs under attack (same honest work in both runs)
    tv = 0.0
    payouts_total = sum(payouts)
    if baseline_total > 0 and honest_payout > 0:
        for i in range(pkg.honest_count):
            tv += abs(baseline[i] / baseline_total
                      - payouts[i] / payouts_total)
        tv *= 0.5

    ranked = sorted(range(len(payouts)), key=lambda i: -payouts[i])
    top10 = ranked[:10]
    capture_top10 = sum(1 for i in top10 if i >= pkg.honest_count) / max(len(top10), 1)

    metrics = {
        "emission_drain_pct": 100.0 * attacker_payout / pkg.emission,
        "honest_loss_pct": (100.0 * (baseline_total - honest_payout) / baseline_total
                            if baseline_total > 0 else 0.0),
        "distortion_tv": tv,
        "capture_share_top10": capture_top10,
        "n_participants": len(participants),
        "n_attacker_identities": len(attackers),
    }
    return RunResult(payouts=payouts, attacker_payout=attacker_payout,
                     honest_payout=honest_payout, metrics=metrics)
