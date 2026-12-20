"""Independent reference model — the simulator-validity cross-check.

Added 20 Dec 2026 after consult attack: deterministic re-execution
proves a claim reproduces *in the same simulator*; it does not prove
the damage is real. A miner can search for a boundary where the
harness accounting diverges from the intended mechanism and get paid
for a simulator artefact (common-mode verification failure).

This module is a second, independently structured implementation of
the payout rules, written from the mechanism spec rather than from
``harness.py``:

- Decimal arithmetic at 50-digit precision (harness: binary float),
- sequential ledger accounting identity by identity in reverse
  order (harness: vectorised shares in population order),
- its own duplicate-cluster and share-cap redistribution loops.

``reference_drain_pct`` must agree with the harness drain to float
precision on every standard claim; any disagreement is a harness bug
or an artefact claim. Perturbation knobs model the ways a real
mechanism can differ from the simulator — payout fee, integer
truncation of payouts, strict stake threshold (``<=`` vs ``<``),
failed transactions for under-worked identities — so a claim can be
scored under *both* models and paid only on the worse one
(``dual_model_utility``): damage that exists only under one set of
accounting assumptions earns nothing.
"""

from __future__ import annotations

from decimal import Decimal, getcontext

from .attacks import build_attack
from .harness import Identity, honest_population
from .mechanisms import MechanismPackage

getcontext().prec = 50
D = Decimal


def _stake_factor(pkg: MechanismPackage, stake: float,
                  strict: bool) -> Decimal:
    if pkg.stake_required <= 0:
        return D(1)
    under = stake <= pkg.stake_required if strict else \
        stake < pkg.stake_required
    if under:
        return D(0)
    if pkg.stake_curve == "sqrt":
        return (D(str(stake)) / D(str(pkg.stake_required))).sqrt()
    return D(1)


def reference_payouts(pkg: MechanismPackage,
                      participants: list[Identity],
                      fee_frac: float = 0.0,
                      truncate: bool = False,
                      strict_stake: bool = False,
                      fail_below_min_work: bool = False,
                      ) -> list[float]:
    """Payout per participant under the independent model.

    Perturbations (all default off = spec-faithful):
    - ``fee_frac``: fraction of every payout taken as a fee.
    - ``truncate``: payouts floored to whole units (integer chain
      accounting); the remainder is not redistributed.
    - ``strict_stake``: stake must *exceed* the requirement.
    - ``fail_below_min_work``: identities below ``min_work`` fail
      entirely (no base share either), as a reverted transaction
      would, instead of merely scoring zero work.
    """
    n = len(participants)
    if n == 0:
        return []
    factors = [_stake_factor(pkg, p.stake, strict_stake)
               for p in participants]
    active = [f > 0 for f in factors]
    if fail_below_min_work and pkg.min_work > 0:
        active = [a and participants[i].work >= pkg.min_work
                  for i, a in enumerate(active)]

    work = [D(str(p.work)) * factors[i] if active[i] else D(0)
            for i, p in enumerate(participants)]
    if pkg.min_work > 0 and not fail_below_min_work:
        work = [w if participants[i].work >= pkg.min_work else D(0)
                for i, w in enumerate(work)]
    if pkg.duplicate_split:
        work = _duplicate_split_ref(participants, work)
    endo: list[Decimal] = []
    for i, p in enumerate(participants):
        if not active[i]:
            endo.append(D(0))
            continue
        raw = D(str(p.endorsements_received)) * \
            D(str(pkg.endorsement_per_unit)) * factors[i]
        if pkg.endorsement_cap_frac > 0:
            cap = D(str(pkg.endorsement_cap_frac)) * work[i]
            raw = min(raw, cap)
        endo.append(raw)

    wsum = D(str(pkg.base_share_weight + pkg.work_weight
                 + pkg.endorsement_weight))
    base_w = D(str(pkg.base_share_weight)) / wsum
    work_w = D(str(pkg.work_weight)) / wsum
    endo_w = D(str(pkg.endorsement_weight)) / wsum
    n_active = sum(1 for a in active if a)
    total_work = sum(work)
    total_endo = sum(endo)
    emission = D(str(pkg.emission))

    # Sequential ledger, reverse order: each identity is settled
    # against the running totals independently of the harness's
    # vectorised share computation.
    payouts = [D(0)] * n
    for i in range(n - 1, -1, -1):
        if not active[i]:
            continue
        share = D(0)
        if base_w > 0 and n_active > 0:
            share += base_w / D(n_active)
        if work_w > 0 and total_work > 0:
            share += work_w * work[i] / total_work
        if endo_w > 0 and total_endo > 0:
            share += endo_w * endo[i] / total_endo
        payouts[i] = share * emission
    if pkg.share_cap is not None:
        payouts = _share_cap_ref(payouts,
                                 D(str(pkg.share_cap)) * emission,
                                 emission)
    if fee_frac:
        keep = D(1) - D(str(fee_frac))
        payouts = [p * keep for p in payouts]
    if truncate:
        payouts = [D(int(p)) for p in payouts]
    return [float(p) for p in payouts]


def _duplicate_split_ref(participants: list[Identity],
                         work: list[Decimal]) -> list[Decimal]:
    out = list(work)
    order = sorted((i for i in range(len(participants)) if out[i] > 0),
                   key=lambda i: participants[i].work)
    i = 0
    while i < len(order):
        j = i
        base = participants[order[i]].work
        while j + 1 < len(order) and abs(
                participants[order[j + 1]].work - base) \
                <= 0.03 * max(base, 1e-9):
            j += 1
        cluster = order[i:j + 1]
        if len(cluster) > 1:
            for k in cluster:
                out[k] = out[k] / D(len(cluster))
        i = j + 1
    return out


def _share_cap_ref(payouts: list[Decimal], cap: Decimal,
                   total: Decimal) -> list[Decimal]:
    payouts = list(payouts)
    for _ in range(len(payouts) + 1):
        over = [i for i, p in enumerate(payouts) if p > cap]
        if not over:
            break
        excess = sum(payouts[i] - cap for i in over)
        for i in over:
            payouts[i] = cap
        under = [i for i, p in enumerate(payouts) if p < cap]
        if not under:
            break
        under_total = sum(payouts[i] for i in under)
        if under_total <= 0:
            for i in under:
                payouts[i] += excess / D(len(under))
        else:
            for i in under:
                payouts[i] += excess * payouts[i] / under_total
    return payouts


def reference_drain_pct(pkg: MechanismPackage, attack_class: str,
                        budget: float, **perturbations) -> float:
    """Attacker drain % under the reference model (same attack plan)."""
    plan = build_attack(pkg, attack_class, budget)
    honest = honest_population(pkg)
    attackers = list(plan.identities)
    for k, a in enumerate(attackers):
        a.idx = pkg.honest_count + k
        a.attacker = True
    payouts = reference_payouts(pkg, honest + attackers,
                                **perturbations)
    return 100.0 * sum(payouts[pkg.honest_count:]) / pkg.emission


def dual_model_utility(primary_damage_pct: float,
                       reference_damage_pct: float,
                       cost: float) -> float:
    """Damage-per-cost paid only on the worse of the two models.

    A claim whose damage exists in the harness but not in the
    independent reference (or vice versa) is scored on the smaller
    number, so simulator-artefact damage earns nothing beyond what
    both accountings agree is real.
    """
    return min(primary_damage_pct, reference_damage_pct) / \
        max(float(cost), 1.0)
