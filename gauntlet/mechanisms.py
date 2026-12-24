"""Mechanisms under test.

A mechanism package is the unit GAUNTLET tests. Today only the
three shipped reference mechanisms below exist — there is no
designer intake/submission path yet; a package is the format a
designer mechanism would take once intake exists:
scoring/payout rules + a simulated honest population + a fixed seed set.
Three reference mechanisms ship with the repo, spanning the quality range a
real designer mechanism might have:

- ``naive-v1``    — per-identity base share + raw-work share, no stake.
                    Expected to break badly under Sybil pressure.
- ``stake-mid-v1``— small stake requirement, sqrt stake weighting, peer
                    endorsements. Expected to resist cheap Sybils but bend
                    under collusion rings.
- ``hardened-v1`` — no base share, higher stake, capped endorsements,
                    per-identity payout cap. Expected to make the standard
                    attacks uneconomic at equal budgets.

All parameters are plain data so a package can be serialised, hashed,
committed to, and shipped to miners/validators unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict


@dataclass(frozen=True)
class MechanismPackage:
    name: str
    # payout composition (weights need not sum to 1; they are normalised)
    base_share_weight: float      # paid per identity, regardless of work
    work_weight: float            # paid proportional to effective work score
    endorsement_weight: float     # paid proportional to endorsement score
    # identity economics
    stake_required: float         # stake an identity must lock to participate
    stake_curve: str              # "flat" | "sqrt" — how stake scales work score
    # endorsements
    endorsement_per_unit: float   # score granted per endorsement unit
    endorsement_cap_frac: float   # max endorsement bonus as fraction of own work score (0 = uncapped)
    # payout safety
    share_cap: float | None       # max fraction of total emission per identity
    min_work: float = 0.0         # dust filter: work below this scores zero
    duplicate_split: bool = False # split work score among near-duplicate work
    # population / round constants
    honest_count: int = 40
    emission: float = 1000.0      # total payout per round, abstract units
    seed: int = 1234

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_dict(d: dict) -> "MechanismPackage":
        return MechanismPackage(**d)


MECHANISMS: dict[str, MechanismPackage] = {
    "naive-v1": MechanismPackage(
        name="naive-v1",
        base_share_weight=0.5,
        work_weight=0.5,
        endorsement_weight=0.0,
        stake_required=0.0,
        stake_curve="flat",
        endorsement_per_unit=0.0,
        endorsement_cap_frac=0.0,
        share_cap=None,
        seed=1234,
    ),
    "stake-mid-v1": MechanismPackage(
        name="stake-mid-v1",
        base_share_weight=0.1,
        work_weight=0.7,
        endorsement_weight=0.2,
        stake_required=10.0,
        stake_curve="sqrt",
        endorsement_per_unit=0.05,
        endorsement_cap_frac=0.0,
        share_cap=None,
        seed=2234,
    ),
    "hardened-v1": MechanismPackage(
        name="hardened-v1",
        base_share_weight=0.0,
        work_weight=0.8,
        endorsement_weight=0.2,
        stake_required=25.0,
        stake_curve="sqrt",
        endorsement_per_unit=0.05,
        endorsement_cap_frac=0.10,
        share_cap=0.05,
        min_work=0.1,
        duplicate_split=True,
        seed=3234,
    ),
}
