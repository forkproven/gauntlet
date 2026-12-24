"""Validator scoring core — the path live neurons actually run.

Added 24 Dec 2026 (champion consult adjudication): before this module
the live validator scored raw damage-per-cost (``scoring.score_round``)
while the margin-over-baseline / family-cap / burn mechanism that the
README promises lived only in ``baseline.score_margin_round`` and was
exercised by attack scripts and tests. A judge reading the validator
would not find the pitched mechanism running. This module is now the
single scoring path for ``neurons/validator.py``,
``scripts/p0_live_rounds.py`` and the local round:

    adjudicate (commit-reveal, re-execution, cheat reasons)
    -> margin over the multi-seed public baseline (equal/worse = 0)
    -> novelty decay x0.5 per prior verified claim in the family
       (family = attack class; param jitter cannot reset it)
    -> family saturation cap (family total <= its best claim)
    -> champion/tail 70/30 across *independent families*: the
       champion family (highest capped family total) takes 70% of
       miner weight, tail families that beat the baseline share 30%
       pro-rata. With only one positive family it takes 100% —
       champion/tail must not burn weight nobody earned. A tail
       family that does not beat the baseline earns exactly 0.
    -> burn: no positive margin anywhere -> 100% to the burn
       destination; an invalid burn destination is an error.

Every round emits a self-contained log (package, claims, commitments,
baseline hash, per-claim verdicts, weight vector) that a third party
recomputes with one command:

    python3 scripts/verify_round.py round-log.json

Deterministic and stdlib-only, like the rest of the core.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .adjudication import Adjudication, ClaimLedger, adjudicate_round
from .baseline import (MarginClaim, MarginResult, baseline_hash,
                       baseline_utility, compute_baseline_multiseed,
                       score_margin_round)
from .claims import Claim, canonical_json
from .mechanisms import MechanismPackage
from .scoring import NOVELTY_DECAY

CHAMPION_SHARE = 0.70
TAIL_SHARE = 0.30
LOG_VERSION = "gauntlet-round-log-v1"

_baseline_cache: dict[str, dict] = {}


def commitment_key(hotkey: str, attack_class: str, budget: float) -> tuple:
    """Commitments are keyed per miner hotkey + class + budget.

    Before 24 Dec 2026 the live paths keyed by (class, budget) alone,
    so two miners committing the same pair overwrote each other and
    the second reveal was checked against the first miner's hash.
    """
    return (str(hotkey), str(attack_class), float(budget))


def _baseline_table(pkg: MechanismPackage) -> dict:
    key = hashlib.sha256(
        canonical_json(pkg.to_dict()).encode("utf-8")).hexdigest()
    if key not in _baseline_cache:
        _baseline_cache[key] = compute_baseline_multiseed(pkg)
    return _baseline_cache[key]


def champion_tail(per_claim: list[float], families: list[str],
                  ) -> tuple[list[float], str | None]:
    """Apply champion/tail 70/30 across independent families.

    Input is the family-capped raw score per claim. Returns
    (final per-claim scores scaled so they sum to 1 when positive,
    champion family or None when everything is zero/burn).
    """
    fam_total: dict[str, float] = {}
    fam_first: dict[str, int] = {}
    for i, (score, fam) in enumerate(zip(per_claim, families)):
        if score > 0:
            fam_total[fam] = fam_total.get(fam, 0.0) + score
            fam_first.setdefault(fam, i)
    if not fam_total:
        return [0.0] * len(per_claim), None
    champion = max(fam_total,
                   key=lambda f: (fam_total[f], -fam_first[f]))
    tail_total = sum(v for f, v in fam_total.items() if f != champion)
    out = [0.0] * len(per_claim)
    for i, (score, fam) in enumerate(zip(per_claim, families)):
        if score <= 0:
            continue
        if tail_total <= 0:
            out[i] = score / fam_total[champion]
        elif fam == champion:
            out[i] = CHAMPION_SHARE * score / fam_total[champion]
        else:
            out[i] = TAIL_SHARE * score / tail_total
    return out, champion


@dataclass
class ValidatorRoundResult:
    round_id: str
    mechanism: str
    adjudications: list[Adjudication]
    margin: MarginResult
    novelty_factors: list[float]
    per_claim_final: list[float]     # after champion/tail, sums to 1 or 0
    weights: dict[str, float]        # miner_id -> weight (+ burn key)
    burn: bool
    champion_family: str | None
    baseline_hash: str
    log: dict = field(default_factory=dict)


def score_validator_round(
        pkg: MechanismPackage, claims: list[Claim],
        commitments: list[str], round_id: str, *,
        miner_ids: list[str], burn_uid: str,
        ledger: ClaimLedger | None = None,
        validator_hotkey: str = "", block: int | None = None,
        timestamp: str = "",
        valid_uids: set[str] | frozenset | None = None,
        ) -> ValidatorRoundResult:
    """Adjudicate + margin-score one round; emit recomputable log.

    ``claims``/``commitments`` are in commitment order (earliest
    first): dedupe and novelty both reward the originator.
    ``burn_uid`` is the weight-destination identifier for a burn
    round (a registered hotkey on chain; ``"burn"`` locally).
    """
    adjudications = adjudicate_round(pkg, claims, commitments,
                                     round_id, ledger=ledger)
    table = _baseline_table(pkg)
    b_hash = baseline_hash(table)

    novelty_factors: list[float] = []
    seen_family: dict[str, int] = {}
    margin_claims: list[MarginClaim] = []
    for claim, adj in zip(claims, adjudications):
        count = seen_family.get(claim.attack_class, 0)
        novelty = NOVELTY_DECAY ** count
        if adj.ok:
            seen_family[claim.attack_class] = count + 1
        novelty_factors.append(novelty)
        reproduced = adj.verification.reproduced or {}
        margin_claims.append(MarginClaim(
            miner_id=claim.miner_id,
            fingerprint=adj.fingerprint,
            verified=adj.ok,
            damage_pct=float(reproduced.get("emission_drain_pct", 0.0)),
            cost=float(reproduced.get("attack_cost", 0.0)),
            baseline_u=baseline_utility(table, claim.attack_class,
                                        claim.budget),
            novelty_factor=novelty,
            reason=adj.reason,
            family=claim.attack_class,
        ))

    margin = score_margin_round(margin_claims, miner_ids, burn_uid,
                                valid_uids=valid_uids)
    if margin.burn:
        per_claim_final = [0.0] * len(claims)
        champion = None
        weights = dict(margin.weights)
    else:
        per_claim_final, champion = champion_tail(
            margin.per_claim, [c.attack_class for c in claims])
        weights = {m: 0.0 for m in miner_ids}
        for claim, score in zip(claims, per_claim_final):
            weights[claim.miner_id] = weights.get(claim.miner_id, 0.0) \
                + score

    result = ValidatorRoundResult(
        round_id=round_id, mechanism=pkg.name,
        adjudications=adjudications, margin=margin,
        novelty_factors=novelty_factors,
        per_claim_final=per_claim_final, weights=weights,
        burn=margin.burn, champion_family=champion,
        baseline_hash=b_hash)
    result.log = build_round_log(
        pkg, claims, commitments, result,
        miner_ids=miner_ids, burn_uid=burn_uid,
        validator_hotkey=validator_hotkey, block=block,
        timestamp=timestamp)
    return result


def build_round_log(pkg: MechanismPackage, claims: list[Claim],
                    commitments: list[str],
                    result: ValidatorRoundResult, *,
                    miner_ids: list[str], burn_uid: str,
                    validator_hotkey: str = "",
                    block: int | None = None,
                    timestamp: str = "") -> dict:
    """Self-contained round record a third party can recompute."""
    rows = []
    for claim, commitment, adj, novelty, raw, final in zip(
            claims, commitments, result.adjudications,
            result.novelty_factors, result.margin.per_claim,
            result.per_claim_final):
        reproduced = adj.verification.reproduced or {}
        rows.append({
            "miner_hotkey": claim.miner_id,
            "attack_class": claim.attack_class,
            "budget": claim.budget,
            "strategy_params": claim.strategy_params,
            "commitment": commitment,
            "fingerprint": adj.fingerprint,
            "adjudication_reason": adj.reason,
            "verified_damage_pct": reproduced.get("emission_drain_pct"),
            "verified_cost": reproduced.get("attack_cost"),
            "novelty_factor": novelty,
            "margin_score_raw": raw,
            "final_score": final,
            "outcome": ("burn" if result.burn else
                        "paid" if final > 0 else "zeroed"),
            "claim": claim.core_dict(),
            "salt": claim.salt,
        })
    return {
        "version": LOG_VERSION,
        "round_id": result.round_id,
        "mechanism": result.mechanism,
        "package": pkg.to_dict(),
        "block": block,
        "timestamp": timestamp,
        "validator_hotkey": validator_hotkey,
        "miner_ids": list(miner_ids),
        "burn_uid": burn_uid,
        "baseline_hash": result.baseline_hash,
        "burn": result.burn,
        "champion_family": result.champion_family,
        "weights": result.weights,
        "claims": rows,
    }


def verify_round_log(log: dict) -> dict:
    """Recompute a round log from its embedded package + claims.

    Returns {"ok": bool, "mismatches": [...]}. Recomputation runs the
    identical adjudication + margin + champion/tail path; any drift
    in weights, per-claim finals, burn or baseline hash is a mismatch.
    Note: replay-ledger state from prior rounds is not embedded, so a
    claim zeroed purely as cross-round replay in the original round
    recomputes as valid here and is reported as a mismatch — publish
    the ledger fingerprints alongside the log for those rounds.
    """
    if log.get("version") != LOG_VERSION:
        return {"ok": False,
                "mismatches": [f"unknown log version {log.get('version')!r}"]}
    pkg = MechanismPackage.from_dict(log["package"])
    claims, commitments = [], []
    for row in log["claims"]:
        claims.append(Claim(salt=row["salt"], **row["claim"]))
        commitments.append(row["commitment"])
    recomputed = score_validator_round(
        pkg, claims, commitments, log["round_id"],
        miner_ids=list(log["miner_ids"]), burn_uid=log["burn_uid"],
        validator_hotkey=log.get("validator_hotkey", ""),
        block=log.get("block"), timestamp=log.get("timestamp", ""))
    mismatches: list[str] = []
    if recomputed.baseline_hash != log["baseline_hash"]:
        mismatches.append("baseline_hash differs")
    if recomputed.burn != log["burn"]:
        mismatches.append(
            f"burn differs: log={log['burn']} recomputed={recomputed.burn}")
    if recomputed.champion_family != log["champion_family"]:
        mismatches.append("champion_family differs")
    for key in set(log["weights"]) | set(recomputed.weights):
        if abs(log["weights"].get(key, 0.0)
               - recomputed.weights.get(key, 0.0)) > 1e-12:
            mismatches.append(
                f"weight[{key}] log={log['weights'].get(key)} "
                f"recomputed={recomputed.weights.get(key)}")
    for i, (row, final) in enumerate(
            zip(log["claims"], recomputed.per_claim_final)):
        if abs(row["final_score"] - final) > 1e-12:
            mismatches.append(
                f"claim[{i}] final_score log={row['final_score']} "
                f"recomputed={final}")
    return {"ok": not mismatches, "mismatches": mismatches,
            "weights": recomputed.weights, "burn": recomputed.burn}
