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
    -> margin over the multi-seed public baseline grid
       (equal/worse = 0; see baseline.py for the grid boundary)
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

Commit order (24 Dec 2026 fix round 2): callers pass ``commit_order``
— the sequence/block/timestamp at which each commitment was received
— and claims are sorted by it before adjudication, so identical
claims are paid to the earliest recorded commitment, not to whoever
is first in the caller's list (previously metagraph UID order in the
live validator). Commitments are not published on-chain and no
commit window is enforced by the chain today; the sequence is the
validator's local receipt-processing order and is recorded per claim
in the round log.

Every round emits a self-contained log (package, claims, commitments,
commit order, prior-ledger snapshot + hash, baseline hash, per-claim
verdicts, weight vector, resulting ledger + hash) that a third party
recomputes with one command:

    python3 scripts/verify_round.py round-log.json

Verification compares **every** derived field of the log against
recomputation (per-claim verified damage/cost, outcome, adjudication
reason, fingerprint, novelty, raw/final scores, weights, burn,
champion, baseline hash, ledger before/after). Stated metadata that
is an input to recomputation (validator hotkey, block, timestamp,
prior ledger) is checked for internal consistency and hash
integrity, not authenticity: proving the log really came from that
validator at that block needs a signature/chain anchor, which is
not implemented today. Consecutive logs chain through the ledger:
round N's ``ledger_after_hash`` must equal round N+1's
``ledger_before_hash``.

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
LOG_VERSION = "gauntlet-round-log-v2"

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
    # Claims/commitments in scored (commit-sequence) order:
    claims: list[Claim] = field(default_factory=list)
    commitments: list[str] = field(default_factory=list)
    commit_order: list[dict] = field(default_factory=list)
    ledger_before: dict = field(default_factory=dict)
    ledger_after: dict = field(default_factory=dict)
    log: dict = field(default_factory=dict)


def _normalise_commit_order(commit_order: list[dict] | None,
                            n: int, block: int | None,
                            timestamp: str) -> list[dict]:
    if commit_order is None:
        return [{"sequence": i, "block": block, "timestamp": timestamp}
                for i in range(n)]
    if len(commit_order) != n:
        raise ValueError(
            f"commit_order has {len(commit_order)} entries for "
            f"{n} claims")
    out = []
    for i, entry in enumerate(commit_order):
        entry = entry or {}
        out.append({
            "sequence": int(entry.get("sequence", i)),
            "block": entry.get("block", block),
            "timestamp": entry.get("timestamp", timestamp),
        })
    return out


def score_validator_round(
        pkg: MechanismPackage, claims: list[Claim],
        commitments: list[str], round_id: str, *,
        miner_ids: list[str], burn_uid: str,
        ledger: ClaimLedger | None = None,
        commit_order: list[dict] | None = None,
        validator_hotkey: str = "", block: int | None = None,
        timestamp: str = "",
        valid_uids: set[str] | frozenset | None = None,
        ) -> ValidatorRoundResult:
    """Adjudicate + margin-score one round; emit recomputable log.

    ``commit_order`` (parallel to ``claims``) records when each
    commitment was received: ``{"sequence", "block", "timestamp"}``.
    Claims are sorted by sequence before adjudication, so dedupe and
    novelty reward the earliest recorded commitment regardless of
    the order the caller collected reveals in. Without it, caller
    list order is the sequence (documented, not hidden).
    ``burn_uid`` is the weight-destination identifier for a burn
    round (a registered hotkey on chain; ``"burn"`` locally).
    The ledger is snapshotted before scoring and embedded in the
    log; this function does not mutate the caller's ledger — callers
    absorb with ``ledger.absorb(result.adjudications,
    only_paid=True)`` after scoring.
    """
    order = _normalise_commit_order(commit_order, len(claims),
                                    block, timestamp)
    ranked = sorted(range(len(claims)),
                    key=lambda i: (order[i]["sequence"], i))
    claims = [claims[i] for i in ranked]
    commitments = [commitments[i] for i in ranked]
    order = [order[i] for i in ranked]

    ledger_before = (ledger.to_dict() if ledger is not None
                     else ClaimLedger().to_dict())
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
    for adj, final in zip(adjudications, per_claim_final):
        adj.paid = final > 0

    ledger_after_obj = ClaimLedger.from_dict(ledger_before)
    ledger_after_obj.absorb(adjudications, only_paid=True)

    result = ValidatorRoundResult(
        round_id=round_id, mechanism=pkg.name,
        adjudications=adjudications, margin=margin,
        novelty_factors=novelty_factors,
        per_claim_final=per_claim_final, weights=weights,
        burn=margin.burn, champion_family=champion,
        baseline_hash=b_hash, claims=claims,
        commitments=commitments, commit_order=order,
        ledger_before=ledger_before,
        ledger_after=ledger_after_obj.to_dict())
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
    for claim, commitment, adj, novelty, raw, final, order in zip(
            claims, commitments, result.adjudications,
            result.novelty_factors, result.margin.per_claim,
            result.per_claim_final, result.commit_order):
        reproduced = adj.verification.reproduced or {}
        rows.append({
            "miner_hotkey": claim.miner_id,
            "attack_class": claim.attack_class,
            "budget": claim.budget,
            "strategy_params": claim.strategy_params,
            "commitment": commitment,
            "commit_sequence": order["sequence"],
            "commit_block": order["block"],
            "commit_timestamp": order["timestamp"],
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
        "ledger_before": result.ledger_before,
        "ledger_before_hash": ClaimLedger.from_dict(
            result.ledger_before).ledger_hash(),
        "ledger_after": result.ledger_after,
        "ledger_after_hash": ClaimLedger.from_dict(
            result.ledger_after).ledger_hash(),
        "burn": result.burn,
        "champion_family": result.champion_family,
        "weights": result.weights,
        "claims": rows,
    }


def _diff(path: str, logged, recomputed, out: list[str]) -> None:
    """Recursive field comparison; floats within 1e-12, rest exact."""
    if isinstance(logged, bool) or isinstance(recomputed, bool):
        if logged is not recomputed:
            out.append(f"{path}: log={logged!r} "
                       f"recomputed={recomputed!r}")
        return
    if isinstance(logged, (int, float)) and \
            isinstance(recomputed, (int, float)):
        if abs(float(logged) - float(recomputed)) > 1e-12:
            out.append(f"{path}: log={logged!r} "
                       f"recomputed={recomputed!r}")
        return
    if isinstance(logged, dict) and isinstance(recomputed, dict):
        for key in sorted(set(logged) | set(recomputed)):
            if key not in logged:
                out.append(f"{path}.{key}: missing in log")
            elif key not in recomputed:
                out.append(f"{path}.{key}: unexpected in log")
            else:
                _diff(f"{path}.{key}", logged[key], recomputed[key], out)
        return
    if isinstance(logged, list) and isinstance(recomputed, list):
        if len(logged) != len(recomputed):
            out.append(f"{path}: log has {len(logged)} entries, "
                       f"recomputed {len(recomputed)}")
            return
        for i, (a, b) in enumerate(zip(logged, recomputed)):
            _diff(f"{path}[{i}]", a, b, out)
        return
    if logged != recomputed:
        out.append(f"{path}: log={logged!r} recomputed={recomputed!r}")


def verify_round_log(log: dict) -> dict:
    """Recompute a round log and compare every derived field.

    Returns {"ok": bool, "mismatches": [...]}. The embedded prior
    ledger and commit order are inputs to recomputation, so
    cross-round replay verdicts and commit-sequence tie-breaks
    recompute exactly (before log v2 they did not: a replay-zeroed
    round reported MISMATCH, and tampering verified_damage_pct /
    verified_cost / outcome / adjudication_reason / fingerprint in
    a row still verified OK). Stated metadata (validator hotkey,
    block, timestamp) and the prior ledger itself are checked for
    internal consistency/hash integrity only — authenticity needs a
    signature or chain anchor, not implemented today.
    """
    if not isinstance(log, dict) or log.get("version") != LOG_VERSION:
        return {"ok": False,
                "mismatches": [f"unknown log version "
                               f"{log.get('version')!r}"]}
    try:
        pkg = MechanismPackage.from_dict(log["package"])
        claims, commitments, order = [], [], []
        for row in log["claims"]:
            claims.append(Claim(salt=row["salt"], **row["claim"]))
            commitments.append(row["commitment"])
            order.append({"sequence": row["commit_sequence"],
                          "block": row["commit_block"],
                          "timestamp": row["commit_timestamp"]})
        ledger = ClaimLedger.from_dict(log["ledger_before"])
        recomputed = score_validator_round(
            pkg, claims, commitments, log["round_id"],
            miner_ids=list(log["miner_ids"]), burn_uid=log["burn_uid"],
            ledger=ledger, commit_order=order,
            validator_hotkey=log.get("validator_hotkey", ""),
            block=log.get("block"), timestamp=log.get("timestamp", ""))
    except (KeyError, TypeError, ValueError) as e:
        return {"ok": False, "mismatches": [f"malformed log: {e!r}"]}
    mismatches: list[str] = []
    if log.get("mechanism") != pkg.name:
        mismatches.append(
            f"mechanism: log={log.get('mechanism')!r} "
            f"package={pkg.name!r}")
    if log.get("ledger_before_hash") != ledger.ledger_hash():
        mismatches.append("ledger_before_hash does not match "
                          "ledger_before")
    _diff("log", log, recomputed.log, mismatches)
    return {"ok": not mismatches, "mismatches": mismatches,
            "weights": recomputed.weights, "burn": recomputed.burn}
