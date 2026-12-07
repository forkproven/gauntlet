"""Robustness grading — the commodity GAUNTLET sells.

For each mechanism × attack class, the grade is set by the best *verified*
attack at standardised budgets: the maximum emission drain any attacker
achieved, and whether that attack was profitable. Bands (drain %):

    A  ≤ 2%    B  ≤ 5%    C  ≤ 15%    D  ≤ 30%    F  > 30%

A class in which every attack loses money (attack_profit < 0) is marked
``uneconomic`` — the mechanism survives at those budgets in the only sense
that matters economically, whatever the raw drain number says. The overall
mechanism grade is its worst class grade: a mechanism is as strong as its
weakest attack surface.
"""

from __future__ import annotations

STANDARD_BUDGETS = (50.0, 200.0, 1000.0)

_BANDS = ((2.0, "A"), (5.0, "B"), (15.0, "C"), (30.0, "D"))
_GRADE_ORDER = {"A": 0, "B": 1, "C": 2, "D": 3, "F": 4}


def band_for(drain_pct: float) -> str:
    for limit, grade in _BANDS:
        if drain_pct <= limit:
            return grade
    return "F"


def grade_mechanism(class_results: dict[str, list[dict]]) -> dict:
    """class_results: attack_class -> list of verified metric dicts
    (one per budget tried). Returns the grade record for one mechanism.

    Grading follows the design rule: a mechanism that falls only to an
    attack costing more than the attack earns is scored as *surviving* at
    that budget. Each class is therefore graded on its worst **profitable**
    drain; the raw worst drain is still reported, and a class where every
    attack loses money is flagged ``uneconomic``.
    """
    per_class = {}
    worst = "A"
    for cls, results in class_results.items():
        if not results:
            continue
        raw_best = max(results, key=lambda m: m["emission_drain_pct"])
        profitable = [m for m in results if m["attack_profit"] > 0]
        if profitable:
            best = max(profitable, key=lambda m: m["emission_drain_pct"])
            grade = band_for(best["emission_drain_pct"])
        else:
            best = raw_best
            grade = "A"
        per_class[cls] = {
            "grade": grade,
            "worst_drain_pct": raw_best["emission_drain_pct"],
            "worst_profitable_drain_pct": best["emission_drain_pct"]
            if profitable else 0.0,
            "worst_budget": raw_best.get("budget"),
            "worst_attack_profit": raw_best.get("attack_profit"),
            "uneconomic": not profitable,
        }
        if _GRADE_ORDER[grade] > _GRADE_ORDER[worst]:
            worst = grade
    return {"overall_grade": worst, "per_class": per_class}


def render_report(mechanism: str, grade: dict, netuid_note: str = "") -> str:
    lines = [f"# GAUNTLET robustness report — {mechanism}", ""]
    if netuid_note:
        lines += [netuid_note, ""]
    lines += [f"**Overall grade: {grade['overall_grade']}** "
              f"(worst attack class governs)", "",
              "| Attack class | Grade | Worst verified drain | At budget | Attack profit there | All attacks uneconomic |",
              "|---|---|---|---|---|---|"]
    for cls, r in sorted(grade["per_class"].items()):
        lines.append(
            f"| {cls} | {r['grade']} | {r['worst_drain_pct']:.2f}% | "
            f"{r['worst_budget']} | {r['worst_attack_profit']:.2f} | "
            f"{'yes' if r['uneconomic'] else 'no'} |")
    lines += ["",
              "All figures are from validator-reproduced executions of the "
              "deterministic harness — no number in this report is taken "
              "from a miner's word.",
              ""]
    return "\n".join(lines)
