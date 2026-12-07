"""Risk scoring engine: findings in, 0-100 score and level out."""

from __future__ import annotations

from typing import Dict, List

from .models import Finding, ModuleResult

LEVELS = [
    (24, "LOW"),
    (49, "MEDIUM"),
    (74, "HIGH"),
    (100, "CRITICAL"),
]


def level_for_score(score: int) -> str:
    score = max(0, min(100, int(score)))
    for limit, level in LEVELS:
        if score <= limit:
            return level
    return "CRITICAL"


def score_modules(modules: List[ModuleResult]) -> int:
    """Sum every finding's points, capped at 100."""
    total = sum(module.points for module in modules)
    return max(0, min(100, total))


def breakdown(modules: List[ModuleResult]) -> Dict[str, int]:
    """Points contributed by each module (for the breakdown table)."""
    return {module.name: module.points for module in modules}


def coverage_percent(modules: List[ModuleResult]) -> int:
    """How much of the planned analysis actually had data.

    available = full credit, partial = half credit, unavailable = none.
    A low score with low coverage is NOT proof of safety.
    """
    if not modules:
        return 0
    credit = 0.0
    for module in modules:
        if module.status == "available":
            credit += 1.0
        elif module.status == "partial":
            credit += 0.5
    return int(round(credit / len(modules) * 100))


def confidence_for(coverage: int, source_available: bool) -> str:
    if coverage >= 80 and source_available:
        return "high"
    if coverage >= 50:
        return "medium"
    return "low"


def severity_for_points(points: int) -> str:
    if points >= 25:
        return "critical"
    if points >= 12:
        return "high"
    if points >= 6:
        return "medium"
    if points >= 1:
        return "low"
    return "info"


def make_finding(module, title, points, explanation, recommendation="",
                 evidence="", severity=None, confidence=None,
                 weight_key="") -> Finding:
    """Create a finding.

    ``points`` is only a fallback default: the real weight comes from
    data/weights.yaml (or the --config file) under ``weight_key``
    (default: slug of the title), so scoring can be tuned without
    touching code.
    """
    from .weights import get_weight, slugify

    key = weight_key or slugify(title)
    resolved = get_weight(key, int(points))
    if confidence is None:
        if "unavailable" in title.lower() or "unknown" in title.lower():
            confidence = "low"
        elif severity == "good":
            confidence = "high"
        else:
            confidence = "medium"
    return Finding(
        module=module,
        title=title,
        severity=severity or severity_for_points(resolved),
        points=int(resolved),
        explanation=explanation,
        recommendation=recommendation,
        evidence=evidence or ("Observed by the %s module during this scan."
                              % module),
        confidence=confidence,
        weight_key=key,
    )
