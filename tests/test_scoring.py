from rugshield.models import ModuleResult
from rugshield.scoring import (breakdown, confidence_for, coverage_percent,
                               level_for_score, make_finding, score_modules)


def module(name, status, points_list):
    result = ModuleResult(name=name, status=status)
    for points in points_list:
        result.findings.append(
            make_finding(name, "finding", points, "explanation"))
    return result


def test_level_boundaries():
    assert level_for_score(0) == "LOW"
    assert level_for_score(24) == "LOW"
    assert level_for_score(25) == "MEDIUM"
    assert level_for_score(49) == "MEDIUM"
    assert level_for_score(50) == "HIGH"
    assert level_for_score(74) == "HIGH"
    assert level_for_score(75) == "CRITICAL"
    assert level_for_score(100) == "CRITICAL"


def test_score_is_capped_at_100():
    modules = [module("A", "available", [60, 60]),
               module("B", "available", [60])]
    assert score_modules(modules) == 100


def test_score_sums_findings():
    modules = [module("A", "available", [10, 5]),
               module("B", "available", [0, 7])]
    assert score_modules(modules) == 22
    assert breakdown(modules) == {"A": 15, "B": 7}


def test_coverage_counts_partial_as_half():
    modules = [module("A", "available", []),
               module("B", "partial", []),
               module("C", "unavailable", []),
               module("D", "available", [])]
    assert coverage_percent(modules) == 62  # 2.5 / 4


def test_confidence_rules():
    assert confidence_for(90, True) == "high"
    assert confidence_for(90, False) == "medium"
    assert confidence_for(60, False) == "medium"
    assert confidence_for(30, False) == "low"
