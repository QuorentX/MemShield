"""Tests for overlap-aware risk scoring."""

from __future__ import annotations

from app.detectors.indicators import TriggeredIndicator
from app.detectors.risk_engine import RiskScoringEngine


def _ind(code: str) -> TriggeredIndicator:
    return TriggeredIndicator.from_code(code, message=f"test {code}")


def test_empty_indicators_zero():
    result = RiskScoringEngine().score([])
    assert result["risk_score"] == 0
    assert result["severity"] == "INFO"
    assert result["indicators"] == []


def test_anonymous_executable_high():
    result = RiskScoringEngine().score([_ind("ANONYMOUS_EXECUTABLE_MEMORY")])
    assert result["risk_score"] == 30
    # Indicator default severity elevates label even when numeric band is LOW
    assert result["severity"] == "HIGH"
    assert "ANONYMOUS_EXECUTABLE_MEMORY" in result["indicators"]


def test_overlap_exec_backing_not_double_counted():
    result = RiskScoringEngine().score(
        [
            _ind("ANONYMOUS_EXECUTABLE_MEMORY"),  # 30
            _ind("EXECUTABLE_WITHOUT_NORMAL_BACKING"),  # 20 same group
            _ind("MEMORY_ONLY_EXECUTABLE"),  # 25 same group
        ]
    )
    # Max in exec_backing group is 30
    assert result["risk_score"] == 30
    assert "EXECUTABLE_WITHOUT_NORMAL_BACKING" in result["skipped_due_to_overlap"]
    assert "MEMORY_ONLY_EXECUTABLE" in result["skipped_due_to_overlap"]


def test_multiple_groups_critical():
    result = RiskScoringEngine().score(
        [
            _ind("ANONYMOUS_EXECUTABLE_MEMORY"),  # 30
            _ind("RWX_MEMORY"),  # 30
            _ind("MEMFD_EXECUTABLE"),  # 25
            _ind("DELETED_EXECUTABLE"),  # 20
        ],
        antiforensics_score=40,
    )
    # 30+30+25+20 = 105 -> clamp 100, plus small AF boost if AF indicators present
    # AF boost only if antiforensics category in indicators — none here, so 100
    assert result["risk_score"] == 100
    assert result["severity"] == "CRITICAL"


def test_multiple_with_af_boost():
    result = RiskScoringEngine().score(
        [
            _ind("ANONYMOUS_EXECUTABLE_MEMORY"),
            _ind("RWX_MEMORY"),
            _ind("DELETED_EXECUTABLE_RUNNING"),
        ],
        antiforensics_score=50,
    )
    # 30 + 30 + 20 + boost(5) = 85
    assert result["risk_score"] == 85
    assert result["severity"] == "CRITICAL"
    assert "explanation" in result
