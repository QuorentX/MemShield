"""Shared severity helpers for MemShield detections."""

from __future__ import annotations

SEVERITY_ORDER = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def severity_rank(severity: str) -> int:
    try:
        return SEVERITY_ORDER.index(severity.upper())
    except ValueError:
        return 0


def max_severity(*values: str) -> str:
    if not values:
        return "INFO"
    return max(values, key=severity_rank)


def score_to_severity(score: int) -> str:
    """Map a 0–100 score to a severity band."""
    if score >= 81:
        return "CRITICAL"
    if score >= 61:
        return "HIGH"
    if score >= 31:
        return "MEDIUM"
    if score >= 1:
        return "LOW"
    return "INFO"


def antiforensics_band(score: int) -> str:
    """Anti-forensics score bands from the project spec."""
    if score >= 81:
        return "CRITICAL"
    if score >= 61:
        return "HIGH"
    if score >= 31:
        return "MEDIUM"
    return "LOW"
