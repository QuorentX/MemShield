"""
Transparent rule-based risk scoring engine.

Avoids naive double-counting by taking the maximum weight within each
overlap group, then normalizing to 0–100.
"""

from __future__ import annotations

from datetime import datetime, timezone

from app.detectors.indicators import INDICATOR_CATALOG, TriggeredIndicator
from app.detectors.severity import max_severity, score_to_severity


class RiskScoringEngine:
    """Compute overlap-aware risk scores from triggered indicators."""

    def score(
        self,
        indicators: list[TriggeredIndicator],
        antiforensics_score: int = 0,
    ) -> dict:
        """
        Return a risk result dictionary:

        - risk_score (0–100)
        - severity
        - indicators (codes)
        - triggered_rules (detailed)
        - explanation
        - timestamp
        - antiforensics_score
        - groups_applied
        """
        # Deduplicate by code first
        by_code: dict[str, TriggeredIndicator] = {}
        for item in indicators:
            by_code.setdefault(item.code, item)

        # Within each overlap group, keep only the highest weight indicator
        by_group: dict[str, TriggeredIndicator] = {}
        skipped: list[str] = []
        for item in by_code.values():
            current = by_group.get(item.overlap_group)
            if current is None:
                by_group[item.overlap_group] = item
            elif item.weight > current.weight:
                skipped.append(current.code)
                by_group[item.overlap_group] = item
            else:
                skipped.append(item.code)

        contributing = list(by_group.values())
        raw = sum(i.weight for i in contributing)

        # Soft boost from AF score without full double-count: up to +10
        af_boost = min(10, max(0, antiforensics_score) // 10)
        # Only apply boost when AF signals exist beyond pure fileless overlap
        if antiforensics_score > 0 and any(
            i.category == "antiforensics" for i in by_code.values()
        ):
            raw += af_boost

        risk_score = max(0, min(100, raw))
        score_severity = score_to_severity(risk_score)
        # Severity also respects the strongest contributing indicator label so a
        # single HIGH-weight fileless signal is not under-reported as LOW solely
        # due to numeric banding (academic / SOC readability).
        if contributing:
            indicator_severity = max_severity(*(i.severity for i in contributing))
            severity = max_severity(score_severity, indicator_severity)
        else:
            severity = score_severity
        codes = [i.code for i in contributing]

        explanation = self._explain(risk_score, severity, codes, skipped)

        return {
            "risk_score": risk_score,
            "severity": severity,
            "indicators": codes,
            "all_indicator_codes": sorted(by_code.keys()),
            "skipped_due_to_overlap": sorted(set(skipped)),
            "triggered_rules": [
                {
                    "code": i.code,
                    "category": i.category,
                    "weight": i.weight,
                    "overlap_group": i.overlap_group,
                    "severity": i.severity,
                    "message": i.message,
                    "details": i.details,
                }
                for i in contributing
            ],
            "explanation": explanation,
            "antiforensics_score": max(0, min(100, antiforensics_score)),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "catalog_version": "phase3-v1",
            "disclaimer": (
                "Indicators of suspicion only — not proof of malware or attacker intent."
            ),
        }

    @staticmethod
    def _explain(
        score: int,
        severity: str,
        codes: list[str],
        skipped: list[str],
    ) -> str:
        if not codes:
            return "No runtime indicators triggered for this process."
        parts = [
            f"Severity {severity} with risk score {score}/100.",
            f"Contributing indicators: {', '.join(codes)}.",
        ]
        if skipped:
            parts.append(
                "Related overlapping indicators were not fully double-counted: "
                + ", ".join(sorted(set(skipped)))
                + "."
            )
        if score >= 61:
            parts.append("Multiple runtime indicators require forensic investigation.")
        else:
            parts.append("Review indicators in context before drawing conclusions.")
        return " ".join(parts)

    @staticmethod
    def describe_rule(code: str) -> dict | None:
        definition = INDICATOR_CATALOG.get(code)
        if definition is None:
            return None
        return {
            "code": definition.code,
            "category": definition.category,
            "weight": definition.weight,
            "default_severity": definition.default_severity,
            "overlap_group": definition.overlap_group,
            "description": definition.description,
        }
