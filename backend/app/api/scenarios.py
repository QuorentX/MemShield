"""Benign academic scenario runner endpoint."""

from fastapi import APIRouter

from app.testsuites.benign_scenarios import BenignScenarioRunner, ScenarioResult
from pydantic import BaseModel, Field

router = APIRouter()


class ScenarioResultOut(BaseModel):
    test_id: str
    name: str
    expected_severity: str
    actual_severity: str
    risk_score: int
    indicators: list[str] = Field(default_factory=list)
    passed: bool
    explanation: str


class ScenarioRunResponse(BaseModel):
    total: int
    passed: int
    failed: int
    results: list[ScenarioResultOut]
    disclaimer: str = (
        "Scenarios use synthetic metadata only — no malware payloads are executed."
    )


@router.post("/tests/scenarios", response_model=ScenarioRunResponse)
def run_benign_scenarios() -> ScenarioRunResponse:
    """Run built-in benign simulation scenarios (TEST-001 …)."""
    results: list[ScenarioResult] = BenignScenarioRunner().run_all()
    out = [
        ScenarioResultOut(
            test_id=r.test_id,
            name=r.name,
            expected_severity=r.expected_severity,
            actual_severity=r.actual_severity,
            risk_score=r.risk_score,
            indicators=r.indicators,
            passed=r.passed,
            explanation=r.explanation,
        )
        for r in results
    ]
    passed = sum(1 for r in out if r.passed)
    return ScenarioRunResponse(
        total=len(out),
        passed=passed,
        failed=len(out) - passed,
        results=out,
    )
