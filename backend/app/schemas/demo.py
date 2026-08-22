"""Demo orchestration response (Phase 6)."""

from pydantic import BaseModel, Field


class DemoScenarioResult(BaseModel):
    test_id: str
    name: str
    expected_severity: str
    actual_severity: str
    risk_score: int
    indicators: list[str] = Field(default_factory=list)
    passed: bool
    explanation: str


class DemoRunResponse(BaseModel):
    scan_scanned: int
    scan_stored: int
    scenarios_passed: int
    scenarios_total: int
    demo_detections_stored: int
    report_id: str | None = None
    scenario_results: list[DemoScenarioResult] = Field(default_factory=list)
    message: str
    disclaimer: str = (
        "Demo data includes synthetic academic scenarios (TEST-001…006) "
        "plus any real scan results. Indicators are not malware verdicts."
    )
