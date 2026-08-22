"""Detection and scan response schemas."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class TriggeredRuleOut(BaseModel):
    code: str
    category: str
    weight: int
    overlap_group: str
    severity: str
    message: str
    details: dict[str, Any] = Field(default_factory=dict)


class RiskResultOut(BaseModel):
    risk_score: int
    severity: str
    indicators: list[str]
    explanation: str
    timestamp: str
    antiforensics_score: int = 0
    triggered_rules: list[TriggeredRuleOut] = Field(default_factory=list)
    skipped_due_to_overlap: list[str] = Field(default_factory=list)
    disclaimer: str = (
        "Indicators of suspicion only — not proof of malware or attacker intent."
    )


class DetectionOut(BaseModel):
    id: int
    created_at: datetime | None = None
    pid: int
    ppid: int | None = None
    process_name: str
    exe: str | None = None
    cmdline: str | None = None
    detection_type: str
    severity: str
    risk_score: float
    antiforensics_score: float
    antiforensics_band: str
    indicators: list[str] = Field(default_factory=list)
    explanation: str
    status: str
    evidence_id: int | None = None
    details: dict[str, Any] | None = None

    model_config = {"from_attributes": True}


class ScanRequest(BaseModel):
    """POST /api/scan body."""

    pids: list[int] | None = Field(
        default=None,
        description="Optional explicit PID list. If omitted, scans running processes (bounded).",
    )
    max_processes: int = Field(default=100, ge=1, le=2000)
    min_score_to_store: int = Field(
        default=1,
        ge=0,
        le=100,
        description="Only persist detections with risk_score >= this value",
    )
    include_memory: bool = True
    include_fds: bool = True
    include_network: bool = True


class ProcessScanResult(BaseModel):
    pid: int
    process_name: str
    risk: RiskResultOut
    antiforensics_band: str
    detection_id: int | None = None
    evidence_id: str | None = None
    memory_available: bool = False
    errors: list[str] = Field(default_factory=list)


class ScanResponse(BaseModel):
    scanned: int
    stored_detections: int
    highest_score: int
    results: list[ProcessScanResult]
    disclaimer: str = (
        "Scan results are indicators of suspicion for investigation, not malware verdicts."
    )


class EvidenceOut(BaseModel):
    id: int
    evidence_id: str
    acquisition_time: datetime | None = None
    collector_version: str
    source: str
    analysis_status: str
    sha256: str
    file_path: str | None = None
    pid: int
    process_name: str | None = None
    risk_score: int | None = None
    severity: str | None = None
    indicators: list[str] = Field(default_factory=list)

    model_config = {"from_attributes": True}
