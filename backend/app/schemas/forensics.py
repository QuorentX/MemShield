"""Forensic collection request/response schemas (Phase 5)."""

from pydantic import BaseModel, Field

from app.schemas.detection import RiskResultOut


class ForensicCollectRequest(BaseModel):
    """POST /api/forensics/collect/{pid} body."""

    min_score_to_store: int = Field(
        default=1,
        ge=0,
        le=100,
        description="Persist a detection row when risk_score >= this value",
    )
    include_memory: bool = True
    include_fds: bool = True
    include_network: bool = True
    include_timeline: bool = True


class ForensicCollectResponse(BaseModel):
    pid: int
    process_name: str
    evidence_id: str
    detection_id: int | None = None
    risk: RiskResultOut
    antiforensics_band: str
    memory_available: bool = False
    errors: list[str] = Field(default_factory=list)
    disclaimer: str = (
        "Forensic metadata collection only — no memory content dumps. "
        "Indicators are suspicion signals, not malware verdicts."
    )
