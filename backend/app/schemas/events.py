"""Event / timeline response schemas."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class EventOut(BaseModel):
    id: int
    timestamp: datetime | None = None
    event_type: str
    severity: str
    pid: int | None = None
    message: str
    details: dict[str, Any] | None = None
    detection_type: str | None = Field(
        default=None,
        description="Optional detection category derived from event_type/details",
    )

    model_config = {"from_attributes": True}


class TimelineResponse(BaseModel):
    total: int
    events: list[EventOut]
    disclaimer: str = (
        "Timeline entries are observational forensic records, not guilt determinations."
    )


class StatisticsResponse(BaseModel):
    total_processes: int
    monitored_processes: int
    suspicious_processes: int
    high_risk_processes: int
    critical_detections: int
    total_detections: int
    total_events: int
    total_evidence: int
    severity_distribution: dict[str, int]
    risk_distribution: dict[str, int]
    current_risk_level: str
    highest_risk_score: float
    antiforensics_band_distribution: dict[str, int]
    note: str = (
        "Counts reflect stored scan/detection data and a live process listing snapshot."
    )
