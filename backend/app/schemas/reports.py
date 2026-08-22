"""Investigation report schemas (Phase 5)."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.schemas.events import EventOut, StatisticsResponse


class ReportMetadata(BaseModel):
    report_id: str
    generated_at: datetime
    generator_version: str
    sha256: str
    file_path: str
    detection_count: int
    evidence_count: int
    event_count: int


class ReportListResponse(BaseModel):
    total: int
    reports: list[ReportMetadata]
    disclaimer: str = (
        "Server-side investigation summaries. Indicators are not proof of malware."
    )


class InvestigationReport(BaseModel):
    report_id: str
    generated_at: datetime
    generator_version: str
    sha256: str
    product: str = "MEMSHIELD"
    disclaimer: str
    system: dict[str, Any]
    statistics: StatisticsResponse
    detections: list[dict[str, Any]]
    evidence_summary: list[dict[str, Any]]
    timeline: list[EventOut]
    chain_of_custody: dict[str, Any] = Field(default_factory=dict)
