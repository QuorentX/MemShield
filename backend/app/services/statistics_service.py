"""Statistics aggregation service."""

from __future__ import annotations

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.collectors.process_collector import ProcessCollector
from app.detectors.severity import score_to_severity
from app.models.detection import Detection
from app.models.evidence import EvidenceRecord
from app.models.system_event import SystemEvent
from app.schemas.events import StatisticsResponse


class StatisticsService:
    def __init__(self, process_collector: ProcessCollector | None = None) -> None:
        self.process_collector = process_collector or ProcessCollector()

    def collect(self, db: Session) -> StatisticsResponse:
        processes = self.process_collector.list_processes()
        total_processes = len(processes)

        detections: list[Detection] = db.query(Detection).all()
        total_detections = len(detections)
        critical = sum(1 for d in detections if d.severity == "CRITICAL")
        high_risk = sum(1 for d in detections if d.severity in {"HIGH", "CRITICAL"})
        suspicious_pids = {d.pid for d in detections if d.risk_score >= 1}

        severity_distribution = {
            "INFO": 0,
            "LOW": 0,
            "MEDIUM": 0,
            "HIGH": 0,
            "CRITICAL": 0,
        }
        risk_distribution = {
            "0-30": 0,
            "31-60": 0,
            "61-80": 0,
            "81-100": 0,
        }
        af_bands = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}

        highest = 0.0
        for det in detections:
            severity_distribution[det.severity] = (
                severity_distribution.get(det.severity, 0) + 1
            )
            score = float(det.risk_score or 0)
            highest = max(highest, score)
            if score <= 30:
                risk_distribution["0-30"] += 1
            elif score <= 60:
                risk_distribution["31-60"] += 1
            elif score <= 80:
                risk_distribution["61-80"] += 1
            else:
                risk_distribution["81-100"] += 1
            band = det.antiforensics_band or "LOW"
            af_bands[band] = af_bands.get(band, 0) + 1

        total_events = db.query(func.count(SystemEvent.id)).scalar() or 0
        total_evidence = db.query(func.count(EvidenceRecord.id)).scalar() or 0

        return StatisticsResponse(
            total_processes=total_processes,
            monitored_processes=total_processes,
            suspicious_processes=len(suspicious_pids),
            high_risk_processes=high_risk,
            critical_detections=critical,
            total_detections=total_detections,
            total_events=int(total_events),
            total_evidence=int(total_evidence),
            severity_distribution=severity_distribution,
            risk_distribution=risk_distribution,
            current_risk_level=score_to_severity(int(highest)) if detections else "INFO",
            highest_risk_score=highest,
            antiforensics_band_distribution=af_bands,
        )
