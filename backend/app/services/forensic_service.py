"""Privileged forensic collection for a single process (Phase 5)."""

from __future__ import annotations

import json
import logging

from sqlalchemy.orm import Session

from app.collectors.system_collector import SystemCollector
from app.models.detection import Detection
from app.models.system_event import SystemEvent
from app.schemas.detection import ScanRequest
from app.schemas.forensics import ForensicCollectRequest, ForensicCollectResponse
from app.services.event_service import query_events
from app.services.scan_service import ScanService

logger = logging.getLogger(__name__)


class ForensicService:
    """
    Operator-initiated forensic metadata collection.

    Always writes an evidence package; optionally persists a detection when
    the risk score meets the caller threshold. Does not dump memory contents.
    """

    def __init__(
        self,
        scan_service: ScanService | None = None,
        system_collector: SystemCollector | None = None,
    ) -> None:
        self.scan_service = scan_service or ScanService()
        self.system_collector = system_collector or SystemCollector()

    def collect(
        self,
        db: Session,
        pid: int,
        request: ForensicCollectRequest | None = None,
    ) -> ForensicCollectResponse:
        body = request or ForensicCollectRequest()
        scan_request = ScanRequest(
            pids=[pid],
            max_processes=1,
            min_score_to_store=body.min_score_to_store,
            include_memory=body.include_memory,
            include_fds=body.include_fds,
            include_network=body.include_network,
        )
        analysis = self.scan_service.analyze_process(pid, scan_request)

        if analysis.process is None:
            return ForensicCollectResponse(
                pid=pid,
                process_name=analysis.process_name,
                evidence_id="",
                risk=analysis.risk,
                antiforensics_band=analysis.af_band,
                memory_available=analysis.memory_available,
                errors=analysis.errors,
            )

        extra_payload = self._build_extra_payload(db, pid, body.include_timeline)
        evidence_uuid, detection_id = self._persist_forensic(
            db,
            analysis=analysis,
            extra_payload=extra_payload,
            min_score_to_store=body.min_score_to_store,
        )

        db.add(
            SystemEvent(
                event_type="forensics.collected",
                severity=analysis.risk.severity,
                pid=pid,
                message=(
                    f"Forensic collection pid={pid} score={analysis.risk.risk_score} "
                    f"evidence={evidence_uuid}"
                ),
                details_json=json.dumps(
                    {
                        "evidence_id": evidence_uuid,
                        "detection_id": detection_id,
                        "indicators": analysis.risk.indicators,
                    }
                ),
            )
        )
        db.commit()

        return ForensicCollectResponse(
            pid=pid,
            process_name=analysis.process_name,
            evidence_id=evidence_uuid,
            detection_id=detection_id,
            risk=analysis.risk,
            antiforensics_band=analysis.af_band,
            memory_available=analysis.memory_available,
            errors=analysis.errors,
        )

    def _build_extra_payload(
        self,
        db: Session,
        pid: int,
        include_timeline: bool,
    ) -> dict:
        system = self.system_collector.collect()
        prior = (
            db.query(Detection)
            .filter(Detection.pid == pid)
            .order_by(Detection.id.desc())
            .limit(20)
            .all()
        )
        extra: dict = {
            "collection_type": "forensic_collect",
            "system_snapshot": system.model_dump(),
            "prior_detections": [
                {
                    "id": row.id,
                    "created_at": row.created_at.isoformat() if row.created_at else None,
                    "severity": row.severity,
                    "risk_score": row.risk_score,
                    "detection_type": row.detection_type,
                    "indicators": json.loads(row.indicators_json or "[]"),
                }
                for row in prior
            ],
        }
        if include_timeline:
            events = query_events(db, pid=pid, limit=50)
            extra["related_events"] = [event.model_dump(mode="json") for event in events]
        return extra

    def _persist_forensic(
        self,
        db: Session,
        *,
        analysis,
        extra_payload: dict,
        min_score_to_store: int,
    ) -> tuple[str, int | None]:
        process = analysis.process
        assert process is not None

        payload = self.scan_service._build_payload(
            process=process,
            memory=analysis.memory,
            fd_targets=analysis.fd_targets,
            network=analysis.network,
            risk_dict=analysis.risk_dict,
            extra=extra_payload,
        )

        evidence = self.scan_service.evidence_collector.collect(
            db,
            pid=process.pid,
            process_name=process.name,
            payload=payload,
            indicators=analysis.risk.indicators,
            risk_score=analysis.risk.risk_score,
            severity=analysis.risk.severity,
            source="forensic_collect",
        )

        detection_id: int | None = None
        if analysis.risk.risk_score >= min_score_to_store and analysis.risk.indicators:
            detection = Detection(
                pid=process.pid,
                ppid=process.ppid,
                process_name=process.name,
                exe=process.exe,
                cmdline=process.cmdline,
                detection_type="forensic_collect",
                severity=analysis.risk.severity,
                risk_score=float(analysis.risk.risk_score),
                antiforensics_score=float(analysis.risk.antiforensics_score),
                antiforensics_band=analysis.af_band,
                indicators_json=json.dumps(analysis.risk.indicators),
                explanation=analysis.risk.explanation,
                details_json=json.dumps(
                    {
                        "triggered_rules": analysis.risk_dict.get("triggered_rules"),
                        "skipped_due_to_overlap": analysis.risk_dict.get(
                            "skipped_due_to_overlap"
                        ),
                        "all_indicator_codes": analysis.risk_dict.get("all_indicator_codes"),
                        "detection_type": "forensic_collect",
                    },
                    default=str,
                ),
                status="open",
                evidence_id=evidence.id,
            )
            db.add(detection)
            db.add(
                SystemEvent(
                    event_type="detection.generated",
                    severity=analysis.risk.severity,
                    pid=process.pid,
                    message=(
                        f"Forensic detection pid={process.pid} "
                        f"score={analysis.risk.risk_score}"
                    ),
                    details_json=json.dumps(
                        {
                            "indicators": analysis.risk.indicators,
                            "evidence_id": evidence.evidence_id,
                            "detection_type": "forensic_collect",
                        }
                    ),
                )
            )
            db.flush()
            detection_id = int(detection.id)

        db.flush()
        return evidence.evidence_id, detection_id
