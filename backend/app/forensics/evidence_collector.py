"""Forensic evidence collector with chain-of-custody metadata."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app import __collector_version__
from app.config import get_settings
from app.models.evidence import EvidenceRecord


class EvidenceCollector:
    """Create immutable-oriented evidence packages for suspicious events."""

    def __init__(self, evidence_dir: Path | None = None) -> None:
        settings = get_settings()
        self.evidence_dir = Path(evidence_dir or settings.evidence_dir)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)

    def collect(
        self,
        db: Session,
        *,
        pid: int,
        process_name: str | None,
        payload: dict[str, Any],
        indicators: list[str],
        risk_score: int,
        severity: str,
        source: str = "runtime_scan",
    ) -> EvidenceRecord:
        """
        Persist evidence JSON to disk + database.

        Does not alter the logical payload after hashing; writes once.
        """
        evidence_uuid = f"EVD-{uuid.uuid4().hex[:16]}"
        acquisition_time = datetime.now(timezone.utc)

        package = {
            "evidence_id": evidence_uuid,
            "acquisition_time": acquisition_time.isoformat(),
            "collector_version": __collector_version__,
            "source": source,
            "analysis_status": "collected",
            "pid": pid,
            "process_name": process_name,
            "risk_score": risk_score,
            "severity": severity,
            "indicators": indicators,
            "payload": payload,
            "disclaimer": (
                "Defensive forensic evidence package. Indicators are not proof of malware."
            ),
        }

        raw = json.dumps(package, sort_keys=True, default=str).encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()

        file_name = f"{evidence_uuid}.json"
        file_path = self.evidence_dir / file_name
        file_path.write_bytes(raw)

        record = EvidenceRecord(
            evidence_id=evidence_uuid,
            acquisition_time=acquisition_time,
            collector_version=__collector_version__,
            source=source,
            analysis_status="collected",
            sha256=digest,
            file_path=str(file_path),
            pid=pid,
            process_name=process_name,
            risk_score=risk_score,
            severity=severity,
            indicators_json=json.dumps(indicators),
            payload_json=json.dumps(package, default=str),
        )
        db.add(record)
        db.flush()
        return record
