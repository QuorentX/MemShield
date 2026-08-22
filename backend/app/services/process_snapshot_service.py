"""Load process/memory views from stored evidence when live PID is unavailable."""

from __future__ import annotations

import json

from sqlalchemy.orm import Session

from app.models.detection import Detection
from app.models.evidence import EvidenceRecord
from app.schemas.memory import MemoryMapRegion, ProcessMemoryResponse
from app.schemas.process import ProcessDetail, ProcessSummary


def _load_package(row: EvidenceRecord) -> dict | None:
    try:
        package = json.loads(row.payload_json or "{}")
    except json.JSONDecodeError:
        return None
    if isinstance(package, dict) and "payload" in package:
        inner = package.get("payload")
        return inner if isinstance(inner, dict) else package
    return package if isinstance(package, dict) else None


def get_stored_process(db: Session, pid: int) -> ProcessDetail | None:
    """Reconstruct process detail from the newest evidence row for this PID."""
    row = (
        db.query(EvidenceRecord)
        .filter(EvidenceRecord.pid == pid)
        .order_by(EvidenceRecord.id.desc())
        .first()
    )
    if row is None:
        return None

    payload = _load_package(row)
    if not payload or "process" not in payload:
        return None

    try:
        detail = ProcessDetail.model_validate(payload["process"])
    except Exception:
        return None

    notes = list(detail.notes)
    if row.source == "academic_demo":
        notes.insert(
            0,
            "Academic demo snapshot (TEST scenario) — this PID is not a live process.",
        )
    elif detail.pid != pid:
        return None
    else:
        notes.insert(0, "Stored forensic snapshot — live process may no longer exist.")

    return detail.model_copy(update={"notes": notes})


def get_stored_memory(db: Session, pid: int) -> ProcessMemoryResponse | None:
    """Reconstruct memory summary from stored evidence for demo / archived PIDs."""
    row = (
        db.query(EvidenceRecord)
        .filter(EvidenceRecord.pid == pid)
        .order_by(EvidenceRecord.id.desc())
        .first()
    )
    if row is None:
        return None

    payload = _load_package(row)
    if not payload:
        return None

    summary = payload.get("memory_summary")
    if not summary:
        return None

    regions: list[MemoryMapRegion] = []
    for item in summary.get("suspicious_regions") or []:
        try:
            regions.append(MemoryMapRegion.model_validate(item))
        except Exception:
            continue

    note = (
        "Synthetic academic demo maps metadata — not a live /proc snapshot."
        if row.source == "academic_demo"
        else "Stored evidence memory summary — live maps may differ."
    )

    return ProcessMemoryResponse(
        pid=pid,
        region_count=int(summary.get("region_count") or len(regions)),
        executable_count=int(summary.get("executable_count") or 0),
        anonymous_count=0,
        anonymous_executable_count=int(summary.get("anonymous_executable_count") or 0),
        writable_executable_count=int(summary.get("writable_executable_count") or 0),
        regions=regions,
        source="stored-evidence",
        note=note,
    )


def list_demo_process_summaries(db: Session) -> list[ProcessSummary]:
    """Demo scenario PIDs that are not live but have stored detections."""
    rows = (
        db.query(Detection)
        .filter(Detection.detection_type == "demo_scenario")
        .order_by(Detection.id.asc())
        .all()
    )
    seen: set[int] = set()
    summaries: list[ProcessSummary] = []
    for row in rows:
        if row.pid in seen:
            continue
        seen.add(row.pid)
        summaries.append(
            ProcessSummary(
                pid=row.pid,
                ppid=row.ppid,
                name=row.process_name,
                username="demo",
                exe=row.exe,
                status="demo_snapshot",
            )
        )
    return summaries
