"""Detection listing and detail endpoints."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.detection import Detection
from app.schemas.detection import DetectionOut

router = APIRouter()


def _to_out(row: Detection) -> DetectionOut:
    indicators: list[str] = []
    details = None
    try:
        indicators = json.loads(row.indicators_json or "[]")
    except json.JSONDecodeError:
        indicators = []
    if row.details_json:
        try:
            details = json.loads(row.details_json)
        except json.JSONDecodeError:
            details = None
    return DetectionOut(
        id=row.id,
        created_at=row.created_at,
        pid=row.pid,
        ppid=row.ppid,
        process_name=row.process_name,
        exe=row.exe,
        cmdline=row.cmdline,
        detection_type=row.detection_type,
        severity=row.severity,
        risk_score=row.risk_score,
        antiforensics_score=row.antiforensics_score,
        antiforensics_band=row.antiforensics_band,
        indicators=indicators,
        explanation=row.explanation,
        status=row.status,
        evidence_id=row.evidence_id,
        details=details,
    )


@router.get("/detections", response_model=list[DetectionOut])
def list_detections(
    severity: str | None = Query(default=None),
    pid: int | None = Query(default=None, ge=0),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> list[DetectionOut]:
    """List stored detections (newest first)."""
    query = db.query(Detection)
    if severity:
        query = query.filter(Detection.severity == severity.upper())
    if pid is not None:
        query = query.filter(Detection.pid == pid)
    rows = (
        query.order_by(Detection.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return [_to_out(r) for r in rows]


@router.get("/detections/{detection_id}", response_model=DetectionOut)
def get_detection(
    detection_id: int = Path(..., ge=1),
    db: Session = Depends(get_db),
) -> DetectionOut:
    row = db.get(Detection, detection_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Detection not found")
    return _to_out(row)
