"""Evidence listing endpoints."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.evidence import EvidenceRecord
from app.schemas.detection import EvidenceOut

router = APIRouter()


def _to_out(row: EvidenceRecord) -> EvidenceOut:
    try:
        indicators = json.loads(row.indicators_json or "[]")
    except json.JSONDecodeError:
        indicators = []
    return EvidenceOut(
        id=row.id,
        evidence_id=row.evidence_id,
        acquisition_time=row.acquisition_time,
        collector_version=row.collector_version,
        source=row.source,
        analysis_status=row.analysis_status,
        sha256=row.sha256,
        file_path=row.file_path,
        pid=row.pid,
        process_name=row.process_name,
        risk_score=row.risk_score,
        severity=row.severity,
        indicators=indicators,
    )


@router.get("/evidence", response_model=list[EvidenceOut])
def list_evidence(
    pid: int | None = Query(default=None, ge=0),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> list[EvidenceOut]:
    query = db.query(EvidenceRecord)
    if pid is not None:
        query = query.filter(EvidenceRecord.pid == pid)
    rows = query.order_by(EvidenceRecord.id.desc()).offset(offset).limit(limit).all()
    return [_to_out(r) for r in rows]


@router.get("/evidence/{evidence_db_id}", response_model=EvidenceOut)
def get_evidence(
    evidence_db_id: int = Path(..., ge=1),
    db: Session = Depends(get_db),
) -> EvidenceOut:
    row = db.get(EvidenceRecord, evidence_db_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return _to_out(row)
