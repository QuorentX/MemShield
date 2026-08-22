"""Forensic collection endpoints (Phase 5)."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Path
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.forensics import ForensicCollectRequest, ForensicCollectResponse
from app.services.forensic_service import ForensicService

logger = logging.getLogger(__name__)
router = APIRouter()
_forensic_service = ForensicService()


@router.post(
    "/forensics/collect/{pid}",
    response_model=ForensicCollectResponse,
)
def collect_forensics(
    pid: int = Path(..., ge=0),
    request: ForensicCollectRequest | None = None,
    db: Session = Depends(get_db),
) -> ForensicCollectResponse:
    """
    Collect a forensic metadata package for one process.

    Always writes evidence (maps/FD/network metadata, not memory dumps).
    Optionally stores a detection when the risk score meets the threshold.
    """
    body = request or ForensicCollectRequest()
    logger.info("Forensic collection requested pid=%s", pid)
    result = _forensic_service.collect(db, pid, body)
    if not result.evidence_id:
        raise HTTPException(status_code=404, detail="Process not found")
    return result
