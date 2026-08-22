"""Scan endpoint — defensive runtime analysis only."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.detection import ScanRequest, ScanResponse
from app.services.scan_service import ScanService

logger = logging.getLogger(__name__)
router = APIRouter()
_scan_service = ScanService()


@router.post("/scan", response_model=ScanResponse)
def run_scan(
    request: ScanRequest | None = None,
    db: Session = Depends(get_db),
) -> ScanResponse:
    """
    Scan one or more processes for fileless / anti-forensics indicators.

    Does not execute payloads, dump memory contents, or run shell commands.
    """
    body = request or ScanRequest()
    logger.info(
        "Scan requested pids=%s max=%s",
        body.pids,
        body.max_processes,
    )
    return _scan_service.scan(db, body)
