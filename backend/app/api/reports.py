"""Investigation report endpoints (Phase 5)."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Path
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.reports import InvestigationReport, ReportListResponse, ReportMetadata
from app.services.report_service import ReportService

logger = logging.getLogger(__name__)
router = APIRouter()
_report_service = ReportService()


@router.get("/reports", response_model=ReportListResponse)
def list_reports() -> ReportListResponse:
    """List server-generated investigation reports."""
    return _report_service.list_reports()


@router.post("/reports/generate", response_model=ReportMetadata)
def generate_report(db: Session = Depends(get_db)) -> ReportMetadata:
    """Generate a new investigation report from current database state."""
    logger.info("Generating investigation report")
    return _report_service.generate(db)


@router.get("/reports/{report_id}", response_model=InvestigationReport)
def get_report(
    report_id: str = Path(..., pattern=r"^RPT-[a-f0-9]{16}$"),
) -> InvestigationReport:
    """Return a stored investigation report by ID."""
    try:
        return _report_service.get_report(report_id)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Failed to load report %s", report_id)
        raise HTTPException(status_code=500, detail=str(exc)) from exc
