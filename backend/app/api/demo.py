"""One-click academic demo endpoint."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.demo import DemoRunResponse
from app.services.demo_service import DemoService

logger = logging.getLogger(__name__)
router = APIRouter()
_demo_service = DemoService()


@router.post("/demo/run", response_model=DemoRunResponse)
def run_demo(db: Session = Depends(get_db)) -> DemoRunResponse:
    """
    Populate the dashboard for presentations:

    1. Live process scan
    2. Store benign academic scenarios (TEST-001…006) as demo detections
    3. Generate an investigation report
    """
    logger.info("Academic demo run requested")
    return _demo_service.run(db)
