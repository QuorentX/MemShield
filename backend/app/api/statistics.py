"""Dashboard statistics endpoint."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.events import StatisticsResponse
from app.services.statistics_service import StatisticsService

router = APIRouter()
_stats = StatisticsService()


@router.get("/statistics", response_model=StatisticsResponse)
def get_statistics(db: Session = Depends(get_db)) -> StatisticsResponse:
    """Aggregate process/detection/event statistics for the overview dashboard."""
    return _stats.collect(db)
