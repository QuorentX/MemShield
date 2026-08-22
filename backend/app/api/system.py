"""System information endpoint."""

from fastapi import APIRouter

from app.schemas.system import SystemInfoResponse
from app.services import MonitoringService

router = APIRouter()
_service = MonitoringService()


@router.get("/system", response_model=SystemInfoResponse)
def get_system_info() -> SystemInfoResponse:
    """Return host and OS information for the investigator dashboard."""
    return _service.get_system_info()
