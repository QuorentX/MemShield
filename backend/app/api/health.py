"""Health endpoint."""

from fastapi import APIRouter

from app import __version__
from app.config import get_settings
from app.schemas.health import HealthResponse
from app.utils.platform import check_platform_support

router = APIRouter()


@router.get("/health", response_model=HealthResponse)
def health_check() -> HealthResponse:
    """Return service liveness and platform support status."""
    settings = get_settings()
    status = check_platform_support(settings.supported_platforms)
    return HealthResponse(
        status="ok",
        app=settings.app_name,
        version=__version__,
        platform_supported=status.supported,
        platform=status.platform,
        message=status.message,
    )
