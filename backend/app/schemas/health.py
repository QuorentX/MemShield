"""Health check response schema."""

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    """GET /api/health"""

    status: str = Field(description="Service status, e.g. 'ok'")
    app: str
    version: str
    platform_supported: bool
    platform: str
    message: str
