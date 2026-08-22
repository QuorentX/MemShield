"""System information schemas."""

from pydantic import BaseModel, Field


class SystemInfoResponse(BaseModel):
    """GET /api/system"""

    hostname: str
    platform: str
    platform_release: str
    platform_version: str
    architecture: str
    python_version: str
    boot_time: float | None = None
    cpu_count_logical: int | None = None
    cpu_count_physical: int | None = None
    memory_total: int | None = Field(
        default=None, description="Total physical memory in bytes"
    )
    memory_available: int | None = None
    memory_percent: float | None = None
    supported_os: bool
    warning: str | None = Field(
        default=None,
        description="Present when running on an unsupported OS for full monitoring",
    )
    collector_version: str
