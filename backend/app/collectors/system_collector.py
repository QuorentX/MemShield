"""Linux/host system information collector."""

from __future__ import annotations

import platform
import sys

import psutil

from app import __collector_version__
from app.config import get_settings
from app.schemas.system import SystemInfoResponse
from app.utils.platform import check_platform_support


class SystemCollector:
    """Collect host/OS facts for the /api/system endpoint."""

    def collect(self) -> SystemInfoResponse:
        settings = get_settings()
        status = check_platform_support(settings.supported_platforms)

        boot_time: float | None
        memory_total: int | None
        memory_available: int | None
        memory_percent: float | None
        try:
            boot_time = float(psutil.boot_time())
            vm = psutil.virtual_memory()
            memory_total = int(vm.total)
            memory_available = int(vm.available)
            memory_percent = float(vm.percent)
        except (OSError, AttributeError):
            boot_time = None
            memory_total = None
            memory_available = None
            memory_percent = None

        return SystemInfoResponse(
            hostname=platform.node() or "unknown",
            platform=status.platform,
            platform_release=platform.release(),
            platform_version=platform.version(),
            architecture=platform.machine(),
            python_version=sys.version.split()[0],
            boot_time=boot_time,
            cpu_count_logical=psutil.cpu_count(logical=True),
            cpu_count_physical=psutil.cpu_count(logical=False),
            memory_total=memory_total,
            memory_available=memory_available,
            memory_percent=memory_percent,
            supported_os=status.supported,
            warning=None if status.supported else status.message,
            collector_version=__collector_version__,
        )
