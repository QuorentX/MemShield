"""Platform compatibility checks for MemShield."""

from __future__ import annotations

import platform
from dataclasses import dataclass


@dataclass(frozen=True)
class PlatformStatus:
    """Result of an OS compatibility check."""

    supported: bool
    platform: str
    message: str


def get_platform_name() -> str:
    """Return normalized platform name (linux, windows, darwin, ...)."""
    return platform.system().lower()


def check_platform_support(supported: tuple[str, ...] = ("linux",)) -> PlatformStatus:
    """
    Check whether the current OS is supported for full MemShield monitoring.

    MemShield targets Ubuntu 22.04+/Debian-based Linux. On other platforms the
    API can still start, but process/memory collectors that rely on /proc will
    be unavailable or simulated in tests.
    """
    name = get_platform_name()
    if name in supported:
        return PlatformStatus(
            supported=True,
            platform=name,
            message="Platform supported for runtime monitoring.",
        )

    return PlatformStatus(
        supported=False,
        platform=name,
        message=(
            f"MemShield full monitoring targets Linux (/proc). "
            f"Current platform '{name}' is unsupported for production use. "
            "The API can start for development, but process and memory "
            "collection that depends on /proc will fail safely."
        ),
    )
