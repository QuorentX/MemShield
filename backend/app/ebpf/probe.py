"""Environment probe for optional eBPF support."""

from __future__ import annotations

import os
import platform
from dataclasses import dataclass
from pathlib import Path

from app.utils.platform import get_platform_name


@dataclass(frozen=True)
class EbpfProbeResult:
    linux: bool
    bpf_fs_mounted: bool
    bcc_available: bool
    privileged: bool
    kernel_release: str
    can_attach: bool
    message: str


def _bcc_importable() -> bool:
    try:
        import bcc  # noqa: F401

        return True
    except ImportError:
        return False


def _is_privileged() -> bool:
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return False
    try:
        return int(geteuid()) == 0
    except OSError:
        return False


def probe_ebpf_environment() -> EbpfProbeResult:
    """
    Inspect whether optional eBPF exec telemetry can run on this host.

    Does not load programs or require root by itself.
    """
    is_linux = get_platform_name() == "linux"
    kernel_release = platform.release() if is_linux else platform.system()
    bpf_fs = Path("/sys/fs/bpf").is_dir() if is_linux else False
    bcc_available = _bcc_importable() if is_linux else False
    privileged = _is_privileged() if is_linux else False

    if not is_linux:
        return EbpfProbeResult(
            linux=False,
            bpf_fs_mounted=False,
            bcc_available=False,
            privileged=False,
            kernel_release=kernel_release,
            can_attach=False,
            message="eBPF layer requires Linux. MemShield uses /proc + psutil fallback.",
        )

    if not bpf_fs:
        return EbpfProbeResult(
            linux=True,
            bpf_fs_mounted=False,
            bcc_available=bcc_available,
            privileged=privileged,
            kernel_release=kernel_release,
            can_attach=False,
            message="BPF filesystem not mounted. eBPF unavailable; using /proc fallback.",
        )

    if not bcc_available:
        return EbpfProbeResult(
            linux=True,
            bpf_fs_mounted=True,
            bcc_available=False,
            privileged=privileged,
            kernel_release=kernel_release,
            can_attach=False,
            message=(
                "Python BCC not installed (pip install bcc). "
                "MemShield continues with /proc + psutil."
            ),
        )

    if not privileged:
        return EbpfProbeResult(
            linux=True,
            bpf_fs_mounted=True,
            bcc_available=True,
            privileged=False,
            kernel_release=kernel_release,
            can_attach=False,
            message=(
                "BCC available but attach requires root/CAP_BPF. "
                "Run backend with sudo for live eBPF telemetry."
            ),
        )

    return EbpfProbeResult(
        linux=True,
        bpf_fs_mounted=True,
        bcc_available=True,
        privileged=True,
        kernel_release=kernel_release,
        can_attach=True,
        message="eBPF exec monitor can be attached on this host.",
    )
