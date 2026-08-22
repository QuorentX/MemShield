"""
Memory mapping collector — parses Linux /proc/<pid>/maps.

This module reads mapping metadata only. It does NOT dump process memory
contents. Explicit forensic memory acquisition belongs in a later phase
with privilege checks and chain-of-custody handling.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

from app.schemas.memory import MemoryMapRegion, ProcessMemoryResponse
from app.utils.platform import get_platform_name

logger = logging.getLogger(__name__)

# /proc/<pid>/maps line format (Linux):
# address           perms offset  dev   inode       pathname
# 08048000-08056000 r-xp 00000000 03:0c 64593      /usr/sbin/sshd
_MAPS_LINE_RE = re.compile(
    r"^([0-9a-fA-F]+)-([0-9a-fA-F]+)\s+"
    r"([r-][w-][x-][sp])\s+"
    r"([0-9a-fA-F]+)\s+"
    r"([0-9a-fA-F]+:[0-9a-fA-F]+)\s+"
    r"(\d+)\s*"
    r"(.*)$"
)

_SPECIAL_PATH_PREFIXES = ("[",)


def parse_maps_line(line: str) -> MemoryMapRegion | None:
    """
    Parse a single /proc/<pid>/maps line into a MemoryMapRegion.

    Returns None for blank or unparseable lines.
    """
    raw = line.strip("\n")
    if not raw.strip():
        return None

    match = _MAPS_LINE_RE.match(raw)
    if not match:
        logger.debug("Unparseable maps line: %r", raw[:120])
        return None

    start_hex, end_hex, perms, offset, device, inode_s, pathname_raw = match.groups()
    start = int(start_hex, 16)
    end = int(end_hex, 16)
    inode = int(inode_s)
    pathname = pathname_raw.strip() or None

    readable = perms[0] == "r"
    writable = perms[1] == "w"
    executable = perms[2] == "x"
    private = perms[3] == "p"

    is_special = bool(pathname and pathname.startswith(_SPECIAL_PATH_PREFIXES))
    # Anonymous: no pathname, or explicit anonymous markers. Special regions
    # like [heap]/[stack] are tracked separately via is_special.
    is_anonymous = pathname is None or pathname in ("", "[anon]", "[anonymous]")

    lower_path = (pathname or "").lower()
    flag_memfd = bool(pathname and ("/memfd:" in pathname or pathname.startswith("memfd:")))
    flag_deleted = bool(pathname and "(deleted)" in pathname)
    # Anonymous + executable, excluding vdso/vsyscall style special regions
    # which are normal on Linux.
    flag_anonymous_executable = executable and (
        is_anonymous or (pathname is not None and pathname.startswith("[anon"))
    )
    if is_special and pathname in ("[vdso]", "[vsyscall]", "[vvar]"):
        flag_anonymous_executable = False

    flag_writable_executable = readable and writable and executable

    return MemoryMapRegion(
        start_address=start_hex.lower(),
        end_address=end_hex.lower(),
        start=start,
        end=end,
        size=end - start,
        permissions=perms,
        readable=readable,
        writable=writable,
        executable=executable,
        private=private,
        offset=offset.lower(),
        device=device.lower(),
        inode=inode,
        pathname=pathname,
        is_anonymous=is_anonymous and not is_special,
        is_special=is_special,
        flag_anonymous_executable=flag_anonymous_executable,
        flag_writable_executable=flag_writable_executable,
        flag_memfd=flag_memfd,
        flag_deleted=flag_deleted,
    )


class MemoryMapCollector:
    """Read and summarize /proc/<pid>/maps for a target process."""

    def __init__(self, proc_root: str | Path = "/proc") -> None:
        self.proc_root = Path(proc_root)
        # Remember whether the caller requested the real Linux /proc root.
        self._uses_system_proc = str(proc_root).replace("\\", "/") in ("/proc", "proc")

    def get_maps_path(self, pid: int) -> Path:
        if pid < 0:
            raise ValueError("PID must be a non-negative integer")
        return self.proc_root / str(pid) / "maps"

    def collect(self, pid: int) -> ProcessMemoryResponse:
        """
        Collect memory mapping metadata for pid.

        Raises:
            FileNotFoundError: process or maps file missing
            PermissionError: insufficient privileges to read maps
            RuntimeError: called on a non-Linux host without a custom proc_root
        """
        if get_platform_name() != "linux" and self._uses_system_proc:
            raise RuntimeError(
                "Memory map collection requires Linux /proc. "
                "On this platform, provide a test proc_root or run on Linux."
            )

        maps_path = self.get_maps_path(pid)
        if not maps_path.exists():
            raise FileNotFoundError(f"No maps file for PID {pid}: {maps_path}")

        try:
            text = maps_path.read_text(encoding="utf-8", errors="replace")
        except PermissionError as exc:
            raise PermissionError(
                f"Insufficient permissions to read {maps_path}. "
                "Reading another user's process maps may require elevated privileges."
            ) from exc

        regions: list[MemoryMapRegion] = []
        for line in text.splitlines():
            region = parse_maps_line(line)
            if region is not None:
                regions.append(region)

        return ProcessMemoryResponse(
            pid=pid,
            region_count=len(regions),
            executable_count=sum(1 for r in regions if r.executable),
            anonymous_count=sum(1 for r in regions if r.is_anonymous),
            anonymous_executable_count=sum(
                1 for r in regions if r.flag_anonymous_executable
            ),
            writable_executable_count=sum(
                1 for r in regions if r.flag_writable_executable
            ),
            regions=regions,
            source=str(maps_path),
        )
