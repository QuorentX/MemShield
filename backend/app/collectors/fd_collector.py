"""
Lightweight file-descriptor observer.

Reads /proc/<pid>/fd symlink targets only — no open/read of target content.
"""

from __future__ import annotations

import logging
from pathlib import Path

from app.utils.platform import get_platform_name

logger = logging.getLogger(__name__)


class FileDescriptorCollector:
    """Collect FD symlink targets for defensive indicator checks."""

    def __init__(self, proc_root: str | Path = "/proc") -> None:
        self.proc_root = Path(proc_root)
        self._uses_system_proc = str(proc_root).replace("\\", "/") in ("/proc", "proc")

    def list_targets(self, pid: int, limit: int = 256) -> list[str]:
        """
        Return symlink targets under /proc/<pid>/fd.

        Returns an empty list when unavailable (permissions / non-Linux).
        """
        if pid < 0:
            raise ValueError("PID must be a non-negative integer")

        if get_platform_name() != "linux" and self._uses_system_proc:
            return []

        fd_dir = self.proc_root / str(pid) / "fd"
        if not fd_dir.is_dir():
            return []

        targets: list[str] = []
        try:
            entries = sorted(fd_dir.iterdir(), key=lambda p: p.name)
        except (PermissionError, FileNotFoundError, OSError) as exc:
            logger.debug("Cannot list fds for pid=%s: %s", pid, exc)
            return []

        for entry in entries:
            if len(targets) >= limit:
                break
            try:
                # readlink does not follow / open the target
                target = os_readlink(entry)
                targets.append(target)
            except OSError:
                continue
        return targets


def os_readlink(path: Path) -> str:
    """Wrapper to keep Path.readlink compatible across platforms."""
    return os_readlink_impl(path)


def os_readlink_impl(path: Path) -> str:
    return str(path.readlink())
