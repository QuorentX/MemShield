"""
Process collector — defensive runtime process enumeration via psutil.

On Linux, psutil reads /proc. This module does not execute commands,
modify processes, or dump memory.
"""

from __future__ import annotations

import logging
from typing import Any

import psutil

from app.config import get_settings
from app.schemas.process import ProcessDetail, ProcessSummary

logger = logging.getLogger(__name__)

# Attributes requested in a single psutil call for list views.
# `uids` exists only on POSIX; including it on Windows raises ValueError.
_SUMMARY_ATTRS_BASE = [
    "pid",
    "ppid",
    "name",
    "username",
    "exe",
    "status",
    "create_time",
    "cpu_percent",
    "memory_percent",
    "memory_info",
]


def _summary_attrs() -> list[str]:
    attrs = list(_SUMMARY_ATTRS_BASE)
    if hasattr(psutil.Process, "uids"):
        attrs.append("uids")
    return attrs


class ProcessCollector:
    """Collect process metadata for monitoring and later detection phases."""

    def list_processes(self) -> list[ProcessSummary]:
        """Return a bounded list of running processes."""
        settings = get_settings()
        results: list[ProcessSummary] = []

        for proc in psutil.process_iter(attrs=_summary_attrs(), ad_value=None):
            try:
                info = proc.info
                summary = self._to_summary(info)
                if summary is None:
                    continue
                # Optionally skip kernel threads (no exe / empty cmdline heuristics
                # are applied lightly; Phase 1 keeps most user-visible processes).
                if not settings.include_kernel_threads and self._looks_like_kernel_thread(
                    summary
                ):
                    continue
                results.append(summary)
                if len(results) >= settings.max_processes_returned:
                    break
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, ValueError):
                continue

        results.sort(key=lambda p: p.pid)
        return results

    def get_process(self, pid: int) -> ProcessDetail | None:
        """
        Return detailed information for a single PID.

        Returns None if the process does not exist.
        Raises PermissionError-like handling via access_restricted notes when
        some fields cannot be read without elevated privileges.
        """
        if pid < 0:
            raise ValueError("PID must be a non-negative integer")

        try:
            proc = psutil.Process(pid)
        except psutil.NoSuchProcess:
            return None

        notes: list[str] = []
        access_restricted = False

        def _safe(attr: str, default: Any = None) -> Any:
            nonlocal access_restricted
            try:
                return getattr(proc, attr)()
            except psutil.AccessDenied:
                access_restricted = True
                notes.append(f"Access denied reading '{attr}' (elevated privileges may be required).")
                return default
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                return default
            except Exception as exc:  # noqa: BLE001 — surface unexpected read errors as notes
                notes.append(f"Failed reading '{attr}': {exc}")
                return default

        name = _safe("name", f"pid-{pid}") or f"pid-{pid}"
        ppid = _safe("ppid")
        username = _safe("username")
        status = _safe("status")
        create_time = _safe("create_time")
        cpu_percent = _safe("cpu_percent")
        memory_percent = _safe("memory_percent")
        num_threads = _safe("num_threads")
        cwd = _safe("cwd")

        uid: int | None = None
        try:
            uids = proc.uids()
            uid = int(uids.real)
        except (psutil.AccessDenied, psutil.NoSuchProcess, AttributeError, OSError):
            # uids() is Unix-only; on Windows this is expected to fail.
            if psutil.WINDOWS:
                notes.append("UID is not available on this platform.")
            else:
                access_restricted = True
                notes.append("Access denied reading UIDs.")

        exe: str | None = None
        try:
            exe = proc.exe()
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            access_restricted = True
            notes.append("Executable path unavailable (permissions or process state).")

        cmdline_list: list[str] = []
        try:
            cmdline_list = list(proc.cmdline() or [])
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            access_restricted = True
            notes.append("Command line unavailable due to permissions.")

        memory_rss: int | None = None
        try:
            memory_rss = int(proc.memory_info().rss)
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            access_restricted = True

        parent_name: str | None = None
        if ppid is not None:
            try:
                parent_name = psutil.Process(ppid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                parent_name = None

        children: list[int] = []
        try:
            children = [c.pid for c in proc.children(recursive=False)]
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            notes.append("Child process list incomplete due to permissions.")

        return ProcessDetail(
            pid=pid,
            ppid=ppid,
            name=name,
            username=username,
            uid=uid,
            exe=exe,
            status=status,
            cpu_percent=float(cpu_percent) if cpu_percent is not None else None,
            memory_percent=float(memory_percent) if memory_percent is not None else None,
            memory_rss=memory_rss,
            create_time=float(create_time) if create_time is not None else None,
            cmdline=" ".join(cmdline_list) if cmdline_list else None,
            cmdline_list=cmdline_list,
            parent_name=parent_name,
            children=children,
            num_threads=num_threads,
            cwd=cwd,
            access_restricted=access_restricted,
            notes=notes,
        )

    @staticmethod
    def _to_summary(info: dict[str, Any]) -> ProcessSummary | None:
        pid = info.get("pid")
        if pid is None:
            return None

        uid: int | None = None
        uids = info.get("uids")
        if uids is not None:
            try:
                uid = int(uids.real)
            except (AttributeError, TypeError, ValueError):
                uid = None

        memory_rss: int | None = None
        memory_info = info.get("memory_info")
        if memory_info is not None:
            try:
                memory_rss = int(memory_info.rss)
            except (AttributeError, TypeError, ValueError):
                memory_rss = None

        cpu = info.get("cpu_percent")
        mem = info.get("memory_percent")

        return ProcessSummary(
            pid=int(pid),
            ppid=info.get("ppid"),
            name=info.get("name") or f"pid-{pid}",
            username=info.get("username"),
            uid=uid,
            exe=info.get("exe"),
            status=info.get("status"),
            cpu_percent=float(cpu) if cpu is not None else None,
            memory_percent=float(mem) if mem is not None else None,
            memory_rss=memory_rss,
            create_time=info.get("create_time"),
        )

    @staticmethod
    def _looks_like_kernel_thread(summary: ProcessSummary) -> bool:
        """
        Heuristic: Linux kernel threads typically have no userspace executable
        and names wrapped in brackets, e.g. '[kthreadd]'.
        """
        name = summary.name or ""
        return name.startswith("[") and name.endswith("]") and not summary.exe
