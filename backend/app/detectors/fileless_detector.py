"""
Fileless-execution indicator detector (defensive).

Classifies runtime signals as indicators of suspicion — not malware proof.
"""

from __future__ import annotations

import os
from pathlib import PurePosixPath

from app.detectors.indicators import TriggeredIndicator
from app.schemas.memory import ProcessMemoryResponse
from app.schemas.process import ProcessDetail

# Paths commonly used for transient / memory-adjacent execution staging.
_UNEXPECTED_PREFIXES = (
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "/run/user/",
)


class FilelessDetector:
    """Detect fileless-style indicators from process + memory-map metadata."""

    def analyze(
        self,
        process: ProcessDetail,
        memory: ProcessMemoryResponse | None = None,
        fd_targets: list[str] | None = None,
    ) -> list[TriggeredIndicator]:
        found: dict[str, TriggeredIndicator] = {}

        def add(indicator: TriggeredIndicator) -> None:
            # Keep first occurrence; details may already include counts.
            found.setdefault(indicator.code, indicator)

        exe = process.exe or ""
        exe_lower = exe.lower()

        if "(deleted)" in exe_lower:
            add(
                TriggeredIndicator.from_code(
                    "DELETED_EXECUTABLE",
                    "Process executable path reports (deleted).",
                    {"exe": exe},
                )
            )

        if self._is_unexpected_path(exe, process):
            add(
                TriggeredIndicator.from_code(
                    "UNEXPECTED_EXECUTABLE_PATH",
                    "Executable path is missing or located in a transient/unusual location.",
                    {"exe": exe or None},
                )
            )

        if memory is not None:
            anon_exec = [r for r in memory.regions if r.flag_anonymous_executable]
            rwx = [r for r in memory.regions if r.flag_writable_executable]
            memfd = [r for r in memory.regions if r.flag_memfd and r.executable]
            deleted_maps = [
                r for r in memory.regions if r.flag_deleted and r.executable
            ]
            no_backing = [
                r
                for r in memory.regions
                if r.executable
                and (
                    r.is_anonymous
                    or r.flag_memfd
                    or (r.pathname is None and not r.is_special)
                )
            ]

            if anon_exec:
                add(
                    TriggeredIndicator.from_code(
                        "ANONYMOUS_EXECUTABLE_MEMORY",
                        f"Found {len(anon_exec)} anonymous executable mapping(s).",
                        {
                            "count": len(anon_exec),
                            "examples": [
                                {
                                    "start": r.start_address,
                                    "end": r.end_address,
                                    "perms": r.permissions,
                                }
                                for r in anon_exec[:5]
                            ],
                        },
                    )
                )
                add(
                    TriggeredIndicator.from_code(
                        "EXECUTABLE_WITHOUT_NORMAL_BACKING",
                        "Executable mapping(s) lack a normal filesystem backing file.",
                        {"count": len(no_backing) or len(anon_exec)},
                    )
                )

            if rwx:
                add(
                    TriggeredIndicator.from_code(
                        "RWX_MEMORY",
                        f"Found {len(rwx)} RWX memory region(s).",
                        {
                            "count": len(rwx),
                            "examples": [
                                {
                                    "start": r.start_address,
                                    "end": r.end_address,
                                    "pathname": r.pathname,
                                }
                                for r in rwx[:5]
                            ],
                        },
                    )
                )

            if memfd:
                add(
                    TriggeredIndicator.from_code(
                        "MEMFD_EXECUTABLE",
                        f"Found {len(memfd)} memfd-backed executable mapping(s).",
                        {
                            "count": len(memfd),
                            "paths": [r.pathname for r in memfd[:5]],
                        },
                    )
                )

            if deleted_maps:
                add(
                    TriggeredIndicator.from_code(
                        "DELETED_EXECUTABLE",
                        f"Found {len(deleted_maps)} deleted executable mapping(s).",
                        {
                            "count": len(deleted_maps),
                            "paths": [r.pathname for r in deleted_maps[:5]],
                        },
                    )
                )

            # memfd without requiring executable flag still suspicious if present in maps
            memfd_any = [r for r in memory.regions if r.flag_memfd]
            if memfd_any and not memfd:
                add(
                    TriggeredIndicator.from_code(
                        "MEMFD_EXECUTABLE",
                        "memfd-backed mapping(s) present (review execute permissions).",
                        {
                            "count": len(memfd_any),
                            "paths": [r.pathname for r in memfd_any[:5]],
                        },
                    )
                )

        for target in fd_targets or []:
            t = target.lower()
            if "/memfd:" in t or t.startswith("memfd:"):
                add(
                    TriggeredIndicator.from_code(
                        "MEMFD_EXECUTABLE",
                        "File descriptor resolves to a memfd object.",
                        {"fd_target": target},
                    )
                )
            if "(deleted)" in t and ("/memfd:" in t or self._looks_like_binary_path(target)):
                add(
                    TriggeredIndicator.from_code(
                        "DELETED_EXECUTABLE",
                        "File descriptor points to a deleted executable-like path.",
                        {"fd_target": target},
                    )
                )

        return list(found.values())

    @staticmethod
    def _looks_like_binary_path(path: str) -> bool:
        cleaned = path.replace(" (deleted)", "").strip()
        name = PurePosixPath(cleaned).name
        return bool(name) and ("." not in name or name.endswith((".so", ".bin", ".elf")))

    @staticmethod
    def _is_unexpected_path(exe: str, process: ProcessDetail) -> bool:
        if process.name.startswith("[") and process.name.endswith("]"):
            return False  # kernel thread style; usually filtered already
        if not exe:
            # Userspace process without a readable exe is noteworthy only when
            # the collector was allowed to read metadata (not a permission miss).
            return not process.access_restricted
        if "/memfd:" in exe or exe.startswith("memfd:"):
            return True
        if "(deleted)" in exe:
            return True
        normalized = exe if exe.startswith("/") else exe
        for prefix in _UNEXPECTED_PREFIXES:
            if normalized.startswith(prefix):
                return True
        # Relative / bare names without directory are unusual for Linux exe()
        if os.name != "nt" and "/" not in normalized and "\\" not in normalized:
            return True
        return False
