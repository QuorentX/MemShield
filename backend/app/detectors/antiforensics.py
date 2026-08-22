"""
Anti-forensics indicator detector (defensive).

Detects forensic inconsistencies and memory-only execution signals.
Does NOT infer attacker intent.
"""

from __future__ import annotations

from pathlib import Path, PurePosixPath

from app.detectors.indicators import TriggeredIndicator
from app.detectors.severity import antiforensics_band
from app.schemas.memory import ProcessMemoryResponse
from app.schemas.process import ProcessDetail


class AntiForensicsDetector:
    """Surface anti-forensic *indicators* from runtime inconsistencies."""

    def analyze(
        self,
        process: ProcessDetail,
        memory: ProcessMemoryResponse | None = None,
        fileless_codes: set[str] | None = None,
    ) -> tuple[list[TriggeredIndicator], int, str]:
        """
        Returns (indicators, anti_forensics_score 0-100, band).

        Score is a simple bounded sum of AF-category weights (no overlap groups
        beyond unique codes). Final band uses the project AF scale.
        """
        fileless_codes = fileless_codes or set()
        found: dict[str, TriggeredIndicator] = {}

        def add(indicator: TriggeredIndicator) -> None:
            found.setdefault(indicator.code, indicator)

        exe = process.exe or ""

        if "(deleted)" in exe.lower() or "DELETED_EXECUTABLE" in fileless_codes:
            add(
                TriggeredIndicator.from_code(
                    "DELETED_EXECUTABLE_RUNNING",
                    "Running process is associated with a deleted executable indicator.",
                    {"exe": exe or None},
                )
            )

        memory_only = (
            "ANONYMOUS_EXECUTABLE_MEMORY" in fileless_codes
            or "MEMFD_EXECUTABLE" in fileless_codes
            or "EXECUTABLE_WITHOUT_NORMAL_BACKING" in fileless_codes
        )
        if memory_only:
            add(
                TriggeredIndicator.from_code(
                    "MEMORY_ONLY_EXECUTABLE",
                    "Memory-only executable indicators present (anti-forensic residual signal).",
                    {"related_fileless": sorted(fileless_codes)},
                )
            )

        if self._metadata_fs_inconsistency(process):
            add(
                TriggeredIndicator.from_code(
                    "EXE_METADATA_FS_INCONSISTENCY",
                    "Executable metadata does not match filesystem state.",
                    {"exe": exe or None, "name": process.name},
                )
            )

        if self._suspicious_relationship(process, fileless_codes):
            add(
                TriggeredIndicator.from_code(
                    "SUSPICIOUS_PROCESS_RELATIONSHIP",
                    "Unusual process relationship or name/exe mismatch.",
                    {
                        "ppid": process.ppid,
                        "parent_name": process.parent_name,
                        "name": process.name,
                        "exe": exe or None,
                    },
                )
            )

        # Extra AF signal from maps: executable deleted mappings
        if memory is not None:
            deleted_exec = [r for r in memory.regions if r.flag_deleted and r.executable]
            if deleted_exec:
                add(
                    TriggeredIndicator.from_code(
                        "DELETED_EXECUTABLE_RUNNING",
                        "Executable memory mappings reference deleted paths.",
                        {"count": len(deleted_exec)},
                    )
                )

        indicators = list(found.values())
        raw = sum(i.weight for i in indicators)
        score = max(0, min(100, raw))
        return indicators, score, antiforensics_band(score)

    @staticmethod
    def _metadata_fs_inconsistency(process: ProcessDetail) -> bool:
        exe = process.exe
        if not exe:
            return False
        if "(deleted)" in exe:
            return True
        # Only check real filesystem paths on Linux absolute paths.
        if not exe.startswith("/"):
            return False
        from app.utils.platform import get_platform_name

        # Synthetic academic fixtures use Linux-style paths on any host;
        # existence checks are only meaningful on a real Linux system.
        if get_platform_name() != "linux":
            return False
        clean = exe.replace(" (deleted)", "").strip()
        try:
            path = Path(clean)
            if path.exists():
                return False
            return True
        except OSError:
            return False

    @staticmethod
    def _suspicious_relationship(process: ProcessDetail, fileless_codes: set[str]) -> bool:
        exe = process.exe or ""
        name = process.name or ""
        if exe and not name.startswith("["):
            base = PurePosixPath(exe.replace(" (deleted)", "").strip()).name
            # Ignore loader wrappers like busybox-style only lightly
            if base and name not in (base, f"{base}:") and not base.startswith(name):
                # name often truncates; allow prefix match
                if not base.startswith(name) and not name.startswith(base.split(".")[0]):
                    if fileless_codes:
                        return True
        # Deleted / memfd child under a normal shell-like parent is noteworthy
        parent = (process.parent_name or "").lower()
        if fileless_codes.intersection(
            {"DELETED_EXECUTABLE", "MEMFD_EXECUTABLE", "ANONYMOUS_EXECUTABLE_MEMORY"}
        ) and parent in {"bash", "sh", "zsh", "fish", "python", "python3"}:
            return True
        return False
