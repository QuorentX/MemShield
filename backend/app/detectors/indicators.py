"""Indicator definitions used by detection and risk engines."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class IndicatorDef:
    """Static definition of one defensive indicator rule."""

    code: str
    category: str  # fileless | antiforensics | process | network
    weight: int
    default_severity: str
    overlap_group: str
    description: str


# Overlap groups: within a group only the highest weight contributes fully.
INDICATOR_CATALOG: dict[str, IndicatorDef] = {
    "ANONYMOUS_EXECUTABLE_MEMORY": IndicatorDef(
        code="ANONYMOUS_EXECUTABLE_MEMORY",
        category="fileless",
        weight=30,
        default_severity="HIGH",
        overlap_group="exec_backing",
        description="Executable memory region with no normal filesystem backing (anonymous).",
    ),
    "RWX_MEMORY": IndicatorDef(
        code="RWX_MEMORY",
        category="fileless",
        weight=30,
        default_severity="HIGH",
        overlap_group="rwx",
        description="Memory region mapped readable, writable, and executable (RWX).",
    ),
    "MEMFD_EXECUTABLE": IndicatorDef(
        code="MEMFD_EXECUTABLE",
        category="fileless",
        weight=25,
        default_severity="HIGH",
        overlap_group="memfd",
        description="Executable mapping or descriptor backed by memfd.",
    ),
    "DELETED_EXECUTABLE": IndicatorDef(
        code="DELETED_EXECUTABLE",
        category="fileless",
        weight=20,
        default_severity="HIGH",
        overlap_group="deleted",
        description="Executable path or mapping marked (deleted) while still referenced.",
    ),
    "EXECUTABLE_WITHOUT_NORMAL_BACKING": IndicatorDef(
        code="EXECUTABLE_WITHOUT_NORMAL_BACKING",
        category="fileless",
        weight=20,
        default_severity="MEDIUM",
        overlap_group="exec_backing",
        description="Executable mapping without a normal filesystem path (overlaps with anonymous).",
    ),
    "UNEXPECTED_EXECUTABLE_PATH": IndicatorDef(
        code="UNEXPECTED_EXECUTABLE_PATH",
        category="fileless",
        weight=15,
        default_severity="MEDIUM",
        overlap_group="unexpected_path",
        description="Process executable path is unusual (e.g. /tmp, /dev/shm, memfd, missing).",
    ),
    "MEMORY_ONLY_EXECUTABLE": IndicatorDef(
        code="MEMORY_ONLY_EXECUTABLE",
        category="antiforensics",
        weight=25,
        default_severity="HIGH",
        overlap_group="exec_backing",
        description="Memory-only executable indicator consistent with anti-forensic residual execution.",
    ),
    "DELETED_EXECUTABLE_RUNNING": IndicatorDef(
        code="DELETED_EXECUTABLE_RUNNING",
        category="antiforensics",
        weight=20,
        default_severity="HIGH",
        overlap_group="deleted",
        description="Running process associated with a deleted executable artifact.",
    ),
    "EXE_METADATA_FS_INCONSISTENCY": IndicatorDef(
        code="EXE_METADATA_FS_INCONSISTENCY",
        category="antiforensics",
        weight=15,
        default_severity="MEDIUM",
        overlap_group="fs_inconsistency",
        description="Process metadata and filesystem state appear inconsistent.",
    ),
    "SUSPICIOUS_PROCESS_RELATIONSHIP": IndicatorDef(
        code="SUSPICIOUS_PROCESS_RELATIONSHIP",
        category="antiforensics",
        weight=10,
        default_severity="LOW",
        overlap_group="relationship",
        description="Unusual parent/child or name/exe relationship.",
    ),
    "SUSPICIOUS_NETWORK_CONNECTION": IndicatorDef(
        code="SUSPICIOUS_NETWORK_CONNECTION",
        category="network",
        weight=15,
        default_severity="MEDIUM",
        overlap_group="network",
        description="Network activity correlated with fileless or deleted-executable indicators.",
    ),
}


@dataclass
class TriggeredIndicator:
    """One fired indicator with evidence context."""

    code: str
    category: str
    severity: str
    weight: int
    overlap_group: str
    message: str
    details: dict = field(default_factory=dict)

    @classmethod
    def from_code(cls, code: str, message: str, details: dict | None = None) -> TriggeredIndicator:
        definition = INDICATOR_CATALOG[code]
        return cls(
            code=definition.code,
            category=definition.category,
            severity=definition.default_severity,
            weight=definition.weight,
            overlap_group=definition.overlap_group,
            message=message,
            details=details or {},
        )
