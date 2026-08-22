"""Memory mapping schemas derived from /proc/<pid>/maps."""

from pydantic import BaseModel, Field


class MemoryMapRegion(BaseModel):
    """One memory mapping line from /proc/<pid>/maps."""

    start_address: str = Field(description="Hex start address, e.g. '00400000'")
    end_address: str = Field(description="Hex end address")
    start: int = Field(description="Start address as integer")
    end: int = Field(description="End address as integer")
    size: int = Field(description="Region size in bytes")
    permissions: str = Field(description="e.g. 'r-xp' or 'rw-p'")
    readable: bool
    writable: bool
    executable: bool
    private: bool = Field(description="True if private mapping (p), False if shared (s)")
    offset: str
    device: str
    inode: int
    pathname: str | None = Field(
        default=None,
        description="Backing path, '[anon]', '/memfd:...', or None for anonymous",
    )
    is_anonymous: bool
    is_special: bool = Field(
        default=False,
        description="True for pseudo paths like [heap], [stack], [vdso], etc.",
    )
    # Phase-1 lightweight flags only (full detection engine is Phase 2)
    flag_anonymous_executable: bool = False
    flag_writable_executable: bool = False
    flag_memfd: bool = False
    flag_deleted: bool = False


class ProcessMemoryResponse(BaseModel):
    """GET /api/processes/{pid}/memory"""

    pid: int
    region_count: int
    executable_count: int
    anonymous_count: int
    anonymous_executable_count: int
    writable_executable_count: int
    regions: list[MemoryMapRegion]
    source: str = Field(
        default="/proc/<pid>/maps",
        description="Data source used for this response",
    )
    note: str = (
        "These flags are indicators of suspicion for later analysis, "
        "not proof of malware. Memory content is not dumped by default."
    )
