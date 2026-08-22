"""Process-related Pydantic schemas."""

from pydantic import BaseModel, Field


class ProcessSummary(BaseModel):
    """Compact process row for list endpoints."""

    pid: int
    ppid: int | None = None
    name: str
    username: str | None = None
    uid: int | None = None
    exe: str | None = None
    status: str | None = None
    cpu_percent: float | None = None
    memory_percent: float | None = None
    memory_rss: int | None = Field(
        default=None, description="Resident set size in bytes"
    )
    create_time: float | None = None


class ProcessDetail(ProcessSummary):
    """Full process detail including command line and relationships."""

    cmdline: str | None = None
    cmdline_list: list[str] = Field(default_factory=list)
    parent_name: str | None = None
    children: list[int] = Field(default_factory=list)
    num_threads: int | None = None
    cwd: str | None = None
    access_restricted: bool = Field(
        default=False,
        description="True when some fields could not be read due to permissions",
    )
    notes: list[str] = Field(default_factory=list)
