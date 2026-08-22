"""eBPF monitoring schemas (Phase 6)."""

from datetime import datetime

from pydantic import BaseModel, Field


class EbpfProbeOut(BaseModel):
    linux: bool
    bpf_fs_mounted: bool
    bcc_available: bool
    privileged: bool
    kernel_release: str
    can_attach: bool
    message: str


class EbpfStatusOut(BaseModel):
    mode: str = Field(
        description="attached | available | fallback",
    )
    attached: bool
    probe: EbpfProbeOut
    events_buffered: int
    program: str = "sched_process_exec"
    disclaimer: str = (
        "Optional defensive exec telemetry only. Falls back to /proc + psutil when unavailable."
    )


class EbpfEventOut(BaseModel):
    timestamp: datetime
    pid: int
    comm: str
    filename: str | None = None
    source: str = "ebpf"


class EbpfEventsOut(BaseModel):
    total: int
    events: list[EbpfEventOut]
    disclaimer: str
