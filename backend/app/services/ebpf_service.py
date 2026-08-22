"""eBPF status and event buffer service."""

from __future__ import annotations

from app.ebpf.loader import EbpfLoader, BufferedEbpfEvent
from app.schemas.ebpf import EbpfEventOut, EbpfEventsOut, EbpfProbeOut, EbpfStatusOut


class EbpfService:
    def __init__(self, loader: EbpfLoader | None = None) -> None:
        self.loader = loader or EbpfLoader()

    def status(self) -> EbpfStatusOut:
        probe = self.loader.refresh_probe()
        if self.loader.attached:
            mode = "attached"
        elif probe.bcc_available and probe.bpf_fs_mounted:
            mode = "available"
        else:
            mode = "fallback"

        return EbpfStatusOut(
            mode=mode,
            attached=self.loader.attached,
            probe=EbpfProbeOut(
                linux=probe.linux,
                bpf_fs_mounted=probe.bpf_fs_mounted,
                bcc_available=probe.bcc_available,
                privileged=probe.privileged,
                kernel_release=probe.kernel_release,
                can_attach=probe.can_attach,
                message=probe.message,
            ),
            events_buffered=len(self.loader.get_events(limit=10_000)),
        )

    def attach(self) -> EbpfStatusOut:
        self.loader.attach()
        return self.status()

    def detach(self) -> EbpfStatusOut:
        self.loader.detach()
        return self.status()

    def events(self, *, limit: int = 50) -> EbpfEventsOut:
        rows: list[BufferedEbpfEvent] = self.loader.get_events(limit=limit)
        return EbpfEventsOut(
            total=len(rows),
            events=[
                EbpfEventOut(
                    timestamp=row.timestamp,
                    pid=row.pid,
                    comm=row.comm,
                    filename=row.filename,
                )
                for row in rows
            ],
            disclaimer="Exec metadata from sched_process_exec tracepoint only.",
        )
