"""Optional BCC-based exec telemetry loader (defensive only)."""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone

from app.ebpf.probe import EbpfProbeResult, probe_ebpf_environment

logger = logging.getLogger(__name__)

# Defensive tracepoint: process exec metadata only (no memory dumps, no injection).
_BPF_TEXT = r"""
#include <uapi/linux/ptrace.h>

struct exec_event_t {
    u32 pid;
    char comm[16];
    char filename[96];
};

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(sched, sched_process_exec)
{
    struct exec_event_t data = {};
    data.pid = args->pid;
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    bpf_probe_read_user_str(&data.filename, sizeof(data.filename), (void *)args->filename);
    events.perf_buffer_output(args, &data, sizeof(data));
    return 0;
}
"""


@dataclass(frozen=True)
class BufferedEbpfEvent:
    timestamp: datetime
    pid: int
    comm: str
    filename: str | None


class EbpfLoader:
    """Attach/detach sched_process_exec telemetry when BCC + privileges allow."""

    def __init__(self) -> None:
        self._probe = probe_ebpf_environment()
        self._attached = False
        self._bpf = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._events: deque[BufferedEbpfEvent] = deque(maxlen=500)
        self._last_error: str | None = None

    @property
    def probe(self) -> EbpfProbeResult:
        return self._probe

    @property
    def attached(self) -> bool:
        return self._attached

    @property
    def last_error(self) -> str | None:
        return self._last_error

    def refresh_probe(self) -> EbpfProbeResult:
        self._probe = probe_ebpf_environment()
        return self._probe

    def attach(self) -> None:
        if self._attached:
            return

        self._probe = self.refresh_probe()
        if not self._probe.can_attach:
            raise RuntimeError(self._probe.message)

        try:
            from bcc import BPF
        except ImportError as exc:
            raise RuntimeError("Python BCC is not installed") from exc

        try:
            bpf = BPF(text=_BPF_TEXT)
        except Exception as exc:  # noqa: BLE001 — surface BCC loader errors to API
            self._last_error = str(exc)
            raise RuntimeError(f"Failed to compile/load eBPF program: {exc}") from exc

        def _handle(_cpu: int, data: bytes, _size: int) -> None:
            event = bpf["events"].event(data)
            filename = event.filename.decode("utf-8", errors="replace").rstrip("\x00")
            comm = event.comm.decode("utf-8", errors="replace").rstrip("\x00")
            self._events.append(
                BufferedEbpfEvent(
                    timestamp=datetime.now(timezone.utc),
                    pid=int(event.pid),
                    comm=comm,
                    filename=filename or None,
                )
            )

        bpf["events"].open_perf_buffer(_handle, page_cnt=8)
        self._bpf = bpf
        self._attached = True
        self._stop.clear()
        self._thread = threading.Thread(target=self._poll_loop, name="memshield-ebpf", daemon=True)
        self._thread.start()
        logger.info("eBPF sched_process_exec monitor attached")

    def detach(self) -> None:
        if not self._attached:
            return
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self._thread = None
        self._bpf = None
        self._attached = False
        logger.info("eBPF monitor detached")

    def get_events(self, *, limit: int = 50) -> list[BufferedEbpfEvent]:
        items = list(self._events)
        if limit < len(items):
            return items[-limit:]
        return items

    def _poll_loop(self) -> None:
        while not self._stop.is_set() and self._bpf is not None:
            try:
                self._bpf.perf_buffer_poll(timeout=200)
            except Exception as exc:  # noqa: BLE001
                self._last_error = str(exc)
                logger.warning("eBPF perf buffer poll error: %s", exc)
                time.sleep(0.5)
