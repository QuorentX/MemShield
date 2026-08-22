"""Optional eBPF integration (Phase 6)."""

from app.ebpf.loader import EbpfLoader
from app.ebpf.probe import EbpfProbeResult, probe_ebpf_environment

__all__ = ["EbpfLoader", "EbpfProbeResult", "probe_ebpf_environment"]
