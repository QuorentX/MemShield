"""Optional eBPF telemetry endpoints (Phase 6)."""

from __future__ import annotations

import logging

from fastapi import APIRouter, HTTPException, Query

from app.schemas.ebpf import EbpfEventsOut, EbpfStatusOut
from app.services.ebpf_service import EbpfService

logger = logging.getLogger(__name__)
router = APIRouter()
_ebpf_service = EbpfService()


@router.get("/ebpf/status", response_model=EbpfStatusOut)
def ebpf_status() -> EbpfStatusOut:
    """Return eBPF availability and attach state (graceful /proc fallback otherwise)."""
    return _ebpf_service.status()


@router.get("/ebpf/events", response_model=EbpfEventsOut)
def ebpf_events(
    limit: int = Query(default=50, ge=1, le=500),
) -> EbpfEventsOut:
    """Return buffered exec events when the eBPF monitor is attached."""
    if not _ebpf_service.loader.attached:
        raise HTTPException(
            status_code=409,
            detail="eBPF monitor is not attached. POST /api/ebpf/attach first.",
        )
    return _ebpf_service.events(limit=limit)


@router.post("/ebpf/attach", response_model=EbpfStatusOut)
def ebpf_attach() -> EbpfStatusOut:
    """Attach defensive sched_process_exec telemetry (Linux + BCC + privileges)."""
    try:
        return _ebpf_service.attach()
    except RuntimeError as exc:
        logger.info("eBPF attach refused: %s", exc)
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/ebpf/detach", response_model=EbpfStatusOut)
def ebpf_detach() -> EbpfStatusOut:
    """Detach eBPF monitor."""
    return _ebpf_service.detach()
