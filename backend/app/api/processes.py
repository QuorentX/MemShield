"""Process and memory mapping API endpoints (Phase 1)."""

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.memory import ProcessMemoryResponse
from app.schemas.network import ProcessNetworkResponse
from app.schemas.process import ProcessDetail, ProcessSummary
from app.services import MonitoringService
from app.services.process_snapshot_service import (
    get_stored_memory,
    get_stored_process,
    list_demo_process_summaries,
)

router = APIRouter()
_service = MonitoringService()


@router.get("/processes", response_model=list[ProcessSummary])
def list_processes(
    name_contains: str | None = Query(
        default=None,
        max_length=255,
        description="Optional case-insensitive substring filter on process name",
    ),
    db: Session = Depends(get_db),
) -> list[ProcessSummary]:
    """List running processes (bounded; see MEMSHIELD_MAX_PROCESSES_RETURNED)."""
    processes = _service.list_processes()
    live_pids = {p.pid for p in processes}
    demo_only = [p for p in list_demo_process_summaries(db) if p.pid not in live_pids]
    processes = processes + demo_only
    if name_contains:
        needle = name_contains.lower()
        processes = [p for p in processes if needle in (p.name or "").lower()]
    return processes


@router.get("/processes/{pid}", response_model=ProcessDetail)
def get_process(
    pid: int = Path(..., ge=0, description="Target process ID"),
    db: Session = Depends(get_db),
) -> ProcessDetail:
    """Return detailed metadata for a single process."""
    detail = _service.get_process(pid)
    if detail is not None:
        return detail

    stored = get_stored_process(db, pid)
    if stored is not None:
        return stored

    raise HTTPException(status_code=404, detail=f"Process {pid} not found")


@router.get("/processes/{pid}/memory", response_model=ProcessMemoryResponse)
def get_process_memory(
    pid: int = Path(..., ge=0, description="Target process ID"),
    db: Session = Depends(get_db),
) -> ProcessMemoryResponse:
    """
    Return /proc/<pid>/maps metadata.

    Does not dump memory contents. Indicator flags are suspicion signals only.
    """
    live = _service.get_process(pid)
    if live is not None:
        try:
            return _service.get_process_memory(pid)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=501, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(status_code=500, detail=f"Failed to read maps: {exc}") from exc

    stored = get_stored_memory(db, pid)
    if stored is not None:
        return stored

    raise HTTPException(status_code=404, detail=f"Process {pid} not found")


@router.get("/processes/{pid}/network", response_model=ProcessNetworkResponse)
def get_process_network(
    pid: int = Path(..., ge=0, description="Target process ID"),
    db: Session = Depends(get_db),
) -> ProcessNetworkResponse:
    """Return inet connection metadata for a process (no payload capture)."""
    if _service.get_process(pid) is None and get_stored_process(db, pid) is None:
        raise HTTPException(status_code=404, detail=f"Process {pid} not found")
    try:
        return _service.get_process_network(pid)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"Failed to read network: {exc}") from exc
