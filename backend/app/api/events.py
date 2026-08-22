"""Events and timeline endpoints."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.system_event import SystemEvent
from app.schemas.events import EventOut, TimelineResponse
from app.services.event_service import _event_to_out, build_timeline, query_events

router = APIRouter()


@router.get("/events", response_model=list[EventOut])
def list_events(
    pid: int | None = Query(default=None, ge=0),
    severity: str | None = Query(default=None),
    event_type: str | None = Query(default=None, max_length=64),
    detection_type: str | None = Query(default=None, max_length=64),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> list[EventOut]:
    """List forensic/system events (newest first)."""
    return query_events(
        db,
        pid=pid,
        severity=severity,
        event_type=event_type,
        detection_type=detection_type,
        since=since,
        until=until,
        limit=limit,
        offset=offset,
    )


@router.get("/events/{event_id}", response_model=EventOut)
def get_event(
    event_id: int = Path(..., ge=1),
    db: Session = Depends(get_db),
) -> EventOut:
    row = db.get(SystemEvent, event_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Event not found")
    return _event_to_out(row)


@router.get("/timeline", response_model=TimelineResponse)
def get_timeline(
    pid: int | None = Query(default=None, ge=0),
    severity: str | None = Query(default=None),
    event_type: str | None = Query(default=None, max_length=64),
    detection_type: str | None = Query(default=None, max_length=64),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=2000),
    db: Session = Depends(get_db),
) -> TimelineResponse:
    """Chronological timeline of events for investigation."""
    return build_timeline(
        db,
        pid=pid,
        severity=severity,
        event_type=event_type,
        detection_type=detection_type,
        since=since,
        until=until,
        limit=limit,
    )
