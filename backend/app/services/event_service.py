"""Events and timeline query helpers."""

from __future__ import annotations

import json
from datetime import datetime

from sqlalchemy.orm import Session

from app.models.system_event import SystemEvent
from app.schemas.events import EventOut, TimelineResponse


def _event_to_out(row: SystemEvent) -> EventOut:
    details = None
    detection_type = None
    if row.details_json:
        try:
            details = json.loads(row.details_json)
            if isinstance(details, dict):
                detection_type = details.get("detection_type")
        except json.JSONDecodeError:
            details = None
    if detection_type is None and row.event_type.startswith("detection."):
        detection_type = "runtime_scan"
    return EventOut(
        id=row.id,
        timestamp=row.timestamp,
        event_type=row.event_type,
        severity=row.severity,
        pid=row.pid,
        message=row.message,
        details=details,
        detection_type=detection_type,
    )


def query_events(
    db: Session,
    *,
    pid: int | None = None,
    severity: str | None = None,
    event_type: str | None = None,
    detection_type: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[EventOut]:
    query = db.query(SystemEvent)
    if pid is not None:
        query = query.filter(SystemEvent.pid == pid)
    if severity:
        query = query.filter(SystemEvent.severity == severity.upper())
    if event_type:
        query = query.filter(SystemEvent.event_type == event_type)
    if since is not None:
        query = query.filter(SystemEvent.timestamp >= since)
    if until is not None:
        query = query.filter(SystemEvent.timestamp <= until)

    rows = query.order_by(SystemEvent.id.desc()).offset(offset).limit(limit * 3).all()
    events = [_event_to_out(r) for r in rows]
    if detection_type:
        events = [e for e in events if e.detection_type == detection_type]
    return events[:limit]


def build_timeline(
    db: Session,
    *,
    pid: int | None = None,
    severity: str | None = None,
    event_type: str | None = None,
    detection_type: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = 200,
) -> TimelineResponse:
    events = query_events(
        db,
        pid=pid,
        severity=severity,
        event_type=event_type,
        detection_type=detection_type,
        since=since,
        until=until,
        limit=limit,
        offset=0,
    )
    # Timeline chronological ascending
    events_sorted = sorted(
        events,
        key=lambda e: e.timestamp or datetime.min,
    )
    return TimelineResponse(total=len(events_sorted), events=events_sorted)
