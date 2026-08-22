"""Database foundation tests."""

from __future__ import annotations

from app.models import ProcessSnapshot, SystemEvent


def test_create_process_snapshot(db_session):
    snap = ProcessSnapshot(
        pid=1001,
        ppid=1,
        name="demo",
        username="researcher",
        uid=1000,
        exe="/usr/bin/demo",
        cmdline="/usr/bin/demo --safe",
        status="running",
        create_time=1710000000.0,
        cpu_percent=0.1,
        memory_percent=0.2,
        memory_rss=4096,
    )
    db_session.add(snap)
    db_session.commit()
    db_session.refresh(snap)

    assert snap.id is not None
    assert snap.collected_at is not None
    assert snap.pid == 1001


def test_create_system_event(db_session):
    event = SystemEvent(
        event_type="collector.started",
        severity="INFO",
        pid=None,
        message="Phase 1 collector initialized",
        details_json=None,
    )
    db_session.add(event)
    db_session.commit()
    db_session.refresh(event)

    assert event.id is not None
    assert event.event_type == "collector.started"
