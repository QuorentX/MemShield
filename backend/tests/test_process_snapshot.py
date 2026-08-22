"""Tests for stored demo process snapshots."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from app.forensics.evidence_collector import EvidenceCollector
from app.services.demo_service import DemoService
from app.services.process_snapshot_service import get_stored_process
from app.services.report_service import ReportService
from app.services.scan_service import ScanService


def test_demo_pid_opens_from_stored_evidence(client, db_session, tmp_path: Path):
    evidence_dir = tmp_path / "evidence"
    reports_dir = tmp_path / "reports"
    service = DemoService(
        scan_service=ScanService(evidence_collector=EvidenceCollector(evidence_dir=evidence_dir)),
        report_service=ReportService(reports_dir=reports_dir),
    )
    with patch("app.api.demo._demo_service", service):
        demo = client.post("/api/demo/run")
    assert demo.status_code == 200

    # Synthetic demo PID — not a live process
    response = client.get("/api/processes/1004")
    assert response.status_code == 200
    body = response.json()
    assert body["name"] == "payload"
    assert any("demo snapshot" in n.lower() for n in body["notes"])

    memory = client.get("/api/processes/1004/memory")
    assert memory.status_code == 200
    mem = memory.json()
    assert mem["source"] == "stored-evidence"
    assert mem["writable_executable_count"] >= 1

    stored = get_stored_process(db_session, 1004)
    assert stored is not None
    assert stored.exe is not None

    processes = client.get("/api/processes").json()
    assert any(p["pid"] == 1004 and p["status"] == "demo_snapshot" for p in processes)
