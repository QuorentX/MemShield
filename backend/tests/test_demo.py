"""Tests for academic demo endpoint."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from app.forensics.evidence_collector import EvidenceCollector
from app.services.demo_service import DemoService
from app.services.report_service import ReportService
from app.services.scan_service import ScanService


def test_demo_run_populates_dashboard(client, tmp_path: Path):
    evidence_dir = tmp_path / "evidence"
    reports_dir = tmp_path / "reports"
    service = DemoService(
        scan_service=ScanService(evidence_collector=EvidenceCollector(evidence_dir=evidence_dir)),
        report_service=ReportService(reports_dir=reports_dir),
    )
    with patch("app.api.demo._demo_service", service):
        response = client.post("/api/demo/run")

    assert response.status_code == 200
    body = response.json()
    assert body["demo_detections_stored"] >= 4
    assert body["scenarios_total"] == 6
    assert body["scenarios_passed"] >= 5
    assert body["report_id"] is not None

    stats = client.get("/api/statistics").json()
    assert stats["total_detections"] >= body["demo_detections_stored"]
    assert stats["total_evidence"] >= body["demo_detections_stored"]

    detections = client.get("/api/detections").json()
    assert any(d["detection_type"] == "demo_scenario" for d in detections)
