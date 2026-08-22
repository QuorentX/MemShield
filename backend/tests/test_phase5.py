"""API tests for Phase 5 forensic collection and reports."""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

from app.collectors.fd_collector import FileDescriptorCollector
from app.collectors.memory_collector import MemoryMapCollector
from app.collectors.process_collector import ProcessCollector
from app.forensics.evidence_collector import EvidenceCollector
from app.services.forensic_service import ForensicService
from app.services.report_service import ReportService
from app.services.scan_service import ScanService


def test_root_phase5(client):
    data = client.get("/").json()
    assert data["phase"] == 6
    assert data["version"] == "0.6.0"


def test_forensic_collect_pid(client, tmp_path: Path, sample_maps_text: str):
    pid = os.getpid()
    proc_root = tmp_path / "proc"
    maps_dir = proc_root / str(pid)
    maps_dir.mkdir(parents=True)
    (maps_dir / "maps").write_text(sample_maps_text, encoding="utf-8")

    evidence_dir = tmp_path / "evidence"
    reports_dir = tmp_path / "reports"
    scan_service = ScanService(
        process_collector=ProcessCollector(),
        memory_collector=MemoryMapCollector(proc_root=proc_root),
        fd_collector=FileDescriptorCollector(proc_root=proc_root),
        evidence_collector=EvidenceCollector(evidence_dir=evidence_dir),
    )
    forensic_service = ForensicService(scan_service=scan_service)

    with patch("app.api.forensics._forensic_service", forensic_service):
        response = client.post(
            f"/api/forensics/collect/{pid}",
            json={"min_score_to_store": 1},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["pid"] == pid
    assert body["evidence_id"].startswith("EVD-")
    assert body["risk"]["risk_score"] > 0
    assert body["memory_available"] is True

    evidence = client.get("/api/evidence").json()
    assert any(row["source"] == "forensic_collect" for row in evidence)
    assert any(row["evidence_id"] == body["evidence_id"] for row in evidence)

    events = client.get("/api/events").json()
    assert any(event["event_type"] == "forensics.collected" for event in events)

    report_service = ReportService(reports_dir=reports_dir)
    with patch("app.api.reports._report_service", report_service):
        generated = client.post("/api/reports/generate").json()
        assert generated["report_id"].startswith("RPT-")
        assert len(generated["sha256"]) == 64

        listing = client.get("/api/reports").json()
        assert listing["total"] >= 1
        assert listing["reports"][0]["report_id"] == generated["report_id"]

        report = client.get(f"/api/reports/{generated['report_id']}").json()
        assert report["report_id"] == generated["report_id"]
        assert report["statistics"]["total_processes"] >= 1
        assert report["sha256"] == generated["sha256"]

        saved = reports_dir / f"{generated['report_id']}.json"
        assert saved.is_file()
        on_disk = json.loads(saved.read_text(encoding="utf-8"))
        assert on_disk["product"] == "MEMSHIELD"


def test_forensic_collect_not_found(client):
    response = client.post("/api/forensics/collect/999999999")
    assert response.status_code == 404


def test_report_not_found(client, tmp_path: Path):
    report_service = ReportService(reports_dir=tmp_path / "reports")
    with patch("app.api.reports._report_service", report_service):
        response = client.get("/api/reports/RPT-0000000000000000")
    assert response.status_code == 404
