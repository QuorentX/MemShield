"""API tests for Phase 2 scan / detections / evidence."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

from app.collectors.fd_collector import FileDescriptorCollector
from app.collectors.memory_collector import MemoryMapCollector
from app.collectors.process_collector import ProcessCollector
from app.forensics.evidence_collector import EvidenceCollector
from app.services.scan_service import ScanService


def test_root_phase2(client):
    data = client.get("/").json()
    assert data["phase"] == 6
    assert data["version"] == "0.6.0"


def test_scan_specific_pid_with_fake_proc(client, tmp_path: Path, sample_maps_text: str, db_session):
    pid = os.getpid()
    proc_root = tmp_path / "proc"
    maps_dir = proc_root / str(pid)
    maps_dir.mkdir(parents=True)
    (maps_dir / "maps").write_text(sample_maps_text, encoding="utf-8")

    evidence_dir = tmp_path / "evidence"
    service = ScanService(
        process_collector=ProcessCollector(),
        memory_collector=MemoryMapCollector(proc_root=proc_root),
        fd_collector=FileDescriptorCollector(proc_root=proc_root),
        evidence_collector=EvidenceCollector(evidence_dir=evidence_dir),
    )

    with patch("app.api.scan._scan_service", service):
        response = client.post(
            "/api/scan",
            json={"pids": [pid], "max_processes": 1, "min_score_to_store": 1},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["scanned"] == 1
    assert body["stored_detections"] >= 1
    assert body["highest_score"] > 0
    result = body["results"][0]
    assert result["pid"] == pid
    assert result["memory_available"] is True
    assert result["risk"]["risk_score"] > 0
    assert result["detection_id"] is not None

    detections = client.get("/api/detections").json()
    assert len(detections) >= 1
    det = client.get(f"/api/detections/{result['detection_id']}").json()
    assert det["pid"] == pid
    assert det["risk_score"] > 0

    evidence = client.get("/api/evidence").json()
    assert len(evidence) >= 1
    assert evidence[0]["sha256"]
    assert len(evidence[0]["sha256"]) == 64


def test_scan_empty_body(client):
    # Bounded scan of live processes; should not crash
    response = client.post("/api/scan", json={"max_processes": 3, "min_score_to_store": 100})
    assert response.status_code == 200
    body = response.json()
    assert body["scanned"] <= 3
    assert "results" in body


def test_detection_not_found(client):
    assert client.get("/api/detections/999999").status_code == 404
