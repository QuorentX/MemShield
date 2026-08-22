"""API endpoint tests for Phase 1."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

from app.collectors.memory_collector import MemoryMapCollector
from app.schemas.memory import ProcessMemoryResponse
from app.services import MonitoringService


def test_health(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["app"] == "MemShield"
    assert "platform" in data
    assert "platform_supported" in data


def test_root(client):
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["app"] == "MemShield"
    assert data["phase"] == 6


def test_system(client):
    response = client.get("/api/system")
    assert response.status_code == 200
    data = response.json()
    assert "hostname" in data
    assert "platform" in data
    assert "collector_version" in data
    assert "supported_os" in data


def test_list_processes(client):
    response = client.get("/api/processes")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) > 0
    assert "pid" in data[0]
    assert "name" in data[0]


def test_get_process_self(client):
    pid = os.getpid()
    response = client.get(f"/api/processes/{pid}")
    assert response.status_code == 200
    data = response.json()
    assert data["pid"] == pid
    assert "cmdline_list" in data


def test_get_process_not_found(client):
    response = client.get("/api/processes/2147483646")
    assert response.status_code == 404


def test_get_process_invalid_pid(client):
    response = client.get("/api/processes/-5")
    assert response.status_code == 422


def test_process_memory_with_mock(client, tmp_path: Path, sample_maps_text: str):
    pid = os.getpid()
    maps_dir = tmp_path / str(pid)
    maps_dir.mkdir(parents=True)
    (maps_dir / "maps").write_text(sample_maps_text, encoding="utf-8")

    collector = MemoryMapCollector(proc_root=tmp_path)
    fake_service = MonitoringService(memory_collector=collector)

    with patch("app.api.processes._service", fake_service):
        response = client.get(f"/api/processes/{pid}/memory")

    assert response.status_code == 200
    data = response.json()
    assert data["pid"] == pid
    assert data["region_count"] == 8
    assert "regions" in data
    assert "note" in data
    # Ensure response validates against schema
    ProcessMemoryResponse.model_validate(data)
