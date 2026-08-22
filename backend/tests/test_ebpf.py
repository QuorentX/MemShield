"""Tests for optional eBPF probe and API (Phase 6)."""

from __future__ import annotations

from unittest.mock import patch

from app.ebpf.loader import EbpfLoader
from app.ebpf.probe import EbpfProbeResult, probe_ebpf_environment
from app.services.ebpf_service import EbpfService


def test_probe_non_linux_message():
    with patch("app.ebpf.probe.get_platform_name", return_value="windows"):
        result = probe_ebpf_environment()
    assert result.linux is False
    assert result.can_attach is False
    assert "Linux" in result.message


def test_probe_linux_without_bcc():
    with (
        patch("app.ebpf.probe.get_platform_name", return_value="linux"),
        patch("app.ebpf.probe._bcc_importable", return_value=False),
        patch("app.ebpf.probe.Path") as mock_path,
        patch("app.ebpf.probe._is_privileged", return_value=False),
        patch("app.ebpf.probe.platform.release", return_value="6.8.0-45-generic"),
    ):
        mock_path.return_value.is_dir.return_value = True
        result = probe_ebpf_environment()
    assert result.linux is True
    assert result.bpf_fs_mounted is True
    assert result.bcc_available is False
    assert result.can_attach is False


def test_probe_linux_can_attach_when_ready():
    with (
        patch("app.ebpf.probe.get_platform_name", return_value="linux"),
        patch("app.ebpf.probe._bcc_importable", return_value=True),
        patch("app.ebpf.probe.Path") as mock_path,
        patch("app.ebpf.probe._is_privileged", return_value=True),
        patch("app.ebpf.probe.platform.release", return_value="6.8.0-45-generic"),
    ):
        mock_path.return_value.is_dir.return_value = True
        result = probe_ebpf_environment()
    assert result.can_attach is True


def test_ebpf_status_api(client):
    data = client.get("/api/ebpf/status").json()
    assert data["mode"] in {"attached", "available", "fallback"}
    assert "probe" in data
    assert "message" in data["probe"]


def test_ebpf_attach_refused_without_capabilities(client):
    blocked = EbpfProbeResult(
        linux=True,
        bpf_fs_mounted=True,
        bcc_available=True,
        privileged=False,
        kernel_release="6.8.0",
        can_attach=False,
        message="attach blocked in test",
    )
    loader = EbpfLoader()
    loader._probe = blocked
    service = EbpfService(loader=loader)
    with (
        patch("app.api.ebpf._ebpf_service", service),
        patch.object(loader, "refresh_probe", return_value=blocked),
    ):
        response = client.post("/api/ebpf/attach")
    assert response.status_code == 503
    assert "attach blocked" in response.json()["detail"]


def test_ebpf_events_requires_attach(client):
    response = client.get("/api/ebpf/events")
    assert response.status_code == 409


def test_root_phase6(client):
    data = client.get("/").json()
    assert data["phase"] == 6
    assert data["version"] == "0.6.0"
