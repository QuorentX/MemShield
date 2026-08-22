"""Tests for fileless indicator detection."""

from __future__ import annotations

from app.collectors.memory_collector import MemoryMapCollector
from app.detectors.fileless_detector import FilelessDetector
from app.schemas.process import ProcessDetail


def _proc(**kwargs) -> ProcessDetail:
    base = dict(
        pid=100,
        ppid=1,
        name="demo",
        username="user",
        uid=1000,
        exe="/usr/bin/demo",
        status="running",
        cmdline="/usr/bin/demo",
        cmdline_list=["/usr/bin/demo"],
    )
    base.update(kwargs)
    return ProcessDetail(**base)


def test_normal_process_low_indicators(tmp_path, sample_maps_text):
    # Use only the normal file-backed lines
    normal = "\n".join(sample_maps_text.splitlines()[:3]) + "\n"
    maps_dir = tmp_path / "200"
    maps_dir.mkdir()
    (maps_dir / "maps").write_text(normal, encoding="utf-8")
    memory = MemoryMapCollector(proc_root=tmp_path).collect(200)

    detector = FilelessDetector()
    indicators = detector.analyze(_proc(pid=200), memory)
    codes = {i.code for i in indicators}
    assert "ANONYMOUS_EXECUTABLE_MEMORY" not in codes
    assert "RWX_MEMORY" not in codes


def test_anonymous_and_rwx(tmp_path, sample_maps_text):
    maps_dir = tmp_path / "201"
    maps_dir.mkdir()
    (maps_dir / "maps").write_text(sample_maps_text, encoding="utf-8")
    memory = MemoryMapCollector(proc_root=tmp_path).collect(201)

    indicators = FilelessDetector().analyze(_proc(pid=201), memory)
    codes = {i.code for i in indicators}
    assert "ANONYMOUS_EXECUTABLE_MEMORY" in codes
    assert "RWX_MEMORY" in codes
    assert "MEMFD_EXECUTABLE" in codes
    assert "DELETED_EXECUTABLE" in codes


def test_deleted_exe_path():
    indicators = FilelessDetector().analyze(
        _proc(exe="/usr/bin/demo (deleted)"),
        memory=None,
    )
    codes = {i.code for i in indicators}
    assert "DELETED_EXECUTABLE" in codes
    assert "UNEXPECTED_EXECUTABLE_PATH" in codes


def test_unexpected_tmp_path():
    indicators = FilelessDetector().analyze(
        _proc(exe="/tmp/odd-binary"),
        memory=None,
    )
    codes = {i.code for i in indicators}
    assert "UNEXPECTED_EXECUTABLE_PATH" in codes


def test_memfd_from_fd_targets():
    indicators = FilelessDetector().analyze(
        _proc(),
        memory=None,
        fd_targets=["/memfd:payload (deleted)"],
    )
    codes = {i.code for i in indicators}
    assert "MEMFD_EXECUTABLE" in codes
    assert "DELETED_EXECUTABLE" in codes
