"""Tests for anti-forensics indicator detection."""

from __future__ import annotations

from app.detectors.antiforensics import AntiForensicsDetector
from app.schemas.process import ProcessDetail


def _proc(**kwargs) -> ProcessDetail:
    base = dict(
        pid=300,
        ppid=1,
        name="demo",
        username="user",
        uid=1000,
        exe="/usr/bin/demo",
        status="running",
        cmdline="/usr/bin/demo",
        cmdline_list=["/usr/bin/demo"],
        parent_name="systemd",
    )
    base.update(kwargs)
    return ProcessDetail(**base)


def test_deleted_running_sets_af_score():
    detector = AntiForensicsDetector()
    indicators, score, band = detector.analyze(
        _proc(exe="/usr/bin/demo (deleted)"),
        fileless_codes={"DELETED_EXECUTABLE"},
    )
    codes = {i.code for i in indicators}
    assert "DELETED_EXECUTABLE_RUNNING" in codes
    assert score > 0
    assert band in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def test_memory_only_from_fileless_codes():
    detector = AntiForensicsDetector()
    indicators, score, band = detector.analyze(
        _proc(),
        fileless_codes={"ANONYMOUS_EXECUTABLE_MEMORY", "MEMFD_EXECUTABLE"},
    )
    codes = {i.code for i in indicators}
    assert "MEMORY_ONLY_EXECUTABLE" in codes
    assert score >= 25


def test_suspicious_relationship_under_shell():
    detector = AntiForensicsDetector()
    indicators, score, _band = detector.analyze(
        _proc(parent_name="bash", name="x", exe="/tmp/x"),
        fileless_codes={"ANONYMOUS_EXECUTABLE_MEMORY"},
    )
    codes = {i.code for i in indicators}
    assert "SUSPICIOUS_PROCESS_RELATIONSHIP" in codes
    assert score >= 10
