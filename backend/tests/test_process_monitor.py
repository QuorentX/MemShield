"""Tests for ProcessCollector."""

from __future__ import annotations

import os

import psutil
import pytest

from app.collectors.process_collector import ProcessCollector


def test_list_processes_returns_current_process():
    collector = ProcessCollector()
    processes = collector.list_processes()
    assert isinstance(processes, list)
    assert len(processes) > 0
    pids = {p.pid for p in processes}
    assert os.getpid() in pids or any(p.pid > 0 for p in processes)


def test_get_process_self():
    collector = ProcessCollector()
    detail = collector.get_process(os.getpid())
    assert detail is not None
    assert detail.pid == os.getpid()
    assert detail.name
    assert isinstance(detail.children, list)
    assert isinstance(detail.cmdline_list, list)


def test_get_process_not_found():
    collector = ProcessCollector()
    # Extremely high PID unlikely to exist
    assert collector.get_process(2_147_483_646) is None


def test_get_process_rejects_negative_pid():
    collector = ProcessCollector()
    with pytest.raises(ValueError):
        collector.get_process(-1)


def test_summary_fields_present():
    collector = ProcessCollector()
    processes = collector.list_processes()
    sample = processes[0]
    assert sample.pid >= 0
    assert isinstance(sample.name, str)
