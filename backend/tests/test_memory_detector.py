"""Tests for /proc maps parsing and MemoryMapCollector."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.collectors.memory_collector import MemoryMapCollector, parse_maps_line


def test_parse_normal_executable_mapping():
    line = "00400000-00401000 r-xp 00000000 08:01 12345   /usr/bin/python3.12"
    region = parse_maps_line(line)
    assert region is not None
    assert region.start == 0x00400000
    assert region.end == 0x00401000
    assert region.size == 0x1000
    assert region.readable is True
    assert region.writable is False
    assert region.executable is True
    assert region.private is True
    assert region.pathname == "/usr/bin/python3.12"
    assert region.is_anonymous is False
    assert region.flag_anonymous_executable is False
    assert region.flag_writable_executable is False


def test_parse_anonymous_executable():
    line = "7f0000000000-7f0000001000 r-xp 00000000 00:00 0"
    region = parse_maps_line(line)
    assert region is not None
    assert region.is_anonymous is True
    assert region.flag_anonymous_executable is True
    assert region.pathname is None


def test_parse_rwx_mapping():
    line = "7f0000001000-7f0000002000 rwxp 00000000 00:00 0"
    region = parse_maps_line(line)
    assert region is not None
    assert region.flag_writable_executable is True
    assert region.flag_anonymous_executable is True


def test_parse_memfd_deleted():
    line = "7f0000002000-7f0000003000 r-xp 00000000 00:01 99  /memfd:payload (deleted)"
    region = parse_maps_line(line)
    assert region is not None
    assert region.flag_memfd is True
    assert region.flag_deleted is True
    assert region.executable is True


def test_parse_vdso_not_flagged_as_anonymous_executable():
    line = "7fffffe00000-7fffffe01000 r-xp 00000000 00:00 0   [vdso]"
    region = parse_maps_line(line)
    assert region is not None
    assert region.is_special is True
    assert region.flag_anonymous_executable is False


def test_parse_blank_line_returns_none():
    assert parse_maps_line("   ") is None
    assert parse_maps_line("") is None


def test_collector_reads_proc_tree(tmp_path: Path, sample_maps_text: str):
    pid = 4242
    maps_dir = tmp_path / str(pid)
    maps_dir.mkdir(parents=True)
    (maps_dir / "maps").write_text(sample_maps_text, encoding="utf-8")

    collector = MemoryMapCollector(proc_root=tmp_path)
    result = collector.collect(pid)

    assert result.pid == 4242
    assert result.region_count == 8
    assert result.executable_count >= 4
    assert result.anonymous_executable_count >= 1
    assert result.writable_executable_count >= 1
    assert any(r.flag_memfd for r in result.regions)
    assert any(r.flag_deleted for r in result.regions)


def test_collector_missing_process(tmp_path: Path):
    collector = MemoryMapCollector(proc_root=tmp_path)
    with pytest.raises(FileNotFoundError):
        collector.collect(999999)


def test_collector_requires_linux_for_system_proc():
    from app.utils.platform import get_platform_name

    if get_platform_name() == "linux":
        pytest.skip("System /proc is valid on Linux")
    collector = MemoryMapCollector()
    with pytest.raises(RuntimeError, match="requires Linux"):
        collector.collect(1)
