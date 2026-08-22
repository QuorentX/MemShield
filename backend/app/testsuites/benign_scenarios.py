"""
Benign simulated suspicious conditions for academic testing.

These fixtures synthesize process/memory metadata only.
They do NOT allocate real RWX memory, load malware, or execute payloads.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from app.collectors.memory_collector import parse_maps_line
from app.detectors.antiforensics import AntiForensicsDetector
from app.detectors.fileless_detector import FilelessDetector
from app.detectors.network_detector import NetworkDetector
from app.detectors.risk_engine import RiskScoringEngine
from app.detectors.severity import severity_rank
from app.schemas.memory import ProcessMemoryResponse
from app.schemas.network import NetworkConnection, ProcessNetworkResponse
from app.schemas.process import ProcessDetail


@dataclass(frozen=True)
class ScenarioResult:
    test_id: str
    name: str
    expected_severity: str
    actual_severity: str
    risk_score: int
    indicators: list[str]
    passed: bool
    explanation: str


@lru_cache
def _real_exe_path() -> str:
    """
    Prefer a real on-disk binary so Linux FS-consistency checks do not
    falsely flag the 'normal process' academic baseline.
    """
    for candidate in (
        "/usr/bin/true",
        "/bin/true",
        "/usr/bin/ls",
        "/bin/ls",
        "/usr/bin/cat",
        "/bin/cat",
    ):
        if Path(candidate).exists():
            return candidate
    # Last resort on non-Linux CI hosts
    return "/usr/bin/true"


def _memory_from_maps(pid: int, maps_text: str) -> ProcessMemoryResponse:
    regions = []
    for line in maps_text.splitlines():
        region = parse_maps_line(line)
        if region is not None:
            regions.append(region)
    return ProcessMemoryResponse(
        pid=pid,
        region_count=len(regions),
        executable_count=sum(1 for r in regions if r.executable),
        anonymous_count=sum(1 for r in regions if r.is_anonymous),
        anonymous_executable_count=sum(1 for r in regions if r.flag_anonymous_executable),
        writable_executable_count=sum(1 for r in regions if r.flag_writable_executable),
        regions=regions,
        source="synthetic-test",
    )


def _proc(pid: int, **kwargs) -> ProcessDetail:
    exe = _real_exe_path()
    name = Path(exe).name
    base = dict(
        pid=pid,
        ppid=1,
        name=name,
        username="researcher",
        uid=1000,
        exe=exe,
        status="running",
        cmdline=exe,
        cmdline_list=[exe],
        parent_name="systemd",
    )
    base.update(kwargs)
    return ProcessDetail(**base)


def _normal_maps() -> str:
    exe = _real_exe_path()
    return (
        f"00400000-00401000 r-xp 00000000 08:01 12345   {exe}\n"
        f"00600000-00601000 r--p 00000000 08:01 12345   {exe}\n"
        f"00601000-00602000 rw-p 00001000 08:01 12345   {exe}\n"
        "7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0   [stack]\n"
        "7fffffe00000-7fffffe01000 r-xp 00000000 00:00 0   [vdso]\n"
    )


def _anon_exec_maps() -> str:
    return _normal_maps() + "7f0000000000-7f0000001000 r-xp 00000000 00:00 0\n"


DELETED_MAPS = """\
00400000-00401000 r-xp 00000000 08:01 99      /tmp/demo (deleted)
00600000-00601000 r--p 00000000 08:01 99      /tmp/demo (deleted)
7fffffe00000-7fffffe01000 r-xp 00000000 00:00 0   [vdso]
"""

MULTI_MAPS = """\
00400000-00401000 r-xp 00000000 00:01 1       /memfd:payload (deleted)
7f0000000000-7f0000001000 r-xp 00000000 00:00 0
7f0000001000-7f0000002000 rwxp 00000000 00:00 0
7fffffe00000-7fffffe01000 r-xp 00000000 00:00 0   [vdso]
"""


class BenignScenarioRunner:
    """Run named academic scenarios against detectors (no real malware)."""

    def __init__(self) -> None:
        self.fileless = FilelessDetector()
        self.antiforensics = AntiForensicsDetector()
        self.network = NetworkDetector()
        self.risk = RiskScoringEngine()

    def run_all(self) -> list[ScenarioResult]:
        return [
            self.test_001_normal_process(),
            self.test_002_anonymous_executable(),
            self.test_003_deleted_executable(),
            self.test_004_multiple_indicators(),
            self.test_005_suspicious_fd_simulation(),
            self.test_006_short_lived_style_metadata(),
        ]

    def _evaluate(
        self,
        test_id: str,
        name: str,
        expected: str,
        process: ProcessDetail,
        memory: ProcessMemoryResponse | None,
        fd_targets: list[str] | None = None,
        network: ProcessNetworkResponse | None = None,
    ) -> ScenarioResult:
        fileless = self.fileless.analyze(process, memory, fd_targets)
        codes = {i.code for i in fileless}
        af_inds, af_score, _band = self.antiforensics.analyze(process, memory, codes)
        net_inds = self.network.analyze(network, codes | {i.code for i in af_inds})
        merged = {}
        for item in list(fileless) + list(af_inds) + list(net_inds):
            merged.setdefault(item.code, item)
        result = self.risk.score(list(merged.values()), antiforensics_score=af_score)
        actual = result["severity"]
        if expected == "LOW":
            # Normal baseline should stay in the low band.
            passed = actual in {"INFO", "LOW"}
        else:
            # Stronger scenarios pass when severity is at least the expected band.
            passed = severity_rank(actual) >= severity_rank(expected)
        return ScenarioResult(
            test_id=test_id,
            name=name,
            expected_severity=expected,
            actual_severity=actual,
            risk_score=result["risk_score"],
            indicators=result["indicators"],
            passed=passed,
            explanation=result["explanation"],
        )

    def test_001_normal_process(self) -> ScenarioResult:
        return self._evaluate(
            "TEST-001",
            "Normal process",
            "LOW",
            _proc(1001),
            _memory_from_maps(1001, _normal_maps()),
        )

    def test_002_anonymous_executable(self) -> ScenarioResult:
        return self._evaluate(
            "TEST-002",
            "Anonymous executable mapping",
            "HIGH",
            _proc(1002),
            _memory_from_maps(1002, _anon_exec_maps()),
        )

    def test_003_deleted_executable(self) -> ScenarioResult:
        return self._evaluate(
            "TEST-003",
            "Deleted executable indicator",
            "HIGH",
            _proc(1003, exe="/tmp/demo (deleted)", name="demo"),
            _memory_from_maps(1003, DELETED_MAPS),
        )

    def test_004_multiple_indicators(self) -> ScenarioResult:
        network = ProcessNetworkResponse(
            pid=1004,
            connection_count=2,
            established_count=1,
            listen_count=1,
            connections=[
                NetworkConnection(
                    status="LISTEN",
                    local_addr="0.0.0.0",
                    local_port=4444,
                ),
                NetworkConnection(
                    status="ESTABLISHED",
                    local_addr="10.0.0.5",
                    local_port=50000,
                    remote_addr="10.0.0.8",
                    remote_port=4444,
                ),
            ],
        )
        return self._evaluate(
            "TEST-004",
            "Multiple indicators",
            "CRITICAL",
            _proc(
                1004,
                exe="/memfd:payload (deleted)",
                name="payload",
                parent_name="bash",
            ),
            _memory_from_maps(1004, MULTI_MAPS),
            fd_targets=["/memfd:payload (deleted)"],
            network=network,
        )

    def test_005_suspicious_fd_simulation(self) -> ScenarioResult:
        return self._evaluate(
            "TEST-005",
            "Suspicious file descriptor simulation",
            "HIGH",
            _proc(1005),
            _memory_from_maps(1005, _normal_maps()),
            fd_targets=["/memfd:sim (deleted)"],
        )

    def test_006_short_lived_style_metadata(self) -> ScenarioResult:
        """
        Simulates metadata resembling a short-lived staging binary under /tmp.
        Does not spawn/kill real processes.
        """
        return self._evaluate(
            "TEST-006",
            "Short-lived process simulation (metadata only)",
            "MEDIUM",
            _proc(
                1006,
                name="stage",
                exe="/tmp/stage-bin",
                parent_name="bash",
                cmdline="/tmp/stage-bin",
                cmdline_list=["/tmp/stage-bin"],
            ),
            _memory_from_maps(1006, _normal_maps()),
        )
