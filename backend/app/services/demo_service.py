"""One-click academic demo — populate dashboard with scan + scenario data."""

from __future__ import annotations

import json

from sqlalchemy.orm import Session

from app.models.system_event import SystemEvent
from app.schemas.demo import DemoRunResponse, DemoScenarioResult
from app.schemas.detection import RiskResultOut, ScanRequest, TriggeredRuleOut
from app.schemas.network import NetworkConnection, ProcessNetworkResponse
from app.services.report_service import ReportService
from app.services.scan_service import ScanService
from app.testsuites.benign_scenarios import (
    DELETED_MAPS,
    MULTI_MAPS,
    BenignScenarioRunner,
    _anon_exec_maps,
    _memory_from_maps,
    _normal_maps,
    _proc,
)


class DemoService:
    def __init__(
        self,
        scan_service: ScanService | None = None,
        report_service: ReportService | None = None,
    ) -> None:
        self.scan_service = scan_service or ScanService()
        self.report_service = report_service or ReportService()
        self.runner = BenignScenarioRunner()

    def run(self, db: Session) -> DemoRunResponse:
        scan = self.scan_service.scan(
            db,
            ScanRequest(max_processes=50, min_score_to_store=1),
        )

        scenario_rows = self.runner.run_all()
        stored = 0
        for row, ctx in zip(scenario_rows, self._contexts(), strict=True):
            if row.risk_score < 1:
                continue
            self._persist_scenario(db, ctx, row)
            stored += 1

        report_id = None
        try:
            meta = self.report_service.generate(db)
            report_id = meta.report_id
        except OSError:
            pass

        passed = sum(1 for r in scenario_rows if r.passed)
        db.add(
            SystemEvent(
                event_type="demo.completed",
                severity="INFO",
                pid=None,
                message=f"Academic demo run: scenarios={passed}/{len(scenario_rows)} stored={stored}",
                details_json=json.dumps(
                    {
                        "scan_stored": scan.stored_detections,
                        "demo_stored": stored,
                        "report_id": report_id,
                    }
                ),
            )
        )
        db.commit()

        return DemoRunResponse(
            scan_scanned=scan.scanned,
            scan_stored=scan.stored_detections,
            scenarios_passed=passed,
            scenarios_total=len(scenario_rows),
            demo_detections_stored=stored,
            report_id=report_id,
            scenario_results=[
                DemoScenarioResult(
                    test_id=r.test_id,
                    name=r.name,
                    expected_severity=r.expected_severity,
                    actual_severity=r.actual_severity,
                    risk_score=r.risk_score,
                    indicators=r.indicators,
                    passed=r.passed,
                    explanation=r.explanation,
                )
                for r in scenario_rows
            ],
            message=(
                f"Demo ready: {stored} academic scenarios stored, "
                f"{scan.stored_detections} live scan detections. "
                "Open Detections, Evidence, and Reports."
            ),
        )

    def _contexts(self):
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
        return [
            {
                "process": _proc(1001),
                "memory": _memory_from_maps(1001, _normal_maps()),
                "fds": [],
                "net": None,
            },
            {
                "process": _proc(1002),
                "memory": _memory_from_maps(1002, _anon_exec_maps()),
                "fds": [],
                "net": None,
            },
            {
                "process": _proc(1003, exe="/tmp/demo (deleted)", name="demo"),
                "memory": _memory_from_maps(1003, DELETED_MAPS),
                "fds": [],
                "net": None,
            },
            {
                "process": _proc(1004, exe="/memfd:payload (deleted)", name="payload", parent_name="bash"),
                "memory": _memory_from_maps(1004, MULTI_MAPS),
                "fds": ["/memfd:payload (deleted)"],
                "net": network,
            },
            {
                "process": _proc(1005),
                "memory": _memory_from_maps(1005, _normal_maps()),
                "fds": ["/memfd:sim (deleted)"],
                "net": None,
            },
            {
                "process": _proc(
                    1006,
                    name="stage",
                    exe="/tmp/stage-bin",
                    parent_name="bash",
                    cmdline="/tmp/stage-bin",
                    cmdline_list=["/tmp/stage-bin"],
                ),
                "memory": _memory_from_maps(1006, _normal_maps()),
                "fds": [],
                "net": None,
            },
        ]

    def _persist_scenario(self, db: Session, ctx: dict, row) -> None:
        process = ctx["process"]
        memory = ctx["memory"]
        fd_targets = ctx["fds"]
        network = ctx["net"]

        fileless = self.runner.fileless.analyze(process, memory, fd_targets)
        codes = {i.code for i in fileless}
        af_inds, af_score, af_band = self.runner.antiforensics.analyze(process, memory, codes)
        net_inds = self.runner.network.analyze(network, codes | {i.code for i in af_inds})
        merged = {}
        for item in list(fileless) + list(af_inds) + list(net_inds):
            merged.setdefault(item.code, item)
        risk_dict = self.runner.risk.score(list(merged.values()), antiforensics_score=af_score)

        risk = RiskResultOut(
            risk_score=risk_dict["risk_score"],
            severity=risk_dict["severity"],
            indicators=risk_dict["indicators"],
            explanation=f"[{row.test_id}] {row.explanation}",
            timestamp=risk_dict["timestamp"],
            antiforensics_score=risk_dict["antiforensics_score"],
            triggered_rules=[TriggeredRuleOut(**r) for r in risk_dict["triggered_rules"]],
            skipped_due_to_overlap=risk_dict["skipped_due_to_overlap"],
            disclaimer=risk_dict["disclaimer"],
        )

        self.scan_service._persist(
            db,
            process=process,
            memory=memory,
            fd_targets=fd_targets,
            network=network,
            risk=risk,
            risk_dict=risk_dict,
            af_band=af_band,
            source="academic_demo",
            detection_type="demo_scenario",
        )
