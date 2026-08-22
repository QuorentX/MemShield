"""Scan orchestration: collect → detect → score → evidence → persist."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from app.collectors.fd_collector import FileDescriptorCollector
from app.collectors.memory_collector import MemoryMapCollector
from app.collectors.network_collector import NetworkCollector
from app.collectors.process_collector import ProcessCollector
from app.detectors.antiforensics import AntiForensicsDetector
from app.detectors.fileless_detector import FilelessDetector
from app.detectors.network_detector import NetworkDetector
from app.detectors.risk_engine import RiskScoringEngine
from app.forensics.evidence_collector import EvidenceCollector
from app.models.detection import Detection
from app.models.system_event import SystemEvent
from app.schemas.detection import (
    ProcessScanResult,
    RiskResultOut,
    ScanRequest,
    ScanResponse,
    TriggeredRuleOut,
)
from app.schemas.memory import ProcessMemoryResponse
from app.schemas.network import ProcessNetworkResponse
from app.schemas.process import ProcessDetail

logger = logging.getLogger(__name__)


@dataclass
class ProcessAnalysis:
    pid: int
    process_name: str
    process: ProcessDetail | None
    memory: ProcessMemoryResponse | None
    fd_targets: list[str]
    network: ProcessNetworkResponse | None
    risk: RiskResultOut
    risk_dict: dict[str, Any]
    af_band: str
    memory_available: bool
    errors: list[str]


class ScanService:
    """Runtime scan pipeline (Phase 2+)."""

    def __init__(
        self,
        process_collector: ProcessCollector | None = None,
        memory_collector: MemoryMapCollector | None = None,
        fd_collector: FileDescriptorCollector | None = None,
        network_collector: NetworkCollector | None = None,
        fileless_detector: FilelessDetector | None = None,
        antiforensics_detector: AntiForensicsDetector | None = None,
        network_detector: NetworkDetector | None = None,
        risk_engine: RiskScoringEngine | None = None,
        evidence_collector: EvidenceCollector | None = None,
    ) -> None:
        self.process_collector = process_collector or ProcessCollector()
        self.memory_collector = memory_collector or MemoryMapCollector()
        self.fd_collector = fd_collector or FileDescriptorCollector()
        self.network_collector = network_collector or NetworkCollector()
        self.fileless_detector = fileless_detector or FilelessDetector()
        self.antiforensics_detector = antiforensics_detector or AntiForensicsDetector()
        self.network_detector = network_detector or NetworkDetector()
        self.risk_engine = risk_engine or RiskScoringEngine()
        self.evidence_collector = evidence_collector or EvidenceCollector()

    def scan(self, db: Session, request: ScanRequest) -> ScanResponse:
        targets = self._resolve_pids(request)
        results: list[ProcessScanResult] = []
        stored = 0
        highest = 0

        for pid in targets:
            result = self.scan_pid(db, pid, request)
            results.append(result)
            highest = max(highest, result.risk.risk_score)
            if result.detection_id is not None:
                stored += 1

        db.add(
            SystemEvent(
                event_type="scan.completed",
                severity="INFO",
                pid=None,
                message=f"Scan completed: scanned={len(results)} stored={stored}",
                details_json=json.dumps(
                    {"scanned": len(results), "stored": stored, "highest": highest}
                ),
            )
        )
        db.commit()

        return ScanResponse(
            scanned=len(results),
            stored_detections=stored,
            highest_score=highest,
            results=results,
        )

    def scan_pid(self, db: Session, pid: int, request: ScanRequest) -> ProcessScanResult:
        analysis = self.analyze_process(pid, request)
        if analysis.process is None:
            return ProcessScanResult(
                pid=analysis.pid,
                process_name=analysis.process_name,
                risk=analysis.risk,
                antiforensics_band=analysis.af_band,
                errors=analysis.errors,
            )

        detection_id = None
        evidence_uuid = None
        if analysis.risk.risk_score >= request.min_score_to_store and analysis.risk.indicators:
            evidence_uuid, detection_id = self._persist(
                db,
                process=analysis.process,
                memory=analysis.memory,
                fd_targets=analysis.fd_targets,
                network=analysis.network,
                risk=analysis.risk,
                risk_dict=analysis.risk_dict,
                af_band=analysis.af_band,
                source="runtime_scan",
                detection_type="runtime_scan",
            )

        return ProcessScanResult(
            pid=pid,
            process_name=analysis.process_name,
            risk=analysis.risk,
            antiforensics_band=analysis.af_band,
            detection_id=detection_id,
            evidence_id=evidence_uuid,
            memory_available=analysis.memory_available,
            errors=analysis.errors,
        )

    def analyze_process(self, pid: int, request: ScanRequest) -> ProcessAnalysis:
        errors: list[str] = []
        process = self.process_collector.get_process(pid)
        if process is None:
            risk = RiskResultOut(
                risk_score=0,
                severity="INFO",
                indicators=[],
                explanation="Process not found during scan.",
                timestamp="",
            )
            return ProcessAnalysis(
                pid=pid,
                process_name="unknown",
                process=None,
                memory=None,
                fd_targets=[],
                network=None,
                risk=risk,
                risk_dict={},
                af_band="LOW",
                memory_available=False,
                errors=["Process not found"],
            )

        memory: ProcessMemoryResponse | None = None
        memory_available = False
        if request.include_memory:
            try:
                memory = self.memory_collector.collect(pid)
                memory_available = True
            except (FileNotFoundError, PermissionError, RuntimeError, OSError) as exc:
                errors.append(f"memory: {exc}")

        fd_targets: list[str] = []
        if request.include_fds:
            try:
                fd_targets = self.fd_collector.list_targets(pid)
            except (OSError, ValueError) as exc:
                errors.append(f"fds: {exc}")

        network: ProcessNetworkResponse | None = None
        if request.include_network:
            try:
                network = self.network_collector.collect(pid)
            except (FileNotFoundError, PermissionError, OSError) as exc:
                errors.append(f"network: {exc}")

        fileless = self.fileless_detector.analyze(process, memory, fd_targets)
        fileless_codes = {i.code for i in fileless}
        af_indicators, af_score, af_band = self.antiforensics_detector.analyze(
            process, memory, fileless_codes
        )
        related = fileless_codes | {i.code for i in af_indicators}
        net_indicators = self.network_detector.analyze(network, related)

        combined = self._merge_indicators(fileless, af_indicators, net_indicators)
        risk_dict = self.risk_engine.score(combined, antiforensics_score=af_score)
        risk = RiskResultOut(
            risk_score=risk_dict["risk_score"],
            severity=risk_dict["severity"],
            indicators=risk_dict["indicators"],
            explanation=risk_dict["explanation"],
            timestamp=risk_dict["timestamp"],
            antiforensics_score=risk_dict["antiforensics_score"],
            triggered_rules=[TriggeredRuleOut(**r) for r in risk_dict["triggered_rules"]],
            skipped_due_to_overlap=risk_dict["skipped_due_to_overlap"],
            disclaimer=risk_dict["disclaimer"],
        )

        return ProcessAnalysis(
            pid=pid,
            process_name=process.name,
            process=process,
            memory=memory,
            fd_targets=fd_targets,
            network=network,
            risk=risk,
            risk_dict=risk_dict,
            af_band=af_band,
            memory_available=memory_available,
            errors=errors,
        )

    def _persist(
        self,
        db: Session,
        *,
        process: ProcessDetail,
        memory: ProcessMemoryResponse | None,
        fd_targets: list[str],
        network: ProcessNetworkResponse | None,
        risk: RiskResultOut,
        risk_dict: dict[str, Any],
        af_band: str,
        source: str = "runtime_scan",
        detection_type: str = "runtime_scan",
        extra_payload: dict[str, Any] | None = None,
    ) -> tuple[str, int]:
        payload = self._build_payload(
            process=process,
            memory=memory,
            fd_targets=fd_targets,
            network=network,
            risk_dict=risk_dict,
            extra=extra_payload,
        )

        evidence = self.evidence_collector.collect(
            db,
            pid=process.pid,
            process_name=process.name,
            payload=payload,
            indicators=risk.indicators,
            risk_score=risk.risk_score,
            severity=risk.severity,
            source=source,
        )

        detection = Detection(
            pid=process.pid,
            ppid=process.ppid,
            process_name=process.name,
            exe=process.exe,
            cmdline=process.cmdline,
            detection_type=detection_type,
            severity=risk.severity,
            risk_score=float(risk.risk_score),
            antiforensics_score=float(risk.antiforensics_score),
            antiforensics_band=af_band,
            indicators_json=json.dumps(risk.indicators),
            explanation=risk.explanation,
            details_json=json.dumps(
                {
                    "triggered_rules": risk_dict.get("triggered_rules"),
                    "skipped_due_to_overlap": risk_dict.get("skipped_due_to_overlap"),
                    "all_indicator_codes": risk_dict.get("all_indicator_codes"),
                    "detection_type": detection_type,
                },
                default=str,
            ),
            status="open",
            evidence_id=evidence.id,
        )
        db.add(detection)
        db.add(
            SystemEvent(
                event_type="detection.generated",
                severity=risk.severity,
                pid=process.pid,
                message=f"Detection for pid={process.pid} score={risk.risk_score}",
                details_json=json.dumps(
                    {
                        "indicators": risk.indicators,
                        "evidence_id": evidence.evidence_id,
                        "detection_type": detection_type,
                    }
                ),
            )
        )
        if network and network.connection_count:
            db.add(
                SystemEvent(
                    event_type="network.observed",
                    severity="INFO",
                    pid=process.pid,
                    message=(
                        f"Network snapshot pid={process.pid} "
                        f"connections={network.connection_count}"
                    ),
                    details_json=json.dumps(
                        {
                            "established": network.established_count,
                            "listen": network.listen_count,
                        }
                    ),
                )
            )
        if memory and (
            memory.anonymous_executable_count or memory.writable_executable_count
        ):
            db.add(
                SystemEvent(
                    event_type="memory.suspicious",
                    severity=risk.severity,
                    pid=process.pid,
                    message=f"Suspicious memory mappings for pid={process.pid}",
                    details_json=json.dumps(
                        {
                            "anonymous_executable": memory.anonymous_executable_count,
                            "writable_executable": memory.writable_executable_count,
                        }
                    ),
                )
            )
        db.flush()
        return evidence.evidence_id, int(detection.id)

    @staticmethod
    def _build_payload(
        *,
        process: ProcessDetail,
        memory: ProcessMemoryResponse | None,
        fd_targets: list[str],
        network: ProcessNetworkResponse | None,
        risk_dict: dict[str, Any],
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "process": process.model_dump(),
            "memory_summary": None
            if memory is None
            else {
                "region_count": memory.region_count,
                "executable_count": memory.executable_count,
                "anonymous_executable_count": memory.anonymous_executable_count,
                "writable_executable_count": memory.writable_executable_count,
                "suspicious_regions": [
                    r.model_dump()
                    for r in memory.regions
                    if r.flag_anonymous_executable
                    or r.flag_writable_executable
                    or r.flag_memfd
                    or r.flag_deleted
                ][:50],
            },
            "file_descriptors_sample": fd_targets[:50],
            "network_summary": None
            if network is None
            else {
                "connection_count": network.connection_count,
                "established_count": network.established_count,
                "listen_count": network.listen_count,
                "connections": [c.model_dump() for c in network.connections[:50]],
            },
            "risk": risk_dict,
        }
        if extra:
            payload.update(extra)
        return payload

    def _resolve_pids(self, request: ScanRequest) -> list[int]:
        if request.pids:
            cleaned = sorted({int(p) for p in request.pids if int(p) >= 0})
            return cleaned[: request.max_processes]

        summaries = self.process_collector.list_processes()
        return [p.pid for p in summaries[: request.max_processes]]

    @staticmethod
    def _merge_indicators(*groups):
        merged = {}
        for group in groups:
            for item in group:
                merged.setdefault(item.code, item)
        return list(merged.values())
