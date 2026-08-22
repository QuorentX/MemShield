"""Phase 3 tests: network, events, statistics, benign scenarios."""

from __future__ import annotations

import os

from app.detectors.network_detector import NetworkDetector
from app.schemas.network import NetworkConnection, ProcessNetworkResponse
from app.testsuites.benign_scenarios import BenignScenarioRunner


def test_network_detector_with_fileless_context():
    network = ProcessNetworkResponse(
        pid=1,
        connection_count=2,
        established_count=1,
        listen_count=1,
        connections=[
            NetworkConnection(status="LISTEN", local_port=4444, local_addr="0.0.0.0"),
            NetworkConnection(
                status="ESTABLISHED",
                remote_addr="10.0.0.2",
                remote_port=4444,
            ),
        ],
    )
    indicators = NetworkDetector().analyze(
        network, {"ANONYMOUS_EXECUTABLE_MEMORY", "DELETED_EXECUTABLE"}
    )
    assert any(i.code == "SUSPICIOUS_NETWORK_CONNECTION" for i in indicators)


def test_network_detector_quiet_without_context():
    network = ProcessNetworkResponse(
        pid=1,
        connection_count=1,
        established_count=1,
        listen_count=0,
        connections=[
            NetworkConnection(
                status="ESTABLISHED",
                remote_addr="1.1.1.1",
                remote_port=443,
            )
        ],
    )
    assert NetworkDetector().analyze(network, set()) == []


def test_benign_scenarios_all_pass():
    results = BenignScenarioRunner().run_all()
    failed = [r for r in results if not r.passed]
    assert not failed, [(r.test_id, r.expected_severity, r.actual_severity, r.risk_score) for r in failed]


def test_process_network_endpoint(client):
    pid = os.getpid()
    response = client.get(f"/api/processes/{pid}/network")
    assert response.status_code == 200
    data = response.json()
    assert data["pid"] == pid
    assert "connections" in data


def test_statistics_endpoint(client):
    response = client.get("/api/statistics")
    assert response.status_code == 200
    data = response.json()
    assert "total_processes" in data
    assert "severity_distribution" in data
    assert data["total_processes"] > 0


def test_events_and_timeline_after_scan(client):
    # Ensure at least one event exists
    client.post("/api/scan", json={"max_processes": 2, "min_score_to_store": 100})
    events = client.get("/api/events").json()
    assert isinstance(events, list)
    assert any(e["event_type"] == "scan.completed" for e in events)

    timeline = client.get("/api/timeline").json()
    assert "events" in timeline
    assert timeline["total"] >= 1


def test_event_not_found(client):
    assert client.get("/api/events/999999").status_code == 404


def test_scenarios_api(client):
    response = client.post("/api/tests/scenarios")
    assert response.status_code == 200
    body = response.json()
    assert body["total"] >= 4
    assert body["failed"] == 0
    assert body["passed"] == body["total"]
