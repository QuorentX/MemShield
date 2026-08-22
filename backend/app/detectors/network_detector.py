"""
Network indicator detector (defensive heuristics).

Flags unusual network activity especially when combined with fileless signals.
"""

from __future__ import annotations

from app.detectors.indicators import TriggeredIndicator
from app.schemas.network import ProcessNetworkResponse

# High ports often used by ad-hoc listeners; alone they are weak signals.
_SENSITIVE_REMOTE_PORTS = {4444, 5555, 6666, 1337, 31337, 8081, 4443}


class NetworkDetector:
    """Detect suspicious network indicators from connection metadata."""

    def analyze(
        self,
        network: ProcessNetworkResponse | None,
        related_codes: set[str] | None = None,
    ) -> list[TriggeredIndicator]:
        if network is None or network.connection_count == 0:
            return []

        related_codes = related_codes or set()
        fileless_context = bool(
            related_codes.intersection(
                {
                    "ANONYMOUS_EXECUTABLE_MEMORY",
                    "RWX_MEMORY",
                    "MEMFD_EXECUTABLE",
                    "DELETED_EXECUTABLE",
                    "UNEXPECTED_EXECUTABLE_PATH",
                    "MEMORY_ONLY_EXECUTABLE",
                }
            )
        )

        reasons: list[str] = []
        details: dict = {
            "connection_count": network.connection_count,
            "established": network.established_count,
            "listen": network.listen_count,
        }

        # Many concurrent remotes can be noteworthy with fileless context
        remote_peers = {
            (c.remote_addr, c.remote_port)
            for c in network.connections
            if c.remote_addr and c.status and c.status.upper() == "ESTABLISHED"
        }
        if fileless_context and len(remote_peers) >= 3:
            reasons.append(f"{len(remote_peers)} established remote peers with fileless context")

        suspicious_ports = []
        for conn in network.connections:
            port = conn.remote_port or conn.local_port
            if port in _SENSITIVE_REMOTE_PORTS:
                suspicious_ports.append(port)
        if suspicious_ports:
            reasons.append(f"connections involving commonly abused ports: {sorted(set(suspicious_ports))}")
            details["ports"] = sorted(set(suspicious_ports))

        # Listening socket + deleted/memfd/anon indicators
        if fileless_context and network.listen_count > 0:
            reasons.append("listening socket present alongside fileless/memory indicators")

        # Established outbound with deleted executable context
        if (
            "DELETED_EXECUTABLE" in related_codes
            or "DELETED_EXECUTABLE_RUNNING" in related_codes
        ) and network.established_count > 0:
            reasons.append("established connections while deleted-executable indicator is present")

        if not reasons:
            return []

        return [
            TriggeredIndicator.from_code(
                "SUSPICIOUS_NETWORK_CONNECTION",
                "; ".join(reasons),
                details,
            )
        ]
