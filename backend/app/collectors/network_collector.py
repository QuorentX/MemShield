"""
Network connection collector — defensive observation via psutil.

Does not capture payloads or manipulate sockets.
"""

from __future__ import annotations

import logging
from typing import Any

import psutil

from app.schemas.network import NetworkConnection, ProcessNetworkResponse

logger = logging.getLogger(__name__)


class NetworkCollector:
    """Collect process network connection metadata."""

    def collect(self, pid: int, limit: int = 200) -> ProcessNetworkResponse:
        if pid < 0:
            raise ValueError("PID must be a non-negative integer")

        try:
            proc = psutil.Process(pid)
        except psutil.NoSuchProcess as exc:
            raise FileNotFoundError(f"Process {pid} not found") from exc

        connections: list[NetworkConnection] = []
        access_restricted = False

        try:
            # psutil 6+: net_connections; older: connections
            if hasattr(proc, "net_connections"):
                raw = proc.net_connections(kind="inet")
            else:
                raw = proc.connections(kind="inet")
        except psutil.AccessDenied:
            access_restricted = True
            raw = []
        except psutil.NoSuchProcess as exc:
            raise FileNotFoundError(f"Process {pid} not found") from exc

        for conn in raw[:limit]:
            connections.append(self._to_model(conn))

        established = sum(1 for c in connections if (c.status or "").upper() == "ESTABLISHED")
        listen = sum(1 for c in connections if (c.status or "").upper() == "LISTEN")

        return ProcessNetworkResponse(
            pid=pid,
            connection_count=len(connections),
            established_count=established,
            listen_count=listen,
            connections=connections,
            access_restricted=access_restricted,
            note=(
                "Connection metadata only. Indicators derived from this data are "
                "suspicion signals, not proof of malice."
            ),
        )

    @staticmethod
    def _to_model(conn: Any) -> NetworkConnection:
        laddr = getattr(conn, "laddr", None)
        raddr = getattr(conn, "raddr", None)
        family = getattr(conn, "family", None)
        type_ = getattr(conn, "type", None)

        family_name = None
        if family is not None:
            family_name = getattr(family, "name", str(family))
        type_name = None
        if type_ is not None:
            type_name = getattr(type_, "name", str(type_))

        return NetworkConnection(
            fd=getattr(conn, "fd", None),
            family=family_name,
            type=type_name,
            local_addr=getattr(laddr, "ip", None) if laddr else None,
            local_port=getattr(laddr, "port", None) if laddr else None,
            remote_addr=getattr(raddr, "ip", None) if raddr else None,
            remote_port=getattr(raddr, "port", None) if raddr else None,
            status=getattr(conn, "status", None),
        )
