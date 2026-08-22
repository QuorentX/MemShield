"""Thin service layer used by API routers."""

from app.collectors.memory_collector import MemoryMapCollector
from app.collectors.network_collector import NetworkCollector
from app.collectors.process_collector import ProcessCollector
from app.collectors.system_collector import SystemCollector
from app.schemas.memory import ProcessMemoryResponse
from app.schemas.network import ProcessNetworkResponse
from app.schemas.process import ProcessDetail, ProcessSummary
from app.schemas.system import SystemInfoResponse


class MonitoringService:
    """Facade over collectors for the REST API."""

    def __init__(
        self,
        system_collector: SystemCollector | None = None,
        process_collector: ProcessCollector | None = None,
        memory_collector: MemoryMapCollector | None = None,
        network_collector: NetworkCollector | None = None,
    ) -> None:
        self.system_collector = system_collector or SystemCollector()
        self.process_collector = process_collector or ProcessCollector()
        self.memory_collector = memory_collector or MemoryMapCollector()
        self.network_collector = network_collector or NetworkCollector()

    def get_system_info(self) -> SystemInfoResponse:
        return self.system_collector.collect()

    def list_processes(self) -> list[ProcessSummary]:
        return self.process_collector.list_processes()

    def get_process(self, pid: int) -> ProcessDetail | None:
        return self.process_collector.get_process(pid)

    def get_process_memory(self, pid: int) -> ProcessMemoryResponse:
        return self.memory_collector.collect(pid)

    def get_process_network(self, pid: int) -> ProcessNetworkResponse:
        return self.network_collector.collect(pid)
