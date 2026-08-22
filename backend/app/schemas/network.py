"""Network-related Pydantic schemas."""

from pydantic import BaseModel, Field


class NetworkConnection(BaseModel):
    fd: int | None = None
    family: str | None = None
    type: str | None = None
    local_addr: str | None = None
    local_port: int | None = None
    remote_addr: str | None = None
    remote_port: int | None = None
    status: str | None = None


class ProcessNetworkResponse(BaseModel):
    pid: int
    connection_count: int
    established_count: int
    listen_count: int
    connections: list[NetworkConnection] = Field(default_factory=list)
    access_restricted: bool = False
    note: str = ""
