"""API routers package."""

from fastapi import APIRouter

from app.api import (
    demo,
    detections,
    ebpf,
    evidence,
    events,
    forensics,
    health,
    processes,
    reports,
    scan,
    scenarios,
    statistics,
    system,
)

api_router = APIRouter()
api_router.include_router(health.router, tags=["health"])
api_router.include_router(system.router, tags=["system"])
api_router.include_router(processes.router, tags=["processes"])
api_router.include_router(detections.router, tags=["detections"])
api_router.include_router(scan.router, tags=["scan"])
api_router.include_router(demo.router, tags=["demo"])
api_router.include_router(evidence.router, tags=["evidence"])
api_router.include_router(forensics.router, tags=["forensics"])
api_router.include_router(reports.router, tags=["reports"])
api_router.include_router(ebpf.router, tags=["ebpf"])
api_router.include_router(events.router, tags=["events"])
api_router.include_router(statistics.router, tags=["statistics"])
api_router.include_router(scenarios.router, tags=["tests"])
