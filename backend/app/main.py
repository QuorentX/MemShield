"""
MemShield FastAPI application entrypoint (Phase 6).

Defensive runtime monitoring and indicator detection only — no command
execution, no memory content dumps, no malware simulation payloads.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api import api_router
from app.config import get_settings
from app.database import init_db
from app.utils.platform import check_platform_support

logger = logging.getLogger("memshield")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize database and log platform compatibility on startup."""
    settings = get_settings()
    logging.basicConfig(
        level=logging.DEBUG if settings.debug else logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    status = check_platform_support(settings.supported_platforms)
    if not status.supported:
        logger.warning(status.message)
    else:
        logger.info(status.message)

    init_db()
    logger.info("MemShield %s started (database ready)", settings.version)
    yield
    logger.info("MemShield shutting down")


def create_app() -> FastAPI:
    """Application factory."""
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        description=settings.app_subtitle,
        version=__version__,
        lifespan=lifespan,
    )

    # Local dashboard development (Phase 8 frontend). Tighten for production.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )

    app.include_router(api_router, prefix=settings.api_prefix)

    @app.get("/")
    def root():
        return {
            "app": settings.app_name,
            "subtitle": settings.app_subtitle,
            "version": __version__,
            "phase": 6,
            "docs": "/docs",
            "health": f"{settings.api_prefix}/health",
        }

    return app


app = create_app()
