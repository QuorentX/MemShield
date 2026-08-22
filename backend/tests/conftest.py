"""Shared pytest fixtures for MemShield Phase 1 tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import create_app


SAMPLE_MAPS = """\
00400000-00401000 r-xp 00000000 08:01 12345   /usr/bin/python3.12
00600000-00601000 r--p 00000000 08:01 12345   /usr/bin/python3.12
00601000-00602000 rw-p 00001000 08:01 12345   /usr/bin/python3.12
7f0000000000-7f0000001000 r-xp 00000000 00:00 0
7f0000001000-7f0000002000 rwxp 00000000 00:00 0
7f0000002000-7f0000003000 r-xp 00000000 00:01 99  /memfd:payload (deleted)
7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0   [stack]
7fffffe00000-7fffffe01000 r-xp 00000000 00:00 0   [vdso]
"""


@pytest.fixture()
def sample_maps_text() -> str:
    return SAMPLE_MAPS


@pytest.fixture()
def db_session():
    """In-memory SQLite session for isolated database tests."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def client(db_session):
    """FastAPI TestClient with overridden DB dependency."""
    app = create_app()

    def _override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
