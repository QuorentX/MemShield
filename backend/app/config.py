"""Application configuration for MemShield."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


# Repository root: backend/app/config.py -> parents[2] = MemShield/
_REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Runtime settings. Values can be overridden via environment variables."""

    model_config = SettingsConfigDict(
        env_prefix="MEMSHIELD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "MemShield"
    app_subtitle: str = (
        "Dynamic Runtime Memory Forensics & Anti-Forensics Detection"
    )
    version: str = "0.6.0"
    debug: bool = False

    # SQLite by default; DATABASE_URL can later point at PostgreSQL.
    # Example Postgres: postgresql+psycopg://user:pass@localhost/memshield
    database_url: str = f"sqlite:///{_REPO_ROOT / 'backend' / 'data' / 'memshield.db'}"

    evidence_dir: Path = _REPO_ROOT / "evidence"
    reports_dir: Path = _REPO_ROOT / "reports"

    # Supported platforms for full monitoring (Phase 1 still boots on others
    # with limited capability and a clear warning).
    supported_platforms: tuple[str, ...] = ("linux",)

    # Process listing safeguards
    max_processes_returned: int = 5000
    include_kernel_threads: bool = False

    # Scan defaults
    default_scan_max_processes: int = 100

    api_prefix: str = "/api"


@lru_cache
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
