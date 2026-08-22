"""Process snapshot ORM model (Phase 1 persistence foundation)."""

from datetime import datetime

from sqlalchemy import DateTime, Float, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class ProcessSnapshot(Base):
    """
    Point-in-time process record collected during a scan.

    Designed for SQLite now; column types remain portable for PostgreSQL later.
    """

    __tablename__ = "process_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True,
    )
    pid: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    ppid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    username: Mapped[str | None] = mapped_column(String(255), nullable=True)
    uid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    exe: Mapped[str | None] = mapped_column(Text, nullable=True)
    cmdline: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    create_time: Mapped[float | None] = mapped_column(Float, nullable=True)
    cpu_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_rss: Mapped[int | None] = mapped_column(Integer, nullable=True)
