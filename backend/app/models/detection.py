"""ORM model for detection results."""

from datetime import datetime

from sqlalchemy import DateTime, Float, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class Detection(Base):
    """Persisted detection produced by a scan."""

    __tablename__ = "detections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True,
    )
    pid: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    ppid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    process_name: Mapped[str] = mapped_column(String(255), nullable=False)
    exe: Mapped[str | None] = mapped_column(Text, nullable=True)
    cmdline: Mapped[str | None] = mapped_column(Text, nullable=True)

    detection_type: Mapped[str] = mapped_column(
        String(64), nullable=False, index=True, default="runtime_scan"
    )
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    antiforensics_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    antiforensics_band: Mapped[str] = mapped_column(String(32), nullable=False, default="LOW")

    indicators_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    details_json: Mapped[str] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open")
    evidence_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
