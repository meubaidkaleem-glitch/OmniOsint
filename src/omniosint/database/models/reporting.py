"""Generated reports (Phase 13).

A report is a file rendered from a case at one moment: HTML, PDF, JSON, CSV or
a STIX 2.1 bundle. The bytes are kept encrypted in the report store under the
SHA-256 recorded here, so a downloaded copy can always be checked against the
record and the audit trail. Reports are deleted with their case.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from omniosint.core.ids import uuid7
from omniosint.database.base import Base

REPORT_TYPES = ("summary", "findings", "evidence", "entities", "collection")
REPORT_FORMATS = ("html", "pdf", "json", "csv", "stix")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )
    report_type: Mapped[str] = mapped_column(String(32), nullable=False)
    format: Mapped[str] = mapped_column(String(8), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    parameters: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    media_type: Mapped[str] = mapped_column(String(100), nullable=False)
    file_name: Mapped[str] = mapped_column(String(200), nullable=False)
    evidence_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    includes_simulated: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    generated_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    generated_by_label: Mapped[str] = mapped_column(String(150), nullable=False)
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(_in("report_type", REPORT_TYPES), name="type_valid"),
        CheckConstraint(_in("format", REPORT_FORMATS), name="format_valid"),
        Index("ix_reports_case_generated", "investigation_id", "generated_at"),
        Index("ix_reports_generated", "generated_at"),
    )
