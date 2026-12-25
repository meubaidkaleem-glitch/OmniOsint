"""Monitoring (Phase 11): watches, their runs and the alerts they raise.

A watch belongs to one case and is run on its owner's behalf: each run is an
ordinary collection request in the case, so quotas, rate limits, circuit
breakers, scopes and the audit trail apply as to any other collection. When
the run's jobs finish, what each source reported is compared with what it
reported in the watch's previous run; a difference raises an alert that cites
both observations.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from omniosint.core.ids import uuid7
from omniosint.database.base import Base

WATCH_KINDS = ("indicator", "lookalikes", "feed")
RUN_STATUSES = ("collecting", "evaluated", "skipped", "failed")
ALERT_SEVERITIES = ("low", "medium", "high")
ALERT_STATUSES = ("open", "acknowledged", "suppressed")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


def _now() -> Any:
    return mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class Watch(Base):
    __tablename__ = "watches"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    input_text: Mapped[str] = mapped_column(String(4000), nullable=False)
    indicator_type: Mapped[str] = mapped_column(String(32), nullable=False)
    indicator_value: Mapped[str] = mapped_column(String(4000), nullable=False)
    # Providers to ask; None lets the planner choose the free ones it would
    # choose for a manual collection.
    providers: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    # Kind-specific settings, e.g. the keywords a feed item must contain.
    options: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    interval_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    # Channels told about new alerts at or above notify_min_severity.
    notify: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    notify_min_severity: Mapped[str] = mapped_column(
        String(8), nullable=False, server_default=text("'medium'")
    )
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    # Why the scheduler stopped running the watch, if it did.
    paused_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    runs: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (
        CheckConstraint(_in("kind", WATCH_KINDS), name="kind_valid"),
        CheckConstraint(_in("notify_min_severity", ALERT_SEVERITIES), name="severity_valid"),
        CheckConstraint("interval_minutes > 0", name="interval_positive"),
        Index("ix_watches_investigation_id", "investigation_id"),
        Index("ix_watches_next_run_at", "next_run_at", postgresql_where=text("enabled")),
    )


class WatchRun(Base):
    __tablename__ = "watch_runs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    watch_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("watches.id", ondelete="CASCADE"), nullable=False
    )
    request_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("collection_requests.id", ondelete="SET NULL"), nullable=True
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Evidence the run produced, by series ("provider|source|kind|entity").
    observations: Mapped[dict[str, list[str]]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    changes: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    alerts: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    started_at: Mapped[datetime] = _now()
    evaluated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(_in("status", RUN_STATUSES), name="status_valid"),
        Index("ix_watch_runs_watch_id_started_at", "watch_id", "started_at"),
        Index("ix_watch_runs_collecting", "status", postgresql_where=text("status = 'collecting'")),
    )


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    watch_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("watches.id", ondelete="CASCADE"), nullable=False
    )
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("watch_runs.id", ondelete="SET NULL"), nullable=True
    )
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )
    entity_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("entities.id", ondelete="SET NULL"), nullable=True
    )
    series: Mapped[str] = mapped_column(String(512), nullable=False)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    kind: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(8), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    earlier_evidence_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("evidence.id", ondelete="SET NULL"), nullable=True
    )
    later_evidence_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("evidence.id", ondelete="SET NULL"), nullable=True
    )
    earlier_collected_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    later_collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # The comparison as computed when the alert was raised.
    changes: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    is_simulated: Mapped[bool] = mapped_column(Boolean, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'open'"))
    status_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    status_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Suppressing an alert also suppresses new alerts of its series until then.
    suppressed_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # One entry per channel: {"channel", "status", "at", "detail"}.
    notifications: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    created_at: Mapped[datetime] = _now()

    __table_args__ = (
        CheckConstraint(_in("severity", ALERT_SEVERITIES), name="severity_valid"),
        CheckConstraint(_in("status", ALERT_STATUSES), name="status_valid"),
        Index("ix_alerts_investigation_id_created_at", "investigation_id", "created_at"),
        Index("ix_alerts_watch_id_series", "watch_id", "series"),
        Index("ix_alerts_open", "status", postgresql_where=text("status = 'open'")),
    )
