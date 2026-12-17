"""Investigations (cases) and the analyst work that belongs to them.

Entities and evidence are global: a case refers to them, it does not own
them. What a case owns (members, scope links, indicators, attachments,
findings, notes) goes with it when it is purged after deletion; its
collection history is kept and only loses the link.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Sequence,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from omniosint.core.ids import uuid7
from omniosint.database.base import Base
from omniosint.indicators.types import IndicatorType

CASE_STATUSES = (
    "draft",
    "planned",
    "running",
    "paused",
    "awaiting_review",
    "completed",
    "archived",
)
CASE_ROLES = ("owner", "editor", "viewer")
FINDING_STATUSES = ("candidate", "needs_review", "supported", "rejected")
FINDING_SEVERITIES = ("info", "low", "medium", "high", "critical")
# What a finding states: a general conclusion; that a product or version
# affected by a vulnerability was observed (the vulnerability itself is not
# confirmed); or that the vulnerability was verified (evidence reviewed as
# verified shows it).
FINDING_KINDS = ("general", "product_observed", "vulnerability_verified")
NOTE_TARGETS = ("investigation", "indicator", "evidence", "finding", "entity")
REVIEW_STATUSES = ("unverified", "corroborated", "verified", "disputed")
ATTACHMENT_REASONS = ("collected", "reused", "attached")
INDICATOR_TYPES = tuple(item.value for item in IndicatorType)

# Numbers the human-readable case reference (CASE-2026-0001). A sequence never
# hands out a number twice, even when a transaction rolls back.
CASE_NUMBER = Sequence("investigation_case_number", metadata=Base.metadata)


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    case_ref: Mapped[str] = mapped_column(String(32), nullable=False, unique=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    objective: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, server_default="draft")
    status_changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    tags: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    duplicated_from_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    purge_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(_in("status", CASE_STATUSES), name="status_valid"),
        CheckConstraint("length(trim(title)) > 0", name="title_given"),
        CheckConstraint("jsonb_typeof(tags) = 'array'", name="tags_is_array"),
        CheckConstraint(
            "(deleted_at IS NULL) = (purge_after IS NULL)", name="deletion_has_purge_date"
        ),
        Index("ix_investigations_created_at_id", "created_at", "id"),
        Index("ix_investigations_status", "status"),
        Index("ix_investigations_assignee_id", "assignee_id"),
        Index("ix_investigations_purge_after", "purge_after"),
        Index(
            "ix_investigations_tags",
            "tags",
            postgresql_using="gin",
            postgresql_ops={"tags": "jsonb_path_ops"},
        ),
    )


class InvestigationMember(Base):
    """Who may open a case, and what they may do in it."""

    __tablename__ = "investigation_members"

    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("investigations.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    added_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(_in("role", CASE_ROLES), name="role_valid"),
        Index("ix_investigation_members_user_id", "user_id"),
    )


class InvestigationScope(Base):
    """A recorded scope that authorises active work in a case."""

    __tablename__ = "investigation_scopes"

    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("investigations.id", ondelete="CASCADE"), primary_key=True
    )
    scope_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("scopes.id", ondelete="RESTRICT"), primary_key=True
    )
    added_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Indicator(Base):
    """An input indicator of a case, as entered and as it was read."""

    __tablename__ = "indicators"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )
    input_text: Mapped[str] = mapped_column(Text, nullable=False)
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[str] = mapped_column(String(2048), nullable=False)
    display: Mapped[str] = mapped_column(String(2048), nullable=False)
    entity_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("entities.id", ondelete="RESTRICT"), nullable=True
    )
    readings: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(_in("type", INDICATOR_TYPES), name="type_valid"),
        UniqueConstraint("investigation_id", "type", "value", name="uq_indicators_case_value"),
    )


class InvestigationEvidence(Base):
    """Evidence attached to a case: collected for it, reused from an earlier
    identical call, or attached by an analyst."""

    __tablename__ = "investigation_evidence"

    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("investigations.id", ondelete="CASCADE"), primary_key=True
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("evidence.id", ondelete="CASCADE"), primary_key=True
    )
    reason: Mapped[str] = mapped_column(String(16), nullable=False)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    added_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(_in("reason", ATTACHMENT_REASONS), name="reason_valid"),
        Index("ix_investigation_evidence_evidence_id", "evidence_id"),
    )


class Finding(Base):
    """A conclusion an analyst states in a case, backed by evidence."""

    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, server_default="info")
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default="candidate")
    kind: Mapped[str] = mapped_column(String(32), nullable=False, server_default="general")
    # The vulnerability identifier a product_observed or vulnerability_verified
    # finding is about (CVE-..., GHSA-...).
    vulnerability: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(_in("status", FINDING_STATUSES), name="status_valid"),
        CheckConstraint(_in("severity", FINDING_SEVERITIES), name="severity_valid"),
        CheckConstraint(_in("kind", FINDING_KINDS), name="kind_valid"),
        CheckConstraint(
            "kind = 'general' OR vulnerability IS NOT NULL", name="vulnerability_named"
        ),
        CheckConstraint("length(trim(title)) > 0", name="title_given"),
        Index("ix_findings_investigation_id_created_at", "investigation_id", "created_at"),
        Index("ix_findings_created_at", "created_at"),
        Index("ix_findings_vulnerability", "vulnerability"),
    )


class FindingEvidence(Base):
    __tablename__ = "finding_evidence"

    finding_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("evidence.id", ondelete="CASCADE"), primary_key=True
    )
    added_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (Index("ix_finding_evidence_evidence_id", "evidence_id"),)


class AnalystNote(Base):
    """A note on a case, or on something in it (indicator, evidence, finding, entity)."""

    __tablename__ = "analyst_notes"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )
    target_type: Mapped[str] = mapped_column(String(16), nullable=False)
    target_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    author_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    author_label: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(_in("target_type", NOTE_TARGETS), name="target_type_valid"),
        CheckConstraint("length(trim(body)) > 0", name="body_given"),
        Index("ix_analyst_notes_investigation_id_created_at", "investigation_id", "created_at"),
        Index("ix_analyst_notes_target", "target_type", "target_id"),
    )


class EvidenceReview(Base):
    """An analyst's verification of one piece of evidence. Append-only.

    Evidence itself is never changed, so its current verification status is
    the latest review. Like audit events, the table has no foreign keys to
    users or cases: a review must outlive what it refers to unchanged.
    """

    __tablename__ = "evidence_reviews"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    reviewer_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    reviewer_label: Mapped[str] = mapped_column(String(128), nullable=False)
    reviewed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(_in("status", REVIEW_STATUSES), name="status_valid"),
        CheckConstraint("length(trim(rationale)) > 0", name="rationale_given"),
        Index("ix_evidence_reviews_evidence_id_reviewed_at", "evidence_id", "reviewed_at"),
    )
