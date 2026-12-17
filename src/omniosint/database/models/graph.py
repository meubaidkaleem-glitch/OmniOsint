"""The relationship graph: typed edges between entities, the evidence behind
them, analyst decisions, entity resolution, confidence and saved graphs.

Entities stay the nodes (``entities``); this module adds what connects them.
A relationship's status is never stored as a fact: it is derived each time
from the evidence the reader may see (``candidate``, ``observed``,
``supported``), unless an analyst recorded a decision (``verified``,
``conflicting``, ``rejected``, ``needs_review``), which is kept with its
history in ``relationship_reviews``.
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
    PrimaryKeyConstraint,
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

RELATIONSHIP_ORIGINS = ("evidence", "analyst")
# Decisions an analyst can record; ``cleared`` withdraws the last one, so the
# status is derived from the evidence again.
RELATIONSHIP_DECISIONS = ("verified", "conflicting", "rejected", "needs_review")
RELATIONSHIP_REVIEW_DECISIONS = (*RELATIONSHIP_DECISIONS, "cleared")
CANDIDATE_STATUSES = ("pending", "merged", "rejected", "unmerged")
CONFIDENCE_TARGETS = ("relationship", "entity", "source")
CONFIDENCE_DIMENSIONS = (
    "source_reliability",
    "identity_match",
    "relationship",
    "factual_verification",
    "freshness",
    "completeness",
)
CONFIDENCE_VALUES = ("high", "medium", "low", "unknown")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


class Relationship(Base):
    """A typed, directed edge: ``source`` --type--> ``target``.

    One row per (source, target, type), however many observations report it.
    ``investigation_id`` is the case an analyst asserted it in; edges that
    providers reported have none and are seen through their evidence.
    """

    __tablename__ = "relationships"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    source_entity_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("entities.id", ondelete="RESTRICT"), nullable=False
    )
    target_entity_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("entities.id", ondelete="RESTRICT"), nullable=False
    )
    type: Mapped[str] = mapped_column(String(64), nullable=False)
    origin: Mapped[str] = mapped_column(String(16), nullable=False)
    is_inferred: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    decision: Mapped[str | None] = mapped_column(String(16), nullable=True)
    investigation_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True
    )
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    created_by_label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (
        # A reported edge is one row; each case's assertion of it is its own row,
        # so asserting never reveals or changes what another case recorded.
        Index(
            "ux_relationships_reported",
            "source_entity_id",
            "target_entity_id",
            "type",
            unique=True,
            postgresql_where=text("origin = 'evidence'"),
        ),
        Index(
            "ux_relationships_asserted",
            "source_entity_id",
            "target_entity_id",
            "type",
            "investigation_id",
            unique=True,
            postgresql_where=text("origin = 'analyst'"),
        ),
        CheckConstraint("source_entity_id <> target_entity_id", name="not_a_loop"),
        CheckConstraint("type ~ '^[a-z][a-z0-9_]{0,63}$'", name="type_valid"),
        CheckConstraint(_in("origin", RELATIONSHIP_ORIGINS), name="origin_valid"),
        CheckConstraint(
            "decision IS NULL OR " + _in("decision", RELATIONSHIP_DECISIONS),
            name="decision_valid",
        ),
        Index("ix_relationships_source_entity_id", "source_entity_id"),
        Index("ix_relationships_target_entity_id", "target_entity_id"),
        Index("ix_relationships_investigation_id", "investigation_id"),
    )


class RelationshipEvidence(Base):
    """Evidence that reports a relationship. Removed with the evidence when
    retention purges it."""

    __tablename__ = "relationship_evidence"

    relationship_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("relationships.id", ondelete="CASCADE"), nullable=False
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        PrimaryKeyConstraint("relationship_id", "evidence_id"),
        Index("ix_relationship_evidence_evidence_id", "evidence_id"),
    )


class RelationshipReview(Base):
    """An analyst's decision about a relationship. Append-only; the latest is
    current and is copied to ``relationships.decision``."""

    __tablename__ = "relationship_reviews"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    relationship_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("relationships.id", ondelete="CASCADE"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    decision: Mapped[str] = mapped_column(String(16), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_ids: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    reviewer_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    reviewer_label: Mapped[str] = mapped_column(String(128), nullable=False)
    reviewed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(_in("decision", RELATIONSHIP_REVIEW_DECISIONS), name="decision_valid"),
        CheckConstraint("length(trim(rationale)) > 0", name="rationale_given"),
        Index(
            "ix_relationship_reviews_relationship_id_reviewed_at",
            "relationship_id",
            "reviewed_at",
        ),
    )


class EntityCandidate(Base):
    """A pair of entities that may be the same thing, awaiting an analyst.

    ``entity_a_id`` sorts before ``entity_b_id`` so a pair is stored once.
    Nothing is merged until an analyst confirms it with a rationale and
    evidence; merging sets ``entities.merged_into_id`` on the other entity.
    """

    __tablename__ = "entity_candidates"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    entity_a_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("entities.id", ondelete="RESTRICT"), nullable=False
    )
    entity_b_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("entities.id", ondelete="RESTRICT"), nullable=False
    )
    rule: Mapped[str] = mapped_column(String(64), nullable=False)
    features: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default="pending")
    investigation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    proposed_by_label: Mapped[str] = mapped_column(String(128), nullable=False)
    proposed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    survivor_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    evidence_ids: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_by_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    reviewed_by_label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint("entity_a_id", "entity_b_id", name="uq_entity_candidates_pair"),
        CheckConstraint("entity_a_id < entity_b_id", name="pair_ordered"),
        CheckConstraint(_in("status", CANDIDATE_STATUSES), name="status_valid"),
        Index("ix_entity_candidates_entity_b_id", "entity_b_id"),
        Index("ix_entity_candidates_status", "status"),
    )


class ConfidenceAssessment(Base):
    """An analyst's assessment of one confidence dimension of one target.
    Append-only; the latest per target and dimension is current. Dimensions
    are never blended into one score."""

    __tablename__ = "confidence_assessments"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    target_type: Mapped[str] = mapped_column(String(16), nullable=False)
    target_id: Mapped[str] = mapped_column(String(64), nullable=False)
    dimension: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[str] = mapped_column(String(16), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    investigation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    assessed_by_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    assessed_by_label: Mapped[str] = mapped_column(String(128), nullable=False)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(_in("target_type", CONFIDENCE_TARGETS), name="target_type_valid"),
        CheckConstraint(_in("dimension", CONFIDENCE_DIMENSIONS), name="dimension_valid"),
        CheckConstraint(_in("value", CONFIDENCE_VALUES), name="value_valid"),
        CheckConstraint("length(trim(rationale)) > 0", name="rationale_given"),
        Index(
            "ix_confidence_assessments_target",
            "target_type",
            "target_id",
            "dimension",
            "assessed_at",
        ),
    )


class GraphSnapshot(Base):
    """A saved view of a case graph: the nodes and edges as they were, the
    filters used and the layout. Purged with the case."""

    __tablename__ = "graph_snapshots"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid7)
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )
    label: Mapped[str] = mapped_column(String(200), nullable=False)
    stats: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    content: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    created_by_label: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("length(trim(label)) > 0", name="label_given"),
        Index("ix_graph_snapshots_investigation_id_created_at", "investigation_id", "created_at"),
    )
