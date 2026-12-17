"""The relationship graph: relationships and the evidence behind them, analyst
decisions, entity resolution candidates, confidence assessments and graph
snapshots. Relationships already reported by stored evidence are created.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-17
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Analyst decisions and assessments are append-only, like evidence reviews.
_APPEND_ONLY = ("relationship_reviews", "confidence_assessments")

# Relations that are a provider's inference rather than an observation, as
# they were named when this migration was written.
_INFERRED = ("reported_vulnerability", "candidate_account")

# Every "related" entry of stored evidence that names a registered entity
# becomes an edge from the evidence's entity to that entity.
_BACKFILL_EDGES = """
INSERT INTO relationships (id, source_entity_id, target_entity_id, type, origin, is_inferred)
SELECT DISTINCT ON (e.entity_id, (item->>'entity_id')::uuid, item->>'relation')
       gen_random_uuid(), e.entity_id, (item->>'entity_id')::uuid, item->>'relation',
       'evidence', (item->>'relation') IN ({inferred})
FROM evidence e
CROSS JOIN LATERAL jsonb_array_elements(
    CASE WHEN jsonb_typeof(e.normalized->'related') = 'array'
         THEN e.normalized->'related' ELSE '[]'::jsonb END
) AS item
WHERE item ? 'entity_id'
  AND (item->>'relation') ~ '^[a-z][a-z0-9_]{{0,63}}$'
  AND (item->>'entity_id')::uuid <> e.entity_id
  AND EXISTS (SELECT 1 FROM entities t WHERE t.id = (item->>'entity_id')::uuid)
ON CONFLICT (source_entity_id, target_entity_id, type) WHERE origin = 'evidence' DO NOTHING
"""

_BACKFILL_EVIDENCE = """
INSERT INTO relationship_evidence (relationship_id, evidence_id)
SELECT DISTINCT r.id, e.id
FROM evidence e
CROSS JOIN LATERAL jsonb_array_elements(
    CASE WHEN jsonb_typeof(e.normalized->'related') = 'array'
         THEN e.normalized->'related' ELSE '[]'::jsonb END
) AS item
JOIN relationships r
  ON r.source_entity_id = e.entity_id
 AND r.target_entity_id::text = item->>'entity_id'
 AND r.type = item->>'relation'
 AND r.origin = 'evidence'
WHERE item ? 'entity_id'
ON CONFLICT DO NOTHING
"""


def upgrade() -> None:
    op.create_table(
        "relationships",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("source_entity_id", sa.Uuid(), nullable=False),
        sa.Column("target_entity_id", sa.Uuid(), nullable=False),
        sa.Column("type", sa.String(length=64), nullable=False),
        sa.Column("origin", sa.String(length=16), nullable=False),
        sa.Column("is_inferred", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("decision", sa.String(length=16), nullable=True),
        sa.Column("investigation_id", sa.Uuid(), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_by_id", sa.Uuid(), nullable=True),
        sa.Column("created_by_label", sa.String(length=128), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "source_entity_id <> target_entity_id", name=op.f("ck_relationships_not_a_loop")
        ),
        sa.CheckConstraint(
            "type ~ '^[a-z][a-z0-9_]{0,63}$'", name=op.f("ck_relationships_type_valid")
        ),
        sa.CheckConstraint(
            "origin IN ('evidence', 'analyst')", name=op.f("ck_relationships_origin_valid")
        ),
        sa.CheckConstraint(
            "decision IS NULL OR decision IN "
            "('verified', 'conflicting', 'rejected', 'needs_review')",
            name=op.f("ck_relationships_decision_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["source_entity_id"],
            ["entities.id"],
            name=op.f("fk_relationships_source_entity_id_entities"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["target_entity_id"],
            ["entities.id"],
            name=op.f("fk_relationships_target_entity_id_entities"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"],
            ["investigations.id"],
            name=op.f("fk_relationships_investigation_id_investigations"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_relationships")),
    )
    op.create_index(
        "ux_relationships_reported",
        "relationships",
        ["source_entity_id", "target_entity_id", "type"],
        unique=True,
        postgresql_where=sa.text("origin = 'evidence'"),
    )
    op.create_index(
        "ux_relationships_asserted",
        "relationships",
        ["source_entity_id", "target_entity_id", "type", "investigation_id"],
        unique=True,
        postgresql_where=sa.text("origin = 'analyst'"),
    )
    op.create_index(
        "ix_relationships_source_entity_id", "relationships", ["source_entity_id"], unique=False
    )
    op.create_index(
        "ix_relationships_target_entity_id", "relationships", ["target_entity_id"], unique=False
    )
    op.create_index(
        "ix_relationships_investigation_id", "relationships", ["investigation_id"], unique=False
    )

    op.create_table(
        "relationship_evidence",
        sa.Column("relationship_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["relationship_id"],
            ["relationships.id"],
            name=op.f("fk_relationship_evidence_relationship_id_relationships"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["evidence_id"],
            ["evidence.id"],
            name=op.f("fk_relationship_evidence_evidence_id_evidence"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "relationship_id", "evidence_id", name=op.f("pk_relationship_evidence")
        ),
    )
    op.create_index(
        "ix_relationship_evidence_evidence_id",
        "relationship_evidence",
        ["evidence_id"],
        unique=False,
    )

    op.create_table(
        "relationship_reviews",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("relationship_id", sa.Uuid(), nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=True),
        sa.Column("decision", sa.String(length=16), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column(
            "evidence_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("reviewer_id", sa.Uuid(), nullable=True),
        sa.Column("reviewer_label", sa.String(length=128), nullable=False),
        sa.Column(
            "reviewed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "decision IN ('verified', 'conflicting', 'rejected', 'needs_review', 'cleared')",
            name=op.f("ck_relationship_reviews_decision_valid"),
        ),
        sa.CheckConstraint(
            "length(trim(rationale)) > 0", name=op.f("ck_relationship_reviews_rationale_given")
        ),
        sa.ForeignKeyConstraint(
            ["relationship_id"],
            ["relationships.id"],
            name=op.f("fk_relationship_reviews_relationship_id_relationships"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_relationship_reviews")),
    )
    op.create_index(
        "ix_relationship_reviews_relationship_id_reviewed_at",
        "relationship_reviews",
        ["relationship_id", "reviewed_at"],
        unique=False,
    )

    op.create_table(
        "entity_candidates",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("entity_a_id", sa.Uuid(), nullable=False),
        sa.Column("entity_b_id", sa.Uuid(), nullable=False),
        sa.Column("rule", sa.String(length=64), nullable=False),
        sa.Column(
            "features",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("status", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=True),
        sa.Column("proposed_by_label", sa.String(length=128), nullable=False),
        sa.Column(
            "proposed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("survivor_id", sa.Uuid(), nullable=True),
        sa.Column(
            "evidence_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("rationale", sa.Text(), nullable=True),
        sa.Column("reviewed_by_id", sa.Uuid(), nullable=True),
        sa.Column("reviewed_by_label", sa.String(length=128), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "entity_a_id < entity_b_id", name=op.f("ck_entity_candidates_pair_ordered")
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'merged', 'rejected', 'unmerged')",
            name=op.f("ck_entity_candidates_status_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["entity_a_id"],
            ["entities.id"],
            name=op.f("fk_entity_candidates_entity_a_id_entities"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["entity_b_id"],
            ["entities.id"],
            name=op.f("fk_entity_candidates_entity_b_id_entities"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_entity_candidates")),
        sa.UniqueConstraint("entity_a_id", "entity_b_id", name="uq_entity_candidates_pair"),
    )
    op.create_index(
        "ix_entity_candidates_entity_b_id", "entity_candidates", ["entity_b_id"], unique=False
    )
    op.create_index("ix_entity_candidates_status", "entity_candidates", ["status"], unique=False)

    op.create_table(
        "confidence_assessments",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("target_type", sa.String(length=16), nullable=False),
        sa.Column("target_id", sa.String(length=64), nullable=False),
        sa.Column("dimension", sa.String(length=32), nullable=False),
        sa.Column("value", sa.String(length=16), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=True),
        sa.Column("assessed_by_id", sa.Uuid(), nullable=True),
        sa.Column("assessed_by_label", sa.String(length=128), nullable=False),
        sa.Column(
            "assessed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "target_type IN ('relationship', 'entity', 'source')",
            name=op.f("ck_confidence_assessments_target_type_valid"),
        ),
        sa.CheckConstraint(
            "dimension IN ('source_reliability', 'identity_match', 'relationship', "
            "'factual_verification', 'freshness', 'completeness')",
            name=op.f("ck_confidence_assessments_dimension_valid"),
        ),
        sa.CheckConstraint(
            "value IN ('high', 'medium', 'low', 'unknown')",
            name=op.f("ck_confidence_assessments_value_valid"),
        ),
        sa.CheckConstraint(
            "length(trim(rationale)) > 0",
            name=op.f("ck_confidence_assessments_rationale_given"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_confidence_assessments")),
    )
    op.create_index(
        "ix_confidence_assessments_target",
        "confidence_assessments",
        ["target_type", "target_id", "dimension", "assessed_at"],
        unique=False,
    )

    op.create_table(
        "graph_snapshots",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=False),
        sa.Column("label", sa.String(length=200), nullable=False),
        sa.Column(
            "stats",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("content", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_by_id", sa.Uuid(), nullable=True),
        sa.Column("created_by_label", sa.String(length=128), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("length(trim(label)) > 0", name=op.f("ck_graph_snapshots_label_given")),
        sa.ForeignKeyConstraint(
            ["investigation_id"],
            ["investigations.id"],
            name=op.f("fk_graph_snapshots_investigation_id_investigations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_graph_snapshots")),
    )
    op.create_index(
        "ix_graph_snapshots_investigation_id_created_at",
        "graph_snapshots",
        ["investigation_id", "created_at"],
        unique=False,
    )

    for table in _APPEND_ONLY:
        op.execute(
            f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION omniosint_evidence_guard()"
        )
        op.execute(
            f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION omniosint_evidence_guard()"
        )

    inferred = ", ".join(f"'{name}'" for name in _INFERRED)
    op.execute(_BACKFILL_EDGES.format(inferred=inferred))
    op.execute(_BACKFILL_EVIDENCE)


def downgrade() -> None:
    for table in _APPEND_ONLY:
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table}")
        op.execute(f"DROP TRIGGER IF EXISTS {table}_append_only ON {table}")
    op.drop_index("ix_graph_snapshots_investigation_id_created_at", table_name="graph_snapshots")
    op.drop_table("graph_snapshots")
    op.drop_index("ix_confidence_assessments_target", table_name="confidence_assessments")
    op.drop_table("confidence_assessments")
    op.drop_index("ix_entity_candidates_status", table_name="entity_candidates")
    op.drop_index("ix_entity_candidates_entity_b_id", table_name="entity_candidates")
    op.drop_table("entity_candidates")
    op.drop_index(
        "ix_relationship_reviews_relationship_id_reviewed_at", table_name="relationship_reviews"
    )
    op.drop_table("relationship_reviews")
    op.drop_index("ix_relationship_evidence_evidence_id", table_name="relationship_evidence")
    op.drop_table("relationship_evidence")
    op.drop_index("ix_relationships_investigation_id", table_name="relationships")
    op.drop_index("ix_relationships_target_entity_id", table_name="relationships")
    op.drop_index("ix_relationships_source_entity_id", table_name="relationships")
    op.drop_index("ux_relationships_asserted", table_name="relationships")
    op.drop_index("ux_relationships_reported", table_name="relationships")
    op.drop_table("relationships")
