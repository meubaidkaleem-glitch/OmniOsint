"""Investigation management: cases, members, case scopes, indicators,
evidence attachments, findings, analyst notes and evidence reviews; links from
audit events, collection requests and jobs to cases.

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-27
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Reviews of evidence are append-only like the evidence they review: the guard
# function from 0002 refuses UPDATE, and DELETE or TRUNCATE unless the
# retention job has opted in for its transaction.
_REVIEW_TRIGGERS = (
    """
    CREATE TRIGGER evidence_reviews_append_only
    BEFORE UPDATE OR DELETE ON evidence_reviews
    FOR EACH ROW EXECUTE FUNCTION omniosint_evidence_guard()
    """,
    """
    CREATE TRIGGER evidence_reviews_no_truncate
    BEFORE TRUNCATE ON evidence_reviews
    FOR EACH STATEMENT EXECUTE FUNCTION omniosint_evidence_guard()
    """,
)


def upgrade() -> None:
    op.execute("CREATE SEQUENCE investigation_case_number")
    op.create_table(
        "investigations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_ref", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("objective", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=24), server_default="draft", nullable=False),
        sa.Column(
            "status_changed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "tags",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("assignee_id", sa.Uuid(), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("duplicated_from_id", sa.Uuid(), nullable=True),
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
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("deleted_by", sa.Uuid(), nullable=True),
        sa.Column("purge_after", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "jsonb_typeof(tags) = 'array'", name=op.f("ck_investigations_tags_is_array")
        ),
        sa.CheckConstraint(
            "status IN ('draft', 'planned', 'running', 'paused', 'awaiting_review', 'completed', 'archived')",
            name=op.f("ck_investigations_status_valid"),
        ),
        sa.CheckConstraint(
            "(deleted_at IS NULL) = (purge_after IS NULL)",
            name=op.f("ck_investigations_deletion_has_purge_date"),
        ),
        sa.CheckConstraint("length(trim(title)) > 0", name=op.f("ck_investigations_title_given")),
        sa.ForeignKeyConstraint(
            ["assignee_id"],
            ["users.id"],
            name=op.f("fk_investigations_assignee_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name=op.f("fk_investigations_created_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["deleted_by"],
            ["users.id"],
            name=op.f("fk_investigations_deleted_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["duplicated_from_id"],
            ["investigations.id"],
            name=op.f("fk_investigations_duplicated_from_id_investigations"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_investigations")),
        sa.UniqueConstraint("case_ref", name=op.f("uq_investigations_case_ref")),
    )
    op.create_index(
        "ix_investigations_assignee_id", "investigations", ["assignee_id"], unique=False
    )
    op.create_index(
        "ix_investigations_created_at_id", "investigations", ["created_at", "id"], unique=False
    )
    op.create_index(
        "ix_investigations_purge_after", "investigations", ["purge_after"], unique=False
    )
    op.create_index("ix_investigations_status", "investigations", ["status"], unique=False)
    op.create_index(
        "ix_investigations_tags",
        "investigations",
        ["tags"],
        unique=False,
        postgresql_using="gin",
        postgresql_ops={"tags": "jsonb_path_ops"},
    )
    op.create_table(
        "analyst_notes",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=False),
        sa.Column("target_type", sa.String(length=16), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("author_id", sa.Uuid(), nullable=True),
        sa.Column("author_label", sa.String(length=128), nullable=False),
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
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "target_type IN ('investigation', 'indicator', 'evidence', 'finding', 'entity')",
            name=op.f("ck_analyst_notes_target_type_valid"),
        ),
        sa.CheckConstraint("length(trim(body)) > 0", name=op.f("ck_analyst_notes_body_given")),
        sa.ForeignKeyConstraint(
            ["author_id"],
            ["users.id"],
            name=op.f("fk_analyst_notes_author_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"],
            ["investigations.id"],
            name=op.f("fk_analyst_notes_investigation_id_investigations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_analyst_notes")),
    )
    op.create_index(
        "ix_analyst_notes_investigation_id_created_at",
        "analyst_notes",
        ["investigation_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_analyst_notes_target", "analyst_notes", ["target_type", "target_id"], unique=False
    )
    op.create_table(
        "findings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=True),
        sa.Column("severity", sa.String(length=16), server_default="info", nullable=False),
        sa.Column("status", sa.String(length=16), server_default="candidate", nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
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
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name=op.f("ck_findings_severity_valid"),
        ),
        sa.CheckConstraint(
            "status IN ('candidate', 'needs_review', 'supported', 'rejected')",
            name=op.f("ck_findings_status_valid"),
        ),
        sa.CheckConstraint("length(trim(title)) > 0", name=op.f("ck_findings_title_given")),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name=op.f("fk_findings_created_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"],
            ["investigations.id"],
            name=op.f("fk_findings_investigation_id_investigations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_findings")),
    )
    op.create_index("ix_findings_created_at", "findings", ["created_at"], unique=False)
    op.create_index(
        "ix_findings_investigation_id_created_at",
        "findings",
        ["investigation_id", "created_at"],
        unique=False,
    )
    op.create_table(
        "indicators",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=False),
        sa.Column("input_text", sa.Text(), nullable=False),
        sa.Column("type", sa.String(length=32), nullable=False),
        sa.Column("value", sa.String(length=2048), nullable=False),
        sa.Column("display", sa.String(length=2048), nullable=False),
        sa.Column("entity_id", sa.Uuid(), nullable=True),
        sa.Column(
            "readings",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "type IN ('email', 'phone', 'username', 'domain', 'url', 'ipv4', 'ipv6', 'ip_range', 'asn', 'network_prefix', 'organization', 'business_name', 'file_hash', 'file', 'image', 'document', 'certificate_fingerprint', 'social_profile_url', 'repository_url', 'package', 'cve', 'malware_indicator', 'coordinates', 'question')",
            name=op.f("ck_indicators_type_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name=op.f("fk_indicators_created_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["entity_id"],
            ["entities.id"],
            name=op.f("fk_indicators_entity_id_entities"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"],
            ["investigations.id"],
            name=op.f("fk_indicators_investigation_id_investigations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_indicators")),
        sa.UniqueConstraint("investigation_id", "type", "value", name="uq_indicators_case_value"),
    )
    op.create_table(
        "investigation_members",
        sa.Column("investigation_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("added_by", sa.Uuid(), nullable=True),
        sa.Column(
            "added_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.CheckConstraint(
            "role IN ('owner', 'editor', 'viewer')",
            name=op.f("ck_investigation_members_role_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["added_by"],
            ["users.id"],
            name=op.f("fk_investigation_members_added_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"],
            ["investigations.id"],
            name=op.f("fk_investigation_members_investigation_id_investigations"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_investigation_members_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "investigation_id", "user_id", name=op.f("pk_investigation_members")
        ),
    )
    op.create_index(
        "ix_investigation_members_user_id", "investigation_members", ["user_id"], unique=False
    )
    op.create_table(
        "investigation_scopes",
        sa.Column("investigation_id", sa.Uuid(), nullable=False),
        sa.Column("scope_id", sa.Uuid(), nullable=False),
        sa.Column("added_by", sa.Uuid(), nullable=True),
        sa.Column(
            "added_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["added_by"],
            ["users.id"],
            name=op.f("fk_investigation_scopes_added_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"],
            ["investigations.id"],
            name=op.f("fk_investigation_scopes_investigation_id_investigations"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["scope_id"],
            ["scopes.id"],
            name=op.f("fk_investigation_scopes_scope_id_scopes"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint(
            "investigation_id", "scope_id", name=op.f("pk_investigation_scopes")
        ),
    )
    op.create_table(
        "evidence_reviews",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("reviewer_id", sa.Uuid(), nullable=True),
        sa.Column("reviewer_label", sa.String(length=128), nullable=False),
        sa.Column(
            "reviewed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('unverified', 'corroborated', 'verified', 'disputed')",
            name=op.f("ck_evidence_reviews_status_valid"),
        ),
        sa.CheckConstraint(
            "length(trim(rationale)) > 0", name=op.f("ck_evidence_reviews_rationale_given")
        ),
        sa.ForeignKeyConstraint(
            ["evidence_id"],
            ["evidence.id"],
            name=op.f("fk_evidence_reviews_evidence_id_evidence"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_evidence_reviews")),
    )
    op.create_index(
        "ix_evidence_reviews_evidence_id_reviewed_at",
        "evidence_reviews",
        ["evidence_id", "reviewed_at"],
        unique=False,
    )
    op.create_table(
        "finding_evidence",
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column("added_by", sa.Uuid(), nullable=True),
        sa.Column(
            "added_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["added_by"],
            ["users.id"],
            name=op.f("fk_finding_evidence_added_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["evidence_id"],
            ["evidence.id"],
            name=op.f("fk_finding_evidence_evidence_id_evidence"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["findings.id"],
            name=op.f("fk_finding_evidence_finding_id_findings"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("finding_id", "evidence_id", name=op.f("pk_finding_evidence")),
    )
    op.create_index(
        "ix_finding_evidence_evidence_id", "finding_evidence", ["evidence_id"], unique=False
    )
    op.create_table(
        "investigation_evidence",
        sa.Column("investigation_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column("reason", sa.String(length=16), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("added_by", sa.Uuid(), nullable=True),
        sa.Column(
            "added_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.CheckConstraint(
            "reason IN ('collected', 'reused', 'attached')",
            name=op.f("ck_investigation_evidence_reason_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["added_by"],
            ["users.id"],
            name=op.f("fk_investigation_evidence_added_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["evidence_id"],
            ["evidence.id"],
            name=op.f("fk_investigation_evidence_evidence_id_evidence"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"],
            ["investigations.id"],
            name=op.f("fk_investigation_evidence_investigation_id_investigations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "investigation_id", "evidence_id", name=op.f("pk_investigation_evidence")
        ),
    )
    op.create_index(
        "ix_investigation_evidence_evidence_id",
        "investigation_evidence",
        ["evidence_id"],
        unique=False,
    )
    op.add_column("audit_events", sa.Column("investigation_id", sa.Uuid(), nullable=True))
    op.create_index(
        "ix_audit_events_investigation_id_occurred_at",
        "audit_events",
        ["investigation_id", "occurred_at"],
        unique=False,
    )
    op.create_index(
        "ix_collection_jobs_investigation_id", "collection_jobs", ["investigation_id"], unique=False
    )
    op.create_foreign_key(
        op.f("fk_collection_jobs_investigation_id_investigations"),
        "collection_jobs",
        "investigations",
        ["investigation_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.add_column("collection_requests", sa.Column("indicator_id", sa.Uuid(), nullable=True))
    op.create_index(
        "ix_collection_requests_investigation_id",
        "collection_requests",
        ["investigation_id"],
        unique=False,
    )
    op.create_foreign_key(
        op.f("fk_collection_requests_investigation_id_investigations"),
        "collection_requests",
        "investigations",
        ["investigation_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_foreign_key(
        op.f("fk_collection_requests_indicator_id_indicators"),
        "collection_requests",
        "indicators",
        ["indicator_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_evidence_investigation_id", "evidence", ["investigation_id"], unique=False)

    for statement in _REVIEW_TRIGGERS:
        op.execute(statement)


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS evidence_reviews_no_truncate ON evidence_reviews")
    op.execute("DROP TRIGGER IF EXISTS evidence_reviews_append_only ON evidence_reviews")
    op.drop_index("ix_evidence_investigation_id", table_name="evidence")
    op.drop_constraint(
        op.f("fk_collection_requests_indicator_id_indicators"),
        "collection_requests",
        type_="foreignkey",
    )
    op.drop_constraint(
        op.f("fk_collection_requests_investigation_id_investigations"),
        "collection_requests",
        type_="foreignkey",
    )
    op.drop_index("ix_collection_requests_investigation_id", table_name="collection_requests")
    op.drop_column("collection_requests", "indicator_id")
    op.drop_constraint(
        op.f("fk_collection_jobs_investigation_id_investigations"),
        "collection_jobs",
        type_="foreignkey",
    )
    op.drop_index("ix_collection_jobs_investigation_id", table_name="collection_jobs")
    op.drop_index("ix_audit_events_investigation_id_occurred_at", table_name="audit_events")
    op.drop_column("audit_events", "investigation_id")
    op.drop_index("ix_investigation_evidence_evidence_id", table_name="investigation_evidence")
    op.drop_table("investigation_evidence")
    op.drop_index("ix_finding_evidence_evidence_id", table_name="finding_evidence")
    op.drop_table("finding_evidence")
    op.drop_index("ix_evidence_reviews_evidence_id_reviewed_at", table_name="evidence_reviews")
    op.drop_table("evidence_reviews")
    op.drop_table("investigation_scopes")
    op.drop_index("ix_investigation_members_user_id", table_name="investigation_members")
    op.drop_table("investigation_members")
    op.drop_table("indicators")
    op.drop_index("ix_findings_investigation_id_created_at", table_name="findings")
    op.drop_index("ix_findings_created_at", table_name="findings")
    op.drop_table("findings")
    op.drop_index("ix_analyst_notes_target", table_name="analyst_notes")
    op.drop_index("ix_analyst_notes_investigation_id_created_at", table_name="analyst_notes")
    op.drop_table("analyst_notes")
    op.drop_index(
        "ix_investigations_tags",
        table_name="investigations",
        postgresql_using="gin",
        postgresql_ops={"tags": "jsonb_path_ops"},
    )
    op.drop_index("ix_investigations_status", table_name="investigations")
    op.drop_index("ix_investigations_purge_after", table_name="investigations")
    op.drop_index("ix_investigations_created_at_id", table_name="investigations")
    op.drop_index("ix_investigations_assignee_id", table_name="investigations")
    op.drop_table("investigations")

    op.execute("DROP SEQUENCE IF EXISTS investigation_case_number")
