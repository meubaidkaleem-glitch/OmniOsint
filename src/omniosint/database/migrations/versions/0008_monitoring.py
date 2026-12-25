"""Monitoring: watches, their runs and the alerts they raise.

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-25
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "watches",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("input_text", sa.String(length=4000), nullable=False),
        sa.Column("indicator_type", sa.String(length=32), nullable=False),
        sa.Column("indicator_value", sa.String(length=4000), nullable=False),
        sa.Column("providers", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "options",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("interval_minutes", sa.Integer(), nullable=False),
        sa.Column(
            "notify",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "notify_min_severity",
            sa.String(length=8),
            server_default=sa.text("'medium'"),
            nullable=False,
        ),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("paused_reason", sa.Text(), nullable=True),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("runs", sa.Integer(), server_default=sa.text("0"), nullable=False),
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
        sa.CheckConstraint(
            "kind IN ('indicator', 'lookalikes', 'feed')", name=op.f("ck_watches_kind_valid")
        ),
        sa.CheckConstraint(
            "notify_min_severity IN ('low', 'medium', 'high')",
            name=op.f("ck_watches_severity_valid"),
        ),
        sa.CheckConstraint("interval_minutes > 0", name=op.f("ck_watches_interval_positive")),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name=op.f("fk_watches_created_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"],
            ["investigations.id"],
            name=op.f("fk_watches_investigation_id_investigations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_watches")),
    )
    op.create_index("ix_watches_investigation_id", "watches", ["investigation_id"], unique=False)
    op.create_index(
        "ix_watches_next_run_at",
        "watches",
        ["next_run_at"],
        unique=False,
        postgresql_where=sa.text("enabled"),
    )
    op.create_table(
        "watch_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("watch_id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column(
            "observations",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("changes", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("alerts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('collecting', 'evaluated', 'skipped', 'failed')",
            name=op.f("ck_watch_runs_status_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["request_id"],
            ["collection_requests.id"],
            name=op.f("fk_watch_runs_request_id_collection_requests"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["watch_id"],
            ["watches.id"],
            name=op.f("fk_watch_runs_watch_id_watches"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_watch_runs")),
    )
    op.create_index(
        "ix_watch_runs_collecting",
        "watch_runs",
        ["status"],
        unique=False,
        postgresql_where=sa.text("status = 'collecting'"),
    )
    op.create_index(
        "ix_watch_runs_watch_id_started_at", "watch_runs", ["watch_id", "started_at"], unique=False
    )
    op.create_table(
        "alerts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("watch_id", sa.Uuid(), nullable=False),
        sa.Column("run_id", sa.Uuid(), nullable=True),
        sa.Column("investigation_id", sa.Uuid(), nullable=False),
        sa.Column("entity_id", sa.Uuid(), nullable=True),
        sa.Column("series", sa.String(length=512), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=8), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("earlier_evidence_id", sa.Uuid(), nullable=True),
        sa.Column("later_evidence_id", sa.Uuid(), nullable=True),
        sa.Column("earlier_collected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("later_collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("changes", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("is_simulated", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(length=16), server_default=sa.text("'open'"), nullable=False),
        sa.Column("status_by", sa.Uuid(), nullable=True),
        sa.Column("status_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status_note", sa.Text(), nullable=True),
        sa.Column("suppressed_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "notifications",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "severity IN ('low', 'medium', 'high')", name=op.f("ck_alerts_severity_valid")
        ),
        sa.CheckConstraint(
            "status IN ('open', 'acknowledged', 'suppressed')", name=op.f("ck_alerts_status_valid")
        ),
        sa.ForeignKeyConstraint(
            ["earlier_evidence_id"],
            ["evidence.id"],
            name=op.f("fk_alerts_earlier_evidence_id_evidence"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["entity_id"],
            ["entities.id"],
            name=op.f("fk_alerts_entity_id_entities"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"],
            ["investigations.id"],
            name=op.f("fk_alerts_investigation_id_investigations"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["later_evidence_id"],
            ["evidence.id"],
            name=op.f("fk_alerts_later_evidence_id_evidence"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["run_id"],
            ["watch_runs.id"],
            name=op.f("fk_alerts_run_id_watch_runs"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["status_by"], ["users.id"], name=op.f("fk_alerts_status_by_users"), ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["watch_id"],
            ["watches.id"],
            name=op.f("fk_alerts_watch_id_watches"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_alerts")),
    )
    op.create_index(
        "ix_alerts_investigation_id_created_at",
        "alerts",
        ["investigation_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_alerts_open",
        "alerts",
        ["status"],
        unique=False,
        postgresql_where=sa.text("status = 'open'"),
    )
    op.create_index("ix_alerts_watch_id_series", "alerts", ["watch_id", "series"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_alerts_watch_id_series", table_name="alerts")
    op.drop_index(
        "ix_alerts_open", table_name="alerts", postgresql_where=sa.text("status = 'open'")
    )
    op.drop_index("ix_alerts_investigation_id_created_at", table_name="alerts")
    op.drop_table("alerts")
    op.drop_index("ix_watch_runs_watch_id_started_at", table_name="watch_runs")
    op.drop_index(
        "ix_watch_runs_collecting",
        table_name="watch_runs",
        postgresql_where=sa.text("status = 'collecting'"),
    )
    op.drop_table("watch_runs")
    op.drop_index(
        "ix_watches_next_run_at", table_name="watches", postgresql_where=sa.text("enabled")
    )
    op.drop_index("ix_watches_investigation_id", table_name="watches")
    op.drop_table("watches")
