"""Reports: generated report files and their records.

Revision ID: 0010
Revises: 0009
Create Date: 2026-12-26
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "reports",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=False),
        sa.Column("report_type", sa.String(length=32), nullable=False),
        sa.Column("format", sa.String(length=8), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column(
            "parameters",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("media_type", sa.String(length=100), nullable=False),
        sa.Column("file_name", sa.String(length=200), nullable=False),
        sa.Column("evidence_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("finding_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column(
            "includes_simulated", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("generated_by", sa.Uuid(), nullable=True),
        sa.Column("generated_by_label", sa.String(length=150), nullable=False),
        sa.Column(
            "generated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "report_type IN ('summary', 'findings', 'evidence', 'entities', 'collection')",
            name=op.f("ck_reports_type_valid"),
        ),
        sa.CheckConstraint(
            "format IN ('html', 'pdf', 'json', 'csv', 'stix')",
            name=op.f("ck_reports_format_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"],
            ["investigations.id"],
            name=op.f("fk_reports_investigation_id_investigations"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["generated_by"],
            ["users.id"],
            name=op.f("fk_reports_generated_by_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_reports")),
    )
    op.create_index(
        "ix_reports_case_generated", "reports", ["investigation_id", "generated_at"], unique=False
    )
    op.create_index("ix_reports_generated", "reports", ["generated_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_reports_generated", table_name="reports")
    op.drop_index("ix_reports_case_generated", table_name="reports")
    op.drop_table("reports")
