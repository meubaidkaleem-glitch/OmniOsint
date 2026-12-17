"""Finding kinds: a general finding, a product observed, or a vulnerability
verified; the vulnerability a finding is about.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-17
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "findings",
        sa.Column("kind", sa.String(length=32), server_default="general", nullable=False),
    )
    op.add_column("findings", sa.Column("vulnerability", sa.String(length=80), nullable=True))
    op.create_check_constraint(
        op.f("ck_findings_kind_valid"),
        "findings",
        "kind IN ('general', 'product_observed', 'vulnerability_verified')",
    )
    op.create_check_constraint(
        op.f("ck_findings_vulnerability_named"),
        "findings",
        "kind = 'general' OR vulnerability IS NOT NULL",
    )
    op.create_index("ix_findings_vulnerability", "findings", ["vulnerability"])


def downgrade() -> None:
    op.drop_index("ix_findings_vulnerability", table_name="findings")
    op.drop_constraint(op.f("ck_findings_vulnerability_named"), "findings", type_="check")
    op.drop_constraint(op.f("ck_findings_kind_valid"), "findings", type_="check")
    op.drop_column("findings", "vulnerability")
    op.drop_column("findings", "kind")
