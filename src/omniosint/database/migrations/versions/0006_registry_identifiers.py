"""Registry identifiers as indicator types: LEI, DOI and ORCID iD.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-25
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

BEFORE = (
    "email",
    "phone",
    "username",
    "domain",
    "url",
    "ipv4",
    "ipv6",
    "ip_range",
    "asn",
    "network_prefix",
    "organization",
    "business_name",
    "file_hash",
    "file",
    "image",
    "document",
    "certificate_fingerprint",
    "social_profile_url",
    "repository_url",
    "package",
    "cve",
    "malware_indicator",
    "coordinates",
    "question",
)
AFTER = (*BEFORE, "lei", "doi", "orcid")
# (table, column, constraint name)
CONSTRAINTS = (
    ("collection_requests", "indicator_type", "ck_collection_requests_indicator_type_valid"),
    ("collection_jobs", "indicator_type", "ck_collection_jobs_indicator_type_valid"),
    ("indicators", "type", "ck_indicators_type_valid"),
)


def _replace(values: tuple[str, ...]) -> None:
    listed = ", ".join(f"'{value}'" for value in values)
    for table, column, name in CONSTRAINTS:
        op.drop_constraint(op.f(name), table, type_="check")
        op.create_check_constraint(op.f(name), table, f"{column} IN ({listed})")


def upgrade() -> None:
    _replace(AFTER)


def downgrade() -> None:
    # Records of these types would break the narrower constraint. They are not
    # deleted here: the downgrade stops and says which table holds them.
    connection = op.get_bind()
    for table, column, _name in CONSTRAINTS:
        count = connection.execute(
            # Table and column names are the fixed constants above, never input.
            sa.text(f"SELECT count(*) FROM {table} WHERE {column} IN ('lei', 'doi', 'orcid')")  # noqa: S608
        ).scalar_one()
        if count:
            raise RuntimeError(
                f"{count} row(s) in {table} use the LEI, DOI or ORCID indicator types; "
                "remove them before downgrading below 0006."
            )
    _replace(BEFORE)
