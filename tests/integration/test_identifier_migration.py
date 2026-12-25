"""Migration 0006 admits LEI, DOI and ORCID iDs, and its downgrade never
deletes records of those types."""

from __future__ import annotations

import pytest
import sqlalchemy as sa

from omniosint.database import migrate
from tests.helpers import async_url, execute_sql, fetch_all, run_sync

pytestmark = pytest.mark.integration

# A collection request needs no case or user, so it is the simplest row to store.
INSERT = (
    "INSERT INTO collection_requests (id, input_text, indicator_type, indicator_value, mode, "
    "strategy, options, plan, status, is_simulated, created_at, updated_at) VALUES "
    "(gen_random_uuid(), '5493001KJTIIGC8Y1R12', 'lei', '5493001KJTIIGC8Y1R12', 'passive', "
    "'standard', '{}', '{}', 'completed', false, now(), now())"
)


def test_the_downgrade_refuses_while_identifiers_are_stored(clean_database: str) -> None:
    run_sync(lambda: execute_sql(clean_database, INSERT))
    url = async_url(clean_database)
    with pytest.raises(RuntimeError, match="1 row\\(s\\) in collection_requests"):
        migrate.downgrade(url, "0005")
    stored = "SELECT indicator_type FROM collection_requests"
    rows = run_sync(lambda: fetch_all(clean_database, stored))
    assert [row[0] for row in rows] == ["lei"]
    run_sync(lambda: execute_sql(clean_database, "DELETE FROM collection_requests"))
    migrate.downgrade(url, "0005")
    with pytest.raises(sa.exc.IntegrityError):
        run_sync(lambda: execute_sql(clean_database, INSERT))
    migrate.upgrade(url)
    run_sync(lambda: execute_sql(clean_database, INSERT))
