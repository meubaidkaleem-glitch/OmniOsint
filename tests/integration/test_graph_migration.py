"""Migration 0005 creates the relationships that evidence stored before it
already reported."""

from __future__ import annotations

import pytest

from omniosint.core.config import Settings
from omniosint.core.paths import AppPaths
from omniosint.core.timeutil import utcnow
from omniosint.database import migrate
from omniosint.database.engine import Database
from omniosint.evidence.service import Provenance, record_observation
from omniosint.indicators.types import EntityType
from omniosint.providers.base import Observation, RelatedEntity
from tests.helpers import async_url, fetch_all, run_sync

pytestmark = pytest.mark.integration


async def _store(database: Database) -> None:
    async with database.session() as session:
        for value in ("example.net", "example.org"):
            await record_observation(
                session,
                Observation(
                    kind="dns.records",
                    entity_type=EntityType.DOMAIN,
                    entity_value=value,
                    related=(
                        RelatedEntity(
                            type=EntityType.IP_ADDRESS, value="192.0.2.10", relation="resolves_to"
                        ),
                        RelatedEntity(
                            type=EntityType.URL,
                            value="https://example.net/",
                            relation="reported_vulnerability",
                        ),
                        RelatedEntity(type=EntityType.IP_ADDRESS, value="nope", relation="x"),
                    ),
                ),
                Provenance(
                    source_id="dns",
                    provider_id="dns",
                    adapter_version="1",
                    capability="dns.records",
                    job_id=None,
                    result_id=None,
                    raw_sha256=None,
                    collected_at=utcnow(),
                    simulated=False,
                ),
            )
        await session.commit()


def _edges(url: str) -> list[tuple[str, str, bool, int]]:
    return sorted(
        run_sync(
            lambda: fetch_all(
                url,
                "SELECT s.canonical_key, r.type, r.is_inferred, "
                "(SELECT count(*) FROM relationship_evidence re WHERE re.relationship_id = r.id) "
                "FROM relationships r JOIN entities s ON s.id = r.source_entity_id",
            )
        )
    )


async def _store_and_close(db_settings: Settings, app_paths: AppPaths) -> None:
    database = Database.from_settings(db_settings, app_paths)
    try:
        await _store(database)
    finally:
        await database.dispose()


def test_the_upgrade_creates_relationships_from_stored_evidence(
    clean_database: str, db_settings: Settings, app_paths: AppPaths
) -> None:
    run_sync(lambda: _store_and_close(db_settings, app_paths))
    recorded = _edges(clean_database)
    assert recorded == [
        ("example.net", "reported_vulnerability", True, 1),
        ("example.net", "resolves_to", False, 1),
        ("example.org", "reported_vulnerability", True, 1),
        ("example.org", "resolves_to", False, 1),
    ]
    url = async_url(clean_database)
    migrate.downgrade(url, "0004")
    migrate.upgrade(url)
    assert _edges(clean_database) == recorded
