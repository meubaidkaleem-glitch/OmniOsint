"""Recording a file a user submitted as evidence.

Shared by every import (SBOMs, network data, images and documents): the file
is stored encrypted as a raw object, the observations read from it become
evidence attributed to the import's source, and the evidence joins the case
it was imported into. The caller writes its own audit record and commits.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.cases.access import Caller
from omniosint.cases.service import COLLECTABLE, attach_collected, ensure_writable, open_case
from omniosint.collection.runtime import IntelRuntime
from omniosint.core.errors import Conflict
from omniosint.core.timeutil import utcnow
from omniosint.database.models import Evidence, Investigation, RawObject
from omniosint.evidence.objectstore import ENCRYPTION, ObjectStore
from omniosint.evidence.service import Provenance, record_observation, register_entities_in_order
from omniosint.providers.base import Observation


async def open_case_for_import(
    session: AsyncSession, investigation_id: uuid.UUID, caller: Caller
) -> Investigation:
    """The case evidence is imported into, locked, if the caller may add to it."""
    case = (await open_case(session, investigation_id, caller, "edit", lock=True)).case
    ensure_writable(case)
    if case.status not in COLLECTABLE:
        raise Conflict("Evidence is added to a case only while it is draft, planned or running.")
    return case


@dataclass(slots=True)
class ImportedFile:
    """A stored upload: ``record`` its observations, and ``discard`` it if the
    transaction fails (only when this import created the stored object)."""

    sha256: str
    size: int
    created: bool
    collected_at: datetime
    _store: ObjectStore

    def discard(self) -> None:
        if self.created:
            self._store.delete(self.sha256)


async def store_upload(
    session: AsyncSession, runtime: IntelRuntime, content: bytes, content_type: str
) -> ImportedFile:
    """Store ``content`` encrypted and register it as a raw object kept for
    the configured retention period (never shortened by a later import)."""
    stored = runtime.store.put(content)
    imported = ImportedFile(
        sha256=stored.sha256,
        size=stored.size,
        created=stored.created,
        collected_at=utcnow(),
        _store=runtime.store,
    )
    try:
        raw = insert(RawObject).values(
            sha256=stored.sha256,
            size=stored.size,
            content_type=content_type[:128],
            encryption=ENCRYPTION,
            retain_until=imported.collected_at
            + timedelta(days=runtime.settings.collection.raw_retention_days),
        )
        await session.execute(
            raw.on_conflict_do_update(
                index_elements=[RawObject.sha256],
                set_={
                    "retain_until": func.greatest(RawObject.retain_until, raw.excluded.retain_until)
                },
            )
        )
    except Exception:
        imported.discard()
        raise
    return imported


async def record_upload(
    session: AsyncSession,
    imported: ImportedFile,
    items: Sequence[Observation],
    *,
    source_id: str,
    capability: str,
    investigation_id: uuid.UUID | None,
    adapter_version: str = "1.0",
) -> list[Evidence]:
    """Record ``items`` as evidence read from the stored file."""
    now = imported.collected_at
    await register_entities_in_order(session, [(item, now) for item in items], simulated=False)
    provenance = Provenance(
        source_id=source_id,
        provider_id=source_id,
        adapter_version=adapter_version,
        capability=capability,
        job_id=None,
        result_id=None,
        raw_sha256=imported.sha256,
        collected_at=now,
        simulated=False,
        investigation_id=investigation_id,
    )
    recorded = [await record_observation(session, item, provenance) for item in items]
    if investigation_id is not None:
        await attach_collected(
            session, investigation_id, [item.id for item in recorded], "collected"
        )
    return recorded
