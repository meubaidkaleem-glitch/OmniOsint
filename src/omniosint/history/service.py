"""Historical intelligence (Phase 11): what was observed about an entity over
time, and what changed between two observations.

Evidence is append-only, so every collection leaves a dated observation.
Observations are grouped into series by provider and kind (``dns.a`` from the
DNS adapter, ``exposure.host`` from Shodan, ...); within a series each one is
marked as a change or not by its :func:`~omniosint.history.diff.fingerprint`.
Only evidence the reader may see is used.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.cases.access import EVERYTHING, Visibility
from omniosint.core.errors import NotFound, ValidationFailed
from omniosint.database.models import Entity, Evidence
from omniosint.evidence import entities as entity_registry
from omniosint.history.diff import Comparison, compare, fingerprint

# Observations read for one timeline, newest first; older ones are left out
# and the timeline says so.
MAX_OBSERVATIONS = 1000
# Observations listed per series.
PER_SERIES = 100


@dataclass(frozen=True, slots=True)
class Point:
    evidence_id: uuid.UUID
    collected_at: datetime
    observed_at: datetime | None
    fingerprint: str
    changed: bool  # differs from the previous point of its series
    is_simulated: bool


@dataclass(frozen=True, slots=True)
class Series:
    provider: str
    source_id: str
    kind: str
    points: list[Point]  # oldest first

    @property
    def changes(self) -> int:
        return sum(1 for point in self.points[1:] if point.changed)


@dataclass(frozen=True, slots=True)
class Timeline:
    entity: Entity
    series: list[Series]
    truncated: bool
    first_seen: datetime | None
    last_seen: datetime | None


def _provider(evidence: Evidence) -> str:
    return evidence.provider_id or evidence.source_id


async def timeline(
    session: AsyncSession,
    entity_id: uuid.UUID,
    *,
    visibility: Visibility = EVERYTHING,
    include_simulated: bool = True,
) -> Timeline:
    entity = await entity_registry.get_entity(session, entity_id, visibility=visibility)
    query = select(Evidence).where(Evidence.entity_id == entity.id, visibility.evidence())
    if not include_simulated:
        query = query.where(Evidence.is_simulated.is_(False))
    rows = list(
        (
            await session.execute(
                query.order_by(Evidence.collected_at.desc(), Evidence.id.desc()).limit(
                    MAX_OBSERVATIONS + 1
                )
            )
        ).scalars()
    )
    truncated = len(rows) > MAX_OBSERVATIONS
    rows = rows[:MAX_OBSERVATIONS]
    grouped: dict[tuple[str, str, str], list[Evidence]] = {}
    for row in reversed(rows):  # oldest first
        grouped.setdefault((_provider(row), row.source_id, row.observation_kind), []).append(row)
    series = []
    for (provider, source_id, kind), items in grouped.items():
        points: list[Point] = []
        previous: str | None = None
        for item in items:
            mark = fingerprint(item.normalized)
            points.append(
                Point(
                    evidence_id=item.id,
                    collected_at=item.collected_at,
                    observed_at=item.observed_at,
                    fingerprint=mark,
                    changed=previous is not None and mark != previous,
                    is_simulated=item.is_simulated,
                )
            )
            previous = mark
        series.append(Series(provider, source_id, kind, points[-PER_SERIES:]))
    series.sort(key=lambda item: item.points[-1].collected_at, reverse=True)
    times = [row.collected_at for row in rows]
    return Timeline(
        entity=entity,
        series=series,
        truncated=truncated,
        first_seen=min(times) if times else None,
        last_seen=max(times) if times else None,
    )


@dataclass(frozen=True, slots=True)
class Compared:
    earlier: Evidence
    later: Evidence
    comparison: Comparison
    notes: list[str]


async def _visible(
    session: AsyncSession, evidence_id: uuid.UUID, visibility: Visibility
) -> Evidence:
    row = (
        await session.execute(
            select(Evidence).where(Evidence.id == evidence_id, visibility.evidence())
        )
    ).scalar_one_or_none()
    if row is None:
        raise NotFound("The evidence was not found.")
    return row


def compare_rows(first: Evidence, second: Evidence) -> Compared:
    """Compare two observations of one entity, the earlier one first whatever
    the order they were given in."""
    if first.entity_id != second.entity_id:
        raise ValidationFailed(
            "Only observations of the same entity can be compared.",
            details=[{"field": "later", "message": "A different entity."}],
        )
    earlier, later = sorted((first, second), key=lambda row: (row.collected_at, row.id))
    notes = []
    if (earlier.observation_kind, _provider(earlier)) != (later.observation_kind, _provider(later)):
        notes.append(
            "The two observations come from different sources or are of different kinds; "
            "a difference may be in what each source reports, not a change over time."
        )
    if earlier.is_simulated or later.is_simulated:
        notes.append("Simulated evidence is involved: this is not a real observation.")
    if earlier.id == later.id:
        notes.append("Both sides are the same observation.")
    return Compared(earlier, later, compare(earlier.normalized, later.normalized), notes)


async def compare_evidence(
    session: AsyncSession,
    first_id: uuid.UUID,
    second_id: uuid.UUID,
    *,
    visibility: Visibility = EVERYTHING,
) -> Compared:
    first = await _visible(session, first_id, visibility)
    second = await _visible(session, second_id, visibility)
    return compare_rows(first, second)


def side(evidence: Evidence) -> dict[str, Any]:
    """How one side of a comparison is described: its source and times."""
    return {
        "evidence_id": evidence.id,
        "provider": _provider(evidence),
        "source_id": evidence.source_id,
        "kind": evidence.observation_kind,
        "collected_at": evidence.collected_at,
        "observed_at": evidence.observed_at,
        "is_simulated": evidence.is_simulated,
    }
