"""Where the graph is read from (ADR-005).

``GraphStore`` is the interface the graph builder uses; ``PostgresGraphStore``
answers it from the relational tables, which stay the system of record. A
projection into a graph database could implement the same interface; the
Phase 7 measurements (docs/ARCHITECTURE.md, ADR-037) found no need for one.

Every read is bounded by an ``EdgeScope``: which evidence counts (what the
reader may see, or only what is attached to one case) and which analyst
assertions are visible.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from sqlalchemy import (
    ColumnElement,
    and_,
    exists,
    false,
    func,
    literal,
    or_,
    select,
    true,
)
from sqlalchemy.dialects.postgresql import aggregate_order_by
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.cases.access import Visibility
from omniosint.database.models import (
    Entity,
    Evidence,
    EvidenceReview,
    EvidenceSource,
    InvestigationEvidence,
    Relationship,
    RelationshipEvidence,
)

EVIDENCE_SAMPLE = 20  # evidence ids kept per edge in a graph answer


@dataclass(frozen=True, slots=True)
class EdgeScope:
    """Which evidence and assertions a graph is built from.

    With ``case_id`` and ``case_only``, only evidence attached to that case and
    assertions made in it count; otherwise everything the reader may see.
    """

    visibility: Visibility
    case_id: uuid.UUID | None = None
    case_only: bool = False
    include_simulated: bool = True
    since: datetime | None = None
    until: datetime | None = None

    def evidence_condition(self) -> ColumnElement[bool]:
        conditions: list[ColumnElement[bool]] = []
        if self.case_only and self.case_id is not None:
            conditions.append(
                exists().where(
                    InvestigationEvidence.evidence_id == Evidence.id,
                    InvestigationEvidence.investigation_id == self.case_id,
                )
            )
        else:
            conditions.append(self.visibility.evidence())
        if not self.include_simulated:
            conditions.append(Evidence.is_simulated.is_(False))
        seen = func.coalesce(Evidence.observed_at, Evidence.collected_at)
        if self.since is not None:
            conditions.append(seen >= self.since)
        if self.until is not None:
            conditions.append(seen <= self.until)
        return and_(*conditions)

    def assertion_condition(self) -> ColumnElement[bool]:
        """Analyst assertions the reader may see."""
        column = Relationship.investigation_id
        if self.case_only and self.case_id is not None:
            visible: ColumnElement[bool] = column == self.case_id
        elif self.visibility.all_cases:
            visible = true()
        elif self.visibility.case_ids:
            visible = column.in_(self.visibility.case_ids)
        else:
            visible = false()
        return and_(Relationship.origin == "analyst", visible)


@dataclass(slots=True)
class EdgeRecord:
    """One stored relationship and what the in-scope evidence says about it."""

    id: uuid.UUID
    source: uuid.UUID
    target: uuid.UUID
    type: str
    origin: str
    inferred: bool
    decision: str | None
    investigation_id: uuid.UUID | None
    note: str | None
    created_at: datetime
    evidence_count: int
    sources: list[str]
    first_seen: datetime | None
    last_seen: datetime | None
    simulated_only: bool
    verified: int
    disputed: int
    evidence_ids: list[uuid.UUID] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class NodeRecord:
    id: uuid.UUID
    type: str
    key: str
    label: str
    is_simulated: bool
    merged_into: uuid.UUID | None
    first_seen: datetime | None
    last_seen: datetime | None


class GraphStore(Protocol):
    async def edges_touching(
        self, entity_ids: Collection[uuid.UUID], scope: EdgeScope
    ) -> list[EdgeRecord]: ...

    async def edges_by_id(
        self, relationship_ids: Collection[uuid.UUID], scope: EdgeScope
    ) -> list[EdgeRecord]: ...

    async def nodes(self, entity_ids: Collection[uuid.UUID]) -> list[NodeRecord]: ...

    async def merged_into(self, survivor_ids: Collection[uuid.UUID]) -> list[NodeRecord]: ...

    async def find(self, keys: Collection[tuple[str, str]]) -> list[NodeRecord]: ...

    async def visible_entities(
        self, entity_ids: Collection[uuid.UUID], scope: EdgeScope
    ) -> set[uuid.UUID]: ...

    async def upstream(self) -> dict[str, list[str]]: ...


def _latest_review_status() -> Any:
    return (
        select(EvidenceReview.status)
        .where(EvidenceReview.evidence_id == Evidence.id)
        .order_by(EvidenceReview.reviewed_at.desc(), EvidenceReview.id.desc())
        .limit(1)
        .scalar_subquery()
    )


class PostgresGraphStore:
    """``GraphStore`` on the relational tables, with recursive expansion done
    layer by layer by the builder."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self._upstream: dict[str, list[str]] | None = None

    async def _edges(self, where: ColumnElement[bool], scope: EdgeScope) -> list[EdgeRecord]:
        seen = func.coalesce(Evidence.observed_at, Evidence.collected_at)
        latest = _latest_review_status()
        evidence = (
            select(
                func.count(Evidence.id).label("n"),
                func.array_agg(func.distinct(Evidence.source_id)).label("sources"),
                func.array_agg(func.distinct(Evidence.source_id))
                .filter(Evidence.is_simulated.is_(False))
                .label("real_sources"),
                func.min(seen).label("first"),
                func.max(seen).label("last"),
                func.bool_and(Evidence.is_simulated).label("simulated"),
                func.count(Evidence.id).filter(latest == "verified").label("verified"),
                func.count(Evidence.id).filter(latest == "disputed").label("disputed"),
                func.array_agg(aggregate_order_by(Evidence.id, Evidence.id.desc())).label("ids"),
            )
            .select_from(RelationshipEvidence)
            .join(Evidence, Evidence.id == RelationshipEvidence.evidence_id)
            .where(
                RelationshipEvidence.relationship_id == Relationship.id,
                scope.evidence_condition(),
            )
            .lateral("agg")
        )
        rows = await self.session.execute(
            select(Relationship, evidence)
            .join(evidence, literal(True))
            .where(where, or_(evidence.c.n > 0, scope.assertion_condition()))
        )
        records: list[EdgeRecord] = []
        for row in rows.all():
            item: Relationship = row[0]
            count = int(row.n or 0)
            records.append(
                EdgeRecord(
                    id=item.id,
                    source=item.source_entity_id,
                    target=item.target_entity_id,
                    type=item.type,
                    origin=item.origin,
                    inferred=item.is_inferred,
                    decision=item.decision,
                    investigation_id=item.investigation_id,
                    note=item.note,
                    created_at=item.created_at,
                    evidence_count=count,
                    sources=sorted(source for source in (row.real_sources or []) if source),
                    first_seen=row.first,
                    last_seen=row.last,
                    simulated_only=bool(row.simulated) if count else False,
                    verified=int(row.verified or 0),
                    disputed=int(row.disputed or 0),
                    evidence_ids=list(row.ids or [])[:EVIDENCE_SAMPLE],
                )
            )
        return records

    async def edges_touching(
        self, entity_ids: Collection[uuid.UUID], scope: EdgeScope
    ) -> list[EdgeRecord]:
        ids = list(entity_ids)
        if not ids:
            return []
        return await self._edges(
            or_(Relationship.source_entity_id.in_(ids), Relationship.target_entity_id.in_(ids)),
            scope,
        )

    async def edges_by_id(
        self, relationship_ids: Collection[uuid.UUID], scope: EdgeScope
    ) -> list[EdgeRecord]:
        ids = list(relationship_ids)
        if not ids:
            return []
        return await self._edges(Relationship.id.in_(ids), scope)

    @staticmethod
    def _node(entity: Entity) -> NodeRecord:
        return NodeRecord(
            id=entity.id,
            type=entity.type,
            key=entity.canonical_key,
            label=entity.display_name,
            is_simulated=entity.is_simulated,
            merged_into=entity.merged_into_id,
            first_seen=entity.first_observed_at,
            last_seen=entity.last_observed_at,
        )

    async def nodes(self, entity_ids: Collection[uuid.UUID]) -> list[NodeRecord]:
        ids = list(entity_ids)
        if not ids:
            return []
        rows = await self.session.execute(
            select(Entity).where(Entity.id.in_(ids), Entity.deleted_at.is_(None))
        )
        return [self._node(entity) for entity in rows.scalars()]

    async def merged_into(self, survivor_ids: Collection[uuid.UUID]) -> list[NodeRecord]:
        ids = list(survivor_ids)
        if not ids:
            return []
        rows = await self.session.execute(
            select(Entity).where(Entity.merged_into_id.in_(ids), Entity.deleted_at.is_(None))
        )
        return [self._node(entity) for entity in rows.scalars()]

    async def find(self, keys: Collection[tuple[str, str]]) -> list[NodeRecord]:
        wanted = list(keys)
        if not wanted:
            return []
        condition = or_(
            *(and_(Entity.type == kind, Entity.canonical_key == key) for kind, key in wanted)
        )
        rows = await self.session.execute(
            select(Entity).where(condition, Entity.deleted_at.is_(None))
        )
        return [self._node(entity) for entity in rows.scalars()]

    async def visible_entities(
        self, entity_ids: Collection[uuid.UUID], scope: EdgeScope
    ) -> set[uuid.UUID]:
        ids = list(entity_ids)
        if not ids:
            return set()
        rows = await self.session.execute(
            select(Entity.id).where(Entity.id.in_(ids), scope.visibility.entities())
        )
        return set(rows.scalars())

    async def upstream(self) -> dict[str, list[str]]:
        if self._upstream is None:
            rows = await self.session.execute(
                select(EvidenceSource.id, EvidenceSource.upstream_source_ids)
            )
            self._upstream = {source: list(upstream or []) for source, upstream in rows.all()}
        return self._upstream
