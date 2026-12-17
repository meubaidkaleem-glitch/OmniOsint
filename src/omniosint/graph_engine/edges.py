"""Recording relationships as evidence arrives.

Every entity an observation mentions (``Observation.related``) becomes an edge
from the observation's entity, linked to the evidence row. The edge is one
row however many observations report it; each report adds a link.

Concurrent jobs can report overlapping edges, so a batch's edges are created
in one global order (by source, target and type) after its entities, exactly
as ``register_entities_in_order`` does for entities: two transactions then
never wait on each other's rows in opposite orders.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.database.models import Relationship, RelationshipEvidence
from omniosint.graph_engine.relations import is_inferred

Edge = tuple[uuid.UUID, uuid.UUID, str]


async def ensure_relationship(
    session: AsyncSession,
    source_id: uuid.UUID,
    target_id: uuid.UUID,
    relation_type: str,
) -> uuid.UUID:
    """The id of the reported edge, created if it does not exist yet."""
    created = await session.execute(
        insert(Relationship)
        .values(
            source_entity_id=source_id,
            target_entity_id=target_id,
            type=relation_type,
            origin="evidence",
            is_inferred=is_inferred(relation_type),
        )
        .on_conflict_do_nothing(
            index_elements=["source_entity_id", "target_entity_id", "type"],
            index_where=text("origin = 'evidence'"),
        )
        .returning(Relationship.id)
    )
    relationship_id = created.scalar_one_or_none()
    if relationship_id is not None:
        return relationship_id
    existing: uuid.UUID = (
        await session.execute(
            select(Relationship.id).where(
                Relationship.source_entity_id == source_id,
                Relationship.target_entity_id == target_id,
                Relationship.type == relation_type,
                Relationship.origin == "evidence",
            )
        )
    ).scalar_one()
    return existing


async def register_edges_in_order(session: AsyncSession, edges: Iterable[Edge]) -> None:
    for source_id, target_id, relation_type in sorted(
        {edge for edge in edges if edge[0] != edge[1]}, key=lambda e: (str(e[0]), str(e[1]), e[2])
    ):
        await ensure_relationship(session, source_id, target_id, relation_type)


async def link_evidence(
    session: AsyncSession, relationship_id: uuid.UUID, evidence_id: uuid.UUID
) -> None:
    await session.execute(
        insert(RelationshipEvidence)
        .values(relationship_id=relationship_id, evidence_id=evidence_id)
        .on_conflict_do_nothing()
    )
