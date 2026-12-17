"""The graph engine's operations, with access checks.

Reading: a case graph needs read access to the case; an entity's
neighbourhood and paths need ``evidence:read`` and show only what the reader
may see. Changing: asserting or reviewing a relationship happens in a case
the caller may edit (reviews also need ``evidence:review``); merging entities
needs ``entities:resolve``. Every change is audited.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import exists, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.audit.service import RequestInfo, record
from omniosint.auth.permissions import Permission
from omniosint.cases import service as cases
from omniosint.cases.access import Caller, Visibility, visibility_for
from omniosint.cases.views import case_entities
from omniosint.core.errors import Conflict, NotFound, PermissionDenied, ValidationFailed
from omniosint.database.models import (
    Entity,
    EntityCandidate,
    Evidence,
    GraphSnapshot,
    Investigation,
    Relationship,
    RelationshipEvidence,
    RelationshipReview,
)
from omniosint.database.models.graph import RELATIONSHIP_REVIEW_DECISIONS
from omniosint.evidence.reviews import current_verification
from omniosint.graph_engine import confidence, resolution
from omniosint.graph_engine.builder import (
    DEFAULT_NODES,
    Graph,
    GraphFilters,
    PathResult,
    build_graph,
    shortest_paths,
    single_edge,
)
from omniosint.graph_engine.relations import RELATION_TYPES, STRUCTURAL_RELATIONS
from omniosint.graph_engine.store import EdgeScope, PostgresGraphStore

MAX_SNAPSHOT_BYTES = 5_000_000
MAX_SNAPSHOTS = 100


@dataclass(frozen=True, slots=True)
class GraphQuery:
    depth: int = 1
    case_only: bool = True
    include_simulated: bool = True
    since: datetime | None = None
    until: datetime | None = None
    max_nodes: int = DEFAULT_NODES
    filters: GraphFilters = field(default_factory=GraphFilters)

    def describe(self) -> dict[str, Any]:
        return {
            "depth": self.depth,
            "case_only": self.case_only,
            "include_simulated": self.include_simulated,
            "since": self.since,
            "until": self.until,
            "max_nodes": self.max_nodes,
            **self.filters.describe(),
        }


def _scope(
    visibility: Visibility, query: GraphQuery, case_id: uuid.UUID | None = None
) -> EdgeScope:
    return EdgeScope(
        visibility=visibility,
        case_id=case_id,
        case_only=query.case_only and case_id is not None,
        include_simulated=query.include_simulated,
        since=query.since,
        until=query.until,
    )


# --------------------------------------------------------------------------- reading
async def case_seeds(session: AsyncSession, case: Investigation) -> list[uuid.UUID]:
    """The case's entities: its indicators' and those of its attached evidence."""
    return [item.entity.id for item in await case_entities(session, case)]


async def case_graph(
    session: AsyncSession, caller: Caller, case_id: str | uuid.UUID, query: GraphQuery
) -> tuple[Investigation, Graph]:
    opened = await cases.open_case(session, case_id, caller)
    visibility = await visibility_for(session, caller)
    store = PostgresGraphStore(session)
    graph = await build_graph(
        store,
        _scope(visibility, query, opened.case.id),
        await case_seeds(session, opened.case),
        depth=query.depth,
        filters=query.filters,
        max_nodes=query.max_nodes,
    )
    if not graph.nodes:
        graph.notes.append(
            "The case has no entities yet: add indicators and collect, or attach evidence."
        )
    return opened.case, graph


async def _visible_entity(
    session: AsyncSession, visibility: Visibility, entity_id: uuid.UUID
) -> Entity:
    """An entity the caller may see: something visible is about it, or visible
    evidence mentions it."""
    mentioned = exists().where(
        or_(
            Relationship.source_entity_id == Entity.id,
            Relationship.target_entity_id == Entity.id,
        ),
        exists().where(
            RelationshipEvidence.relationship_id == Relationship.id,
            Evidence.id == RelationshipEvidence.evidence_id,
            visibility.evidence(),
        ),
    )
    entity = (
        await session.execute(
            select(Entity).where(
                Entity.id == entity_id,
                Entity.deleted_at.is_(None),
                or_(visibility.entities(), mentioned),
            )
        )
    ).scalar_one_or_none()
    if entity is None:
        raise NotFound("The entity was not found.")
    return entity


async def entity_graph(
    session: AsyncSession, caller: Caller, entity_id: uuid.UUID, query: GraphQuery
) -> Graph:
    visibility = await visibility_for(session, caller)
    await _visible_entity(session, visibility, entity_id)
    return await build_graph(
        PostgresGraphStore(session),
        _scope(visibility, query),
        [entity_id],
        depth=query.depth,
        filters=query.filters,
        max_nodes=query.max_nodes,
    )


async def paths(
    session: AsyncSession,
    caller: Caller,
    start: uuid.UUID,
    end: uuid.UUID,
    query: GraphQuery,
    *,
    case_id: str | uuid.UUID | None = None,
) -> PathResult:
    visibility = await visibility_for(session, caller)
    case: Investigation | None = None
    if case_id is not None:
        case = (await cases.open_case(session, case_id, caller)).case
    for entity_id in (start, end):
        await _visible_entity(session, visibility, entity_id)
    return await shortest_paths(
        PostgresGraphStore(session),
        _scope(visibility, query, case.id if case else None),
        start,
        end,
        max_depth=query.depth,
        filters=query.filters,
    )


def relation_types() -> list[dict[str, Any]]:
    return [
        {
            "name": item.name,
            "label": item.label,
            "inverse": item.inverse,
            "inferred": item.inferred,
            "analyst": item.analyst,
            "structural": item.name in STRUCTURAL_RELATIONS,
            "description": item.description or None,
        }
        for item in RELATION_TYPES.values()
    ]


# --------------------------------------------------------------------------- one relationship
async def _edge_rows(
    session: AsyncSession, visibility: Visibility, relationship_id: uuid.UUID
) -> list[Relationship]:
    """The visible rows drawn as the same edge as ``relationship_id``: the
    reported edge and the assertions of it the caller may see."""
    scope = EdgeScope(visibility=visibility)
    store = PostgresGraphStore(session)
    found = await store.edges_by_id([relationship_id], scope)
    if not found:
        raise NotFound("The relationship was not found.")
    first = found[0]
    rows = await session.execute(
        select(Relationship).where(
            Relationship.source_entity_id == first.source,
            Relationship.target_entity_id == first.target,
            Relationship.type == first.type,
        )
    )
    candidates = list(rows.scalars())
    visible = {item.id for item in await store.edges_by_id([row.id for row in candidates], scope)}
    return [row for row in candidates if row.id in visible]


async def relationship_detail(
    session: AsyncSession, caller: Caller, relationship_id: uuid.UUID
) -> dict[str, Any]:
    visibility = await visibility_for(session, caller)
    rows = await _edge_rows(session, visibility, relationship_id)
    ids = [row.id for row in rows]
    scope = EdgeScope(visibility=visibility)
    edge = await single_edge(
        PostgresGraphStore(session),
        scope,
        await PostgresGraphStore(session).edges_by_id(ids, scope),
    )
    ends = {
        item.id: item
        for item in (
            await session.execute(
                select(Entity).where(
                    Entity.id.in_([rows[0].source_entity_id, rows[0].target_entity_id])
                )
            )
        ).scalars()
    }
    evidence = list(
        (
            await session.execute(
                select(Evidence)
                .join(RelationshipEvidence, RelationshipEvidence.evidence_id == Evidence.id)
                .where(RelationshipEvidence.relationship_id.in_(ids), visibility.evidence())
                .order_by(Evidence.collected_at.desc())
                .limit(100)
            )
        ).scalars()
    )
    reviews = await current_verification(session, evidence)
    history = list(
        (
            await session.execute(
                select(RelationshipReview)
                .where(RelationshipReview.relationship_id.in_(ids))
                .order_by(RelationshipReview.reviewed_at.desc())
            )
        ).scalars()
    )
    reliability = await confidence.reliability_of(session)
    analyst = await confidence.analyst_assessments(
        session, "relationship", [str(item) for item in ids]
    )
    latest: dict[str, confidence.Assessment] = {}
    for assessments in analyst.values():
        for dimension, assessment in assessments.items():
            known = latest.get(dimension)
            if known is None or (
                assessment.assessed_at
                and known.assessed_at
                and assessment.assessed_at > known.assessed_at
            ):
                latest[dimension] = assessment
    computed = [
        confidence.source_reliability(edge.sources, reliability),
        confidence.relationship_strength(edge.status, edge.independent_sources),
        confidence.factual_verification(
            sum(1 for item in reviews.values() if item.status == "verified"), len(evidence)
        ),
        confidence.freshness(edge.last_seen),
    ]
    assertions = [row for row in rows if row.origin == "analyst"]

    def end(entity_id: uuid.UUID) -> dict[str, Any]:
        item = ends[entity_id]
        return {
            "id": str(item.id),
            "type": item.type,
            "label": item.display_name,
            "simulated": item.is_simulated,
        }

    return {
        "edge": edge.as_dict(),
        "source": end(rows[0].source_entity_id),
        "target": end(rows[0].target_entity_id),
        "evidence": [
            {
                "id": str(item.id),
                "kind": item.observation_kind,
                "source_id": item.source_id,
                "entity_id": str(item.entity_id),
                "observed_at": item.observed_at,
                "collected_at": item.collected_at,
                "source_url": item.source_url,
                "simulated": item.is_simulated,
                "verification": reviews[item.id].status,
            }
            for item in evidence
        ],
        "assertions": [
            {
                "id": str(row.id),
                "investigation_id": str(row.investigation_id) if row.investigation_id else None,
                "note": row.note,
                "created_by": row.created_by_label,
                "created_at": row.created_at,
            }
            for row in assertions
        ],
        "reviews": [
            {
                "id": str(item.id),
                "relationship_id": str(item.relationship_id),
                "decision": item.decision,
                "rationale": item.rationale,
                "evidence_ids": item.evidence_ids,
                "reviewer": item.reviewer_label,
                "reviewed_at": item.reviewed_at,
            }
            for item in history
        ],
        "confidence": {
            "computed": [item.as_dict() for item in computed],
            "analyst": [item.as_dict() for item in latest.values()],
        },
    }


# --------------------------------------------------------------------------- changes
async def _editable_case(
    session: AsyncSession, caller: Caller, case_id: str | uuid.UUID
) -> Investigation:
    opened = await cases.open_case(session, case_id, caller, "edit")
    cases.ensure_writable(opened.case)
    return opened.case


async def assert_relationship(
    session: AsyncSession,
    caller: Caller,
    case_id: str | uuid.UUID,
    source_id: uuid.UUID,
    target_id: uuid.UUID,
    relation_type: str,
    note: str,
    *,
    request: RequestInfo | None = None,
) -> Relationship:
    """Record an analyst's hypothesis that two entities are related. It is a
    candidate until reviewed as verified. Commits."""
    case = await _editable_case(session, caller, case_id)
    if relation_type not in RELATION_TYPES or relation_type in STRUCTURAL_RELATIONS:
        raise ValidationFailed(
            "Choose a known relationship type.",
            details=[{"field": "type", "message": "Unknown relationship type."}],
        )
    if source_id == target_id:
        raise ValidationFailed("A relationship joins two different entities.")
    text = (note or "").strip()
    if not 3 <= len(text) <= 4_000:
        raise ValidationFailed(
            "Say why you think they are related (3 to 4000 characters).",
            details=[{"field": "note", "message": "Give the reason."}],
        )
    visibility = await visibility_for(session, caller)
    for entity_id in (source_id, target_id):
        entity = await _visible_entity(session, visibility, entity_id)
        if entity.is_simulated:
            raise Conflict("Simulated entities describe nothing real; they cannot be related.")
    existing = (
        await session.execute(
            select(Relationship).where(
                Relationship.source_entity_id == source_id,
                Relationship.target_entity_id == target_id,
                Relationship.type == relation_type,
                Relationship.origin == "analyst",
                Relationship.investigation_id == case.id,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise Conflict("This case already asserts that relationship.")
    row = Relationship(
        source_entity_id=source_id,
        target_entity_id=target_id,
        type=relation_type,
        origin="analyst",
        is_inferred=False,
        investigation_id=case.id,
        note=text,
        created_by_id=caller.user_id,
        created_by_label=caller.actor.label,
    )
    session.add(row)
    await session.flush()
    record(
        session,
        action="relationship.asserted",
        actor=caller.actor,
        target_type="relationship",
        target_id=row.id,
        request=request,
        details={"case": case.case_ref, "type": relation_type},
        investigation_id=case.id,
    )
    await cases.touch(session, case.id)
    await session.commit()
    return row


async def review_relationship(
    session: AsyncSession,
    caller: Caller,
    case_id: str | uuid.UUID,
    relationship_id: uuid.UUID,
    decision: str,
    rationale: str,
    evidence_ids: Sequence[uuid.UUID] = (),
    *,
    request: RequestInfo | None = None,
) -> list[RelationshipReview]:
    """Record a decision on the edge (every visible row drawn as it). Commits."""
    if not caller.has(Permission.EVIDENCE_REVIEW.value):
        raise PermissionDenied("Reviewing relationships needs the evidence:review permission.")
    case = await _editable_case(session, caller, case_id)
    if decision not in RELATIONSHIP_REVIEW_DECISIONS:
        raise ValidationFailed(
            f"The decision must be one of: {', '.join(RELATIONSHIP_REVIEW_DECISIONS)}.",
            details=[{"field": "decision", "message": "Unknown decision."}],
        )
    text = (rationale or "").strip()
    if not 3 <= len(text) <= 4_000:
        raise ValidationFailed(
            "Say why (3 to 4000 characters).",
            details=[{"field": "rationale", "message": "Give the reason for the decision."}],
        )
    visibility = await visibility_for(session, caller)
    rows = await _edge_rows(session, visibility, relationship_id)
    ends = {rows[0].source_entity_id, rows[0].target_entity_id}
    ends |= set(
        (
            await session.execute(select(Entity.id).where(Entity.merged_into_id.in_(list(ends))))
        ).scalars()
    )
    ids = list(dict.fromkeys(evidence_ids))
    if len(ids) > resolution.MAX_CITED:
        raise ValidationFailed(f"Cite at most {resolution.MAX_CITED} pieces of evidence.")
    cited = (
        list(
            (
                await session.execute(
                    select(Evidence).where(Evidence.id.in_(ids), visibility.evidence())
                )
            ).scalars()
        )
        if ids
        else []
    )
    if len(cited) != len(ids):
        raise ValidationFailed(
            "Some of the cited evidence was not found.",
            details=[{"field": "evidence_ids", "message": "Unknown evidence."}],
        )
    linked = set(
        (
            await session.execute(
                select(RelationshipEvidence.evidence_id).where(
                    RelationshipEvidence.relationship_id.in_([row.id for row in rows])
                )
            )
        ).scalars()
    )
    for item in cited:
        if item.id not in linked and item.entity_id not in ends:
            raise ValidationFailed(
                "Cited evidence must report the relationship or be about one of its entities.",
                details=[{"field": "evidence_ids", "message": "Unrelated evidence."}],
            )
    if decision == "verified":
        statuses = await current_verification(session, cited)
        verified = [
            item
            for item in cited
            if statuses[item.id].status == "verified" and not item.is_simulated
        ]
        if not verified:
            raise ValidationFailed(
                "A relationship is verified only on evidence reviewed as verified: cite at "
                "least one piece of it.",
                details=[{"field": "evidence_ids", "message": "Needs verified evidence."}],
            )
    reviews: list[RelationshipReview] = []
    for row in rows:
        review = RelationshipReview(
            relationship_id=row.id,
            investigation_id=case.id,
            decision=decision,
            rationale=text,
            evidence_ids=[str(item.id) for item in cited],
            reviewer_id=caller.user_id,
            reviewer_label=caller.actor.label,
        )
        session.add(review)
        reviews.append(review)
        row.decision = None if decision == "cleared" else decision
    record(
        session,
        action="relationship.reviewed",
        actor=caller.actor,
        target_type="relationship",
        target_id=rows[0].id,
        request=request,
        details={
            "case": case.case_ref,
            "decision": decision,
            "relationships": [str(row.id) for row in rows],
            "evidence": [str(item.id) for item in cited],
        },
        investigation_id=case.id,
    )
    await cases.touch(session, case.id)
    await session.commit()
    return reviews


async def assess_relationship(
    session: AsyncSession,
    caller: Caller,
    case_id: str | uuid.UUID,
    relationship_id: uuid.UUID,
    dimension: str,
    value: str,
    rationale: str,
    *,
    request: RequestInfo | None = None,
) -> None:
    if not caller.has(Permission.EVIDENCE_REVIEW.value):
        raise PermissionDenied("Assessing confidence needs the evidence:review permission.")
    case = await _editable_case(session, caller, case_id)
    visibility = await visibility_for(session, caller)
    rows = await _edge_rows(session, visibility, relationship_id)
    for row in rows:
        await confidence.record_assessment(
            session,
            target_type="relationship",
            target_id=str(row.id),
            dimension=dimension,
            value=value,
            rationale=rationale,
            actor=caller.actor,
            investigation_id=case.id,
            request=request if row is rows[0] else None,
        )
    await session.commit()


# --------------------------------------------------------------------------- resolution
async def case_candidates(
    session: AsyncSession, caller: Caller, case_id: str | uuid.UUID
) -> tuple[Investigation, list[dict[str, Any]]]:
    """Pending same-entity candidates among the case's entities, after
    running the identifier rules on them."""
    opened = await cases.open_case(session, case_id, caller)
    seeds = await case_seeds(session, opened.case)
    if allows_resolve(caller) and seeds and await resolution.detect(session, seeds):
        await session.commit()
    rows = await resolution.list_candidates(session, entity_ids=seeds)
    return opened.case, await describe_candidates(session, rows)


def allows_resolve(caller: Caller) -> bool:
    return caller.has(Permission.ENTITIES_RESOLVE.value)


async def describe_candidates(
    session: AsyncSession, rows: Sequence[EntityCandidate]
) -> list[dict[str, Any]]:
    ids = {item for row in rows for item in (row.entity_a_id, row.entity_b_id)}
    entities = {
        item.id: item
        for item in (
            await session.execute(select(Entity).where(Entity.id.in_(list(ids))))
        ).scalars()
    }

    def entity(entity_id: uuid.UUID) -> dict[str, Any]:
        item = entities[entity_id]
        return {"id": str(item.id), "type": item.type, "label": item.display_name}

    return [
        {
            "id": str(row.id),
            "a": entity(row.entity_a_id),
            "b": entity(row.entity_b_id),
            "rule": row.rule,
            "rule_label": resolution.RULE_LABELS.get(row.rule, row.rule),
            "features": row.features,
            "status": row.status,
            "proposed_by": row.proposed_by_label,
            "proposed_at": row.proposed_at,
            "rationale": row.rationale,
            "survivor_id": str(row.survivor_id) if row.survivor_id else None,
            "reviewed_by": row.reviewed_by_label,
            "reviewed_at": row.reviewed_at,
        }
        for row in rows
        if row.entity_a_id in entities and row.entity_b_id in entities
    ]


async def propose_merge(
    session: AsyncSession,
    caller: Caller,
    case_id: str | uuid.UUID,
    a: uuid.UUID,
    b: uuid.UUID,
    rationale: str,
    *,
    request: RequestInfo | None = None,
) -> EntityCandidate:
    _need_resolve(caller)
    case = await _editable_case(session, caller, case_id)
    visibility = await visibility_for(session, caller)
    for entity_id in (a, b):
        await _visible_entity(session, visibility, entity_id)
    return await resolution.propose(
        session, a, b, rationale, actor=caller.actor, investigation_id=case.id, request=request
    )


async def decide_merge(
    session: AsyncSession,
    caller: Caller,
    case_id: str | uuid.UUID,
    candidate_id: uuid.UUID,
    decision: str,
    rationale: str,
    *,
    survivor_id: uuid.UUID | None,
    evidence_ids: Sequence[uuid.UUID],
    request: RequestInfo | None = None,
) -> EntityCandidate:
    _need_resolve(caller)
    case = await _editable_case(session, caller, case_id)
    visibility = await visibility_for(session, caller)
    candidate = await session.get(EntityCandidate, candidate_id)
    if candidate is None:
        raise NotFound("The candidate was not found.")
    for entity_id in (candidate.entity_a_id, candidate.entity_b_id):
        await _visible_entity(session, visibility, entity_id)
    return await resolution.decide(
        session,
        candidate_id,
        decision,
        rationale,
        actor=caller.actor,
        visibility=visibility,
        survivor_id=survivor_id,
        evidence_ids=evidence_ids,
        investigation_id=case.id,
        request=request,
    )


async def unmerge(
    session: AsyncSession,
    caller: Caller,
    case_id: str | uuid.UUID,
    entity_id: uuid.UUID,
    rationale: str,
    *,
    request: RequestInfo | None = None,
) -> Entity:
    _need_resolve(caller)
    case = await _editable_case(session, caller, case_id)
    visibility = await visibility_for(session, caller)
    await _visible_entity(session, visibility, entity_id)
    return await resolution.unmerge(
        session, entity_id, rationale, actor=caller.actor, investigation_id=case.id, request=request
    )


def _need_resolve(caller: Caller) -> None:
    if not allows_resolve(caller):
        raise PermissionDenied("Merging entities needs the entities:resolve permission.")


# --------------------------------------------------------------------------- snapshots
async def save_snapshot(
    session: AsyncSession,
    caller: Caller,
    case_id: str | uuid.UUID,
    label: str,
    query: GraphQuery,
    *,
    positions: dict[str, dict[str, float]] | None = None,
    request: RequestInfo | None = None,
) -> GraphSnapshot:
    """Keep the case graph as it is now, with the filters used. Commits."""
    case = await _editable_case(session, caller, case_id)
    text = (label or "").strip()
    if not 1 <= len(text) <= 200:
        raise ValidationFailed(
            "Name the snapshot (at most 200 characters).",
            details=[{"field": "label", "message": "Required."}],
        )
    count = len(
        (
            await session.execute(
                select(GraphSnapshot.id).where(GraphSnapshot.investigation_id == case.id)
            )
        ).all()
    )
    if count >= MAX_SNAPSHOTS:
        raise Conflict(f"A case keeps at most {MAX_SNAPSHOTS} graph snapshots.")
    _case, graph = await case_graph(session, caller, case.id, query)
    document = graph.as_dict(query.filters)
    known = {node["id"] for node in document["nodes"]}
    kept_positions = {
        key: {"x": float(value["x"]), "y": float(value["y"])}
        for key, value in (positions or {}).items()
        if key in known and isinstance(value, dict) and {"x", "y"} <= set(value)
    }
    content = {
        "query": query.describe(),
        "graph": document,
        "positions": kept_positions,
    }
    if len(json.dumps(content, default=str)) > MAX_SNAPSHOT_BYTES:
        raise ValidationFailed("The graph is too large to keep as a snapshot; narrow it first.")
    snapshot = GraphSnapshot(
        investigation_id=case.id,
        label=text,
        stats=document["stats"],
        content=json.loads(json.dumps(content, default=str)),
        created_by_id=caller.user_id,
        created_by_label=caller.actor.label,
    )
    session.add(snapshot)
    await session.flush()
    record(
        session,
        action="graph.snapshot_saved",
        actor=caller.actor,
        target_type="graph_snapshot",
        target_id=snapshot.id,
        request=request,
        details={"case": case.case_ref, "nodes": document["stats"]["nodes"]},
        investigation_id=case.id,
    )
    await session.commit()
    return snapshot


async def list_snapshots(
    session: AsyncSession, caller: Caller, case_id: str | uuid.UUID
) -> list[GraphSnapshot]:
    opened = await cases.open_case(session, case_id, caller)
    rows = await session.execute(
        select(GraphSnapshot)
        .where(GraphSnapshot.investigation_id == opened.case.id)
        .order_by(GraphSnapshot.created_at.desc())
    )
    return list(rows.scalars())


async def get_snapshot(
    session: AsyncSession, caller: Caller, snapshot_id: uuid.UUID
) -> GraphSnapshot:
    snapshot = await session.get(GraphSnapshot, snapshot_id)
    if snapshot is None:
        raise NotFound("The snapshot was not found.")
    try:
        await cases.open_case(session, snapshot.investigation_id, caller)
    except NotFound as error:
        raise NotFound("The snapshot was not found.") from error
    return snapshot


# --------------------------------------------------------------------------- exports
def audit_export(
    session: AsyncSession,
    caller: Caller,
    case: Investigation,
    fmt: str,
    graph: Graph,
    request: RequestInfo | None,
) -> None:
    record(
        session,
        action="graph.exported",
        actor=caller.actor,
        target_type="investigation",
        target_id=case.id,
        request=request,
        details={"case": case.case_ref, "format": fmt, "nodes": len(graph.nodes)},
        investigation_id=case.id,
    )
