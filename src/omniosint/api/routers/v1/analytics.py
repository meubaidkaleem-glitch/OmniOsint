"""Analytics (Phase 12).

Counts and measures over recorded data the caller may see: collection by
day and provider, evidence by kind and entity type, alerts, workflow runs,
entities shared between investigations, and the structure of a case's
relationship graph. Reading them needs ``evidence:read``.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel

from omniosint.analytics import service
from omniosint.api.deps import SessionDep, caller_of, permission_doc, require
from omniosint.api.schemas.common import ERROR_RESPONSES
from omniosint.auth.permissions import Permission
from omniosint.auth.service import Principal
from omniosint.cases.access import visibility_for
from omniosint.core.timeutil import utcnow
from omniosint.graph_engine.service import GraphQuery, case_graph

router = APIRouter(prefix="/analytics", tags=["analytics"])

CanRead = Annotated[Principal, Depends(require(Permission.EVIDENCE_READ))]

CENTRALITY_NOTE = (
    "Measures describe the case's graph as drawn from collected evidence: a central entity "
    "is well connected in the data, which says nothing about its importance or role."
)


def _errors(*codes: int) -> dict[int | str, dict[str, Any]]:
    return {code: ERROR_RESPONSES[code] for code in codes}


class Count(BaseModel):
    key: str
    count: int


class DayOut(BaseModel):
    day: date
    lookups_completed: int
    lookups_failed: int
    evidence: int
    alerts: int
    workflow_runs: int


class ProviderActivityOut(BaseModel):
    provider_id: str
    lookups: int
    completed: int
    failed: int
    other: int
    failure_rate: float | None
    median_seconds: float | None
    evidence: int


class OverviewOut(BaseModel):
    since: datetime
    until: datetime
    days: list[DayOut]
    providers: list[ProviderActivityOut]
    observation_kinds: list[Count]
    entity_types: list[Count]
    case_statuses: list[Count]
    alert_severities: list[Count]
    workflow_statuses: list[Count]
    simulated_evidence: int
    notes: list[str]


class CaseRef(BaseModel):
    id: uuid.UUID
    title: str


class SharedEntityOut(BaseModel):
    entity_id: uuid.UUID
    type: str
    label: str
    cases: list[CaseRef]


class SharedEntities(BaseModel):
    items: list[SharedEntityOut]
    note: str


class NodeMeasureOut(BaseModel):
    entity_id: uuid.UUID
    type: str
    label: str
    degree: int
    degree_centrality: float
    betweenness: float | None


class GraphMeasuresOut(BaseModel):
    investigation_id: uuid.UUID
    depth: int
    nodes: int
    edges: int
    components: int
    largest_component: int
    density: float
    isolated: int
    top_degree: list[NodeMeasureOut]
    top_betweenness: list[NodeMeasureOut]
    edge_status: list[Count]
    relation_types: list[Count]
    notes: list[str]


def _counts(rows: list[tuple[str, int]]) -> list[Count]:
    return [Count(key=key, count=count) for key, count in rows]


@router.get(
    "/overview",
    response_model=OverviewOut,
    summary="Collection, evidence, alerts and workflow figures",
    description="Counts per day and per provider over the last `days` days (at most 365).",
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses=_errors(401, 403),
)
async def overview(
    principal: CanRead,
    session: SessionDep,
    days: Annotated[int, Query(ge=1, le=service.MAX_DAYS)] = 30,
) -> OverviewOut:
    visibility = await visibility_for(session, caller_of(principal))
    result = await service.overview(session, visibility, days=days, now=utcnow())
    return OverviewOut(
        since=result.since,
        until=result.until,
        days=[_day(row) for row in result.days],
        providers=[_provider(row) for row in result.providers],
        observation_kinds=_counts(result.observation_kinds),
        entity_types=_counts(result.entity_types),
        case_statuses=_counts(result.case_statuses),
        alert_severities=_counts(result.alert_severities),
        workflow_statuses=_counts(result.workflow_statuses),
        simulated_evidence=result.simulated_evidence,
        notes=result.notes,
    )


def _day(row: service.DayRow) -> DayOut:
    return DayOut(
        day=row.day,
        lookups_completed=row.lookups_completed,
        lookups_failed=row.lookups_failed,
        evidence=row.evidence,
        alerts=row.alerts,
        workflow_runs=row.workflow_runs,
    )


def _provider(row: service.ProviderRow) -> ProviderActivityOut:
    return ProviderActivityOut(
        provider_id=row.provider_id,
        lookups=row.lookups,
        completed=row.completed,
        failed=row.failed,
        other=row.other,
        failure_rate=row.failure_rate,
        median_seconds=row.median_seconds,
        evidence=row.evidence,
    )


@router.get(
    "/shared-entities",
    response_model=SharedEntities,
    summary="Entities observed in more than one investigation",
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses=_errors(401, 403),
)
async def shared_entities(
    principal: CanRead,
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> SharedEntities:
    visibility = await visibility_for(session, caller_of(principal))
    rows = await service.shared_entities(session, visibility, limit=limit)
    return SharedEntities(
        items=[
            SharedEntityOut(
                entity_id=row.entity_id,
                type=row.type,
                label=row.label,
                cases=[CaseRef(id=case_id, title=title) for case_id, title in row.cases],
            )
            for row in rows
        ],
        note=(
            "Only investigations you can open are counted. Appearing in two cases means the "
            "same entity was observed in both, not that the cases are about the same subject."
        ),
    )


@router.get(
    "/cases/{case_id}/graph",
    response_model=GraphMeasuresOut,
    summary="Structure of a case's relationship graph",
    description=CENTRALITY_NOTE,
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses=_errors(401, 403, 404),
)
async def case_graph_measures(
    case_id: str,
    principal: CanRead,
    session: SessionDep,
    depth: Annotated[int, Query(ge=1, le=3)] = 2,
) -> GraphMeasuresOut:
    case, graph = await case_graph(session, caller_of(principal), case_id, GraphQuery(depth=depth))
    measures = service.measure(graph)

    def node(item: service.NodeMeasure) -> NodeMeasureOut:
        return NodeMeasureOut(
            entity_id=item.entity_id,
            type=item.type,
            label=item.label,
            degree=item.degree,
            degree_centrality=item.degree_centrality,
            betweenness=item.betweenness,
        )

    return GraphMeasuresOut(
        investigation_id=case.id,
        depth=depth,
        nodes=measures.nodes,
        edges=measures.edges,
        components=measures.components,
        largest_component=measures.largest_component,
        density=measures.density,
        isolated=measures.isolated,
        top_degree=[node(item) for item in measures.top_degree],
        top_betweenness=[node(item) for item in measures.top_betweenness],
        edge_status=_counts(measures.edge_status),
        relation_types=_counts(measures.relation_types),
        notes=[CENTRALITY_NOTE, *graph.notes, *measures.notes],
    )
