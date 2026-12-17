"""The relationship graph (Phase 7): case graphs, neighbourhoods, paths,
relationship review and confidence, entity resolution, snapshots and exports.

Case routes need ``cases:read`` and access to the case (changes need an
editor role); an entity's neighbourhood and paths outside a case need
``evidence:read``. Every graph shows only what the caller may see.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response, status

from omniosint.api.deps import (
    RequestInfoDep,
    SessionDep,
    caller_of,
    permission_doc,
    require,
)
from omniosint.api.schemas.common import ERROR_RESPONSES
from omniosint.api.schemas.graph import (
    AssertIn,
    AssertOut,
    AssessIn,
    DecideIn,
    GraphOut,
    MergeCandidateList,
    MergeCandidateOut,
    PathOut,
    ProposeIn,
    RelationshipDetailOut,
    RelationshipReviewIn,
    RelationshipReviewOut,
    RelationTypeList,
    RelationTypeOut,
    SnapshotDetailOut,
    SnapshotIn,
    SnapshotList,
    SnapshotOut,
    UnmergeIn,
    UnmergeOut,
)
from omniosint.auth.permissions import Permission
from omniosint.auth.service import Principal
from omniosint.cases import service as cases
from omniosint.graph_engine import service as graph
from omniosint.graph_engine.builder import DEFAULT_NODES, MAX_DEPTH, MAX_NODES, GraphFilters
from omniosint.graph_engine.export import FORMATS, export
from omniosint.graph_engine.status import STATUS_LABELS

router = APIRouter(prefix="/graph", tags=["graph"])

CanReadCases = Annotated[Principal, Depends(require(Permission.CASES_READ))]
CanReadEvidence = Annotated[Principal, Depends(require(Permission.EVIDENCE_READ))]
CanReview = Annotated[Principal, Depends(require(Permission.EVIDENCE_REVIEW))]
CanResolve = Annotated[Principal, Depends(require(Permission.ENTITIES_RESOLVE))]
_ERRORS: dict[int | str, dict[str, Any]] = {401: ERROR_RESPONSES[401], 403: ERROR_RESPONSES[403]}
_ONE: dict[int | str, dict[str, Any]] = {**_ERRORS, 404: ERROR_RESPONSES[404]}
_CHANGE: dict[int | str, dict[str, Any]] = {
    **_ONE,
    409: ERROR_RESPONSES[409],
    422: ERROR_RESPONSES[422],
}
_DOC_CASES = permission_doc(Permission.CASES_READ)


def graph_query(
    depth: Annotated[int, Query(ge=0, le=MAX_DEPTH, description="Relationships out.")] = 1,
    scope: Annotated[
        Literal["case", "visible"],
        Query(
            description=(
                "case: only evidence attached to the case; visible: all evidence you may see."
            )
        ),
    ] = "case",
    entity_types: Annotated[list[str] | None, Query(max_length=40)] = None,
    relation_types: Annotated[list[str] | None, Query(max_length=100)] = None,
    statuses: Annotated[list[str] | None, Query(max_length=10)] = None,
    include_rejected: bool = False,
    include_derived: bool = True,
    include_simulated: bool = True,
    since: datetime | None = None,
    until: datetime | None = None,
    min_sources: Annotated[int, Query(ge=0, le=20)] = 0,
    max_nodes: Annotated[int, Query(ge=1, le=MAX_NODES)] = DEFAULT_NODES,
) -> graph.GraphQuery:
    return graph.GraphQuery(
        depth=depth,
        case_only=scope == "case",
        include_simulated=include_simulated,
        since=since,
        until=until,
        max_nodes=max_nodes,
        filters=GraphFilters(
            entity_types=frozenset(entity_types or ()),
            relation_types=frozenset(relation_types or ()),
            statuses=frozenset(statuses or ()),
            include_rejected=include_rejected,
            include_derived=include_derived,
            min_independent_sources=min_sources,
        ),
    )


QueryDep = Annotated[graph.GraphQuery, Depends(graph_query)]


@router.get(
    "/relation-types",
    response_model=RelationTypeList,
    summary="Relationship types and statuses",
    description="What each relationship type means, read in both directions.",
    openapi_extra=_DOC_CASES,
    responses=_ERRORS,
)
async def relation_types(_principal: CanReadCases) -> RelationTypeList:
    return RelationTypeList(
        items=[RelationTypeOut(**item) for item in graph.relation_types()],
        statuses=STATUS_LABELS,
    )


@router.get(
    "/investigations/{case}",
    response_model=GraphOut,
    summary="The investigation's graph",
    description=(
        "The case's entities (its indicators and attached evidence) and the relationships "
        "between them and their neighbours, `depth` relationships out. Each edge says whether "
        "it is derived, a candidate, observed, supported by independent sources, or reviewed."
    ),
    openapi_extra=_DOC_CASES,
    responses=_ONE,
)
async def case_graph(
    case: str, principal: CanReadCases, session: SessionDep, query: QueryDep
) -> dict[str, Any]:
    _case, built = await graph.case_graph(session, caller_of(principal), case, query)
    return built.as_dict(query.filters)


@router.get(
    "/investigations/{case}/export",
    summary="Export the investigation's graph",
    description="JSON, GraphML, or the nodes or edges as CSV. Exports are audited.",
    openapi_extra=_DOC_CASES,
    responses={
        **_ONE,
        200: {
            "content": {
                "application/json": {},
                "application/graphml+xml": {},
                "text/csv": {},
            }
        },
    },
)
async def export_case_graph(
    case: str,
    principal: CanReadCases,
    session: SessionDep,
    info: RequestInfoDep,
    query: QueryDep,
    format: Annotated[Literal["json", "graphml", "nodes.csv", "edges.csv"], Query()] = "json",
) -> Response:
    caller = caller_of(principal)
    opened, built = await graph.case_graph(session, caller, case, query)
    body, media = export(
        built,
        format,
        filters=query.filters,
        context={"investigation": opened.case_ref, "query": query.describe()},
    )
    graph.audit_export(session, caller, opened, format, built, info)
    await session.commit()
    suffix = FORMATS[format][1]
    return Response(
        content=body,
        media_type=f"{media}; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{opened.case_ref}-graph.{suffix}"'},
    )


@router.get(
    "/investigations/{case}/relationships/{relationship_id}",
    response_model=RelationshipDetailOut,
    summary="A relationship in the investigation",
    description=(
        "The edge, the evidence behind it, the cases' assertions of it, its review history "
        "and its confidence, dimension by dimension."
    ),
    openapi_extra=_DOC_CASES,
    responses=_ONE,
)
async def relationship_detail(
    case: str, relationship_id: uuid.UUID, principal: CanReadCases, session: SessionDep
) -> dict[str, Any]:
    caller = caller_of(principal)
    await cases.open_case(session, case, caller)
    return await graph.relationship_detail(session, caller, relationship_id)


@router.post(
    "/investigations/{case}/relationships",
    response_model=AssertOut,
    status_code=status.HTTP_201_CREATED,
    summary="Assert a relationship",
    description=(
        "An analyst's hypothesis, recorded in this case: it is a candidate until reviewed as "
        "verified against evidence."
    ),
    openapi_extra=_DOC_CASES,
    responses=_CHANGE,
)
async def assert_relationship(
    case: str,
    body: AssertIn,
    principal: CanReadCases,
    session: SessionDep,
    info: RequestInfoDep,
) -> AssertOut:
    row = await graph.assert_relationship(
        session,
        caller_of(principal),
        case,
        body.source_entity_id,
        body.target_entity_id,
        body.type,
        body.note,
        request=info,
    )
    return AssertOut(id=row.id, status="candidate")


@router.post(
    "/investigations/{case}/relationships/{relationship_id}/reviews",
    response_model=list[RelationshipReviewOut],
    status_code=status.HTTP_201_CREATED,
    summary="Review a relationship",
    description=(
        "Record verified, conflicting, rejected or needs_review (or cleared, to return to "
        "what the evidence says). Verified needs cited evidence that was itself reviewed as "
        "verified. Needs evidence:review and an editor role."
    ),
    openapi_extra=permission_doc(Permission.EVIDENCE_REVIEW),
    responses=_CHANGE,
)
async def review_relationship(
    case: str,
    relationship_id: uuid.UUID,
    body: RelationshipReviewIn,
    principal: CanReview,
    session: SessionDep,
    info: RequestInfoDep,
) -> list[RelationshipReviewOut]:
    reviews = await graph.review_relationship(
        session,
        caller_of(principal),
        case,
        relationship_id,
        body.decision,
        body.rationale,
        body.evidence_ids,
        request=info,
    )
    return [
        RelationshipReviewOut(
            id=str(item.id),
            relationship_id=str(item.relationship_id),
            decision=item.decision,
            rationale=item.rationale,
            evidence_ids=item.evidence_ids,
            reviewer=item.reviewer_label,
            reviewed_at=item.reviewed_at,
        )
        for item in reviews
    ]


@router.post(
    "/investigations/{case}/relationships/{relationship_id}/confidence",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Assess one confidence dimension of a relationship",
    description="Kept with its history next to the computed value; never blended into a score.",
    openapi_extra=permission_doc(Permission.EVIDENCE_REVIEW),
    responses=_CHANGE,
)
async def assess_relationship(
    case: str,
    relationship_id: uuid.UUID,
    body: AssessIn,
    principal: CanReview,
    session: SessionDep,
    info: RequestInfoDep,
) -> Response:
    await graph.assess_relationship(
        session,
        caller_of(principal),
        case,
        relationship_id,
        body.dimension,
        body.value,
        body.rationale,
        request=info,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/investigations/{case}/candidates",
    response_model=MergeCandidateList,
    summary="Possible duplicate entities in the investigation",
    description=(
        "Pairs of the case's entities that may be the same thing, awaiting review. The "
        "identifier rules run first when you may resolve entities."
    ),
    openapi_extra=_DOC_CASES,
    responses=_ONE,
)
async def case_candidates(
    case: str, principal: CanReadCases, session: SessionDep
) -> MergeCandidateList:
    caller = caller_of(principal)
    _case, items = await graph.case_candidates(session, caller, case)
    return MergeCandidateList(
        items=[MergeCandidateOut(**item) for item in items],
        can_resolve=graph.allows_resolve(caller),
    )


async def _candidate_out(session: SessionDep, row: Any) -> MergeCandidateOut:
    return MergeCandidateOut(**(await graph.describe_candidates(session, [row]))[0])


@router.post(
    "/investigations/{case}/candidates",
    response_model=MergeCandidateOut,
    status_code=status.HTTP_201_CREATED,
    summary="Propose that two entities are the same",
    openapi_extra=permission_doc(Permission.ENTITIES_RESOLVE),
    responses=_CHANGE,
)
async def propose_merge(
    case: str,
    body: ProposeIn,
    principal: CanResolve,
    session: SessionDep,
    info: RequestInfoDep,
) -> MergeCandidateOut:
    row = await graph.propose_merge(
        session,
        caller_of(principal),
        case,
        body.entity_a_id,
        body.entity_b_id,
        body.rationale,
        request=info,
    )
    return await _candidate_out(session, row)


@router.post(
    "/investigations/{case}/candidates/{candidate_id}/decision",
    response_model=MergeCandidateOut,
    summary="Merge or reject a candidate pair",
    description=(
        "A merge needs a rationale and evidence about the entities (unless an identifier rule "
        "found the pair); names, usernames, images and locations need evidence reviewed as "
        "verified. Merges apply in every case and can be undone."
    ),
    openapi_extra=permission_doc(Permission.ENTITIES_RESOLVE),
    responses=_CHANGE,
)
async def decide_merge(
    case: str,
    candidate_id: uuid.UUID,
    body: DecideIn,
    principal: CanResolve,
    session: SessionDep,
    info: RequestInfoDep,
) -> MergeCandidateOut:
    row = await graph.decide_merge(
        session,
        caller_of(principal),
        case,
        candidate_id,
        body.decision,
        body.rationale,
        survivor_id=body.survivor_id,
        evidence_ids=body.evidence_ids,
        request=info,
    )
    return await _candidate_out(session, row)


@router.post(
    "/investigations/{case}/entities/{entity_id}/unmerge",
    response_model=UnmergeOut,
    summary="Separate a merged entity again",
    openapi_extra=permission_doc(Permission.ENTITIES_RESOLVE),
    responses=_CHANGE,
)
async def unmerge(
    case: str,
    entity_id: uuid.UUID,
    body: UnmergeIn,
    principal: CanResolve,
    session: SessionDep,
    info: RequestInfoDep,
) -> UnmergeOut:
    entity = await graph.unmerge(
        session, caller_of(principal), case, entity_id, body.rationale, request=info
    )
    return UnmergeOut(id=entity.id, merged_into_id=entity.merged_into_id)


@router.get(
    "/investigations/{case}/snapshots",
    response_model=SnapshotList,
    summary="Saved graph snapshots",
    openapi_extra=_DOC_CASES,
    responses=_ONE,
)
async def list_snapshots(case: str, principal: CanReadCases, session: SessionDep) -> SnapshotList:
    rows = await graph.list_snapshots(session, caller_of(principal), case)
    return SnapshotList(items=[SnapshotOut.model_validate(row) for row in rows])


@router.post(
    "/investigations/{case}/snapshots",
    response_model=SnapshotOut,
    status_code=status.HTTP_201_CREATED,
    summary="Save the graph as a snapshot",
    description="Keeps the graph as it is now, with the filters used and the layout.",
    openapi_extra=_DOC_CASES,
    responses=_CHANGE,
)
async def save_snapshot(
    case: str,
    body: SnapshotIn,
    principal: CanReadCases,
    session: SessionDep,
    info: RequestInfoDep,
) -> SnapshotOut:
    query = graph.GraphQuery(
        depth=body.depth,
        case_only=body.case_only,
        include_simulated=body.include_simulated,
        filters=GraphFilters(
            entity_types=frozenset(body.entity_types),
            relation_types=frozenset(body.relation_types),
            statuses=frozenset(body.statuses),
            include_rejected=body.include_rejected,
            include_derived=body.include_derived,
        ),
    )
    snapshot = await graph.save_snapshot(
        session,
        caller_of(principal),
        case,
        body.label,
        query,
        positions=body.positions,
        request=info,
    )
    return SnapshotOut.model_validate(snapshot)


@router.get(
    "/snapshots/{snapshot_id}",
    response_model=SnapshotDetailOut,
    summary="A saved graph snapshot",
    openapi_extra=_DOC_CASES,
    responses=_ONE,
)
async def get_snapshot(
    snapshot_id: uuid.UUID, principal: CanReadCases, session: SessionDep
) -> SnapshotDetailOut:
    return SnapshotDetailOut.model_validate(
        await graph.get_snapshot(session, caller_of(principal), snapshot_id)
    )


@router.get(
    "/entities/{entity_id}",
    response_model=GraphOut,
    summary="An entity's neighbourhood",
    description="Relationships around one entity, from all the evidence you may see.",
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses=_ONE,
)
async def entity_graph(
    entity_id: uuid.UUID, principal: CanReadEvidence, session: SessionDep, query: QueryDep
) -> dict[str, Any]:
    built = await graph.entity_graph(session, caller_of(principal), entity_id, query)
    return built.as_dict(query.filters)


@router.get(
    "/paths",
    response_model=PathOut,
    summary="Shortest paths between two entities",
    description=(
        "Up to five shortest paths, relationships read in either direction, at most `depth` "
        "(up to 6) relationships long. With `investigation`, only that case's evidence counts."
    ),
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses=_ONE,
)
async def paths(
    principal: CanReadEvidence,
    session: SessionDep,
    query: QueryDep,
    start: Annotated[uuid.UUID, Query(alias="from")],
    end: Annotated[uuid.UUID, Query(alias="to")],
    investigation: str | None = None,
    max_depth: Annotated[int, Query(ge=1, le=6)] = 4,
) -> dict[str, Any]:
    found = await graph.paths(
        session,
        caller_of(principal),
        start,
        end,
        graph.GraphQuery(
            depth=max_depth,
            case_only=investigation is not None and query.case_only,
            include_simulated=query.include_simulated,
            since=query.since,
            until=query.until,
            filters=query.filters,
        ),
        case_id=investigation,
    )
    return {
        "paths": found.paths,
        "graph": found.graph.as_dict(query.filters),
        "explored": found.explored,
        "limited": found.limited,
    }
