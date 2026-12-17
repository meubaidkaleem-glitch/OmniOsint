"""Investigations: cases, their members, scopes, indicators, evidence,
findings, notes, activity, timeline, results, export and comparison.

Every route needs ``cases:read``; what a caller may do inside a case depends on
their role there (owner, editor, viewer), raised by ``cases:read_all`` (viewer
everywhere) and ``cases:manage_all`` (owner everywhere). A case the caller
cannot open answers 404, as if it did not exist.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.api.deps import (
    ContextDep,
    IntelDep,
    RequestInfoDep,
    SessionDep,
    caller_of,
    permission_doc,
    require,
)
from omniosint.api.routers.v1.evidence import integrity_out, raw_response_for, verification_of
from omniosint.api.schemas.cases import (
    ActivityItemOut,
    ActivityList,
    AttachIn,
    CaseDetailOut,
    CaseEntityList,
    CaseEntityOut,
    CaseEvidenceDetailOut,
    CaseIn,
    CaseListOut,
    CaseOut,
    CaseRequestList,
    CaseRequestOut,
    CaseScopeIn,
    CaseUpdateIn,
    CiteIn,
    CompareOut,
    CountsOut,
    DuplicateIn,
    FindingIn,
    FindingList,
    FindingOut,
    FindingRefOut,
    FindingUpdateIn,
    IndicatorIn,
    IndicatorOut,
    MemberIn,
    MemberOut,
    NoteIn,
    NoteList,
    NoteOut,
    NoteUpdateIn,
    ReasonIn,
    ResultListOut,
    ResultRowOut,
    StatusIn,
    TimelineItemOut,
    TimelineOut,
    UserRefOut,
)
from omniosint.api.schemas.common import ERROR_RESPONSES
from omniosint.api.schemas.intel import (
    EntityOut,
    EvidenceOut,
    JobOut,
    RawOut,
    RequestOut,
    ReviewIn,
    ReviewOut,
    ScopeOut,
    SourceOut,
)
from omniosint.audit.service import record
from omniosint.auth.permissions import Permission
from omniosint.auth.service import Principal
from omniosint.cases import service as cases
from omniosint.cases import views, work
from omniosint.cases.access import allows, visibility_for
from omniosint.collection import service as collection
from omniosint.collection.inputs import resolve
from omniosint.core.errors import NotFound
from omniosint.core.pagination import DEFAULT_LIMIT, MAX_LIMIT
from omniosint.database.models import (
    CollectionJob,
    Evidence,
    EvidenceSource,
    Indicator,
    Investigation,
    InvestigationEvidence,
    User,
)
from omniosint.evidence import entities as entity_registry
from omniosint.evidence import reviews as review_service
from omniosint.evidence import service as evidence_service
from omniosint.indicators.types import TYPE_INFO, IndicatorType
from omniosint.scopes.service import scope_status

router = APIRouter(prefix="/investigations", tags=["investigations"])

CanRead = Annotated[Principal, Depends(require(Permission.CASES_READ))]
CanCreate = Annotated[Principal, Depends(require(Permission.CASES_CREATE))]
CanDelete = Annotated[Principal, Depends(require(Permission.CASES_DELETE))]
_ERRORS: dict[int | str, dict[str, Any]] = {401: ERROR_RESPONSES[401], 403: ERROR_RESPONSES[403]}
_ONE: dict[int | str, dict[str, Any]] = {**_ERRORS, 404: ERROR_RESPONSES[404]}
_CHANGE: dict[int | str, dict[str, Any]] = {
    **_ONE,
    409: ERROR_RESPONSES[409],
    422: ERROR_RESPONSES[422],
}
_DOC_READ = permission_doc(Permission.CASES_READ)


# --------------------------------------------------------------------------- helpers
async def _case_out(session: AsyncSession, case: Investigation, role: str | None) -> CaseOut:
    assignee = await session.get(User, case.assignee_id) if case.assignee_id else None
    data = {name: getattr(case, name) for name in CaseOut.model_fields if hasattr(case, name)}
    data.pop("assignee", None)
    data.pop("role", None)
    return CaseOut(
        **data,
        assignee=UserRefOut(
            id=assignee.id, username=assignee.username, display_name=assignee.display_name
        )
        if assignee
        else None,
        role=role,
    )


def _indicator_out(row: Indicator) -> IndicatorOut:
    info = TYPE_INFO.get(IndicatorType(row.type))
    return IndicatorOut(
        id=row.id,
        input_text=row.input_text,
        type=row.type,
        label=info.label if info else row.type,
        value=row.value,
        display=row.display,
        entity_id=row.entity_id,
        readings=row.readings,
        note=row.note,
        created_by=row.created_by,
        created_at=row.created_at,
    )


def _scope_out(scope: Any) -> ScopeOut:
    data = {name: getattr(scope, name) for name in ScopeOut.model_fields if name != "status"}
    return ScopeOut(**data, status=scope_status(scope))


async def _detail(session: AsyncSession, opened: cases.OpenCase) -> CaseDetailOut:
    case = opened.case
    counts = await cases.case_counts(session, case.id)
    return CaseDetailOut(
        investigation=await _case_out(session, case, opened.role),
        counts=CountsOut(**asdict(counts)),
        members=[
            MemberOut.model_validate(member, from_attributes=True)
            for member in await cases.list_members(session, case)
        ],
        scopes=[_scope_out(scope) for scope in await cases.case_scopes(session, case.id)],
        indicators=[_indicator_out(row) for row in await cases.list_indicators(session, case)],
        can_edit=allows(opened.role, "edit") and case.status in cases.WRITABLE,
        can_manage=allows(opened.role, "manage"),
        writable=case.status in cases.WRITABLE,
        collectable=case.status in cases.COLLECTABLE,
        next_statuses=sorted(cases.TRANSITIONS[case.status]),
    )


def _finding_out(view: work.FindingView) -> FindingOut:
    finding = view.finding
    return FindingOut(
        id=finding.id,
        title=finding.title,
        summary=finding.summary,
        category=finding.category,
        severity=finding.severity,
        status=finding.status,
        evidence_ids=view.evidence_ids,
        cites_simulated=view.cites_simulated,
        kind=finding.kind,
        vulnerability=finding.vulnerability,
        verified_evidence_ids=view.verified_evidence_ids,
        kind_warning=view.kind_warning,
        created_by=finding.created_by,
        created_at=finding.created_at,
        updated_at=finding.updated_at,
    )


async def _attachment(
    session: AsyncSession, case: Investigation, evidence_id: uuid.UUID
) -> tuple[Evidence, InvestigationEvidence]:
    row = await session.get(InvestigationEvidence, (case.id, evidence_id))
    evidence = await session.get(Evidence, evidence_id) if row is not None else None
    if row is None or evidence is None:
        raise NotFound("The evidence is not attached to this investigation.")
    return evidence, row


# --------------------------------------------------------------------------- cases
@router.get(
    "",
    response_model=CaseListOut,
    summary="Search investigations",
    description=(
        "The investigations you can open. `q` matches the title, reference, description, "
        "objective, tags and indicator values; filter by status, tag, assignee and creation "
        "date. `deleted=true` lists deleted investigations awaiting purge (needs cases:delete)."
    ),
    openapi_extra=_DOC_READ,
    responses=_ERRORS,
)
async def list_cases(
    principal: CanRead,
    session: SessionDep,
    q: Annotated[str | None, Query(max_length=200)] = None,
    status_filter: Annotated[
        list[
            Literal[
                "draft",
                "planned",
                "running",
                "paused",
                "awaiting_review",
                "completed",
                "archived",
            ]
        ]
        | None,
        Query(alias="status"),
    ] = None,
    tag: Annotated[str | None, Query(max_length=32)] = None,
    assignee: uuid.UUID | None = None,
    created_from: datetime | None = None,
    created_to: datetime | None = None,
    deleted: bool = False,
    sort: Literal["updated", "created", "title", "reference"] = "updated",
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
) -> CaseListOut:
    found = await cases.list_cases(
        session,
        caller_of(principal),
        cases.CaseQuery(
            text=q,
            statuses=tuple(status_filter or ()),
            tag=tag,
            assignee=assignee,
            created_from=created_from,
            created_to=created_to,
            deleted=deleted,
            sort=sort,
            offset=offset,
            limit=limit,
        ),
    )
    caller = caller_of(principal)
    items = []
    for case in found.items:
        role = found.roles.get(case.id)
        if caller.manages_all_cases:
            role = "owner"
        elif role is None and caller.reads_all_cases:
            role = "viewer"
        items.append(await _case_out(session, case, role))
    return CaseListOut(items=items, total=found.total, offset=offset, limit=limit)


@router.post(
    "",
    response_model=CaseDetailOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create an investigation",
    description="You become its owner. An assignee is added as an editor.",
    openapi_extra=permission_doc(Permission.CASES_CREATE),
    responses=_CHANGE,
)
async def create_case(
    body: CaseIn, principal: CanCreate, session: SessionDep, info: RequestInfoDep
) -> CaseDetailOut:
    caller = caller_of(principal)
    case = await cases.create_case(
        session,
        cases.CaseInput(
            title=body.title,
            description=body.description,
            objective=body.objective,
            tags=body.tags,
            assignee=body.assignee,
            status=body.status,
        ),
        caller=caller,
        request=info,
    )
    return await _detail(session, await cases.open_case(session, case.id, caller))


@router.get(
    "/compare",
    response_model=CompareOut,
    summary="Compare two investigations",
    description="Indicators, entities and sources the two share, and those only one has.",
    openapi_extra=_DOC_READ,
    responses=_ONE,
)
async def compare_cases(
    principal: CanRead,
    session: SessionDep,
    a: Annotated[str, Query(max_length=64)],
    b: Annotated[str, Query(max_length=64)],
) -> CompareOut:
    caller = caller_of(principal)
    first = (await cases.open_case(session, a, caller)).case
    second = (await cases.open_case(session, b, caller)).case
    return CompareOut(**await views.compare(session, first, second))


@router.get(
    "/{case}",
    response_model=CaseDetailOut,
    summary="Open an investigation",
    openapi_extra=_DOC_READ,
    responses=_ONE,
)
async def get_case(case: str, principal: CanRead, session: SessionDep) -> CaseDetailOut:
    return await _detail(session, await cases.open_case(session, case, caller_of(principal)))


@router.patch(
    "/{case}",
    response_model=CaseDetailOut,
    summary="Change an investigation's details",
    description="Title, description, objective, tags and assignee. Owners only.",
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def update_case(
    case: str,
    body: CaseUpdateIn,
    principal: CanRead,
    session: SessionDep,
    info: RequestInfoDep,
) -> CaseDetailOut:
    caller = caller_of(principal)
    updated = await cases.update_case(
        session,
        case,
        cases.CaseChanges(
            title=body.title,
            description=body.description,
            objective=body.objective,
            tags=body.tags,
            assignee=body.assignee,
            clear_assignee=body.clear_assignee,
        ),
        caller=caller,
        request=info,
    )
    return await _detail(session, await cases.open_case(session, updated.id, caller))


@router.post(
    "/{case}/status",
    response_model=CaseDetailOut,
    summary="Change an investigation's status",
    description=(
        "Draft and planned move to running; running to paused, awaiting review or "
        "completed; paused back to running; awaiting review to running or completed. "
        "Archiving and reopening have their own actions."
    ),
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def set_status(
    case: str, body: StatusIn, principal: CanRead, session: SessionDep, info: RequestInfoDep
) -> CaseDetailOut:
    caller = caller_of(principal)
    changed = await cases.set_status(
        session, case, body.status, caller=caller, reason=body.reason, request=info
    )
    return await _detail(session, await cases.open_case(session, changed.id, caller))


@router.post(
    "/{case}/archive",
    response_model=CaseDetailOut,
    summary="Archive an investigation",
    description="An archived investigation is read-only until it is reopened. Owners only.",
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def archive_case(
    case: str, principal: CanRead, session: SessionDep, info: RequestInfoDep
) -> CaseDetailOut:
    caller = caller_of(principal)
    changed = await cases.archive_case(session, case, caller=caller, request=info)
    return await _detail(session, await cases.open_case(session, changed.id, caller))


@router.post(
    "/{case}/reopen",
    response_model=CaseDetailOut,
    summary="Reopen a completed or archived investigation",
    description="It returns to running, with its history intact. Owners only.",
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def reopen_case(
    case: str,
    principal: CanRead,
    session: SessionDep,
    info: RequestInfoDep,
    body: ReasonIn | None = None,
) -> CaseDetailOut:
    caller = caller_of(principal)
    changed = await cases.reopen_case(
        session, case, caller=caller, reason=body.reason if body else None, request=info
    )
    return await _detail(session, await cases.open_case(session, changed.id, caller))


@router.post(
    "/{case}/duplicate",
    response_model=CaseDetailOut,
    status_code=status.HTTP_201_CREATED,
    summary="Duplicate an investigation",
    description=(
        "A new draft with the same description, objective, tags, indicators and (if you may "
        "read scopes) scopes. Evidence, findings, notes and members are not copied."
    ),
    openapi_extra=permission_doc(Permission.CASES_CREATE),
    responses=_CHANGE,
)
async def duplicate_case(
    case: str,
    principal: CanCreate,
    session: SessionDep,
    info: RequestInfoDep,
    body: DuplicateIn | None = None,
) -> CaseDetailOut:
    caller = caller_of(principal)
    copy = await cases.duplicate_case(
        session, case, caller=caller, title=body.title if body else None, request=info
    )
    return await _detail(session, await cases.open_case(session, copy.id, caller))


@router.delete(
    "/{case}",
    response_model=CaseOut,
    summary="Delete an investigation",
    description=(
        "It disappears from lists and can be restored until it is purged after "
        "`cases.deleted_retention_days`. Its collection history and evidence are kept."
    ),
    openapi_extra=permission_doc(Permission.CASES_DELETE),
    responses=_ONE,
)
async def delete_case(
    case: str,
    principal: CanDelete,
    session: SessionDep,
    context: ContextDep,
    info: RequestInfoDep,
) -> CaseOut:
    deleted = await cases.delete_case(
        session,
        case,
        caller=caller_of(principal),
        retention_days=context.settings.cases.deleted_retention_days,
        request=info,
    )
    return await _case_out(session, deleted, None)


@router.post(
    "/{case}/restore",
    response_model=CaseOut,
    summary="Restore a deleted investigation",
    openapi_extra=permission_doc(Permission.CASES_DELETE),
    responses=_ONE,
)
async def restore_case(
    case: str, principal: CanDelete, session: SessionDep, info: RequestInfoDep
) -> CaseOut:
    restored = await cases.restore_case(session, case, caller=caller_of(principal), request=info)
    return await _case_out(session, restored, None)


# --------------------------------------------------------------------------- members
@router.put(
    "/{case}/members",
    response_model=MemberOut,
    summary="Add a member or change their role",
    description="Owners only. An investigation always keeps at least one owner.",
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def set_member(
    case: str, body: MemberIn, principal: CanRead, session: SessionDep, info: RequestInfoDep
) -> MemberOut:
    member = await cases.set_member(
        session, case, body.user, body.role, caller=caller_of(principal), request=info
    )
    return MemberOut.model_validate(member, from_attributes=True)


@router.delete(
    "/{case}/members/{user}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Remove a member",
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def remove_member(
    case: str, user: str, principal: CanRead, session: SessionDep, info: RequestInfoDep
) -> Response:
    await cases.remove_member(session, case, user, caller=caller_of(principal), request=info)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --------------------------------------------------------------------------- scopes
@router.post(
    "/{case}/scopes",
    response_model=ScopeOut,
    status_code=status.HTTP_201_CREATED,
    summary="Attach a recorded scope",
    description=(
        "Active collection in the investigation may use only its attached scopes. Owners "
        "with scopes:read; a revoked or expired scope cannot be attached."
    ),
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def attach_scope(
    case: str, body: CaseScopeIn, principal: CanRead, session: SessionDep, info: RequestInfoDep
) -> ScopeOut:
    scope = await cases.attach_scope(
        session, case, body.scope_id, caller=caller_of(principal), request=info
    )
    return _scope_out(scope)


@router.delete(
    "/{case}/scopes/{scope_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Detach a scope",
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def detach_scope(
    case: str, scope_id: uuid.UUID, principal: CanRead, session: SessionDep, info: RequestInfoDep
) -> Response:
    await cases.detach_scope(session, case, scope_id, caller=caller_of(principal), request=info)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --------------------------------------------------------------------------- indicators
@router.post(
    "/{case}/indicators",
    response_model=IndicatorOut,
    status_code=status.HTTP_201_CREATED,
    summary="Add an input indicator",
    description="Classified like a search; an ambiguous input needs `type`. Editors and owners.",
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def add_indicator(
    case: str,
    body: IndicatorIn,
    principal: CanRead,
    session: SessionDep,
    context: ContextDep,
    info: RequestInfoDep,
) -> IndicatorOut:
    indicator, result = resolve(
        body.input, body.type, default_region=context.settings.collection.default_phone_region
    )
    row = await cases.add_indicator(
        session,
        case,
        indicator,
        result,
        caller=caller_of(principal),
        note=body.note,
        request=info,
    )
    return _indicator_out(row)


@router.delete(
    "/{case}/indicators/{indicator_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Remove an indicator",
    description="Its collection history stays with the investigation.",
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def remove_indicator(
    case: str,
    indicator_id: uuid.UUID,
    principal: CanRead,
    session: SessionDep,
    info: RequestInfoDep,
) -> Response:
    await cases.remove_indicator(
        session, case, indicator_id, caller=caller_of(principal), request=info
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --------------------------------------------------------------------------- collection history
@router.get(
    "/{case}/requests",
    response_model=CaseRequestList,
    summary="Collection history",
    description="Every collection run for the investigation, newest first, with its jobs.",
    openapi_extra=_DOC_READ,
    responses=_ONE,
)
async def case_requests(
    case: str,
    principal: CanRead,
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> CaseRequestList:
    opened = await cases.open_case(session, case, caller_of(principal))
    page = await collection.list_requests(
        session, limit=limit, cursor=cursor, investigation_id=opened.case.id
    )
    items = []
    for request_row in page.items:
        jobs = (
            await session.execute(
                select(CollectionJob)
                .where(CollectionJob.request_id == request_row.id)
                .order_by(CollectionJob.created_at, CollectionJob.id)
            )
        ).scalars()
        items.append(
            CaseRequestOut(
                request=RequestOut.model_validate(request_row),
                jobs=[JobOut.model_validate(job) for job in jobs],
            )
        )
    return CaseRequestList(items=items, next_cursor=page.next_cursor)


# --------------------------------------------------------------------------- evidence
@router.get(
    "/{case}/evidence",
    response_model=ResultListOut,
    summary="Results: the evidence attached to the investigation",
    description=(
        "Filter, sort and page the results. `format=csv` downloads every matching row "
        "(cells that a spreadsheet would run as formulas are neutralised)."
    ),
    openapi_extra=_DOC_READ,
    responses=_ONE,
)
async def case_results(
    case: str,
    principal: CanRead,
    session: SessionDep,
    q: Annotated[str | None, Query(max_length=200)] = None,
    kind: Annotated[str | None, Query(max_length=64)] = None,
    source: Annotated[str | None, Query(max_length=64)] = None,
    entity_type: Annotated[str | None, Query(max_length=32)] = None,
    verification: Literal["unverified", "corroborated", "verified", "disputed"] | None = None,
    simulated: bool | None = None,
    sort: Literal["collected", "observed", "kind", "entity", "source"] = "collected",
    order: Literal["asc", "desc"] = "desc",
    offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = DEFAULT_LIMIT,
    format: Literal["json", "csv"] = "json",
) -> Any:
    opened = await cases.open_case(session, case, caller_of(principal))
    query = views.ResultFilter(
        text=q,
        kind=kind,
        source=source,
        entity_type=entity_type,
        verification=verification,
        simulated=simulated,
        sort=sort,
        descending=order == "desc",
        offset=0 if format == "csv" else offset,
        limit=views.MAX_EXPORT_ROWS if format == "csv" else limit,
    )
    rows, total = await views.results(session, opened.case, query)
    if format == "csv":
        return Response(
            content=views.results_csv(rows),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{opened.case.case_ref}-results.csv"'
            },
        )
    return ResultListOut(
        items=[
            ResultRowOut(
                evidence=EvidenceOut.model_validate(row.evidence),
                entity=EntityOut.model_validate(row.entity),
                attached=row.reason,
                attached_at=row.attached_at,
                verification=row.verification,
            )
            for row in rows
        ],
        total=total,
        offset=offset,
        limit=limit,
        facets=await views.result_facets(session, opened.case),
    )


@router.post(
    "/{case}/evidence",
    status_code=status.HTTP_201_CREATED,
    response_model=ResultRowOut,
    summary="Attach evidence to the investigation",
    description="Evidence you can see elsewhere (needs evidence:read). Editors and owners.",
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def attach_evidence(
    case: str, body: AttachIn, principal: CanRead, session: SessionDep, info: RequestInfoDep
) -> ResultRowOut:
    caller = caller_of(principal)
    if not principal.has(Permission.EVIDENCE_READ.value):
        raise NotFound("The evidence was not found.")
    visibility = await visibility_for(session, caller)
    evidence = await evidence_service.get_evidence(session, body.evidence_id, visibility=visibility)
    attachment = await cases.attach_evidence(
        session, case, evidence, caller=caller, note=body.note, request=info
    )
    entity = await entity_registry.get_entity(session, evidence.entity_id)
    current = await review_service.current_verification(session, [evidence])
    return ResultRowOut(
        evidence=EvidenceOut.model_validate(evidence),
        entity=EntityOut.model_validate(entity),
        attached="attached",
        attached_at=attachment.added_at,
        verification=current[evidence.id].status,
    )


@router.delete(
    "/{case}/evidence/{evidence_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Detach evidence an analyst attached",
    description="Evidence the investigation collected stays: it is part of its history.",
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def detach_evidence(
    case: str,
    evidence_id: uuid.UUID,
    principal: CanRead,
    session: SessionDep,
    info: RequestInfoDep,
) -> Response:
    await cases.detach_evidence(
        session, case, evidence_id, caller=caller_of(principal), request=info
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/{case}/evidence/{evidence_id}",
    response_model=CaseEvidenceDetailOut,
    summary="Evidence in the investigation",
    description=(
        "Provenance, integrity, verification history, the findings citing it and the notes "
        "about it. Members need no global evidence permission to see their case's evidence."
    ),
    openapi_extra=_DOC_READ,
    responses=_ONE,
)
async def case_evidence(
    case: str,
    evidence_id: uuid.UUID,
    principal: CanRead,
    session: SessionDep,
    intel: IntelDep,
) -> CaseEvidenceDetailOut:
    opened = await cases.open_case(session, case, caller_of(principal))
    evidence, attachment = await _attachment(session, opened.case, evidence_id)
    integrity = await evidence_service.check_integrity(session, evidence, intel.store)
    entity = await entity_registry.get_entity(session, evidence.entity_id)
    source = await session.get(EvidenceSource, evidence.source_id)
    return CaseEvidenceDetailOut(
        evidence=EvidenceOut.model_validate(evidence),
        entity=EntityOut.model_validate(entity),
        source=SourceOut.model_validate(source) if source else None,
        integrity=integrity_out(integrity),
        attached=attachment.reason,
        attached_at=attachment.added_at,
        verification=await verification_of(session, evidence),
        reviews=[
            ReviewOut.model_validate(review)
            for review in await review_service.reviews_for(session, evidence.id)
        ],
        findings=[
            FindingRefOut(
                id=finding.id,
                title=finding.title,
                status=finding.status,
                severity=finding.severity,
            )
            for finding in await work.findings_citing(session, opened.case, evidence.id)
        ],
        notes=[
            NoteOut.model_validate(note)
            for note in await work.list_notes(
                session, opened.case, target_type="evidence", target_id=evidence.id
            )
        ],
    )


@router.get(
    "/{case}/evidence/{evidence_id}/raw",
    response_model=RawOut,
    summary="The raw response behind evidence in the investigation",
    description="Masked; `unmasked=true` needs evidence:read_raw and is audited.",
    openapi_extra=_DOC_READ,
    responses={**_ONE, 409: ERROR_RESPONSES[409]},
)
async def case_evidence_raw(
    case: str,
    evidence_id: uuid.UUID,
    principal: CanRead,
    session: SessionDep,
    intel: IntelDep,
    info: RequestInfoDep,
    unmasked: bool = False,
) -> RawOut:
    opened = await cases.open_case(session, case, caller_of(principal))
    evidence, _attached = await _attachment(session, opened.case, evidence_id)
    return await raw_response_for(
        session,
        intel,
        evidence,
        principal,
        info,
        unmasked=unmasked,
        investigation_id=opened.case.id,
    )


@router.post(
    "/{case}/evidence/{evidence_id}/reviews",
    response_model=ReviewOut,
    status_code=status.HTTP_201_CREATED,
    summary="Review evidence in the investigation",
    description="Needs evidence:review and an editor role. Simulated evidence cannot be reviewed.",
    openapi_extra=permission_doc(Permission.EVIDENCE_REVIEW),
    responses=_CHANGE,
)
async def review_case_evidence(
    case: str,
    evidence_id: uuid.UUID,
    body: ReviewIn,
    principal: Annotated[Principal, Depends(require(Permission.EVIDENCE_REVIEW))],
    session: SessionDep,
    info: RequestInfoDep,
) -> ReviewOut:
    opened = await cases.open_case(session, case, caller_of(principal), "edit")
    evidence, _attached = await _attachment(session, opened.case, evidence_id)
    review = await review_service.review_evidence(
        session,
        evidence,
        body.status,
        body.rationale,
        actor=principal.actor,
        investigation_id=opened.case.id,
        request=info,
    )
    return ReviewOut.model_validate(review)


# --------------------------------------------------------------------------- findings
@router.get(
    "/{case}/findings",
    response_model=FindingList,
    summary="Findings",
    openapi_extra=_DOC_READ,
    responses=_ONE,
)
async def list_findings(
    case: str,
    principal: CanRead,
    session: SessionDep,
    status_filter: Annotated[
        Literal["candidate", "needs_review", "supported", "rejected"] | None,
        Query(alias="status"),
    ] = None,
) -> FindingList:
    opened = await cases.open_case(session, case, caller_of(principal))
    return FindingList(
        items=[
            _finding_out(view)
            for view in await work.list_findings(session, opened.case, status=status_filter)
        ]
    )


@router.post(
    "/{case}/findings",
    response_model=FindingOut,
    status_code=status.HTTP_201_CREATED,
    summary="State a finding",
    description=(
        "It may cite evidence attached to the investigation; a supported finding must cite "
        "some. Editors and owners."
    ),
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def create_finding(
    case: str, body: FindingIn, principal: CanRead, session: SessionDep, info: RequestInfoDep
) -> FindingOut:
    view = await work.create_finding(
        session,
        case,
        work.FindingInput(
            title=body.title,
            summary=body.summary,
            category=body.category,
            severity=body.severity,
            status=body.status,
            evidence_ids=body.evidence_ids,
            kind=body.kind,
            vulnerability=body.vulnerability,
        ),
        caller=caller_of(principal),
        request=info,
    )
    return _finding_out(view)


@router.patch(
    "/{case}/findings/{finding_id}",
    response_model=FindingOut,
    summary="Change a finding",
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def update_finding(
    case: str,
    finding_id: uuid.UUID,
    body: FindingUpdateIn,
    principal: CanRead,
    session: SessionDep,
    info: RequestInfoDep,
) -> FindingOut:
    view = await work.update_finding(
        session,
        case,
        finding_id,
        work.FindingChanges(
            title=body.title,
            summary=body.summary,
            category=body.category,
            severity=body.severity,
            status=body.status,
            kind=body.kind,
            vulnerability=body.vulnerability,
        ),
        caller=caller_of(principal),
        request=info,
    )
    return _finding_out(view)


@router.delete(
    "/{case}/findings/{finding_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a finding",
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def delete_finding(
    case: str,
    finding_id: uuid.UUID,
    principal: CanRead,
    session: SessionDep,
    info: RequestInfoDep,
) -> Response:
    await work.delete_finding(session, case, finding_id, caller=caller_of(principal), request=info)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{case}/findings/{finding_id}/evidence",
    response_model=FindingOut,
    summary="Cite evidence in a finding",
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def cite_evidence(
    case: str,
    finding_id: uuid.UUID,
    body: CiteIn,
    principal: CanRead,
    session: SessionDep,
    info: RequestInfoDep,
) -> FindingOut:
    view = await work.cite_evidence(
        session, case, finding_id, body.evidence_id, caller=caller_of(principal), request=info
    )
    return _finding_out(view)


@router.delete(
    "/{case}/findings/{finding_id}/evidence/{evidence_id}",
    response_model=FindingOut,
    summary="Stop citing evidence in a finding",
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def uncite_evidence(
    case: str,
    finding_id: uuid.UUID,
    evidence_id: uuid.UUID,
    principal: CanRead,
    session: SessionDep,
    info: RequestInfoDep,
) -> FindingOut:
    view = await work.uncite_evidence(
        session, case, finding_id, evidence_id, caller=caller_of(principal), request=info
    )
    return _finding_out(view)


# --------------------------------------------------------------------------- notes
@router.get(
    "/{case}/notes",
    response_model=NoteList,
    summary="Analyst notes",
    openapi_extra=_DOC_READ,
    responses=_ONE,
)
async def list_notes(
    case: str,
    principal: CanRead,
    session: SessionDep,
    target_type: Literal["investigation", "indicator", "evidence", "finding", "entity"]
    | None = None,
    target_id: uuid.UUID | None = None,
) -> NoteList:
    opened = await cases.open_case(session, case, caller_of(principal))
    notes = await work.list_notes(
        session, opened.case, target_type=target_type, target_id=target_id
    )
    return NoteList(items=[NoteOut.model_validate(note) for note in notes])


@router.post(
    "/{case}/notes",
    response_model=NoteOut,
    status_code=status.HTTP_201_CREATED,
    summary="Add a note",
    description=(
        "About the investigation, or one of its indicators, evidence, findings or entities."
    ),
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def add_note(
    case: str, body: NoteIn, principal: CanRead, session: SessionDep, info: RequestInfoDep
) -> NoteOut:
    note = await work.add_note(
        session,
        case,
        body.body,
        caller=caller_of(principal),
        target_type=body.target_type,
        target_id=body.target_id,
        request=info,
    )
    return NoteOut.model_validate(note)


@router.patch(
    "/{case}/notes/{note_id}",
    response_model=NoteOut,
    summary="Edit a note",
    description="Its author, or an owner of the investigation.",
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def edit_note(
    case: str,
    note_id: uuid.UUID,
    body: NoteUpdateIn,
    principal: CanRead,
    session: SessionDep,
    info: RequestInfoDep,
) -> NoteOut:
    note = await work.edit_note(
        session, case, note_id, body.body, caller=caller_of(principal), request=info
    )
    return NoteOut.model_validate(note)


@router.delete(
    "/{case}/notes/{note_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a note",
    openapi_extra=_DOC_READ,
    responses=_CHANGE,
)
async def delete_note(
    case: str, note_id: uuid.UUID, principal: CanRead, session: SessionDep, info: RequestInfoDep
) -> Response:
    await work.delete_note(session, case, note_id, caller=caller_of(principal), request=info)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --------------------------------------------------------------------------- views
@router.get(
    "/{case}/activity",
    response_model=ActivityList,
    summary="Activity log",
    description="Everything done in the investigation, newest first, from the audit trail.",
    openapi_extra=_DOC_READ,
    responses=_ONE,
)
async def case_activity(
    case: str,
    principal: CanRead,
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> ActivityList:
    opened = await cases.open_case(session, case, caller_of(principal))
    page = await views.activity(session, opened.case, limit=limit, cursor=cursor)
    return ActivityList(
        items=[ActivityItemOut.model_validate(item) for item in page.items],
        next_cursor=page.next_cursor,
    )


@router.get(
    "/{case}/timeline",
    response_model=TimelineOut,
    summary="Timeline",
    description=(
        "Observations (by the time the source says they were true, else when collected), "
        "collection runs, findings and status changes, newest first."
    ),
    openapi_extra=_DOC_READ,
    responses=_ONE,
)
async def case_timeline(case: str, principal: CanRead, session: SessionDep) -> TimelineOut:
    opened = await cases.open_case(session, case, caller_of(principal))
    items = await views.timeline(session, opened.case)
    return TimelineOut(
        items=[TimelineItemOut.model_validate(item, from_attributes=True) for item in items]
    )


@router.get(
    "/{case}/entities",
    response_model=CaseEntityList,
    summary="Entities in the investigation",
    description="From its indicators and its evidence, with how much evidence each has.",
    openapi_extra=_DOC_READ,
    responses=_ONE,
)
async def case_entities(case: str, principal: CanRead, session: SessionDep) -> CaseEntityList:
    opened = await cases.open_case(session, case, caller_of(principal))
    return CaseEntityList(
        items=[
            CaseEntityOut(
                entity=EntityOut.model_validate(item.entity),
                evidence=item.evidence,
                first_seen=item.first_seen,
                last_seen=item.last_seen,
                from_indicator=item.from_indicator,
                only_simulated=item.only_simulated,
            )
            for item in await views.case_entities(session, opened.case)
        ]
    )


@router.get(
    "/{case}/export",
    summary="Export the investigation",
    description=(
        "One JSON document with the case, members, scopes, indicators, collection history, "
        "evidence (with hashes and reviews), findings and notes. Raw responses are left out "
        "unless `include_raw=true`, and then included only masked. Every export is audited."
    ),
    openapi_extra=_DOC_READ,
    responses={
        **_ONE,
        200: {"description": "The export", "content": {"application/json": {}}},
    },
)
async def export_case(
    case: str,
    principal: CanRead,
    session: SessionDep,
    intel: IntelDep,
    info: RequestInfoDep,
    include_raw: bool = False,
) -> Response:
    opened = await cases.open_case(session, case, caller_of(principal))
    document = await views.export_case(
        session,
        opened.case,
        exported_by=principal.username,
        include_raw=include_raw,
        store=intel.store if include_raw else None,
    )
    body = json.dumps(document, ensure_ascii=False, indent=2, default=str).encode("utf-8")
    digest = hashlib.sha256(body).hexdigest()
    record(
        session,
        action="case.exported",
        actor=principal.actor,
        target_type="investigation",
        target_id=opened.case.id,
        request=info,
        details={
            "case": opened.case.case_ref,
            "include_raw": include_raw,
            "sha256": digest,
            "evidence": len(document["evidence"]),
        },
        investigation_id=opened.case.id,
    )
    await session.commit()
    # The bytes sent are the bytes hashed and recorded in the audit trail.
    return Response(
        content=body,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{opened.case.case_ref}.json"',
            "X-Content-SHA256": digest,
        },
    )
