"""Saved workflows (Phase 12).

Seeing saved workflows needs ``cases:read``; creating, changing and archiving
them needs ``workflows:manage``. A run belongs to a case: reading it needs the
right to read the case; starting, cancelling and retrying it needs
``collection:run`` and the right to change the case. Runs are carried out by
the worker; each stage attempt is recorded as a step with its input, output
and error.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from omniosint.api.deps import (
    IntelDep,
    RequestInfoDep,
    SessionDep,
    caller_of,
    permission_doc,
    require,
)
from omniosint.api.schemas.common import ERROR_RESPONSES
from omniosint.auth.permissions import Permission
from omniosint.auth.service import Principal
from omniosint.cases.access import visibility_for
from omniosint.cases.service import open_case
from omniosint.core.errors import NotFound, PermissionDenied
from omniosint.database.models import (
    Investigation,
    User,
    Workflow,
    WorkflowRun,
    WorkflowRunStep,
    WorkflowVersion,
)
from omniosint.indicators.types import IndicatorType
from omniosint.workflows import service
from omniosint.workflows.definition import (
    EXAMPLE_DEFINITION,
    EXTRACTABLE,
    MAX_INPUTS,
    MAX_STAGES,
    stage_catalogue,
)

router = APIRouter(prefix="/workflows", tags=["workflows"])

CanRead = Annotated[Principal, Depends(require(Permission.CASES_READ))]
CanManage = Annotated[Principal, Depends(require(Permission.WORKFLOWS_MANAGE))]
CanRun = Annotated[Principal, Depends(require(Permission.COLLECTION_RUN))]
RunStatus = Literal["queued", "running", "completed", "failed", "cancelled"]
StepStatus = Literal["running", "waiting", "completed", "failed", "cancelled"]


def _errors(*codes: int) -> dict[int | str, dict[str, Any]]:
    return {code: ERROR_RESPONSES[code] for code in codes}


# --------------------------------------------------------------------------- schemas
class StageOut(BaseModel):
    key: str
    type: str
    source: str
    label: str
    params: dict[str, Any]


class DefinitionOut(BaseModel):
    stages: list[StageOut]


class VersionOut(BaseModel):
    version: int
    definition: DefinitionOut
    note: str | None
    created_by: str | None
    created_at: datetime


class WorkflowOut(BaseModel):
    id: uuid.UUID
    name: str
    description: str | None
    current_version: int
    stages: int
    archived_at: datetime | None
    created_by: str | None
    created_at: datetime
    updated_at: datetime


class WorkflowDetailOut(WorkflowOut):
    definition: DefinitionOut
    versions: list[VersionOut]
    runs: int


class WorkflowList(BaseModel):
    items: list[WorkflowOut]


class WorkflowIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    definition: dict[str, Any] = Field(
        description='`{"stages": [...]}`; see `GET /workflows/stages`.'
    )


class WorkflowPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    definition: dict[str, Any] | None = Field(
        default=None, description="Saving a changed definition adds a version."
    )
    note: str | None = Field(default=None, max_length=500, description="What changed.")
    archived: bool | None = None


class StageTypeOut(BaseModel):
    type: str
    label: str
    description: str
    params_schema: dict[str, Any]


class StageCatalogueOut(BaseModel):
    stages: list[StageTypeOut]
    extractable: list[str]
    max_stages: int
    max_inputs: int
    example: dict[str, Any]


class RunInputIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    input: str = Field(min_length=1, max_length=4000)
    type: IndicatorType | None = None


class RunIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    investigation_id: uuid.UUID
    inputs: list[RunInputIn] = Field(min_length=1, max_length=MAX_INPUTS)


class StepOut(BaseModel):
    id: uuid.UUID
    seq: int
    stage_key: str
    stage_type: str
    attempt: int
    status: StepStatus
    message: str | None
    input: dict[str, Any]
    output: dict[str, Any] | None
    state: dict[str, Any]
    error: dict[str, Any] | None
    retryable: bool
    next_attempt_at: datetime | None
    started_at: datetime
    finished_at: datetime | None


class RunOut(BaseModel):
    id: uuid.UUID
    workflow_id: uuid.UUID
    workflow_name: str | None
    version: int
    investigation_id: uuid.UUID
    investigation_title: str | None
    inputs: list[dict[str, Any]]
    indicators: list[dict[str, Any]]
    status: RunStatus
    message: str | None
    cancel_requested: bool
    created_by: str | None
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime


class RunDetailOut(RunOut):
    definition: DefinitionOut | None
    steps: list[StepOut]
    can_edit: bool


class RunList(BaseModel):
    items: list[RunOut]
    next_cursor: str | None


# --------------------------------------------------------------------------- helpers
async def _usernames(session: Any, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    wanted = {value for value in ids if value is not None}
    if not wanted:
        return {}
    rows = await session.execute(select(User.id, User.username).where(User.id.in_(wanted)))
    return {row[0]: row[1] for row in rows.all()}


def _definition(data: dict[str, Any]) -> DefinitionOut:
    return DefinitionOut(stages=[StageOut(**stage) for stage in data.get("stages") or []])


def _workflow_out(
    workflow: Workflow, version: WorkflowVersion, names: dict[uuid.UUID, str]
) -> WorkflowOut:
    return WorkflowOut(
        id=workflow.id,
        name=workflow.name,
        description=workflow.description,
        current_version=workflow.current_version,
        stages=len(version.definition.get("stages") or []),
        archived_at=workflow.archived_at,
        created_by=names.get(workflow.created_by) if workflow.created_by else None,
        created_at=workflow.created_at,
        updated_at=workflow.updated_at,
    )


async def _detail(session: Any, workflow_id: uuid.UUID) -> WorkflowDetailOut:
    detail = await service.get_workflow(session, workflow_id)
    workflow = detail.workflow
    names = await _usernames(
        session, {workflow.created_by, *(item.created_by for item in detail.versions)}
    )
    current = next(item for item in detail.versions if item.version == workflow.current_version)
    base = _workflow_out(workflow, current, names)
    return WorkflowDetailOut(
        **base.model_dump(),
        definition=_definition(current.definition),
        versions=[
            VersionOut(
                version=item.version,
                definition=_definition(item.definition),
                note=item.note,
                created_by=names.get(item.created_by) if item.created_by else None,
                created_at=item.created_at,
            )
            for item in detail.versions
        ],
        runs=detail.runs,
    )


async def _runs_out(session: Any, runs: list[WorkflowRun]) -> list[RunOut]:
    names = await _usernames(session, {run.created_by for run in runs})
    workflow_ids = {run.workflow_id for run in runs}
    case_ids = {run.investigation_id for run in runs}
    workflows = (
        {
            row[0]: row[1]
            for row in (
                await session.execute(
                    select(Workflow.id, Workflow.name).where(Workflow.id.in_(workflow_ids))
                )
            ).all()
        }
        if workflow_ids
        else {}
    )
    cases = (
        {
            row[0]: row[1]
            for row in (
                await session.execute(
                    select(Investigation.id, Investigation.title).where(
                        Investigation.id.in_(case_ids)
                    )
                )
            ).all()
        }
        if case_ids
        else {}
    )
    return [
        RunOut(
            id=run.id,
            workflow_id=run.workflow_id,
            workflow_name=workflows.get(run.workflow_id),
            version=run.version,
            investigation_id=run.investigation_id,
            investigation_title=cases.get(run.investigation_id),
            inputs=run.inputs,
            indicators=run.indicators,
            status=run.status,
            message=run.message,
            cancel_requested=run.cancel_requested,
            created_by=names.get(run.created_by) if run.created_by else None,
            started_at=run.started_at,
            finished_at=run.finished_at,
            created_at=run.created_at,
        )
        for run in runs
    ]


def _step_out(step: WorkflowRunStep) -> StepOut:
    return StepOut(
        id=step.id,
        seq=step.seq,
        stage_key=step.stage_key,
        stage_type=step.stage_type,
        attempt=step.attempt,
        status=step.status,
        message=step.message,
        input=step.input,
        output=step.output,
        state=step.state,
        error=step.error,
        retryable=step.retryable,
        next_attempt_at=step.next_attempt_at,
        started_at=step.started_at,
        finished_at=step.finished_at,
    )


# --------------------------------------------------------------------------- workflows
@router.get(
    "/stages",
    response_model=StageCatalogueOut,
    summary="Stage types",
    description="The fixed stage types a workflow is built from, with their parameters.",
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403),
)
async def stages(principal: CanRead) -> StageCatalogueOut:
    return StageCatalogueOut(
        stages=[StageTypeOut(**item) for item in stage_catalogue()],
        extractable=list(EXTRACTABLE),
        max_stages=MAX_STAGES,
        max_inputs=MAX_INPUTS,
        example=EXAMPLE_DEFINITION,
    )


@router.get(
    "",
    response_model=WorkflowList,
    summary="Saved workflows",
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403),
)
async def list_workflows(
    principal: CanRead, session: SessionDep, include_archived: bool = False
) -> WorkflowList:
    rows = await service.list_workflows(session, include_archived=include_archived)
    names = await _usernames(session, {workflow.created_by for workflow, _ in rows})
    return WorkflowList(
        items=[_workflow_out(workflow, version, names) for workflow, version in rows]
    )


@router.post(
    "",
    response_model=WorkflowDetailOut,
    status_code=201,
    summary="Save a workflow",
    openapi_extra=permission_doc(Permission.WORKFLOWS_MANAGE),
    responses=_errors(401, 403, 422),
)
async def create_workflow(
    body: WorkflowIn, principal: CanManage, session: SessionDep, info: RequestInfoDep
) -> WorkflowDetailOut:
    workflow = await service.create_workflow(
        session,
        name=body.name,
        description=body.description,
        definition=body.definition,
        caller=caller_of(principal),
        request=info,
    )
    return await _detail(session, workflow.id)


@router.get(
    "/runs",
    response_model=RunList,
    summary="Workflow runs",
    description="Runs in the cases the caller can read, newest first.",
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403),
)
async def list_runs(
    principal: CanRead,
    session: SessionDep,
    workflow_id: uuid.UUID | None = None,
    investigation_id: uuid.UUID | None = None,
    status: RunStatus | None = None,
    limit: Annotated[int | None, Query(ge=1, le=200)] = None,
    cursor: str | None = None,
) -> RunList:
    visibility = await visibility_for(session, caller_of(principal))
    page = await service.list_runs(
        session,
        visibility,
        workflow_id=workflow_id,
        investigation_id=investigation_id,
        status=status,
        limit=limit,
        cursor=cursor,
    )
    return RunList(items=await _runs_out(session, page.items), next_cursor=page.next_cursor)


async def _run_detail(session: Any, run_id: uuid.UUID, principal: Principal) -> RunDetailOut:
    caller = caller_of(principal)
    run, steps, _workflow, version = await service.get_run(session, run_id, caller)
    (base,) = await _runs_out(session, [run])
    try:
        await open_case(session, run.investigation_id, caller, "edit")
        can_edit = caller.has(Permission.COLLECTION_RUN.value)
    except (NotFound, PermissionDenied):
        can_edit = False
    return RunDetailOut(
        **base.model_dump(),
        definition=_definition(version.definition) if version is not None else None,
        steps=[_step_out(step) for step in steps],
        can_edit=can_edit,
    )


@router.get(
    "/runs/{run_id}",
    response_model=RunDetailOut,
    summary="A workflow run with every step attempt",
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403, 404),
)
async def get_run(run_id: uuid.UUID, principal: CanRead, session: SessionDep) -> RunDetailOut:
    return await _run_detail(session, run_id, principal)


@router.post(
    "/runs/{run_id}/cancel",
    response_model=RunDetailOut,
    summary="Cancel a run",
    description="The run stops before its next stage; collection already started finishes.",
    openapi_extra=permission_doc(Permission.COLLECTION_RUN),
    responses=_errors(401, 403, 404, 409),
)
async def cancel_run(
    run_id: uuid.UUID, principal: CanRun, session: SessionDep, info: RequestInfoDep
) -> RunDetailOut:
    await service.cancel_run(session, run_id, caller=caller_of(principal), request=info)
    return await _run_detail(session, run_id, principal)


@router.post(
    "/runs/{run_id}/retry",
    response_model=RunDetailOut,
    summary="Retry a failed run",
    description=(
        "Tries the failed stage again as a new attempt, keeping what earlier attempts "
        "started; finished stages are not run again."
    ),
    openapi_extra=permission_doc(Permission.COLLECTION_RUN),
    responses=_errors(401, 403, 404, 409),
)
async def retry_run(
    run_id: uuid.UUID, principal: CanRun, session: SessionDep, info: RequestInfoDep
) -> RunDetailOut:
    await service.retry_run(session, run_id, caller=caller_of(principal), request=info)
    return await _run_detail(session, run_id, principal)


@router.get(
    "/{workflow_id}",
    response_model=WorkflowDetailOut,
    summary="A saved workflow with its versions",
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403, 404),
)
async def get_workflow(
    workflow_id: uuid.UUID, principal: CanRead, session: SessionDep
) -> WorkflowDetailOut:
    return await _detail(session, workflow_id)


@router.patch(
    "/{workflow_id}",
    response_model=WorkflowDetailOut,
    summary="Change a workflow",
    description="A changed definition is saved as a new version; runs keep theirs.",
    openapi_extra=permission_doc(Permission.WORKFLOWS_MANAGE),
    responses=_errors(401, 403, 404, 422),
)
async def update_workflow(
    workflow_id: uuid.UUID,
    body: WorkflowPatch,
    principal: CanManage,
    session: SessionDep,
    info: RequestInfoDep,
) -> WorkflowDetailOut:
    caller = caller_of(principal)
    if body.name is not None or body.description is not None or body.definition is not None:
        await service.update_workflow(
            session,
            workflow_id,
            caller=caller,
            name=body.name,
            description=body.description,
            definition=body.definition,
            note=body.note,
            request=info,
        )
    if body.archived is not None:
        await service.set_archived(session, workflow_id, body.archived, caller=caller, request=info)
    return await _detail(session, workflow_id)


@router.post(
    "/{workflow_id}/runs",
    response_model=RunDetailOut,
    status_code=201,
    summary="Run a workflow in a case",
    description=(
        "Starts the workflow's current version for the given indicators. The worker carries "
        "it out on the caller's behalf; steps that need approval are left out."
    ),
    openapi_extra=permission_doc(Permission.COLLECTION_RUN),
    responses=_errors(401, 403, 404, 409, 422),
)
async def start_run(
    workflow_id: uuid.UUID,
    body: RunIn,
    principal: CanRun,
    session: SessionDep,
    intel: IntelDep,
    info: RequestInfoDep,
) -> RunDetailOut:
    run = await service.start_run(
        session,
        intel.settings,
        workflow_id,
        investigation_id=body.investigation_id,
        inputs=[service.RunInput(input=item.input, type=item.type) for item in body.inputs],
        caller=caller_of(principal),
        request=info,
    )
    return await _run_detail(session, run.id, principal)
