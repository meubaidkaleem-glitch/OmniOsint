"""Saved workflows (Phase 12): creating and versioning them, and starting,
cancelling and retrying runs. Advancing runs is the runner's job
(:mod:`.engine`).

Anyone who can open investigations (``cases:read``) can see saved workflows;
creating, changing and archiving them needs ``workflows:manage``. A run
belongs to a case: seeing it needs the right to read the case, and starting,
cancelling or retrying it needs ``collection:run`` and the right to change
the case, because its stages collect, set up watches and write notes in the
case on the starter's behalf.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.audit.service import RequestInfo, record
from omniosint.auth.permissions import Permission
from omniosint.cases.access import Caller, Visibility
from omniosint.cases.service import COLLECTABLE, STATUS_LABELS, open_case
from omniosint.collection.inputs import resolve
from omniosint.core.config import Settings
from omniosint.core.errors import Conflict, NotFound, PermissionDenied, ValidationFailed
from omniosint.core.pagination import Page, clamp_limit, decode_cursor, encode_cursor
from omniosint.core.timeutil import utcnow
from omniosint.database.models import (
    Workflow,
    WorkflowRun,
    WorkflowRunStep,
    WorkflowVersion,
)
from omniosint.database.models.workflows import ACTIVE_RUN_STATUSES
from omniosint.indicators.types import IndicatorType
from omniosint.workflows.definition import MAX_INPUTS, parse_definition


def _field(name: str, message: str) -> ValidationFailed:
    return ValidationFailed(message, details=[{"field": name, "message": message}])


def _require(caller: Caller, permission: Permission, doing: str) -> None:
    if not caller.has(permission.value):
        raise PermissionDenied(f"{doing} needs the {permission.value} permission.")


def _clean_name(name: str) -> str:
    cleaned = " ".join(name.split())
    if not cleaned:
        raise _field("name", "Give the workflow a name.")
    if len(cleaned) > 200:
        raise _field("name", "Names are at most 200 characters.")
    return cleaned


def _clean_description(text: str | None) -> str | None:
    if text is None:
        return None
    cleaned = text.strip()
    if len(cleaned) > 4000:
        raise _field("description", "Descriptions are at most 4,000 characters.")
    return cleaned or None


@dataclass(frozen=True, slots=True)
class WorkflowDetail:
    workflow: Workflow
    versions: list[WorkflowVersion]
    runs: int


# ------------------------------------------------------------------ workflows
async def create_workflow(
    session: AsyncSession,
    *,
    name: str,
    description: str | None,
    definition: Any,
    caller: Caller,
    request: RequestInfo | None = None,
) -> Workflow:
    _require(caller, Permission.WORKFLOWS_MANAGE, "Creating a workflow")
    parsed = parse_definition(definition)
    workflow = Workflow(
        name=_clean_name(name),
        description=_clean_description(description),
        current_version=1,
        created_by=caller.user_id,
    )
    session.add(workflow)
    await session.flush()
    session.add(
        WorkflowVersion(
            workflow_id=workflow.id,
            version=1,
            definition=parsed.as_json(),
            created_by=caller.user_id,
        )
    )
    record(
        session,
        action="workflow.created",
        actor=caller.actor,
        target_type="workflow",
        target_id=workflow.id,
        details={"name": workflow.name, "stages": len(parsed.stages)},
        request=request,
    )
    await session.commit()
    return workflow


async def _workflow(
    session: AsyncSession, workflow_id: uuid.UUID, *, lock: bool = False
) -> Workflow:
    query = select(Workflow).where(Workflow.id == workflow_id)
    if lock:
        query = query.with_for_update()
    workflow = (await session.execute(query)).scalar_one_or_none()
    if workflow is None:
        raise NotFound("The workflow was not found.")
    return workflow


async def get_workflow(session: AsyncSession, workflow_id: uuid.UUID) -> WorkflowDetail:
    workflow = await _workflow(session, workflow_id)
    versions = list(
        (
            await session.execute(
                select(WorkflowVersion)
                .where(WorkflowVersion.workflow_id == workflow.id)
                .order_by(WorkflowVersion.version.desc())
            )
        ).scalars()
    )
    runs = int(
        (
            await session.execute(
                select(func.count())
                .select_from(WorkflowRun)
                .where(WorkflowRun.workflow_id == workflow.id)
            )
        ).scalar_one()
    )
    return WorkflowDetail(workflow=workflow, versions=versions, runs=runs)


async def current_version(session: AsyncSession, workflow: Workflow) -> WorkflowVersion:
    version = (
        await session.execute(
            select(WorkflowVersion).where(
                WorkflowVersion.workflow_id == workflow.id,
                WorkflowVersion.version == workflow.current_version,
            )
        )
    ).scalar_one_or_none()
    if version is None:  # pragma: no cover - versions are never deleted alone
        raise NotFound("The workflow's current version was not found.")
    return version


async def list_workflows(
    session: AsyncSession, *, include_archived: bool = False
) -> list[tuple[Workflow, WorkflowVersion]]:
    query = (
        select(Workflow, WorkflowVersion)
        .join(
            WorkflowVersion,
            (WorkflowVersion.workflow_id == Workflow.id)
            & (WorkflowVersion.version == Workflow.current_version),
        )
        .order_by(Workflow.name, Workflow.id)
    )
    if not include_archived:
        query = query.where(Workflow.archived_at.is_(None))
    return [(row[0], row[1]) for row in (await session.execute(query)).all()]


async def update_workflow(
    session: AsyncSession,
    workflow_id: uuid.UUID,
    *,
    caller: Caller,
    name: str | None = None,
    description: str | None = None,
    definition: Any = None,
    note: str | None = None,
    request: RequestInfo | None = None,
) -> Workflow:
    """Rename or describe a workflow, or save a new version of its definition.
    Runs keep the version they started with."""
    _require(caller, Permission.WORKFLOWS_MANAGE, "Changing a workflow")
    workflow = await _workflow(session, workflow_id, lock=True)
    changed: list[str] = []
    if name is not None:
        workflow.name = _clean_name(name)
        changed.append("name")
    if description is not None:
        workflow.description = _clean_description(description)
        changed.append("description")
    if definition is not None:
        parsed = parse_definition(definition).as_json()
        latest = await current_version(session, workflow)
        if parsed != latest.definition:
            workflow.current_version += 1
            if note is not None and len(note) > 500:
                raise _field("note", "Notes are at most 500 characters.")
            session.add(
                WorkflowVersion(
                    workflow_id=workflow.id,
                    version=workflow.current_version,
                    definition=parsed,
                    note=(note or "").strip() or None,
                    created_by=caller.user_id,
                )
            )
            changed.append("definition")
    if changed:
        record(
            session,
            action="workflow.changed",
            actor=caller.actor,
            target_type="workflow",
            target_id=workflow.id,
            details={"changed": changed, "version": workflow.current_version},
            request=request,
        )
    await session.commit()
    return workflow


async def set_archived(
    session: AsyncSession,
    workflow_id: uuid.UUID,
    archived: bool,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> Workflow:
    _require(caller, Permission.WORKFLOWS_MANAGE, "Archiving a workflow")
    workflow = await _workflow(session, workflow_id, lock=True)
    workflow.archived_at = utcnow() if archived else None
    record(
        session,
        action="workflow.archived" if archived else "workflow.restored",
        actor=caller.actor,
        target_type="workflow",
        target_id=workflow.id,
        request=request,
    )
    await session.commit()
    return workflow


# ------------------------------------------------------------------ runs
@dataclass(frozen=True, slots=True)
class RunInput:
    input: str
    type: IndicatorType | None = None


async def start_run(
    session: AsyncSession,
    settings: Settings,
    workflow_id: uuid.UUID,
    *,
    investigation_id: uuid.UUID | str,
    inputs: list[RunInput],
    caller: Caller,
    request: RequestInfo | None = None,
) -> WorkflowRun:
    _require(caller, Permission.COLLECTION_RUN, "Running a workflow")
    if caller.user_id is None:
        raise ValidationFailed("A run is carried out on behalf of a user: name one.")
    if not inputs:
        raise _field("inputs", "Give at least one indicator.")
    if len(inputs) > MAX_INPUTS:
        raise _field("inputs", f"At most {MAX_INPUTS} indicators per run.")
    workflow = await _workflow(session, workflow_id)
    if workflow.archived_at is not None:
        raise Conflict("The workflow is archived; restore it to run it.")
    version = await current_version(session, workflow)
    case = (await open_case(session, investigation_id, caller, "edit")).case
    if case.status not in COLLECTABLE:
        raise Conflict(
            f"The investigation is {STATUS_LABELS[case.status].lower()}; workflows run only "
            "while it is draft, planned or running."
        )
    indicators: list[dict[str, Any]] = []
    problems: list[dict[str, str]] = []
    for index, item in enumerate(inputs):
        try:
            indicator, classification = resolve(
                item.input, item.type, default_region=settings.collection.default_phone_region
            )
        except ValidationFailed as error:
            problems.append({"field": f"inputs.{index}", "message": error.message})
            continue
        entry = {
            "type": indicator.type.value,
            "value": indicator.value,
            "input": classification.input,
        }
        if entry not in indicators:
            indicators.append(entry)
    if problems:
        raise ValidationFailed("Some inputs were not recognised.", details=problems)
    run = WorkflowRun(
        workflow_id=workflow.id,
        version_id=version.id,
        version=version.version,
        investigation_id=case.id,
        inputs=[
            {"input": item.input, "type": item.type.value if item.type else None} for item in inputs
        ],
        indicators=indicators,
        status="queued",
        created_by=caller.user_id,
    )
    session.add(run)
    await session.flush()
    record(
        session,
        action="workflow.run_started",
        actor=caller.actor,
        target_type="workflow_run",
        target_id=run.id,
        details={"workflow": str(workflow.id), "version": version.version, "inputs": len(inputs)},
        request=request,
        investigation_id=case.id,
    )
    await session.commit()
    return run


async def _run_for(
    session: AsyncSession, run_id: uuid.UUID, caller: Caller, need: str
) -> WorkflowRun:
    run = await session.get(WorkflowRun, run_id)
    if run is None:
        raise NotFound("The workflow run was not found.")
    try:
        await open_case(session, run.investigation_id, caller, need)
    except NotFound:
        raise NotFound("The workflow run was not found.") from None
    return run


async def get_run(
    session: AsyncSession, run_id: uuid.UUID, caller: Caller
) -> tuple[WorkflowRun, list[WorkflowRunStep], Workflow | None, WorkflowVersion | None]:
    run = await _run_for(session, run_id, caller, "read")
    steps = list(
        (
            await session.execute(
                select(WorkflowRunStep)
                .where(WorkflowRunStep.run_id == run.id)
                .order_by(WorkflowRunStep.seq, WorkflowRunStep.attempt)
            )
        ).scalars()
    )
    workflow = await session.get(Workflow, run.workflow_id)
    version = await session.get(WorkflowVersion, run.version_id)
    return run, steps, workflow, version


def _visible[*T](query: Select[*T], visibility: Visibility) -> Select[*T]:
    if visibility.all_cases:
        return query
    if not visibility.case_ids:
        return query.where(WorkflowRun.id.is_(None))
    return query.where(WorkflowRun.investigation_id.in_(visibility.case_ids))


async def list_runs(
    session: AsyncSession,
    visibility: Visibility,
    *,
    workflow_id: uuid.UUID | None = None,
    investigation_id: uuid.UUID | None = None,
    status: str | None = None,
    limit: int | None = None,
    cursor: str | None = None,
) -> Page[WorkflowRun]:
    size = clamp_limit(limit)
    query = _visible(select(WorkflowRun), visibility)
    if workflow_id is not None:
        query = query.where(WorkflowRun.workflow_id == workflow_id)
    if investigation_id is not None:
        query = query.where(WorkflowRun.investigation_id == investigation_id)
    if status is not None:
        query = query.where(WorkflowRun.status == status)
    if cursor:
        (position,) = decode_cursor(cursor, parts=1)
        try:
            query = query.where(WorkflowRun.id < uuid.UUID(str(position)))
        except ValueError as error:
            raise ValidationFailed("The cursor is not valid.") from error
    query = query.order_by(WorkflowRun.id.desc()).limit(size + 1)
    rows = list((await session.execute(query)).scalars())
    next_cursor = encode_cursor([str(rows[size - 1].id)]) if len(rows) > size else None
    return Page(items=rows[:size], next_cursor=next_cursor)


async def cancel_run(
    session: AsyncSession,
    run_id: uuid.UUID,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> WorkflowRun:
    """Ask the runner to stop the run before its next stage. Collection jobs
    already started finish on their own."""
    _require(caller, Permission.COLLECTION_RUN, "Cancelling a workflow run")
    run = await _run_for(session, run_id, caller, "edit")
    if run.status not in ACTIVE_RUN_STATUSES:
        raise Conflict("The run has already finished.")
    run.cancel_requested = True
    record(
        session,
        action="workflow.run_cancel_requested",
        actor=caller.actor,
        target_type="workflow_run",
        target_id=run.id,
        request=request,
        investigation_id=run.investigation_id,
    )
    await session.commit()
    return run


async def retry_run(
    session: AsyncSession,
    run_id: uuid.UUID,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> WorkflowRun:
    """Try a failed run's failed stage again now, as a new attempt that keeps
    what the earlier attempts started. Finished stages are not run again."""
    _require(caller, Permission.COLLECTION_RUN, "Retrying a workflow run")
    run = await _run_for(session, run_id, caller, "edit")
    if run.status != "failed":
        raise Conflict("Only a failed run can be retried.")
    failed = (
        await session.execute(
            select(WorkflowRunStep)
            .where(WorkflowRunStep.run_id == run.id)
            .order_by(WorkflowRunStep.seq.desc(), WorkflowRunStep.attempt.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if failed is not None and failed.status == "failed":
        session.add(
            WorkflowRunStep(
                run_id=run.id,
                seq=failed.seq,
                stage_key=failed.stage_key,
                stage_type=failed.stage_type,
                attempt=failed.attempt + 1,
                status="running",
                message="Retried by hand.",
                input=failed.input,
                state=failed.state,
            )
        )
    run.status = "running"
    run.message = None
    run.finished_at = None
    run.created_by = caller.user_id or run.created_by
    record(
        session,
        action="workflow.run_retried",
        actor=caller.actor,
        target_type="workflow_run",
        target_id=run.id,
        details={"stage": failed.stage_key if failed is not None else None},
        request=request,
        investigation_id=run.investigation_id,
    )
    await session.commit()
    return run
