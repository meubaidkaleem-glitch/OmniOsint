"""Running workflows: the stages and the runner the worker drives.

A run is advanced by whichever worker holds its lease. Each pass walks the
stages in order: a finished stage is skipped, the current one is carried on,
and the run stops at the first stage that is still waiting (for collection
jobs) or has failed. Every stage attempt is its own step row.

Retrying is safe because work a stage has started is recorded on its step as
it happens and carried to the next attempt: a collection request already
submitted for an indicator is not submitted again, a watch already made is
not made again, a note already written is not written again. Only the
requests whose lookups all failed are dropped, so the retry asks for those
afresh; lookups that succeeded are reused from the cache by the planner.

Errors that may pass (a lookup that failed, a service that did not answer,
an unexpected exception) are retried up to ``workflows.max_attempts`` times,
after ``workflows.retry_base_seconds``, doubling each time. Errors about the
input, permissions or the case are not retried: the run fails and says why,
and can be retried by hand once the cause is fixed.
"""

from __future__ import annotations

import asyncio
import copy
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.audit.service import Actor, record
from omniosint.auth.permissions import Permission
from omniosint.cases.access import Caller
from omniosint.cases.service import prepare_collection
from omniosint.cases.work import add_note
from omniosint.collection import service as collection
from omniosint.collection.inputs import resolve
from omniosint.collection.planner import PlanOptions
from omniosint.collection.runtime import IntelRuntime
from omniosint.core.config import Settings
from omniosint.core.errors import Conflict, NotFound, PermissionDenied, ValidationFailed
from omniosint.core.logging import get_logger
from omniosint.core.timeutil import utcnow
from omniosint.database.engine import Database
from omniosint.database.models import (
    CollectionJob,
    Evidence,
    User,
    Watch,
    WorkflowRun,
    WorkflowRunStep,
    WorkflowVersion,
)
from omniosint.database.models.collection import FINISHED_JOB_STATUSES
from omniosint.database.models.workflows import ACTIVE_RUN_STATUSES
from omniosint.indicators.types import IndicatorType
from omniosint.monitoring import service as monitoring
from omniosint.workflows.definition import (
    EXTRACTABLE,
    INPUT,
    CollectParams,
    Definition,
    ExtractParams,
    FilterParams,
    NoteParams,
    Stage,
    WatchParams,
    parse_definition,
)

log = get_logger(__name__)

MAX_EVIDENCE_READ = 2000
MAX_FROM = 5


class StageError(Exception):
    """A stage could not finish. ``retryable`` says whether trying again may help."""

    def __init__(self, message: str, *, retryable: bool) -> None:
        super().__init__(message)
        self.message = message
        self.retryable = retryable


@dataclass(slots=True)
class Outcome:
    status: str  # "completed" or "waiting"
    output: dict[str, Any] | None = None
    message: str | None = None


@dataclass(slots=True)
class Context:
    db: Database
    runtime: IntelRuntime
    run: WorkflowRun
    caller: Caller
    step: WorkflowRunStep
    state: dict[str, Any] = field(default_factory=dict)

    async def save_state(self) -> None:
        async with self.db.session() as session:
            await session.execute(
                update(WorkflowRunStep)
                .where(WorkflowRunStep.id == self.step.id)
                .values(state=copy.deepcopy(self.state))
            )
            await session.commit()


def indicator_key(item: dict[str, Any]) -> str:
    return f"{item['type']}:{item['value']}"


def _items(step: WorkflowRunStep) -> list[dict[str, Any]]:
    return list((step.input or {}).get("indicators") or [])


# ---------------------------------------------------------------------- stages
async def run_collect(ctx: Context, params: CollectParams) -> Outcome:
    items = _items(ctx.step)
    chosen = items[: params.max_indicators]
    requests: dict[str, str] = ctx.state.setdefault("requests", {})
    skipped: dict[str, str] = ctx.state.setdefault("skipped", {})
    options = PlanOptions(
        mode="passive",
        strategy="free_first",
        providers=params.providers,
        investigation_id=ctx.run.investigation_id,
        force_refresh=False,
        skip_approval_steps=True,
    )
    settings = ctx.runtime.settings
    for item in chosen:
        key = indicator_key(item)
        if key in requests or key in skipped:
            continue
        try:
            indicator, classification = resolve(
                str(item.get("input") or item["value"]),
                IndicatorType(item["type"]),
                default_region=settings.collection.default_phone_region,
            )
            async with ctx.db.session() as session:
                _case, row = await prepare_collection(
                    session,
                    ctx.run.investigation_id,
                    indicator,
                    classification,
                    caller=ctx.caller,
                    scope_id=None,
                )
                created = await collection.submit(
                    session,
                    ctx.runtime,
                    indicator=indicator,
                    input_text=classification.input,
                    options=options,
                    actor=ctx.caller.actor,
                    indicator_id=row.id,
                )
        except ValidationFailed as error:
            reasons = [str(detail.get("message")) for detail in (error.details or [])][:2]
            skipped[key] = " ".join([error.message, *reasons])
            await ctx.save_state()
            continue
        except (NotFound, PermissionDenied):
            raise StageError(
                "The user the run is for can no longer collect in this investigation.",
                retryable=False,
            ) from None
        except Conflict as error:
            raise StageError(error.message, retryable=False) from None
        requests[key] = str(created.id)
        await ctx.save_state()

    async with ctx.db.session() as session:
        request_ids = [uuid.UUID(value) for value in requests.values()]
        jobs = (
            list(
                (
                    await session.execute(
                        select(CollectionJob).where(CollectionJob.request_id.in_(request_ids))
                    )
                ).scalars()
            )
            if request_ids
            else []
        )
        if any(job.status not in FINISHED_JOB_STATUSES for job in jobs):
            done = sum(1 for job in jobs if job.status in FINISHED_JOB_STATUSES)
            return Outcome("waiting", message=f"Collecting: {done} of {len(jobs)} lookups done.")
        rows = (
            (
                await session.execute(
                    select(Evidence.id, Evidence.is_simulated)
                    .where(Evidence.job_id.in_([job.id for job in jobs]))
                    .order_by(Evidence.collected_at, Evidence.id)
                )
            ).all()
            if jobs
            else []
        )
        evidence_ids = [str(row.id) for row in rows]
        simulated = sum(1 for row in rows if row.is_simulated)
    failed = [job for job in jobs if job.status == "failed"]
    failed_lookups = [
        {
            "provider": job.provider_id,
            "message": str((job.error or {}).get("message") or "The lookup failed."),
        }
        for job in failed
    ]
    if jobs and len(failed) == len(jobs):
        # Ask again for every request whose lookups all failed.
        by_request: dict[uuid.UUID, list[CollectionJob]] = {}
        for job in jobs:
            by_request.setdefault(job.request_id, []).append(job)
        dead = {
            str(request_id)
            for request_id, items_ in by_request.items()
            if all(job.status == "failed" for job in items_)
        }
        ctx.state["requests"] = {k: v for k, v in requests.items() if v not in dead}
        ctx.state.setdefault("failed_requests", []).extend(sorted(dead))
        await ctx.save_state()
        raise StageError(
            f"All {len(jobs)} lookups failed: {failed_lookups[0]['message']}", retryable=True
        )
    collected = [item for item in chosen if indicator_key(item) in requests]
    parts = [
        f"{_count(len(collected), 'indicator')} collected",
        _count(len(evidence_ids), "evidence record"),
    ]
    if simulated:
        parts.append(f"{simulated} of them simulated test data, not real findings")
    if failed:
        parts.append(f"{len(failed)} of {len(jobs)} lookups failed")
    if skipped:
        parts.append(f"{len(skipped)} not collected")
    if len(items) > len(chosen):
        parts.append(f"{len(items) - len(chosen)} left out (at most {params.max_indicators})")
    return Outcome(
        "completed",
        output={
            "indicators": collected,
            "evidence_ids": evidence_ids,
            "simulated_evidence": simulated,
            "requests": sorted(set(requests.values())),
            "lookups": len(jobs),
            "failed_lookups": failed_lookups[:20],
            "skipped": [{"indicator": key, "reason": reason} for key, reason in skipped.items()],
            "left_out": max(0, len(items) - len(chosen)),
        },
        message="; ".join(parts) + ".",
    )


async def run_extract(ctx: Context, params: ExtractParams) -> Outcome:
    ids = [uuid.UUID(value) for value in (ctx.step.input or {}).get("evidence_ids") or []]
    ids = ids[:MAX_EVIDENCE_READ]
    already = {indicator_key(item) for item in _items(ctx.step)}
    found: dict[str, dict[str, Any]] = {}
    unread = 0
    async with ctx.db.session() as session:
        rows = (
            list(
                (
                    await session.execute(
                        select(Evidence)
                        .where(
                            Evidence.id.in_(ids),
                            Evidence.investigation_id == ctx.run.investigation_id,
                        )
                        .order_by(Evidence.collected_at, Evidence.id)
                    )
                ).scalars()
            )
            if ids
            else []
        )
    region = ctx.runtime.settings.collection.default_phone_region
    for row in rows:
        for entry in (row.normalized or {}).get("related") or []:
            kind = str(entry.get("type") or "")
            if kind not in params.entity_types:
                continue
            if params.relations is not None and entry.get("relation") not in params.relations:
                continue
            value = str(entry.get("value") or "").strip()
            if not value:
                continue
            try:
                indicator, _ = resolve(value, EXTRACTABLE[kind], default_region=region)
            except ValidationFailed:
                unread += 1
                continue
            item = {"type": indicator.type.value, "value": indicator.value, "input": value}
            key = indicator_key(item)
            if key in already:
                continue
            if key not in found:
                if len(found) >= params.limit:
                    continue
                found[key] = {**item, "relation": entry.get("relation"), "from": []}
            sources = found[key]["from"]
            if str(row.id) not in sources and len(sources) < MAX_FROM:
                sources.append(str(row.id))
    message = f"{len(found)} indicators taken from {len(rows)} evidence records"
    if unread:
        message += f"; {unread} values could not be read as indicators"
    return Outcome(
        "completed",
        output={"indicators": list(found.values()), "evidence_read": len(rows)},
        message=message + ".",
    )


def run_filter(ctx: Context, params: FilterParams) -> Outcome:
    items = _items(ctx.step)
    kept: list[dict[str, Any]] = []
    for item in items:
        value = str(item["value"]).lower()
        if params.indicator_types is not None and item["type"] not in {
            kind.value for kind in params.indicator_types
        }:
            continue
        if params.contains and not any(text in value for text in params.contains):
            continue
        if params.ends_with and not any(value.endswith(text) for text in params.ends_with):
            continue
        if value in params.exclude:
            continue
        kept.append(item)
    return Outcome(
        "completed",
        output={"indicators": kept, "removed": len(items) - len(kept)},
        message=f"{len(kept)} of {len(items)} indicators kept.",
    )


async def run_watch(ctx: Context, params: WatchParams) -> Outcome:
    items = _items(ctx.step)[: params.max_watches]
    made: dict[str, str] = ctx.state.setdefault("watches", {})
    skipped: dict[str, str] = ctx.state.setdefault("skipped", {})
    if not ctx.caller.has(Permission.COLLECTION_RUN.value):
        raise StageError("Setting up watches needs the collection:run permission.", retryable=False)
    for item in items:
        key = indicator_key(item)
        if key in made or key in skipped:
            continue
        async with ctx.db.session() as session:
            existing = (
                await session.execute(
                    select(Watch.id).where(
                        Watch.investigation_id == ctx.run.investigation_id,
                        Watch.kind == "indicator",
                        Watch.indicator_type == item["type"],
                        Watch.indicator_value == item["value"],
                    )
                )
            ).scalar_one_or_none()
            if existing is not None:
                skipped[key] = f"Already watched (watch {existing})."
                await ctx.save_state()
                continue
            try:
                watch = await monitoring.create_watch(
                    session,
                    ctx.runtime,
                    monitoring.WatchInput(
                        investigation_id=ctx.run.investigation_id,
                        name=str(item["value"])[:200],
                        kind="indicator",
                        input=str(item.get("input") or item["value"]),
                        type=IndicatorType(item["type"]),
                        interval_minutes=params.interval_minutes,
                        notify=tuple(params.notify),
                        notify_min_severity=params.notify_min_severity,
                    ),
                    caller=ctx.caller,
                )
            except ValidationFailed as error:
                reasons = [str(detail.get("message")) for detail in (error.details or [])][:2]
                skipped[key] = " ".join([error.message, *reasons])
                await ctx.save_state()
                continue
            except (NotFound, PermissionDenied):
                raise StageError(
                    "The user the run is for can no longer change this investigation.",
                    retryable=False,
                ) from None
            except Conflict as error:
                raise StageError(error.message, retryable=False) from None
            made[key] = str(watch.id)
        await ctx.save_state()
    return Outcome(
        "completed",
        output={
            "indicators": [item for item in items if indicator_key(item) in made],
            "watches": [{"indicator": key, "watch_id": value} for key, value in made.items()],
            "skipped": [{"indicator": key, "reason": reason} for key, reason in skipped.items()],
        },
        message=f"{len(made)} watches set up" + (f", {len(skipped)} not" if skipped else "") + ".",
    )


async def run_note(
    ctx: Context, params: NoteParams, definition: Definition, done: list[WorkflowRunStep]
) -> Outcome:
    if ctx.state.get("note_id"):
        return Outcome(
            "completed",
            output={"indicators": _items(ctx.step), "note_id": ctx.state["note_id"]},
            message="Note written.",
        )
    lines = [params.heading, "", f"Workflow run {ctx.run.id} (version {ctx.run.version})."]
    inputs = ", ".join(str(item["value"]) for item in ctx.run.indicators) or "none"
    lines.append(f"Inputs: {inputs}.")
    for step in done:
        try:
            label = definition.stage(step.stage_key).label
        except KeyError:
            label = step.stage_key
        lines.append(f"- {label} ({step.stage_key}): {step.message or step.status}")
    if any((step.output or {}).get("simulated_evidence") for step in done):
        lines.append("")
        lines.append(
            "Some of this run's evidence is simulated test data from the simulated provider; "
            "it is not a real finding."
        )
    lines.append("")
    lines.append("Written by the workflow from its steps' records; it draws no conclusions.")
    try:
        async with ctx.db.session() as session:
            note = await add_note(
                session, ctx.run.investigation_id, "\n".join(lines), caller=ctx.caller
            )
    except (NotFound, PermissionDenied):
        raise StageError(
            "The user the run is for can no longer change this investigation.", retryable=False
        ) from None
    except Conflict as error:
        raise StageError(error.message, retryable=False) from None
    ctx.state["note_id"] = str(note.id)
    await ctx.save_state()
    return Outcome(
        "completed",
        output={"indicators": _items(ctx.step), "note_id": str(note.id)},
        message="Note written.",
    )


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


# ---------------------------------------------------------------------- runner
@dataclass(slots=True)
class PassResult:
    advanced: int = 0
    completed: int = 0
    failed: int = 0
    cancelled: int = 0


class WorkflowRunner:
    def __init__(
        self,
        db: Database,
        runtime: IntelRuntime,
        settings: Settings,
        *,
        owner: str,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._db = db
        self._runtime = runtime
        self._settings = settings
        self._owner = owner
        self._clock = clock

    async def run_forever(self, stop: asyncio.Event) -> None:
        interval = self._settings.workflows.tick_seconds
        while not stop.is_set():
            try:
                await self.run_pass()
            except Exception as error:  # logged; the next pass tries again
                log.warning("workflows.pass_failed", error=type(error).__name__)
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval)
            except TimeoutError:
                continue

    async def run_pass(self) -> PassResult:
        result = PassResult()
        now = self._clock()
        async with self._db.session() as session:
            ids = list(
                (
                    await session.execute(
                        select(WorkflowRun.id)
                        .where(
                            WorkflowRun.status.in_(ACTIVE_RUN_STATUSES),
                            or_(
                                WorkflowRun.lease_expires_at.is_(None),
                                WorkflowRun.lease_expires_at < now,
                                WorkflowRun.lease_owner == self._owner,
                            ),
                        )
                        .order_by(WorkflowRun.created_at)
                        .limit(self._settings.workflows.max_concurrent_runs)
                    )
                ).scalars()
            )
        for run_id in ids:
            status = await self.advance(run_id)
            if status is None:
                continue
            result.advanced += 1
            if status == "completed":
                result.completed += 1
            elif status == "failed":
                result.failed += 1
            elif status == "cancelled":
                result.cancelled += 1
        return result

    # -------------------------------------------------------------- leases
    async def _claim(self, run_id: uuid.UUID) -> bool:
        now = self._clock()
        async with self._db.session() as session:
            run = (
                await session.execute(
                    select(WorkflowRun)
                    .where(
                        WorkflowRun.id == run_id,
                        WorkflowRun.status.in_(ACTIVE_RUN_STATUSES),
                        or_(
                            WorkflowRun.lease_expires_at.is_(None),
                            WorkflowRun.lease_expires_at < now,
                            WorkflowRun.lease_owner == self._owner,
                        ),
                    )
                    .with_for_update(skip_locked=True)
                )
            ).scalar_one_or_none()
            if run is None:
                return False
            run.lease_owner = self._owner
            run.lease_expires_at = now + timedelta(seconds=self._settings.workflows.lease_seconds)
            await session.commit()
            return True

    async def _release(self, run_id: uuid.UUID) -> None:
        async with self._db.session() as session:
            await session.execute(
                update(WorkflowRun)
                .where(WorkflowRun.id == run_id, WorkflowRun.lease_owner == self._owner)
                .values(lease_owner=None, lease_expires_at=None)
            )
            await session.commit()

    # -------------------------------------------------------------- one run
    async def advance(self, run_id: uuid.UUID) -> str | None:
        """Carry a run as far as it can go now. Returns its status, or None if
        another worker holds it."""
        if not await self._claim(run_id):
            return None
        try:
            return await self._advance(run_id)
        finally:
            await self._release(run_id)

    async def _finish(
        self, run_id: uuid.UUID, status: str, message: str | None, *, stop_steps: bool = False
    ) -> str:
        now = self._clock()
        async with self._db.session() as session:
            run = await session.get(WorkflowRun, run_id)
            if run is None:
                return status
            run.status = status
            run.message = message
            run.finished_at = now
            if stop_steps:
                await session.execute(
                    update(WorkflowRunStep)
                    .where(
                        WorkflowRunStep.run_id == run_id,
                        WorkflowRunStep.status.in_(("running", "waiting")),
                    )
                    .values(status="cancelled", finished_at=now, message="Cancelled.")
                )
            record(
                session,
                action=f"workflow.run_{status}",
                actor=Actor(user_id=None, label="workflows"),
                target_type="workflow_run",
                target_id=run.id,
                details={"message": message} if message else {},
                investigation_id=run.investigation_id,
            )
            await session.commit()
        log.info("workflows.run_finished", run=str(run_id), status=status)
        return status

    async def _caller(self, session: AsyncSession, run: WorkflowRun) -> Caller | None:
        user = await session.get(User, run.created_by) if run.created_by else None
        if user is None or not user.is_active:
            return None
        return Caller.of(Actor(user_id=user.id, label=user.username), user.permission_codes)

    async def _advance(self, run_id: uuid.UUID) -> str:
        now = self._clock()
        async with self._db.session() as session:
            run = await session.get(WorkflowRun, run_id)
            if run is None:
                return "failed"
            if run.cancel_requested:
                session.expunge(run)
                return await self._finish(run_id, "cancelled", "Cancelled.", stop_steps=True)
            version = await session.get(WorkflowVersion, run.version_id)
            caller = await self._caller(session, run)
            if run.status == "queued":
                run.status = "running"
                run.started_at = now
                await session.commit()
            steps = list(
                (
                    await session.execute(
                        select(WorkflowRunStep)
                        .where(WorkflowRunStep.run_id == run_id)
                        .order_by(WorkflowRunStep.seq, WorkflowRunStep.attempt)
                    )
                ).scalars()
            )
            session.expunge_all()
        if version is None:
            return await self._finish(run_id, "failed", "The workflow version was deleted.")
        if caller is None:
            return await self._finish(
                run_id, "failed", "The user the run is for no longer has an account."
            )
        definition = parse_definition(version.definition)
        latest: dict[str, WorkflowRunStep] = {}
        for row in steps:
            latest[row.stage_key] = row
        done: list[WorkflowRunStep] = []
        for seq, stage in enumerate(definition.stages):
            found = latest.get(stage.key)
            if found is None or found.status == "cancelled":
                step = await self._new_step(run, stage, seq, latest, found)
            else:
                step = found
            if step.status == "completed":
                done.append(step)
                continue
            if step.status == "failed":
                limit = self._settings.workflows.max_attempts
                if not step.retryable or step.attempt >= limit:
                    return await self._finish(
                        run_id,
                        "failed",
                        f"Stage {stage.label} ({stage.key}) failed: {step.message}",
                    )
                if step.next_attempt_at is not None and step.next_attempt_at > now:
                    return "running"
                step = await self._new_step(run, stage, seq, latest, step)
            step = await self._execute(run, caller, definition, stage, step, done)
            latest[stage.key] = step
            if step.status != "completed":
                if step.status == "failed" and (
                    not step.retryable or step.attempt >= self._settings.workflows.max_attempts
                ):
                    return await self._finish(
                        run_id,
                        "failed",
                        f"Stage {stage.label} ({stage.key}) failed: {step.message}",
                    )
                return "running"
            done.append(step)
        last = done[-1].message if done else None
        return await self._finish(run_id, "completed", last)

    def _input_for(
        self, run: WorkflowRun, stage: Stage, latest: dict[str, WorkflowRunStep]
    ) -> dict[str, Any]:
        if stage.source == INPUT:
            return {"indicators": list(run.indicators)}
        source = latest[stage.source].output or {}
        return {
            "indicators": list(source.get("indicators") or []),
            "evidence_ids": list(source.get("evidence_ids") or []),
        }

    async def _new_step(
        self,
        run: WorkflowRun,
        stage: Stage,
        seq: int,
        latest: dict[str, WorkflowRunStep],
        previous: WorkflowRunStep | None,
    ) -> WorkflowRunStep:
        step = WorkflowRunStep(
            run_id=run.id,
            seq=seq,
            stage_key=stage.key,
            stage_type=stage.type,
            attempt=(previous.attempt + 1) if previous is not None else 1,
            status="running",
            input=previous.input if previous is not None else self._input_for(run, stage, latest),
            state=copy.deepcopy(previous.state) if previous is not None else {},
            started_at=self._clock(),
        )
        async with self._db.session() as session:
            session.add(step)
            await session.commit()
            await session.refresh(step)
            session.expunge(step)
        return step

    async def _execute(
        self,
        run: WorkflowRun,
        caller: Caller,
        definition: Definition,
        stage: Stage,
        step: WorkflowRunStep,
        done: list[WorkflowRunStep],
    ) -> WorkflowRunStep:
        ctx = Context(
            db=self._db,
            runtime=self._runtime,
            run=run,
            caller=caller,
            step=step,
            state=copy.deepcopy(step.state or {}),
        )
        params = stage.params
        error: StageError | None = None
        outcome: Outcome | None = None
        try:
            if isinstance(params, CollectParams):
                outcome = await run_collect(ctx, params)
            elif isinstance(params, ExtractParams):
                outcome = await run_extract(ctx, params)
            elif isinstance(params, FilterParams):
                outcome = run_filter(ctx, params)
            elif isinstance(params, WatchParams):
                outcome = await run_watch(ctx, params)
            elif isinstance(params, NoteParams):
                outcome = await run_note(ctx, params, definition, done)
            else:  # pragma: no cover - the definition admits only these
                raise StageError(f"Unknown stage type {stage.type}.", retryable=False)
        except StageError as caught:
            error = caught
        except Exception as caught:  # recorded; may pass on a later attempt
            log.warning(
                "workflows.stage_error",
                run=str(run.id),
                stage=stage.key,
                error=type(caught).__name__,
            )
            error = StageError(f"Unexpected error ({type(caught).__name__}).", retryable=True)
        now = self._clock()
        async with self._db.session() as session:
            row = await session.get(WorkflowRunStep, step.id)
            assert row is not None
            row.state = copy.deepcopy(ctx.state)
            if error is not None:
                row.status = "failed"
                row.message = error.message
                row.error = {"message": error.message, "retryable": error.retryable}
                row.retryable = error.retryable
                row.finished_at = now
                if error.retryable and row.attempt < self._settings.workflows.max_attempts:
                    delay = self._settings.workflows.retry_base_seconds * 2 ** (row.attempt - 1)
                    row.next_attempt_at = now + timedelta(seconds=delay)
                    row.message = f"{error.message} Trying again (attempt {row.attempt + 1})."
            elif outcome is not None:
                row.status = outcome.status
                row.message = outcome.message
                if outcome.status == "completed":
                    row.output = outcome.output
                    row.finished_at = now
            await session.commit()
            await session.refresh(row)
            session.expunge(row)
        return row
