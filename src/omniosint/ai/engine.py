"""The orchestrator: plan, approval, specialist steps, report, verification.

A session moves through stages. *plan*: the lead reads the case and submits a
plan, then the session waits for the analyst to approve it. *execute*: each
approved step is run by its specialist; a tool call that needs approval
pauses the session until an analyst decides. *report*: the lead writes the
report, which is verified against the evidence before it is stored.

The engine is resumable: every message, tool call and decision is stored as
it happens, and work continues from the stored conversation. Conversations
are only ever appended to. No database transaction is held open while a
model or a tool is working.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from pydantic import BaseModel, ValidationError
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.ai import tools as toolbox
from omniosint.ai.agents import (
    LEAD,
    SPECIALISTS,
    SUBMIT_PLAN,
    SUBMIT_REPORT,
    PlanIn,
    ReportIn,
    plan_system,
    report_system,
)
from omniosint.ai.model import (
    AiError,
    Message,
    ModelRequest,
    StopReason,
    TextBlock,
    ToolResultBlock,
    ToolSpec,
)
from omniosint.ai.pricing import estimate
from omniosint.ai.providers import registry
from omniosint.ai.providers.base import LLMProvider
from omniosint.ai.redaction import mask
from omniosint.ai.verification import verify_report
from omniosint.audit.service import Actor
from omniosint.cases.access import Caller, visibility_for
from omniosint.collection.runtime import IntelRuntime
from omniosint.core.config import Settings
from omniosint.core.logging import get_logger
from omniosint.core.timeutil import utcnow
from omniosint.database.engine import Database
from omniosint.database.models import AgentRun, AiMessage, AiSession, AiToolCall, User

log = get_logger(__name__)

PLAN_SEQ = 0
REPORT_SEQ = 1000
_READING = SPECIALISTS["analysis"].tools


@dataclass(slots=True)
class Outcome:
    """How a conversation ended for now."""

    kind: str  # "done", "paused", "refused", "failed", "cancelled"
    text: str = ""
    payload: BaseModel | None = None


@dataclass(slots=True)
class _Run:
    """What one conversation needs while it runs."""

    run_id: uuid.UUID
    agent: str
    system: str
    tools: tuple[ToolSpec, ...]
    # The engine's own tools (submit_plan / submit_report): name -> schema model.
    terminal: dict[str, type[BaseModel]] = field(default_factory=dict)
    nudge: str = ""


class SessionStopped(Exception):
    def __init__(self, status: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def _result_text(content: Any, limit: int) -> str:
    text = json.dumps(mask(content), default=str, ensure_ascii=False)
    if len(text) > limit:
        text = (
            text[:limit]
            + f" ... [cut: the result was {len(text)} characters; ask for less, e.g. a lower "
            "limit or one item]"
        )
    return text


class Engine:
    def __init__(
        self,
        db: Database,
        runtime: IntelRuntime,
        settings: Settings,
        *,
        provider_factory: Callable[[AiSession], LLMProvider] | None = None,
        lease_seconds: int = 300,
    ) -> None:
        self._db = db
        self._runtime = runtime
        self._settings = settings
        self._factory = provider_factory or self._default_factory
        self._lease_seconds = lease_seconds

    def _default_factory(self, row: AiSession) -> LLMProvider:
        return registry.build(
            row.provider,
            self._settings,
            self._runtime.secrets,
            db=self._db,
            case_id=row.investigation_id,
        )

    # ------------------------------------------------------------------ entry
    async def run(self, session_id: uuid.UUID) -> None:
        """Work on a leased session until it finishes or must wait. Never raises
        for expected failures: they are recorded on the session."""
        async with self._db.session() as db:
            row = await db.get(AiSession, session_id)
            if row is None:
                return
            user = await db.get(User, row.created_by) if row.created_by else None
        if user is None or not user.is_active:
            await self._finish(
                session_id, "failed", "The user who started the session can no longer use it."
            )
            return
        caller = Caller.of(Actor(user_id=user.id, label=user.username), user.permission_codes)
        provider: LLMProvider | None = None
        try:
            provider = self._factory(row)
            context = toolbox.ToolContext(
                self._db, self._runtime, self._settings, caller, row.investigation_id
            )
            if row.stage == "plan":
                await self._plan(row, provider, context)
            elif row.stage == "execute":
                await self._execute(row, provider, context)
            if (await self._stage(session_id)) == "report":
                await self._report(row, provider, context)
        except SessionStopped as stop:
            await self._finish(session_id, stop.status, stop.message)
        except AiError as error:
            await self._finish(session_id, "failed", error.message)
        except Exception as error:  # recorded, never lost silently
            log.exception("ai.session_failed", session_id=str(session_id))
            await self._finish(session_id, "failed", f"Internal error ({type(error).__name__}).")
        finally:
            if provider is not None:
                await provider.aclose()

    async def _stage(self, session_id: uuid.UUID) -> str:
        async with self._db.session() as db:
            row = await db.get(AiSession, session_id)
            return row.stage if row is not None and row.status == "running" else ""

    # ------------------------------------------------------------------ stages
    async def _plan(
        self, row: AiSession, provider: LLMProvider, context: toolbox.ToolContext
    ) -> None:
        run_id = await self._ensure_run(row.id, LEAD, PLAN_SEQ, "Plan the investigation.")
        spec = _Run(
            run_id,
            LEAD,
            plan_system(self._settings.ai.max_plan_steps),
            (*toolbox.specs(("case_overview",)), SUBMIT_PLAN),
            {"submit_plan": PlanIn},
            "Call submit_plan now with your plan.",
        )
        first = f"Objective from the analyst:\n{row.objective}"
        outcome = await self._converse(row, provider, context, spec, first)
        if outcome.kind == "paused":
            return
        if outcome.kind != "done" or not isinstance(outcome.payload, PlanIn):
            await self._close_run(run_id, outcome)
            raise SessionStopped("failed", outcome.text or "The model did not submit a plan.")
        plan = outcome.payload
        steps = plan.steps[: self._settings.ai.max_plan_steps]
        stored = {
            "summary": plan.summary,
            "steps": [
                {"index": index + 1, **step.model_dump(), "approved": None}
                for index, step in enumerate(steps)
            ],
            "truncated": len(plan.steps) > len(steps),
        }
        await self._close_run(run_id, Outcome("done", plan.summary))
        async with self._db.session() as db:
            await db.execute(
                update(AiSession)
                .where(AiSession.id == row.id)
                .values(
                    plan=stored,
                    status="awaiting_approval",
                    status_message="The plan is waiting for approval.",
                    lease_owner=None,
                    lease_expires_at=None,
                )
            )
            await db.commit()

    async def _execute(
        self, row: AiSession, provider: LLMProvider, context: toolbox.ToolContext
    ) -> None:
        plan = row.plan or {}
        async with self._db.session() as db:
            runs = list(
                (
                    await db.execute(
                        select(AgentRun)
                        .where(
                            AgentRun.session_id == row.id,
                            AgentRun.seq > PLAN_SEQ,
                            AgentRun.seq < REPORT_SEQ,
                        )
                        .order_by(AgentRun.seq)
                    )
                ).scalars()
            )
        earlier: list[str] = []
        for run in runs:
            if run.status in ("completed", "failed", "refused", "skipped"):
                if run.summary:
                    earlier.append(f"- Step {run.seq} ({run.agent}, {run.status}): {run.summary}")
                continue
            specialist = SPECIALISTS[run.agent]
            spec = _Run(run.id, run.agent, specialist.system(), specialist.tool_specs())
            step: dict[str, Any] = next(
                (item for item in plan.get("steps", []) if item.get("index") == run.seq), {}
            )
            first = (
                f"Overall objective: {row.objective}\n"
                f"Plan: {plan.get('summary', '')}\n\n"
                f"Your step ({run.seq} of {len(runs)}): {run.objective}\n"
                f"Why: {step.get('rationale', '')}\n\n"
                + (
                    "Earlier steps:\n" + "\n".join(earlier)
                    if earlier
                    else "This is the first step."
                )
            )
            outcome = await self._converse(row, provider, context, spec, first)
            if outcome.kind == "paused":
                return
            await self._close_run(run.id, outcome)
            earlier.append(f"- Step {run.seq} ({run.agent}, {outcome.kind}): {outcome.text}")
        async with self._db.session() as db:
            await db.execute(update(AiSession).where(AiSession.id == row.id).values(stage="report"))
            await db.commit()

    async def _report(
        self, row: AiSession, provider: LLMProvider, context: toolbox.ToolContext
    ) -> None:
        async with self._db.session() as db:
            runs = list(
                (
                    await db.execute(
                        select(AgentRun).where(AgentRun.session_id == row.id).order_by(AgentRun.seq)
                    )
                ).scalars()
            )
        retrieved = self._retrieved(runs)
        run_id = await self._ensure_run(row.id, LEAD, REPORT_SEQ, "Write the report.")
        lines = [
            f"Objective: {row.objective}",
            f"Plan: {(row.plan or {}).get('summary', '')}",
            "",
            "Steps:",
        ]
        for run in runs:
            if PLAN_SEQ < run.seq < REPORT_SEQ:
                lines.append(
                    f"- Step {run.seq} ({run.agent}), {run.status}: {run.objective}\n"
                    f"  Summary: {run.summary or run.error or '(none)'}"
                )
        ids = sorted(retrieved)
        lines += [
            "",
            "Evidence retrieved in this session: "
            + (", ".join(ids[:300]) if ids else "none")
            + (f" (and {len(ids) - 300} more)" if len(ids) > 300 else ""),
        ]
        spec = _Run(
            run_id,
            LEAD,
            report_system(),
            (*toolbox.specs(_READING), SUBMIT_REPORT),
            {"submit_report": ReportIn},
            "Call submit_report now with your report.",
        )
        outcome = await self._converse(row, provider, context, spec, "\n".join(lines))
        if outcome.kind == "paused":
            return
        if outcome.kind != "done" or not isinstance(outcome.payload, ReportIn):
            await self._close_run(run_id, outcome)
            raise SessionStopped("failed", outcome.text or "The model did not submit a report.")
        await self._close_run(run_id, Outcome("done", outcome.payload.summary[:2000]))
        async with self._db.session() as db:
            runs = list(
                (await db.execute(select(AgentRun).where(AgentRun.session_id == row.id))).scalars()
            )
            visibility = await visibility_for(db, context.caller)
            report = await verify_report(
                db,
                outcome.payload,
                retrieved=self._retrieved(runs),
                visibility=visibility,
                case_id=row.investigation_id,
            )
            report["simulated"] = row.is_simulated
            await db.execute(
                update(AiSession)
                .where(AiSession.id == row.id)
                .values(
                    report=report,
                    stage="done",
                    status="completed",
                    status_message=(
                        f"{report['counts']['supported']} supported finding(s), "
                        f"{report['counts']['unsupported']} flagged claim(s)."
                    ),
                    finished_at=func.now(),
                    lease_owner=None,
                    lease_expires_at=None,
                )
            )
            await db.commit()

    @staticmethod
    def _retrieved(runs: list[AgentRun]) -> set[str]:
        return {str(item) for run in runs for item in (run.evidence_ids or [])}

    # ------------------------------------------------------------------ conversation
    async def _converse(
        self,
        row: AiSession,
        provider: LLMProvider,
        context: toolbox.ToolContext,
        spec: _Run,
        first: str,
    ) -> Outcome:
        messages = await self._messages(spec.run_id)
        await self._set_run(spec.run_id, status="running", started=True)
        if not messages:
            messages.append(
                await self._store(row.id, spec.run_id, 0, Message("user", (TextBlock(first),)))
            )
        nudged = schema_retry = False
        for _turn in range(self._settings.ai.max_turns_per_step):
            await self._checkpoint(row.id)
            last = messages[-1]
            if last.role == "assistant":
                if not last.tool_uses:
                    break
                results = await self._results(row, context, spec, last)
                if results is None:
                    await self._pause(row.id, spec.run_id)
                    return Outcome("paused")
                terminal = self._terminal(spec, last)
                if terminal is not None:
                    return terminal
                messages.append(
                    await self._store(row.id, spec.run_id, len(messages), Message("user", results))
                )
            response = await provider.complete(
                ModelRequest(spec.system, tuple(messages), spec.tools, agent=spec.agent)
            )
            await self._account(row, spec.run_id, response.model, response.usage)
            if response.stop_reason is StopReason.SCHEMA_FAILED and not schema_retry:
                schema_retry = True  # discarded: none of its tool calls run
                continue
            if response.stop_reason in (StopReason.TOOL_USE, StopReason.END_TURN, StopReason.PAUSE):
                messages.append(
                    await self._store(row.id, spec.run_id, len(messages), response.message)
                )
            if response.stop_reason is StopReason.TOOL_USE:
                await self._propose(row, context, spec, response.message)
                continue
            if response.stop_reason is StopReason.PAUSE:
                messages.append(
                    await self._store(
                        row.id,
                        spec.run_id,
                        len(messages),
                        Message("user", (TextBlock("Continue."),)),
                    )
                )
                continue
            if response.stop_reason is StopReason.END_TURN:
                if spec.terminal and not nudged:
                    nudged = True
                    messages.append(
                        await self._store(
                            row.id,
                            spec.run_id,
                            len(messages),
                            Message("user", (TextBlock(spec.nudge),)),
                        )
                    )
                    continue
                if spec.terminal:
                    return Outcome("failed", "The model finished without submitting its result.")
                return Outcome("done", response.message.text.strip()[:4000])
            if response.stop_reason is StopReason.REFUSAL:
                detail = f" ({response.stop_detail})" if response.stop_detail else ""
                return Outcome("refused", f"The model declined this step{detail}.")
            if response.stop_reason is StopReason.MAX_TOKENS:
                return Outcome("failed", "The model's answer was cut off at the output limit.")
            if response.stop_reason is StopReason.CONTEXT_EXCEEDED:
                return Outcome("failed", "The conversation no longer fits the model's context.")
            return Outcome(
                "failed", f"The model stopped unexpectedly ({response.raw_stop_reason})."
            )
        return Outcome("failed", "The step reached its turn limit (ai.max_turns_per_step).")

    def _terminal(self, spec: _Run, message: Message) -> Outcome | None:
        """The engine's own tool, once a valid call to it was accepted."""
        for use in message.tool_uses:
            model = spec.terminal.get(use.name)
            if model is None:
                continue
            try:
                return Outcome("done", payload=model.model_validate(use.input))
            except ValidationError:
                return None  # the model was told and may try again
        return None

    async def _propose(
        self, row: AiSession, context: toolbox.ToolContext, spec: _Run, message: Message
    ) -> None:
        """Record every tool call in a response, and run those that need no approval."""
        for use in message.tool_uses:
            async with self._db.session() as db:
                existing = (
                    await db.execute(
                        select(AiToolCall.id).where(
                            AiToolCall.agent_run_id == spec.run_id,
                            AiToolCall.tool_use_id == use.id,
                        )
                    )
                ).scalar_one_or_none()
                if existing is not None:
                    continue
                total = (
                    await db.execute(
                        select(func.count())
                        .select_from(AiToolCall)
                        .where(AiToolCall.session_id == row.id)
                    )
                ).scalar_one()
                call = AiToolCall(
                    session_id=row.id,
                    agent_run_id=spec.run_id,
                    tool_use_id=use.id[:128],
                    tool=use.name[:64],
                    arguments=mask(use.input),
                    status="proposed",
                )
                db.add(call)
                tool = toolbox.TOOLS.get(use.name)
                allowed_names = {item.name for item in spec.tools}
                if use.name not in allowed_names:
                    self._settle(call, "refused", {"error": f"There is no tool {use.name!r} here."})
                elif use.name in spec.terminal:
                    try:
                        spec.terminal[use.name].model_validate(use.input)
                    except ValidationError as error:
                        self._settle(call, "failed", {"error": _problems(error)})
                    else:
                        self._settle(call, "executed", {"accepted": True})
                elif total >= self._settings.ai.max_tool_calls:
                    self._settle(
                        call,
                        "refused",
                        {
                            "error": "The session's tool-call limit is reached; finish with "
                            "what you have."
                        },
                    )
                elif tool is not None:
                    gate = await toolbox.check(db, tool, context.caller, row.investigation_id)
                    if not gate.allowed:
                        self._settle(call, "refused", {"error": gate.reason})
                    else:
                        try:
                            toolbox.validate(tool, use.input)
                        except toolbox.ToolFailed as error:
                            self._settle(call, "failed", {"error": str(error)})
                        else:
                            call.needs_approval = tool.needs_approval
                            if not tool.needs_approval:
                                call.status = "approved"
                await db.execute(
                    update(AiSession)
                    .where(AiSession.id == row.id)
                    .values(tool_calls=AiSession.tool_calls + 1)
                )
                await db.commit()
                call_id = call.id
                runnable = call.status == "approved"
            if runnable and tool is not None:
                await self._run_tool(call_id, tool, context, use.input, spec.run_id)

    @staticmethod
    def _settle(call: AiToolCall, status: str, content: dict[str, Any]) -> None:
        call.status = status
        call.result = {"content": content, "is_error": status != "executed", "evidence_ids": []}
        call.finished_at = utcnow()

    async def _run_tool(
        self,
        call_id: uuid.UUID,
        tool: toolbox.Tool,
        context: toolbox.ToolContext,
        arguments: dict[str, Any],
        run_id: uuid.UUID,
    ) -> None:
        """Run an approved call, checking permission again: it may have changed
        while the call waited."""
        async with self._db.session() as db:
            gate = await toolbox.check(db, tool, context.caller, context.case_id)
        if not gate.allowed:
            outcome = toolbox.ToolOutcome({"error": gate.reason}, is_error=True)
            status = "refused"
        else:
            try:
                parsed = toolbox.validate(tool, arguments)
            except toolbox.ToolFailed as error:
                outcome = toolbox.ToolOutcome({"error": str(error)}, is_error=True)
            else:
                outcome = await toolbox.execute(tool, context, parsed)
            status = "failed" if outcome.is_error else "executed"
        async with self._db.session() as db:
            await db.execute(
                update(AiToolCall)
                .where(AiToolCall.id == call_id)
                .values(
                    status=status,
                    result={
                        "content": outcome.content,
                        "is_error": outcome.is_error,
                        "evidence_ids": outcome.evidence_ids,
                        "refs": outcome.refs,
                    },
                    finished_at=func.now(),
                )
            )
            if outcome.evidence_ids:
                run = await db.get(AgentRun, run_id, with_for_update=True)
                if run is not None:
                    run.evidence_ids = list(
                        dict.fromkeys([*(run.evidence_ids or []), *outcome.evidence_ids])
                    )
            await db.commit()

    async def _results(
        self, row: AiSession, context: toolbox.ToolContext, spec: _Run, message: Message
    ) -> tuple[ToolResultBlock, ...] | None:
        """The results for every call in ``message``, or ``None`` while any waits
        for a decision. Approved calls that have not run yet run now."""
        async with self._db.session() as db:
            calls = {
                call.tool_use_id: call
                for call in (
                    await db.execute(
                        select(AiToolCall).where(AiToolCall.agent_run_id == spec.run_id)
                    )
                ).scalars()
            }
        if any(
            calls.get(use.id[:128]) is not None and calls[use.id[:128]].status == "proposed"
            for use in message.tool_uses
        ):
            return None
        for use in message.tool_uses:
            call = calls.get(use.id[:128])
            tool = toolbox.TOOLS.get(use.name)
            if call is not None and call.status == "approved" and call.result is None and tool:
                await self._run_tool(call.id, tool, context, use.input, spec.run_id)
        async with self._db.session() as db:
            calls = {
                call.tool_use_id: call
                for call in (
                    await db.execute(
                        select(AiToolCall).where(AiToolCall.agent_run_id == spec.run_id)
                    )
                ).scalars()
            }
        limit = self._settings.ai.tool_result_chars
        blocks: list[ToolResultBlock] = []
        for use in message.tool_uses:
            call = calls.get(use.id[:128])
            if call is None:
                blocks.append(ToolResultBlock(use.id, "The call was not recorded.", True))
            elif call.status == "denied":
                note = f": {call.decision_note}" if call.decision_note else "."
                blocks.append(
                    ToolResultBlock(
                        use.id, f"An analyst denied this call{note} Do not repeat it.", True
                    )
                )
            else:
                result = call.result or {"content": {"error": "No result."}, "is_error": True}
                blocks.append(
                    ToolResultBlock(
                        use.id, _result_text(result["content"], limit), bool(result["is_error"])
                    )
                )
        return tuple(blocks)

    # ------------------------------------------------------------------ records
    async def _messages(self, run_id: uuid.UUID) -> list[Message]:
        async with self._db.session() as db:
            rows = (
                await db.execute(
                    select(AiMessage)
                    .where(AiMessage.agent_run_id == run_id)
                    .order_by(AiMessage.seq)
                )
            ).scalars()
            return [Message.from_json(row.content) for row in rows]

    async def _store(
        self, session_id: uuid.UUID, run_id: uuid.UUID, seq: int, message: Message
    ) -> Message:
        async with self._db.session() as db:
            db.add(
                AiMessage(
                    session_id=session_id,
                    agent_run_id=run_id,
                    seq=seq,
                    role=message.role,
                    content=message.to_json(),
                )
            )
            await db.commit()
        return message

    async def _ensure_run(
        self, session_id: uuid.UUID, agent: str, seq: int, objective: str
    ) -> uuid.UUID:
        async with self._db.session() as db:
            found = (
                await db.execute(
                    select(AgentRun.id).where(
                        AgentRun.session_id == session_id, AgentRun.seq == seq
                    )
                )
            ).scalar_one_or_none()
            if found is not None:
                return found
            parent = None
            if seq != PLAN_SEQ:
                parent = (
                    await db.execute(
                        select(AgentRun.id).where(
                            AgentRun.session_id == session_id, AgentRun.seq == PLAN_SEQ
                        )
                    )
                ).scalar_one_or_none()
            run = AgentRun(
                session_id=session_id,
                parent_run_id=parent,
                agent=agent,
                seq=seq,
                objective=objective,
                status="pending",
            )
            db.add(run)
            await db.commit()
            return run.id

    async def _set_run(self, run_id: uuid.UUID, *, status: str, started: bool = False) -> None:
        async with self._db.session() as db:
            values: dict[str, Any] = {"status": status}
            if started:
                values["started_at"] = func.coalesce(AgentRun.started_at, func.now())
            await db.execute(update(AgentRun).where(AgentRun.id == run_id).values(**values))
            await db.commit()

    async def _close_run(self, run_id: uuid.UUID, outcome: Outcome) -> None:
        status = {"done": "completed", "refused": "refused"}.get(outcome.kind, "failed")
        async with self._db.session() as db:
            await db.execute(
                update(AgentRun)
                .where(AgentRun.id == run_id)
                .values(
                    status=status,
                    summary=outcome.text[:4000] if status == "completed" else None,
                    error=None if status == "completed" else outcome.text[:2000],
                    finished_at=func.now(),
                )
            )
            await db.commit()

    async def _pause(self, session_id: uuid.UUID, run_id: uuid.UUID) -> None:
        async with self._db.session() as db:
            waiting = (
                await db.execute(
                    select(func.count())
                    .select_from(AiToolCall)
                    .where(AiToolCall.session_id == session_id, AiToolCall.status == "proposed")
                )
            ).scalar_one()
            await db.execute(
                update(AgentRun).where(AgentRun.id == run_id).values(status="awaiting_approval")
            )
            await db.execute(
                update(AiSession)
                .where(AiSession.id == session_id)
                .values(
                    status="awaiting_approval",
                    status_message=f"{waiting} tool call(s) waiting for approval.",
                    lease_owner=None,
                    lease_expires_at=None,
                )
            )
            await db.commit()

    async def _account(self, row: AiSession, run_id: uuid.UUID, model: str, usage: Any) -> None:
        cost = estimate(self._settings.ai, model, usage)
        async with self._db.session() as db:
            values: dict[str, Any] = {
                "input_tokens": AiSession.input_tokens + usage.input_tokens,
                "output_tokens": AiSession.output_tokens + usage.output_tokens,
                "cache_read_tokens": AiSession.cache_read_tokens + usage.cache_read_tokens,
                "cache_write_tokens": AiSession.cache_write_tokens + usage.cache_write_tokens,
                "model_calls": AiSession.model_calls + 1,
            }
            if cost is not None:
                values["cost_estimate"] = func.coalesce(AiSession.cost_estimate, 0) + cost
            await db.execute(update(AiSession).where(AiSession.id == row.id).values(**values))
            run = await db.get(AgentRun, run_id, with_for_update=True)
            if run is not None:
                totals = dict(run.usage or {})
                for key, value in usage.to_json().items():
                    totals[key] = int(totals.get(key, 0)) + value
                totals["model_calls"] = int(totals.get("model_calls", 0)) + 1
                models = set(totals.get("models", []))
                models.add(model)
                totals["models"] = sorted(models)
                run.usage = totals
            await db.commit()

    async def _checkpoint(self, session_id: uuid.UUID) -> None:
        """Stop if the session was cancelled; otherwise extend the lease."""
        async with self._db.session() as db:
            row = await db.get(AiSession, session_id)
            if row is None:
                raise SessionStopped("cancelled", "The session was removed.")
            if row.cancel_requested:
                raise SessionStopped("cancelled", "Cancelled by an analyst.")
            row.lease_expires_at = utcnow() + timedelta(seconds=self._lease_seconds)
            await db.commit()

    async def _finish(self, session_id: uuid.UUID, status: str, message: str) -> None:
        async with self._db.session() as db:
            await db.execute(
                update(AiSession)
                .where(AiSession.id == session_id)
                .values(
                    status=status,
                    status_message=message[:2000],
                    finished_at=func.now(),
                    lease_owner=None,
                    lease_expires_at=None,
                )
            )
            await db.execute(
                update(AgentRun)
                .where(
                    AgentRun.session_id == session_id,
                    AgentRun.status.in_(("running", "awaiting_approval", "pending")),
                )
                .values(
                    status="failed" if status == "failed" else "skipped",
                    error=message[:2000],
                    finished_at=func.now(),
                )
            )
            await db.execute(
                update(AiToolCall)
                .where(AiToolCall.session_id == session_id, AiToolCall.status == "proposed")
                .values(status="denied", decision_note=f"Session ended: {message[:200]}")
            )
            await db.commit()


def _problems(error: ValidationError) -> str:
    return "The input does not match the schema: " + "; ".join(
        f"{'.'.join(str(part) for part in item['loc']) or 'input'}: {item['msg']}"
        for item in error.errors()[:5]
    )


async def lease(
    db: AsyncSession, *, owner: str, lease_seconds: int, limit: int = 1
) -> list[uuid.UUID]:
    """Take queued sessions (``FOR UPDATE SKIP LOCKED``). Commits."""
    due = (
        select(AiSession.id)
        .where(AiSession.status == "queued")
        .order_by(AiSession.updated_at, AiSession.id)
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    taken = list(
        (
            await db.execute(
                update(AiSession)
                .where(AiSession.id.in_(due.scalar_subquery()))
                .values(
                    status="running",
                    status_message=None,
                    lease_owner=owner,
                    lease_expires_at=func.now() + timedelta(seconds=lease_seconds),
                    attempt=AiSession.attempt + 1,
                )
                .returning(AiSession.id)
                .execution_options(synchronize_session=False)
            )
        ).scalars()
    )
    await db.commit()
    return taken


async def recover_expired(db: AsyncSession, *, max_attempts: int = 3) -> int:
    """Sessions whose worker died: queue them again, or fail them after
    ``max_attempts``. Commits."""
    expired = list(
        (
            await db.execute(
                select(AiSession)
                .where(AiSession.status == "running", AiSession.lease_expires_at < func.now())
                .with_for_update(skip_locked=True)
            )
        ).scalars()
    )
    for row in expired:
        if row.attempt >= max_attempts:
            row.status = "failed"
            row.status_message = "The worker running the session stopped too many times."
            row.finished_at = utcnow()
        else:
            row.status = "queued"
            row.status_message = "Resumed after the worker running it stopped."
        row.lease_owner = None
        row.lease_expires_at = None
    await db.commit()
    return len(expired)
