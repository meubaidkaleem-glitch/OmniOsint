"""AI investigation sessions: what the API and the command line call.

A session always belongs to a case. Starting one needs ``ai:use`` and the
right to change the case; reading one needs only the right to read the case.
The cloud model is used only when local-only mode is off, a key is stored
and the case's owner has consented to sending its data to it; consent is
per case and can be withdrawn at any time, which stops running sessions.
"""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.ai import tools as toolbox
from omniosint.ai.model import AiBlocked, AiNotConfigured
from omniosint.ai.providers import claude, local, registry, simulated
from omniosint.audit.service import RequestInfo, record
from omniosint.auth.permissions import Permission
from omniosint.cases.access import Caller, visibility_for
from omniosint.cases.service import ensure_writable, open_case
from omniosint.cases.work import FindingInput, create_finding
from omniosint.core.config import Settings
from omniosint.core.errors import Conflict, NotFound, PermissionDenied, ValidationFailed
from omniosint.core.secrets import SecretStore
from omniosint.core.timeutil import utcnow
from omniosint.database.models import (
    AgentRun,
    AiCaseConsent,
    AiSession,
    AiToolCall,
    Evidence,
    Investigation,
    InvestigationEvidence,
)
from omniosint.database.models.ai import FINISHED_SESSION_STATUSES

OBJECTIVE_LIMIT = 4_000


def _invalid(message: str, field: str) -> ValidationFailed:
    return ValidationFailed(message, details=[{"field": field, "message": message}])


def _require(caller: Caller, permission: Permission) -> None:
    if permission.value not in caller.permissions:
        raise PermissionDenied(f"This needs the {permission.value} permission.")


def _audit(
    session: AsyncSession,
    action: str,
    caller: Caller,
    case: Investigation,
    request: RequestInfo | None,
    *,
    target_type: str = "ai_session",
    target_id: uuid.UUID | None = None,
    **details: Any,
) -> None:
    record(
        session,
        action=action,
        actor=caller.actor,
        target_type=target_type,
        target_id=target_id if target_id is not None else case.id,
        request=request,
        details={"case": case.case_ref, **details},
        investigation_id=case.id,
    )


# --------------------------------------------------------------------------- status
def status(settings: Settings, secrets: SecretStore) -> dict[str, Any]:
    return {
        "enabled": settings.ai.enabled,
        "local_only": settings.ai.local_only,
        "simulated": settings.ai.simulated,
        "providers": [asdict(info) for info in registry.describe(settings, secrets)],
        "limits": {
            "max_plan_steps": settings.ai.max_plan_steps,
            "max_turns_per_step": settings.ai.max_turns_per_step,
            "max_tool_calls": settings.ai.max_tool_calls,
        },
        "tools": [
            {
                "name": tool.name,
                "description": tool.description,
                "permission": tool.permission.value,
                "needs_approval": tool.needs_approval,
            }
            for tool in toolbox.TOOLS.values()
        ],
    }


# --------------------------------------------------------------------------- consent
async def consents(
    session: AsyncSession, case_id: uuid.UUID | str, caller: Caller
) -> list[AiCaseConsent]:
    case = (await open_case(session, case_id, caller, "read")).case
    return list(
        (
            await session.execute(
                select(AiCaseConsent)
                .where(AiCaseConsent.investigation_id == case.id)
                .order_by(AiCaseConsent.granted_at.desc())
            )
        ).scalars()
    )


async def grant_consent(
    session: AsyncSession,
    case_id: uuid.UUID | str,
    caller: Caller,
    *,
    provider: str,
    acknowledged: bool,
    request: RequestInfo | None = None,
) -> AiCaseConsent:
    """The case owner allows this case's data to be sent to a cloud model."""
    if provider != claude.PROVIDER_ID:
        raise ValidationFailed("Consent is needed, and accepted, only for the cloud model.")
    if not acknowledged:
        raise _invalid("Read the data note and acknowledge it to consent.", "acknowledged")
    case = (await open_case(session, case_id, caller, "manage", lock=True)).case
    ensure_writable(case)
    existing = (
        await session.execute(
            select(AiCaseConsent).where(
                AiCaseConsent.investigation_id == case.id,
                AiCaseConsent.provider == provider,
                AiCaseConsent.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise Conflict("The case already has consent for this provider.")
    row = AiCaseConsent(
        investigation_id=case.id,
        provider=provider,
        terms=claude.DATA_NOTE,
        granted_by=caller.user_id,
    )
    session.add(row)
    await session.flush()
    _audit(
        session,
        "ai.consent_granted",
        caller,
        case,
        request,
        target_type="ai_consent",
        target_id=row.id,
        provider=provider,
    )
    await session.commit()
    return row


async def revoke_consent(
    session: AsyncSession,
    case_id: uuid.UUID | str,
    caller: Caller,
    *,
    provider: str,
    request: RequestInfo | None = None,
) -> int:
    """Withdraw consent. Running cloud sessions of the case stop at their next
    model call; queued and waiting ones are cancelled now."""
    case = (await open_case(session, case_id, caller, "manage", lock=True)).case
    rows = list(
        (
            await session.execute(
                select(AiCaseConsent).where(
                    AiCaseConsent.investigation_id == case.id,
                    AiCaseConsent.provider == provider,
                    AiCaseConsent.revoked_at.is_(None),
                )
            )
        ).scalars()
    )
    if not rows:
        raise NotFound("The case has no active consent for this provider.")
    for row in rows:
        row.revoked_at = utcnow()
        row.revoked_by = caller.user_id
    stopped = (
        await session.execute(
            update(AiSession)
            .where(
                AiSession.investigation_id == case.id,
                AiSession.provider == provider,
                AiSession.status.in_(("queued", "awaiting_approval")),
            )
            .values(
                status="cancelled",
                status_message="Consent for the cloud model was withdrawn.",
                finished_at=func.now(),
            )
            .returning(AiSession.id)
        )
    ).all()
    await session.execute(
        update(AiSession)
        .where(
            AiSession.investigation_id == case.id,
            AiSession.provider == provider,
            AiSession.status == "running",
        )
        .values(cancel_requested=True)
    )
    _audit(
        session,
        "ai.consent_revoked",
        caller,
        case,
        request,
        target_type="ai_consent",
        target_id=rows[0].id,
        provider=provider,
        sessions_cancelled=len(stopped),
    )
    await session.commit()
    return len(stopped)


# --------------------------------------------------------------------------- sessions
async def start(
    session: AsyncSession,
    settings: Settings,
    secrets: SecretStore,
    case_id: uuid.UUID | str,
    caller: Caller,
    *,
    objective: str,
    provider: str,
    request: RequestInfo | None = None,
) -> AiSession:
    _require(caller, Permission.AI_USE)
    if not settings.ai.enabled:
        raise AiNotConfigured("AI investigation is turned off (ai.enabled).")
    text = (objective or "").strip()
    if not text:
        raise _invalid("Describe the objective.", "objective")
    if len(text) > OBJECTIVE_LIMIT:
        raise _invalid(f"The objective is longer than {OBJECTIVE_LIMIT} characters.", "objective")
    case = (await open_case(session, case_id, caller, "edit", lock=True)).case
    ensure_writable(case)
    if provider == local.PROVIDER_ID:
        if not settings.ai.local.model:
            raise AiNotConfigured("No local model is set (ai.local.model).")
        mode, model = "local", settings.ai.local.model
    elif provider == claude.PROVIDER_ID:
        if settings.ai.local_only:
            raise AiBlocked(registry.LOCAL_ONLY_MESSAGE)
        if not secrets.get(claude.CREDENTIAL):
            raise AiNotConfigured(
                f"Not configured — API credentials required ({claude.CREDENTIAL})."
            )
        consented = (
            await session.execute(
                select(AiCaseConsent.id).where(
                    AiCaseConsent.investigation_id == case.id,
                    AiCaseConsent.provider == provider,
                    AiCaseConsent.revoked_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if consented is None:
            raise AiBlocked(
                "The case's owner has not consented to sending its data to the cloud model."
            )
        mode, model = "cloud", settings.ai.cloud.model
    elif provider == simulated.PROVIDER_ID:
        if not settings.ai.simulated:
            raise AiNotConfigured("The simulated model is off (ai.simulated).")
        mode, model = "simulated", simulated.MODEL
    else:
        raise _invalid(f"There is no model provider {provider!r}.", "provider")
    row = AiSession(
        investigation_id=case.id,
        created_by=caller.user_id,
        objective=text,
        provider=provider,
        model=model,
        mode=mode,
        is_simulated=mode == "simulated",
        status="queued",
        stage="plan",
        status_message="Waiting for a worker.",
    )
    session.add(row)
    await session.flush()
    _audit(
        session,
        "ai.session_started",
        caller,
        case,
        request,
        target_id=row.id,
        provider=provider,
        model=model,
        simulated=row.is_simulated,
    )
    await session.commit()
    return row


async def list_sessions(
    session: AsyncSession,
    caller: Caller,
    *,
    case_id: uuid.UUID | str | None = None,
    limit: int = 50,
) -> list[AiSession]:
    query = select(AiSession).order_by(AiSession.created_at.desc()).limit(min(limit, 200))
    if case_id is not None:
        case = (await open_case(session, case_id, caller, "read")).case
        query = query.where(AiSession.investigation_id == case.id)
    else:
        visibility = await visibility_for(session, caller)
        if not visibility.all_cases:
            query = query.where(AiSession.investigation_id.in_(visibility.case_ids or [None]))
    return list((await session.execute(query)).scalars())


@dataclass(frozen=True, slots=True)
class SessionDetail:
    session: AiSession
    case_ref: str
    runs: list[AgentRun]
    tool_calls: list[AiToolCall]


async def _open(
    session: AsyncSession,
    session_id: uuid.UUID,
    caller: Caller,
    need: str = "read",
    *,
    lock: bool = False,
) -> tuple[AiSession, Investigation]:
    row = await session.get(AiSession, session_id, with_for_update=lock)
    if row is None:
        raise NotFound("The AI session was not found.")
    try:
        case = (await open_case(session, row.investigation_id, caller, need)).case
    except NotFound:
        raise NotFound("The AI session was not found.") from None
    if need != "read":
        _require(caller, Permission.AI_USE)
    return row, case


async def detail(session: AsyncSession, session_id: uuid.UUID, caller: Caller) -> SessionDetail:
    row, case = await _open(session, session_id, caller)
    runs = list(
        (
            await session.execute(
                select(AgentRun).where(AgentRun.session_id == row.id).order_by(AgentRun.seq)
            )
        ).scalars()
    )
    calls = list(
        (
            await session.execute(
                select(AiToolCall)
                .where(AiToolCall.session_id == row.id)
                .order_by(AiToolCall.created_at, AiToolCall.id)
            )
        ).scalars()
    )
    return SessionDetail(row, case.case_ref, runs, calls)


async def decide_plan(
    session: AsyncSession,
    session_id: uuid.UUID,
    caller: Caller,
    *,
    approve: bool,
    steps: list[int] | None = None,
    note: str | None = None,
    request: RequestInfo | None = None,
) -> AiSession:
    row, case = await _open(session, session_id, caller, "edit", lock=True)
    if row.stage != "plan" or row.status != "awaiting_approval" or not row.plan:
        raise Conflict("The session has no plan waiting for approval.")
    plan = dict(row.plan)
    all_steps = [dict(item) for item in plan.get("steps", [])]
    if approve:
        ensure_writable(case)
        chosen = set(steps) if steps is not None else {item["index"] for item in all_steps}
        unknown = chosen - {item["index"] for item in all_steps}
        if unknown:
            raise _invalid(f"The plan has no step {min(unknown)}.", "steps")
        if not chosen:
            raise _invalid("Choose at least one step, or reject the plan.", "steps")
        plan_run = (
            await session.execute(
                select(AgentRun.id).where(AgentRun.session_id == row.id, AgentRun.seq == 0)
            )
        ).scalar_one_or_none()
        for item in all_steps:
            item["approved"] = item["index"] in chosen
            if item["approved"]:
                session.add(
                    AgentRun(
                        session_id=row.id,
                        parent_run_id=plan_run,
                        agent=item["agent"],
                        seq=item["index"],
                        objective=item["objective"],
                        status="pending",
                    )
                )
        row.stage = "execute"
        row.status = "queued"
        row.status_message = f"Plan approved ({len(chosen)} of {len(all_steps)} steps)."
    else:
        for item in all_steps:
            item["approved"] = False
        row.status = "cancelled"
        row.status_message = "The plan was rejected."
        row.finished_at = utcnow()
    plan["steps"] = all_steps
    plan["note"] = (note or "").strip()[:2000] or None
    row.plan = plan
    row.plan_decided_by = caller.user_id
    row.plan_decided_at = utcnow()
    _audit(
        session,
        "ai.plan_approved" if approve else "ai.plan_rejected",
        caller,
        case,
        request,
        target_id=row.id,
        steps=[item["index"] for item in all_steps if item["approved"]],
    )
    await session.commit()
    return row


async def decide_tool_call(
    session: AsyncSession,
    session_id: uuid.UUID,
    call_id: uuid.UUID,
    caller: Caller,
    *,
    approve: bool,
    note: str | None = None,
    request: RequestInfo | None = None,
) -> AiToolCall:
    row, case = await _open(session, session_id, caller, "edit", lock=True)
    call = await session.get(AiToolCall, call_id, with_for_update=True)
    if call is None or call.session_id != row.id:
        raise NotFound("The tool call was not found.")
    if call.status != "proposed":
        raise Conflict("The tool call is not waiting for a decision.")
    if approve:
        ensure_writable(case)
        tool = toolbox.TOOLS.get(call.tool)
        if tool is None:
            raise Conflict("The tool no longer exists.")
        gate = await toolbox.check(session, tool, caller, row.investigation_id)
        if not gate.allowed:
            raise PermissionDenied(f"You cannot approve this call: {gate.reason}")
    call.status = "approved" if approve else "denied"
    call.decided_by = caller.user_id
    call.decided_at = utcnow()
    call.decision_note = (note or "").strip()[:2000] or None
    await session.flush()
    waiting = (
        await session.execute(
            select(func.count())
            .select_from(AiToolCall)
            .where(AiToolCall.session_id == row.id, AiToolCall.status == "proposed")
        )
    ).scalar_one()
    if waiting == 0 and row.status == "awaiting_approval":
        row.status = "queued"
        row.status_message = "Continuing after the decision."
    _audit(
        session,
        "ai.tool_call_approved" if approve else "ai.tool_call_denied",
        caller,
        case,
        request,
        target_type="ai_tool_call",
        target_id=call.id,
        tool=call.tool,
        arguments=call.arguments,
    )
    await session.commit()
    return call


async def cancel(
    session: AsyncSession,
    session_id: uuid.UUID,
    caller: Caller,
    *,
    request: RequestInfo | None = None,
) -> AiSession:
    row, case = await _open(session, session_id, caller, "edit", lock=True)
    if row.status in FINISHED_SESSION_STATUSES:
        raise Conflict("The session has already finished.")
    if row.status == "running":
        row.cancel_requested = True
        row.status_message = "Stopping at the next step."
    else:
        row.status = "cancelled"
        row.status_message = "Cancelled by an analyst."
        row.finished_at = utcnow()
        await session.execute(
            update(AiToolCall)
            .where(AiToolCall.session_id == row.id, AiToolCall.status == "proposed")
            .values(status="denied", decision_note="Session cancelled.")
        )
    _audit(session, "ai.session_cancelled", caller, case, request, target_id=row.id)
    await session.commit()
    return row


async def promote(
    session: AsyncSession,
    session_id: uuid.UUID,
    index: int,
    caller: Caller,
    *,
    request: RequestInfo | None = None,
) -> uuid.UUID:
    """Make a supported finding of the report a candidate finding of the case,
    attaching its evidence first. Returns the finding's id."""
    row, case = await _open(session, session_id, caller, "edit", lock=True)
    ensure_writable(case)
    if row.is_simulated:
        raise Conflict("Findings of a simulated session are not investigation results.")
    report = dict(row.report or {})
    findings = [dict(item) for item in report.get("findings", [])]
    if row.status != "completed" or not 0 <= index < len(findings):
        raise NotFound("The report has no such finding.")
    item = findings[index]
    verification = item.get("verification") or {}
    if verification.get("status") != "supported":
        raise Conflict("Only findings the verification step supported can be promoted.")
    if verification.get("simulated"):
        raise Conflict("The finding rests only on simulated evidence.")
    if item.get("promoted_finding_id"):
        raise Conflict("The finding was already promoted.")
    ids = [uuid.UUID(value) for value in item.get("evidence_ids", [])]
    visibility = await visibility_for(session, caller)
    visible = set(
        (
            await session.execute(
                select(Evidence.id).where(Evidence.id.in_(ids), visibility.evidence())
            )
        ).scalars()
    )
    if visible != set(ids):
        raise PermissionDenied("You cannot see all the evidence this finding cites.")
    attached = set(
        (
            await session.execute(
                select(InvestigationEvidence.evidence_id).where(
                    InvestigationEvidence.investigation_id == case.id,
                    InvestigationEvidence.evidence_id.in_(ids),
                )
            )
        ).scalars()
    )
    for evidence_id in ids:
        if evidence_id not in attached:
            session.add(
                InvestigationEvidence(
                    investigation_id=case.id,
                    evidence_id=evidence_id,
                    reason="attached",
                    note=f"Cited by AI session {row.id}.",
                    added_by=caller.user_id,
                )
            )
    await session.flush()
    view = await create_finding(
        session,
        case.id,
        FindingInput(
            title=str(item["title"])[:200],
            summary=(
                f"{item['statement']}\n\nProposed by an AI investigation session "
                f"({row.provider}, {row.model}) and checked against its evidence; "
                f"the model rated its confidence {item.get('confidence', 'low')}."
            ),
            category="ai",
            status="candidate",
            evidence_ids=ids,
        ),
        caller=caller,
        request=request,
    )
    item["promoted_finding_id"] = str(view.finding.id)
    findings[index] = item
    report["findings"] = findings
    await session.execute(update(AiSession).where(AiSession.id == row.id).values(report=report))
    _audit(
        session,
        "ai.finding_promoted",
        caller,
        case,
        request,
        target_type="finding",
        target_id=view.finding.id,
        ai_session=str(row.id),
        index=index,
        attached=len(set(ids) - attached),
    )
    await session.commit()
    return view.finding.id
