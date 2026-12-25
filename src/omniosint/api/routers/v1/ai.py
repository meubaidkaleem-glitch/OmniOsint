"""AI investigation (Phase 10).

Sessions belong to a case: reading one needs only the right to read the
case; starting one, deciding its plan and tool calls, cancelling it and
promoting its findings need ``ai:use`` and the right to change the case.
Consent to send a case's data to the cloud model is given by the case's
owner. Model credentials are kept in the protected secret store.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from omniosint.ai import service
from omniosint.ai.providers import claude, local
from omniosint.ai.redaction import mask
from omniosint.api.deps import (
    IntelDep,
    RequestInfoDep,
    SessionDep,
    caller_of,
    permission_doc,
    require,
)
from omniosint.api.schemas.common import ERROR_RESPONSES
from omniosint.audit.service import record
from omniosint.auth.permissions import Permission
from omniosint.auth.service import Principal
from omniosint.core.errors import NotFound, ValidationFailed
from omniosint.database.models import AgentRun, AiCaseConsent, AiMessage, AiSession, AiToolCall

router = APIRouter(prefix="/ai", tags=["ai"])

CanRead = Annotated[Principal, Depends(require(Permission.CASES_READ))]
CanUse = Annotated[Principal, Depends(require(Permission.AI_USE))]
CanManageSystem = Annotated[Principal, Depends(require(Permission.SYSTEM_MANAGE))]
ProviderId = Literal["local", "anthropic", "simulated"]
CREDENTIALS = {
    claude.CREDENTIAL: "The Anthropic API key for the cloud model.",
    local.CREDENTIAL: "A key for the local model server, if it asks for one.",
}


def _errors(*codes: int) -> dict[int | str, dict[str, Any]]:
    return {code: ERROR_RESPONSES[code] for code in codes}


# --------------------------------------------------------------------------- schemas
class AiProviderOut(BaseModel):
    id: str
    name: str
    kind: Literal["cloud", "local", "simulated"]
    model: str
    configured: bool
    status: str = Field(description="configured, not_configured, unreachable or blocked.")
    detail: str
    data_note: str = Field(description="What happens to data sent to this provider.")
    extra: dict[str, Any]


class AiToolInfoOut(BaseModel):
    name: str
    description: str
    permission: str
    needs_approval: bool


class AiCredentialOut(BaseModel):
    name: str
    description: str
    configured: bool


class AiStatusOut(BaseModel):
    enabled: bool
    local_only: bool = Field(description="When true, nothing is ever sent to a cloud model.")
    simulated: bool
    providers: list[AiProviderOut]
    limits: dict[str, int]
    tools: list[AiToolInfoOut]
    credentials: list[AiCredentialOut]


class AiCredentialIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: str = Field(
        min_length=1,
        max_length=4096,
        description="The key. Stored in the protected secret store; never returned.",
    )


class AiConsentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["anthropic"] = "anthropic"
    acknowledged: bool = Field(
        description="The case owner read the provider's data note and agrees to it."
    )


class AiConsentOut(BaseModel):
    id: uuid.UUID
    provider: str
    terms: str = Field(description="The data note shown when consent was given.")
    granted_by: uuid.UUID | None
    granted_at: datetime
    revoked_by: uuid.UUID | None
    revoked_at: datetime | None
    active: bool


class AiConsentsOut(BaseModel):
    items: list[AiConsentOut]
    data_note: str


class AiSessionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    investigation_id: uuid.UUID
    objective: str = Field(min_length=1, max_length=service.OBJECTIVE_LIMIT)
    provider: ProviderId = "local"


class AiUsageOut(BaseModel):
    input_tokens: int
    output_tokens: int
    cache_read_tokens: int
    cache_write_tokens: int
    model_calls: int
    tool_calls: int
    cost_estimate: float | None = Field(
        description="US dollars from the configured price table; null without a price."
    )


class AiSessionOut(BaseModel):
    id: uuid.UUID
    investigation_id: uuid.UUID
    objective: str
    provider: str
    model: str
    mode: Literal["local", "cloud", "simulated"]
    is_simulated: bool
    status: str
    stage: str
    status_message: str | None
    cancel_requested: bool
    usage: AiUsageOut
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
    finished_at: datetime | None


class AiSessionListOut(BaseModel):
    items: list[AiSessionOut]


class AiRunOut(BaseModel):
    id: uuid.UUID
    agent: str
    seq: int
    objective: str
    status: str
    summary: str | None
    evidence_ids: list[str]
    usage: dict[str, Any]
    error: str | None
    started_at: datetime | None
    finished_at: datetime | None


class AiToolCallOut(BaseModel):
    id: uuid.UUID
    agent_run_id: uuid.UUID
    tool: str
    arguments: dict[str, Any]
    status: str
    needs_approval: bool
    decided_by: uuid.UUID | None
    decided_at: datetime | None
    decision_note: str | None
    is_error: bool | None
    evidence_ids: list[str]
    result: Any = Field(description="What the tool returned (sensitive values masked).")
    created_at: datetime
    finished_at: datetime | None


class AiSessionDetailOut(AiSessionOut):
    case_ref: str
    plan: dict[str, Any] | None
    plan_decided_by: uuid.UUID | None
    plan_decided_at: datetime | None
    report: dict[str, Any] | None
    runs: list[AiRunOut]
    tool_calls: list[AiToolCallOut]


class AiPlanDecisionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approve: bool
    steps: list[int] | None = Field(
        default=None, description="The steps to run; all of them when omitted."
    )
    note: str | None = Field(default=None, max_length=2000)


class AiToolDecisionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approve: bool
    note: str | None = Field(default=None, max_length=2000)


class AiPromotedOut(BaseModel):
    finding_id: uuid.UUID


class AiTranscriptBlockOut(BaseModel):
    type: Literal["text", "tool_use", "tool_result"]
    text: str | None = None
    tool: str | None = None
    input: dict[str, Any] | None = None
    tool_use_id: str | None = None
    is_error: bool | None = None


class AiTranscriptMessageOut(BaseModel):
    agent_run_id: uuid.UUID
    seq: int
    role: str
    blocks: list[AiTranscriptBlockOut]
    created_at: datetime


class AiTranscriptOut(BaseModel):
    items: list[AiTranscriptMessageOut]
    note: str


# --------------------------------------------------------------------------- helpers
def _usage(row: AiSession) -> AiUsageOut:
    return AiUsageOut(
        input_tokens=row.input_tokens,
        output_tokens=row.output_tokens,
        cache_read_tokens=row.cache_read_tokens,
        cache_write_tokens=row.cache_write_tokens,
        model_calls=row.model_calls,
        tool_calls=row.tool_calls,
        cost_estimate=float(row.cost_estimate) if row.cost_estimate is not None else None,
    )


def _session_fields(row: AiSession) -> dict[str, Any]:
    return {
        "id": row.id,
        "investigation_id": row.investigation_id,
        "objective": row.objective,
        "provider": row.provider,
        "model": row.model,
        "mode": row.mode,
        "is_simulated": row.is_simulated,
        "status": row.status,
        "stage": row.stage,
        "status_message": row.status_message,
        "cancel_requested": row.cancel_requested,
        "usage": _usage(row),
        "created_by": row.created_by,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
        "finished_at": row.finished_at,
    }


def _run(run: AgentRun) -> AiRunOut:
    return AiRunOut(
        id=run.id,
        agent=run.agent,
        seq=run.seq,
        objective=run.objective,
        status=run.status,
        summary=run.summary,
        evidence_ids=list(run.evidence_ids or []),
        usage=dict(run.usage or {}),
        error=run.error,
        started_at=run.started_at,
        finished_at=run.finished_at,
    )


def _call(call: AiToolCall) -> AiToolCallOut:
    result = call.result or {}
    return AiToolCallOut(
        id=call.id,
        agent_run_id=call.agent_run_id,
        tool=call.tool,
        arguments=call.arguments,
        status=call.status,
        needs_approval=call.needs_approval,
        decided_by=call.decided_by,
        decided_at=call.decided_at,
        decision_note=call.decision_note,
        is_error=result.get("is_error") if result else None,
        evidence_ids=list(result.get("evidence_ids") or []),
        result=mask(result.get("content")) if result else None,
        created_at=call.created_at,
        finished_at=call.finished_at,
    )


def _consent(row: AiCaseConsent) -> AiConsentOut:
    return AiConsentOut(
        id=row.id,
        provider=row.provider,
        terms=row.terms,
        granted_by=row.granted_by,
        granted_at=row.granted_at,
        revoked_by=row.revoked_by,
        revoked_at=row.revoked_at,
        active=row.revoked_at is None,
    )


async def _detail(
    session: SessionDep, session_id: uuid.UUID, principal: Principal
) -> AiSessionDetailOut:
    found = await service.detail(session, session_id, caller_of(principal))
    row = found.session
    return AiSessionDetailOut(
        **_session_fields(row),
        case_ref=found.case_ref,
        plan=row.plan,
        plan_decided_by=row.plan_decided_by,
        plan_decided_at=row.plan_decided_at,
        report=row.report,
        runs=[_run(run) for run in found.runs],
        tool_calls=[_call(call) for call in found.tool_calls],
    )


def _credentials(intel: IntelDep) -> list[AiCredentialOut]:
    return [
        AiCredentialOut(name=name, description=text, configured=intel.secrets.get(name) is not None)
        for name, text in CREDENTIALS.items()
    ]


# --------------------------------------------------------------------------- status
@router.get(
    "/status",
    response_model=AiStatusOut,
    summary="Model providers, limits and tools",
    description=(
        "Which model providers can be used, whether local-only mode is on, and the tools "
        "the agents may call with the permission each needs."
    ),
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403),
)
async def ai_status(principal: CanRead, intel: IntelDep) -> AiStatusOut:
    data = service.status(intel.settings, intel.secrets)
    return AiStatusOut(**data, credentials=_credentials(intel))


@router.put(
    "/credentials/{name}",
    response_model=AiCredentialOut,
    summary="Store a model credential",
    description=(
        "Stores the key in the protected secret store (Windows DPAPI on Windows). The value "
        "is never returned, logged or audited. Storing the cloud key does not turn off "
        "local-only mode and does not give any case consent."
    ),
    openapi_extra=permission_doc(Permission.SYSTEM_MANAGE),
    responses=_errors(401, 403, 404, 422),
)
async def set_credential(
    name: str,
    body: AiCredentialIn,
    principal: CanManageSystem,
    intel: IntelDep,
    session: SessionDep,
    info: RequestInfoDep,
) -> AiCredentialOut:
    if name not in CREDENTIALS:
        raise NotFound("There is no model credential with this name.")
    value = body.value.strip()
    if not value or any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise ValidationFailed(
            "A key cannot be empty or contain spaces or control characters.",
            details=[{"field": "value", "message": "Spaces or control characters."}],
        )
    intel.secrets.set(name, value)
    record(
        session,
        action="ai.credential.set",
        actor=principal.actor,
        target_type="ai_credential",
        target_id=name,
        request=info,
        details={"credential": name},
    )
    await session.commit()
    return AiCredentialOut(name=name, description=CREDENTIALS[name], configured=True)


@router.delete(
    "/credentials/{name}",
    response_model=AiCredentialOut,
    summary="Remove a model credential",
    openapi_extra=permission_doc(Permission.SYSTEM_MANAGE),
    responses=_errors(401, 403, 404),
)
async def delete_credential(
    name: str,
    principal: CanManageSystem,
    intel: IntelDep,
    session: SessionDep,
    info: RequestInfoDep,
) -> AiCredentialOut:
    if name not in CREDENTIALS:
        raise NotFound("There is no model credential with this name.")
    intel.secrets.delete(name)
    record(
        session,
        action="ai.credential.deleted",
        actor=principal.actor,
        target_type="ai_credential",
        target_id=name,
        request=info,
        details={"credential": name},
    )
    await session.commit()
    return AiCredentialOut(name=name, description=CREDENTIALS[name], configured=False)


# --------------------------------------------------------------------------- consent
@router.get(
    "/cases/{case_id}/consent",
    response_model=AiConsentsOut,
    summary="A case's consent to the cloud model",
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403, 404),
)
async def get_consent(case_id: str, principal: CanRead, session: SessionDep) -> AiConsentsOut:
    rows = await service.consents(session, case_id, caller_of(principal))
    return AiConsentsOut(items=[_consent(row) for row in rows], data_note=claude.DATA_NOTE)


@router.put(
    "/cases/{case_id}/consent",
    response_model=AiConsentOut,
    status_code=201,
    summary="Consent to sending a case's data to the cloud model",
    description=(
        "Only the case's owner can consent. Sessions of the case may then send the case's "
        "evidence, as the agents' tools return it, to the cloud model, as described in the "
        "data note. Local-only mode must also be off and a key stored."
    ),
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403, 404, 409, 422),
)
async def grant_consent(
    case_id: str,
    body: AiConsentIn,
    principal: CanRead,
    session: SessionDep,
    info: RequestInfoDep,
) -> AiConsentOut:
    row = await service.grant_consent(
        session,
        case_id,
        caller_of(principal),
        provider=body.provider,
        acknowledged=body.acknowledged,
        request=info,
    )
    return _consent(row)


@router.delete(
    "/cases/{case_id}/consent",
    status_code=204,
    summary="Withdraw a case's consent to the cloud model",
    description=(
        "Queued and waiting cloud sessions of the case are cancelled; running ones stop "
        "before their next model call."
    ),
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403, 404),
)
async def revoke_consent(
    case_id: str,
    principal: CanRead,
    session: SessionDep,
    info: RequestInfoDep,
    provider: Literal["anthropic"] = "anthropic",
) -> Response:
    await service.revoke_consent(
        session, case_id, caller_of(principal), provider=provider, request=info
    )
    return Response(status_code=204)


# --------------------------------------------------------------------------- sessions
@router.post(
    "/sessions",
    response_model=AiSessionOut,
    status_code=201,
    summary="Start an AI investigation session",
    description=(
        "Queues a session for the worker. The lead agent reads the case and proposes a "
        "plan, which waits for approval before anything runs."
    ),
    openapi_extra=permission_doc(Permission.AI_USE),
    responses=_errors(401, 403, 404, 409, 422),
)
async def start_session(
    body: AiSessionIn,
    principal: CanUse,
    intel: IntelDep,
    session: SessionDep,
    info: RequestInfoDep,
) -> AiSessionOut:
    row = await service.start(
        session,
        intel.settings,
        intel.secrets,
        body.investigation_id,
        caller_of(principal),
        objective=body.objective,
        provider=body.provider,
        request=info,
    )
    return AiSessionOut(**_session_fields(row))


@router.get(
    "/sessions",
    response_model=AiSessionListOut,
    summary="AI sessions",
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403, 404),
)
async def list_sessions(
    principal: CanRead,
    session: SessionDep,
    investigation_id: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> AiSessionListOut:
    rows = await service.list_sessions(
        session, caller_of(principal), case_id=investigation_id, limit=limit
    )
    return AiSessionListOut(items=[AiSessionOut(**_session_fields(row)) for row in rows])


@router.get(
    "/sessions/{session_id}",
    response_model=AiSessionDetailOut,
    summary="An AI session: plan, steps, tool calls and report",
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403, 404),
)
async def get_session(
    session_id: uuid.UUID, principal: CanRead, session: SessionDep
) -> AiSessionDetailOut:
    return await _detail(session, session_id, principal)


@router.get(
    "/sessions/{session_id}/transcript",
    response_model=AiTranscriptOut,
    summary="What the agents and the model said",
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403, 404),
)
async def transcript(
    session_id: uuid.UUID, principal: CanRead, session: SessionDep
) -> AiTranscriptOut:
    await service.detail(session, session_id, caller_of(principal))
    rows = (
        await session.execute(
            select(AiMessage)
            .where(AiMessage.session_id == session_id)
            .order_by(AiMessage.created_at, AiMessage.seq)
        )
    ).scalars()
    items: list[AiTranscriptMessageOut] = []
    for row in rows:
        blocks: list[AiTranscriptBlockOut] = []
        for block in row.content.get("blocks") or []:
            kind = block.get("type")
            if kind == "text":
                blocks.append(AiTranscriptBlockOut(type="text", text=mask(block.get("text", ""))))
            elif kind == "tool_use":
                blocks.append(
                    AiTranscriptBlockOut(
                        type="tool_use",
                        tool=block.get("name"),
                        input=mask(block.get("input") or {}),
                        tool_use_id=block.get("id"),
                    )
                )
            elif kind == "tool_result":
                blocks.append(
                    AiTranscriptBlockOut(
                        type="tool_result",
                        text=mask(str(block.get("content", "")))[:4000],
                        tool_use_id=block.get("tool_use_id"),
                        is_error=bool(block.get("is_error")),
                    )
                )
        items.append(
            AiTranscriptMessageOut(
                agent_run_id=row.agent_run_id,
                seq=row.seq,
                role=row.role,
                blocks=blocks,
                created_at=row.created_at,
            )
        )
    return AiTranscriptOut(
        items=items,
        note=(
            "The model's text is its own account, not evidence. Only findings marked supported "
            "are checked against evidence."
        ),
    )


@router.post(
    "/sessions/{session_id}/plan",
    response_model=AiSessionDetailOut,
    summary="Approve or reject the plan",
    openapi_extra=permission_doc(Permission.AI_USE),
    responses=_errors(401, 403, 404, 409, 422),
)
async def decide_plan(
    session_id: uuid.UUID,
    body: AiPlanDecisionIn,
    principal: CanUse,
    session: SessionDep,
    info: RequestInfoDep,
) -> AiSessionDetailOut:
    await service.decide_plan(
        session,
        session_id,
        caller_of(principal),
        approve=body.approve,
        steps=body.steps,
        note=body.note,
        request=info,
    )
    return await _detail(session, session_id, principal)


@router.post(
    "/sessions/{session_id}/tool-calls/{call_id}",
    response_model=AiToolCallOut,
    summary="Approve or deny a proposed tool call",
    description=(
        "The approver needs the tool's own permission too: approving a collection needs "
        "collection:run."
    ),
    openapi_extra=permission_doc(Permission.AI_USE),
    responses=_errors(401, 403, 404, 409),
)
async def decide_tool_call(
    session_id: uuid.UUID,
    call_id: uuid.UUID,
    body: AiToolDecisionIn,
    principal: CanUse,
    session: SessionDep,
    info: RequestInfoDep,
) -> AiToolCallOut:
    call = await service.decide_tool_call(
        session,
        session_id,
        call_id,
        caller_of(principal),
        approve=body.approve,
        note=body.note,
        request=info,
    )
    return _call(call)


@router.post(
    "/sessions/{session_id}/cancel",
    response_model=AiSessionOut,
    summary="Cancel a session",
    openapi_extra=permission_doc(Permission.AI_USE),
    responses=_errors(401, 403, 404, 409),
)
async def cancel_session(
    session_id: uuid.UUID, principal: CanUse, session: SessionDep, info: RequestInfoDep
) -> AiSessionOut:
    row = await service.cancel(session, session_id, caller_of(principal), request=info)
    return AiSessionOut(**_session_fields(row))


@router.post(
    "/sessions/{session_id}/findings/{index}/promote",
    response_model=AiPromotedOut,
    status_code=201,
    summary="Make a supported finding a candidate finding of the case",
    description=(
        "Attaches the evidence the finding cites to the case and creates a candidate "
        "finding for an analyst to review. Unsupported claims and findings of simulated "
        "sessions cannot be promoted."
    ),
    openapi_extra=permission_doc(Permission.AI_USE),
    responses=_errors(401, 403, 404, 409),
)
async def promote_finding(
    session_id: uuid.UUID,
    index: int,
    principal: CanUse,
    session: SessionDep,
    info: RequestInfoDep,
) -> AiPromotedOut:
    finding_id = await service.promote(
        session, session_id, index, caller_of(principal), request=info
    )
    return AiPromotedOut(finding_id=finding_id)
