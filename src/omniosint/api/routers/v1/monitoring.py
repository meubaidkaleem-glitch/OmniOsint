"""Monitoring and alerts (Phase 11).

Watches and alerts belong to a case: reading them needs the right to read
the case. Creating, changing, running and deleting a watch needs
``collection:run`` and the right to change the case, because each run is a
collection in the case on the user's behalf. Acknowledging and suppressing
alerts needs the right to change the case. Notification channels are set up
by an administrator.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response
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
from omniosint.audit.service import record
from omniosint.auth.permissions import Permission
from omniosint.auth.service import Principal
from omniosint.cases.access import visibility_for
from omniosint.core.errors import NotFound, ValidationFailed
from omniosint.database.models import Alert, Evidence, Watch, WatchRun
from omniosint.history import service as history
from omniosint.indicators.types import IndicatorType
from omniosint.monitoring import notify, service

router = APIRouter(prefix="/monitoring", tags=["monitoring"])

CanRead = Annotated[Principal, Depends(require(Permission.CASES_READ))]
CanRun = Annotated[Principal, Depends(require(Permission.COLLECTION_RUN))]
CanManageSystem = Annotated[Principal, Depends(require(Permission.SYSTEM_MANAGE))]
Kind = Literal["indicator", "lookalikes", "feed"]
Severity = Literal["low", "medium", "high"]
Channel = Literal["webhook", "email"]
AlertStatus = Literal["open", "acknowledged", "suppressed"]

CHANGE_NOTE = (
    "An alert means a source reported something different from its previous observation. "
    "It does not show when the change happened, who made it, or why: only that it happened "
    "between the two collections."
)


def _errors(*codes: int) -> dict[int | str, dict[str, Any]]:
    return {code: ERROR_RESPONSES[code] for code in codes}


# --------------------------------------------------------------------------- schemas
class WatchIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    investigation_id: uuid.UUID
    name: str = Field(min_length=1, max_length=200)
    kind: Kind = "indicator"
    input: str = Field(
        min_length=1,
        max_length=4000,
        description="The indicator; a domain for lookalikes, a feed address for feeds.",
    )
    type: IndicatorType | None = Field(default=None, description="When the input is ambiguous.")
    providers: list[str] | None = Field(
        default=None,
        max_length=40,
        description="Providers to ask (indicator watches). Default: the free ones the plan picks.",
    )
    keywords: list[str] = Field(
        default_factory=list,
        max_length=service.MAX_KEYWORDS,
        description="Feed watches: alert only on new items that mention one of these.",
    )
    interval_minutes: int = Field(default=1440, ge=1, le=60 * 24 * 90)
    notify: list[Channel] = Field(default_factory=list)
    notify_min_severity: Severity = "medium"
    enabled: bool = True


class WatchPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    providers: list[str] | None = Field(default=None, max_length=40)
    clear_providers: bool = Field(default=False, description="Let the plan choose again.")
    keywords: list[str] | None = Field(default=None, max_length=service.MAX_KEYWORDS)
    interval_minutes: int | None = Field(default=None, ge=1, le=60 * 24 * 90)
    notify: list[Channel] | None = None
    notify_min_severity: Severity | None = None
    enabled: bool | None = None


class WatchOut(BaseModel):
    id: uuid.UUID
    investigation_id: uuid.UUID
    name: str
    kind: Kind
    input_text: str
    indicator_type: str
    indicator_value: str
    providers: list[str] | None
    keywords: list[str]
    interval_minutes: int
    notify: list[str]
    notify_min_severity: Severity
    enabled: bool
    paused_reason: str | None = Field(description="Why the scheduler stopped the watch.")
    next_run_at: datetime | None
    last_run_at: datetime | None
    runs: int
    created_by: uuid.UUID | None = Field(description="The user the watch runs on behalf of.")
    created_at: datetime
    updated_at: datetime


class WatchList(BaseModel):
    items: list[WatchOut]
    next_cursor: str | None


class WatchRunOut(BaseModel):
    id: uuid.UUID
    request_id: uuid.UUID | None
    status: Literal["collecting", "evaluated", "skipped", "failed"]
    message: str | None
    series: int
    changes: int
    alerts: int
    started_at: datetime
    evaluated_at: datetime | None


class WatchRunList(BaseModel):
    items: list[WatchRunOut]
    next_cursor: str | None


class AlertNotificationOut(BaseModel):
    channel: str
    status: str
    at: str | None = None
    detail: str | None = None


class AlertOut(BaseModel):
    id: uuid.UUID
    watch_id: uuid.UUID
    investigation_id: uuid.UUID
    entity_id: uuid.UUID | None
    provider: str
    kind: str
    severity: Severity
    title: str
    explanation: str
    earlier_evidence_id: uuid.UUID | None
    later_evidence_id: uuid.UUID | None
    earlier_collected_at: datetime | None
    later_collected_at: datetime
    is_simulated: bool
    status: AlertStatus
    status_by: uuid.UUID | None
    status_at: datetime | None
    status_note: str | None
    suppressed_until: datetime | None
    notifications: list[AlertNotificationOut]
    created_at: datetime


class AlertList(BaseModel):
    items: list[AlertOut]
    next_cursor: str | None


class AlertSideOut(BaseModel):
    evidence_id: uuid.UUID | None
    provider: str | None = None
    source_id: str | None = None
    kind: str | None = None
    collected_at: datetime | None
    observed_at: datetime | None = None
    is_simulated: bool | None = None
    available: bool = Field(description="False when the evidence has since been deleted.")


class AlertDetailOut(BaseModel):
    alert: AlertOut
    watch_name: str
    earlier: AlertSideOut
    later: AlertSideOut
    changes: dict[str, Any] = Field(description="The comparison as computed for the alert.")
    note: str


class AlertStatusIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: AlertStatus
    note: str | None = Field(default=None, max_length=2000)
    suppressed_until: datetime | None = Field(
        default=None, description="Required to suppress; at most 365 days ahead."
    )


class AlertSummaryOut(BaseModel):
    open: dict[str, int] = Field(description="Open alerts by severity.")
    total_open: int


class ChannelOut(BaseModel):
    channel: Channel
    configured: bool
    detail: str


class MonitoringCredentialOut(BaseModel):
    name: str
    description: str
    configured: bool


class MonitoringSettingsOut(BaseModel):
    enabled: bool
    min_interval_minutes: int
    max_runs_per_hour: int
    notification_detail: Literal["minimal", "full"]
    channels: list[ChannelOut]
    credentials: list[MonitoringCredentialOut]
    kinds: dict[str, str]
    notes: list[str]


class MonitoringCredentialIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: str = Field(
        min_length=1,
        max_length=4096,
        description="Stored in the protected secret store; never returned.",
    )


class TestNotificationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    channel: Channel


class TestNotificationOut(BaseModel):
    channel: str
    status: str
    detail: str


# --------------------------------------------------------------------------- helpers
def watch_out(watch: Watch) -> WatchOut:
    return WatchOut(
        id=watch.id,
        investigation_id=watch.investigation_id,
        name=watch.name,
        kind=watch.kind,
        input_text=watch.input_text,
        indicator_type=watch.indicator_type,
        indicator_value=watch.indicator_value,
        providers=watch.providers,
        keywords=list((watch.options or {}).get("keywords") or []),
        interval_minutes=watch.interval_minutes,
        notify=list(watch.notify),
        notify_min_severity=watch.notify_min_severity,
        enabled=watch.enabled,
        paused_reason=watch.paused_reason,
        next_run_at=watch.next_run_at,
        last_run_at=watch.last_run_at,
        runs=watch.runs,
        created_by=watch.created_by,
        created_at=watch.created_at,
        updated_at=watch.updated_at,
    )


def alert_out(alert: Alert) -> AlertOut:
    return AlertOut(
        id=alert.id,
        watch_id=alert.watch_id,
        investigation_id=alert.investigation_id,
        entity_id=alert.entity_id,
        provider=alert.provider,
        kind=alert.kind,
        severity=alert.severity,
        title=alert.title,
        explanation=alert.explanation,
        earlier_evidence_id=alert.earlier_evidence_id,
        later_evidence_id=alert.later_evidence_id,
        earlier_collected_at=alert.earlier_collected_at,
        later_collected_at=alert.later_collected_at,
        is_simulated=alert.is_simulated,
        status=alert.status,
        status_by=alert.status_by,
        status_at=alert.status_at,
        status_note=alert.status_note,
        suppressed_until=alert.suppressed_until,
        notifications=[AlertNotificationOut(**item) for item in alert.notifications],
        created_at=alert.created_at,
    )


def _side(evidence: Evidence | None, collected_at: datetime | None) -> AlertSideOut:
    if evidence is None:
        return AlertSideOut(evidence_id=None, collected_at=collected_at, available=False)
    return AlertSideOut(**history.side(evidence), available=True)


def _channels(intel: IntelDep) -> list[ChannelOut]:
    configured = notify.Notifier(intel.settings, intel).configured()
    monitoring = intel.settings.monitoring
    return [
        ChannelOut(
            channel="webhook",
            configured=configured["webhook"],
            detail=(
                "Posts to the configured address."
                if configured["webhook"]
                else "Set monitoring.webhook.url to use it."
            ),
        ),
        ChannelOut(
            channel="email",
            configured=configured["email"],
            detail=(
                f"Sends through {monitoring.email.smtp_host}."
                if configured["email"]
                else "Set monitoring.email.smtp_host, sender and recipients to use it."
            ),
        ),
    ]


def _credentials(intel: IntelDep) -> list[MonitoringCredentialOut]:
    return [
        MonitoringCredentialOut(
            name=name, description=text, configured=intel.secrets.get(name) is not None
        )
        for name, text in notify.CREDENTIALS.items()
    ]


# --------------------------------------------------------------------------- settings
@router.get(
    "/settings",
    response_model=MonitoringSettingsOut,
    summary="Monitoring limits and notification channels",
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403),
)
async def monitoring_settings(principal: CanRead, intel: IntelDep) -> MonitoringSettingsOut:
    monitoring = intel.settings.monitoring
    return MonitoringSettingsOut(
        enabled=monitoring.enabled,
        min_interval_minutes=monitoring.min_interval_minutes,
        max_runs_per_hour=monitoring.max_runs_per_hour,
        notification_detail=monitoring.notification_detail,
        channels=_channels(intel),
        credentials=_credentials(intel),
        kinds=service.KIND_LABELS,
        notes=[
            CHANGE_NOTE,
            "Each run is a collection in the watch's case, made for the user who created the "
            "watch: it counts against provider quotas and waits for rate limits like any other.",
            "Paid lookups that need approval are left out of scheduled runs.",
            "The first run records a baseline; alerts start from the second.",
        ],
    )


@router.put(
    "/credentials/{name}",
    response_model=MonitoringCredentialOut,
    summary="Store a notification credential",
    description="The webhook signing secret or the SMTP password. Never returned or logged.",
    openapi_extra=permission_doc(Permission.SYSTEM_MANAGE),
    responses=_errors(401, 403, 404, 422),
)
async def set_credential(
    name: str,
    body: MonitoringCredentialIn,
    principal: CanManageSystem,
    intel: IntelDep,
    session: SessionDep,
    info: RequestInfoDep,
) -> MonitoringCredentialOut:
    if name not in notify.CREDENTIALS:
        raise NotFound("There is no notification credential with this name.")
    if any(ord(char) < 32 or ord(char) == 127 for char in body.value):
        raise ValidationFailed(
            "The value cannot contain control characters.",
            details=[{"field": "value", "message": "Control characters."}],
        )
    intel.secrets.set(name, body.value)
    record(
        session,
        action="monitoring.credential.set",
        actor=principal.actor,
        target_type="monitoring_credential",
        target_id=name,
        request=info,
        details={"credential": name},
    )
    await session.commit()
    return MonitoringCredentialOut(name=name, description=notify.CREDENTIALS[name], configured=True)


@router.delete(
    "/credentials/{name}",
    response_model=MonitoringCredentialOut,
    summary="Remove a notification credential",
    openapi_extra=permission_doc(Permission.SYSTEM_MANAGE),
    responses=_errors(401, 403, 404),
)
async def delete_credential(
    name: str,
    principal: CanManageSystem,
    intel: IntelDep,
    session: SessionDep,
    info: RequestInfoDep,
) -> MonitoringCredentialOut:
    if name not in notify.CREDENTIALS:
        raise NotFound("There is no notification credential with this name.")
    intel.secrets.delete(name)
    record(
        session,
        action="monitoring.credential.deleted",
        actor=principal.actor,
        target_type="monitoring_credential",
        target_id=name,
        request=info,
        details={"credential": name},
    )
    await session.commit()
    return MonitoringCredentialOut(
        name=name, description=notify.CREDENTIALS[name], configured=False
    )


@router.post(
    "/test-notification",
    response_model=TestNotificationOut,
    summary="Send a test notification",
    description="Sends a notification that names no case, to check a channel's set-up.",
    openapi_extra=permission_doc(Permission.SYSTEM_MANAGE),
    responses=_errors(401, 403, 422),
)
async def test_notification(
    body: TestNotificationIn,
    principal: CanManageSystem,
    intel: IntelDep,
    session: SessionDep,
    info: RequestInfoDep,
) -> TestNotificationOut:
    sample_alert = Alert(
        id=uuid.UUID(int=0),
        investigation_id=uuid.UUID(int=0),
        severity="low",
        title="Test notification from OmniOSINT",
        explanation="A test sent by an administrator. It is not about any case.",
        is_simulated=False,
    )
    sample_watch = Watch(name="Test notification", notify=[body.channel])
    outcome = await notify.Notifier(intel.settings, intel).send_one(
        body.channel, sample_alert, sample_watch
    )
    record(
        session,
        action="monitoring.notification_tested",
        actor=principal.actor,
        target_type="notification_channel",
        target_id=body.channel,
        request=info,
        outcome="success" if outcome["status"] == "sent" else "failure",
        details={"status": outcome["status"]},
    )
    await session.commit()
    return TestNotificationOut(
        channel=body.channel, status=outcome["status"], detail=str(outcome.get("detail") or "")
    )


# --------------------------------------------------------------------------- watches
@router.get(
    "/watches",
    response_model=WatchList,
    summary="Watches",
    description="Watches in the cases the caller can read, newest first.",
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403),
)
async def list_watches(
    principal: CanRead,
    session: SessionDep,
    investigation_id: uuid.UUID | None = None,
    limit: Annotated[int | None, Query(ge=1, le=200)] = None,
    cursor: str | None = None,
) -> WatchList:
    visibility = await visibility_for(session, caller_of(principal))
    page = await service.list_watches(
        session, visibility, investigation_id=investigation_id, limit=limit, cursor=cursor
    )
    return WatchList(items=[watch_out(item) for item in page.items], next_cursor=page.next_cursor)


@router.post(
    "/watches",
    response_model=WatchOut,
    status_code=201,
    summary="Create a watch",
    description=(
        "The watch's first run starts on the scheduler's next pass and records a baseline. "
        "Refused when nothing in the plan could run without approval."
    ),
    openapi_extra=permission_doc(Permission.COLLECTION_RUN),
    responses=_errors(401, 403, 404, 409, 422),
)
async def create_watch(
    body: WatchIn,
    principal: CanRun,
    session: SessionDep,
    intel: IntelDep,
    info: RequestInfoDep,
) -> WatchOut:
    watch = await service.create_watch(
        session,
        intel,
        service.WatchInput(
            investigation_id=body.investigation_id,
            name=body.name,
            kind=body.kind,
            input=body.input,
            type=body.type,
            providers=tuple(body.providers) if body.providers is not None else None,
            keywords=tuple(body.keywords),
            interval_minutes=body.interval_minutes,
            notify=tuple(body.notify),
            notify_min_severity=body.notify_min_severity,
            enabled=body.enabled,
        ),
        caller=caller_of(principal),
        request=info,
    )
    return watch_out(watch)


@router.get(
    "/watches/{watch_id}",
    response_model=WatchOut,
    summary="Get a watch",
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403, 404),
)
async def get_watch(watch_id: uuid.UUID, principal: CanRead, session: SessionDep) -> WatchOut:
    return watch_out(await service.get_watch(session, watch_id, caller_of(principal)))


@router.patch(
    "/watches/{watch_id}",
    response_model=WatchOut,
    summary="Change a watch",
    description="Turning a paused watch back on makes it run on the caller's behalf.",
    openapi_extra=permission_doc(Permission.COLLECTION_RUN),
    responses=_errors(401, 403, 404, 422),
)
async def update_watch(
    watch_id: uuid.UUID,
    body: WatchPatch,
    principal: CanRun,
    session: SessionDep,
    intel: IntelDep,
    info: RequestInfoDep,
) -> WatchOut:
    watch = await service.update_watch(
        session,
        intel,
        watch_id,
        service.WatchChange(
            name=body.name,
            providers=tuple(body.providers) if body.providers is not None else None,
            clear_providers=body.clear_providers,
            keywords=tuple(body.keywords) if body.keywords is not None else None,
            interval_minutes=body.interval_minutes,
            notify=tuple(body.notify) if body.notify is not None else None,
            notify_min_severity=body.notify_min_severity,
            enabled=body.enabled,
        ),
        caller=caller_of(principal),
        request=info,
    )
    return watch_out(watch)


@router.post(
    "/watches/{watch_id}/run",
    response_model=WatchOut,
    status_code=202,
    summary="Run a watch now",
    description="Makes the watch due; the scheduler starts it on its next pass.",
    openapi_extra=permission_doc(Permission.COLLECTION_RUN),
    responses=_errors(401, 403, 404, 409),
)
async def run_watch(
    watch_id: uuid.UUID, principal: CanRun, session: SessionDep, info: RequestInfoDep
) -> WatchOut:
    watch = await service.run_now(session, watch_id, caller=caller_of(principal), request=info)
    return watch_out(watch)


@router.delete(
    "/watches/{watch_id}",
    status_code=204,
    summary="Delete a watch",
    description="Deletes the watch with its runs and alerts. The evidence collected stays.",
    openapi_extra=permission_doc(Permission.COLLECTION_RUN),
    responses=_errors(401, 403, 404),
)
async def delete_watch(
    watch_id: uuid.UUID, principal: CanRun, session: SessionDep, info: RequestInfoDep
) -> Response:
    await service.delete_watch(session, watch_id, caller=caller_of(principal), request=info)
    return Response(status_code=204)


@router.get(
    "/watches/{watch_id}/runs",
    response_model=WatchRunList,
    summary="A watch's runs",
    description="Newest first, with why a run was skipped or failed.",
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403, 404),
)
async def list_runs(
    watch_id: uuid.UUID,
    principal: CanRead,
    session: SessionDep,
    limit: Annotated[int | None, Query(ge=1, le=200)] = None,
    cursor: str | None = None,
) -> WatchRunList:
    watch = await service.get_watch(session, watch_id, caller_of(principal))
    page = await service.list_runs(session, watch, limit=limit, cursor=cursor)
    return WatchRunList(items=[_run_out(item) for item in page.items], next_cursor=page.next_cursor)


def _run_out(run: WatchRun) -> WatchRunOut:
    return WatchRunOut(
        id=run.id,
        request_id=run.request_id,
        status=run.status,
        message=run.message,
        series=len(run.observations or {}),
        changes=run.changes,
        alerts=run.alerts,
        started_at=run.started_at,
        evaluated_at=run.evaluated_at,
    )


# --------------------------------------------------------------------------- alerts
@router.get(
    "/alerts",
    response_model=AlertList,
    summary="Alerts",
    description="Alerts in the cases the caller can read, newest first.",
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403),
)
async def list_alerts(
    principal: CanRead,
    session: SessionDep,
    investigation_id: uuid.UUID | None = None,
    watch_id: uuid.UUID | None = None,
    status: Annotated[list[AlertStatus] | None, Query()] = None,
    severity: Annotated[list[Severity] | None, Query()] = None,
    limit: Annotated[int | None, Query(ge=1, le=200)] = None,
    cursor: str | None = None,
) -> AlertList:
    visibility = await visibility_for(session, caller_of(principal))
    page = await service.list_alerts(
        session,
        visibility,
        service.AlertFilter(
            investigation_id=investigation_id,
            watch_id=watch_id,
            status=tuple(status or ()),
            severity=tuple(severity or ()),
        ),
        limit=limit,
        cursor=cursor,
    )
    return AlertList(items=[alert_out(item) for item in page.items], next_cursor=page.next_cursor)


@router.get(
    "/alerts/summary",
    response_model=AlertSummaryOut,
    summary="Open alerts by severity",
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403),
)
async def alert_summary(principal: CanRead, session: SessionDep) -> AlertSummaryOut:
    visibility = await visibility_for(session, caller_of(principal))
    counts = await service.alert_counts(session, visibility)
    return AlertSummaryOut(open=counts, total_open=sum(counts.values()))


@router.get(
    "/alerts/{alert_id}",
    response_model=AlertDetailOut,
    summary="Get an alert",
    description="The alert with the two observations it compares, each with its source and time.",
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403, 404),
)
async def get_alert(alert_id: uuid.UUID, principal: CanRead, session: SessionDep) -> AlertDetailOut:
    alert = await service.get_alert(session, alert_id, caller_of(principal))
    ids = [item for item in (alert.earlier_evidence_id, alert.later_evidence_id) if item]
    rows = {
        row.id: row
        for row in (await session.execute(select(Evidence).where(Evidence.id.in_(ids)))).scalars()
    }
    watch = await session.get(Watch, alert.watch_id)
    return AlertDetailOut(
        alert=alert_out(alert),
        watch_name=watch.name if watch else "",
        earlier=_side(
            rows.get(alert.earlier_evidence_id) if alert.earlier_evidence_id else None,
            alert.earlier_collected_at,
        ),
        later=_side(
            rows.get(alert.later_evidence_id) if alert.later_evidence_id else None,
            alert.later_collected_at,
        ),
        changes=alert.changes,
        note=CHANGE_NOTE,
    )


@router.post(
    "/alerts/{alert_id}/status",
    response_model=AlertOut,
    summary="Acknowledge, suppress or reopen an alert",
    description=(
        "Suppressing an alert also suppresses new alerts of the same watch and series until "
        "the given time: they are still recorded, but not notified."
    ),
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_errors(401, 403, 404, 422),
)
async def set_alert_status(
    alert_id: uuid.UUID,
    body: AlertStatusIn,
    principal: CanRead,
    session: SessionDep,
    info: RequestInfoDep,
) -> AlertOut:
    alert = await service.set_alert_status(
        session,
        alert_id,
        body.status,
        caller=caller_of(principal),
        note=body.note,
        suppressed_until=body.suppressed_until,
        request=info,
    )
    return alert_out(alert)
