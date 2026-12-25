"""Watches and alerts (Phase 11): creating and changing watches, and acting on
alerts. Running watches is the scheduler's job (:mod:`.scheduler`).

A watch belongs to a case. Seeing its watches and alerts needs the right to
read the case; creating, changing and deleting watches needs
``collection:run`` and the right to change the case, because every run is a
collection made in the case on the creator's behalf. Acknowledging and
suppressing alerts needs the right to change the case.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.audit.service import RequestInfo, record
from omniosint.auth.permissions import Permission
from omniosint.cases.access import Caller, Visibility
from omniosint.cases.service import COLLECTABLE, STATUS_LABELS, open_case
from omniosint.collection import service as collection
from omniosint.collection.inputs import resolve
from omniosint.collection.planner import PlanOptions
from omniosint.collection.runtime import IntelRuntime
from omniosint.core.errors import Conflict, NotFound, PermissionDenied, ValidationFailed
from omniosint.core.pagination import Page, clamp_limit, decode_cursor, encode_cursor
from omniosint.core.timeutil import utcnow
from omniosint.database.models import Alert, Watch, WatchRun
from omniosint.database.models.monitoring import ALERT_SEVERITIES, WATCH_KINDS
from omniosint.indicators.types import IndicatorType

LOOKALIKES_PROVIDER = "lookalikes"
FEED_PROVIDER = "rss"
CHANNELS = ("webhook", "email")
MAX_KEYWORDS = 20
MAX_SUPPRESS_DAYS = 365

KIND_LABELS = {
    "indicator": "Indicator",
    "lookalikes": "Lookalike domains",
    "feed": "RSS or Atom feed",
}


def _field(name: str, message: str) -> ValidationFailed:
    return ValidationFailed(message, details=[{"field": name, "message": message}])


@dataclass(frozen=True, slots=True)
class WatchInput:
    investigation_id: uuid.UUID
    name: str
    kind: str
    input: str
    type: IndicatorType | None = None
    providers: tuple[str, ...] | None = None
    keywords: tuple[str, ...] = ()
    interval_minutes: int = 1440
    notify: tuple[str, ...] = ()
    notify_min_severity: str = "medium"
    enabled: bool = True


@dataclass(frozen=True, slots=True)
class WatchChange:
    name: str | None = None
    providers: tuple[str, ...] | None = None
    clear_providers: bool = False
    keywords: tuple[str, ...] | None = None
    interval_minutes: int | None = None
    notify: tuple[str, ...] | None = None
    notify_min_severity: str | None = None
    enabled: bool | None = None
    extra: dict[str, Any] = field(default_factory=dict)


def _check_common(
    runtime: IntelRuntime,
    *,
    name: str | None,
    interval: int | None,
    notify: tuple[str, ...] | None,
    severity: str | None,
    keywords: tuple[str, ...] | None,
) -> None:
    if name is not None and not name.strip():
        raise _field("name", "Give the watch a name.")
    if interval is not None:
        minimum = runtime.settings.monitoring.min_interval_minutes
        if interval < minimum:
            raise _field(
                "interval_minutes",
                f"Watches run at most every {minimum} minutes (monitoring.min_interval_minutes).",
            )
        if interval > 60 * 24 * 90:
            raise _field("interval_minutes", "Watches run at least every 90 days.")
    if notify is not None:
        unknown = sorted(set(notify) - set(CHANNELS))
        if unknown:
            raise _field("notify", f"Unknown channel: {', '.join(unknown)}.")
    if severity is not None and severity not in ALERT_SEVERITIES:
        raise _field("notify_min_severity", "Choose low, medium or high.")
    if keywords is not None:
        if len(keywords) > MAX_KEYWORDS:
            raise _field("keywords", f"At most {MAX_KEYWORDS} keywords.")
        if any(not word.strip() or len(word) > 100 for word in keywords):
            raise _field("keywords", "Keywords are 1 to 100 characters.")


def _clean_keywords(keywords: tuple[str, ...]) -> list[str]:
    seen: list[str] = []
    for word in keywords:
        cleaned = " ".join(word.split())
        if cleaned and cleaned.lower() not in (item.lower() for item in seen):
            seen.append(cleaned)
    return seen


def _providers_for(kind: str, providers: tuple[str, ...] | None) -> tuple[str, ...] | None:
    if kind == "lookalikes":
        return (LOOKALIKES_PROVIDER,)
    if kind == "feed":
        return (FEED_PROVIDER,)
    return providers


def plan_options(watch: Watch) -> PlanOptions:
    providers = watch.providers
    return PlanOptions(
        mode="passive",
        strategy="free_first",
        providers=tuple(providers) if providers is not None else None,
        investigation_id=watch.investigation_id,
        # A run asks the source again rather than reuse an answer collected
        # earlier for something else; quotas and rate limits still apply.
        force_refresh=True,
        skip_approval_steps=True,
    )


async def _check_plan(session: AsyncSession, runtime: IntelRuntime, watch: Watch) -> None:
    """Refuse a watch none of whose steps could run without approval."""
    indicator, _ = resolve(
        watch.input_text,
        IndicatorType(watch.indicator_type),
        default_region=runtime.settings.collection.default_phone_region,
    )
    plan = await collection.preview(session, runtime, indicator, plan_options(watch))
    runnable = [step for step in plan.selected if step.status != "needs_approval"]
    if not runnable:
        messages = [step.message for step in plan.steps if step.message] or list(plan.warnings)
        raise ValidationFailed(
            "Nothing in the plan could run unattended for this watch: paid lookups that wait "
            "for approval are left out of scheduled runs.",
            details=[{"field": "providers", "message": message} for message in messages[:10]],
        )


async def create_watch(
    session: AsyncSession,
    runtime: IntelRuntime,
    data: WatchInput,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> Watch:
    if not caller.has(Permission.COLLECTION_RUN.value):
        raise PermissionDenied("Creating a watch needs the collection:run permission.")
    if data.kind not in WATCH_KINDS:
        raise _field("kind", "Choose indicator, lookalikes or feed.")
    _check_common(
        runtime,
        name=data.name,
        interval=data.interval_minutes,
        notify=data.notify,
        severity=data.notify_min_severity,
        keywords=data.keywords,
    )
    case = (await open_case(session, data.investigation_id, caller, "edit")).case
    if case.status not in COLLECTABLE:
        raise Conflict(
            f"The investigation is {STATUS_LABELS[case.status].lower()}; watches can be "
            "added while it is draft, planned or running."
        )
    wanted = data.type
    if data.kind == "lookalikes":
        wanted = IndicatorType.DOMAIN
    elif data.kind == "feed":
        wanted = IndicatorType.URL
    indicator, result = resolve(
        data.input, wanted, default_region=runtime.settings.collection.default_phone_region
    )
    if data.kind == "indicator" and data.keywords:
        raise _field("keywords", "Keywords apply to feed watches.")
    watch = Watch(
        investigation_id=case.id,
        name=" ".join(data.name.split())[:200],
        kind=data.kind,
        input_text=result.input[:4000],
        indicator_type=indicator.type.value,
        indicator_value=indicator.value,
        providers=list(_providers_for(data.kind, data.providers) or []) or None,
        options={"keywords": _clean_keywords(data.keywords)} if data.kind == "feed" else {},
        interval_minutes=data.interval_minutes,
        notify=list(dict.fromkeys(data.notify)),
        notify_min_severity=data.notify_min_severity,
        enabled=data.enabled,
        next_run_at=utcnow() if data.enabled else None,
        created_by=caller.user_id,
    )
    await _check_plan(session, runtime, watch)
    session.add(watch)
    await session.flush()
    record(
        session,
        action="monitoring.watch_created",
        actor=caller.actor,
        target_type="watch",
        target_id=watch.id,
        request=request,
        details={
            "name": watch.name,
            "kind": watch.kind,
            "indicator_type": watch.indicator_type,
            "indicator": watch.indicator_value,
            "providers": watch.providers,
            "interval_minutes": watch.interval_minutes,
            "notify": watch.notify,
        },
        investigation_id=case.id,
    )
    await session.commit()
    return watch


async def _watch_for(
    session: AsyncSession, watch_id: uuid.UUID, caller: Caller, need: str
) -> Watch:
    watch = await session.get(Watch, watch_id)
    if watch is None:
        raise NotFound("The watch was not found.")
    try:
        await open_case(session, watch.investigation_id, caller, need)
    except NotFound:
        raise NotFound("The watch was not found.") from None
    return watch


async def get_watch(session: AsyncSession, watch_id: uuid.UUID, caller: Caller) -> Watch:
    return await _watch_for(session, watch_id, caller, "read")


async def update_watch(
    session: AsyncSession,
    runtime: IntelRuntime,
    watch_id: uuid.UUID,
    change: WatchChange,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> Watch:
    if not caller.has(Permission.COLLECTION_RUN.value):
        raise PermissionDenied("Changing a watch needs the collection:run permission.")
    watch = await _watch_for(session, watch_id, caller, "edit")
    _check_common(
        runtime,
        name=change.name,
        interval=change.interval_minutes,
        notify=change.notify,
        severity=change.notify_min_severity,
        keywords=change.keywords,
    )
    changed: dict[str, Any] = {}
    if change.name is not None:
        watch.name = " ".join(change.name.split())[:200]
        changed["name"] = watch.name
    if watch.kind == "indicator" and (change.providers is not None or change.clear_providers):
        watch.providers = None if change.clear_providers else list(change.providers or ())
        changed["providers"] = watch.providers
    if change.keywords is not None:
        if watch.kind != "feed":
            raise _field("keywords", "Keywords apply to feed watches.")
        watch.options = {**watch.options, "keywords": _clean_keywords(change.keywords)}
        changed["keywords"] = watch.options["keywords"]
    if change.interval_minutes is not None:
        watch.interval_minutes = change.interval_minutes
        changed["interval_minutes"] = change.interval_minutes
        if watch.enabled and watch.last_run_at is not None:
            watch.next_run_at = watch.last_run_at + timedelta(minutes=change.interval_minutes)
    if change.notify is not None:
        watch.notify = list(dict.fromkeys(change.notify))
        changed["notify"] = watch.notify
    if change.notify_min_severity is not None:
        watch.notify_min_severity = change.notify_min_severity
        changed["notify_min_severity"] = change.notify_min_severity
    if change.enabled is not None and change.enabled != watch.enabled:
        watch.enabled = change.enabled
        changed["enabled"] = change.enabled
        if change.enabled:
            watch.paused_reason = None
            watch.next_run_at = utcnow()
            # Whoever turns it back on now runs it on their behalf.
            watch.created_by = caller.user_id
        else:
            watch.next_run_at = None
    if "providers" in changed:
        await _check_plan(session, runtime, watch)
    if changed:
        record(
            session,
            action="monitoring.watch_changed",
            actor=caller.actor,
            target_type="watch",
            target_id=watch.id,
            request=request,
            details=changed,
            investigation_id=watch.investigation_id,
        )
    await session.commit()
    return watch


async def run_now(
    session: AsyncSession,
    watch_id: uuid.UUID,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> Watch:
    """Make the watch due now; the scheduler starts it on its next pass."""
    if not caller.has(Permission.COLLECTION_RUN.value):
        raise PermissionDenied("Running a watch needs the collection:run permission.")
    watch = await _watch_for(session, watch_id, caller, "edit")
    if not watch.enabled:
        raise Conflict("The watch is paused; turn it on first.")
    watch.next_run_at = utcnow()
    record(
        session,
        action="monitoring.watch_run_requested",
        actor=caller.actor,
        target_type="watch",
        target_id=watch.id,
        request=request,
        investigation_id=watch.investigation_id,
    )
    await session.commit()
    return watch


async def delete_watch(
    session: AsyncSession,
    watch_id: uuid.UUID,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> None:
    watch = await _watch_for(session, watch_id, caller, "edit")
    record(
        session,
        action="monitoring.watch_deleted",
        actor=caller.actor,
        target_type="watch",
        target_id=watch.id,
        request=request,
        details={"name": watch.name, "runs": watch.runs},
        investigation_id=watch.investigation_id,
    )
    await session.delete(watch)
    await session.commit()


def _visible[*T](query: Select[*T], column: Any, visibility: Visibility) -> Select[*T]:
    if visibility.all_cases:
        return query
    if not visibility.case_ids:
        return query.where(column.is_(None) & column.is_not(None))
    return query.where(column.in_(visibility.case_ids))


def _page(rows: list[Any], size: int) -> Page[Any]:
    next_cursor = encode_cursor([str(rows[size - 1].id)]) if len(rows) > size else None
    return Page(items=rows[:size], next_cursor=next_cursor)


def _after(query: Select[Any], column: Any, cursor: str | None) -> Select[Any]:
    if not cursor:
        return query
    (position,) = decode_cursor(cursor, parts=1)
    try:
        return query.where(column < uuid.UUID(str(position)))
    except ValueError as error:
        raise ValidationFailed("The cursor is not valid.") from error


async def list_watches(
    session: AsyncSession,
    visibility: Visibility,
    *,
    investigation_id: uuid.UUID | None = None,
    limit: int | None = None,
    cursor: str | None = None,
) -> Page[Watch]:
    size = clamp_limit(limit)
    query = _visible(select(Watch), Watch.investigation_id, visibility)
    if investigation_id is not None:
        query = query.where(Watch.investigation_id == investigation_id)
    query = _after(query, Watch.id, cursor).order_by(Watch.id.desc()).limit(size + 1)
    return _page(list((await session.execute(query)).scalars()), size)


async def list_runs(
    session: AsyncSession, watch: Watch, *, limit: int | None = None, cursor: str | None = None
) -> Page[WatchRun]:
    size = clamp_limit(limit)
    query = _after(select(WatchRun).where(WatchRun.watch_id == watch.id), WatchRun.id, cursor)
    rows = list(
        (await session.execute(query.order_by(WatchRun.id.desc()).limit(size + 1))).scalars()
    )
    return _page(rows, size)


@dataclass(frozen=True, slots=True)
class AlertFilter:
    investigation_id: uuid.UUID | None = None
    watch_id: uuid.UUID | None = None
    status: tuple[str, ...] = ()
    severity: tuple[str, ...] = ()


async def list_alerts(
    session: AsyncSession,
    visibility: Visibility,
    where: AlertFilter,
    *,
    limit: int | None = None,
    cursor: str | None = None,
) -> Page[Alert]:
    size = clamp_limit(limit)
    query = _visible(select(Alert), Alert.investigation_id, visibility)
    if where.investigation_id is not None:
        query = query.where(Alert.investigation_id == where.investigation_id)
    if where.watch_id is not None:
        query = query.where(Alert.watch_id == where.watch_id)
    if where.status:
        query = query.where(Alert.status.in_(where.status))
    if where.severity:
        query = query.where(Alert.severity.in_(where.severity))
    query = _after(query, Alert.id, cursor).order_by(Alert.id.desc()).limit(size + 1)
    return _page(list((await session.execute(query)).scalars()), size)


async def alert_counts(session: AsyncSession, visibility: Visibility) -> dict[str, int]:
    """Open alerts by severity in the cases the caller can read."""
    query = _visible(
        select(Alert.severity, func.count()).where(Alert.status == "open"),
        Alert.investigation_id,
        visibility,
    ).group_by(Alert.severity)
    counts = dict.fromkeys(ALERT_SEVERITIES, 0)
    for severity, count in (await session.execute(query)).all():
        counts[severity] = int(count)
    return counts


async def dashboard_counts(
    session: AsyncSession, visibility: Visibility, since: datetime
) -> tuple[int, int]:
    """Enabled watches, and alerts raised since ``since``, in readable cases."""
    watches = (
        await session.execute(
            _visible(
                select(func.count()).select_from(Watch).where(Watch.enabled.is_(True)),
                Watch.investigation_id,
                visibility,
            )
        )
    ).scalar_one()
    alerts = (
        await session.execute(
            _visible(
                select(func.count()).select_from(Alert).where(Alert.created_at >= since),
                Alert.investigation_id,
                visibility,
            )
        )
    ).scalar_one()
    return int(watches), int(alerts)


async def _alert_for(
    session: AsyncSession, alert_id: uuid.UUID, caller: Caller, need: str
) -> Alert:
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise NotFound("The alert was not found.")
    try:
        await open_case(session, alert.investigation_id, caller, need)
    except NotFound:
        raise NotFound("The alert was not found.") from None
    return alert


async def get_alert(session: AsyncSession, alert_id: uuid.UUID, caller: Caller) -> Alert:
    return await _alert_for(session, alert_id, caller, "read")


async def set_alert_status(
    session: AsyncSession,
    alert_id: uuid.UUID,
    status: str,
    *,
    caller: Caller,
    note: str | None = None,
    suppressed_until: datetime | None = None,
    request: RequestInfo | None = None,
) -> Alert:
    """Acknowledge, suppress or reopen an alert. Suppressing an alert also
    suppresses new alerts of the same watch and series until the given time."""
    alert = await _alert_for(session, alert_id, caller, "edit")
    now = utcnow()
    if status == "suppressed":
        if suppressed_until is None:
            raise _field("suppressed_until", "Say until when to suppress the alert.")
        if suppressed_until <= now:
            raise _field("suppressed_until", "The time must be in the future.")
        if suppressed_until > now + timedelta(days=MAX_SUPPRESS_DAYS):
            raise _field("suppressed_until", f"At most {MAX_SUPPRESS_DAYS} days ahead.")
        alert.suppressed_until = suppressed_until
    elif status in ("open", "acknowledged"):
        alert.suppressed_until = None
    else:
        raise _field("status", "Choose open, acknowledged or suppressed.")
    alert.status = status
    alert.status_by = caller.user_id
    alert.status_at = now
    alert.status_note = (note or "").strip()[:2000] or None
    record(
        session,
        action=f"monitoring.alert_{'reopened' if status == 'open' else status}",
        actor=caller.actor,
        target_type="alert",
        target_id=alert.id,
        request=request,
        details={
            "severity": alert.severity,
            "suppressed_until": suppressed_until.isoformat() if suppressed_until else None,
        },
        investigation_id=alert.investigation_id,
    )
    await session.commit()
    return alert
