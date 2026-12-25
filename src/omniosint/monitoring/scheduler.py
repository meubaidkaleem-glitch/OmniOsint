"""The monitoring scheduler (Phase 11), run by the worker.

Each pass does two things:

1. **Starts due watches.** A run is an ordinary collection request in the
   watch's case, submitted on behalf of the user who created (or last turned
   on) the watch, with their permissions checked at that moment. Paid steps
   that would wait for approval are left out. The provider manager then
   applies quotas, rate limits and circuit breakers as for any collection; a
   plan with nothing runnable (offline mode, a provider out of quota or turned
   off) is recorded as a skipped run. At most ``max_runs_per_hour`` runs start
   in any hour; a watch whose previous run is still collecting is not started
   again.
2. **Evaluates finished runs.** Each observation the run produced is compared
   with the same source's observation of the same thing from the watch's
   previous run (:mod:`omniosint.history.diff`). The first run is a baseline.
   A difference raises an alert citing both observations; alerts of a series
   whose earlier alert was suppressed are recorded as suppressed and not
   notified.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.audit.service import Actor, record
from omniosint.auth.permissions import Permission
from omniosint.cases.access import Caller
from omniosint.cases.service import prepare_collection
from omniosint.collection import service as collection
from omniosint.collection.inputs import resolve
from omniosint.collection.runtime import IntelRuntime
from omniosint.core.config import Settings
from omniosint.core.errors import (
    Conflict,
    NotFound,
    OmniError,
    PermissionDenied,
    ValidationFailed,
)
from omniosint.core.logging import get_logger
from omniosint.core.timeutil import isoformat, utcnow
from omniosint.database.engine import Database
from omniosint.database.models import (
    Alert,
    CollectionJob,
    Evidence,
    Investigation,
    User,
    Watch,
    WatchRun,
)
from omniosint.database.models.collection import FINISHED_JOB_STATUSES
from omniosint.history.diff import Comparison, compare, fingerprint
from omniosint.indicators.types import IndicatorType
from omniosint.monitoring import severity as rules
from omniosint.monitoring.notify import Notifier
from omniosint.monitoring.service import plan_options

log = get_logger(__name__)

STARTS_PER_PASS = 20
EVALUATIONS_PER_PASS = 20
# Earlier runs searched for a series' previous observation.
LOOKBACK_RUNS = 20
# Case states in which runs are skipped rather than the watch paused.
WAITING_CASE_STATUSES = frozenset({"paused", "awaiting_review"})


def series_key(evidence: Evidence) -> str:
    return "|".join(
        (
            evidence.provider_id or evidence.source_id,
            evidence.source_id,
            evidence.observation_kind,
            str(evidence.entity_id),
        )
    )


def subject_of(evidence: Evidence) -> str:
    entity = evidence.normalized.get("entity") or {}
    return str(entity.get("value") or evidence.entity_id)


def kind_label(kind: str) -> str:
    if kind.startswith("dns."):
        return f"DNS {kind.split('.', 1)[1].upper()} records"
    return {
        "ct.certificate": "Logged certificates",
        "ct.names": "Names in logged certificates",
        "asset.host": "Reported services",
        "asset.service": "Reported service",
        "asset.subdomains": "Reported subdomains",
        "rdap.domain": "Registration record",
        "rdap.ip_network": "Network registration",
        "brand.lookalikes": "Lookalike domains",
        "feed.items": "Feed items",
        "news.mentions": "News mentions",
    }.get(kind, kind)


def _combined(rows: list[Evidence]) -> dict[str, Any]:
    """Several observations of one series in one run, as one document."""
    related: list[Any] = []
    for row in rows:
        related.extend(row.normalized.get("related") or [])
    return {
        "attributes": {"observations": [row.normalized.get("attributes") or {} for row in rows]},
        "related": related,
    }


def compare_rows(earlier: list[Evidence], later: list[Evidence]) -> Comparison:
    if len(earlier) == 1 and len(later) == 1:
        return compare(earlier[0].normalized, later[0].normalized)
    if sorted(fingerprint(row.normalized) for row in earlier) == sorted(
        fingerprint(row.normalized) for row in later
    ):
        return Comparison()
    return compare(_combined(earlier), _combined(later))


def new_feed_items(comparison: Comparison, keywords: list[str]) -> Comparison:
    """Feed items that are new (not an edited item: same id), and, when there
    are keywords, mention one of them."""
    edited = {
        change.before.get("id")
        for change in comparison.changes
        if change.path == "items[]"
        and change.change == "removed"
        and isinstance(change.before, dict)
    }
    wanted = [word.lower() for word in keywords]
    kept = []
    for change in comparison.changes:
        item = change.after
        if change.path != "items[]" or change.change != "added" or not isinstance(item, dict):
            continue
        if item.get("id") in edited:
            continue
        text = " ".join(str(item.get(key) or "") for key in ("title", "summary", "link")).lower()
        if wanted and not any(word in text for word in wanted):
            continue
        kept.append(change)
    return Comparison(changes=kept)


@dataclass(slots=True)
class PassResult:
    started: int = 0
    skipped: int = 0
    paused: int = 0
    evaluated: int = 0
    alerts: int = 0
    deferred: int = 0
    alert_ids: list[uuid.UUID] = field(default_factory=list)


class Monitor:
    def __init__(
        self,
        db: Database,
        runtime: IntelRuntime,
        settings: Settings,
        *,
        notifier: Notifier | None = None,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._db = db
        self._runtime = runtime
        self._settings = settings
        self._notifier = notifier or Notifier(settings, runtime)
        self._clock = clock

    async def run_forever(self, stop: asyncio.Event) -> None:
        interval = self._settings.monitoring.tick_seconds
        while not stop.is_set():
            try:
                await self.run_pass()
            except Exception as error:  # logged; the next pass tries again
                log.warning("monitoring.pass_failed", error=type(error).__name__)
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval)
            except TimeoutError:
                continue

    async def run_pass(self) -> PassResult:
        result = PassResult()
        await self._evaluate_finished(result)
        await self._start_due(result)
        return result

    # ------------------------------------------------------------------ starting
    async def _runs_last_hour(self, session: AsyncSession, now: datetime) -> int:
        return int(
            (
                await session.execute(
                    select(func.count())
                    .select_from(WatchRun)
                    .where(
                        WatchRun.started_at > now - timedelta(hours=1),
                        WatchRun.status != "skipped",
                    )
                )
            ).scalar_one()
        )

    async def _start_due(self, result: PassResult) -> None:
        now = self._clock()
        async with self._db.session() as session:
            due = list(
                (
                    await session.execute(
                        select(Watch.id)
                        .where(Watch.enabled.is_(True), Watch.next_run_at <= now)
                        .order_by(Watch.next_run_at)
                        .limit(STARTS_PER_PASS)
                    )
                ).scalars()
            )
            budget = self._settings.monitoring.max_runs_per_hour - await self._runs_last_hour(
                session, now
            )
        for watch_id in due:
            if budget <= 0:
                result.deferred += 1
                continue
            outcome = await self._start(watch_id, now)
            if outcome == "started":
                budget -= 1
                result.started += 1
            elif outcome == "skipped":
                result.skipped += 1
            elif outcome == "paused":
                result.paused += 1

    async def _claim(self, watch_id: uuid.UUID, now: datetime) -> Watch | None:
        """Move the watch's next run forward, so no other worker starts it too."""
        async with self._db.session() as session:
            watch = (
                await session.execute(
                    select(Watch)
                    .where(Watch.id == watch_id, Watch.enabled.is_(True), Watch.next_run_at <= now)
                    .with_for_update(skip_locked=True)
                )
            ).scalar_one_or_none()
            if watch is None:
                return None
            watch.next_run_at = now + timedelta(minutes=watch.interval_minutes)
            await session.commit()
            session.expunge(watch)
            return watch

    async def _pause(self, watch: Watch, reason: str) -> None:
        async with self._db.session() as session:
            row = await session.get(Watch, watch.id)
            if row is None:
                return
            row.enabled = False
            row.next_run_at = None
            row.paused_reason = reason
            session.add(WatchRun(watch_id=row.id, status="skipped", message=reason))
            record(
                session,
                action="monitoring.watch_paused",
                actor=Actor(user_id=None, label="monitoring"),
                target_type="watch",
                target_id=row.id,
                details={"reason": reason},
                investigation_id=row.investigation_id,
            )
            await session.commit()

    async def _case_status(self, watch: Watch) -> str | None:
        async with self._db.session() as session:
            case = await session.get(Investigation, watch.investigation_id)
            return case.status if case is not None and case.deleted_at is None else None

    async def _skip(self, watch: Watch, message: str) -> None:
        async with self._db.session() as session:
            session.add(WatchRun(watch_id=watch.id, status="skipped", message=message))
            await session.commit()

    async def _start(self, watch_id: uuid.UUID, now: datetime) -> str:
        watch = await self._claim(watch_id, now)
        if watch is None:
            return "none"
        async with self._db.session() as session:
            busy = (
                await session.execute(
                    select(WatchRun.id).where(
                        WatchRun.watch_id == watch.id, WatchRun.status == "collecting"
                    )
                )
            ).first()
            user = await session.get(User, watch.created_by) if watch.created_by else None
            caller = (
                Caller.of(Actor(user_id=user.id, label=user.username), user.permission_codes)
                if user is not None and user.is_active
                else None
            )
        if busy is not None:
            await self._skip(watch, "The previous run is still collecting.")
            return "skipped"
        if caller is None:
            await self._pause(watch, "The user the watch runs for no longer has an account.")
            return "paused"
        if not caller.has(Permission.COLLECTION_RUN.value):
            await self._pause(
                watch, "The user the watch runs for no longer has the collection:run permission."
            )
            return "paused"
        try:
            indicator, classification = resolve(
                watch.input_text,
                IndicatorType(watch.indicator_type),
                default_region=self._settings.collection.default_phone_region,
            )
            async with self._db.session() as session:
                _case, case_indicator = await prepare_collection(
                    session,
                    watch.investigation_id,
                    indicator,
                    classification,
                    caller=caller,
                    scope_id=None,
                )
                created = await collection.submit(
                    session,
                    self._runtime,
                    indicator=indicator,
                    input_text=classification.input,
                    options=plan_options(watch),
                    actor=caller.actor,
                    indicator_id=case_indicator.id,
                )
        except (NotFound, PermissionDenied):
            await self._pause(watch, "The user the watch runs for can no longer change its case.")
            return "paused"
        except Conflict as error:
            if await self._case_status(watch) in WAITING_CASE_STATUSES:
                # Work on the case is held up, not over: try again next time.
                await self._skip(watch, error.message)
                return "skipped"
            await self._pause(watch, error.message)
            return "paused"
        except ValidationFailed as error:
            reasons = [str(item.get("message")) for item in (error.details or [])][:3]
            await self._skip(watch, " ".join([error.message, *reasons]))
            return "skipped"
        async with self._db.session() as session:
            session.add(WatchRun(watch_id=watch.id, request_id=created.id, status="collecting"))
            row = await session.get(Watch, watch.id)
            if row is not None:
                row.last_run_at = now
                row.runs = row.runs + 1
            await session.commit()
        log.info("monitoring.run_started", watch=str(watch.id), request=str(created.id))
        return "started"

    # ------------------------------------------------------------------ evaluating
    async def _evaluate_finished(self, result: PassResult) -> None:
        async with self._db.session() as session:
            runs = list(
                (
                    await session.execute(
                        select(WatchRun.id)
                        .where(WatchRun.status == "collecting")
                        .order_by(WatchRun.started_at)
                        .limit(EVALUATIONS_PER_PASS)
                    )
                ).scalars()
            )
        for run_id in runs:
            alerts = await self._evaluate(run_id)
            if alerts is None:
                continue
            result.evaluated += 1
            result.alerts += len(alerts)
            result.alert_ids.extend(alerts)
            for alert_id in alerts:
                await self._notify(alert_id)

    async def _previous(
        self, session: AsyncSession, run: WatchRun, keys: list[str]
    ) -> dict[str, list[Evidence]]:
        earlier = list(
            (
                await session.execute(
                    select(WatchRun)
                    .where(
                        WatchRun.watch_id == run.watch_id,
                        WatchRun.status == "evaluated",
                        WatchRun.id != run.id,
                        WatchRun.started_at <= run.started_at,
                    )
                    .order_by(WatchRun.started_at.desc(), WatchRun.id.desc())
                    .limit(LOOKBACK_RUNS)
                )
            ).scalars()
        )
        found: dict[str, list[str]] = {}
        for key in keys:
            for item in earlier:
                if key in item.observations:
                    found[key] = item.observations[key]
                    break
        wanted = {uuid.UUID(value) for values in found.values() for value in values}
        rows = (
            {
                row.id: row
                for row in (
                    await session.execute(select(Evidence).where(Evidence.id.in_(wanted)))
                ).scalars()
            }
            if wanted
            else {}
        )
        return {
            key: [rows[uuid.UUID(value)] for value in values if uuid.UUID(value) in rows]
            for key, values in found.items()
        }

    async def _evaluate(self, run_id: uuid.UUID) -> list[uuid.UUID] | None:
        """Compare a finished run with the watch's previous one. None while its
        jobs are still going."""
        now = self._clock()
        async with self._db.session() as session:
            run = (
                await session.execute(
                    select(WatchRun)
                    .where(WatchRun.id == run_id, WatchRun.status == "collecting")
                    .with_for_update(skip_locked=True)
                )
            ).scalar_one_or_none()
            if run is None:
                return None
            watch = await session.get(Watch, run.watch_id)
            if watch is None:
                return None
            if run.request_id is None:
                run.status, run.message, run.evaluated_at = (
                    "failed",
                    "The collection request was deleted.",
                    now,
                )
                await session.commit()
                return []
            jobs = list(
                (
                    await session.execute(
                        select(CollectionJob).where(CollectionJob.request_id == run.request_id)
                    )
                ).scalars()
            )
            if any(job.status not in FINISHED_JOB_STATUSES for job in jobs):
                return None
            rows = list(
                (
                    await session.execute(
                        select(Evidence)
                        .where(Evidence.job_id.in_([job.id for job in jobs]))
                        .order_by(Evidence.collected_at, Evidence.id)
                    )
                ).scalars()
            )
            grouped: dict[str, list[Evidence]] = {}
            for row in rows:
                grouped.setdefault(series_key(row), []).append(row)
            run.observations = {
                key: [str(row.id) for row in items] for key, items in grouped.items()
            }
            failed = [job for job in jobs if job.status == "failed"]
            if not rows:
                run.status = "failed" if failed and len(failed) == len(jobs) else "evaluated"
                if failed:
                    first = (failed[0].error or {}).get("message") or "The collection failed."
                    run.message = f"{len(failed)} of {len(jobs)} lookups failed: {first}"
                else:
                    run.message = "Nothing new was observed (answers may have come from the cache)."
                run.evaluated_at = now
                await session.commit()
                return []
            previous = await self._previous(session, run, list(grouped))
            baseline = changed = 0
            alert_ids: list[uuid.UUID] = []
            for key, current in grouped.items():
                earlier = previous.get(key)
                if not earlier:
                    baseline += 1
                    continue
                comparison = compare_rows(earlier, current)
                if comparison.unchanged:
                    continue
                changed += 1
                if watch.kind == "feed":
                    keywords = list((watch.options or {}).get("keywords") or [])
                    comparison = new_feed_items(comparison, keywords)
                    if comparison.unchanged:
                        continue
                alert = await self._alert(session, watch, run, key, earlier, current, comparison)
                alert_ids.append(alert.id)
            parts = [f"{len(grouped)} observation series"]
            if baseline:
                parts.append(f"{baseline} recorded for the first time (baseline)")
            parts.append(f"{changed} changed" if changed else "no change")
            if failed:
                parts.append(f"{len(failed)} of {len(jobs)} lookups failed")
            run.status = "evaluated"
            run.changes = changed
            run.alerts = len(alert_ids)
            run.message = "; ".join(parts) + "."
            run.evaluated_at = now
            await session.commit()
        if alert_ids:
            log.info("monitoring.alerts_raised", watch=str(watch.id), alerts=len(alert_ids))
        return alert_ids

    async def _alert(
        self,
        session: AsyncSession,
        watch: Watch,
        run: WatchRun,
        key: str,
        earlier: list[Evidence],
        current: list[Evidence],
        comparison: Comparison,
    ) -> Alert:
        now = self._clock()
        before, after = earlier[-1], current[-1]
        kind = after.observation_kind
        provider = after.provider_id or after.source_id
        assessment = rules.assess(kind, comparison)
        subject = subject_of(after)
        if watch.kind == "feed":
            title = f"{len(comparison.changes)} new item(s) in the feed watched by {watch.name}"
        else:
            title = f"{kind_label(kind)} changed for {subject}"
        lines = rules.describe_changes(comparison)
        explanation = (
            f"{provider} reported a difference: {assessment.reason}. Its observation collected "
            f"{isoformat(after.collected_at)} was compared with the one collected "
            f"{isoformat(before.collected_at)}; the change happened at some time between the "
            "two. " + "; ".join(lines) + "."
        )
        suppressed = (
            await session.execute(
                select(Alert.suppressed_until)
                .where(
                    Alert.watch_id == watch.id,
                    Alert.series == key,
                    Alert.status == "suppressed",
                    Alert.suppressed_until > now,
                )
                .order_by(Alert.suppressed_until.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        alert = Alert(
            watch_id=watch.id,
            run_id=run.id,
            investigation_id=watch.investigation_id,
            entity_id=after.entity_id,
            series=key[:512],
            provider=provider[:64],
            kind=kind[:64],
            severity=assessment.severity,
            title=title[:300],
            explanation=explanation,
            earlier_evidence_id=before.id,
            later_evidence_id=after.id,
            earlier_collected_at=before.collected_at,
            later_collected_at=after.collected_at,
            changes=comparison.to_json(),
            is_simulated=any(row.is_simulated for row in [*earlier, *current]),
            status="suppressed" if suppressed else "open",
            suppressed_until=suppressed,
        )
        session.add(alert)
        await session.flush()
        record(
            session,
            action="monitoring.alert_raised",
            actor=Actor(user_id=None, label="monitoring"),
            target_type="alert",
            target_id=alert.id,
            details={
                "watch": str(watch.id),
                "severity": alert.severity,
                "kind": kind,
                "suppressed": bool(suppressed),
            },
            investigation_id=watch.investigation_id,
        )
        return alert

    async def _notify(self, alert_id: uuid.UUID) -> None:
        async with self._db.session() as session:
            alert = await session.get(Alert, alert_id)
            watch = await session.get(Watch, alert.watch_id) if alert else None
            if alert is None or watch is None or alert.status != "open":
                return
            if not watch.notify or not rules.at_least(alert.severity, watch.notify_min_severity):
                return
            try:
                outcomes = await self._notifier.send(alert, watch)
            except OmniError as error:  # never stops the scheduler
                outcomes = [
                    {
                        "channel": "all",
                        "status": "failed",
                        "at": isoformat(self._clock()),
                        "detail": error.message,
                    }
                ]
            alert.notifications = [*alert.notifications, *outcomes]
            await session.commit()
