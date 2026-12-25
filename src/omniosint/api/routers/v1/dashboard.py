"""Dashboard.

Every number comes from a database record. A metric whose module has not been
built is returned as unavailable with the phase that delivers it; it is never
reported as zero.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from fastapi import APIRouter
from sqlalchemy import and_, exists, func, or_, select, true

from omniosint.api.deps import ActivePrincipalDep, ContextDep, SessionDep, caller_of
from omniosint.api.schemas.common import ERROR_RESPONSES
from omniosint.api.schemas.system import (
    ActivityItem,
    CaseShortcut,
    DashboardComponent,
    DashboardHealth,
    DashboardResponse,
    FeatureCounts,
    Metric,
    ProviderCounts,
    ProviderQuotaOut,
)
from omniosint.audit import service as audit
from omniosint.auth.permissions import Permission
from omniosint.cases.access import member_roles, visibility_for
from omniosint.cases.service import ACTIVE
from omniosint.core.features import PHASES, PLANNED_DASHBOARD_METRICS, feature_counts
from omniosint.core.timeutil import utcnow
from omniosint.database.models import (
    AuditEvent,
    CollectionJob,
    CollectionRequest,
    Entity,
    EntityCandidate,
    Evidence,
    EvidenceReview,
    Finding,
    FindingEvidence,
    Investigation,
    Provider,
    ProviderUsage,
    Relationship,
    RelationshipEvidence,
    User,
    UserSession,
)
from omniosint.monitoring import service as monitoring
from omniosint.providers.catalog import load_catalogue
from omniosint.system.health import collect_health

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

_ACTIVITY_LIMIT = 12


def _latest_review_is(status: str) -> Any:
    """Evidence whose most recent analyst review has ``status``."""
    latest = (
        select(EvidenceReview.status)
        .where(EvidenceReview.evidence_id == Evidence.id)
        .order_by(EvidenceReview.reviewed_at.desc(), EvidenceReview.id.desc())
        .limit(1)
        .scalar_subquery()
    )
    return latest == status


def _available(key: str, label: str, value: int) -> Metric:
    return Metric(
        key=key, label=label, available=True, value=value, planned_phase=None, phase_title=None
    )


@router.get(
    "",
    response_model=DashboardResponse,
    summary="Dashboard data",
    responses={401: ERROR_RESPONSES[401]},
)
async def dashboard(
    principal: ActivePrincipalDep, context: ContextDep, session: SessionDep
) -> DashboardResponse:
    now = utcnow()
    can_read_system = principal.has(Permission.SYSTEM_READ.value)
    can_read_audit = principal.has(Permission.AUDIT_READ.value)
    can_read_users = principal.has(Permission.USERS_READ.value)

    report = await collect_health(context.db, context.settings, context.paths)

    metrics: list[Metric] = []
    own_sessions = (
        await session.execute(
            select(func.count())
            .select_from(UserSession)
            .where(
                UserSession.user_id == principal.user_id,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > now,
            )
        )
    ).scalar_one()
    metrics.append(_available("my_active_sessions", "Your active sessions", int(own_sessions)))

    if can_read_users:
        active_users = (
            await session.execute(
                select(func.count())
                .select_from(User)
                .where(User.deleted_at.is_(None), User.is_active.is_(True))
            )
        ).scalar_one()
        metrics.append(_available("users_active", "Active user accounts", int(active_users)))

    if can_read_audit:
        since = now - timedelta(hours=24)
        sign_ins = (
            await session.execute(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "auth.login.success", AuditEvent.occurred_at >= since)
            )
        ).scalar_one()
        failures = (
            await session.execute(
                select(func.count())
                .select_from(AuditEvent)
                .where(AuditEvent.action == "auth.login.failure", AuditEvent.occurred_at >= since)
            )
        ).scalar_one()
        metrics.append(_available("sign_ins_24h", "Sign-ins, last 24 hours", int(sign_ins)))
        metrics.append(
            _available("failed_sign_ins_24h", "Failed sign-ins, last 24 hours", int(failures))
        )

    caller = caller_of(principal)
    visibility = await visibility_for(session, caller)
    shortcuts: list[CaseShortcut] = []
    if principal.has(Permission.CASES_READ.value):
        readable = [Investigation.deleted_at.is_(None)]
        if not caller.reads_all_cases:
            readable.append(
                Investigation.id.in_(list(await member_roles(session, principal.user_id)))
            )
        total_cases = (
            await session.execute(select(func.count()).select_from(Investigation).where(*readable))
        ).scalar_one()
        active_cases = (
            await session.execute(
                select(func.count())
                .select_from(Investigation)
                .where(*readable, Investigation.status.in_(ACTIVE))
            )
        ).scalar_one()
        recent_findings = (
            await session.execute(
                select(func.count())
                .select_from(Finding)
                .join(Investigation, Investigation.id == Finding.investigation_id)
                .where(
                    *readable,
                    Finding.deleted_at.is_(None),
                    Finding.created_at >= now - timedelta(days=7),
                )
            )
        ).scalar_one()
        metrics.append(_available("investigations_total", "Investigations", int(total_cases)))
        metrics.append(
            _available("investigations_active", "Active investigations", int(active_cases))
        )
        metrics.append(_available("findings_recent", "Findings, last 7 days", int(recent_findings)))
        # A finding counts as verified when it cites evidence an analyst reviewed
        # as verified; a finding's own status never says so on its own.
        verified_findings = (
            await session.execute(
                select(func.count())
                .select_from(Finding)
                .join(Investigation, Investigation.id == Finding.investigation_id)
                .where(
                    *readable,
                    Finding.deleted_at.is_(None),
                    Finding.status != "rejected",
                    exists()
                    .where(
                        FindingEvidence.finding_id == Finding.id,
                        Evidence.id == FindingEvidence.evidence_id,
                        Evidence.is_simulated.is_(False),
                        _latest_review_is("verified"),
                    )
                    .correlate(Finding),
                )
            )
        ).scalar_one()
        metrics.append(
            _available(
                "findings_verified", "Findings citing verified evidence", int(verified_findings)
            )
        )
        recent = (
            await session.execute(
                select(Investigation)
                .where(*readable)
                .order_by(Investigation.updated_at.desc())
                .limit(5)
            )
        ).scalars()
        shortcuts = [
            CaseShortcut(
                id=case.id,
                case_ref=case.case_ref,
                title=case.title,
                status=case.status,
                updated_at=case.updated_at,
            )
            for case in recent
        ]

    quotas: list[ProviderQuotaOut] = []
    if principal.has(Permission.COLLECTION_READ.value):
        since = now - timedelta(hours=24)
        # Simulated test data is counted apart and never mixed into real figures.
        requests_24h = (
            await session.execute(
                select(func.count())
                .select_from(CollectionRequest)
                .where(
                    CollectionRequest.created_at >= since,
                    CollectionRequest.is_simulated.is_(False),
                    visibility.requests(),
                )
            )
        ).scalar_one()
        failed_24h = (
            await session.execute(
                select(func.count())
                .select_from(CollectionJob)
                .where(
                    CollectionJob.status == "failed",
                    CollectionJob.finished_at >= since,
                    CollectionJob.is_simulated.is_(False),
                    visibility.jobs(),
                )
            )
        ).scalar_one()
        metrics.append(
            _available(
                "collection_requests_24h", "Collection requests, last 24 hours", int(requests_24h)
            )
        )
        metrics.append(
            _available("jobs_failed_24h", "Failed collection jobs, last 24 hours", int(failed_24h))
        )
        # Provider usage (Phase 5): real calls and credits recorded today, test data apart.
        calls, credits = (
            await session.execute(
                select(
                    func.coalesce(func.sum(ProviderUsage.requests), 0),
                    func.coalesce(func.sum(ProviderUsage.credits), 0),
                ).where(ProviderUsage.day == now.date(), ProviderUsage.provider_id != "simulated")
            )
        ).one()
        metrics.append(_available("provider_calls_today", "Provider calls today", int(calls)))
        metrics.append(
            _available(
                "provider_credits_today",
                "Provider credits used today, by declared cost",
                round(float(credits)),
            )
        )
        names = {entry.id: entry.name for entry in load_catalogue().providers}
        for row in (await session.execute(select(Provider).order_by(Provider.id))).scalars():
            quota = (row.last_health or {}).get("quota")
            if not isinstance(quota, dict) or not any(
                quota.get(key) is not None for key in ("plan", "remaining", "limit")
            ):
                continue
            quotas.append(
                ProviderQuotaOut(
                    provider_id=row.id,
                    name=names.get(row.id, row.id),
                    plan=quota.get("plan"),
                    remaining=quota.get("remaining"),
                    limit=quota.get("limit"),
                    unit=quota.get("unit"),
                    checked_at=row.last_health_at,
                )
            )
    if principal.has(Permission.EVIDENCE_READ.value):
        real_evidence = (
            await session.execute(
                select(func.count())
                .select_from(Evidence)
                .where(Evidence.is_simulated.is_(False), visibility.evidence())
            )
        ).scalar_one()
        simulated_evidence = (
            await session.execute(
                select(func.count())
                .select_from(Evidence)
                .where(Evidence.is_simulated.is_(True), visibility.evidence())
            )
        ).scalar_one()
        entities = (
            await session.execute(
                select(func.count())
                .select_from(Entity)
                .where(
                    Entity.is_simulated.is_(False),
                    Entity.deleted_at.is_(None),
                    visibility.entities(),
                )
            )
        ).scalar_one()
        metrics.append(_available("evidence_total", "Evidence records", int(real_evidence)))
        # Relationships an analyst marked for review, as far as the reader can see them.
        reported = exists().where(
            RelationshipEvidence.relationship_id == Relationship.id,
            Evidence.id == RelationshipEvidence.evidence_id,
            visibility.evidence(),
        )
        asserted = and_(
            Relationship.origin == "analyst",
            Relationship.investigation_id.is_not(None),
            true()
            if visibility.all_cases
            else Relationship.investigation_id.in_(list(visibility.case_ids)),
        )
        to_review = (
            await session.execute(
                select(func.count())
                .select_from(Relationship)
                .where(
                    Relationship.decision == "needs_review",
                    or_(and_(Relationship.origin == "evidence", reported), asserted),
                )
            )
        ).scalar_one()
        metrics.append(
            _available("reviews_pending", "Relationships marked for review", int(to_review))
        )
        if principal.has(Permission.ENTITIES_RESOLVE.value):
            pending = (
                await session.execute(
                    select(func.count())
                    .select_from(EntityCandidate)
                    .where(
                        EntityCandidate.status == "pending",
                        exists().where(
                            Entity.id == EntityCandidate.entity_a_id, visibility.entities()
                        ),
                        exists().where(
                            Entity.id == EntityCandidate.entity_b_id, visibility.entities()
                        ),
                    )
                )
            ).scalar_one()
            metrics.append(
                _available("merges_pending", "Merge candidates awaiting a decision", int(pending))
            )
        metrics.append(_available("entities_total", "Entities", int(entities)))
        if simulated_evidence:
            metrics.append(
                _available(
                    "simulated_evidence",
                    "Simulated evidence (test data, not real)",
                    int(simulated_evidence),
                )
            )

    if principal.has(Permission.CASES_READ.value):
        watched, recent_alerts = await monitoring.dashboard_counts(
            session, visibility, now - timedelta(days=7)
        )
        metrics.append(_available("monitored_assets", "Active watches", watched))
        metrics.append(_available("alerts_recent", "Alerts, last 7 days", recent_alerts))

    metrics.extend(
        Metric(
            key=planned.key,
            label=planned.label,
            available=False,
            value=None,
            planned_phase=planned.phase,
            phase_title=PHASES[planned.phase],
        )
        for planned in PLANNED_DASHBOARD_METRICS
    )

    activity_page = await audit.list_events(
        session,
        limit=_ACTIVITY_LIMIT,
        actor_user_id=None if can_read_audit else principal.user_id,
    )

    catalogue = load_catalogue()
    provider_counts = catalogue.status_counts()

    return DashboardResponse(
        generated_at=now,
        health=DashboardHealth(
            status=report.status.value,
            checked_at=report.checked_at,
            components=[
                DashboardComponent(
                    name=item.name,
                    label=item.label,
                    status=item.status.value,
                    required=item.required,
                    detail=item.detail if can_read_system else None,
                )
                for item in report.components
            ],
        ),
        metrics=metrics,
        modules=FeatureCounts(**feature_counts()),
        providers=ProviderCounts(total=len(catalogue.providers), **provider_counts),
        recent_activity=[
            ActivityItem(
                id=event.id,
                occurred_at=event.occurred_at,
                action=event.action,
                outcome=event.outcome,
                actor_label=event.actor_label,
                target_type=event.target_type,
                target_id=event.target_id,
            )
            for event in activity_page.items
        ],
        activity_scope="all" if can_read_audit else "own",
        recent_investigations=shortcuts,
        provider_quotas=quotas,
    )
