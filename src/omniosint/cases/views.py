"""Read-only views of a case: activity, timeline, entities, results, export
and comparison. Callers check access first (``open_case``)."""

from __future__ import annotations

import csv
import io
import json
import uuid
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import Text, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint import __version__
from omniosint.audit.service import list_events
from omniosint.cases.service import (
    STATUS_LABELS,
    _field,
    _like,
    case_counts,
    case_scopes,
    list_indicators,
    list_members,
)
from omniosint.cases.work import list_findings, list_notes
from omniosint.core.pagination import Page
from omniosint.core.timeutil import isoformat, utcnow
from omniosint.database.models import (
    AuditEvent,
    CollectionJob,
    CollectionRequest,
    Entity,
    Evidence,
    EvidenceReview,
    EvidenceSource,
    Finding,
    Investigation,
    InvestigationEvidence,
)
from omniosint.database.models.case import REVIEW_STATUSES
from omniosint.evidence.objectstore import ObjectStore, ObjectStoreError
from omniosint.evidence.reviews import reviews_for
from omniosint.evidence.service import masked_raw_view

EXPORT_FORMAT = "omniosint-case-export"
EXPORT_VERSION = 1
MAX_EXPORT_ROWS = 10_000


# --------------------------------------------------------------------------- activity
async def activity(
    session: AsyncSession,
    case: Investigation,
    *,
    limit: int | None = None,
    cursor: str | None = None,
) -> Page[AuditEvent]:
    return await list_events(session, investigation_id=case.id, limit=limit, cursor=cursor)


# --------------------------------------------------------------------------- results
def _latest_review() -> Any:
    latest = (
        select(EvidenceReview.status)
        .where(EvidenceReview.evidence_id == Evidence.id)
        .order_by(EvidenceReview.reviewed_at.desc(), EvidenceReview.id.desc())
        .limit(1)
        .scalar_subquery()
    )
    return func.coalesce(latest, Evidence.verification_status)


@dataclass(frozen=True, slots=True)
class ResultFilter:
    text: str | None = None
    kind: str | None = None
    source: str | None = None
    entity_type: str | None = None
    verification: str | None = None
    simulated: bool | None = None
    sort: str = "collected"
    descending: bool = True
    offset: int = 0
    limit: int = 50


@dataclass(frozen=True, slots=True)
class ResultRow:
    evidence: Evidence
    entity: Entity
    reason: str
    attached_at: datetime
    verification: str


_RESULT_SORTS = {
    "collected": Evidence.collected_at,
    "observed": func.coalesce(Evidence.observed_at, Evidence.collected_at),
    "kind": Evidence.observation_kind,
    "entity": Entity.display_name,
    "source": Evidence.source_id,
}


async def results(
    session: AsyncSession, case: Investigation, query: ResultFilter
) -> tuple[list[ResultRow], int]:
    """The evidence attached to a case as rows, filtered and sorted, with the total."""
    if query.sort not in _RESULT_SORTS:
        raise _field("sort", f"Sort by one of: {', '.join(_RESULT_SORTS)}.")
    if query.verification and query.verification not in REVIEW_STATUSES:
        raise _field("verification", f"One of: {', '.join(REVIEW_STATUSES)}.")
    verification = _latest_review().label("verification")
    conditions: list[Any] = [InvestigationEvidence.investigation_id == case.id]
    if query.kind:
        conditions.append(Evidence.observation_kind == query.kind)
    if query.source:
        conditions.append(Evidence.source_id == query.source)
    if query.entity_type:
        conditions.append(Entity.type == query.entity_type)
    if query.simulated is not None:
        conditions.append(Evidence.is_simulated.is_(query.simulated))
    if query.verification:
        conditions.append(_latest_review() == query.verification)
    if query.text and query.text.strip():
        pattern = _like(query.text.strip()[:200])
        conditions.append(
            or_(
                func.lower(Entity.display_name).like(pattern, escape="\\"),
                func.lower(Entity.canonical_key).like(pattern, escape="\\"),
                func.lower(Evidence.observation_kind).like(pattern, escape="\\"),
                func.lower(cast(Evidence.normalized, Text)).like(pattern, escape="\\"),
            )
        )
    base = (
        select(InvestigationEvidence, Evidence, Entity, verification)
        .join(Evidence, Evidence.id == InvestigationEvidence.evidence_id)
        .join(Entity, Entity.id == Evidence.entity_id)
        .where(*conditions)
    )
    total = (await session.execute(select(func.count()).select_from(base.subquery()))).scalar_one()
    order = _RESULT_SORTS[query.sort]
    ordering = (order.desc() if query.descending else order.asc(), Evidence.id.desc())
    rows = await session.execute(
        base.order_by(*ordering).offset(max(0, query.offset)).limit(max(1, min(500, query.limit)))
    )
    items = [
        ResultRow(evidence, entity, attachment.reason, attachment.added_at, str(status))
        for attachment, evidence, entity, status in rows.all()
    ]
    return items, int(total)


async def result_facets(session: AsyncSession, case: Investigation) -> dict[str, list[str]]:
    """Values the result filters can take in this case."""
    base = (
        select(Evidence.observation_kind, Evidence.source_id, Entity.type)
        .join(InvestigationEvidence, InvestigationEvidence.evidence_id == Evidence.id)
        .join(Entity, Entity.id == Evidence.entity_id)
        .where(InvestigationEvidence.investigation_id == case.id)
        .distinct()
    )
    kinds: set[str] = set()
    sources: set[str] = set()
    types: set[str] = set()
    for kind, source, entity_type in (await session.execute(base)).all():
        kinds.add(kind)
        sources.add(source)
        types.add(entity_type)
    return {"kinds": sorted(kinds), "sources": sorted(sources), "entity_types": sorted(types)}


def results_csv(rows: Sequence[ResultRow]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "evidence_id",
            "collected_at",
            "observed_at",
            "entity_type",
            "entity",
            "observation",
            "source",
            "provider_object_id",
            "verification",
            "simulated",
            "attributes",
        ]
    )
    for row in rows:
        attributes = row.evidence.normalized.get("attributes", {})
        writer.writerow(
            [
                str(row.evidence.id),
                isoformat(row.evidence.collected_at),
                isoformat(row.evidence.observed_at) if row.evidence.observed_at else "",
                row.entity.type,
                _safe_cell(row.entity.display_name),
                _safe_cell(row.evidence.observation_kind),
                row.evidence.source_id,
                _safe_cell(row.evidence.provider_object_id or ""),
                row.verification,
                "yes" if row.evidence.is_simulated else "no",
                _safe_cell(json.dumps(attributes, ensure_ascii=False, sort_keys=True)),
            ]
        )
    return buffer.getvalue()


def _safe_cell(value: str) -> str:
    """Neutralise text a spreadsheet would run as a formula (CSV injection)."""
    if value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


# --------------------------------------------------------------------------- entities
@dataclass(frozen=True, slots=True)
class CaseEntity:
    entity: Entity
    evidence: int
    first_seen: datetime | None
    last_seen: datetime | None
    from_indicator: bool
    only_simulated: bool


async def case_entities(session: AsyncSession, case: Investigation) -> list[CaseEntity]:
    seen = func.coalesce(Evidence.observed_at, Evidence.collected_at)
    rows = await session.execute(
        select(
            Entity,
            func.count(Evidence.id),
            func.min(seen),
            func.max(seen),
            func.bool_and(Evidence.is_simulated),
        )
        .join(Evidence, Evidence.entity_id == Entity.id)
        .join(InvestigationEvidence, InvestigationEvidence.evidence_id == Evidence.id)
        .where(InvestigationEvidence.investigation_id == case.id)
        .group_by(Entity.id)
    )
    indicator_entities = {
        row.entity_id for row in await list_indicators(session, case) if row.entity_id is not None
    }
    found: dict[uuid.UUID, CaseEntity] = {}
    for entity, count, first, last, simulated in rows.all():
        found[entity.id] = CaseEntity(
            entity, int(count), first, last, entity.id in indicator_entities, bool(simulated)
        )
    missing = indicator_entities - set(found)
    if missing:
        for entity in (
            await session.execute(select(Entity).where(Entity.id.in_(missing)))
        ).scalars():
            found[entity.id] = CaseEntity(entity, 0, None, None, True, False)
    return sorted(
        found.values(),
        key=lambda item: (not item.from_indicator, -item.evidence, item.entity.display_name),
    )


# --------------------------------------------------------------------------- timeline
@dataclass(frozen=True, slots=True)
class TimelineItem:
    at: datetime
    kind: str
    title: str
    detail: str
    ref_type: str | None
    ref_id: str | None
    simulated: bool = False


_MILESTONES = (
    "case.created",
    "case.duplicated",
    "case.status_changed",
    "case.archived",
    "case.reopened",
)


async def timeline(
    session: AsyncSession, case: Investigation, *, limit: int = 300
) -> list[TimelineItem]:
    """What happened in the world (observations) and in the case, newest first."""
    items: list[TimelineItem] = []
    observed = await session.execute(
        select(Evidence, Entity)
        .join(InvestigationEvidence, InvestigationEvidence.evidence_id == Evidence.id)
        .join(Entity, Entity.id == Evidence.entity_id)
        .where(InvestigationEvidence.investigation_id == case.id)
        .order_by(func.coalesce(Evidence.observed_at, Evidence.collected_at).desc())
        .limit(limit)
    )
    for evidence, entity in observed.all():
        at = evidence.observed_at or evidence.collected_at
        when = "observed" if evidence.observed_at else "collected"
        items.append(
            TimelineItem(
                at,
                "observation",
                evidence.observation_kind,
                f"{entity.display_name} ({when}, source {evidence.source_id})",
                "evidence",
                str(evidence.id),
                evidence.is_simulated,
            )
        )
    requests = await session.execute(
        select(CollectionRequest)
        .where(CollectionRequest.investigation_id == case.id)
        .order_by(CollectionRequest.created_at.desc())
        .limit(limit)
    )
    for row in requests.scalars():
        items.append(
            TimelineItem(
                row.created_at,
                "collection",
                f"Collection for {row.indicator_value}",
                f"{row.mode} mode, {row.status.replace('_', ' ')}",
                "collection_request",
                str(row.id),
                row.is_simulated,
            )
        )
    findings = await session.execute(
        select(Finding)
        .where(Finding.investigation_id == case.id, Finding.deleted_at.is_(None))
        .order_by(Finding.created_at.desc())
        .limit(limit)
    )
    for finding in findings.scalars():
        items.append(
            TimelineItem(
                finding.created_at,
                "finding",
                finding.title,
                f"{finding.severity} severity, {finding.status.replace('_', ' ')}",
                "finding",
                str(finding.id),
            )
        )
    milestones = await session.execute(
        select(AuditEvent)
        .where(AuditEvent.investigation_id == case.id, AuditEvent.action.in_(_MILESTONES))
        .order_by(AuditEvent.occurred_at.desc())
        .limit(limit)
    )
    for event in milestones.scalars():
        status = str(event.details.get("status") or "")
        label = STATUS_LABELS.get(status, status)
        title = {
            "case.created": "Investigation created",
            "case.duplicated": "Investigation created as a copy",
            "case.archived": "Archived",
            "case.reopened": "Reopened",
        }.get(event.action, f"Status: {label}")
        reason = event.details.get("reason")
        items.append(
            TimelineItem(
                event.occurred_at,
                "status",
                title,
                f"by {event.actor_label}" + (f": {reason}" if reason else ""),
                None,
                None,
            )
        )
    items.sort(key=lambda item: item.at, reverse=True)
    return items[:limit]


# --------------------------------------------------------------------------- comparison
def _split(a: set[Any], b: set[Any], cap: int = 500) -> dict[str, list[Any]]:
    return {
        "both": sorted(a & b)[:cap],
        "only_a": sorted(a - b)[:cap],
        "only_b": sorted(b - a)[:cap],
    }


async def _entity_keys(session: AsyncSession, case: Investigation) -> set[tuple[str, str]]:
    return {
        (item.entity.type, item.entity.display_name) for item in await case_entities(session, case)
    }


async def _sources(session: AsyncSession, case: Investigation) -> set[str]:
    rows = await session.execute(
        select(Evidence.source_id)
        .join(InvestigationEvidence, InvestigationEvidence.evidence_id == Evidence.id)
        .where(InvestigationEvidence.investigation_id == case.id)
        .distinct()
    )
    return set(rows.scalars())


async def compare(session: AsyncSession, a: Investigation, b: Investigation) -> dict[str, Any]:
    """What two cases share and where they differ: indicators, entities, sources."""
    indicators_a = {(row.type, row.display) for row in await list_indicators(session, a)}
    indicators_b = {(row.type, row.display) for row in await list_indicators(session, b)}

    def pairs(values: dict[str, list[Any]]) -> dict[str, list[dict[str, str]]]:
        return {
            key: [{"type": kind, "value": value} for kind, value in items]
            for key, items in values.items()
        }

    counts_a = await case_counts(session, a.id)
    counts_b = await case_counts(session, b.id)
    return {
        "a": _case_summary(a, counts_a),
        "b": _case_summary(b, counts_b),
        "indicators": pairs(_split(indicators_a, indicators_b)),
        "entities": pairs(_split(await _entity_keys(session, a), await _entity_keys(session, b))),
        "sources": _split(await _sources(session, a), await _sources(session, b)),
    }


def _case_summary(case: Investigation, counts: Any) -> dict[str, Any]:
    return {
        "id": str(case.id),
        "case_ref": case.case_ref,
        "title": case.title,
        "status": case.status,
        "created_at": isoformat(case.created_at),
        "counts": {
            "indicators": counts.indicators,
            "evidence": counts.evidence,
            "findings": counts.findings,
            "requests": counts.requests,
        },
    }


# --------------------------------------------------------------------------- export
async def export_case(
    session: AsyncSession,
    case: Investigation,
    *,
    exported_by: str,
    include_raw: bool = False,
    store: ObjectStore | None = None,
) -> dict[str, Any]:
    """The whole case as one JSON document.

    Raw responses are left out unless asked for, and then included only masked;
    a response that cannot be masked is left out with a note.
    """
    counts = await case_counts(session, case.id)
    members = await list_members(session, case)
    scopes = await case_scopes(session, case.id)
    indicators = await list_indicators(session, case)
    findings = await list_findings(session, case)
    notes = await list_notes(session, case)
    requests = list(
        (
            await session.execute(
                select(CollectionRequest)
                .where(CollectionRequest.investigation_id == case.id)
                .order_by(CollectionRequest.created_at)
            )
        ).scalars()
    )
    jobs = list(
        (
            await session.execute(
                select(CollectionJob)
                .where(CollectionJob.investigation_id == case.id)
                .order_by(CollectionJob.created_at)
            )
        ).scalars()
    )
    rows, _total = await results(
        session, case, ResultFilter(limit=MAX_EXPORT_ROWS, sort="collected")
    )
    sources = {
        source.id: source
        for source in (
            await session.execute(
                select(EvidenceSource).where(
                    EvidenceSource.id.in_({row.evidence.source_id for row in rows})
                )
            )
        ).scalars()
    }
    evidence_items = []
    for row in rows:
        evidence = row.evidence
        item: dict[str, Any] = {
            "id": str(evidence.id),
            "attached": row.reason,
            "entity": {"type": row.entity.type, "value": row.entity.display_name},
            "observation": evidence.observation_kind,
            "source": evidence.source_id,
            "source_name": sources[evidence.source_id].name
            if evidence.source_id in sources
            else None,
            "provider_object_id": evidence.provider_object_id,
            "source_url": evidence.source_url,
            "collected_at": isoformat(evidence.collected_at),
            "observed_at": isoformat(evidence.observed_at) if evidence.observed_at else None,
            "normalized": evidence.normalized,
            "content_hash": evidence.content_hash,
            "raw_sha256": evidence.raw_sha256,
            "transformation_history": evidence.transformation_history,
            "verification": row.verification,
            "reviews": [
                {
                    "status": review.status,
                    "rationale": review.rationale,
                    "reviewer": review.reviewer_label,
                    "reviewed_at": isoformat(review.reviewed_at),
                }
                for review in await reviews_for(session, evidence.id)
            ],
            "simulated": evidence.is_simulated,
        }
        if include_raw and evidence.raw_sha256 and store is not None:
            try:
                view = masked_raw_view(store.get(evidence.raw_sha256), "application/json")
            except ObjectStoreError:
                view = None
                item["raw_note"] = "The raw response is no longer stored."
            if view is not None:
                item["raw"] = view["body"]
            elif "raw_note" not in item:
                item["raw_note"] = "Not JSON, so it cannot be masked; left out."
        evidence_items.append(item)
    return {
        "format": EXPORT_FORMAT,
        "version": EXPORT_VERSION,
        "exported_at": isoformat(utcnow()),
        "exported_by": exported_by,
        "app_version": __version__,
        "raw_responses": "masked" if include_raw else "omitted (hashes only)",
        "investigation": {
            "id": str(case.id),
            "case_ref": case.case_ref,
            "title": case.title,
            "description": case.description,
            "objective": case.objective,
            "status": case.status,
            "tags": case.tags,
            "created_at": isoformat(case.created_at),
            "updated_at": isoformat(case.updated_at),
            "archived_at": isoformat(case.archived_at) if case.archived_at else None,
            "counts": asdict(counts),
        },
        "members": [
            {
                "username": member.username,
                "display_name": member.display_name,
                "role": member.role,
                "assignee": member.is_assignee,
            }
            for member in members
        ],
        "scopes": [
            {
                "id": str(scope.id),
                "name": scope.name,
                "mode": scope.mode,
                "authorized_by": scope.authorized_by,
                "authorization_reference": scope.authorization_reference,
                "valid_from": isoformat(scope.valid_from),
                "valid_until": isoformat(scope.valid_until),
                "revoked_at": isoformat(scope.revoked_at) if scope.revoked_at else None,
            }
            for scope in scopes
        ],
        "indicators": [
            {
                "id": str(row.id),
                "type": row.type,
                "value": row.value,
                "display": row.display,
                "input": row.input_text,
                "readings": row.readings,
                "note": row.note,
                "added_at": isoformat(row.created_at),
            }
            for row in indicators
        ],
        "collection": {
            "requests": [
                {
                    "id": str(row.id),
                    "indicator_type": row.indicator_type,
                    "indicator": row.indicator_value,
                    "mode": row.mode,
                    "strategy": row.strategy,
                    "status": row.status,
                    "simulated": row.is_simulated,
                    "created_at": isoformat(row.created_at),
                    "finished_at": isoformat(row.finished_at) if row.finished_at else None,
                    "plan": row.plan,
                }
                for row in requests
            ],
            "jobs": [
                {
                    "id": str(job.id),
                    "request_id": str(job.request_id),
                    "provider": job.provider_id,
                    "capability": job.capability,
                    "active": job.is_active,
                    "status": job.status,
                    "attempts": job.attempt,
                    "error": job.error,
                    "outcome": job.outcome,
                    "created_at": isoformat(job.created_at),
                    "finished_at": isoformat(job.finished_at) if job.finished_at else None,
                }
                for job in jobs
            ],
        },
        "evidence": evidence_items,
        "findings": [
            {
                "id": str(view.finding.id),
                "title": view.finding.title,
                "summary": view.finding.summary,
                "category": view.finding.category,
                "severity": view.finding.severity,
                "status": view.finding.status,
                "evidence_ids": [str(item) for item in view.evidence_ids],
                "cites_simulated_evidence": view.cites_simulated,
                "kind": view.finding.kind,
                "vulnerability": view.finding.vulnerability,
                "verified_evidence_ids": [str(item) for item in view.verified_evidence_ids],
                "kind_warning": view.kind_warning,
                "created_at": isoformat(view.finding.created_at),
            }
            for view in findings
        ],
        "notes": [
            {
                "id": str(note.id),
                "about": note.target_type,
                "about_id": str(note.target_id),
                "author": note.author_label,
                "body": note.body,
                "created_at": isoformat(note.created_at),
                "updated_at": isoformat(note.updated_at),
            }
            for note in notes
        ],
    }
