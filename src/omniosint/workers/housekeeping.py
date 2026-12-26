"""Periodic maintenance run by the worker."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import delete, exists, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.audit.service import SYSTEM_ACTOR, record
from omniosint.core.timeutil import utcnow
from omniosint.database.models import (
    AuditEvent,
    Evidence,
    Finding,
    FindingEvidence,
    RawObject,
    UserSession,
)
from omniosint.evidence.objectstore import ObjectStore


async def purge_sessions(session: AsyncSession, retention_days: int) -> int:
    """Delete sessions that ended more than ``retention_days`` ago.

    Ended sessions are kept for a while so that the audit trail can still be
    matched to a session record, then removed.
    """
    cutoff = utcnow() - timedelta(days=retention_days)
    result = await session.execute(
        delete(UserSession).where(
            or_(
                UserSession.expires_at < cutoff,
                UserSession.revoked_at < cutoff,
            )
        )
    )
    await session.commit()
    return int(getattr(result, "rowcount", 0) or 0)


async def purge_raw_objects(session: AsyncSession, store: ObjectStore, *, batch: int = 500) -> int:
    """Delete raw responses whose retention period has passed.

    The bytes and their record go; results and evidence keep the hash, so the
    integrity of what was derived from them can still be stated.

    A raw response behind evidence that a finding cites is kept for as long as
    the citation lasts, because the finding rests on it. When no finding cites it
    any more (citations removed, findings deleted, or their case purged), the
    ordinary period applies again, which has usually passed by then.
    """
    cited = exists(
        select(FindingEvidence.evidence_id)
        .join(Finding, Finding.id == FindingEvidence.finding_id)
        .join(Evidence, Evidence.id == FindingEvidence.evidence_id)
        .where(Evidence.raw_sha256 == RawObject.sha256, Finding.deleted_at.is_(None))
    )
    expired = list(
        (
            await session.execute(
                select(RawObject.sha256)
                .where(RawObject.retain_until < utcnow(), ~cited)
                .limit(batch)
                .with_for_update(skip_locked=True)
            )
        ).scalars()
    )
    for sha256 in expired:
        store.delete(sha256)
    if expired:
        await session.execute(delete(RawObject).where(RawObject.sha256.in_(expired)))
    await session.commit()
    return len(expired)


async def purge_audit_events(session: AsyncSession, retention_days: int | None) -> int:
    """Delete audit events older than ``audit.retention_days`` (kept when unset).

    The audit table refuses deletes unless the transaction opts in; only this
    job does. The purge itself is recorded as a new audit event.
    """
    if retention_days is None:
        return 0
    cutoff = utcnow() - timedelta(days=retention_days)
    await session.execute(text("SET LOCAL omniosint.audit_purge = 'on'"))
    result = await session.execute(delete(AuditEvent).where(AuditEvent.occurred_at < cutoff))
    removed = int(getattr(result, "rowcount", 0) or 0)
    if removed:
        record(
            session,
            action="audit.purged",
            actor=SYSTEM_ACTOR,
            details={"removed": removed, "older_than_days": retention_days},
        )
    await session.commit()
    return removed
