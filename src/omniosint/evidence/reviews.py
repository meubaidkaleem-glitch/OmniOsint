"""Verification reviews of evidence.

Evidence is never changed, so an analyst's verification is recorded as a new,
append-only review, and the current status of a piece of evidence is its
latest review. Reviews are global: verifying an observation is a statement
about the observation, whichever case it is looked at from.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.audit.service import Actor, RequestInfo, record
from omniosint.core.errors import Conflict, ValidationFailed
from omniosint.database.models import Evidence, EvidenceReview
from omniosint.database.models.case import REVIEW_STATUSES

REVIEW_LABELS = {
    "unverified": "Unverified",
    "corroborated": "Corroborated",
    "verified": "Verified",
    "disputed": "Disputed",
}


@dataclass(frozen=True, slots=True)
class Verification:
    status: str
    reviewed_at: datetime | None
    reviewer: str | None


async def review_evidence(
    session: AsyncSession,
    evidence: Evidence,
    status: str,
    rationale: str,
    *,
    actor: Actor,
    investigation_id: uuid.UUID | None = None,
    request: RequestInfo | None = None,
) -> EvidenceReview:
    """Record a review. Commits."""
    if status not in REVIEW_STATUSES:
        raise ValidationFailed(
            f"The status must be one of: {', '.join(REVIEW_STATUSES)}.",
            details=[{"field": "status", "message": "Unknown review status."}],
        )
    text = (rationale or "").strip()
    if not 3 <= len(text) <= 4_000:
        raise ValidationFailed(
            "Say why (3 to 4000 characters).",
            details=[{"field": "rationale", "message": "Give the reason for the review."}],
        )
    if evidence.is_simulated:
        raise Conflict("Simulated evidence describes nothing real; it cannot be reviewed.")
    review = EvidenceReview(
        evidence_id=evidence.id,
        investigation_id=investigation_id,
        status=status,
        rationale=text,
        reviewer_id=actor.user_id,
        reviewer_label=actor.label,
    )
    session.add(review)
    record(
        session,
        action="evidence.reviewed",
        actor=actor,
        target_type="evidence",
        target_id=evidence.id,
        request=request,
        details={"status": status},
        investigation_id=investigation_id,
    )
    await session.commit()
    return review


async def reviews_for(session: AsyncSession, evidence_id: uuid.UUID) -> list[EvidenceReview]:
    rows = await session.execute(
        select(EvidenceReview)
        .where(EvidenceReview.evidence_id == evidence_id)
        .order_by(EvidenceReview.reviewed_at.desc(), EvidenceReview.id.desc())
    )
    return list(rows.scalars())


async def current_verification(
    session: AsyncSession, evidence: Sequence[Evidence]
) -> dict[uuid.UUID, Verification]:
    """The latest review of each piece of evidence, or its recorded status if none."""
    result = {
        item.id: Verification(item.verification_status, item.verified_at, None) for item in evidence
    }
    if not result:
        return result
    latest = (
        select(
            EvidenceReview.evidence_id,
            func.max(EvidenceReview.reviewed_at).label("at"),
        )
        .where(EvidenceReview.evidence_id.in_(list(result)))
        .group_by(EvidenceReview.evidence_id)
        .subquery()
    )
    rows = await session.execute(
        select(EvidenceReview).join(
            latest,
            (latest.c.evidence_id == EvidenceReview.evidence_id)
            & (latest.c.at == EvidenceReview.reviewed_at),
        )
    )
    for review in rows.scalars():
        result[review.evidence_id] = Verification(
            review.status, review.reviewed_at, review.reviewer_label
        )
    return result
