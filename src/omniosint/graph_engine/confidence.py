"""Confidence, in separate dimensions, never blended into one score.

Each dimension is reported with the reason for its value. Values worked out
from the records (``method: computed``) are recomputed on every read, so they
follow new evidence and reviews; analysts can record their own assessment of
any dimension (``method: analyst``), which is kept, with its history, in
``confidence_assessments`` and shown next to the computed one.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.audit.service import Actor, RequestInfo, record
from omniosint.core.errors import NotFound, ValidationFailed
from omniosint.core.timeutil import utcnow
from omniosint.database.models import ConfidenceAssessment, EvidenceSource
from omniosint.database.models.graph import (
    CONFIDENCE_DIMENSIONS,
    CONFIDENCE_TARGETS,
    CONFIDENCE_VALUES,
)
from omniosint.database.models.intel import RELIABILITY

DIMENSION_LABELS = {
    "source_reliability": "Source reliability",
    "identity_match": "Identity match",
    "relationship": "Relationship",
    "factual_verification": "Factual verification",
    "freshness": "Freshness",
    "completeness": "Completeness",
}
FRESH = timedelta(days=30)
AGEING = timedelta(days=180)


@dataclass(frozen=True, slots=True)
class Assessment:
    dimension: str
    value: str
    rationale: str
    method: str  # "computed" or "analyst"
    assessed_by: str | None = None
    assessed_at: datetime | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "dimension": self.dimension,
            "label": DIMENSION_LABELS[self.dimension],
            "value": self.value,
            "rationale": self.rationale,
            "method": self.method,
            "assessed_by": self.assessed_by,
            "assessed_at": self.assessed_at,
        }


def freshness(last_seen: datetime | None, *, now: datetime | None = None) -> Assessment:
    if last_seen is None:
        return Assessment("freshness", "unknown", "No observation time is recorded.", "computed")
    age = (now or utcnow()) - last_seen
    days = max(0, age.days)
    if age <= FRESH:
        value = "high"
    elif age <= AGEING:
        value = "medium"
    else:
        value = "low"
    return Assessment("freshness", value, f"Last observed {days} day(s) ago.", "computed")


def source_reliability(sources: Sequence[str], reliability: Mapping[str, str]) -> Assessment:
    if not sources:
        return Assessment("source_reliability", "unknown", "No source reports it.", "computed")
    rated = {source: reliability.get(source, "unassessed") for source in sources}
    assessed = [value for value in rated.values() if value != "unassessed"]
    listing = ", ".join(f"{source} ({value})" for source, value in sorted(rated.items()))
    if not assessed:
        return Assessment(
            "source_reliability",
            "unknown",
            f"No source's reliability has been assessed: {listing}.",
            "computed",
        )
    best = next(value for value in ("high", "medium", "low") if value in assessed)
    return Assessment("source_reliability", best, f"Best assessed source: {listing}.", "computed")


def relationship_strength(status: str, independent: int) -> Assessment:
    if status == "derived":
        return Assessment(
            "relationship", "high", "It follows from the identifiers themselves.", "computed"
        )
    if status == "verified":
        return Assessment(
            "relationship", "high", "An analyst verified it against evidence.", "computed"
        )
    if status == "supported":
        return Assessment(
            "relationship", "medium", f"{independent} independent sources report it.", "computed"
        )
    if status == "observed":
        return Assessment("relationship", "low", "One source reports it.", "computed")
    if status == "rejected":
        return Assessment("relationship", "low", "An analyst rejected it.", "computed")
    return Assessment(
        "relationship",
        "low",
        "It is a candidate, disputed or awaiting review.",
        "computed",
    )


def factual_verification(verified: int, evidence: int) -> Assessment:
    if verified:
        return Assessment(
            "factual_verification",
            "high",
            f"{verified} piece(s) of evidence behind it were reviewed as verified.",
            "computed",
        )
    if evidence:
        return Assessment(
            "factual_verification",
            "low",
            "None of the evidence behind it has been reviewed as verified.",
            "computed",
        )
    return Assessment("factual_verification", "unknown", "No evidence is linked.", "computed")


async def reliability_of(session: AsyncSession) -> dict[str, str]:
    rows = await session.execute(select(EvidenceSource.id, EvidenceSource.reliability))
    return dict(rows.all())


async def analyst_assessments(
    session: AsyncSession, target_type: str, target_ids: Sequence[str]
) -> dict[str, dict[str, Assessment]]:
    """The latest analyst assessment of each dimension, per target."""
    if not target_ids:
        return {}
    rows = await session.execute(
        select(ConfidenceAssessment)
        .where(
            ConfidenceAssessment.target_type == target_type,
            ConfidenceAssessment.target_id.in_(list(target_ids)),
        )
        .order_by(ConfidenceAssessment.assessed_at.asc(), ConfidenceAssessment.id.asc())
    )
    found: dict[str, dict[str, Assessment]] = {}
    for row in rows.scalars():
        found.setdefault(row.target_id, {})[row.dimension] = Assessment(
            row.dimension,
            row.value,
            row.rationale,
            "analyst",
            row.assessed_by_label,
            row.assessed_at,
        )
    return found


async def record_assessment(
    session: AsyncSession,
    *,
    target_type: str,
    target_id: str,
    dimension: str,
    value: str,
    rationale: str,
    actor: Actor,
    investigation_id: uuid.UUID | None = None,
    request: RequestInfo | None = None,
) -> ConfidenceAssessment:
    """Record an analyst's assessment (append-only). Does not commit."""
    if target_type not in CONFIDENCE_TARGETS:
        raise ValidationFailed("Unknown target type.")
    if dimension not in CONFIDENCE_DIMENSIONS:
        raise ValidationFailed(
            f"The dimension must be one of: {', '.join(CONFIDENCE_DIMENSIONS)}.",
            details=[{"field": "dimension", "message": "Unknown dimension."}],
        )
    if value not in CONFIDENCE_VALUES:
        raise ValidationFailed(
            f"The value must be one of: {', '.join(CONFIDENCE_VALUES)}.",
            details=[{"field": "value", "message": "Unknown value."}],
        )
    text = (rationale or "").strip()
    if not 3 <= len(text) <= 4_000:
        raise ValidationFailed(
            "Say why (3 to 4000 characters).",
            details=[{"field": "rationale", "message": "Give the reason for the assessment."}],
        )
    row = ConfidenceAssessment(
        target_type=target_type,
        target_id=target_id,
        dimension=dimension,
        value=value,
        rationale=text,
        investigation_id=investigation_id,
        assessed_by_id=actor.user_id,
        assessed_by_label=actor.label,
    )
    session.add(row)
    record(
        session,
        action="confidence.assessed",
        actor=actor,
        target_type=target_type,
        target_id=target_id,
        request=request,
        details={"dimension": dimension, "value": value},
        investigation_id=investigation_id,
    )
    return row


async def set_source_reliability(
    session: AsyncSession,
    source_id: str,
    value: str,
    rationale: str,
    *,
    actor: Actor,
    request: RequestInfo | None = None,
) -> EvidenceSource:
    """An administrator's assessment of a source's reliability. Commits."""
    if value not in RELIABILITY:
        raise ValidationFailed(
            f"The reliability must be one of: {', '.join(RELIABILITY)}.",
            details=[{"field": "value", "message": "Unknown reliability."}],
        )
    source = await session.get(EvidenceSource, source_id, with_for_update=True)
    if source is None:
        raise NotFound("The source was not found.")
    await record_assessment(
        session,
        target_type="source",
        target_id=source_id,
        dimension="source_reliability",
        value="unknown" if value == "unassessed" else value,
        rationale=rationale,
        actor=actor,
        request=request,
    )
    source.reliability = value
    await session.commit()
    return source
