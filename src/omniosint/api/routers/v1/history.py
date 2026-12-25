"""Historical intelligence (Phase 11): an entity's observations over time and
what changed between two of them. Reading needs ``evidence:read`` and uses
only evidence the caller may see."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from omniosint.api.deps import SessionDep, caller_of, permission_doc, require
from omniosint.api.schemas.common import ERROR_RESPONSES
from omniosint.auth.permissions import Permission
from omniosint.auth.service import Principal
from omniosint.cases.access import visibility_for
from omniosint.history import service

router = APIRouter(prefix="/history", tags=["history"])

CanRead = Annotated[Principal, Depends(require(Permission.EVIDENCE_READ))]

NOTE = (
    "A change means the source reported something different from its previous "
    "observation, not that the thing itself changed at that moment: it may have changed "
    "at any time between the two collections. Values that differ on every collection, "
    "such as a DNS answer's remaining TTL or the resolver used, are shown as context."
)


def _errors(*codes: int) -> dict[int | str, dict[str, Any]]:
    return {code: ERROR_RESPONSES[code] for code in codes}


class HistoryPointOut(BaseModel):
    evidence_id: uuid.UUID
    collected_at: datetime
    observed_at: datetime | None
    fingerprint: str = Field(description="Equal fingerprints mean the same observation.")
    changed: bool = Field(description="Differs from the previous observation in this series.")
    is_simulated: bool


class HistorySeriesOut(BaseModel):
    provider: str
    source_id: str
    kind: str
    observations: int
    changes: int
    points: list[HistoryPointOut] = Field(description="Oldest first; at most 100.")


class HistoryEntityOut(BaseModel):
    id: uuid.UUID
    type: str
    display_name: str
    is_simulated: bool


class HistoryTimelineOut(BaseModel):
    entity: HistoryEntityOut
    first_seen: datetime | None
    last_seen: datetime | None
    series: list[HistorySeriesOut]
    truncated: bool = Field(description="Only the newest 1000 observations were read.")
    note: str


class HistorySideOut(BaseModel):
    evidence_id: uuid.UUID
    provider: str
    source_id: str
    kind: str
    collected_at: datetime
    observed_at: datetime | None
    is_simulated: bool


class HistoryChangeOut(BaseModel):
    path: str = Field(description="Where in the attributes; [] marks a list item.")
    change: Literal["added", "removed", "changed"]
    before: Any = None
    after: Any = None


class HistoryRelatedOut(BaseModel):
    type: str
    value: str
    relation: str


class HistoryComparisonOut(BaseModel):
    earlier: HistorySideOut
    later: HistorySideOut
    unchanged: bool
    summary: str
    changes: list[HistoryChangeOut]
    context: list[HistoryChangeOut] = Field(
        description="Differences in values that change on every collection."
    )
    related_added: list[HistoryRelatedOut]
    related_removed: list[HistoryRelatedOut]
    notes: list[str]
    note: str


def comparison_out(compared: service.Compared) -> HistoryComparisonOut:
    body = compared.comparison.to_json()
    return HistoryComparisonOut(
        earlier=HistorySideOut(**service.side(compared.earlier)),
        later=HistorySideOut(**service.side(compared.later)),
        notes=compared.notes,
        note=NOTE,
        **body,
    )


@router.get(
    "/entities/{entity_id}",
    response_model=HistoryTimelineOut,
    summary="An entity's observations over time",
    description=(
        "Observations grouped by source and kind, oldest first, each marked if it differs "
        "from the one before it."
    ),
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses=_errors(401, 403, 404),
)
async def entity_timeline(
    entity_id: uuid.UUID,
    principal: CanRead,
    session: SessionDep,
    include_simulated: bool = True,
) -> HistoryTimelineOut:
    visibility = await visibility_for(session, caller_of(principal))
    found = await service.timeline(
        session, entity_id, visibility=visibility, include_simulated=include_simulated
    )
    return HistoryTimelineOut(
        entity=HistoryEntityOut(
            id=found.entity.id,
            type=found.entity.type,
            display_name=found.entity.display_name,
            is_simulated=found.entity.is_simulated,
        ),
        first_seen=found.first_seen,
        last_seen=found.last_seen,
        series=[
            HistorySeriesOut(
                provider=item.provider,
                source_id=item.source_id,
                kind=item.kind,
                observations=len(item.points),
                changes=item.changes,
                points=[
                    HistoryPointOut(
                        evidence_id=point.evidence_id,
                        collected_at=point.collected_at,
                        observed_at=point.observed_at,
                        fingerprint=point.fingerprint,
                        changed=point.changed,
                        is_simulated=point.is_simulated,
                    )
                    for point in item.points
                ],
            )
            for item in found.series
        ],
        truncated=found.truncated,
        note=NOTE,
    )


@router.get(
    "/compare",
    response_model=HistoryComparisonOut,
    summary="Compare two observations",
    description=(
        "What changed between two observations of the same entity. The earlier one is "
        "whichever was collected first, whatever the order given. Each side shows its "
        "source and when it was collected."
    ),
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses=_errors(401, 403, 404, 422),
)
async def compare(
    principal: CanRead,
    session: SessionDep,
    earlier: Annotated[uuid.UUID, Query(description="An evidence id.")],
    later: Annotated[uuid.UUID, Query(description="Another evidence id of the same entity.")],
) -> HistoryComparisonOut:
    visibility = await visibility_for(session, caller_of(principal))
    return comparison_out(
        await service.compare_evidence(session, earlier, later, visibility=visibility)
    )
