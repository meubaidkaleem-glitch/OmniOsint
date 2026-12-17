"""Request and response bodies for investigations."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from omniosint.api.schemas.intel import (
    EntityOut,
    EvidenceOut,
    IntegrityOut,
    JobOut,
    RequestOut,
    ReviewOut,
    ReviewStatus,
    ScopeOut,
    SourceOut,
    VerificationOut,
)
from omniosint.indicators.classifier import MAX_INPUT_LENGTH
from omniosint.indicators.types import IndicatorType

CaseStatus = Literal[
    "draft", "planned", "running", "paused", "awaiting_review", "completed", "archived"
]
CaseRole = Literal["owner", "editor", "viewer"]
FindingStatus = Literal["candidate", "needs_review", "supported", "rejected"]
FindingKind = Literal["general", "product_observed", "vulnerability_verified"]
Severity = Literal["info", "low", "medium", "high", "critical"]
NoteTarget = Literal["investigation", "indicator", "evidence", "finding", "entity"]


class _Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------------- cases
class CaseIn(_In):
    title: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=20_000)
    objective: str | None = Field(default=None, max_length=5_000)
    tags: list[str] = Field(default_factory=list, max_length=20)
    assignee: str | None = Field(
        default=None, max_length=64, description="User id or username of the analyst assigned."
    )
    status: Literal["draft", "planned"] = "draft"


class CaseUpdateIn(_In):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=20_000)
    objective: str | None = Field(default=None, max_length=5_000)
    tags: list[str] | None = Field(default=None, max_length=20)
    assignee: str | None = Field(default=None, max_length=64)
    clear_assignee: bool = False


class StatusIn(_In):
    status: CaseStatus
    reason: str | None = Field(default=None, max_length=500)


class ReasonIn(_In):
    reason: str | None = Field(default=None, max_length=500)


class DuplicateIn(_In):
    title: str | None = Field(default=None, min_length=1, max_length=200)


class UserRefOut(BaseModel):
    id: uuid.UUID
    username: str
    display_name: str


class CaseOut(_Out):
    id: uuid.UUID
    case_ref: str
    title: str
    description: str | None
    objective: str | None
    status: CaseStatus
    status_changed_at: datetime
    tags: list[str]
    assignee: UserRefOut | None = None
    created_by: uuid.UUID | None
    duplicated_from_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
    archived_at: datetime | None
    deleted_at: datetime | None
    purge_after: datetime | None
    role: CaseRole | None = Field(
        default=None, description="The caller's role in this case, after global permissions."
    )


class CaseListOut(BaseModel):
    items: list[CaseOut]
    total: int
    offset: int
    limit: int


class CountsOut(BaseModel):
    indicators: int
    members: int
    scopes: int
    requests: int
    failed_jobs: int
    running_jobs: int
    evidence: int
    simulated_evidence: int
    findings: int
    notes: int


class MemberOut(BaseModel):
    user_id: uuid.UUID
    username: str
    display_name: str
    role: CaseRole
    added_at: datetime
    is_assignee: bool


class MemberIn(_In):
    user: str = Field(min_length=1, max_length=64, description="User id or username.")
    role: CaseRole


class IndicatorOut(_Out):
    id: uuid.UUID
    input_text: str
    type: str
    label: str
    value: str
    display: str
    entity_id: uuid.UUID | None
    readings: list[dict[str, Any]]
    note: str | None
    created_by: uuid.UUID | None
    created_at: datetime


class IndicatorIn(_In):
    input: str = Field(min_length=1, max_length=MAX_INPUT_LENGTH)
    type: IndicatorType | None = Field(
        default=None, description="The reading to use. Required when the input is ambiguous."
    )
    note: str | None = Field(default=None, max_length=2_000)


class CaseScopeIn(_In):
    scope_id: uuid.UUID


class CaseDetailOut(BaseModel):
    investigation: CaseOut
    counts: CountsOut
    members: list[MemberOut]
    scopes: list[ScopeOut]
    indicators: list[IndicatorOut]
    can_edit: bool
    can_manage: bool
    writable: bool
    collectable: bool
    next_statuses: list[CaseStatus]


# --------------------------------------------------------------------------- evidence in cases
class ResultRowOut(BaseModel):
    evidence: EvidenceOut
    entity: EntityOut
    attached: Literal["collected", "reused", "attached"]
    attached_at: datetime
    verification: ReviewStatus


class ResultListOut(BaseModel):
    items: list[ResultRowOut]
    total: int
    offset: int
    limit: int
    facets: dict[str, list[str]]


class AttachIn(_In):
    evidence_id: uuid.UUID
    note: str | None = Field(default=None, max_length=2_000)


class FindingRefOut(BaseModel):
    id: uuid.UUID
    title: str
    status: FindingStatus
    severity: Severity


class NoteOut(_Out):
    id: uuid.UUID
    target_type: NoteTarget
    target_id: uuid.UUID
    body: str
    author_id: uuid.UUID | None
    author_label: str
    created_at: datetime
    updated_at: datetime


class CaseEvidenceDetailOut(BaseModel):
    evidence: EvidenceOut
    entity: EntityOut
    source: SourceOut | None
    integrity: IntegrityOut
    attached: Literal["collected", "reused", "attached"]
    attached_at: datetime
    verification: VerificationOut
    reviews: list[ReviewOut]
    findings: list[FindingRefOut]
    notes: list[NoteOut]


# --------------------------------------------------------------------------- findings and notes
class FindingIn(_In):
    title: str = Field(min_length=1, max_length=200)
    summary: str = Field(min_length=1, max_length=20_000)
    category: str | None = Field(default=None, max_length=64)
    severity: Severity = "info"
    status: FindingStatus = "candidate"
    evidence_ids: list[uuid.UUID] = Field(default_factory=list, max_length=200)
    kind: FindingKind = Field(
        default="general",
        description=(
            "product_observed: a product or version a vulnerability affects was seen (cite "
            "the observation); vulnerability_verified: the vulnerability was confirmed (cite "
            "evidence reviewed as verified)."
        ),
    )
    vulnerability: str | None = Field(
        default=None, max_length=80, description="The vulnerability identifier (CVE-...)."
    )


class FindingUpdateIn(_In):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    summary: str | None = Field(default=None, min_length=1, max_length=20_000)
    category: str | None = Field(default=None, max_length=64)
    severity: Severity | None = None
    status: FindingStatus | None = None
    kind: FindingKind | None = None
    vulnerability: str | None = Field(default=None, max_length=80)


class FindingOut(BaseModel):
    id: uuid.UUID
    title: str
    summary: str
    category: str | None
    severity: Severity
    status: FindingStatus
    evidence_ids: list[uuid.UUID]
    cites_simulated: bool
    kind: FindingKind
    vulnerability: str | None
    verified_evidence_ids: list[uuid.UUID]
    kind_warning: str | None
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class FindingList(BaseModel):
    items: list[FindingOut]


class CiteIn(_In):
    evidence_id: uuid.UUID


class NoteIn(_In):
    body: str = Field(min_length=1, max_length=20_000)
    target_type: NoteTarget = "investigation"
    target_id: uuid.UUID | None = None


class NoteUpdateIn(_In):
    body: str = Field(min_length=1, max_length=20_000)


class NoteList(BaseModel):
    items: list[NoteOut]


# --------------------------------------------------------------------------- views
class ActivityItemOut(_Out):
    id: uuid.UUID
    occurred_at: datetime
    action: str
    outcome: str
    actor_label: str
    target_type: str | None
    target_id: str | None
    details: dict[str, Any]


class ActivityList(BaseModel):
    items: list[ActivityItemOut]
    next_cursor: str | None


class TimelineItemOut(BaseModel):
    at: datetime
    kind: Literal["observation", "collection", "finding", "status"]
    title: str
    detail: str
    ref_type: str | None
    ref_id: str | None
    simulated: bool


class TimelineOut(BaseModel):
    items: list[TimelineItemOut]


class CaseEntityOut(BaseModel):
    entity: EntityOut
    evidence: int
    first_seen: datetime | None
    last_seen: datetime | None
    from_indicator: bool
    only_simulated: bool


class CaseEntityList(BaseModel):
    items: list[CaseEntityOut]


class CaseRequestOut(BaseModel):
    request: RequestOut
    jobs: list[JobOut]


class CaseRequestList(BaseModel):
    items: list[CaseRequestOut]
    next_cursor: str | None


class CompareOut(BaseModel):
    a: dict[str, Any]
    b: dict[str, Any]
    indicators: dict[str, list[dict[str, str]]]
    entities: dict[str, list[dict[str, str]]]
    sources: dict[str, list[str]]
