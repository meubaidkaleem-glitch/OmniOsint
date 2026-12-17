"""Request and response bodies of the graph API (Phase 7)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Decision = Literal["verified", "conflicting", "rejected", "needs_review", "cleared"]
Dimension = Literal[
    "source_reliability",
    "identity_match",
    "relationship",
    "factual_verification",
    "freshness",
    "completeness",
]
ConfidenceValue = Literal["high", "medium", "low", "unknown"]


class AliasOut(BaseModel):
    id: str
    label: str
    type: str


class GraphNodeOut(BaseModel):
    id: str
    type: str
    type_label: str
    key: str
    label: str
    simulated: bool
    seed: bool
    depth: int
    first_seen: datetime | None
    last_seen: datetime | None
    aliases: list[AliasOut]
    degree: int


class GraphEdgeOut(BaseModel):
    id: str = Field(description="A relationship id, or `derived:...` for an identifier edge.")
    relationship_ids: list[str]
    source: str
    target: str
    type: str
    label: str
    inverse_label: str
    description: str | None
    status: str = Field(
        description=(
            "derived, candidate, observed, supported, verified, needs_review, conflicting "
            "or rejected"
        )
    )
    status_label: str
    confirmed: bool = Field(description="Verified by an analyst against verified evidence.")
    reason: str
    basis: Literal["evidence", "analyst", "identifier"]
    inferred: bool
    evidence_count: int
    sources: list[str]
    independent_sources: int
    first_seen: datetime | None
    last_seen: datetime | None
    simulated: bool
    evidence_ids: list[str]
    decision: str | None


class GraphStatsOut(BaseModel):
    nodes: int
    edges: int
    node_types: dict[str, int]
    edge_statuses: dict[str, int]
    relation_types: dict[str, int]
    components: int
    simulated_nodes: int


class GraphFiltersOut(BaseModel):
    entity_types: list[str]
    relation_types: list[str]
    statuses: list[str]
    include_rejected: bool
    include_derived: bool
    min_independent_sources: int


class GraphOut(BaseModel):
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]
    stats: GraphStatsOut
    truncated: bool
    notes: list[str]
    filters: GraphFiltersOut


class PathOut(BaseModel):
    paths: list[list[str]] = Field(
        description="Each path alternates node and edge ids, from the first entity to the second."
    )
    graph: GraphOut
    explored: int
    limited: bool


class RelationTypeOut(BaseModel):
    name: str
    label: str
    inverse: str
    inferred: bool
    analyst: bool
    structural: bool
    description: str | None


class RelationTypeList(BaseModel):
    items: list[RelationTypeOut]
    statuses: dict[str, str]


class EndOut(BaseModel):
    id: str
    type: str
    label: str
    simulated: bool


class EdgeEvidenceOut(BaseModel):
    id: str
    kind: str
    source_id: str
    entity_id: str
    observed_at: datetime | None
    collected_at: datetime
    source_url: str | None
    simulated: bool
    verification: str


class AssertionOut(BaseModel):
    id: str
    investigation_id: str | None
    note: str | None
    created_by: str | None
    created_at: datetime


class RelationshipReviewOut(BaseModel):
    id: str
    relationship_id: str
    decision: str
    rationale: str
    evidence_ids: list[str]
    reviewer: str
    reviewed_at: datetime


class AssessmentOut(BaseModel):
    dimension: str
    label: str
    value: str
    rationale: str
    method: Literal["computed", "analyst"]
    assessed_by: str | None
    assessed_at: datetime | None


class ConfidenceOut(BaseModel):
    computed: list[AssessmentOut]
    analyst: list[AssessmentOut]


class RelationshipDetailOut(BaseModel):
    edge: GraphEdgeOut
    source: EndOut
    target: EndOut
    evidence: list[EdgeEvidenceOut]
    assertions: list[AssertionOut]
    reviews: list[RelationshipReviewOut]
    confidence: ConfidenceOut


class AssertIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_entity_id: uuid.UUID
    target_entity_id: uuid.UUID
    type: str = Field(min_length=1, max_length=64)
    note: str = Field(min_length=3, max_length=4000)


class AssertOut(BaseModel):
    id: uuid.UUID
    status: str


class RelationshipReviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Decision
    rationale: str = Field(min_length=3, max_length=4000)
    evidence_ids: list[uuid.UUID] = Field(default_factory=list, max_length=20)


class AssessIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dimension: Dimension
    value: ConfidenceValue
    rationale: str = Field(min_length=3, max_length=4000)


class MergeCandidateEntityOut(BaseModel):
    id: str
    type: str
    label: str


class MergeCandidateOut(BaseModel):
    id: str
    a: MergeCandidateEntityOut
    b: MergeCandidateEntityOut
    rule: str
    rule_label: str
    features: dict[str, Any]
    status: str
    proposed_by: str
    proposed_at: datetime
    rationale: str | None
    survivor_id: str | None
    reviewed_by: str | None
    reviewed_at: datetime | None


class MergeCandidateList(BaseModel):
    items: list[MergeCandidateOut]
    can_resolve: bool


class ProposeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entity_a_id: uuid.UUID
    entity_b_id: uuid.UUID
    rationale: str = Field(min_length=3, max_length=4000)


class DecideIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["merge", "reject"]
    rationale: str = Field(min_length=3, max_length=4000)
    survivor_id: uuid.UUID | None = None
    evidence_ids: list[uuid.UUID] = Field(default_factory=list, max_length=20)


class UnmergeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rationale: str = Field(min_length=3, max_length=4000)


class UnmergeOut(BaseModel):
    id: uuid.UUID
    merged_into_id: uuid.UUID | None


class SnapshotIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str = Field(min_length=1, max_length=200)
    depth: int = Field(default=1, ge=0, le=3)
    case_only: bool = True
    include_simulated: bool = True
    include_rejected: bool = False
    include_derived: bool = True
    entity_types: list[str] = Field(default_factory=list, max_length=40)
    relation_types: list[str] = Field(default_factory=list, max_length=100)
    statuses: list[str] = Field(default_factory=list, max_length=10)
    positions: dict[str, dict[str, float]] = Field(default_factory=dict)


class SnapshotOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    investigation_id: uuid.UUID
    label: str
    stats: dict[str, Any]
    created_by_label: str
    created_at: datetime


class SnapshotDetailOut(SnapshotOut):
    content: dict[str, Any]


class SnapshotList(BaseModel):
    items: list[SnapshotOut]


class ReliabilityIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reliability: Literal["unassessed", "high", "medium", "low"]
    rationale: str = Field(min_length=3, max_length=4000)
