"""Schemas of the intelligence module endpoints (Phase 4)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from omniosint.api.schemas.intel import EntityOut


class ModuleProviderOut(BaseModel):
    provider_id: str
    provider_name: str
    capability_id: str
    capability_name: str
    description: str
    status: str
    message: str
    uses_network: bool
    verified_live: bool = Field(
        description="Whether the adapter was run against the live service; adapters built "
        "from documentation alone say false."
    )
    cost: dict[str, Any] = Field(description="Declared cost per call: kind, credits, note.")


class ModuleOut(BaseModel):
    key: str
    title: str
    section: str
    summary: str
    entity_types: list[str]
    indicator_types: list[str]
    caveats: list[str]
    providers: list[ModuleProviderOut]


class ModuleList(BaseModel):
    items: list[ModuleOut]
    offline_mode: bool = Field(
        description="True when no provider may contact a network service in this installation."
    )


class FactOut(BaseModel):
    label: str
    value: Any = Field(
        description="Text, a number, or {text, url} for a link to an http(s) address."
    )
    evidence_ids: list[uuid.UUID]
    derived: str | None = Field(
        default=None,
        description="How the statement was worked out, when no source states it directly.",
    )
    tone: Literal["good", "warn", "bad"] | None = None


class ColumnOut(BaseModel):
    key: str
    label: str


class RowOut(BaseModel):
    cells: dict[str, Any]
    evidence_ids: list[uuid.UUID]


class TableOut(BaseModel):
    columns: list[ColumnOut]
    rows: list[RowOut]


class SectionOut(BaseModel):
    key: str
    title: str
    description: str | None
    facts: list[FactOut]
    table: TableOut | None
    note: str | None


class CoverageOut(BaseModel):
    provider_id: str
    provider_name: str
    capability_id: str
    capability_name: str
    status: Literal["collected", "not_collected", "unavailable"]
    message: str
    last_collected_at: datetime | None


class ProfileModuleOut(BaseModel):
    key: str
    title: str
    section: str


class ProfileOut(BaseModel):
    entity: EntityOut
    module: ProfileModuleOut
    sections: list[SectionOut]
    caveats: list[str]
    coverage: list[CoverageOut]
    simulated_left_out: int = Field(
        description="Simulated observations about this entity, which a profile never uses."
    )
    generated_at: datetime
