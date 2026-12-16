"""Intelligence modules and entity profiles (Phase 4)."""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select

from omniosint.api.deps import IntelDep, SessionDep, caller_of, permission_doc, require
from omniosint.api.schemas.common import ERROR_RESPONSES
from omniosint.api.schemas.intel import EntityOut
from omniosint.api.schemas.intelligence import (
    ColumnOut,
    CoverageOut,
    FactOut,
    ModuleList,
    ModuleOut,
    ModuleProviderOut,
    ProfileModuleOut,
    ProfileOut,
    RowOut,
    SectionOut,
    TableOut,
)
from omniosint.auth.permissions import Permission
from omniosint.auth.service import Principal
from omniosint.cases.access import visibility_for
from omniosint.core.errors import NotFound, ValidationFailed
from omniosint.database.models import Entity
from omniosint.evidence import entities as entity_registry
from omniosint.indicators.types import EntityType
from omniosint.intelligence.modules import MODULES, Module, module_named
from omniosint.intelligence.profile import Profile, build_profile, entity_by_key
from omniosint.providers.registry import ProviderRegistry

router = APIRouter(prefix="/intelligence", tags=["intelligence"])

CanRead = Annotated[Principal, Depends(require(Permission.EVIDENCE_READ))]
_ERRORS: dict[int | str, dict[str, Any]] = {401: ERROR_RESPONSES[401], 403: ERROR_RESPONSES[403]}
_ONE: dict[int | str, dict[str, Any]] = {**_ERRORS, 404: ERROR_RESPONSES[404]}


def _providers(registry: ProviderRegistry, module: Module) -> list[ModuleProviderOut]:
    result: list[ModuleProviderOut] = []
    seen: set[str] = set()
    for indicator_type in module.indicator_types:
        for option in registry.options_for(indicator_type):
            state, capability = option.provider, option.capability
            if state.simulated or capability.id in seen or state.metadata is None:
                continue
            if not module.uses(state.metadata.category):
                continue
            seen.add(capability.id)
            result.append(
                ModuleProviderOut(
                    provider_id=state.id,
                    provider_name=state.name,
                    capability_id=capability.id,
                    capability_name=capability.name,
                    description=capability.description,
                    status=state.status,
                    message=state.message,
                    uses_network=state.metadata.uses_network,
                    verified_live=state.metadata.verified_live,
                    cost=capability.cost.as_dict(),
                )
            )
    return result


@router.get(
    "/modules",
    response_model=ModuleList,
    summary="The intelligence modules",
    description=(
        "Each module with the indicator and entity types it serves and the provider "
        "capabilities that collect for it, with their real status."
    ),
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses=_ERRORS,
)
async def list_modules(_principal: CanRead, intel: IntelDep) -> ModuleList:
    return ModuleList(
        items=[
            ModuleOut(
                key=module.key,
                title=module.title,
                section=module.section,
                summary=module.summary,
                entity_types=[item.value for item in module.entity_types],
                indicator_types=[item.value for item in module.indicator_types],
                caveats=list(module.caveats),
                providers=_providers(intel.registry, module),
            )
            for module in MODULES
        ],
        offline_mode=intel.settings.collection.offline_mode,
    )


def profile_out(profile: Profile) -> ProfileOut:
    return ProfileOut(
        entity=EntityOut.model_validate(profile.entity),
        module=ProfileModuleOut(
            key=profile.module.key, title=profile.module.title, section=profile.module.section
        ),
        sections=[
            SectionOut(
                key=section.key,
                title=section.title,
                description=section.description,
                facts=[
                    FactOut(
                        label=fact.label,
                        value=fact.value,
                        evidence_ids=fact.evidence,
                        derived=fact.derived,
                        tone=fact.tone,
                    )
                    for fact in section.facts
                ],
                table=TableOut(
                    columns=[
                        ColumnOut(key=key, label=label) for key, label in section.table.columns
                    ],
                    rows=[
                        RowOut(cells=cells, evidence_ids=evidence)
                        for cells, evidence in section.table.rows
                    ],
                )
                if section.table is not None
                else None,
                note=section.note,
            )
            for section in profile.sections
        ],
        caveats=profile.caveats,
        coverage=[
            CoverageOut(
                provider_id=item.provider_id,
                provider_name=item.provider_name,
                capability_id=item.capability_id,
                capability_name=item.capability_name,
                status=item.status,
                message=item.message,
                last_collected_at=item.last_collected_at,
            )
            for item in profile.coverage
        ],
        simulated_left_out=profile.simulated_left_out,
        generated_at=profile.generated_at,
    )


def _module(key: str | None) -> Module | None:
    if key is None:
        return None
    chosen = module_named(key)
    if chosen is None:
        raise ValidationFailed(
            f"Unknown module {key!r}.",
            details=[{"field": "module", "message": "Unknown module."}],
        )
    return chosen


async def _profile(
    entity: Entity, principal: Principal, session: Any, intel: Any, module: Module | None = None
) -> ProfileOut:
    visibility = await visibility_for(session, caller_of(principal))
    profile = await build_profile(
        session, entity, visibility=visibility, registry=intel.registry, module=module
    )
    if profile is None:
        raise NotFound("No intelligence module covers this kind of entity yet.")
    return profile_out(profile)


@router.get(
    "/profiles/{entity_id}",
    response_model=ProfileOut,
    summary="The profile of an entity",
    description=(
        "What the evidence you may see says about one entity, section by section. Every "
        "statement cites its evidence; statements worked out from the evidence say how. "
        "Simulated evidence is left out and counted. `module` chooses among the modules "
        "that cover the entity (an IP address's main profile, or its internet exposure); "
        "the main one by default."
    ),
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses=_ONE,
)
async def get_profile(
    entity_id: uuid.UUID,
    principal: CanRead,
    session: SessionDep,
    intel: IntelDep,
    module: Annotated[str | None, Query(max_length=32)] = None,
) -> ProfileOut:
    chosen = _module(module)
    visibility = await visibility_for(session, caller_of(principal))
    entity = await entity_registry.get_entity(session, entity_id, visibility=visibility)
    return await _profile(entity, principal, session, intel, chosen)


@router.get(
    "/profiles",
    response_model=ProfileOut,
    summary="Find an entity's profile by module and value",
    description=(
        "The profile of the entity a module would record for `value` (for example "
        "module=domain, value=example.com). 404 when nothing is known about it yet."
    ),
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses=_ONE,
)
async def find_profile(
    principal: CanRead,
    session: SessionDep,
    intel: IntelDep,
    module: Annotated[str, Query(max_length=32)],
    value: Annotated[str, Query(min_length=1, max_length=2048)],
) -> ProfileOut:
    chosen = _module(module)
    assert chosen is not None
    visibility = await visibility_for(session, caller_of(principal))
    for entity_type in chosen.entity_types:
        entity = await entity_by_key(session, EntityType(entity_type), value)
        if entity is None:
            continue
        visible = (
            await session.execute(
                select(Entity.id).where(Entity.id == entity.id, visibility.entities())
            )
        ).scalar_one_or_none()
        if visible is not None:
            return await _profile(entity, principal, session, intel, chosen)
    raise NotFound("Nothing is known about this yet: collect it first.")
