"""Providers: the catalogue, the installed adapters and their health.

The catalogue lists everything planned. Adapters are the code that can collect,
with their real state. Credentials (Phase 5) are set and removed here by an
administrator; their values go to the protected secret store and are never
returned, logged or audited.
"""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select

from omniosint.api.deps import (
    ActivePrincipalDep,
    IntelDep,
    RequestInfoDep,
    SessionDep,
    permission_doc,
    require,
)
from omniosint.api.schemas.common import ERROR_RESPONSES, ErrorResponse
from omniosint.api.schemas.intel import (
    AdapterList,
    AdapterOut,
    CapabilityOut,
    CredentialOut,
    CredentialSet,
    HealthOut,
)
from omniosint.api.schemas.system import CategoryOut, ProviderCounts, ProviderList, ProviderOut
from omniosint.audit.service import record
from omniosint.auth.permissions import Permission
from omniosint.auth.service import Principal
from omniosint.collection.runtime import IntelRuntime
from omniosint.core.errors import NotFound, ValidationFailed
from omniosint.core.secrets import SecretStoreError
from omniosint.core.timeutil import utcnow
from omniosint.database.models import Provider, ProviderUsage
from omniosint.providers.base import ProviderMetadata
from omniosint.providers.catalog import CATEGORY_LABELS, load_catalogue

router = APIRouter(prefix="/providers", tags=["providers"])

CanReadCollection = Annotated[Principal, Depends(require(Permission.COLLECTION_READ))]
CanRunCollection = Annotated[Principal, Depends(require(Permission.COLLECTION_RUN))]
CanManageSystem = Annotated[Principal, Depends(require(Permission.SYSTEM_MANAGE))]


def credentials_of(metadata: ProviderMetadata, configured: set[str]) -> list[CredentialOut]:
    help_text = dict(metadata.credential_help)
    return [
        CredentialOut(
            name=name, required=required, configured=name in configured, help=help_text.get(name)
        )
        for names, required in (
            (metadata.credential_names, True),
            (metadata.optional_credential_names, False),
        )
        for name in names
    ]


@router.get(
    "",
    response_model=ProviderList,
    summary="List the provider catalogue",
    description=(
        "The inventory of data sources and tools the platform is designed to "
        "integrate, each with its real status. `counts` and `categories` describe the "
        "whole catalogue, not only the filtered items."
    ),
    responses={401: ERROR_RESPONSES[401]},
)
async def list_providers(
    _principal: ActivePrincipalDep,
    category: Annotated[str | None, Query(max_length=48)] = None,
    status: Annotated[Literal["planned", "available", "excluded"] | None, Query()] = None,
    q: Annotated[
        str | None, Query(max_length=96, description="Matches name, identifier or notes.")
    ] = None,
) -> ProviderList:
    catalogue = load_catalogue()
    needle = q.strip().lower() if q else ""
    items = [
        provider
        for provider in catalogue.providers
        if (category is None or provider.category == category)
        and (status is None or provider.status == status)
        and (
            not needle
            or needle in provider.name.lower()
            or needle in provider.id
            or needle in provider.notes.lower()
        )
    ]
    per_category: dict[str, int] = {}
    for provider in catalogue.providers:
        per_category[provider.category] = per_category.get(provider.category, 0) + 1
    return ProviderList(
        items=[ProviderOut.from_entry(provider) for provider in items],
        counts=ProviderCounts(total=len(catalogue.providers), **catalogue.status_counts()),
        categories=[
            CategoryOut(key=key, label=label, count=per_category[key])
            for key, label in CATEGORY_LABELS.items()
            if key in per_category
        ],
    )


@router.get(
    "/adapters",
    response_model=AdapterList,
    summary="List installed adapters and their state",
    description=(
        "Adapters are the code that can collect. Each has its real status, circuit "
        "breaker state, capabilities and today's usage."
    ),
    openapi_extra=permission_doc(Permission.COLLECTION_READ),
    responses={401: ERROR_RESPONSES[401], 403: ERROR_RESPONSES[403], 503: ERROR_RESPONSES[503]},
)
async def list_adapters(
    _principal: CanReadCollection, intel: IntelDep, session: SessionDep
) -> AdapterList:
    today = utcnow().date()
    usage_rows = (
        await session.execute(
            select(
                ProviderUsage.provider_id,
                func.sum(ProviderUsage.requests),
                func.sum(ProviderUsage.failures),
                func.sum(ProviderUsage.cache_hits),
                func.sum(ProviderUsage.credits),
            )
            .where(ProviderUsage.day == today)
            .group_by(ProviderUsage.provider_id)
        )
    ).all()
    usage = {
        row[0]: {
            "day": today.isoformat(),
            "requests": int(row[1] or 0),
            "failures": int(row[2] or 0),
            "cache_hits": int(row[3] or 0),
            "credits": float(row[4] or 0),
        }
        for row in usage_rows
    }
    try:
        configured = set(intel.secrets.names())
    except SecretStoreError:  # an unreadable store reads as nothing configured
        configured = set()
    rows = {row.id: row for row in (await session.execute(select(Provider))).scalars()}
    items = []
    for state in intel.registry.states():
        metadata = state.metadata
        if metadata is None:
            continue
        row = rows.get(state.id)
        items.append(
            AdapterOut(
                id=state.id,
                name=state.name,
                category=metadata.category,
                version=metadata.version,
                description=metadata.description,
                status=state.status,
                message=state.message,
                simulated=metadata.simulated,
                verified_live=metadata.verified_live,
                requires_credentials=metadata.requires_credentials,
                missing_credentials=list(state.missing_credentials),
                credentials=credentials_of(metadata, configured),
                last_health=row.last_health if row is not None else None,
                last_health_at=row.last_health_at if row is not None else None,
                circuit=intel.manager.circuit.state(state.id),
                rate_limit={
                    "requests": metadata.rate_limit.requests,
                    "per_seconds": metadata.rate_limit.per_seconds,
                    "burst": metadata.rate_limit.capacity,
                },
                capabilities=[
                    CapabilityOut(
                        id=capability.id,
                        name=capability.name,
                        description=capability.description,
                        accepts=sorted(capability.accepts),
                        operation=capability.operation.value,
                        active=capability.active,
                        cost=capability.cost.as_dict(),
                        cache_ttl_seconds=capability.cache_ttl_seconds,
                        timeout_seconds=capability.timeout_seconds,
                        max_pages=capability.max_pages,
                    )
                    for capability in metadata.capabilities
                ],
                usage_today=usage.get(
                    state.id,
                    {
                        "day": today.isoformat(),
                        "requests": 0,
                        "failures": 0,
                        "cache_hits": 0,
                        "credits": 0.0,
                    },
                ),
            )
        )
    return AdapterList(items=items)


@router.post(
    "/{provider_id}/health",
    response_model=HealthOut,
    summary="Run a provider's health check",
    description="Only adapters can be checked; catalogue entries report their planned status.",
    openapi_extra=permission_doc(Permission.COLLECTION_RUN),
    responses={401: ERROR_RESPONSES[401], 403: ERROR_RESPONSES[403], 503: ERROR_RESPONSES[503]},
)
async def health_check(
    provider_id: str,
    principal: CanRunCollection,
    intel: IntelDep,
    session: SessionDep,
    info: RequestInfoDep,
) -> HealthOut:
    result = await intel.manager.health(provider_id)
    row = await session.get(Provider, provider_id)
    if row is not None:
        row.last_health = result.model_dump(mode="json")
        row.last_health_at = utcnow()
    record(
        session,
        action="provider.health_checked",
        actor=principal.actor,
        target_type="provider",
        target_id=provider_id,
        request=info,
        details={"status": result.status},
    )
    await session.commit()
    return HealthOut(
        status=result.status,
        detail=result.detail,
        latency_ms=result.latency_ms,
        quota=result.quota.model_dump(mode="json") if result.quota else None,
    )


@router.get(
    "/{provider_id}",
    response_model=ProviderOut,
    summary="Get one catalogue entry",
    responses={401: ERROR_RESPONSES[401], 404: {"model": ErrorResponse}},
)
async def get_provider(provider_id: str, _principal: ActivePrincipalDep) -> ProviderOut:
    entry = load_catalogue().get(provider_id)
    if entry is None:
        raise NotFound("No such provider in the catalogue.")
    return ProviderOut.from_entry(entry)


def _declared(intel: IntelRuntime, provider_id: str, name: str) -> ProviderMetadata:
    state = intel.registry.state(provider_id)
    if state is None or state.metadata is None:
        raise NotFound("No adapter with this identifier; planned providers take no keys yet.")
    metadata: ProviderMetadata = state.metadata
    if name not in (*metadata.credential_names, *metadata.optional_credential_names):
        raise ValidationFailed(
            f"{metadata.name} uses no credential named {name!r}.",
            details=[{"field": "name", "message": "Not a credential of this provider."}],
        )
    return metadata


def _clean(value: str) -> str:
    value = value.strip()
    if not value or any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise ValidationFailed(
            "A key cannot be empty or contain spaces or control characters.",
            details=[{"field": "value", "message": "Spaces or control characters."}],
        )
    return value


@router.put(
    "/{provider_id}/credentials/{name}",
    response_model=CredentialOut,
    summary="Store a provider credential",
    description=(
        "Stores a key or token in the protected secret store (Windows DPAPI on Windows). "
        "The value is never returned, logged or written to the audit trail; the audit "
        "event records who set which credential. Collection and health checks use it at "
        "once."
    ),
    openapi_extra=permission_doc(Permission.SYSTEM_MANAGE),
    responses={**{code: ERROR_RESPONSES[code] for code in (401, 403, 404, 422)}},
)
async def set_credential(
    provider_id: str,
    name: str,
    body: CredentialSet,
    principal: CanManageSystem,
    intel: IntelDep,
    session: SessionDep,
    info: RequestInfoDep,
) -> CredentialOut:
    metadata = _declared(intel, provider_id, name)
    value = _clean(body.value)
    intel.secrets.set(name, value)
    intel.manager.circuit.reset(provider_id)
    record(
        session,
        action="provider.credential.set",
        actor=principal.actor,
        target_type="provider",
        target_id=provider_id,
        request=info,
        details={"credential": name},
    )
    await session.commit()
    return next(item for item in credentials_of(metadata, {name}) if item.name == name)


@router.delete(
    "/{provider_id}/credentials/{name}",
    response_model=CredentialOut,
    summary="Remove a provider credential",
    description="Deletes the stored value. The provider then reads as not configured.",
    openapi_extra=permission_doc(Permission.SYSTEM_MANAGE),
    responses={**{code: ERROR_RESPONSES[code] for code in (401, 403, 404, 422)}},
)
async def remove_credential(
    provider_id: str,
    name: str,
    principal: CanManageSystem,
    intel: IntelDep,
    session: SessionDep,
    info: RequestInfoDep,
) -> CredentialOut:
    metadata = _declared(intel, provider_id, name)
    removed = intel.secrets.delete(name)
    intel.manager.circuit.reset(provider_id)
    record(
        session,
        action="provider.credential.removed",
        actor=principal.actor,
        target_type="provider",
        target_id=provider_id,
        request=info,
        details={"credential": name, "was_stored": removed},
    )
    await session.commit()
    return next(item for item in credentials_of(metadata, set()) if item.name == name)
