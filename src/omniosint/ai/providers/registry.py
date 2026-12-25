"""Which model providers exist, and building one for a session.

The cloud adapter is never built in local-only mode. When it is built, every
request it makes first checks again that local-only mode is off and that the
case still has active consent, so turning local-only mode on or withdrawing
consent stops a running session at its next model call.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable

from sqlalchemy import select

from omniosint.ai.model import AiBlocked, AiNotConfigured, ProviderInfo
from omniosint.ai.providers import claude, local, simulated
from omniosint.ai.providers.base import LLMProvider
from omniosint.core.config import Settings
from omniosint.core.secrets import SecretStore
from omniosint.database.engine import Database
from omniosint.database.models import AiCaseConsent

PROVIDER_IDS = (local.PROVIDER_ID, claude.PROVIDER_ID, simulated.PROVIDER_ID)
LOCAL_ONLY_MESSAGE = "Local-only mode is on: nothing is sent to a cloud model."


async def has_consent(db: Database, case_id: uuid.UUID, provider: str) -> bool:
    async with db.session() as session:
        found = (
            await session.execute(
                select(AiCaseConsent.id).where(
                    AiCaseConsent.investigation_id == case_id,
                    AiCaseConsent.provider == provider,
                    AiCaseConsent.revoked_at.is_(None),
                )
            )
        ).scalar_one_or_none()
    return found is not None


def cloud_guard(
    settings: Settings, db: Database, case_id: uuid.UUID
) -> Callable[[], Awaitable[None]]:
    async def allowed() -> None:
        if settings.ai.local_only:
            raise AiBlocked(LOCAL_ONLY_MESSAGE)
        if not await has_consent(db, case_id, claude.PROVIDER_ID):
            raise AiBlocked("The case has no consent to send its data to the cloud model.")

    return allowed


def build(
    provider_id: str,
    settings: Settings,
    secrets: SecretStore,
    *,
    db: Database | None = None,
    case_id: uuid.UUID | None = None,
) -> LLMProvider:
    if provider_id == local.PROVIDER_ID:
        return local.LocalProvider(settings.ai.local, api_key=secrets.get(local.CREDENTIAL))
    if provider_id == simulated.PROVIDER_ID:
        if not settings.ai.simulated:
            raise AiNotConfigured("The simulated model is off (ai.simulated).")
        return simulated.SimulatedProvider()
    if provider_id == claude.PROVIDER_ID:
        if settings.ai.local_only:
            raise AiBlocked(LOCAL_ONLY_MESSAGE)
        if db is None or case_id is None:
            raise AiBlocked("The cloud model is used only for a case that consented to it.")
        return claude.ClaudeProvider(
            settings.ai.cloud,
            api_key=secrets.get(claude.CREDENTIAL),
            allowed=cloud_guard(settings, db, case_id),
        )
    raise AiNotConfigured(f"There is no model provider {provider_id!r}.")


def describe(settings: Settings, secrets: SecretStore) -> list[ProviderInfo]:
    """Every provider and whether it can be used now; builds no cloud client."""
    infos = [local.LocalProvider(settings.ai.local).info()]
    key = secrets.get(claude.CREDENTIAL)
    cloud_status = (
        "blocked" if settings.ai.local_only else ("configured" if key else "not_configured")
    )
    cloud_detail = {
        "blocked": LOCAL_ONLY_MESSAGE,
        "configured": "Each case needs its owner's consent before it is used.",
        "not_configured": f"Store {claude.CREDENTIAL} to use it.",
    }[cloud_status]
    infos.append(
        ProviderInfo(
            id=claude.PROVIDER_ID,
            name="Claude (Anthropic API)",
            kind="cloud",
            model=settings.ai.cloud.model,
            configured=bool(key),
            status=cloud_status,
            detail=cloud_detail,
            data_note=claude.DATA_NOTE,
            extra={"effort": settings.ai.cloud.effort},
        )
    )
    if settings.ai.simulated:
        infos.append(simulated.SimulatedProvider().info())
    return infos
