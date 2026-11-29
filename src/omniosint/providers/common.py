"""Helpers shared by the adapters that call web services."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping, Sequence
from typing import Any

from omniosint.core.timeutil import utcnow
from omniosint.indicators.types import EntityType
from omniosint.indicators.web import domain_facts
from omniosint.net.http import HttpResponse, SafeHttpClient
from omniosint.providers.base import CollectionContext, RawPage, RelatedEntity
from omniosint.providers.errors import (
    ProviderAuthFailed,
    ProviderMalformedResponse,
    ProviderRateLimited,
    ProviderRejectedInput,
    ProviderUnavailable,
)

JSON_TYPES = ("application/json", "application/rdap+json", "application/problem+json")


def http_of(context: CollectionContext) -> SafeHttpClient:
    if context.http is None:
        raise ProviderUnavailable("No HTTP client is available to this provider.")
    return context.http


def _retry_after(response: HttpResponse) -> float | None:
    value = response.headers.get("retry-after")
    if value is not None and value.strip().isdigit():
        return float(value.strip())
    reset = response.headers.get("x-ratelimit-reset")
    if reset is not None and reset.strip().isdigit():
        # An epoch time (GitHub and others): wait until then.
        return max(0.0, float(reset.strip()) - time.time())
    return None


def _limit_exhausted(response: HttpResponse) -> bool:
    return str(response.headers.get("x-ratelimit-remaining", "")).strip() == "0"


def check_status(
    response: HttpResponse, *, name: str, allow: Sequence[int] = (), authenticated: bool = False
) -> None:
    """Raise the provider error an HTTP status means; statuses in ``allow`` pass."""
    status = response.status_code
    if 200 <= status < 300 or status in allow:
        return
    if status == 429 or (status == 403 and _limit_exhausted(response)):
        raise ProviderRateLimited(
            f"{name} asked to slow down (HTTP 429).", retry_after=_retry_after(response)
        )
    if status in (401, 403) and authenticated:
        raise ProviderAuthFailed(f"{name} refused the configured credentials (HTTP {status}).")
    if status in (401, 403):
        raise ProviderUnavailable(f"{name} refused the request (HTTP {status}).")
    if status >= 500:
        raise ProviderUnavailable(
            f"{name} answered with a server error (HTTP {status}).",
            retry_after=_retry_after(response),
        )
    raise ProviderRejectedInput(f"{name} rejected the request (HTTP {status}).")


def page_of(response: HttpResponse) -> RawPage:
    return RawPage(
        content=response.content,
        content_type=response.content_type,
        received_at=utcnow(),
        status_code=response.status_code,
        source_url=response.url,
    )


async def fetch(
    context: CollectionContext,
    url: str,
    *,
    name: str,
    params: Mapping[str, str | int | float | Sequence[str]] | None = None,
    headers: Mapping[str, str] | None = None,
    allow: Sequence[int] = (),
    authenticated: bool = False,
    read_timeout: float | None = None,
) -> tuple[RawPage, HttpResponse]:
    """GET ``url`` and keep the response as a raw page."""
    response = await http_of(context).get(
        url, params=params, headers=headers, read_timeout=read_timeout
    )
    check_status(response, name=name, allow=allow, authenticated=authenticated)
    return page_of(response), response


def json_of(page: RawPage, *, name: str) -> Any:
    try:
        return json.loads(page.content)
    except (ValueError, UnicodeDecodeError) as error:
        raise ProviderMalformedResponse(f"{name} did not return valid JSON.") from error


def host_entity(name: str) -> tuple[EntityType, str] | None:
    """How a host name is registered as an entity, as the classifier would do it:
    a registrable domain is a ``domain``, a name under one a ``subdomain``.
    ``None`` for names that are not public Internet domains."""
    facts = domain_facts(name.rstrip("."))
    if facts is None or not facts.is_public:
        return None
    return (EntityType.SUBDOMAIN if facts.is_subdomain else EntityType.DOMAIN), facts.ascii


def related_host(name: str, relation: str) -> RelatedEntity | None:
    typed = host_entity(name)
    if typed is None:
        return None
    return RelatedEntity(type=typed[0], value=typed[1], relation=relation)


def public_domain(value: str) -> str | None:
    """Why ``value`` is not a public Internet domain, or ``None`` when it is."""
    facts = domain_facts(value)
    if facts is None or not facts.is_public:
        return "Not a public Internet domain; public sources know nothing about it."
    return None


def compact(values: Mapping[str, Any]) -> dict[str, Any]:
    """``values`` without the keys whose value is ``None`` or empty."""
    return {key: value for key, value in values.items() if value not in (None, "", [], {})}
