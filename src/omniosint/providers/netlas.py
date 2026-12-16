"""Netlas: Netlas's summary of an IP address.

Netlas API (https://docs.netlas.io/automation/), base https://app.netlas.io/api,
with the key as a bearer token (``X-API-Key`` is deprecated; keys in URLs are
ignored).

* ``GET /host/{ip}/``: the host summary (PTR names, domains, geolocation,
  organisation, WHOIS with the autonomous system, ports with their transport and
  application protocols, software); 1 Search Coin per lookup (documented).
* ``GET /users/current/``: the profile; it costs nothing and is used by the
  health check. Its quota fields are not documented, so no quota is read.

Netlas documents 402 for "not enough coins" and 429 for the daily limit or
throttling. Not run against the live service, so ``verified_live`` is false.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from omniosint.indicators.types import IndicatorType
from omniosint.providers.assets import (
    check_answer,
    host_observation,
    ip_of,
    mapping,
    port_of,
    service_observation,
    text_of,
    texts,
)
from omniosint.providers.base import (
    Capability,
    CollectionContext,
    Cost,
    CostKind,
    HealthResult,
    Indicator,
    IntelligenceProvider,
    Observation,
    ProviderMetadata,
    RateLimit,
    RawPage,
    RawResult,
)
from omniosint.providers.common import compact, http_of, json_of, page_of
from omniosint.providers.errors import (
    ProviderError,
    ProviderMalformedResponse,
    ProviderNotConfigured,
)

BASE = "https://app.netlas.io/api"
NAME = "Netlas"
KEY = "netlas.api_key"
MAX_PORTS = 300

HOST = Capability(
    id="netlas.host",
    name="Host summary (Netlas)",
    description=(
        "Netlas's summary of a public IP address: open ports with their protocols, "
        "software, names, organisation, autonomous system and location."
    ),
    accepts=frozenset({IndicatorType.IPV4}),
    cost=Cost(kind=CostKind.CREDITS, credits_per_call=1, note="1 Search Coin per lookup."),
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)


def _headers(context: CollectionContext) -> dict[str, str]:
    key = context.credentials.get(KEY)
    if not key:
        raise ProviderNotConfigured()
    return {"Authorization": f"Bearer {key}", "Accept": "application/json"}


def _software_name(tag: Any) -> str | None:
    if isinstance(tag, dict):
        name = text_of(tag.get("name"), 120)
        version = text_of(tag.get("version"), 64)
        return f"{name} {version}" if name and version else name
    return text_of(tag, 120)


class NetlasProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="netlas",
        name=NAME,
        category="internet_assets",
        version="1.0",
        description="Netlas host summaries: ports, protocols, software, names and network.",
        capabilities=(HOST,),
        # Netlas documents 60 search requests a minute; one a second stays inside it.
        rate_limit=RateLimit(requests=1, per_seconds=1.0, burst=2),
        homepage_url="https://docs.netlas.io/",
        terms_note=(
            "Needs a Netlas account; a host lookup costs 1 Search Coin and counts against "
            "the plan's daily requests. Built from the documentation; not verified against "
            "the live service."
        ),
        credential_names=(KEY,),
        credential_help=((KEY, "The API key on your Netlas profile page (app.netlas.io)."),),
        source_kind="api",
        verified_live=False,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        if not indicator.details.get("public", True):
            return "Not a public address; internet scanners have nothing on it."
        return None

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        response = await http_of(context).get(
            f"{BASE}/host/{indicator.value}/", headers=_headers(context)
        )
        check_answer(response, name=NAME, authenticated=True, allow=(404,))
        return RawResult(pages=(page_of(response),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        ip = ip_of(indicator.value) or indicator.value
        if page.status_code == 404:
            return [self._nothing(ip, page)]
        document = json_of(page, name=NAME)
        if not isinstance(document, dict):
            raise ProviderMalformedResponse("Netlas's answer is not an object.")
        geo = mapping(document.get("geo"))
        whois = mapping(document.get("whois"))
        system = mapping(whois.get("asn"))
        numbers = system.get("number")
        ports = [item for item in document.get("ports") or [] if isinstance(item, dict)]
        software: dict[int | None, list[str]] = {}
        for item in document.get("software") or []:
            if not isinstance(item, dict):
                continue
            port = None
            uri = text_of(item.get("uri"), 2048)
            if uri:
                try:
                    port = urlsplit(uri).port
                except ValueError:
                    port = None
            names = [name for name in map(_software_name, item.get("tag") or []) if name]
            software.setdefault(port, []).extend(names)
        observations = [
            host_observation(
                provider=NAME,
                ip=ip_of(document.get("ip")) or ip,
                organization=document.get("organization"),
                asn=numbers[0] if isinstance(numbers, list) and numbers else numbers,
                country=geo.get("country"),
                hostnames=texts(document.get("ptr")),
                domains=document.get("domains"),
                ports=[item.get("port") for item in ports],
                source_url=page.source_url,
                raw_pointer="/pages/0",
                original=compact({"organization": document.get("organization"), "geo": geo}),
                extra={
                    "software": sorted({name for names in software.values() for name in names})
                    or None,
                    "domain_count": document.get("domains_count"),
                },
            )
        ]
        for index, item in enumerate(ports[:MAX_PORTS]):
            port = port_of(item.get("port"))
            if port is None:
                continue
            found = software.get(port) or []
            observations.append(
                service_observation(
                    provider=NAME,
                    ip=ip,
                    port=port,
                    transport=item.get("prot4"),
                    protocol=item.get("prot7") or item.get("protocol"),
                    product=found[0] if found else None,
                    source_url=page.source_url,
                    raw_pointer=f"/pages/0/ports/{index}",
                    original=compact({key: item.get(key) for key in ("port", "prot4", "prot7")}),
                    extra={"software": found or None},
                )
            )
        return observations

    @staticmethod
    def _nothing(ip: str, page: RawPage) -> Observation:
        return host_observation(
            provider=NAME,
            ip=ip,
            source_url=page.source_url,
            raw_pointer="/pages/0",
            extra={"no_record": True, "note": f"{NAME} has no record of this address."},
        )

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            response = await http_of(context).get(
                f"{BASE}/users/current/", headers=_headers(context)
            )
            check_answer(response, name=NAME, authenticated=True)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(
            status="ok",
            detail=f"{NAME} accepted the key. Remaining coins are not read: Netlas does not "
            "document the profile's quota fields.",
        )
