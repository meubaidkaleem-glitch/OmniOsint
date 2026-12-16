"""Shodan: what Shodan's scanners recorded for an address, and a domain's DNS.

Official REST API (https://developer.shodan.io/api), base https://api.shodan.io,
with the API key in the ``key`` query parameter. The key is removed from every
URL kept with the evidence.

* ``GET /shodan/host/{ip}``: the address and its service banners; with
  ``history=true`` every historical banner.
* ``GET /dns/domain/{domain}``: subdomains and DNS records Shodan has seen,
  100 per page; 1 query credit per lookup (documented).
* ``GET /api-info``: plan and remaining credits, read by the health check.

Built from the documentation and the published OpenAPI description; not run
against the live service (no account was available), so ``verified_live`` is
false. Banner fields beyond the documented examples (``ssl.cert.fingerprint``,
``vulns``) are read when present and never assumed.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.providers.assets import (
    SUBDOMAINS,
    check_answer,
    dig,
    host_observation,
    ip_of,
    mapping,
    port_of,
    redacted_page,
    service_observation,
    text_of,
    texts,
    when,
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
    Quota,
    RateLimit,
    RawPage,
    RawResult,
    RelatedEntity,
)
from omniosint.providers.common import compact, host_entity, http_of, json_of, public_domain
from omniosint.providers.errors import (
    ProviderError,
    ProviderMalformedResponse,
    ProviderNotConfigured,
)

BASE = "https://api.shodan.io"
NAME = "Shodan"
KEY = "shodan.api_key"
MAX_RECORDS = 500

_HOST_COST = Cost(
    kind=CostKind.UNKNOWN,
    note="Shodan's documentation states no credit cost for host lookups; the plan's limits apply.",
)
HOST = Capability(
    id="shodan.host",
    name="Services seen by Shodan",
    description=(
        "Open ports and the service banners Shodan's scanners recorded for a public IP "
        "address: protocol, software, titles, certificates and host names."
    ),
    accepts=frozenset({IndicatorType.IPV4, IndicatorType.IPV6}),
    cost=_HOST_COST,
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)
HOST_HISTORY = Capability(
    id="shodan.host_history",
    name="Service history (Shodan)",
    description=(
        "Every banner Shodan has kept for a public IP address over time, so ports that "
        "opened, closed or changed software show when they did."
    ),
    accepts=frozenset({IndicatorType.IPV4, IndicatorType.IPV6}),
    cost=_HOST_COST,
    cache_ttl_seconds=7 * 24 * 3600,
    timeout_seconds=60.0,
    max_pages=1,
)
DOMAIN = Capability(
    id="shodan.domain",
    name="Subdomains and DNS records (Shodan)",
    description=(
        "Subdomains of a domain and the DNS records Shodan has seen for them, with when "
        "each was last seen."
    ),
    accepts=frozenset({IndicatorType.DOMAIN}),
    cost=Cost(kind=CostKind.CREDITS, credits_per_call=1, note="1 query credit per page."),
    cache_ttl_seconds=7 * 24 * 3600,
    timeout_seconds=30.0,
    max_pages=3,
    max_results=300,
)


def _document(page: RawPage) -> dict[str, Any]:
    document = json_of(page, name=NAME)
    if not isinstance(document, dict):
        raise ProviderMalformedResponse("Shodan's answer is not an object.")
    return document


def _key(context: CollectionContext) -> str:
    key = context.credentials.get(KEY)
    if not key:
        raise ProviderNotConfigured()
    return key


class ShodanProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="shodan",
        name=NAME,
        category="internet_assets",
        version="1.0",
        description=(
            "Shodan's scan records: services, banners, software, certificates and their "
            "history for an address, and DNS data for a domain."
        ),
        capabilities=(HOST, HOST_HISTORY, DOMAIN),
        # Not documented; one request a second is the common Shodan API pace.
        rate_limit=RateLimit(requests=1, per_seconds=1.0, burst=1),
        homepage_url="https://developer.shodan.io/api",
        terms_note=(
            "Needs a Shodan account. Search filters and paging use query credits; the "
            "domain lookup costs 1 credit per page. Built from the documentation; not "
            "verified against the live service."
        ),
        credential_names=(KEY,),
        credential_help=(
            (KEY, "The API key shown on your Shodan account page (account.shodan.io)."),
        ),
        source_kind="api",
        verified_live=False,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        if capability.id == DOMAIN.id:
            return public_domain(indicator.value)
        if not indicator.details.get("public", True):
            return "Not a public address; internet scanners have nothing on it."
        return None

    async def _get(
        self, context: CollectionContext, path: str, params: dict[str, Any], allow: tuple[int, ...]
    ) -> RawPage:
        response = await http_of(context).get(BASE + path, params={"key": _key(context), **params})
        check_answer(response, name=NAME, authenticated=True, allow=allow)
        return redacted_page(response, ("key",))

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        capability = context.capability
        if capability.id in (HOST.id, HOST_HISTORY.id):
            params = {"history": "true"} if capability.id == HOST_HISTORY.id else {}
            page = await self._get(context, f"/shodan/host/{indicator.value}", params, (404,))
            return RawResult(pages=(page,))
        pages: list[RawPage] = []
        for number in range(1, max(1, context.max_pages) + 1):
            if context.is_cancelled():
                break
            page = await self._get(
                context, f"/dns/domain/{indicator.value}", {"page": number}, (404,)
            )
            pages.append(page)
            if page.status_code == 404 or not _document(page).get("more"):
                return RawResult(pages=tuple(pages))
        return RawResult(
            pages=tuple(pages),
            truncated=True,
            truncation_reason=f"Stopped after {len(pages)} pages of 100 records.",
        )

    # ------------------------------------------------------------------ normalise
    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        if capability.id == DOMAIN.id:
            return [self._domain(indicator, raw)]
        return self._host(indicator, raw, history=capability.id == HOST_HISTORY.id)

    def _host(self, indicator: Indicator, raw: RawResult, *, history: bool) -> list[Observation]:
        page = raw.pages[0]
        ip = ip_of(indicator.value) or indicator.value
        if page.status_code == 404:
            said = provider_message_of(page)
            return [
                host_observation(
                    provider=NAME,
                    ip=ip,
                    source_url=page.source_url,
                    raw_pointer="/pages/0",
                    extra={
                        "no_record": True,
                        "note": f"{NAME} has no information about this address"
                        + (f" ({said})." if said else "."),
                    },
                )
            ]
        document = _document(page)
        banners = [item for item in document.get("data") or [] if isinstance(item, dict)]
        observations = [
            host_observation(
                provider=NAME,
                ip=ip_of(document.get("ip_str")) or ip,
                organization=document.get("org"),
                isp=document.get("isp"),
                asn=document.get("asn"),
                country=document.get("country_name") or document.get("country_code"),
                city=document.get("city"),
                hostnames=document.get("hostnames"),
                domains=document.get("domains"),
                ports=document.get("ports"),
                os=document.get("os"),
                tags=document.get("tags"),
                vulnerabilities=document.get("vulns"),
                updated_at=document.get("last_update"),
                source_url=page.source_url,
                raw_pointer="/pages/0",
                original=compact({key: document.get(key) for key in ("org", "isp", "asn", "os")}),
            )
        ]
        # With history, a banner is current when it is the newest of its port and the
        # port is still in the host's port list; everything else is history.
        open_now = {port for port in map(port_of, document.get("ports") or []) if port}
        newest: dict[tuple[int, str | None], Any] = {}
        for banner in banners:
            port = port_of(banner.get("port"))
            if port is None:
                continue
            key = (port, text_of(banner.get("transport")))
            seen = when(banner.get("timestamp"))
            current = newest.setdefault(key, seen)
            if seen is not None and (current is None or seen > current):
                newest[key] = seen
        for index, banner in enumerate(banners[:MAX_RECORDS]):
            port = port_of(banner.get("port"))
            if port is None:
                continue
            key = (port, text_of(banner.get("transport")))
            seen = when(banner.get("timestamp"))
            shodan_meta = mapping(banner.get("_shodan"))
            observations.append(
                service_observation(
                    provider=NAME,
                    ip=ip_of(banner.get("ip_str")) or ip,
                    port=port,
                    transport=banner.get("transport"),
                    protocol=shodan_meta.get("module"),
                    product=banner.get("product"),
                    version=banner.get("version"),
                    cpe=texts(banner.get("cpe23")) or texts(banner.get("cpe")),
                    title=dig(banner, "http.title"),
                    hostnames=banner.get("hostnames"),
                    certificate_sha256=dig(banner, "ssl.cert.fingerprint.sha256"),
                    vulnerabilities=banner.get("vulns"),
                    tags=banner.get("tags"),
                    seen_at=banner.get("timestamp"),
                    historical=history
                    and ((seen is not None and seen != newest.get(key)) or port not in open_now),
                    source_url=page.source_url,
                    raw_pointer=f"/pages/0/data/{index}",
                    provider_object_id=text_of(shodan_meta.get("id"), 128),
                    original=compact(
                        {
                            key_name: banner.get(key_name)
                            for key_name in ("port", "transport", "product", "version", "cpe")
                        }
                    ),
                )
            )
        return observations

    def _domain(self, indicator: Indicator, raw: RawResult) -> Observation:
        records: list[dict[str, Any]] = []
        subdomains: list[str] = []
        tags: list[str] = []
        absent = False
        for page in raw.pages:
            if page.status_code == 404:
                absent = True
                continue
            document = _document(page)
            subdomains += [
                item for item in texts(document.get("subdomains")) if item not in subdomains
            ]
            tags += [item for item in texts(document.get("tags")) if item not in tags]
            for item in document.get("data") or []:
                if isinstance(item, dict) and len(records) < MAX_RECORDS:
                    records.append(
                        compact(
                            {
                                "subdomain": text_of(item.get("subdomain"), 253),
                                "type": text_of(item.get("type"), 16),
                                "value": text_of(item.get("value"), 512),
                                "last_seen": text_of(item.get("last_seen"), 40),
                            }
                        )
                    )
        domain = indicator.value
        related: list[RelatedEntity] = []
        by_name: dict[str, list[str]] = defaultdict(list)
        for record in records:
            label = record.get("subdomain") or ""
            name = f"{label}.{domain}" if label else domain
            if record.get("type") in ("A", "AAAA") and ip_of(record.get("value")):
                by_name[name].append(str(ip_of(record.get("value"))))
        for label in subdomains[:200]:
            typed = host_entity(f"{label}.{domain}")
            if typed is not None and typed[0] is EntityType.SUBDOMAIN:
                related.append(
                    RelatedEntity(type=typed[0], value=typed[1], relation="subdomain_seen")
                )
        for addresses in by_name.values():
            for address in addresses[:5]:
                item = RelatedEntity(
                    type=EntityType.IP_ADDRESS, value=address, relation="resolved_to"
                )
                if item not in related and len(related) < 300:
                    related.append(item)
        attributes = compact(
            {
                "provider": NAME,
                "subdomains": subdomains,
                "records": records,
                "tags": tags,
                "truncated": raw.truncated or None,
            }
        )
        if absent and not records:
            attributes["no_record"] = True
            attributes["note"] = f"{NAME} has no DNS data about this domain."
        return Observation(
            kind=SUBDOMAINS,
            entity_type=EntityType.DOMAIN,
            entity_value=domain,
            attributes=attributes,
            related=tuple(related),
            source_url=raw.pages[0].source_url if raw.pages else None,
            raw_pointer="/pages",
        )

    # ------------------------------------------------------------------ account
    async def get_quota(self, context: CollectionContext) -> Quota | None:
        response = await http_of(context).get(BASE + "/api-info", params={"key": _key(context)})
        check_answer(response, name=NAME, authenticated=True)
        info = json_of(redacted_page(response, ("key",)), name=NAME)
        if not isinstance(info, dict):
            raise ProviderMalformedResponse("Shodan's account answer is not an object.")
        limits = mapping(info.get("usage_limits"))
        limit = limits.get("query_credits")
        remaining = info.get("query_credits")
        return Quota(
            plan=text_of(info.get("plan"), 64),
            remaining=float(remaining) if isinstance(remaining, int | float) else None,
            limit=float(limit) if isinstance(limit, int | float) and limit >= 0 else None,
            unit="query credits",
        )

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            quota = await self.get_quota(context)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail=f"{NAME} accepted the key.", quota=quota)


def provider_message_of(page: RawPage) -> str | None:
    """The ``error`` text of a kept Shodan answer."""
    try:
        document = json_of(page, name=NAME)
    except ProviderError:
        return None
    return text_of(document.get("error"), 200) if isinstance(document, dict) else None
