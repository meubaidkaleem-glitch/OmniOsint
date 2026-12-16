"""Shodan InternetDB: a keyless weekly summary of an IP address.

https://internetdb.shodan.io/{ip} returns the open ports, host names, CPE
identifiers, tags and vulnerability identifiers Shodan holds for an address,
without banners. It is free for non-commercial use, updated weekly, and draws
on Shodan's own data, so it never confirms Shodan.

It lists ports without saying TCP or UDP, so no service is recorded per port:
the address's summary keeps the list as given.
"""

from __future__ import annotations

from omniosint.indicators.types import IndicatorType
from omniosint.providers.assets import (
    check_answer,
    cves,
    host_observation,
    ip_of,
    provider_message,
    texts,
)
from omniosint.providers.base import (
    Capability,
    CollectionContext,
    HealthResult,
    Indicator,
    IntelligenceProvider,
    Observation,
    ProviderMetadata,
    RateLimit,
    RawResult,
)
from omniosint.providers.common import http_of, json_of, page_of
from omniosint.providers.errors import ProviderError, ProviderMalformedResponse

BASE = "https://internetdb.shodan.io/"
NAME = "Shodan InternetDB"
NO_DATA = "No information available"

HOST = Capability(
    id="internetdb.host",
    name="Open ports and identifiers (InternetDB)",
    description=(
        "The open ports, host names, CPE identifiers, tags and vulnerability identifiers "
        "Shodan holds for a public IP address, from its free weekly summary. No banners."
    ),
    accepts=frozenset({IndicatorType.IPV4, IndicatorType.IPV6}),
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=20.0,
    max_pages=1,
)


class InternetDbProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="shodan_internetdb",
        name=NAME,
        category="internet_assets",
        version="1.0",
        description=(
            "Shodan's keyless per-address summary: open ports, host names, CPE "
            "identifiers, tags and vulnerability identifiers, updated weekly."
        ),
        capabilities=(HOST,),
        # Not documented; kept low.
        rate_limit=RateLimit(requests=1, per_seconds=1.0, burst=2),
        homepage_url="https://internetdb.shodan.io/",
        terms_note=(
            "Free for non-commercial use; commercial use needs a Shodan enterprise "
            "licence. Updated weekly. Shodan's own data, so it does not confirm Shodan."
        ),
        upstream_sources=("shodan",),
        source_kind="api",
        verified_live=True,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        if not indicator.details.get("public", True):
            return "Not a public address; internet scanners have nothing on it."
        return None

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        response = await http_of(context).get(BASE + indicator.value)
        check_answer(response, name=NAME, authenticated=False, allow=(404,))
        if response.status_code == 404 and provider_message(response) != NO_DATA:
            # A 404 that is not InternetDB's "no information" answer is not an absence.
            check_answer(response, name=NAME, authenticated=False)
        return RawResult(pages=(page_of(response),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        ip = ip_of(indicator.value) or indicator.value
        if page.status_code == 404:
            return [
                host_observation(
                    provider=NAME,
                    ip=ip,
                    source_url=page.source_url,
                    raw_pointer="/pages/0",
                    extra={
                        "no_record": True,
                        "note": f"{NAME} has no information about this address.",
                    },
                )
            ]
        document = json_of(page, name=NAME)
        if not isinstance(document, dict) or "ports" not in document:
            raise ProviderMalformedResponse(f"{NAME}'s answer has no port list.")
        return [
            host_observation(
                provider=NAME,
                ip=ip_of(document.get("ip")) or ip,
                hostnames=document.get("hostnames"),
                ports=document.get("ports"),
                tags=document.get("tags"),
                vulnerabilities=document.get("vulns"),
                source_url=page.source_url,
                raw_pointer="/pages/0",
                original={key: document.get(key) for key in ("ports", "cpes", "tags")},
                extra={
                    "cpe": texts(document.get("cpes")),
                    "ports_note": "Listed without saying TCP or UDP.",
                    "update_note": "InternetDB is updated weekly; it gives no scan dates.",
                    "reported_vulnerability_count": len(cves(document.get("vulns"))),
                },
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            response = await http_of(context).get(BASE + "8.8.8.8")
            check_answer(response, name=NAME, authenticated=False)
            json_of(page_of(response), name=NAME)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail=f"{NAME} answered a lookup.")
