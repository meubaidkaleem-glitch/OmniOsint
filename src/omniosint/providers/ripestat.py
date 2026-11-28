"""RIPEstat: routing, holder and approximate location of IP addresses and ASNs.

RIPEstat is the RIPE NCC's public data API. It covers address space from every
regional registry, not only the RIPE region.

Geolocation comes from MaxMind's GeoLite2 data as published through RIPEstat.
It is an estimate of where a network is used, often only to the country, and
never the location of a person or a device.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.providers.base import (
    Capability,
    CollectionContext,
    HealthResult,
    Indicator,
    IntelligenceProvider,
    Observation,
    ProviderMetadata,
    RateLimit,
    RawPage,
    RawResult,
    RelatedEntity,
)
from omniosint.providers.common import compact, fetch, json_of
from omniosint.providers.errors import (
    ProviderError,
    ProviderMalformedResponse,
    ProviderRejectedInput,
)

BASE = "https://stat.ripe.net/data/{call}/data.json"
NAME = "RIPEstat"
SOURCE_APP = "omniosint"
MAX_PREFIXES = 200

ROUTING = Capability(
    id="ripestat.ip",
    name="Routing and network holder",
    description=(
        "The announced prefix containing a public IP address, the autonomous systems "
        "originating it and their holders, from RIPEstat."
    ),
    accepts=frozenset({IndicatorType.IPV4, IndicatorType.IPV6}),
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=45.0,
    max_pages=2,
)
GEOLOCATION = Capability(
    id="ripestat.geolocation",
    name="Approximate location of a network",
    description=(
        "Where MaxMind's GeoLite2 data places the network of a public IP address, "
        "through RIPEstat: an estimate, often only the country."
    ),
    accepts=frozenset({IndicatorType.IPV4, IndicatorType.IPV6}),
    cache_ttl_seconds=7 * 24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)
AS_OVERVIEW = Capability(
    id="ripestat.asn",
    name="Autonomous system overview",
    description="Holder, registry block and announced prefixes of an autonomous system.",
    accepts=frozenset({IndicatorType.ASN}),
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=45.0,
    max_pages=2,
)


def data_of(page: RawPage) -> dict[str, Any]:
    document = json_of(page, name=NAME)
    if not isinstance(document, dict):
        raise ProviderMalformedResponse("RIPEstat's answer is not an object.")
    if document.get("status") != "ok":
        messages = "; ".join(
            str(item[1]) for item in document.get("messages") or [] if isinstance(item, list)
        )
        raise ProviderRejectedInput(f"RIPEstat could not answer: {messages or 'unknown error'}.")
    data = document.get("data")
    if not isinstance(data, dict):
        raise ProviderMalformedResponse("RIPEstat's answer has no data.")
    return data


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


async def _call(context: CollectionContext, call: str, resource: str) -> RawPage:
    page, _response = await fetch(
        context,
        BASE.format(call=call),
        name=NAME,
        params={"resource": resource, "sourceapp": SOURCE_APP},
    )
    return page


def _public(indicator: Indicator) -> str | None:
    if not indicator.details.get("public", True):
        return "Not a public address; it is not routed on the Internet."
    return None


class RipeStatProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="ripestat",
        name="RIPEstat",
        category="network",
        version="1.0",
        description=(
            "Routing, prefix, autonomous system and approximate location data from the "
            "RIPE NCC's public data API."
        ),
        capabilities=(ROUTING, GEOLOCATION, AS_OVERVIEW),
        rate_limit=RateLimit(requests=4, per_seconds=1.0, burst=8),
        homepage_url="https://stat.ripe.net/docs/data-api/",
        terms_note=(
            "Free public API of the RIPE NCC. Location data is MaxMind GeoLite2 as "
            "published by RIPEstat: an estimate, not a physical address."
        ),
        upstream_sources=("maxmind_geolite",),
        source_kind="api",
        verified_live=True,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        if capability.id in (ROUTING.id, GEOLOCATION.id):
            return _public(indicator)
        return None

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        capability = context.capability
        if capability.id == ROUTING.id:
            first = await _call(context, "network-info", indicator.value)
            prefix = data_of(first).get("prefix")
            if not prefix:
                return RawResult(pages=(first,))
            return RawResult(pages=(first, await _call(context, "prefix-overview", str(prefix))))
        if capability.id == GEOLOCATION.id:
            return RawResult(pages=(await _call(context, "maxmind-geo-lite", indicator.value),))
        if capability.id == AS_OVERVIEW.id:
            number = indicator.value.upper().removeprefix("AS")
            overview = await _call(context, "as-overview", f"AS{number}")
            prefixes = await _call(context, "announced-prefixes", f"AS{number}")
            return RawResult(pages=(overview, prefixes))
        raise ProviderRejectedInput(f"RIPEstat has no capability {capability.id}.")

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        if capability.id == ROUTING.id:
            return [self._routing(indicator, raw)]
        if capability.id == GEOLOCATION.id:
            return [self._location(indicator, raw)]
        return [self._asn(indicator, raw)]

    @staticmethod
    def _holder_of(text: Any) -> str | None:
        return str(text).strip() or None if text else None

    def _routing(self, indicator: Indicator, raw: RawResult) -> Observation:
        info = data_of(raw.pages[0])
        prefix = info.get("prefix") or None
        origins: list[dict[str, Any]] = [
            {"asn": f"AS{number}"} for number in info.get("asns") or [] if str(number).isdigit()
        ]
        announced = bool(prefix)
        block: dict[str, Any] = {}
        if len(raw.pages) > 1:
            overview = data_of(raw.pages[1])
            announced = bool(overview.get("announced"))
            holders = {
                f"AS{item.get('asn')}": self._holder_of(item.get("holder"))
                for item in overview.get("asns") or []
                if isinstance(item, dict)
            }
            for origin in origins:
                origin["holder"] = holders.get(origin["asn"])
            raw_block = _mapping(overview.get("block"))
            block = compact(
                {
                    "range": raw_block.get("resource"),
                    "description": raw_block.get("desc"),
                    "registry": raw_block.get("name"),
                }
            )
        related: list[RelatedEntity] = []
        if prefix:
            related.append(
                RelatedEntity(type=EntityType.NETWORK_PREFIX, value=prefix, relation="announced_in")
            )
        related += [
            RelatedEntity(type=EntityType.ASN, value=origin["asn"], relation="originated_by")
            for origin in origins
        ]
        return Observation(
            kind="routing.prefix",
            entity_type=EntityType.IP_ADDRESS,
            entity_value=indicator.value,
            attributes=compact(
                {
                    "prefix": prefix,
                    "announced": announced,
                    "origin_asns": [compact(origin) for origin in origins],
                    "allocation_block": block,
                }
            ),
            related=tuple(related),
            source_url=raw.pages[0].source_url,
            raw_pointer="/pages",
        )

    def _location(self, indicator: Indicator, raw: RawResult) -> Observation:
        data = data_of(raw.pages[0])
        located = data.get("located_resources") or []
        places: list[dict[str, Any]] = []
        for resource in located if isinstance(located, list) else []:
            for location in resource.get("locations") or [] if isinstance(resource, dict) else []:
                if isinstance(location, dict):
                    places.append(location)
        best = max(places, key=lambda item: item.get("covered_percentage") or 0, default=None)
        if best is None:
            attributes: dict[str, Any] = {
                "located": False,
                "note": "The location data has no estimate for this network.",
            }
        else:
            city = str(best.get("city") or "").strip() or None
            attributes = compact(
                {
                    "located": True,
                    "country": best.get("country") or None,
                    "city": city,
                    "latitude": best.get("latitude"),
                    "longitude": best.get("longitude"),
                    "precision": "city" if city else "country",
                    "covered_percentage": best.get("covered_percentage"),
                    "networks": best.get("resources"),
                    "data_time": data.get("result_time"),
                    "source": "MaxMind GeoLite2, as published by RIPEstat",
                    "note": (
                        "An estimate of where the network is used, not where a person or "
                        "device is."
                        + (
                            ""
                            if city
                            else " Only the country is known: the coordinates are a "
                            "default point for the country, not a place."
                        )
                    ),
                }
            )
        return Observation(
            kind="geo.estimate",
            entity_type=EntityType.IP_ADDRESS,
            entity_value=indicator.value,
            attributes=attributes,
            source_url=raw.pages[0].source_url,
            raw_pointer="/pages/0",
        )

    def _asn(self, indicator: Indicator, raw: RawResult) -> Observation:
        overview = data_of(raw.pages[0])
        prefixes: list[str] = []
        if len(raw.pages) > 1:
            for item in data_of(raw.pages[1]).get("prefixes") or []:
                if isinstance(item, dict) and item.get("prefix"):
                    prefixes.append(str(item["prefix"]))
        v4 = [p for p in prefixes if ":" not in p]
        v6 = [p for p in prefixes if ":" in p]
        valid = []
        for prefix in prefixes[:MAX_PREFIXES]:
            try:
                valid.append(str(ipaddress.ip_network(prefix, strict=False)))
            except ValueError:
                continue
        block = _mapping(overview.get("block"))
        return Observation(
            kind="routing.asn",
            entity_type=EntityType.ASN,
            entity_value=indicator.value,
            attributes=compact(
                {
                    "holder": self._holder_of(overview.get("holder")),
                    "announced": overview.get("announced"),
                    "allocation_block": compact(
                        {
                            "range": block.get("resource"),
                            "description": block.get("desc"),
                            "registry": block.get("name"),
                        }
                    ),
                    "ipv4_prefixes": len(v4),
                    "ipv6_prefixes": len(v6),
                    "prefixes": valid,
                    "prefixes_listed": len(valid),
                }
            ),
            related=tuple(
                RelatedEntity(type=EntityType.NETWORK_PREFIX, value=prefix, relation="announces")
                for prefix in valid
            ),
            source_url=raw.pages[0].source_url,
            raw_pointer="/pages",
        )

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            data_of(await _call(context, "network-info", "193.0.6.139"))
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail="RIPEstat answered a lookup.")
