"""Censys Platform: what Censys has recorded for an address, and its event history.

Official Platform API (https://docs.censys.com/), base
https://api.platform.censys.io, with a personal access token as a bearer token.
An organisation ID (``X-Organization-ID``) is needed for Starter, Search and Core
accounts; without one, requests run on the user's Free account.

* ``GET /v3/global/asset/host/{ip}``: the host and its services (404 "No host
  found"); 1 credit per lookup for Free and Starter users (documented).
* ``GET /v3/global/asset/host/{ip}/timeline?start_time=&end_time=``: the host's
  event history (start_time is the end of the window nearest now).
* ``GET /v3/accounts/users/credits`` (Free) or
  ``/v3/accounts/organizations/{id}/credits``: the credit balance, free of charge.

The legacy Search API (search.censys.io, v2) is not used: Censys documents the
Platform as its replacement. Built from the documentation; not run against the
live service, so ``verified_live`` is false. Fields that the documentation's
schemas do not show (vulnerabilities, HTTP titles) are not read.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from omniosint.core.timeutil import isoformat, utcnow
from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.providers.assets import (
    EVENT,
    check_answer,
    host_observation,
    ip_of,
    mapping,
    port_of,
    provider_message,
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
)
from omniosint.providers.common import compact, http_of, json_of, page_of
from omniosint.providers.errors import (
    ProviderError,
    ProviderMalformedResponse,
    ProviderNotConfigured,
    ProviderRejectedInput,
)

BASE = "https://api.platform.censys.io"
NAME = "Censys"
TOKEN = "censys.token"  # noqa: S105 - the secret's name, not its value
ORGANIZATION = "censys.organization_id"
MAX_SERVICES = 300
MAX_EVENTS = 300
HISTORY_DAYS = 30
EVENT_KINDS = (
    "service_scanned",
    "endpoint_scanned",
    "forward_dns_resolved",
    "reverse_dns_resolved",
    "location_updated",
    "route_updated",
    "whois_updated",
    "jarm_scanned",
)

HOST = Capability(
    id="censys.host",
    name="Services seen by Censys",
    description=(
        "The services Censys has recorded on a public IP address (port, protocol, "
        "software, certificate, scan time), with its network, location and DNS names."
    ),
    accepts=frozenset({IndicatorType.IPV4, IndicatorType.IPV6}),
    cost=Cost(kind=CostKind.CREDITS, credits_per_call=1, note="1 credit per host lookup."),
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)
HOST_HISTORY = Capability(
    id="censys.host_history",
    name="Event history (Censys)",
    description=(
        "What changed on a public IP address over the last 30 days as Censys recorded "
        "it: services scanned, DNS, routing, location and WHOIS updates."
    ),
    accepts=frozenset({IndicatorType.IPV4, IndicatorType.IPV6}),
    cost=Cost(kind=CostKind.UNKNOWN, note="Censys does not state the cost of a history call."),
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=45.0,
    max_pages=1,
)


def _headers(context: CollectionContext) -> dict[str, str]:
    token = context.credentials.get(TOKEN)
    if not token:
        raise ProviderNotConfigured()
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    organization = context.credentials.get(ORGANIZATION)
    if organization:
        headers["X-Organization-ID"] = organization
    return headers


def _result(page: RawPage) -> dict[str, Any]:
    document = json_of(page, name=NAME)
    result = mapping(mapping(document).get("result"))
    if not result:
        raise ProviderMalformedResponse("Censys's answer has no result.")
    return result


async def _get(
    context: CollectionContext,
    path: str,
    params: dict[str, Any] | None = None,
    allow: tuple[int, ...] = (),
) -> RawPage:
    response = await http_of(context).get(BASE + path, params=params, headers=_headers(context))
    if response.status_code == 422:
        reason = provider_message(response)
        hint = (
            ""
            if context.credentials.get(ORGANIZATION)
            else f" If the account belongs to an organisation, store its ID as {ORGANIZATION}."
        )
        raise ProviderRejectedInput(
            f"{NAME} could not process the request (HTTP 422)"
            + (f": {reason}." if reason else ".")
            + hint
        )
    # Censys documents 429 for the concurrency limit and 503 for requests per second.
    check_answer(response, name=NAME, authenticated=True, allow=allow, rate_limited=(429, 503))
    return page_of(response)


class CensysProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="censys",
        name=NAME,
        category="internet_assets",
        version="1.0",
        description=(
            "Censys Platform host records: services, software, certificates, network and "
            "location, and the host's event history."
        ),
        capabilities=(HOST, HOST_HISTORY),
        # Free and Starter organisations may run one request at a time.
        rate_limit=RateLimit(requests=1, per_seconds=1.0, burst=1),
        homepage_url="https://docs.censys.com/",
        terms_note=(
            "Needs a Censys account and a personal access token. Free accounts get 100 "
            "credits a month; a host lookup costs 1. Built from the documentation; not "
            "verified against the live service."
        ),
        credential_names=(TOKEN,),
        optional_credential_names=(ORGANIZATION,),
        credential_help=(
            (TOKEN, "A personal access token from accounts.censys.io, Account > API Access."),
            (
                ORGANIZATION,
                "Your organisation ID, for Starter, Search and Core accounts. Leave it unset "
                "on a Free account.",
            ),
        ),
        source_kind="api",
        verified_live=False,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        if not indicator.details.get("public", True):
            return "Not a public address; internet scanners have nothing on it."
        return None

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        path = f"/v3/global/asset/host/{indicator.value}"
        if context.capability.id == HOST.id:
            return RawResult(pages=(await _get(context, path, allow=(404,)),))
        now = utcnow()
        days = int(context.options.get("days") or HISTORY_DAYS)
        params = {
            # Censys: start_time is the end of the window closest to now.
            "start_time": isoformat(now),
            "end_time": isoformat(now - timedelta(days=max(1, min(days, 365)))),
        }
        return RawResult(pages=(await _get(context, path + "/timeline", params, (404,)),))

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
                    extra={"no_record": True, "note": f"{NAME} found no host at this address."},
                )
            ]
        if capability.id == HOST_HISTORY.id:
            return self._events(ip, page)
        return self._host(ip, page)

    def _host(self, ip: str, page: RawPage) -> list[Observation]:
        result = _result(page)
        host = mapping(result.get("resource")) or result
        location = mapping(host.get("location"))
        system = mapping(host.get("autonomous_system"))
        dns = mapping(host.get("dns"))
        names = texts(dns.get("names")) + texts(mapping(dns.get("reverse_dns")).get("names"))
        services = [item for item in host.get("services") or [] if isinstance(item, dict)]
        whois_org = mapping(host.get("whois")).get("organization")
        observations = [
            host_observation(
                provider=NAME,
                ip=ip_of(host.get("ip")) or ip,
                organization=system.get("name")
                or (mapping(whois_org).get("name") if isinstance(whois_org, dict) else whois_org),
                asn=system.get("asn"),
                country=location.get("country") or location.get("country_code"),
                city=location.get("city"),
                hostnames=names,
                ports=[item.get("port") for item in services],
                source_url=page.source_url,
                raw_pointer="/pages/0/result",
                original=compact(
                    {"autonomous_system": system, "service_count": host.get("service_count")}
                ),
                extra={"bgp_prefix": text_of(system.get("bgp_prefix"), 64)},
            )
        ]
        for index, service in enumerate(services[:MAX_SERVICES]):
            port = port_of(service.get("port"))
            if port is None:
                continue
            software = [item for item in service.get("software") or [] if isinstance(item, dict)]
            first = software[0] if software else {}
            cert = mapping(service.get("cert"))
            observations.append(
                service_observation(
                    provider=NAME,
                    ip=ip_of(service.get("ip")) or ip,
                    port=port,
                    transport=service.get("transport_protocol"),
                    protocol=service.get("protocol"),
                    product=first.get("product"),
                    vendor=first.get("vendor"),
                    version=first.get("version"),
                    cpe=[item.get("cpe") for item in software],
                    certificate_sha256=cert.get("fingerprint_sha256")
                    or mapping(service.get("tls")).get("fingerprint_sha256"),
                    seen_at=service.get("scan_time"),
                    source_url=page.source_url,
                    raw_pointer=f"/pages/0/result/resource/services/{index}",
                    original=compact(
                        {
                            "port": service.get("port"),
                            "protocol": service.get("protocol"),
                            "transport_protocol": service.get("transport_protocol"),
                            "banner_hash_sha256": service.get("banner_hash_sha256"),
                        }
                    ),
                    extra={
                        "software": [
                            compact(
                                {
                                    "vendor": text_of(item.get("vendor"), 120),
                                    "product": text_of(item.get("product"), 120),
                                    "version": text_of(item.get("version"), 64),
                                }
                            )
                            for item in software[:10]
                        ]
                        or None,
                        "banner_sha256": text_of(service.get("banner_hash_sha256"), 64),
                    },
                )
            )
        return observations

    def _events(self, ip: str, page: RawPage) -> list[Observation]:
        result = _result(page)
        events = [item for item in result.get("events") or [] if isinstance(item, dict)]
        observations = []
        for index, item in enumerate(events[:MAX_EVENTS]):
            event = mapping(item.get("resource")) or item
            kinds = [kind for kind in EVENT_KINDS if event.get(kind)]
            happened = when(event.get("event_time"))
            observations.append(
                Observation(
                    kind=EVENT,
                    entity_type=EntityType.IP_ADDRESS,
                    entity_value=ip,
                    attributes=compact(
                        {
                            "provider": NAME,
                            "event_time": happened.isoformat() if happened else None,
                            "events": kinds or ["other"],
                        }
                    ),
                    observed_at=happened,
                    source_url=page.source_url,
                    raw_pointer=f"/pages/0/result/events/{index}",
                    original={kind: event.get(kind) for kind in kinds},
                )
            )
        scanned_to = when(result.get("scanned_to"))
        if not observations:
            observations.append(
                Observation(
                    kind=EVENT,
                    entity_type=EntityType.IP_ADDRESS,
                    entity_value=ip,
                    attributes=compact(
                        {
                            "provider": NAME,
                            "events": [],
                            "note": "Censys recorded no events in this period.",
                            "scanned_to": scanned_to.isoformat() if scanned_to else None,
                        }
                    ),
                    source_url=page.source_url,
                    raw_pointer="/pages/0/result",
                )
            )
        return observations

    async def get_quota(self, context: CollectionContext) -> Quota | None:
        organization = context.credentials.get(ORGANIZATION)
        path = (
            f"/v3/accounts/organizations/{organization}/credits"
            if organization
            else "/v3/accounts/users/credits"
        )
        result = _result(await _get(context, path))
        balance = result.get("balance")
        return Quota(
            plan="organisation" if organization else "free",
            remaining=float(balance) if isinstance(balance, int | float) else None,
            unit="credits",
            resets_at=when(result.get("resets_at")),
        )

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            quota = await self.get_quota(context)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail=f"{NAME} accepted the token.", quota=quota)
