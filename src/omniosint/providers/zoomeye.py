"""ZoomEye: services ZoomEye has recorded for an address or under a domain.

ZoomEye API v2 (https://www.zoomeye.ai/doc), base https://api.zoomeye.ai, with
the key in the ``API-KEY`` header.

* ``POST /v2/search`` with ``qbase64`` (the base64 of a query), ``page``,
  ``pagesize``, ``fields`` and ``sub_type``; the answer has ``code`` (60000 on
  success), ``message``, ``total`` and ``data``.
* ``POST /v2/userinfo``: plan and points, read by the health check.

The v2 reference lists the ``ip`` and ``domain`` fields but shows no example of
searching by them; the queries ``ip="..."`` and ``domain="..."`` follow its
``field="value"`` form. Not run against the live service, so ``verified_live``
is false.
"""

from __future__ import annotations

import base64
from typing import Any

from omniosint.indicators.types import IndicatorType
from omniosint.providers.assets import (
    check_answer,
    dig,
    from_rows,
    mapping,
    no_record,
    text_of,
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
from omniosint.providers.common import http_of, json_of, page_of, public_domain
from omniosint.providers.errors import (
    ProviderError,
    ProviderMalformedResponse,
    ProviderNotConfigured,
    ProviderRejectedInput,
)

BASE = "https://api.zoomeye.ai"
NAME = "ZoomEye"
KEY = "zoomeye.api_key"
SUCCESS = 60000
PAGE_SIZE = 100
FIELDS = (
    "ip",
    "port",
    "domain",
    "hostname",
    "service",
    "product",
    "version",
    "title",
    "update_time",
    "asn",
    "organization.name",
    "country.name",
    "city.name",
)

_COST = Cost(kind=CostKind.UNKNOWN, note="ZoomEye charges points per query.")
BY_IP = Capability(
    id="zoomeye.ip",
    name="Services seen by ZoomEye",
    description="The services ZoomEye has recorded on a public IP address.",
    accepts=frozenset({IndicatorType.IPV4, IndicatorType.IPV6}),
    cost=_COST,
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
    max_results=PAGE_SIZE,
)
BY_DOMAIN = Capability(
    id="zoomeye.domain",
    name="Hosts and services under a domain (ZoomEye)",
    description="The hosts and services ZoomEye has recorded under a domain.",
    accepts=frozenset({IndicatorType.DOMAIN}),
    cost=_COST,
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
    max_results=PAGE_SIZE,
)


def _headers(context: CollectionContext) -> dict[str, str]:
    key = context.credentials.get(KEY)
    if not key:
        raise ProviderNotConfigured()
    return {"API-KEY": key, "Content-Type": "application/json"}


def _document(page: RawPage) -> dict[str, Any]:
    document = json_of(page, name=NAME)
    if not isinstance(document, dict):
        raise ProviderMalformedResponse("ZoomEye's answer is not an object.")
    if document.get("code") != SUCCESS:
        reason = text_of(document.get("message"), 200) or "no reason given"
        raise ProviderRejectedInput(
            f"ZoomEye refused the request (code {document.get('code')}): {reason}."
        )
    return document


def query_for(indicator: Indicator) -> str:
    field = "domain" if indicator.type is IndicatorType.DOMAIN else "ip"
    value = indicator.value.replace("\\", "").replace('"', "")
    return f'{field}="{value}"'


class ZoomEyeProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="zoomeye",
        name=NAME,
        category="internet_assets",
        version="1.0",
        description="ZoomEye's search records: services on an address or under a domain.",
        capabilities=(BY_IP, BY_DOMAIN),
        rate_limit=RateLimit(requests=1, per_seconds=1.0, burst=1),
        homepage_url="https://www.zoomeye.ai/doc",
        terms_note=(
            "Needs a ZoomEye account; queries use points. Built from the v2 API reference; "
            "not verified against the live service."
        ),
        credential_names=(KEY,),
        credential_help=((KEY, "The API key at the bottom of your ZoomEye profile page."),),
        source_kind="api",
        verified_live=False,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        if capability.id == BY_DOMAIN.id:
            return public_domain(indicator.value)
        if not indicator.details.get("public", True):
            return "Not a public address; internet scanners have nothing on it."
        return None

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        body = {
            "qbase64": base64.b64encode(query_for(indicator).encode()).decode(),
            "page": 1,
            "pagesize": min(PAGE_SIZE, context.max_results),
            "fields": ",".join(FIELDS),
            "sub_type": "all",
        }
        response = await http_of(context).request(
            "POST", f"{BASE}/v2/search", json=body, headers=_headers(context)
        )
        check_answer(response, name=NAME, authenticated=True)
        page = page_of(response)
        _document(page)
        return RawResult(pages=(page,))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        records = _document(page).get("data") or []
        if not isinstance(records, list):
            raise ProviderMalformedResponse("ZoomEye's data is not a list.")
        rows = [
            {
                "ip": record.get("ip"),
                "port": record.get("port"),
                "service": record.get("service"),
                "product": record.get("product"),
                "version": record.get("version"),
                "title": record.get("title"),
                "domain": record.get("domain"),
                "hostname": record.get("hostname"),
                "asn": record.get("asn"),
                "organization": dig(record, "organization.name"),
                "country": dig(record, "country.name"),
                "city": dig(record, "city.name"),
                "seen_at": record.get("update_time"),
            }
            for record in (mapping(item) for item in records)
        ]
        domain = indicator.value if capability.id == BY_DOMAIN.id else None
        observations = from_rows(
            rows,
            provider=NAME,
            source_url=page.source_url,
            pointer="/pages/0/data",
            queried_domain=domain,
        )
        return observations or [
            no_record(
                provider=NAME,
                value=indicator.value,
                domain=domain is not None,
                source_url=page.source_url,
            )
        ]

    async def get_quota(self, context: CollectionContext) -> Quota | None:
        response = await http_of(context).request(
            "POST", f"{BASE}/v2/userinfo", headers=_headers(context)
        )
        check_answer(response, name=NAME, authenticated=True)
        subscription = mapping(
            mapping(_document(page_of(response)).get("data")).get("subscription")
        )
        points = subscription.get("points")
        try:
            remaining = float(points) if points is not None else None
        except (TypeError, ValueError):
            remaining = None
        return Quota(
            plan=text_of(subscription.get("plan"), 64),
            remaining=remaining,
            unit="points",
        )

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            quota = await self.get_quota(context)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail=f"{NAME} accepted the key.", quota=quota)
