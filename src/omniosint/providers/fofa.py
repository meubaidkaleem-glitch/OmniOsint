"""FOFA: services FOFA has recorded for an address or under a domain.

FOFA's API (https://en.fofa.info/api), base https://fofa.info/api/v1, takes the
key in the ``key`` query parameter (the account e-mail is no longer needed). The
key is removed from every URL kept with the evidence.

* ``GET /search/all?qbase64=&fields=&page=&size=``: the query is FOFA's search
  language, base64-encoded (``ip="1.2.3.4"``, ``domain="example.com"``); results
  are arrays in the order of ``fields``; ``error: true`` with ``errmsg`` reports
  a failure.
* ``GET /info/my``: the account, read by the health check.

FOFA's documentation pages could not be read outside a browser. The endpoint,
parameters and response shape follow the official clients published by FOFA
(fofapro/fofa-py, fofapro/fofa-go) and the field names on its API page. Not run
against the live service, so ``verified_live`` is false. Only fields named on
the API page are requested.
"""

from __future__ import annotations

import base64
from typing import Any

from omniosint.indicators.types import IndicatorType
from omniosint.providers.assets import (
    check_answer,
    from_rows,
    no_record,
    redacted_page,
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
from omniosint.providers.common import http_of, json_of, public_domain
from omniosint.providers.errors import (
    ProviderError,
    ProviderMalformedResponse,
    ProviderNotConfigured,
    ProviderRejectedInput,
)

BASE = "https://fofa.info/api/v1"
NAME = "FOFA"
KEY = "fofa.api_key"
FIELDS = ("ip", "port", "protocol", "host", "domain", "country", "city", "asn", "org")
PAGE_SIZE = 100

_COST = Cost(kind=CostKind.UNKNOWN, note="FOFA charges by membership level and points.")
BY_IP = Capability(
    id="fofa.ip",
    name="Services seen by FOFA",
    description="The services FOFA has recorded on a public IP address.",
    accepts=frozenset({IndicatorType.IPV4, IndicatorType.IPV6}),
    cost=_COST,
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
    max_results=PAGE_SIZE,
)
BY_DOMAIN = Capability(
    id="fofa.domain",
    name="Hosts and services under a domain (FOFA)",
    description="The hosts and services FOFA has recorded under a domain.",
    accepts=frozenset({IndicatorType.DOMAIN}),
    cost=_COST,
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
    max_results=PAGE_SIZE,
)


def _key(context: CollectionContext) -> str:
    key = context.credentials.get(KEY)
    if not key:
        raise ProviderNotConfigured()
    return key


def _document(page: RawPage) -> dict[str, Any]:
    document = json_of(page, name=NAME)
    if not isinstance(document, dict):
        raise ProviderMalformedResponse("FOFA's answer is not an object.")
    if document.get("error"):
        reason = text_of(document.get("errmsg"), 200) or "no reason given"
        raise ProviderRejectedInput(f"FOFA refused the request: {reason}.")
    return document


def query_for(indicator: Indicator) -> str:
    field = "domain" if indicator.type is IndicatorType.DOMAIN else "ip"
    value = indicator.value.replace("\\", "").replace('"', "")
    return f'{field}="{value}"'


class FofaProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="fofa",
        name=NAME,
        category="internet_assets",
        version="1.0",
        description="FOFA's search engine records: services on an address or under a domain.",
        capabilities=(BY_IP, BY_DOMAIN),
        rate_limit=RateLimit(requests=1, per_seconds=1.0, burst=1),
        homepage_url="https://en.fofa.info/api",
        terms_note=(
            "Needs a FOFA account; result fields and volumes depend on membership and "
            "points. Built from FOFA's official clients and API page; not verified "
            "against the live service."
        ),
        credential_names=(KEY,),
        credential_help=((KEY, "The API key shown in your FOFA personal centre."),),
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
        query = base64.b64encode(query_for(indicator).encode()).decode()
        response = await http_of(context).get(
            f"{BASE}/search/all",
            params={
                "key": _key(context),
                "qbase64": query,
                "fields": ",".join(FIELDS),
                "page": 1,
                "size": min(PAGE_SIZE, context.max_results),
            },
        )
        check_answer(response, name=NAME, authenticated=True)
        page = redacted_page(response, ("key",))
        _document(page)  # an error answer fails the job with FOFA's reason
        return RawResult(pages=(page,))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        document = _document(page)
        results = document.get("results") or []
        if not isinstance(results, list):
            raise ProviderMalformedResponse("FOFA's results are not a list.")
        rows = []
        for item in results:
            values = item if isinstance(item, list) else [item]
            record = dict(zip(FIELDS, values, strict=False))
            rows.append(
                {
                    "ip": record.get("ip"),
                    "port": record.get("port"),
                    "service": record.get("protocol"),
                    "host": record.get("host"),
                    "domain": record.get("domain"),
                    "country": record.get("country"),
                    "city": record.get("city"),
                    "asn": record.get("asn"),
                    "organization": record.get("org"),
                }
            )
        domain = indicator.value if capability.id == BY_DOMAIN.id else None
        observations = from_rows(
            rows,
            provider=NAME,
            source_url=page.source_url,
            pointer="/pages/0/results",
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

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            response = await http_of(context).get(f"{BASE}/info/my", params={"key": _key(context)})
            check_answer(response, name=NAME, authenticated=True)
            info = _document(redacted_page(response, ("key",)))
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        level = info.get("vip_level")
        quota = Quota(plan=f"VIP level {level}" if level is not None else None)
        return HealthResult(status="ok", detail=f"{NAME} accepted the key.", quota=quota)
