"""ONYPHE: ONYPHE's 30-day summary of an address or a domain.

ONYPHE API v2 (https://search.onyphe.io/docs/), base https://www.onyphe.io/api/v2,
with ``Authorization: bearer <key>``.

* ``GET /summary/ip/{ip}`` and ``/summary/domain/{domain}``: the last 10 or 100
  results per category (depending on the licence) from the last 30 days. Each
  result has ``@category`` (``datascan`` for services, ``geoloc``, ``resolver``,
  ``ctl``...) and ``@timestamp``. The envelope has ``error`` (0 on success) and
  ``text``.
* ``GET /user``: the licence, read by the health check. Its credit fields are
  not documented by name, so no quota is read.

``datascan`` field names (``port``, ``transport``, ``protocol``, ``product``,
``productvendor``, ``productversion``, ``cpe``, ``cve``, ``hostname``,
``domain``, ``fingerprint.sha256``, ``app.http.title``) follow ONYPHE's data
model, which writes nested fields as dotted names; both shapes are read. Not run
against the live service, so ``verified_live`` is false.
"""

from __future__ import annotations

from typing import Any

from omniosint.indicators.types import IndicatorType
from omniosint.providers.assets import (
    check_answer,
    dig,
    from_rows,
    host_observation,
    ip_of,
    mapping,
    no_record,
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
from omniosint.providers.common import http_of, json_of, page_of, public_domain
from omniosint.providers.errors import (
    ProviderError,
    ProviderMalformedResponse,
    ProviderNotConfigured,
    ProviderRejectedInput,
)

BASE = "https://www.onyphe.io/api/v2"
NAME = "ONYPHE"
KEY = "onyphe.api_key"
MAX_RESULTS = 500

_COST = Cost(kind=CostKind.UNKNOWN, note="ONYPHE counts credits by licence.")
SUMMARY_IP = Capability(
    id="onyphe.ip",
    name="30-day summary of an address (ONYPHE)",
    description=(
        "What ONYPHE recorded about a public IP address in the last 30 days: services "
        "(port, protocol, software, certificate) and location."
    ),
    accepts=frozenset({IndicatorType.IPV4, IndicatorType.IPV6}),
    cost=_COST,
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)
SUMMARY_DOMAIN = Capability(
    id="onyphe.domain",
    name="30-day summary of a domain (ONYPHE)",
    description="The services ONYPHE recorded under a domain in the last 30 days.",
    accepts=frozenset({IndicatorType.DOMAIN}),
    cost=_COST,
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)


def _headers(context: CollectionContext) -> dict[str, str]:
    key = context.credentials.get(KEY)
    if not key:
        raise ProviderNotConfigured()
    return {"Authorization": f"bearer {key}", "Content-Type": "application/json"}


def _document(page: RawPage) -> dict[str, Any]:
    document = json_of(page, name=NAME)
    if not isinstance(document, dict):
        raise ProviderMalformedResponse("ONYPHE's answer is not an object.")
    if document.get("error") not in (0, None):
        reason = text_of(document.get("text"), 200) or "no reason given"
        raise ProviderRejectedInput(
            f"ONYPHE refused the request (error {document.get('error')}): {reason}."
        )
    return document


class OnypheProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="onyphe",
        name=NAME,
        category="internet_assets",
        version="1.0",
        description="ONYPHE's 30-day summaries: services on an address or under a domain.",
        capabilities=(SUMMARY_IP, SUMMARY_DOMAIN),
        rate_limit=RateLimit(requests=1, per_seconds=1.0, burst=1),
        homepage_url="https://search.onyphe.io/docs/",
        terms_note=(
            "Needs an ONYPHE licence; the categories and the number of results depend on "
            "it. Built from the documentation; not verified against the live service."
        ),
        credential_names=(KEY,),
        credential_help=((KEY, "The API key shown on your ONYPHE account page."),),
        source_kind="api",
        verified_live=False,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        if capability.id == SUMMARY_DOMAIN.id:
            return public_domain(indicator.value)
        if not indicator.details.get("public", True):
            return "Not a public address; internet scanners have nothing on it."
        return None

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        kind = "domain" if context.capability.id == SUMMARY_DOMAIN.id else "ip"
        response = await http_of(context).get(
            f"{BASE}/summary/{kind}/{indicator.value}", headers=_headers(context)
        )
        check_answer(response, name=NAME, authenticated=True)
        page = page_of(response)
        _document(page)
        return RawResult(pages=(page,))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        results = [mapping(item) for item in _document(page).get("results") or []]
        domain = indicator.value if capability.id == SUMMARY_DOMAIN.id else None
        rows = [
            {
                "ip": record.get("ip"),
                "port": record.get("port"),
                "transport": record.get("transport"),
                "service": record.get("protocol"),
                "product": record.get("product"),
                "vendor": record.get("productvendor"),
                "version": record.get("productversion"),
                "cpe": record.get("cpe"),
                "vulnerabilities": record.get("cve"),
                "title": dig(record, "app.http.title"),
                "hostname": record.get("hostname"),
                "domain": record.get("domain"),
                "certificate_sha256": dig(record, "fingerprint.sha256"),
                "asn": record.get("asn"),
                "organization": record.get("organization"),
                "country": record.get("country"),
                "city": record.get("city"),
                "seen_at": record.get("@timestamp"),
            }
            for record in results[:MAX_RESULTS]
            if record.get("@category") == "datascan"
        ]
        observations = from_rows(
            rows,
            provider=NAME,
            source_url=page.source_url,
            pointer="/pages/0/results",
            queried_domain=domain,
        )
        if domain is None:
            geo = next((item for item in results if item.get("@category") == "geoloc"), None)
            if geo is not None:
                observations.append(
                    host_observation(
                        provider=NAME,
                        ip=ip_of(geo.get("ip")) or indicator.value,
                        organization=geo.get("organization"),
                        asn=geo.get("asn"),
                        country=geo.get("country"),
                        city=geo.get("city"),
                        updated_at=geo.get("@timestamp"),
                        source_url=page.source_url,
                        raw_pointer="/pages/0/results",
                        extra={
                            "categories": sorted({str(item.get("@category")) for item in results}),
                            "names": texts(geo.get("hostname")) or None,
                        },
                    )
                )
        return observations or [
            no_record(
                provider=NAME,
                value=indicator.value,
                domain=domain is not None,
                source_url=page.source_url,
                note=f"{NAME} recorded nothing here in the last 30 days.",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            response = await http_of(context).get(f"{BASE}/user", headers=_headers(context))
            check_answer(response, name=NAME, authenticated=True)
            _document(page_of(response))
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(
            status="ok",
            detail=f"{NAME} accepted the key. Remaining credits are not read: their field "
            "names are not documented.",
        )
