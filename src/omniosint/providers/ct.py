"""Certificate transparency: certificates logged for a domain and its subdomains.

Public CT logs record every certificate a trusted authority issues, so the
names on them reveal host names under a domain. Two services search the logs:
crt.sh (Sectigo's community service) and Cert Spotter (SSLMate's API).

Each lookup gives one ``ct.names`` observation, the distinct host names with
when they were first and last seen, and one ``ct.certificate`` observation per
certificate, newest first, up to the capability's result limit. A name in a
certificate shows that someone obtained a certificate for it; it does not show
that the host exists or answers today.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.indicators.web import domain_facts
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
    RelatedEntity,
)
from omniosint.providers.common import compact, fetch, json_of, public_domain, related_host
from omniosint.providers.errors import (
    ProviderError,
    ProviderMalformedResponse,
    ProviderUnavailable,
)

MAX_NAMES = 2000
MAX_RELATED_NAMES = 500
MAX_NAMES_PER_CERTIFICATE = 50


@dataclass(slots=True)
class Certificate:
    source_id: str
    names: list[str]
    issuer: str | None
    not_before: str | None
    not_after: str | None
    serial: str | None = None
    sha256: str | None = None
    revoked: bool | None = None
    pointer: str = ""
    original: dict[str, Any] = field(default_factory=dict)


def _under(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def _clean(name: str) -> str:
    return name.strip().lower().rstrip(".")


def _iso(value: Any) -> str | None:
    if not value:
        return None
    text = str(value)
    # crt.sh gives UTC times without a zone designator.
    return text if text.endswith("Z") or "+" in text[10:] else text + "Z"


def observations_for(
    indicator: Indicator, certificates: Iterable[Certificate], source: str
) -> list[Observation]:
    """The names summary first, then each certificate, newest first."""
    domain = indicator.value
    facts = domain_facts(domain)
    entity_type = EntityType.SUBDOMAIN if facts and facts.is_subdomain else EntityType.DOMAIN
    unique: dict[str, Certificate] = {}
    for certificate in certificates:
        unique.setdefault(certificate.source_id, certificate)
    ordered = sorted(unique.values(), key=lambda c: c.not_before or "", reverse=True)
    names: dict[str, dict[str, Any]] = {}
    for certificate in ordered:
        for raw_name in certificate.names:
            name = _clean(raw_name)
            if not name or not _under(name.removeprefix("*."), domain):
                continue
            entry = names.setdefault(
                name, {"name": name, "certificates": 0, "first_seen": None, "last_seen": None}
            )
            entry["certificates"] += 1
            start, end = certificate.not_before, certificate.not_after
            if start and (entry["first_seen"] is None or start < entry["first_seen"]):
                entry["first_seen"] = start
            if end and (entry["last_seen"] is None or end > entry["last_seen"]):
                entry["last_seen"] = end
    listed = sorted(names.values(), key=lambda item: item["name"])
    related: list[RelatedEntity] = []
    for item in listed:
        host = item["name"].removeprefix("*.")
        if host == domain or len(related) >= MAX_RELATED_NAMES:
            continue
        if (link := related_host(host, "named_in_certificate")) is not None and link not in related:
            related.append(link)
    summary = Observation(
        kind="ct.names",
        entity_type=entity_type,
        entity_value=domain,
        attributes=compact(
            {
                "source": source,
                "certificates": len(ordered),
                "names": listed[:MAX_NAMES],
                "names_total": len(listed),
                "wildcards": sorted(n["name"] for n in listed if n["name"].startswith("*.")),
                "note": (
                    "Names come from certificates in public CT logs: someone obtained a "
                    "certificate for each, which does not show that the host exists today."
                ),
            }
        ),
        related=tuple(related),
        raw_pointer="/pages",
    )
    result = [summary]
    for certificate in ordered:
        own = [_clean(name) for name in certificate.names][:MAX_NAMES_PER_CERTIFICATE]
        links: list[RelatedEntity] = []
        if certificate.sha256:
            links.append(
                RelatedEntity(
                    type=EntityType.CERTIFICATE, value=certificate.sha256, relation="certificate"
                )
            )
        for name in own:
            host = name.removeprefix("*.")
            if host == domain:
                continue
            relation = "named_in_certificate" if _under(host, domain) else "shares_certificate"
            if (link := related_host(host, relation)) is not None and link not in links:
                links.append(link)
        result.append(
            Observation(
                kind="ct.certificate",
                entity_type=entity_type,
                entity_value=domain,
                attributes=compact(
                    {
                        "source": source,
                        "log_entry_id": certificate.source_id,
                        "sha256": certificate.sha256,
                        "serial": certificate.serial,
                        "issuer": certificate.issuer,
                        "names": own,
                        "not_before": certificate.not_before,
                        "not_after": certificate.not_after,
                        "revoked": certificate.revoked,
                    }
                ),
                related=tuple(links),
                provider_object_id=certificate.source_id[:256],
                raw_pointer=certificate.pointer,
                original=certificate.original,
            )
        )
    return result


def _options(context: CollectionContext) -> bool:
    value = context.options.get("include_expired")
    return str(value).lower() in ("1", "true", "yes") if value is not None else False


# ---------------------------------------------------------------- crt.sh
CRTSH_SEARCH = Capability(
    id="crtsh.search",
    name="Certificate transparency (crt.sh)",
    description=(
        "Certificates logged for a domain and the names under it, from crt.sh. "
        "Unexpired certificates only, unless include_expired is set."
    ),
    accepts=frozenset({IndicatorType.DOMAIN}),
    cache_ttl_seconds=12 * 3600,
    timeout_seconds=90.0,
    max_pages=1,
    max_results=251,
)


class CrtShProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="crtsh",
        name="crt.sh",
        category="dns_domain",
        version="1.0",
        description="Searches public certificate transparency logs through crt.sh.",
        capabilities=(CRTSH_SEARCH,),
        # A community service without guarantees: asked gently.
        rate_limit=RateLimit(requests=1, per_seconds=3.0, burst=2),
        homepage_url="https://crt.sh/",
        terms_note=(
            "Community service run by Sectigo with no availability guarantee; often slow. "
            "Queried sparingly and cached."
        ),
        source_kind="api",
        verified_live=True,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        return public_domain(indicator.value)

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        # crt.sh's identity search matches the name and the names under it.
        params: dict[str, str] = {"q": indicator.value, "output": "json", "deduplicate": "Y"}
        if not _options(context):
            params["exclude"] = "expired"
        page, _response = await fetch(
            context,
            "https://crt.sh/",
            name="crt.sh",
            params=params,
            allow=(404,),
            read_timeout=CRTSH_SEARCH.timeout_seconds - 10,
        )
        if page.status_code == 404:
            # A search without results answers an empty list; a 404 is what crt.sh
            # sends when its database gives up under load. It is not "no certificates".
            raise ProviderUnavailable(
                "crt.sh did not complete the search (HTTP 404, usually a sign of load)."
            )
        return RawResult(pages=(page,))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        certificates = []
        for page_index, page in enumerate(raw.pages):
            rows = json_of(page, name="crt.sh") if page.content.strip() else []
            if not isinstance(rows, list):
                raise ProviderMalformedResponse("crt.sh did not return a list.")
            for row_index, row in enumerate(rows):
                if not isinstance(row, dict) or row.get("id") is None:
                    raise ProviderMalformedResponse("A crt.sh row has no id.")
                names = [
                    name for name in str(row.get("name_value") or "").split("\n") if name.strip()
                ]
                common = str(row.get("common_name") or "").strip()
                if common and common not in names:
                    names.append(common)
                certificates.append(
                    Certificate(
                        source_id=str(row["id"]),
                        names=names,
                        issuer=row.get("issuer_name"),
                        not_before=_iso(row.get("not_before")),
                        not_after=_iso(row.get("not_after")),
                        serial=row.get("serial_number"),
                        pointer=f"/pages/{page_index}/{row_index}",
                        original={
                            key: row.get(key)
                            for key in ("id", "issuer_name", "common_name", "serial_number")
                        },
                    )
                )
        return observations_for(indicator, certificates, "crt.sh")

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            await fetch(
                context,
                "https://crt.sh/",
                name="crt.sh",
                params={"q": "example.com", "output": "json", "exclude": "expired"},
            )
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail="crt.sh answered a search.")


# ---------------------------------------------------------------- Cert Spotter
CERTSPOTTER_KEY = "certspotter.api_key"
CERTSPOTTER_SEARCH = Capability(
    id="certspotter.issuances",
    name="Certificate transparency (Cert Spotter)",
    description=(
        "Unexpired certificates issued for a domain and its subdomains, with their "
        "SHA-256 fingerprints, from SSLMate's Cert Spotter API."
    ),
    accepts=frozenset({IndicatorType.DOMAIN}),
    cost=Cost(
        CostKind.FREE,
        note="A few searches per hour without a key; an API key raises the limit.",
    ),
    cache_ttl_seconds=12 * 3600,
    timeout_seconds=90.0,
    max_pages=5,
    max_results=251,
)
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"


class CertSpotterProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="certspotter",
        name="Cert Spotter",
        category="dns_domain",
        version="1.0",
        description="Searches certificate transparency logs through SSLMate's Cert Spotter API.",
        capabilities=(CERTSPOTTER_SEARCH,),
        rate_limit=RateLimit(requests=1, per_seconds=5.0, burst=2),
        homepage_url="https://sslmate.com/ct_search_api/",
        terms_note="Limited unauthenticated use; an API key raises limits.",
        optional_credential_names=(CERTSPOTTER_KEY,),
        source_kind="api",
        verified_live=True,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        return public_domain(indicator.value)

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        headers: dict[str, str] = {}
        key = context.credentials.get(CERTSPOTTER_KEY)
        if key:
            headers["Authorization"] = f"Bearer {key}"
        pages: list[RawPage] = []
        after: str | None = None
        truncated, reason = False, None
        for number in range(context.max_pages):
            params: dict[str, str | list[str]] = {
                "domain": indicator.value,
                "include_subdomains": "true",
                "expand": ["dns_names", "issuer"],
            }
            if after:
                params["after"] = after
            try:
                page, _response = await fetch(
                    context,
                    CERTSPOTTER_URL,
                    name="Cert Spotter",
                    params=params,
                    headers=headers,
                    authenticated=bool(key),
                )
            except ProviderError as error:
                if not pages:
                    raise
                truncated, reason = True, f"A later page failed: {error.message}"
                break
            pages.append(page)
            rows = json_of(page, name="Cert Spotter")
            if not isinstance(rows, list) or not rows:
                break
            after = str(rows[-1].get("id")) if isinstance(rows[-1], dict) else None
            if after is None:
                break
            if number == context.max_pages - 1:
                truncated, reason = True, f"Stopped after {context.max_pages} pages."
        return RawResult(pages=tuple(pages), truncated=truncated, truncation_reason=reason)

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        certificates = []
        for page_index, page in enumerate(raw.pages):
            rows = json_of(page, name="Cert Spotter")
            if not isinstance(rows, list):
                raise ProviderMalformedResponse("Cert Spotter did not return a list.")
            for row_index, row in enumerate(rows):
                if not isinstance(row, dict) or not row.get("id"):
                    raise ProviderMalformedResponse("A Cert Spotter issuance has no id.")
                issuer: dict[str, Any] = (
                    row["issuer"] if isinstance(row.get("issuer"), dict) else {}
                )
                revocation: dict[str, Any] = (
                    row["revocation"] if isinstance(row.get("revocation"), dict) else {}
                )
                certificates.append(
                    Certificate(
                        source_id=str(row["id"]),
                        names=[str(name) for name in row.get("dns_names") or []],
                        issuer=issuer.get("name") or issuer.get("friendly_name"),
                        not_before=row.get("not_before"),
                        not_after=row.get("not_after"),
                        sha256=row.get("cert_sha256"),
                        revoked=revocation.get("revoked") if revocation else row.get("revoked"),
                        pointer=f"/pages/{page_index}/{row_index}",
                        original={key: row.get(key) for key in ("id", "cert_sha256", "tbs_sha256")},
                    )
                )
        return observations_for(indicator, certificates, "Cert Spotter")
