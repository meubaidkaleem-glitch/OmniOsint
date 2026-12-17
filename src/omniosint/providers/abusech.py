"""abuse.ch: URLhaus (malware URLs), ThreatFox (IOCs) and MalwareBazaar
(malware samples).

All three need an abuse.ch Auth-Key in the ``Auth-Key`` header (requests
without one were answered 401 ``{"error": "Unauthorized"}`` when checked from
this build environment), and one key serves all three, so they share the
``abusech.auth_key`` credential. Their terms allow non-commercial use; commercial
use needs a Spamhaus subscription, and high-volume automated harvesting is not
allowed.

* URLhaus (https://urlhaus-api.abuse.ch/): ``POST /v1/host/`` (form ``host``)
  and ``POST /v1/url/`` (form ``url``). ``query_status`` is ``ok``,
  ``no_results`` or ``invalid_host``/``invalid_url``.
* ThreatFox (https://threatfox.abuse.ch/api/): ``POST /api/v1/`` with JSON
  ``{"query": "search_ioc", "search_term": ...}`` or ``{"query":
  "search_hash", "hash": ...}``. ``query_status`` ``ok`` with ``data[]`` or
  ``no_result``. IOCs older than six months expire from the search.
* MalwareBazaar (https://bazaar.abuse.ch/api/): ``POST /api/v1/`` form
  ``query=get_info&hash=``. ``query_status`` ``ok``, ``hash_not_found``,
  ``illegal_hash``.

Built from the documentation and not run with a key, so not verified live.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlencode

from omniosint.indicators.types import IndicatorType
from omniosint.net.http import HttpResponse
from omniosint.providers.assets import check_answer, mapping, text_of, texts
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
)
from omniosint.providers.common import compact, http_of, json_of, page_of, public_domain
from omniosint.providers.errors import (
    ProviderError,
    ProviderMalformedResponse,
    ProviderNotConfigured,
    ProviderRejectedInput,
)
from omniosint.providers.threat import verdict

KEY = "abusech.auth_key"
KEY_HELP = ((KEY, "The Auth-Key from your abuse.ch account (auth.abuse.ch); one key serves all."),)
TERMS = (
    "Needs an abuse.ch Auth-Key (free). Non-commercial use only; commercial use needs a "
    "Spamhaus subscription, and high-volume automated harvesting is not allowed. Built from "
    "the documentation; not verified against the live service."
)
URLHAUS = "URLhaus"
THREATFOX = "ThreatFox"
MALWAREBAZAAR = "MalwareBazaar"
ADDRESSES = (IndicatorType.IPV4, IndicatorType.IPV6)
MAX_ITEMS = 25


def _key(context: CollectionContext) -> str:
    key = context.credentials.get(KEY)
    if not key:
        raise ProviderNotConfigured()
    return key


async def _post_form(
    context: CollectionContext, url: str, form: dict[str, str], key: str
) -> HttpResponse:
    return await http_of(context).request(
        "POST",
        url,
        content=urlencode(form).encode(),
        headers={"Auth-Key": key, "Content-Type": "application/x-www-form-urlencoded"},
    )


def _not_public(indicator: Indicator) -> str | None:
    if indicator.type is IndicatorType.DOMAIN:
        return public_domain(indicator.value)
    if indicator.type in ADDRESSES and not indicator.details.get("public", True):
        return "Not a public address; abuse.ch lists have nothing on it."
    return None


def _status_of(page: RawPage, name: str) -> tuple[str, dict[str, Any]]:
    document = mapping(json_of(page, name=name))
    status = text_of(document.get("query_status"), 60)
    if not status:
        raise ProviderMalformedResponse(f"{name}'s answer has no query status.")
    return status, document


def _rejected(name: str, status: str) -> ProviderRejectedInput:
    return ProviderRejectedInput(f"{name} rejected the query ({status}).")


async def _health(
    provider: IntelligenceProvider, name: str, probe: Indicator, context: CollectionContext
) -> HealthResult:
    try:
        await provider.collect(probe, context)
    except ProviderError as error:
        return HealthResult(status="failed", detail=error.message)
    return HealthResult(status="ok", detail=f"{name} accepted the key (one lookup used).")


URLHAUS_LOOKUP = Capability(
    id="urlhaus.lookup",
    name="Malware distribution URLs (URLhaus)",
    description=(
        "Whether URLhaus lists a URL, or URLs on a host, as distributing malware: status, "
        "threat, tags, when added and whether still online."
    ),
    accepts=frozenset({IndicatorType.URL, IndicatorType.DOMAIN, *ADDRESSES}),
    cache_ttl_seconds=12 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)


class UrlhausProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="urlhaus",
        name=URLHAUS,
        category="threat",
        version="1.0",
        description="abuse.ch's list of URLs used to distribute malware.",
        capabilities=(URLHAUS_LOOKUP,),
        rate_limit=RateLimit(requests=1, per_seconds=1.0, burst=2),
        homepage_url="https://urlhaus-api.abuse.ch/",
        terms_note=TERMS,
        credential_names=(KEY,),
        credential_help=KEY_HELP,
        source_kind="api",
        verified_live=False,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        return _not_public(indicator)

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        key = _key(context)
        if indicator.type is IndicatorType.URL:
            url, form = "https://urlhaus-api.abuse.ch/v1/url/", {"url": indicator.value}
        else:
            url, form = "https://urlhaus-api.abuse.ch/v1/host/", {"host": indicator.value}
        response = await _post_form(context, url, form, key)
        check_answer(response, name=URLHAUS, authenticated=True)
        return RawResult(pages=(page_of(response),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        status, document = _status_of(page, URLHAUS)
        if status == "no_results":
            return [
                verdict(
                    indicator,
                    provider=URLHAUS,
                    status="no_record",
                    summary="Not listed by URLhaus.",
                    source_url=page.source_url,
                )
            ]
        if status != "ok":
            raise _rejected(URLHAUS, status)
        blacklists = {k: v for k, v in mapping(document.get("blacklists")).items() if v}
        if indicator.type is IndicatorType.URL:
            url_status = text_of(document.get("url_status"), 20)
            return [
                verdict(
                    indicator,
                    provider=URLHAUS,
                    status="flagged",
                    summary=f"Listed as a malware URL ({url_status or 'status unknown'})",
                    details=compact(
                        {
                            "url_status": url_status,
                            "threat": text_of(document.get("threat"), 80),
                            "last_online": text_of(document.get("last_online"), 40),
                            "reporter": text_of(document.get("reporter"), 80),
                            "other_lists": blacklists or None,
                            "payloads": [
                                compact(
                                    {
                                        "sha256": text_of(mapping(p).get("response_sha256"), 64),
                                        "file_type": text_of(mapping(p).get("file_type"), 40),
                                        "signature": text_of(mapping(p).get("signature"), 120),
                                        "first_seen": text_of(mapping(p).get("firstseen"), 40),
                                    }
                                )
                                for p in (document.get("payloads") or [])[:MAX_ITEMS]
                            ]
                            or None,
                        }
                    ),
                    tags=texts(document.get("tags")),
                    first_seen=document.get("date_added"),
                    link=text_of(document.get("urlhaus_reference"), 300),
                    source_url=page.source_url,
                )
            ]
        urls = [mapping(u) for u in document.get("urls") or []]
        online = sum(1 for u in urls if u.get("url_status") == "online")
        count = int(document.get("url_count") or len(urls))
        return [
            verdict(
                indicator,
                provider=URLHAUS,
                status="flagged" if count else "not_flagged",
                summary=f"{count} malware URLs listed on this host, {online} online when listed",
                details=compact(
                    {
                        "url_count": count,
                        "online": online,
                        "other_lists": blacklists or None,
                        "urls": [
                            compact(
                                {
                                    "url": text_of(u.get("url"), 500),
                                    "status": text_of(u.get("url_status"), 20),
                                    "threat": text_of(u.get("threat"), 80),
                                    "added": text_of(u.get("date_added"), 40),
                                    "link": text_of(u.get("urlhaus_reference"), 300),
                                }
                            )
                            for u in urls[:MAX_ITEMS]
                        ]
                        or None,
                    }
                ),
                tags={tag for u in urls for tag in texts(u.get("tags"))},
                first_seen=document.get("firstseen"),
                link=text_of(document.get("urlhaus_reference"), 300),
                source_url=page.source_url,
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        probe = Indicator(type=IndicatorType.DOMAIN, value="example.com", display="example.com")
        return await _health(self, URLHAUS, probe, context)


THREATFOX_SEARCH = Capability(
    id="threatfox.search",
    name="Indicators of compromise (ThreatFox)",
    description=(
        "Whether ThreatFox lists an address, domain, URL or file hash as an indicator of "
        "compromise: malware family, threat type, confidence and when seen."
    ),
    accepts=frozenset(
        {IndicatorType.URL, IndicatorType.DOMAIN, IndicatorType.FILE_HASH, *ADDRESSES}
    ),
    cache_ttl_seconds=12 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)


def _matches(indicator: Indicator, ioc: str) -> bool:
    """A ThreatFox IOC that is this indicator (addresses are often ``ip:port``)."""
    value = indicator.value.lower()
    ioc = ioc.lower()
    if ioc == value:
        return True
    if indicator.type in ADDRESSES or indicator.type is IndicatorType.DOMAIN:
        return ioc.startswith(value + ":") or ioc.startswith(f"[{value}]:")
    return False


class ThreatFoxProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="threatfox",
        name=THREATFOX,
        category="threat",
        version="1.0",
        description="abuse.ch's shared indicators of compromise.",
        capabilities=(THREATFOX_SEARCH,),
        rate_limit=RateLimit(requests=1, per_seconds=1.0, burst=2),
        homepage_url="https://threatfox.abuse.ch/api/",
        terms_note=TERMS,
        credential_names=(KEY,),
        credential_help=KEY_HELP,
        source_kind="api",
        verified_live=False,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        return _not_public(indicator)

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        key = _key(context)
        if indicator.type is IndicatorType.FILE_HASH:
            body: dict[str, Any] = {"query": "search_hash", "hash": indicator.value}
        else:
            body = {"query": "search_ioc", "search_term": indicator.value, "exact_match": False}
        response = await http_of(context).request(
            "POST", "https://threatfox-api.abuse.ch/api/v1/", json=body, headers={"Auth-Key": key}
        )
        check_answer(response, name=THREATFOX, authenticated=True)
        return RawResult(pages=(page_of(response),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        status, document = _status_of(page, THREATFOX)
        if status not in ("ok", "no_result"):
            raise _rejected(THREATFOX, status)
        rows = [mapping(r) for r in document.get("data") or []] if status == "ok" else []
        if indicator.type is not IndicatorType.FILE_HASH:
            rows = [r for r in rows if _matches(indicator, str(r.get("ioc") or ""))]
        if not rows:
            return [
                verdict(
                    indicator,
                    provider=THREATFOX,
                    status="no_record",
                    summary="Not listed by ThreatFox (entries expire after six months).",
                    source_url=page.source_url,
                )
            ]
        families = sorted(
            {str(r.get("malware_printable")) for r in rows if r.get("malware_printable")}
        )
        return [
            verdict(
                indicator,
                provider=THREATFOX,
                status="flagged",
                summary=f"{len(rows)} ThreatFox IOC entries"
                + (f" ({', '.join(families[:3])})" if families else ""),
                details=compact(
                    {
                        "malware": families or None,
                        "iocs": [
                            compact(
                                {
                                    "ioc": text_of(r.get("ioc"), 500),
                                    "ioc_type": text_of(r.get("ioc_type"), 40),
                                    "threat_type": text_of(
                                        r.get("threat_type_desc") or r.get("threat_type"), 120
                                    ),
                                    "malware": text_of(r.get("malware_printable"), 120),
                                    "malpedia": text_of(r.get("malware_malpedia"), 300),
                                    "confidence": r.get("confidence_level"),
                                    "first_seen": text_of(r.get("first_seen"), 40),
                                    "last_seen": text_of(r.get("last_seen"), 40),
                                    "reference": text_of(r.get("reference"), 300),
                                    "link": f"https://threatfox.abuse.ch/ioc/{r['id']}/"
                                    if r.get("id")
                                    else None,
                                }
                            )
                            for r in rows[:MAX_ITEMS]
                        ],
                    }
                ),
                tags={tag for r in rows for tag in texts(r.get("tags"))},
                first_seen=min(
                    (str(r["first_seen"]) for r in rows if r.get("first_seen")), default=None
                ),
                last_seen=max(
                    (str(r["last_seen"]) for r in rows if r.get("last_seen")), default=None
                ),
                source_url=page.source_url,
                raw_pointer="/pages/0/data",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        probe = Indicator(type=IndicatorType.DOMAIN, value="example.com", display="example.com")
        return await _health(self, THREATFOX, probe, context)


MALWAREBAZAAR_INFO = Capability(
    id="malwarebazaar.info",
    name="Malware sample record (MalwareBazaar)",
    description=(
        "Whether MalwareBazaar holds a sample with this hash: signature, file type and name, "
        "tags and when first and last seen. Samples are never downloaded."
    ),
    accepts=frozenset({IndicatorType.FILE_HASH}),
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)


class MalwareBazaarProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="malwarebazaar",
        name=MALWAREBAZAAR,
        category="threat",
        version="1.0",
        description="abuse.ch's malware sample records, looked up by hash.",
        capabilities=(MALWAREBAZAAR_INFO,),
        rate_limit=RateLimit(requests=1, per_seconds=1.0, burst=2),
        homepage_url="https://bazaar.abuse.ch/api/",
        terms_note=TERMS,
        credential_names=(KEY,),
        credential_help=KEY_HELP,
        source_kind="api",
        verified_live=False,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        if len(indicator.value) not in (32, 40, 64):
            return "MalwareBazaar looks up MD5, SHA-1 and SHA-256 hashes only."
        return None

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        key = _key(context)
        response = await _post_form(
            context,
            "https://mb-api.abuse.ch/api/v1/",
            {"query": "get_info", "hash": indicator.value},
            key,
        )
        check_answer(response, name=MALWAREBAZAAR, authenticated=True)
        return RawResult(pages=(page_of(response),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        status, document = _status_of(page, MALWAREBAZAAR)
        if status == "hash_not_found":
            return [
                verdict(
                    indicator,
                    provider=MALWAREBAZAAR,
                    status="no_record",
                    summary="MalwareBazaar holds no sample with this hash.",
                    source_url=page.source_url,
                )
            ]
        if status != "ok":
            raise _rejected(MALWAREBAZAAR, status)
        rows = [mapping(r) for r in document.get("data") or []]
        if not rows:
            raise ProviderMalformedResponse("MalwareBazaar answered ok with no sample.")
        sample = rows[0]
        signature = text_of(sample.get("signature"), 120)
        sha256 = text_of(sample.get("sha256_hash"), 64)
        return [
            verdict(
                indicator,
                provider=MALWAREBAZAAR,
                status="flagged",
                summary="A known malware sample" + (f" ({signature})" if signature else ""),
                details=compact(
                    {
                        "signature": signature,
                        "sha256": sha256,
                        "sha1": text_of(sample.get("sha1_hash"), 40),
                        "md5": text_of(sample.get("md5_hash"), 32),
                        "file_name": text_of(sample.get("file_name"), 300),
                        "file_type": text_of(sample.get("file_type"), 40),
                        "mime_type": text_of(sample.get("file_type_mime"), 120),
                        "size": sample.get("file_size"),
                        "delivery": text_of(sample.get("delivery_method"), 80),
                        "reporter": text_of(sample.get("reporter"), 80),
                    }
                ),
                tags=texts(sample.get("tags")),
                first_seen=sample.get("first_seen"),
                last_seen=sample.get("last_seen"),
                link=f"https://bazaar.abuse.ch/sample/{sha256}/" if sha256 else None,
                source_url=page.source_url,
                raw_pointer="/pages/0/data/0",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        probe = Indicator(type=IndicatorType.FILE_HASH, value="0" * 64, display="0" * 64)
        return await _health(self, MALWAREBAZAAR, probe, context)
