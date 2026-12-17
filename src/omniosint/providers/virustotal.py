"""VirusTotal: what VirusTotal's scanners and community say about an address,
domain, URL or file hash.

API v3 (https://docs.virustotal.com/reference/overview), base
https://www.virustotal.com/api/v3, key in the ``x-apikey`` header.

* ``GET /ip_addresses/{ip}``, ``/domains/{domain}``, ``/files/{hash}``, and
  ``/urls/{id}`` where the id is the URL in unpadded URL-safe base64.
* Answers ``{"data": {"id", "type", "attributes": {...}}}``; errors
  ``{"error": {"code", "message"}}`` (404 ``NotFoundError``, 401
  ``WrongCredentialsError``, 429 ``QuotaExceededError``).

The public API allows 500 requests a day and 4 a minute, and must not be used
in commercial products or services (VirusTotal's terms). The documentation
names no quota endpoint, so the health check only confirms the key. Not run
against the live service (no key), so ``verified_live`` is false.
"""

from __future__ import annotations

import base64
from typing import Any

from omniosint.indicators.types import IndicatorType
from omniosint.providers.assets import check_answer, mapping, text_of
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
from omniosint.providers.common import compact, http_of, json_of, page_of, public_domain
from omniosint.providers.errors import (
    ProviderError,
    ProviderMalformedResponse,
    ProviderNotConfigured,
)
from omniosint.providers.threat import verdict

BASE = "https://www.virustotal.com/api/v3"
NAME = "VirusTotal"
KEY = "virustotal.api_key"
GUI = "https://www.virustotal.com/gui"

REPORT = Capability(
    id="virustotal.report",
    name="Detections and reputation (VirusTotal)",
    description=(
        "How many of VirusTotal's engines flag an address, domain, URL or file, its "
        "community reputation and votes, and the object's details."
    ),
    accepts=frozenset(
        {
            IndicatorType.IPV4,
            IndicatorType.IPV6,
            IndicatorType.DOMAIN,
            IndicatorType.URL,
            IndicatorType.FILE_HASH,
        }
    ),
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)


def url_id(url: str) -> str:
    """VirusTotal's URL identifier: unpadded URL-safe base64 of the URL."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def path_for(indicator: Indicator) -> tuple[str, str]:
    """The API path and the web page section for an indicator."""
    kind = indicator.type
    if kind in (IndicatorType.IPV4, IndicatorType.IPV6):
        return f"/ip_addresses/{indicator.value}", f"ip-address/{indicator.value}"
    if kind is IndicatorType.DOMAIN:
        return f"/domains/{indicator.value}", f"domain/{indicator.value}"
    if kind is IndicatorType.URL:
        return f"/urls/{url_id(indicator.value)}", f"url/{url_id(indicator.value)}"
    return f"/files/{indicator.value}", f"file/{indicator.value}"


class VirusTotalProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="virustotal",
        name=NAME,
        category="threat",
        version="1.0",
        description="VirusTotal's engine detections, reputation and object details.",
        capabilities=(REPORT,),
        rate_limit=RateLimit(requests=4, per_seconds=60.0, burst=4),
        homepage_url="https://docs.virustotal.com/reference/overview",
        terms_note=(
            "Needs a VirusTotal key. The public API allows 500 requests a day and 4 a "
            "minute, and must not be used in commercial products or services. Built from "
            "the documentation; not verified against the live service."
        ),
        credential_names=(KEY,),
        credential_help=((KEY, "The API key on your VirusTotal profile (API key menu)."),),
        source_kind="api",
        verified_live=False,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        if indicator.type is IndicatorType.DOMAIN:
            return public_domain(indicator.value)
        if indicator.type in (IndicatorType.IPV4, IndicatorType.IPV6) and not indicator.details.get(
            "public", True
        ):
            return "Not a public address; reputation services have nothing on it."
        return None

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        key = context.credentials.get(KEY)
        if not key:
            raise ProviderNotConfigured()
        path, _gui = path_for(indicator)
        response = await http_of(context).get(BASE + path, headers={"x-apikey": key})
        check_answer(response, name=NAME, authenticated=True, allow=(404,))
        return RawResult(pages=(page_of(response),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        _path, gui = path_for(indicator)
        if page.status_code == 404:
            return [
                verdict(
                    indicator,
                    provider=NAME,
                    status="no_record",
                    summary="VirusTotal has no report on this.",
                    source_url=page.source_url,
                )
            ]
        data = mapping(mapping(json_of(page, name=NAME)).get("data"))
        attributes = mapping(data.get("attributes"))
        if not data or not attributes:
            raise ProviderMalformedResponse("VirusTotal's answer has no attributes.")
        stats = mapping(attributes.get("last_analysis_stats"))
        counts = {
            key: int(stats.get(key) or 0)
            for key in ("malicious", "suspicious", "harmless", "undetected", "timeout")
        }
        engines = sum(counts.values())
        flagged = counts["malicious"] + counts["suspicious"] > 0
        summary = (
            f"{counts['malicious']} of {engines} engines flag it malicious, "
            f"{counts['suspicious']} suspicious"
            if engines
            else "No engine analysis yet."
        )
        votes = mapping(attributes.get("total_votes"))
        details: dict[str, Any] = compact(
            {
                "engines": counts,
                "reputation": attributes.get("reputation"),
                "votes": compact(
                    {"harmless": votes.get("harmless"), "malicious": votes.get("malicious")}
                ),
                "last_analysis_date": attributes.get("last_analysis_date"),
                "as_owner": text_of(attributes.get("as_owner"), 200),
                "asn": attributes.get("asn"),
                "country": text_of(attributes.get("country"), 8),
                "network": text_of(attributes.get("network"), 64),
                "registrar": text_of(attributes.get("registrar"), 200),
                "creation_date": attributes.get("creation_date"),
                "categories": attributes.get("categories") or None,
                "title": text_of(attributes.get("title"), 300),
                "final_url": text_of(attributes.get("last_final_url"), 1000),
                "http_status": attributes.get("last_http_response_code"),
                "md5": text_of(attributes.get("md5"), 32),
                "sha1": text_of(attributes.get("sha1"), 40),
                "sha256": text_of(attributes.get("sha256"), 64),
                "size": attributes.get("size"),
                "file_type": text_of(attributes.get("type_description"), 120),
                "file_name": text_of(attributes.get("meaningful_name"), 300),
                "threat_verdict": text_of(attributes.get("threat_verdict"), 40),
            }
        )
        return [
            verdict(
                indicator,
                provider=NAME,
                status="flagged" if flagged else "not_flagged",
                summary=summary,
                details=details,
                tags=attributes.get("tags") or [],
                link=f"{GUI}/{gui}",
                source_url=page.source_url,
                raw_pointer="/pages/0/data/attributes",
                original={"last_analysis_stats": stats},
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        key = context.credentials.get(KEY)
        if not key:
            raise ProviderNotConfigured()
        try:
            response = await http_of(context).get(
                f"{BASE}/ip_addresses/8.8.8.8", headers={"x-apikey": key}
            )
            check_answer(response, name=NAME, authenticated=True)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(
            status="ok",
            detail=f"{NAME} accepted the key (one lookup used). The documentation names no "
            "quota endpoint, so what is left is not read.",
        )
