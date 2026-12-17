"""Address reputation: AbuseIPDB and GreyNoise.

AbuseIPDB API v2 (https://docs.abuseipdb.com/): ``GET
https://api.abuseipdb.com/api/v2/check?ipAddress=&maxAgeInDays=`` with the
key in the ``Key`` header and ``Accept: application/json``. Answers ``data``
with ``abuseConfidenceScore``, ``totalReports``, ``numDistinctUsers``,
``lastReportedAt``, ``usageType``, ``isp``, ``domain``, ``countryCode``,
``isTor``, ``isWhitelisted``. Errors ``{"errors": [{"detail", "status"}]}``;
the daily limit (1,000 checks on the Standard plan) comes back as 429 with
``X-RateLimit-*`` and ``Retry-After`` headers.

GreyNoise Community API (https://docs.greynoise.io/): ``GET
https://api.greynoise.io/v3/community/{ip}``, key optional in the ``key``
header. Answers ``noise`` (seen scanning the internet in the last 90 days),
``riot`` (a known benign business service), ``classification``, ``name``,
``last_seen``, ``link``; 404 means not observed. Without a key the allowance
is a handful of lookups a day; ``GET /ping`` checks a key.

Neither was run against the live service with a key, so both are marked not
verified live. GreyNoise's keyless endpoint answered from this build
environment, but only with its rate-limit message.
"""

from __future__ import annotations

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
from omniosint.providers.common import compact, http_of, json_of, page_of
from omniosint.providers.errors import (
    ProviderError,
    ProviderMalformedResponse,
    ProviderNotConfigured,
)
from omniosint.providers.threat import Status, verdict

ABUSEIPDB = "AbuseIPDB"
ABUSEIPDB_KEY = "abuseipdb.api_key"
GREYNOISE = "GreyNoise"
GREYNOISE_KEY = "greynoise.api_key"
ADDRESSES = frozenset({IndicatorType.IPV4, IndicatorType.IPV6})

ABUSE_CHECK = Capability(
    id="abuseipdb.check",
    name="Abuse reports (AbuseIPDB)",
    description=(
        "Reports of abuse from an address in the last 90 days: confidence score, report "
        "and reporter counts, last report, usage type and network."
    ),
    accepts=ADDRESSES,
    cache_ttl_seconds=12 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)
GREYNOISE_CHECK = Capability(
    id="greynoise.community",
    name="Internet scanning and known services (GreyNoise)",
    description=(
        "Whether GreyNoise saw an address scanning the internet in the last 90 days, or "
        "knows it as a common business service, and how it classifies it."
    ),
    accepts=ADDRESSES,
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)


def _public(indicator: Indicator) -> str | None:
    if not indicator.details.get("public", True):
        return "Not a public address; reputation services have nothing on it."
    return None


class AbuseIpdbProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="abuseipdb",
        name=ABUSEIPDB,
        category="threat",
        version="1.0",
        description="Community abuse reports about IP addresses.",
        capabilities=(ABUSE_CHECK,),
        rate_limit=RateLimit(requests=1, per_seconds=1.0, burst=2),
        homepage_url="https://docs.abuseipdb.com/",
        terms_note=(
            "Needs an AbuseIPDB key; 1,000 checks a day on the Standard plan. Built from the "
            "documentation; not verified against the live service."
        ),
        credential_names=(ABUSEIPDB_KEY,),
        credential_help=((ABUSEIPDB_KEY, "The key from your AbuseIPDB account (API tab)."),),
        source_kind="api",
        verified_live=False,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        return _public(indicator)

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        key = context.credentials.get(ABUSEIPDB_KEY)
        if not key:
            raise ProviderNotConfigured()
        response = await http_of(context).get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": indicator.value, "maxAgeInDays": 90},
            headers={"Key": key, "Accept": "application/json"},
        )
        check_answer(response, name=ABUSEIPDB, authenticated=True)
        return RawResult(pages=(page_of(response),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        data = mapping(mapping(json_of(page, name=ABUSEIPDB)).get("data"))
        if "abuseConfidenceScore" not in data:
            raise ProviderMalformedResponse("AbuseIPDB's answer has no confidence score.")
        score = int(data.get("abuseConfidenceScore") or 0)
        reports = int(data.get("totalReports") or 0)
        users = int(data.get("numDistinctUsers") or 0)
        status: Status = (
            "benign" if data.get("isWhitelisted") else ("flagged" if reports else "not_flagged")
        )
        summary = (
            f"Abuse confidence {score}% from {reports} reports by {users} users in 90 days"
            if reports
            else "No abuse reports in 90 days"
        )
        return [
            verdict(
                indicator,
                provider=ABUSEIPDB,
                status=status,
                summary=summary,
                details=compact(
                    {
                        "confidence": score,
                        "reports": reports,
                        "reporters": users,
                        "usage_type": text_of(data.get("usageType"), 120),
                        "isp": text_of(data.get("isp"), 200),
                        "domain": text_of(data.get("domain"), 200),
                        "country": text_of(data.get("countryCode"), 8),
                        "tor": data.get("isTor"),
                        "allowlisted": data.get("isWhitelisted"),
                    }
                ),
                last_seen=data.get("lastReportedAt"),
                link=f"https://www.abuseipdb.com/check/{indicator.value}",
                source_url="https://api.abuseipdb.com/api/v2/check",
                raw_pointer="/pages/0/data",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            await self.collect(
                Indicator(type=IndicatorType.IPV4, value="8.8.8.8", display="8.8.8.8"),
                context,
            )
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail=f"{ABUSEIPDB} accepted the key (one check used).")


class GreyNoiseProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="greynoise",
        name=GREYNOISE,
        category="threat",
        version="1.0",
        description="GreyNoise's view of internet scanning and known benign services.",
        capabilities=(GREYNOISE_CHECK,),
        rate_limit=RateLimit(requests=1, per_seconds=2.0, burst=1),
        homepage_url="https://docs.greynoise.io/",
        terms_note=(
            "The Community API works without a key for a few lookups a day; a free account "
            "key raises that. Only the keyless \"not observed\" answer has been checked "
            "against the live service; answers for scanners and known services, and use "
            "with a key, are built from the documentation."
        ),
        optional_credential_names=(GREYNOISE_KEY,),
        credential_help=((GREYNOISE_KEY, "The API key from your GreyNoise account."),),
        source_kind="api",
        verified_live=False,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        return _public(indicator)

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        key = context.credentials.get(GREYNOISE_KEY)
        response = await http_of(context).get(
            f"https://api.greynoise.io/v3/community/{indicator.value}",
            headers={"key": key} if key else {},
        )
        check_answer(response, name=GREYNOISE, authenticated=bool(key), allow=(404,))
        return RawResult(pages=(page_of(response),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        data = mapping(json_of(page, name=GREYNOISE))
        if page.status_code == 404:
            return [
                verdict(
                    indicator,
                    provider=GREYNOISE,
                    status="no_record",
                    summary="Not observed scanning the internet, and not a known service.",
                    source_url=page.source_url,
                )
            ]
        if "noise" not in data and "riot" not in data:
            raise ProviderMalformedResponse("GreyNoise's answer has neither noise nor riot.")
        classification = text_of(data.get("classification"), 32)
        status: Status
        if data.get("riot"):
            status, summary = "benign", f"A known business service ({data.get('name') or 'named'})"
        elif data.get("noise"):
            status = "flagged" if classification == "malicious" else "not_flagged"
            summary = f"Seen scanning the internet; classified {classification or 'unknown'}"
        else:
            status, summary = "not_flagged", "Known to GreyNoise, not seen scanning"
        return [
            verdict(
                indicator,
                provider=GREYNOISE,
                status=status,
                summary=summary,
                details=compact(
                    {
                        "noise": data.get("noise"),
                        "known_service": data.get("riot"),
                        "classification": classification,
                        "name": text_of(data.get("name"), 200),
                    }
                ),
                last_seen=data.get("last_seen"),
                link=text_of(data.get("link"), 400),
                source_url=page.source_url,
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        key = context.credentials.get(GREYNOISE_KEY)
        if not key:
            return HealthResult(
                status="unknown",
                detail="No key: the Community API is used without one, a few lookups a day.",
            )
        try:
            response = await http_of(context).get(
                "https://api.greynoise.io/ping", headers={"key": key}
            )
            check_answer(response, name=GREYNOISE, authenticated=True)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail=f"{GREYNOISE} accepted the key.")
