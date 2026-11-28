"""The Wayback Machine: whether, and since when, a site has been archived.

Uses the Internet Archive's documented availability API, which returns the
archived snapshot closest to a given time. Asking for the closest to 1990 and
to now gives the earliest and the latest capture. The site itself is never
contacted.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.indicators.web import domain_facts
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
from omniosint.providers.common import compact, fetch, json_of, public_domain
from omniosint.providers.errors import ProviderError, ProviderMalformedResponse

URL = "https://archive.org/wayback/available"
NAME = "The Wayback Machine"

SNAPSHOTS = Capability(
    id="wayback.snapshots",
    name="Web archive snapshots",
    description="The earliest and the latest capture of a site in the Wayback Machine.",
    accepts=frozenset({IndicatorType.DOMAIN}),
    cache_ttl_seconds=7 * 24 * 3600,
    timeout_seconds=60.0,
    max_pages=2,
)


def _when(timestamp: str | None) -> str | None:
    if not timestamp or len(timestamp) < 8 or not timestamp.isdigit():
        return None
    try:
        # Wayback timestamps are in UTC.
        moment = datetime.strptime(timestamp[:14].ljust(14, "0") + "+0000", "%Y%m%d%H%M%S%z")
    except ValueError:
        return None
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _snapshot(document: Any) -> dict[str, Any] | None:
    if not isinstance(document, dict):
        raise ProviderMalformedResponse("The Wayback Machine's answer is not an object.")
    closest = (document.get("archived_snapshots") or {}).get("closest")
    if not isinstance(closest, dict) or not closest.get("available"):
        return None
    return compact(
        {
            "captured_at": _when(closest.get("timestamp")),
            "url": closest.get("url"),
            "http_status": closest.get("status"),
        }
    )


class WaybackProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="wayback",
        name="Wayback Machine",
        category="web",
        version="1.0",
        description="The Internet Archive's record of captures of a site.",
        capabilities=(SNAPSHOTS,),
        rate_limit=RateLimit(requests=1, per_seconds=2.0, burst=2),
        homepage_url="https://archive.org/help/wayback_api.php",
        terms_note="Rate-limited public service of the Internet Archive.",
        source_kind="api",
        verified_live=True,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        return public_domain(indicator.value)

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        earliest, _r = await fetch(
            context, URL, name=NAME, params={"url": indicator.value, "timestamp": "19900101"}
        )
        latest, _r = await fetch(context, URL, name=NAME, params={"url": indicator.value})
        return RawResult(pages=(earliest, latest))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        earliest = _snapshot(json_of(raw.pages[0], name=NAME))
        latest = _snapshot(json_of(raw.pages[1], name=NAME)) if len(raw.pages) > 1 else None
        facts = domain_facts(indicator.value)
        entity_type = EntityType.SUBDOMAIN if facts and facts.is_subdomain else EntityType.DOMAIN
        return [
            Observation(
                kind="web.archive",
                entity_type=entity_type,
                entity_value=indicator.value,
                attributes=compact(
                    {
                        "archived": bool(earliest or latest),
                        "earliest": earliest,
                        "latest": latest,
                        "note": (
                            "The availability service reports the capture closest to a "
                            "date; earliest and latest are those closest to 1990 and to now."
                        ),
                    }
                ),
                source_url=raw.pages[0].source_url,
                raw_pointer="/pages",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            await fetch(context, URL, name=NAME, params={"url": "example.com"})
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail="The availability API answered.")
