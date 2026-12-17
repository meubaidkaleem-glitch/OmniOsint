"""CISA's Known Exploited Vulnerabilities (KEV) catalogue.

The catalogue is one JSON file (about 2 MB, ``catalogVersion``,
``vulnerabilities[]`` with ``cveID``, ``vendorProject``, ``product``,
``vulnerabilityName``, ``dateAdded``, ``shortDescription``,
``requiredAction``, ``dueDate``, ``knownRansomwareCampaignUse``, ``notes``,
``cwes``). It is downloaded once and reused for a few hours, so looking up
many CVEs costs one download; the raw response kept with each result is the
catalogue itself, stored once (raw responses are content-addressed).

A CVE missing from the catalogue is recorded as such, with the catalogue
version: absence means CISA has not listed it, not that it is unexploited.
"""

from __future__ import annotations

import time
from typing import Any, ClassVar

from omniosint.indicators.types import EntityType, IndicatorType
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
    RawPage,
    RawResult,
)
from omniosint.providers.common import compact, http_of, json_of, page_of
from omniosint.providers.errors import ProviderError, ProviderMalformedResponse

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NAME = "CISA KEV"
REUSE_SECONDS = 6 * 3600
MAX_BYTES = 20 * 1024 * 1024

LOOKUP = Capability(
    id="cisa_kev.cve",
    name="Known exploited? (CISA KEV)",
    description=(
        "Whether CISA lists a CVE as known to be exploited in the wild, with the date it "
        "was added, the required action and due date, and known ransomware use."
    ),
    accepts=frozenset({IndicatorType.CVE}),
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=60.0,
    max_pages=1,
)


class KevProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="cisa_kev",
        name=NAME,
        category="vulnerability",
        version="1.0",
        description="CISA's catalogue of vulnerabilities known to be exploited in the wild.",
        capabilities=(LOOKUP,),
        rate_limit=RateLimit(requests=2, per_seconds=1.0, burst=4),
        homepage_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        terms_note="Public data of the US Cybersecurity and Infrastructure Security Agency.",
        source_kind="dataset",
        verified_live=True,
    )

    # The downloaded catalogue, shared by the lookups of this process.
    _catalogue: ClassVar[tuple[float, RawPage] | None] = None

    async def _catalogue_page(self, context: CollectionContext) -> RawPage:
        cached = type(self)._catalogue
        if cached is not None and time.monotonic() - cached[0] < REUSE_SECONDS:
            return cached[1]
        response = await http_of(context).get(URL, max_bytes=MAX_BYTES)
        check_answer(response, name=NAME, authenticated=False)
        page = page_of(response)
        type(self)._catalogue = (time.monotonic(), page)
        return page

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        return RawResult(pages=(await self._catalogue_page(context),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        document = json_of(page, name=NAME)
        entries = mapping(document).get("vulnerabilities")
        if not isinstance(entries, list):
            raise ProviderMalformedResponse("The KEV catalogue has no vulnerabilities list.")
        cve_id = indicator.value.upper()
        version = text_of(mapping(document).get("catalogVersion"), 32)
        index, entry = next(
            (
                (position, mapping(item))
                for position, item in enumerate(entries)
                if mapping(item).get("cveID") == cve_id
            ),
            (None, None),
        )
        attributes: dict[str, Any]
        if entry is None:
            attributes = {
                "in_catalogue": False,
                "catalogue_version": version,
                "note": "Not in CISA's KEV catalogue. Absence means CISA has not listed it, "
                "not that it is unexploited.",
            }
        else:
            attributes = compact(
                {
                    "vendor": text_of(entry.get("vendorProject"), 200),
                    "product": text_of(entry.get("product"), 200),
                    "name": text_of(entry.get("vulnerabilityName"), 300),
                    "added": entry.get("dateAdded"),
                    "due": entry.get("dueDate"),
                    "required_action": text_of(entry.get("requiredAction"), 1000),
                    "description": text_of(entry.get("shortDescription"), 2000),
                    "ransomware_use": text_of(entry.get("knownRansomwareCampaignUse"), 32),
                    "notes": text_of(entry.get("notes"), 1000),
                    "cwes": entry.get("cwes") or None,
                    "catalogue_version": version,
                }
            )
            attributes["in_catalogue"] = True
        return [
            Observation(
                kind="vuln.kev",
                entity_type=EntityType.VULNERABILITY,
                entity_value=cve_id,
                attributes=attributes,
                source_url=page.source_url,
                raw_pointer=f"/pages/0/vulnerabilities/{index}"
                if index is not None
                else "/pages/0",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            page = await self._catalogue_page(context)
            count = mapping(json_of(page, name=NAME)).get("count")
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail=f"The KEV catalogue lists {count} vulnerabilities.")
