"""NVD: the National Vulnerability Database's record of a CVE.

NVD CVE API 2.0, ``GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=``.
Without a key NVD allows 5 requests in a rolling 30 seconds; with one (header
``apiKey``), 50. An unknown CVE answers 200 with ``totalResults: 0``.

The record gives the description, CVSS scores from each scoring source, the
weaknesses (CWE identifiers), the affected product configurations (CPE match
criteria), references, and CISA's known-exploited fields when the CVE is in
that catalogue. Affected configurations describe which product versions NVD
considers vulnerable; they say nothing about whether any particular system
runs one.
"""

from __future__ import annotations

from typing import Any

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

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NAME = "NVD"
KEY = "nvd.api_key"
MAX_CPES = 200
MAX_REFERENCES = 60

CVE = Capability(
    id="nvd.cve",
    name="CVE record (NVD)",
    description=(
        "NVD's record of a CVE: description, CVSS scores by source, weaknesses (CWE), "
        "affected product configurations (CPE), references, and CISA's known-exploited "
        "fields when present."
    ),
    accepts=frozenset({IndicatorType.CVE}),
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=45.0,
    max_pages=1,
)


def _english(items: Any) -> str | None:
    for item in items or []:
        if isinstance(item, dict) and item.get("lang") == "en":
            return text_of(item.get("value"), 4000)
    return None


def scores(metrics: dict[str, Any]) -> list[dict[str, Any]]:
    """Every CVSS score NVD lists, newest CVSS version first, with its source."""
    result = []
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for metric in metrics.get(key) or []:
            if not isinstance(metric, dict):
                continue
            data = mapping(metric.get("cvssData"))
            result.append(
                compact(
                    {
                        "version": text_of(data.get("version"), 8),
                        "score": data.get("baseScore"),
                        "severity": text_of(
                            data.get("baseSeverity") or metric.get("baseSeverity"), 16
                        ),
                        "vector": text_of(data.get("vectorString"), 200),
                        "source": text_of(metric.get("source"), 120),
                        "type": text_of(metric.get("type"), 16),
                    }
                )
            )
    return result


def weaknesses(items: Any) -> list[str]:
    found: list[str] = []
    for weakness in items or []:
        for description in mapping(weakness).get("description") or []:
            value = text_of(mapping(description).get("value"), 32)
            if value and value.startswith("CWE-") and value not in found:
                found.append(value)
    return found


def nvd_placeholders(items: Any) -> list[str]:
    """NVD's stand-ins for a weakness: NVD-CWE-noinfo (too little information)
    and NVD-CWE-Other (no CWE fits)."""
    found: list[str] = []
    for weakness in items or []:
        for description in mapping(weakness).get("description") or []:
            value = text_of(mapping(description).get("value"), 32)
            if value and value.startswith("NVD-CWE-") and value not in found:
                found.append(value)
    return found


def products(configurations: Any) -> list[dict[str, Any]]:
    """The CPE match criteria NVD marks vulnerable, with their version bounds."""
    found: list[dict[str, Any]] = []
    for configuration in configurations or []:
        for node in mapping(configuration).get("nodes") or []:
            for match in mapping(node).get("cpeMatch") or []:
                match = mapping(match)
                if not match.get("vulnerable") or len(found) >= MAX_CPES:
                    continue
                entry = compact(
                    {
                        "cpe": text_of(match.get("criteria"), 300),
                        "from_including": match.get("versionStartIncluding"),
                        "from_excluding": match.get("versionStartExcluding"),
                        "to_including": match.get("versionEndIncluding"),
                        "to_excluding": match.get("versionEndExcluding"),
                    }
                )
                if entry.get("cpe") and entry not in found:
                    found.append(entry)
    return found


class NvdProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="nvd",
        name=NAME,
        category="vulnerability",
        version="1.0",
        description="The National Vulnerability Database's CVE records (CVE API 2.0).",
        capabilities=(CVE,),
        # 5 requests in 30 seconds without a key (NVD's published limit).
        rate_limit=RateLimit(requests=5, per_seconds=30.0, burst=5),
        homepage_url="https://nvd.nist.gov/developers/vulnerabilities",
        terms_note=(
            "Free public data of NIST. A key (optional) raises the limit from 5 to 50 "
            "requests in 30 seconds."
        ),
        optional_credential_names=(KEY,),
        credential_help=((KEY, "An NVD API key, requested at nvd.nist.gov/developers."),),
        source_kind="api",
        verified_live=True,
    )

    async def _get(self, context: CollectionContext, cve: str) -> RawPage:
        headers = {}
        if key := context.credentials.get(KEY):
            headers["apiKey"] = key
        response = await http_of(context).get(URL, params={"cveId": cve}, headers=headers)
        check_answer(response, name=NAME, authenticated=bool(headers))
        return page_of(response)

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        return RawResult(pages=(await self._get(context, indicator.value.upper()),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        document = json_of(page, name=NAME)
        if not isinstance(document, dict) or "vulnerabilities" not in document:
            raise ProviderMalformedResponse("NVD's answer has no vulnerabilities list.")
        cve_id = indicator.value.upper()
        items = [mapping(mapping(item).get("cve")) for item in document["vulnerabilities"]]
        record = next((item for item in items if item.get("id") == cve_id), None)
        if record is None:
            return [
                Observation(
                    kind="vuln.nvd",
                    entity_type=EntityType.VULNERABILITY,
                    entity_value=cve_id,
                    attributes={
                        "no_record": True,
                        "note": "NVD has no record of this CVE (it may be reserved or rejected).",
                    },
                    source_url=page.source_url,
                    raw_pointer="/pages/0",
                )
            ]
        known = compact(
            {
                "added": record.get("cisaExploitAdd"),
                "action_due": record.get("cisaActionDue"),
                "required_action": text_of(record.get("cisaRequiredAction"), 1000),
                "name": text_of(record.get("cisaVulnerabilityName"), 300),
            }
        )
        references = [
            compact({"url": text_of(item.get("url"), 1000), "tags": item.get("tags") or None})
            for item in (mapping(entry) for entry in record.get("references") or [])
            if item.get("url")
        ][:MAX_REFERENCES]
        attributes = compact(
            {
                "description": _english(record.get("descriptions")),
                "published": record.get("published"),
                "last_modified": record.get("lastModified"),
                "status": text_of(record.get("vulnStatus"), 40),
                "assigner": text_of(record.get("sourceIdentifier"), 200),
                "scores": scores(mapping(record.get("metrics"))),
                "weaknesses": weaknesses(record.get("weaknesses")),
                "affected_products": products(record.get("configurations")),
                "references": references,
                "known_exploited": known or None,
            }
        )
        attributes["products_note"] = (
            "Configurations describe the product versions NVD considers vulnerable; they do "
            "not show that any particular system runs one."
        )
        return [
            Observation(
                kind="vuln.nvd",
                entity_type=EntityType.VULNERABILITY,
                entity_value=cve_id,
                attributes=attributes,
                observed_at=None,
                source_url=page.source_url,
                raw_pointer="/pages/0/vulnerabilities/0/cve",
                original={"vulnStatus": record.get("vulnStatus")},
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            page = await self._get(context, "CVE-2021-44228")
            json_of(page, name=NAME)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail=f"{NAME} answered a lookup.")
