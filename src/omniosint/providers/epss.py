"""EPSS: FIRST's Exploit Prediction Scoring System.

``GET https://api.first.org/data/v1/epss?cve=`` answers ``data[]`` with
``epss`` (the probability, as a string), ``percentile`` and ``date``. A CVE
without a score answers an empty ``data``.

EPSS is a model's estimate of the probability that the CVE is exploited in
the next 30 days, not an observation of exploitation and not a severity.
"""

from __future__ import annotations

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
    RawResult,
)
from omniosint.providers.common import compact, http_of, json_of, page_of
from omniosint.providers.errors import ProviderError, ProviderMalformedResponse

URL = "https://api.first.org/data/v1/epss"
NAME = "EPSS"
NOTE = (
    "A model's estimate of the probability of exploitation activity in the next 30 days. "
    "Not an observation of exploitation, and not a severity."
)

SCORE = Capability(
    id="epss.cve",
    name="Exploitation likelihood (EPSS)",
    description="FIRST's EPSS probability and percentile for a CVE, with the score's date.",
    accepts=frozenset({IndicatorType.CVE}),
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)


def _number(value: object) -> float | None:
    try:
        return round(float(str(value)), 6)
    except (TypeError, ValueError):
        return None


class EpssProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="epss",
        name=NAME,
        category="vulnerability",
        version="1.0",
        description="FIRST's daily Exploit Prediction Scoring System scores.",
        capabilities=(SCORE,),
        rate_limit=RateLimit(requests=2, per_seconds=1.0, burst=4),
        homepage_url="https://www.first.org/epss/api",
        terms_note="Free public data of FIRST. Scores are model estimates, updated daily.",
        source_kind="api",
        verified_live=True,
    )

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        response = await http_of(context).get(URL, params={"cve": indicator.value.upper()})
        check_answer(response, name=NAME, authenticated=False)
        return RawResult(pages=(page_of(response),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        data = mapping(json_of(page, name=NAME)).get("data")
        if not isinstance(data, list):
            raise ProviderMalformedResponse("EPSS's answer has no data list.")
        cve_id = indicator.value.upper()
        entry = next((mapping(item) for item in data if mapping(item).get("cve") == cve_id), None)
        if entry is None:
            attributes = {"no_record": True, "note": "EPSS has no score for this CVE."}
        else:
            attributes = compact(
                {
                    "probability": _number(entry.get("epss")),
                    "percentile": _number(entry.get("percentile")),
                    "date": text_of(entry.get("date"), 16),
                }
            )
            attributes["note"] = NOTE
        return [
            Observation(
                kind="vuln.epss",
                entity_type=EntityType.VULNERABILITY,
                entity_value=cve_id,
                attributes=attributes,
                source_url=page.source_url,
                raw_pointer="/pages/0/data/0" if entry is not None else "/pages/0",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            response = await http_of(context).get(URL, params={"cve": "CVE-2021-44228"})
            check_answer(response, name=NAME, authenticated=False)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail=f"{NAME} answered a lookup.")
