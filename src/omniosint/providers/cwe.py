"""CWE: the weaknesses behind a CVE, named and described by MITRE.

Two public sources in one capability: NVD's CVE record gives the CWE
identifiers assigned to the CVE (``weaknesses``), and MITRE's CWE REST API
(``GET https://cwe-api.mitre.org/api/v1/cwe/weakness/{id}``) gives each one's
name, abstraction, status, description and likelihood of exploit. An
identifier MITRE does not know as a weakness (a category or view) answers
404 and is recorded as unknown. NVD's placeholders (``NVD-CWE-noinfo``,
``NVD-CWE-Other``) are not looked up.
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
from omniosint.providers.nvd import KEY as NVD_KEY
from omniosint.providers.nvd import URL as NVD_URL
from omniosint.providers.nvd import nvd_placeholders, weaknesses

API = "https://cwe-api.mitre.org/api/v1/cwe/weakness/"
NAME = "CWE"
MAX_WEAKNESSES = 8

WEAKNESSES = Capability(
    id="cwe.cve",
    name="Weaknesses behind a CVE (CWE)",
    description=(
        "The CWE weaknesses NVD assigns to a CVE, named and described from MITRE's CWE catalogue."
    ),
    accepts=frozenset({IndicatorType.CVE}),
    cache_ttl_seconds=7 * 24 * 3600,
    timeout_seconds=60.0,
    max_pages=1 + MAX_WEAKNESSES,
)


class CweProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="cwe",
        name=NAME,
        category="vulnerability",
        version="1.0",
        description=(
            "MITRE's Common Weakness Enumeration, for the weaknesses NVD assigns to a CVE."
        ),
        capabilities=(WEAKNESSES,),
        # Each lookup also asks NVD (5 requests in 30 seconds without a key).
        rate_limit=RateLimit(requests=2, per_seconds=12.0, burst=2),
        homepage_url="https://cwe.mitre.org/",
        terms_note="Free public data of MITRE (CWE) and NIST (NVD's assignments).",
        upstream_sources=("nvd",),
        optional_credential_names=(NVD_KEY,),
        credential_help=((NVD_KEY, "The NVD API key, shared with the NVD provider."),),
        source_kind="api",
        verified_live=True,
    )

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        headers = {"apiKey": key} if (key := context.credentials.get(NVD_KEY)) else {}
        response = await http_of(context).get(
            NVD_URL, params={"cveId": indicator.value.upper()}, headers=headers
        )
        check_answer(response, name="NVD", authenticated=bool(headers))
        first = page_of(response)
        records = mapping(json_of(first, name="NVD")).get("vulnerabilities") or []
        ids = weaknesses(
            mapping(mapping(records[0]).get("cve")).get("weaknesses") if records else None
        )
        pages: list[RawPage] = [first]
        for cwe_id in ids[:MAX_WEAKNESSES]:
            if context.is_cancelled():
                break
            reply = await http_of(context).get(API + cwe_id.removeprefix("CWE-"))
            check_answer(reply, name=NAME, authenticated=False, allow=(404,))
            pages.append(page_of(reply))
        return RawResult(pages=tuple(pages), truncated=len(ids) > MAX_WEAKNESSES)

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        cve_id = indicator.value.upper()
        records = mapping(json_of(raw.pages[0], name="NVD")).get("vulnerabilities")
        if not isinstance(records, list):
            raise ProviderMalformedResponse("NVD's answer has no vulnerabilities list.")
        ids = weaknesses(
            mapping(mapping(records[0]).get("cve")).get("weaknesses") if records else None
        )
        found: list[dict[str, Any]] = []
        for position, (cwe_id, page) in enumerate(zip(ids, raw.pages[1:], strict=False), 1):
            if page.status_code == 404:
                found.append({"id": cwe_id, "known": False})
                continue
            items = mapping(json_of(page, name=NAME)).get("Weaknesses") or []
            weakness = mapping(items[0]) if items else {}
            found.append(
                compact(
                    {
                        "id": cwe_id,
                        "name": text_of(weakness.get("Name"), 300),
                        "abstraction": text_of(weakness.get("Abstraction"), 32),
                        "status": text_of(weakness.get("Status"), 32),
                        "description": text_of(weakness.get("Description"), 2000),
                        "likelihood": text_of(weakness.get("LikelihoodOfExploit"), 32),
                        "page": position,
                    }
                )
            )
        attributes: dict[str, Any] = {"weaknesses": found}
        placeholders = nvd_placeholders(
            mapping(mapping(records[0]).get("cve")).get("weaknesses") if records else None
        )
        if placeholders:
            attributes["nvd_placeholders"] = placeholders
        if not ids:
            attributes["note"] = "NVD names no specific CWE weakness for this CVE" + (
                f" (it records {', '.join(placeholders)})." if placeholders else "."
            )
        return [
            Observation(
                kind="vuln.cwe",
                entity_type=EntityType.VULNERABILITY,
                entity_value=cve_id,
                attributes=attributes,
                source_url=API,
                raw_pointer="/pages",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            response = await http_of(context).get(API + "79")
            check_answer(response, name=NAME, authenticated=False)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail=f"{NAME} answered a lookup.")
