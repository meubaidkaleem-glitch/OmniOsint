"""OSV: open source vulnerability records, by identifier, by package version, or
for every component of an SBOM.

OSV API (https://google.github.io/osv.dev/api/), no key, no stated rate limit:

* ``GET /v1/vulns/{id}``: one record (CVE identifiers work as well as GHSA and
  others); 404 when unknown.
* ``POST /v1/query`` with ``{"package": {"purl": "pkg:...@version"}}``: the
  records affecting that version, in full; ``next_page_token`` for more.
* ``POST /v1/querybatch`` with ``{"queries": [...]}``: identifiers only, in
  the order of the queries; details need ``/v1/vulns/{id}``.

A record lists the affected packages and version ranges as its database
publishes them. A component whose version falls in a range is *affected
according to OSV*; whether the vulnerable code is used is not known.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from omniosint.core.timeutil import utcnow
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
    RelatedEntity,
)
from omniosint.providers.common import compact, http_of, json_of, page_of
from omniosint.providers.errors import (
    ProviderError,
    ProviderMalformedResponse,
    ProviderRejectedInput,
)

BASE = "https://api.osv.dev/v1"
NAME = "OSV"
BATCH = 200
MAX_DETAILS = 150
MAX_PURLS = 2000
REQUEST_MARK = "omniosint_request"
# OSV's record of a CVE often lists no packages; its advisory aliases (GHSA, ...)
# do. Up to this many are fetched when the CVE record names none.
MAX_ALIASES = 3
AFFECTED_NOTE = (
    "The component's version is in an affected range according to OSV. Whether the "
    "vulnerable code is present or reachable is not verified."
)

VULNERABILITY = Capability(
    id="osv.vulnerability",
    name="Open source record (OSV)",
    description=(
        "OSV's record of a vulnerability: aliases, summary, severity, affected packages "
        "and the versions that fix them."
    ),
    accepts=frozenset({IndicatorType.CVE}),
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=30.0,
    max_pages=1 + MAX_ALIASES,
)
PACKAGE = Capability(
    id="osv.package",
    name="Known vulnerabilities of a package version (OSV)",
    description="The OSV records affecting one package version, given as a package URL.",
    accepts=frozenset({IndicatorType.PACKAGE}),
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=45.0,
    max_pages=5,
)
SBOM = Capability(
    id="osv.sbom",
    name="Known vulnerabilities of an SBOM's components (OSV)",
    description=(
        "Every component of an imported SBOM checked against OSV in batches, with the "
        "details of each vulnerability found."
    ),
    accepts=frozenset({IndicatorType.DOCUMENT}),
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=180.0,
    max_pages=MAX_PURLS // BATCH + MAX_DETAILS,
    options=frozenset({"purls"}),
)


def osv_purl(purl: str) -> str:
    """The package URL as OSV expects it: an npm scope's ``@`` percent-encoded."""
    head, _, rest = purl.partition("/")
    if head == "pkg:npm" and rest.startswith("@"):
        return f"{head}/%40{rest[1:]}"
    return purl


def _fixes(record: dict[str, Any], name: str | None = None) -> list[str]:
    fixed: list[str] = []
    for affected in record.get("affected") or []:
        affected = mapping(affected)
        if name and mapping(affected.get("package")).get("name") != name:
            continue
        for item in affected.get("ranges") or []:
            for event in mapping(item).get("events") or []:
                value = mapping(event).get("fixed")
                if value and str(value) not in fixed:
                    fixed.append(str(value)[:64])
    return fixed[:20]


def _package_name(affected: Any) -> str | None:
    return text_of(mapping(mapping(affected).get("package")).get("name"), 200)


def summary_of(record: dict[str, Any]) -> dict[str, Any]:
    """The parts of an OSV record a profile shows."""
    return compact(
        {
            "id": text_of(record.get("id"), 80),
            "aliases": [str(item)[:80] for item in record.get("aliases") or []][:20],
            "summary": text_of(record.get("summary"), 300),
            "details": text_of(record.get("details"), 2000),
            "published": record.get("published"),
            "modified": record.get("modified"),
            "withdrawn": record.get("withdrawn"),
            "severity": [
                compact(
                    {
                        "type": text_of(item.get("type"), 16),
                        "score": text_of(item.get("score"), 200),
                    }
                )
                for item in (mapping(entry) for entry in record.get("severity") or [])
            ]
            or None,
        }
    )


def _vulnerabilities(record: dict[str, Any]) -> list[RelatedEntity]:
    ids = [str(record.get("id") or ""), *[str(item) for item in record.get("aliases") or []]]
    return [
        RelatedEntity(type=EntityType.VULNERABILITY, value=item, relation="affected_by")
        for item in dict.fromkeys(ids)
        if item.upper().startswith("CVE-")
    ]


class OsvProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="osv",
        name=NAME,
        category="vulnerability",
        version="1.0",
        description="Open source vulnerability records from OSV.dev, by identifier or package.",
        capabilities=(VULNERABILITY, PACKAGE, SBOM),
        rate_limit=RateLimit(requests=5, per_seconds=1.0, burst=10),
        homepage_url="https://osv.dev/",
        terms_note="Free public data aggregated by Google's OSV project (CC-BY 4.0 schema).",
        source_kind="api",
        verified_live=True,
    )

    async def _post(self, context: CollectionContext, path: str, body: dict[str, Any]) -> RawPage:
        response = await http_of(context).request("POST", BASE + path, json=body)
        check_answer(response, name=NAME, authenticated=False)
        return page_of(response)

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        capability = context.capability
        if capability.id == VULNERABILITY.id:
            return await self._vulnerability(indicator, context)
        if capability.id == PACKAGE.id:
            return await self._package(indicator, context)
        return await self._sbom(context)

    async def _vulnerability(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        response = await http_of(context).get(f"{BASE}/vulns/{indicator.value.upper()}")
        check_answer(response, name=NAME, authenticated=False, allow=(404,))
        pages = [page_of(response)]
        if response.status_code == 404:
            return RawResult(pages=tuple(pages))
        record = mapping(json_of(pages[0], name=NAME))
        if any(_package_name(item) for item in record.get("affected") or []):
            return RawResult(pages=tuple(pages))
        aliases = sorted(
            (str(item) for item in record.get("aliases") or [] if isinstance(item, str)),
            key=lambda item: (not item.startswith("GHSA-"), item),
        )
        for alias in aliases[:MAX_ALIASES]:
            if alias.upper().startswith("CVE-") or "/" in alias:
                continue
            reply = await http_of(context).get(f"{BASE}/vulns/{alias}")
            check_answer(reply, name=NAME, authenticated=False, allow=(404,))
            if reply.status_code != 404:
                pages.append(page_of(reply))
        return RawResult(pages=tuple(pages))

    async def _package(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        if not indicator.details.get("version"):
            raise ProviderRejectedInput("OSV needs a package version: give pkg:type/name@version.")
        pages: list[RawPage] = []
        token: str | None = None
        while len(pages) < max(1, context.max_pages):
            body: dict[str, Any] = {"package": {"purl": osv_purl(indicator.value)}}
            if token:
                body["page_token"] = token
            page = await self._post(context, "/query", body)
            pages.append(page)
            token = mapping(json_of(page, name=NAME)).get("next_page_token")
            if not token:
                return RawResult(pages=tuple(pages))
        return RawResult(pages=tuple(pages), truncated=True, truncation_reason="Page limit.")

    async def _sbom(self, context: CollectionContext) -> RawResult:
        purls = [str(item) for item in context.options.get("purls") or [] if item][:MAX_PURLS]
        if not purls:
            raise ProviderRejectedInput("No component with a package URL and version to check.")
        # OSV's batch answer lists results in the order of the queries without naming
        # the packages, so what was sent is kept first, labelled as the request.
        manifest = RawPage(
            content=json.dumps({REQUEST_MARK: "querybatch", "purls": purls}).encode(),
            content_type="application/json",
            received_at=utcnow(),
            source_url=f"{BASE}/querybatch",
        )
        pages: list[RawPage] = [manifest]
        ids: list[str] = []
        for start in range(0, len(purls), BATCH):
            if context.is_cancelled():
                break
            chunk = purls[start : start + BATCH]
            body = {"queries": [{"package": {"purl": osv_purl(item)}} for item in chunk]}
            page = await self._post(context, "/querybatch", body)
            pages.append(page)
            for result in mapping(json_of(page, name=NAME)).get("results") or []:
                for vuln in mapping(result).get("vulns") or []:
                    vuln_id = str(mapping(vuln).get("id") or "")
                    if vuln_id and vuln_id not in ids:
                        ids.append(vuln_id)
        for vuln_id in ids[:MAX_DETAILS]:
            if context.is_cancelled():
                break
            response = await http_of(context).get(f"{BASE}/vulns/{vuln_id}")
            check_answer(response, name=NAME, authenticated=False, allow=(404,))
            pages.append(page_of(response))
        return RawResult(
            pages=tuple(pages),
            truncated=len(ids) > MAX_DETAILS,
            truncation_reason=f"Details kept for the first {MAX_DETAILS} vulnerabilities."
            if len(ids) > MAX_DETAILS
            else None,
        )

    # ------------------------------------------------------------------ normalise
    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        if capability.id == VULNERABILITY.id:
            return [self._record(indicator, raw.pages)]
        if capability.id == PACKAGE.id:
            return self._affected_package(indicator, raw)
        return self._affected_sbom(indicator, raw)

    def _record(self, indicator: Indicator, pages: Sequence[RawPage]) -> Observation:
        cve_id = indicator.value.upper()
        page = pages[0]
        if page.status_code == 404:
            return Observation(
                kind="vuln.osv",
                entity_type=EntityType.VULNERABILITY,
                entity_value=cve_id,
                attributes={"no_record": True, "note": "OSV has no record of this identifier."},
                source_url=page.source_url,
                raw_pointer="/pages/0",
            )
        record = mapping(json_of(page, name=NAME))
        if not record.get("id"):
            raise ProviderMalformedResponse("OSV's record has no id.")
        packages = []
        related: list[RelatedEntity] = []
        sources = [(record, None)] + [
            (mapping(json_of(alias, name=NAME)), number)
            for number, alias in enumerate(pages[1:], 1)
        ]
        listed: set[tuple[str | None, str]] = set()
        for source, via in sources:
            for affected in source.get("affected") or []:
                package = mapping(mapping(affected).get("package"))
                name = text_of(package.get("name"), 200)
                ecosystem = text_of(package.get("ecosystem"), 64)
                if not name or (ecosystem, name) in listed:
                    continue  # one row per package: its fixed versions span every range
                listed.add((ecosystem, name))
                purl = text_of(package.get("purl"), 400)
                packages.append(
                    compact(
                        {
                            "ecosystem": ecosystem,
                            "name": name,
                            "purl": purl,
                            "fixed": _fixes(source, name) or None,
                            "via": text_of(source.get("id"), 80) if via else None,
                        }
                    )
                )
                if purl and len(related) < 100:
                    item = RelatedEntity(type=EntityType.PACKAGE, value=purl, relation="affects")
                    if item not in related:
                        related.append(item)
        attributes = summary_of(record)
        attributes["affected_packages"] = packages[:200]
        return Observation(
            kind="vuln.osv",
            entity_type=EntityType.VULNERABILITY,
            entity_value=cve_id,
            attributes=attributes,
            related=tuple(related),
            source_url=page.source_url,
            raw_pointer="/pages/0",
        )

    def _affected(
        self,
        purl: str,
        record: dict[str, Any],
        *,
        name: str | None,
        source_url: str | None,
        pointer: str,
        also: tuple[RelatedEntity, ...] = (),
    ) -> Observation:
        attributes = summary_of(record)
        attributes["fixed_versions"] = _fixes(record, name)
        attributes["note"] = AFFECTED_NOTE
        return Observation(
            kind="software.affected",
            entity_type=EntityType.PACKAGE,
            entity_value=purl,
            attributes=attributes,
            related=(*_vulnerabilities(record), *also),
            source_url=source_url,
            raw_pointer=pointer,
        )

    def _affected_package(self, indicator: Indicator, raw: RawResult) -> list[Observation]:
        observations = []
        for number, page in enumerate(raw.pages):
            for index, record in enumerate(mapping(json_of(page, name=NAME)).get("vulns") or []):
                record = mapping(record)
                observations.append(
                    self._affected(
                        indicator.value,
                        record,
                        name=str(indicator.details.get("name") or "") or None,
                        source_url=page.source_url,
                        pointer=f"/pages/{number}/vulns/{index}",
                    )
                )
        if observations:
            return observations
        return [
            Observation(
                kind="software.affected",
                entity_type=EntityType.PACKAGE,
                entity_value=indicator.value,
                attributes={
                    "no_record": True,
                    "note": "OSV knows no vulnerability affecting this version.",
                },
                source_url=raw.pages[0].source_url if raw.pages else None,
                raw_pointer="/pages/0",
            )
        ]

    def _affected_sbom(self, indicator: Indicator, raw: RawResult) -> list[Observation]:
        manifest = mapping(json_of(raw.pages[0], name=NAME))
        if manifest.get(REQUEST_MARK) != "querybatch":
            raise ProviderMalformedResponse("The batch check has no record of what was sent.")
        purls = [str(item) for item in manifest.get("purls") or []]
        details: dict[str, tuple[dict[str, Any], int]] = {}
        results: list[tuple[int, Any]] = []
        for number, page in enumerate(raw.pages[1:], 1):
            document = mapping(json_of(page, name=NAME))
            if "results" in document:
                results += [(number, item) for item in document.get("results") or []]
            elif document.get("id"):
                details[str(document["id"])] = (document, number)
        sbom = RelatedEntity(
            type=EntityType.DOCUMENT, value=indicator.value, relation="found_in_sbom"
        )
        observations: list[Observation] = []
        for position, (page_number, result) in enumerate(results):
            if position >= len(purls):
                break
            for vuln in mapping(result).get("vulns") or []:
                vuln_id = str(mapping(vuln).get("id") or "")
                record, detail_page = details.get(vuln_id, ({"id": vuln_id}, page_number))
                observations.append(
                    self._affected(
                        purls[position],
                        record,
                        name=None,
                        source_url=raw.pages[detail_page].source_url,
                        pointer=f"/pages/{detail_page}",
                        also=(sbom,),
                    )
                )
        affected = {item.entity_value for item in observations}
        observations.append(
            Observation(
                kind="software.sbom_check",
                entity_type=EntityType.DOCUMENT,
                entity_value=indicator.value,
                attributes=compact(
                    {
                        "checked_components": min(len(results), len(purls)),
                        "affected_components": len(affected),
                        "vulnerabilities": len({item.attributes.get("id") for item in observations})
                        or None,
                        "details_missing": raw.truncation_reason,
                        "note": AFFECTED_NOTE,
                    }
                ),
                source_url=f"{BASE}/querybatch",
                raw_pointer="/pages",
            )
        )
        return observations

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            response = await http_of(context).get(f"{BASE}/vulns/CVE-2021-44228")
            check_answer(response, name=NAME, authenticated=False)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail=f"{NAME} answered a lookup.")
