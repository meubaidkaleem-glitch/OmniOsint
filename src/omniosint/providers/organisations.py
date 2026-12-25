"""Organisations in public registries: GLEIF (LEIs) and Companies House (Phase 9).

GLEIF (https://www.gleif.org/en/lei-data/gleif-api), free and without a key,
CC0 data:

* ``GET /api/v1/lei-records/{lei}``: the LEI record (``data.attributes``:
  ``lei``, ``entity`` with ``legalName``, ``otherNames``, ``jurisdiction``,
  ``legalForm``, ``category``, ``status``, ``legalAddress``,
  ``headquartersAddress``, ``registeredAt``/``registeredAs``,
  ``creationDate``; ``registration`` with its status, dates and
  corroboration level). 404 when there is no such LEI.
* ``GET /api/v1/lei-records/{lei}/direct-parent`` and ``/ultimate-parent``:
  the parent's own record, as the entity reported it to GLEIF; 404 when none
  is reported (or the entity declared an exception).
* ``GET /api/v1/lei-records?filter[fulltext]=&page[size]=``: records whose
  names match the text.

A name search lists registered entities with matching names: candidates, never
the same entity as the name typed. Sole proprietors (category
``SOLE_PROPRIETOR``) are people trading under their own name; their addresses
are not kept.

Companies House (https://developer.company-information.service.gov.uk/) needs
a free API key sent as the HTTP Basic user name:
``GET /search/companies?q=&items_per_page=`` lists companies (``items`` with
``company_number``, ``title``, ``company_status``, ``company_type``,
``date_of_creation``, ``address_snippet``). Only companies are kept; officers
and persons with significant control (people) are never fetched. Built from
the documentation, not verified against the live service.
"""

from __future__ import annotations

import base64
import json
from dataclasses import replace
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
    RelatedEntity,
)
from omniosint.providers.common import compact, http_of, json_of, page_of
from omniosint.providers.errors import (
    ProviderError,
    ProviderMalformedResponse,
    ProviderNotConfigured,
)

GLEIF = "GLEIF"
GLEIF_API = "https://api.gleif.org/api/v1"
GLEIF_LICENCE = "GLEIF data, CC0 1.0."
MAX_MATCHES = 10
NAME_MATCH_NOTE = (
    "Registered entities whose names match the text. A matching name is a candidate: it "
    "does not show that the organisation you mean is any of them."
)
PARENT_NOTE = (
    "Parents as the entity reported them to GLEIF (accounting consolidation), with the "
    "level of corroboration GLEIF records."
)
SOLE_PROPRIETOR_NOTE = (
    "A sole proprietor is a person trading under their own name: the record's addresses "
    "are not kept."
)
ORGANISATION_NAMES = frozenset({IndicatorType.ORGANIZATION, IndicatorType.BUSINESS_NAME})

GLEIF_RECORD = Capability(
    id="gleif.lei",
    name="LEI record (GLEIF)",
    description=(
        "The legal entity behind an LEI: legal name, jurisdiction, legal form, status, "
        "registered addresses, and its reported direct and ultimate parents."
    ),
    accepts=frozenset({IndicatorType.LEI}),
    cache_ttl_seconds=7 * 24 * 3600,
    timeout_seconds=30.0,
    max_pages=3,
)
GLEIF_SEARCH = Capability(
    id="gleif.search",
    name="Registered entities by name (GLEIF)",
    description="Legal entities with an LEI whose names match the text, as candidates.",
    accepts=ORGANISATION_NAMES,
    cache_ttl_seconds=7 * 24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
    max_results=MAX_MATCHES,
)


def _address(value: Any) -> dict[str, Any] | None:
    item = mapping(value)
    lines = [text_of(line, 200) for line in item.get("addressLines") or [] if text_of(line, 200)]
    address = compact(
        {
            "lines": lines or None,
            "city": text_of(item.get("city"), 120),
            "region": text_of(item.get("region"), 20),
            "postal_code": text_of(item.get("postalCode"), 20),
            "country": text_of(item.get("country"), 2),
        }
    )
    return address or None


def lei_record(item: dict[str, Any]) -> dict[str, Any]:
    """The parts of a GLEIF ``lei-records`` resource that are kept."""
    attributes = mapping(item.get("attributes"))
    entity = mapping(attributes.get("entity"))
    registration = mapping(attributes.get("registration"))
    category = text_of(entity.get("category"), 40)
    sole = category == "SOLE_PROPRIETOR"
    other_names = [
        compact({"name": text_of(name.get("name"), 300), "type": text_of(name.get("type"), 40)})
        for name in (mapping(entry) for entry in entity.get("otherNames") or [])
        if text_of(name.get("name"), 300)
    ]
    return compact(
        {
            "lei": text_of(attributes.get("lei") or item.get("id"), 20),
            "legal_name": text_of(mapping(entity.get("legalName")).get("name"), 300),
            "other_names": other_names or None,
            "jurisdiction": text_of(entity.get("jurisdiction"), 10),
            "legal_form": text_of(mapping(entity.get("legalForm")).get("id"), 10),
            "category": category,
            "entity_status": text_of(entity.get("status"), 20),
            "created": text_of(entity.get("creationDate"), 40),
            "registered_at": text_of(mapping(entity.get("registeredAt")).get("id"), 20),
            "registered_as": text_of(entity.get("registeredAs"), 60),
            "legal_address": None if sole else _address(entity.get("legalAddress")),
            "headquarters_address": None if sole else _address(entity.get("headquartersAddress")),
            "addresses_withheld": SOLE_PROPRIETOR_NOTE if sole else None,
            "registration_status": text_of(registration.get("status"), 30),
            "corroboration": text_of(registration.get("corroborationLevel"), 40),
            "first_registered": text_of(registration.get("initialRegistrationDate"), 40),
            "last_updated": text_of(registration.get("lastUpdateDate"), 40),
            "next_renewal": text_of(registration.get("nextRenewalDate"), 40),
            "successor_lei": text_of(mapping(entity.get("successorEntity")).get("lei"), 20),
        }
    )


ADDRESS_FIELDS = ("legalAddress", "headquartersAddress", "otherAddresses")


def without_sole_proprietor_addresses(page: RawPage) -> RawPage:
    """The answer without the addresses of sole proprietors' records, which are
    people's; the rest is stored unchanged."""
    try:
        document = json.loads(page.content)
    except ValueError:
        return page
    data = document.get("data") if isinstance(document, dict) else None
    records = data if isinstance(data, list) else [data]
    changed = False
    for record in records:
        entity = mapping(mapping(mapping(record).get("attributes")).get("entity"))
        if entity.get("category") == "SOLE_PROPRIETOR":
            for field in ADDRESS_FIELDS:
                if field in entity:
                    del entity[field]
                    changed = True
            entity["omniosint_withheld"] = SOLE_PROPRIETOR_NOTE
    if not changed:
        return page
    return replace(page, content=json.dumps(document, ensure_ascii=False).encode())


def _record_page(page: RawPage) -> dict[str, Any] | None:
    if page.status_code == 404:
        return None
    return mapping(mapping(json_of(page, name=GLEIF)).get("data")) or None


class GleifProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="gleif",
        name="GLEIF LEI",
        category="corporate",
        version="1.0",
        description="Legal entity identifiers and the parents entities report, from GLEIF.",
        capabilities=(GLEIF_RECORD, GLEIF_SEARCH),
        rate_limit=RateLimit(requests=2, per_seconds=1.0, burst=4),
        homepage_url="https://www.gleif.org/en/lei-data/gleif-api",
        terms_note=(
            "Free and without a key; the data is published under CC0. GLEIF asks for "
            "reasonable request rates."
        ),
        source_kind="api",
        verified_live=True,
    )

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        http = http_of(context)
        if context.capability.id == GLEIF_SEARCH.id:
            response = await http.get(
                f"{GLEIF_API}/lei-records",
                params={"filter[fulltext]": indicator.value[:200], "page[size]": str(MAX_MATCHES)},
            )
            check_answer(response, name=GLEIF, authenticated=False)
            return RawResult(pages=(without_sole_proprietor_addresses(page_of(response)),))
        lei = indicator.value.upper()
        record = await http.get(f"{GLEIF_API}/lei-records/{lei}")
        check_answer(record, name=GLEIF, authenticated=False, allow=(404,))
        pages = [without_sole_proprietor_addresses(page_of(record))]
        if record.status_code != 404:
            for relation in ("direct-parent", "ultimate-parent"):
                response = await http.get(f"{GLEIF_API}/lei-records/{lei}/{relation}")
                check_answer(response, name=GLEIF, authenticated=False, allow=(404,))
                pages.append(without_sole_proprietor_addresses(page_of(response)))
        return RawResult(pages=tuple(pages))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        if capability.id == GLEIF_SEARCH.id:
            return self._matches(indicator, raw.pages[0])
        record = _record_page(raw.pages[0])
        if record is None:
            return [
                Observation(
                    kind="organization.lei_record",
                    entity_type=EntityType.ORGANIZATION,
                    entity_value=indicator.value.upper(),
                    attributes={
                        "no_record": True,
                        "lei": indicator.value.upper(),
                        "note": "GLEIF has no record of this LEI.",
                    },
                    source_url=raw.pages[0].source_url,
                    raw_pointer="/pages/0",
                )
            ]
        details = lei_record(record)
        if not details.get("lei"):
            raise ProviderMalformedResponse("GLEIF's record has no LEI.")
        observations: list[Observation] = []
        related: list[RelatedEntity] = []
        parents: dict[str, Any] = {}
        for index, relation in ((1, "direct_parent"), (2, "ultimate_parent")):
            if index >= len(raw.pages):
                continue
            parent = _record_page(raw.pages[index])
            if parent is None:
                continue
            found = lei_record(parent)
            if not found.get("lei") or found["lei"] == details["lei"]:
                continue
            parents[relation] = compact(
                {"lei": found["lei"], "legal_name": found.get("legal_name")}
            )
            related.append(
                RelatedEntity(
                    type=EntityType.ORGANIZATION,
                    value=found["lei"],
                    display=found.get("legal_name"),
                    relation=relation,
                )
            )
            observations.append(
                Observation(
                    kind="organization.lei_record",
                    entity_type=EntityType.ORGANIZATION,
                    entity_value=found["lei"],
                    entity_display=found.get("legal_name"),
                    attributes={**found, "licence": GLEIF_LICENCE},
                    source_url=raw.pages[index].source_url,
                    provider_object_id=found["lei"],
                    raw_pointer=f"/pages/{index}",
                )
            )
        successor = details.get("successor_lei")
        if successor and successor != details["lei"]:
            related.append(
                RelatedEntity(
                    type=EntityType.ORGANIZATION, value=successor, relation="succeeded_by"
                )
            )
        observations.insert(
            0,
            Observation(
                kind="organization.lei_record",
                entity_type=EntityType.ORGANIZATION,
                entity_value=details["lei"],
                entity_display=details.get("legal_name"),
                attributes={
                    **details,
                    **parents,
                    "parents_note": PARENT_NOTE,
                    "parents_reported": bool(parents),
                    "licence": GLEIF_LICENCE,
                },
                related=tuple(related),
                source_url=raw.pages[0].source_url,
                provider_object_id=details["lei"],
                raw_pointer="/pages/0",
            ),
        )
        return observations

    def _matches(self, indicator: Indicator, page: RawPage) -> list[Observation]:
        document = mapping(json_of(page, name=GLEIF))
        items = document.get("data")
        if not isinstance(items, list):
            raise ProviderMalformedResponse("GLEIF's search answer has no data list.")
        matches = [lei_record(mapping(item)) for item in items[:MAX_MATCHES]]
        matches = [match for match in matches if match.get("lei")]
        total = mapping(mapping(document.get("meta")).get("pagination")).get("total")
        return [
            Observation(
                kind="organization.name_search",
                entity_type=EntityType.ORGANIZATION,
                entity_value=indicator.value,
                attributes=compact(
                    {
                        "query": indicator.value,
                        "source": GLEIF,
                        "total_matches": total if isinstance(total, int) else None,
                        "matches": [
                            compact(
                                {
                                    "lei": match["lei"],
                                    "legal_name": match.get("legal_name"),
                                    "jurisdiction": match.get("jurisdiction"),
                                    "entity_status": match.get("entity_status"),
                                    "category": match.get("category"),
                                }
                            )
                            for match in matches
                        ],
                        "no_record": not matches or None,
                        "note": NAME_MATCH_NOTE,
                        "licence": GLEIF_LICENCE,
                    }
                ),
                related=tuple(
                    RelatedEntity(
                        type=EntityType.ORGANIZATION,
                        value=match["lei"],
                        display=match.get("legal_name"),
                        relation="name_matches",
                    )
                    for match in matches
                ),
                source_url=page.source_url,
                raw_pointer="/pages/0",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            response = await http_of(context).get(
                f"{GLEIF_API}/lei-records", params={"page[size]": "1"}
            )
            check_answer(response, name=GLEIF, authenticated=False)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail="GLEIF answered.")


# ---------------------------------------------------------------- Companies House
COMPANIES_HOUSE = "Companies House"
COMPANIES_HOUSE_API = "https://api.company-information.service.gov.uk"
CH_KEY = "api_key"
CH_SEARCH = Capability(
    id="companies_house.search",
    name="UK companies by name (Companies House)",
    description=(
        "UK companies whose names match the text, with number, status, type, incorporation "
        "date and registered office, as candidates. Officers are not fetched."
    ),
    accepts=ORGANISATION_NAMES,
    cache_ttl_seconds=7 * 24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
    max_results=MAX_MATCHES,
)


def _basic(key: str) -> dict[str, str]:
    token = base64.b64encode(f"{key}:".encode()).decode()
    return {"Authorization": f"Basic {token}"}


class CompaniesHouseProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="companies_house",
        name=COMPANIES_HOUSE,
        category="corporate",
        version="1.0",
        description="The UK register of companies, searched by name.",
        capabilities=(CH_SEARCH,),
        rate_limit=RateLimit(requests=2, per_seconds=1.0, burst=4),
        homepage_url="https://developer.company-information.service.gov.uk/",
        terms_note=(
            "Needs a free API key from a Companies House developer account (600 requests "
            "per five minutes). Officers and persons with significant control are not "
            "fetched. Built from the documentation; not verified against the live service."
        ),
        credential_names=(CH_KEY,),
        credential_help=((CH_KEY, "A REST API key from your Companies House developer account."),),
        source_kind="api",
        verified_live=False,
    )

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        key = context.credentials.get(CH_KEY)
        if not key:
            raise ProviderNotConfigured()
        response = await http_of(context).get(
            f"{COMPANIES_HOUSE_API}/search/companies",
            params={"q": indicator.value[:200], "items_per_page": str(MAX_MATCHES)},
            headers=_basic(key),
        )
        check_answer(response, name=COMPANIES_HOUSE, authenticated=True)
        return RawResult(pages=(page_of(response),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        document = mapping(json_of(page, name=COMPANIES_HOUSE))
        items = document.get("items")
        if items is None:
            items = []
        if not isinstance(items, list):
            raise ProviderMalformedResponse("Companies House's answer has no items list.")
        companies = []
        for item in (mapping(entry) for entry in items[:MAX_MATCHES]):
            number = text_of(item.get("company_number"), 10)
            if not number:
                continue
            companies.append(
                compact(
                    {
                        "company_number": number,
                        "name": text_of(item.get("title"), 300),
                        "status": text_of(item.get("company_status"), 40),
                        "type": text_of(item.get("company_type"), 60),
                        "incorporated": text_of(item.get("date_of_creation"), 20),
                        "dissolved": text_of(item.get("date_of_cessation"), 20),
                        "registered_office": text_of(item.get("address_snippet"), 300),
                        "url": f"https://find-and-update.company-information.service.gov.uk/company/{number}",
                    }
                )
            )
        return [
            Observation(
                kind="organization.company_search",
                entity_type=EntityType.ORGANIZATION,
                entity_value=indicator.value,
                attributes=compact(
                    {
                        "query": indicator.value,
                        "source": COMPANIES_HOUSE,
                        "total_matches": document.get("total_results")
                        if isinstance(document.get("total_results"), int)
                        else None,
                        "companies": companies,
                        "no_record": not companies or None,
                        "note": NAME_MATCH_NOTE,
                    }
                ),
                related=tuple(
                    RelatedEntity(
                        type=EntityType.ORGANIZATION,
                        value=f"GB-COH {company['company_number']}",
                        display=company.get("name"),
                        relation="name_matches",
                    )
                    for company in companies
                ),
                source_url=page.source_url,
                raw_pointer="/pages/0",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            await self.collect(
                Indicator(type=IndicatorType.ORGANIZATION, value="example", display="example"),
                replace(context, capability=CH_SEARCH),
            )
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail="Companies House accepted the key.")
