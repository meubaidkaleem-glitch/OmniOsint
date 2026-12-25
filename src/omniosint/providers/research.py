"""Published research: Crossref, OpenAlex and ORCID (Phase 9).

All three are free, keyless, official APIs:

* Crossref (https://api.crossref.org/swagger-ui/index.html):
  ``GET /works/{doi}`` answers the work's registered metadata as deposited by
  its publisher (``message``: ``title``, ``type``, ``publisher``,
  ``container-title``, ``issued``, ``author`` with ``given``/``family``/
  ``ORCID``, ``is-referenced-by-count``, ``license``, ``update-to``). 404 for
  an unknown DOI.
* OpenAlex (https://docs.openalex.org/): ``GET /works/doi:{doi}`` (title,
  year, type, ``authorships`` with OpenAlex's author records and
  institutions, ``cited_by_count``, ``is_retracted``, ``open_access``) and
  ``GET /authors/orcid:{orcid}`` (OpenAlex's author record for an ORCID iD:
  ``display_name``, ``works_count``, ``cited_by_count``,
  ``last_known_institutions``). OpenAlex builds author records by its own
  disambiguation, which can merge different people.
* ORCID public API (https://info.orcid.org/documentation/api-tutorials/):
  ``GET /v3.0/{orcid}/person`` and ``/works`` answer what the researcher made
  public. E-mail and postal addresses are removed from the answer before it is
  stored.

Authors are named as each source publishes them; only authors with an ORCID
iD become entities, so a name alone never links two records.
"""

from __future__ import annotations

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
from omniosint.providers.errors import ProviderError, ProviderMalformedResponse

MAX_AUTHORS = 50
MAX_WORKS = 50
MAX_INSTITUTIONS = 10
AUTHORS_NOTE = (
    "Authors as the source lists them. Only authors with an ORCID iD are linked; a name "
    "alone does not identify a person."
)
OPENALEX_AUTHOR_NOTE = (
    "OpenAlex's own grouping of works under this ORCID iD. OpenAlex assigns works to "
    "authors automatically and can merge different people: compare with the ORCID record, "
    "which the researcher maintains."
)
ORCID_NOTE = "What the researcher made public on ORCID. E-mail and postal addresses are not kept."


def _orcid_of(value: Any) -> str | None:
    """``0000-0002-1825-0097`` from an ORCID URL or bare iD."""
    text = text_of(value, 100)
    if not text:
        return None
    tail = text.rstrip("/").rsplit("/", 1)[-1].upper()
    return tail if len(tail) == 19 and tail[4] == tail[9] == tail[14] == "-" else None


def _date_parts(value: Any) -> str | None:
    parts = mapping(value).get("date-parts")
    if not isinstance(parts, list) or not parts or not isinstance(parts[0], list):
        return None
    numbers = [str(item).zfill(2) for item in parts[0] if isinstance(item, int)]
    return "-".join(numbers) or None


def _first(value: Any, limit: int = 500) -> str | None:
    if isinstance(value, list) and value:
        return text_of(value[0], limit)
    return text_of(value, limit)


def _not_found(page: RawPage) -> bool:
    return page.status_code == 404


def _absent(
    kind: str, entity_type: EntityType, indicator: Indicator, page: RawPage, source: str
) -> Observation:
    return Observation(
        kind=kind,
        entity_type=entity_type,
        entity_value=indicator.value,
        attributes={
            "no_record": True,
            "source": source,
            "note": f"{source} has no record of this.",
        },
        source_url=page.source_url,
        raw_pointer="/pages/0",
    )


# ---------------------------------------------------------------- Crossref
CROSSREF = "Crossref"
CROSSREF_WORK = Capability(
    id="crossref.work",
    name="Registered work (Crossref)",
    description=(
        "The metadata a publisher registered for a DOI: title, type, venue, publisher, "
        "date, authors, citations and corrections."
    ),
    accepts=frozenset({IndicatorType.DOI}),
    cache_ttl_seconds=30 * 24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)


class CrossrefProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="crossref",
        name=CROSSREF,
        category="research",
        version="1.0",
        description="Registered metadata of scholarly works, by DOI.",
        capabilities=(CROSSREF_WORK,),
        rate_limit=RateLimit(requests=2, per_seconds=1.0, burst=4),
        homepage_url="https://www.crossref.org/documentation/retrieve-metadata/rest-api/",
        terms_note=(
            "Free and without a key. Requests use the public pool: OmniOSINT does not send a "
            "contact address, so Crossref's faster 'polite' pool is not used."
        ),
        source_kind="api",
        verified_live=True,
    )

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        response = await http_of(context).get(f"https://api.crossref.org/works/{indicator.value}")
        check_answer(response, name=CROSSREF, authenticated=False, allow=(404,))
        return RawResult(pages=(page_of(response),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        if _not_found(page):
            return [_absent("research.work", EntityType.DOCUMENT, indicator, page, CROSSREF)]
        work = mapping(mapping(json_of(page, name=CROSSREF)).get("message"))
        if not work.get("DOI"):
            raise ProviderMalformedResponse("Crossref's answer has no DOI.")
        authors = []
        related: list[RelatedEntity] = []
        for author in (mapping(item) for item in (work.get("author") or [])[:MAX_AUTHORS]):
            orcid = _orcid_of(author.get("ORCID"))
            name = " ".join(
                part
                for part in (text_of(author.get("given"), 100), text_of(author.get("family"), 100))
                if part
            ) or text_of(author.get("name"), 200)
            authors.append(
                compact(
                    {"name": name, "orcid": orcid, "position": text_of(author.get("sequence"), 20)}
                )
            )
            if orcid:
                related.append(
                    RelatedEntity(
                        type=EntityType.PERSON_REFERENCE,
                        value=orcid,
                        display=name,
                        relation="authored_by",
                    )
                )
        updates = [
            compact({"type": text_of(item.get("type"), 40), "doi": text_of(item.get("DOI"), 300)})
            for item in (mapping(entry) for entry in work.get("update-to") or [])
        ]
        title = _first(work.get("title"))
        return [
            Observation(
                kind="research.work",
                entity_type=EntityType.DOCUMENT,
                entity_value=indicator.value,
                entity_display=title,
                attributes=compact(
                    {
                        "source": CROSSREF,
                        "doi": indicator.value,
                        "title": title,
                        "type": text_of(work.get("type"), 60),
                        "venue": _first(work.get("container-title"), 300),
                        "publisher": text_of(work.get("publisher"), 300),
                        "published": _date_parts(work.get("issued")),
                        "authors": authors or None,
                        "author_count": len(work.get("author") or []) or None,
                        "cited_by": work.get("is-referenced-by-count")
                        if isinstance(work.get("is-referenced-by-count"), int)
                        else None,
                        "references": work.get("references-count")
                        if isinstance(work.get("references-count"), int)
                        else None,
                        "licences": [
                            text_of(item.get("URL"), 300)
                            for item in (mapping(entry) for entry in work.get("license") or [])
                            if text_of(item.get("URL"), 300)
                        ]
                        or None,
                        "updates": updates or None,
                        "url": text_of(work.get("URL"), 300),
                        "note": AUTHORS_NOTE,
                    }
                ),
                related=tuple(related),
                source_url=page.source_url,
                provider_object_id=indicator.value,
                raw_pointer="/pages/0",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            response = await http_of(context).get(
                "https://api.crossref.org/works", params={"rows": "0"}
            )
            check_answer(response, name=CROSSREF, authenticated=False)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail="Crossref answered.")


# ---------------------------------------------------------------- OpenAlex
OPENALEX = "OpenAlex"
OPENALEX_WORK = Capability(
    id="openalex.work",
    name="Work and citations (OpenAlex)",
    description=(
        "OpenAlex's record of a work: authors and institutions, citations, retraction and "
        "open-access status."
    ),
    accepts=frozenset({IndicatorType.DOI}),
    cache_ttl_seconds=30 * 24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)
OPENALEX_AUTHOR = Capability(
    id="openalex.author",
    name="Author record (OpenAlex)",
    description="OpenAlex's author record for an ORCID iD: works, citations and institutions.",
    accepts=frozenset({IndicatorType.ORCID}),
    cache_ttl_seconds=30 * 24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)


def _institutions(value: Any) -> list[dict[str, Any]]:
    return [
        compact(
            {
                "name": text_of(item.get("display_name"), 300),
                "country": text_of(item.get("country_code"), 2),
                "ror": text_of(item.get("ror"), 100),
            }
        )
        for item in (mapping(entry) for entry in (value or [])[:MAX_INSTITUTIONS])
        if text_of(item.get("display_name"), 300)
    ]


class OpenAlexProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="openalex",
        name=OPENALEX,
        category="research",
        version="1.0",
        description="The open catalogue of scholarly works, authors and institutions.",
        capabilities=(OPENALEX_WORK, OPENALEX_AUTHOR),
        rate_limit=RateLimit(requests=5, per_seconds=1.0, burst=10),
        homepage_url="https://docs.openalex.org/",
        terms_note=(
            "Free and answered without a key when recorded (December 2026); data under CC0. "
            "Author records come from OpenAlex's own disambiguation."
        ),
        source_kind="api",
        verified_live=True,
    )

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        if context.capability.id == OPENALEX_AUTHOR.id:
            url = f"https://api.openalex.org/authors/orcid:{indicator.value}"
        else:
            url = f"https://api.openalex.org/works/doi:{indicator.value}"
        response = await http_of(context).get(url)
        check_answer(response, name=OPENALEX, authenticated=False, allow=(404,))
        return RawResult(pages=(page_of(response),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        if capability.id == OPENALEX_AUTHOR.id:
            if _not_found(page):
                return [
                    _absent(
                        "research.author_record",
                        EntityType.PERSON_REFERENCE,
                        indicator,
                        page,
                        OPENALEX,
                    )
                ]
            author = mapping(json_of(page, name=OPENALEX))
            if not author.get("id"):
                raise ProviderMalformedResponse("OpenAlex's answer has no id.")
            institutions = author.get("last_known_institutions") or []
            stats = mapping(author.get("summary_stats"))
            return [
                Observation(
                    kind="research.author_record",
                    entity_type=EntityType.PERSON_REFERENCE,
                    entity_value=indicator.value,
                    attributes=compact(
                        {
                            "source": OPENALEX,
                            "openalex_id": text_of(author.get("id"), 100),
                            "display_name": text_of(author.get("display_name"), 200),
                            "works": author.get("works_count")
                            if isinstance(author.get("works_count"), int)
                            else None,
                            "cited_by": author.get("cited_by_count")
                            if isinstance(author.get("cited_by_count"), int)
                            else None,
                            "h_index": stats.get("h_index")
                            if isinstance(stats.get("h_index"), int)
                            else None,
                            "institutions": _institutions(institutions) or None,
                            "institution_count": len(institutions) or None,
                            "note": OPENALEX_AUTHOR_NOTE,
                        }
                    ),
                    source_url=page.source_url,
                    provider_object_id=text_of(author.get("id"), 100),
                    raw_pointer="/pages/0",
                )
            ]
        if _not_found(page):
            return [_absent("research.work_record", EntityType.DOCUMENT, indicator, page, OPENALEX)]
        work = mapping(json_of(page, name=OPENALEX))
        if not work.get("id"):
            raise ProviderMalformedResponse("OpenAlex's answer has no id.")
        authors = []
        related: list[RelatedEntity] = []
        for authorship in (mapping(item) for item in (work.get("authorships") or [])[:MAX_AUTHORS]):
            author = mapping(authorship.get("author"))
            orcid = _orcid_of(author.get("orcid"))
            name = text_of(author.get("display_name"), 200)
            authors.append(
                compact(
                    {
                        "name": name,
                        "orcid": orcid,
                        "position": text_of(authorship.get("author_position"), 20),
                        "institutions": [
                            item["name"] for item in _institutions(authorship.get("institutions"))
                        ]
                        or None,
                    }
                )
            )
            if orcid:
                related.append(
                    RelatedEntity(
                        type=EntityType.PERSON_REFERENCE,
                        value=orcid,
                        display=name,
                        relation="authored_by",
                    )
                )
        source = mapping(mapping(work.get("primary_location")).get("source"))
        access = mapping(work.get("open_access"))
        title = text_of(work.get("display_name") or work.get("title"), 500)
        return [
            Observation(
                kind="research.work_record",
                entity_type=EntityType.DOCUMENT,
                entity_value=indicator.value,
                entity_display=title,
                attributes=compact(
                    {
                        "source": OPENALEX,
                        "openalex_id": text_of(work.get("id"), 100),
                        "title": title,
                        "type": text_of(work.get("type"), 60),
                        "year": work.get("publication_year")
                        if isinstance(work.get("publication_year"), int)
                        else None,
                        "venue": text_of(source.get("display_name"), 300),
                        "cited_by": work.get("cited_by_count")
                        if isinstance(work.get("cited_by_count"), int)
                        else None,
                        "retracted": work.get("is_retracted")
                        if isinstance(work.get("is_retracted"), bool)
                        else None,
                        "open_access": access.get("is_oa")
                        if isinstance(access.get("is_oa"), bool)
                        else None,
                        "open_access_url": text_of(access.get("oa_url"), 500),
                        "authors": authors or None,
                        "note": AUTHORS_NOTE,
                    }
                ),
                related=tuple(related),
                source_url=page.source_url,
                provider_object_id=text_of(work.get("id"), 100),
                raw_pointer="/pages/0",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            response = await http_of(context).get(
                "https://api.openalex.org/works", params={"per-page": "1"}
            )
            check_answer(response, name=OPENALEX, authenticated=False)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail="OpenAlex answered.")


# ---------------------------------------------------------------- ORCID
ORCID = "ORCID"
ORCID_API = "https://pub.orcid.org/v3.0"
ORCID_WITHHELD = ("emails", "addresses")
ORCID_RECORD = Capability(
    id="orcid.record",
    name="Researcher record (ORCID)",
    description=(
        "What a researcher made public on ORCID: names, links, keywords, external "
        "identifiers and the works they list."
    ),
    accepts=frozenset({IndicatorType.ORCID}),
    cache_ttl_seconds=7 * 24 * 3600,
    timeout_seconds=30.0,
    max_pages=2,
)


def _value(item: Any) -> str | None:
    return text_of(mapping(item).get("value"), 300)


def without_contact(page: RawPage) -> RawPage:
    """The ORCID ``person`` answer without e-mail or postal addresses."""
    try:
        document = json.loads(page.content)
    except ValueError:
        return page
    if not isinstance(document, dict) or not any(key in document for key in ORCID_WITHHELD):
        return page
    kept = {key: value for key, value in document.items() if key not in ORCID_WITHHELD}
    kept["omniosint_withheld"] = "E-mail and postal addresses were removed before storing."
    return replace(page, content=json.dumps(kept, ensure_ascii=False).encode())


class OrcidProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="orcid",
        name=ORCID,
        category="research",
        version="1.0",
        description="Researchers' public ORCID records.",
        capabilities=(ORCID_RECORD,),
        rate_limit=RateLimit(requests=2, per_seconds=1.0, burst=4),
        homepage_url="https://info.orcid.org/documentation/features/public-api/",
        terms_note=(
            "ORCID's public API, read without registration at a low rate. Only what the "
            "researcher made public is returned; e-mail and postal addresses are not kept."
        ),
        source_kind="api",
        verified_live=True,
    )

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        http = http_of(context)
        headers = {"Accept": "application/json"}
        person = await http.get(f"{ORCID_API}/{indicator.value}/person", headers=headers)
        check_answer(person, name=ORCID, authenticated=False, allow=(404,))
        pages = [without_contact(page_of(person))]
        if person.status_code != 404:
            works = await http.get(f"{ORCID_API}/{indicator.value}/works", headers=headers)
            check_answer(works, name=ORCID, authenticated=False, allow=(404,))
            pages.append(page_of(works))
        return RawResult(pages=tuple(pages))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        if _not_found(page):
            return [
                _absent(
                    "research.orcid_record", EntityType.PERSON_REFERENCE, indicator, page, ORCID
                )
            ]
        person = mapping(json_of(page, name=ORCID))
        name = mapping(person.get("name"))
        given, family = _value(name.get("given-names")), _value(name.get("family-name"))
        published = (
            _value(name.get("credit-name"))
            or " ".join(part for part in (given, family) if part)
            or None
        )
        other_names = [
            text_of(item.get("content"), 200)
            for item in (
                mapping(entry)
                for entry in mapping(person.get("other-names")).get("other-name") or []
            )
            if text_of(item.get("content"), 200)
        ]
        links = [
            compact({"name": text_of(item.get("url-name"), 200), "url": _value(item.get("url"))})
            for item in (
                mapping(entry)
                for entry in mapping(person.get("researcher-urls")).get("researcher-url") or []
            )
            if _value(item.get("url"))
        ]
        keywords = [
            text_of(item.get("content"), 100)
            for item in (
                mapping(entry) for entry in mapping(person.get("keywords")).get("keyword") or []
            )
            if text_of(item.get("content"), 100)
        ]
        identifiers = [
            compact(
                {
                    "type": text_of(item.get("external-id-type"), 60),
                    "value": text_of(item.get("external-id-value"), 200),
                    "url": _value(item.get("external-id-url")),
                }
            )
            for item in (
                mapping(entry)
                for entry in mapping(person.get("external-identifiers")).get("external-identifier")
                or []
            )
        ]
        works: list[dict[str, Any]] = []
        related: list[RelatedEntity] = []
        if len(raw.pages) > 1 and not _not_found(raw.pages[1]):
            groups = mapping(json_of(raw.pages[1], name=ORCID)).get("group") or []
            for group in (mapping(item) for item in groups[:MAX_WORKS]):
                summary = mapping((group.get("work-summary") or [{}])[0])
                ids = mapping(group.get("external-ids")).get("external-id") or []
                doi = next(
                    (
                        text_of(item.get("external-id-value"), 300)
                        for item in (mapping(entry) for entry in ids)
                        if item.get("external-id-type") == "doi"
                        and item.get("external-id-relationship") == "self"
                    ),
                    None,
                )
                title = _value(mapping(summary.get("title")).get("title"))
                works.append(
                    compact(
                        {
                            "title": title,
                            "doi": doi.lower() if doi else None,
                            "year": _value(mapping(summary.get("publication-date")).get("year")),
                            "type": text_of(summary.get("type"), 60),
                        }
                    )
                )
                if doi:
                    related.append(
                        RelatedEntity(
                            type=EntityType.DOCUMENT,
                            value=doi.lower(),
                            display=title,
                            relation="lists_work",
                        )
                    )
        biography = mapping(person.get("biography"))
        return [
            Observation(
                kind="research.orcid_record",
                entity_type=EntityType.PERSON_REFERENCE,
                entity_value=indicator.value,
                entity_display=published,
                attributes=compact(
                    {
                        "source": ORCID,
                        "orcid": indicator.value,
                        "name": published,
                        "other_names": other_names or None,
                        "biography": text_of(biography.get("content"), 1000),
                        "links": links or None,
                        "keywords": keywords or None,
                        "external_identifiers": identifiers or None,
                        "works": works or None,
                        "work_count": len(works) or None,
                        "url": f"https://orcid.org/{indicator.value}",
                        "note": ORCID_NOTE,
                    }
                ),
                related=tuple(related),
                source_url=page.source_url,
                provider_object_id=indicator.value,
                raw_pointer="/pages/0",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            response = await http_of(context).get(
                f"{ORCID_API}/0000-0002-1825-0097/person", headers={"Accept": "application/json"}
            )
            check_answer(response, name=ORCID, authenticated=False)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail="ORCID answered (the ORCID test record).")
