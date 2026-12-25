"""Phase 9: registry identifiers, organisations, research, news and DEV.

GLEIF, Crossref, OpenAlex, ORCID and DEV are tested on answers recorded from
the live services (``tests/fixtures/providers``): a company with a reported
parent, a well-known paper, ORCID's own fictional test researcher (Josiah
Carberry) and dev.to's staff account. Companies House needs a key, so it is
tested against answers built from its documentation. GDELT's refusals are
reproduced as it sent them when the adapter was written.
"""

from __future__ import annotations

import json
import re
from typing import Any

import httpx
import pytest

from omniosint.core.errors import NOT_CONFIGURED_MESSAGE
from omniosint.core.timeutil import utcnow
from omniosint.graph_engine.relations import is_inferred
from omniosint.indicators.identifiers import (
    lei_valid,
    orcid_check,
    parse_doi,
    parse_lei,
    parse_orcid,
)
from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.intelligence.modules import module_for_evidence, modules_for
from omniosint.net.http import SafeHttpClient
from omniosint.providers import news, organisations, profiles, research
from omniosint.providers.base import RawPage
from omniosint.providers.errors import (
    ProviderNotConfigured,
    ProviderRateLimited,
    ProviderRejectedInput,
)
from tests import documented as docs
from tests.replay import replay_client
from tests.unit.test_phase5_providers import run

T = IndicatorType


def related(observation: Any, relation: str) -> dict[str, str | None]:
    return {item.value: item.display for item in observation.related if item.relation == relation}


# --------------------------------------------------------------------------- identifiers
def test_identifiers_are_read_only_with_valid_check_digits() -> None:
    assert lei_valid("5493001KJTIIGC8Y1R12") and not lei_valid("5493001KJTIIGC8Y1R13")
    assert parse_lei("lei: 5493001kjtiigc8y1r12")[0].value == "5493001KJTIIGC8Y1R12"
    assert parse_lei("5493001KJTIIGC8Y1R13") == []
    assert orcid_check("000000021825009") == "7"
    assert parse_orcid("0000-0002-1825-0097")[0].value == "0000-0002-1825-0097"
    assert parse_orcid("0000000218250097")[0].value == "0000-0002-1825-0097"
    assert parse_orcid("0000-0002-1825-0098") == []
    [doi] = parse_doi("https://doi.org/10.1038/NATURE12373")
    assert doi.value == "10.1038/nature12373" and doi.rank == "strong"
    assert parse_doi("10.12/too-short-registrant") == []


# --------------------------------------------------------------------------- GLEIF
async def test_an_lei_record_names_the_entity_and_its_reported_parents() -> None:
    client, _transport = replay_client("gleif_lei_bloomberg_finance")
    observations, raw = await run(
        organisations.GleifProvider(),
        organisations.GLEIF_RECORD,
        "5493001KJTIIGC8Y1R12",
        client=client,
        wanted=T.LEI,
    )
    assert len(raw.pages) == 3
    record, *parents = observations
    assert (
        record.kind == "organization.lei_record" and record.entity_type is EntityType.ORGANIZATION
    )
    assert record.entity_value == "5493001KJTIIGC8Y1R12"
    values = record.attributes
    assert values["legal_name"] == "Bloomberg Finance L.P." and values["jurisdiction"] == "US-DE"
    assert values["legal_address"]["country"] == "US"
    assert values["direct_parent"]["legal_name"] == "Bloomberg L.P."
    assert values["parents_reported"] is True and "CC0" in values["licence"]
    direct = related(record, "direct_parent")
    assert list(direct.values()) == ["Bloomberg L.P."]
    # The parent's own record is kept too, under its LEI, so it has a name.
    assert any(item.entity_value in direct for item in parents)


async def test_an_unknown_lei_is_a_record_of_nothing() -> None:
    client, _ = replay_client("gleif_lei_unknown")
    [record], raw = await run(
        organisations.GleifProvider(),
        organisations.GLEIF_RECORD,
        "984500OMNIOSINT0TE78",
        client=client,
        wanted=T.LEI,
    )
    assert record.attributes["no_record"] is True and len(raw.pages) == 1


async def test_a_name_search_lists_candidates_never_the_same_entity() -> None:
    client, _ = replay_client("gleif_search_bloomberg")
    [search], _raw = await run(
        organisations.GleifProvider(),
        organisations.GLEIF_SEARCH,
        "Bloomberg Finance",
        client=client,
        wanted=T.ORGANIZATION,
    )
    assert search.kind == "organization.name_search"
    assert search.entity_value == "bloomberg finance"
    matches = related(search, "name_matches")
    assert "5493001KJTIIGC8Y1R12" in matches and "candidate" in search.attributes["note"]
    # A full-text search also matches entities with other names.
    assert len(matches) == len(search.attributes["matches"]) >= 2
    assert is_inferred("name_matches")


def _gleif_page(category: str) -> RawPage:
    entity = {
        "legalName": {"name": "A Trader"},
        "category": category,
        "legalAddress": {"addressLines": ["1 Home Street"], "city": "Town", "country": "GB"},
        "headquartersAddress": {"addressLines": ["1 Home Street"], "city": "Town", "country": "GB"},
    }
    document = {"data": {"id": "X", "attributes": {"lei": "X", "entity": entity}}}
    return RawPage(
        content=json.dumps(document).encode(),
        content_type="application/json",
        received_at=utcnow(),
        status_code=200,
    )


def test_sole_proprietors_addresses_are_not_stored() -> None:
    kept = organisations.without_sole_proprietor_addresses(_gleif_page("SOLE_PROPRIETOR"))
    assert b"Home Street" not in kept.content and b"omniosint_withheld" in kept.content
    details = organisations.lei_record(json.loads(kept.content)["data"])
    assert "legal_address" not in details and "person" in details["addresses_withheld"]
    company = _gleif_page("GENERAL")
    assert organisations.without_sole_proprietor_addresses(company) is company


# --------------------------------------------------------------------------- Companies House
CH_SEARCH = {
    "kind": "search#companies",
    "total_results": 1,
    "items_per_page": 10,
    "start_index": 0,
    "items": [
        {
            "kind": "searchresults#company",
            "company_number": "00000000",
            "title": "EXAMPLE TRADING LIMITED",
            "company_status": "active",
            "company_type": "ltd",
            "date_of_creation": "2001-01-01",
            "address_snippet": "1 Example Street, London, EC1A 1AA",
            "links": {"self": "/company/00000000"},
        }
    ],
}


def _companies_house() -> tuple[SafeHttpClient, docs.DocumentedTransport]:
    def search(request: httpx.Request) -> Any:
        expected = "Basic " + __import__("base64").b64encode(f"{docs.TEST_KEY}:".encode()).decode()
        if request.headers.get("authorization") != expected:
            return 401, {"error": "Invalid Authorization", "type": "ch:service"}
        return 200, CH_SEARCH

    transport = docs.DocumentedTransport(
        {("api.company-information.service.gov.uk", "/search/companies"): search}
    )
    return SafeHttpClient(transport=transport), transport


async def test_companies_house_lists_companies_and_never_officers() -> None:
    client, transport = _companies_house()
    [search], _raw = await run(
        organisations.CompaniesHouseProvider(),
        organisations.CH_SEARCH,
        "Example Trading Ltd",
        client=client,
        credentials={organisations.CH_KEY: docs.TEST_KEY},
        wanted=T.BUSINESS_NAME,
    )
    [company] = search.attributes["companies"]
    assert company["company_number"] == "00000000" and company["status"] == "active"
    assert related(search, "name_matches") == {"GB-COH 00000000": "EXAMPLE TRADING LIMITED"}
    assert all("/officers" not in str(request.url) for request in transport.requests)
    assert organisations.CompaniesHouseProvider.metadata.verified_live is False


async def test_companies_house_without_a_key_says_so() -> None:
    client, _ = _companies_house()
    with pytest.raises(ProviderNotConfigured, match=re.escape(NOT_CONFIGURED_MESSAGE)):
        await run(
            organisations.CompaniesHouseProvider(),
            organisations.CH_SEARCH,
            "Example Trading Ltd",
            client=client,
            wanted=T.BUSINESS_NAME,
        )


# --------------------------------------------------------------------------- research
async def test_crossref_names_authors_and_links_only_those_with_orcid() -> None:
    client, _ = replay_client("crossref_work_nature")
    [work], _raw = await run(
        research.CrossrefProvider(),
        research.CROSSREF_WORK,
        "10.1038/nature12373",
        client=client,
        wanted=T.DOI,
    )
    values = work.attributes
    assert work.entity_type is EntityType.DOCUMENT and work.entity_value == "10.1038/nature12373"
    assert values["title"] == "Nanometre-scale thermometry in a living cell"
    assert values["venue"] == "Nature" and values["published"] == "2013-07-31"
    assert values["authors"][0]["name"] == "G. Kucsko"
    linked = related(work, "authored_by")
    assert len(linked) == sum(1 for author in values["authors"] if author.get("orcid"))
    assert "a name alone" in values["note"]


async def test_crossref_unknown_doi() -> None:
    client, _ = replay_client("crossref_work_unknown")
    [work], _raw = await run(
        research.CrossrefProvider(),
        research.CROSSREF_WORK,
        "10.5555/omniosint-no-such-work",
        client=client,
        wanted=T.DOI,
    )
    assert work.attributes["no_record"] is True


async def test_openalex_work_adds_citations_retraction_and_orcid_links() -> None:
    client, _ = replay_client("openalex_work_nature")
    [work], _raw = await run(
        research.OpenAlexProvider(),
        research.OPENALEX_WORK,
        "10.1038/nature12373",
        client=client,
        wanted=T.DOI,
    )
    values = work.attributes
    assert values["retracted"] is False and values["cited_by"] > 1000
    assert values["authors"][0]["institutions"] == ["Harvard University"]
    assert "0000-0002-4189-3154" in related(work, "authored_by")


async def test_openalex_author_records_are_labelled_as_its_own_grouping() -> None:
    client, _ = replay_client("openalex_author_carberry")
    [author], _raw = await run(
        research.OpenAlexProvider(),
        research.OPENALEX_AUTHOR,
        "0000-0002-1825-0097",
        client=client,
        wanted=T.ORCID,
    )
    values = author.attributes
    assert author.entity_type is EntityType.PERSON_REFERENCE
    # OpenAlex attaches this ORCID test record to another name and dozens of
    # institutions: its automatic grouping, kept as its claim and capped.
    assert values["display_name"] != "Josiah Carberry"
    assert len(values["institutions"]) == research.MAX_INSTITUTIONS < values["institution_count"]
    assert "can merge different people" in values["note"]


async def test_orcid_record_is_what_the_researcher_published_without_contact_details() -> None:
    client, _ = replay_client("orcid_carberry")
    [record], raw = await run(
        research.OrcidProvider(),
        research.ORCID_RECORD,
        "0000-0002-1825-0097",
        client=client,
        wanted=T.ORCID,
    )
    values = record.attributes
    assert values["name"] == "Josiah Carberry" and "J. Carberry" in values["other_names"]
    assert values["works"] and "10.5555/12345680" in related(record, "lists_work")
    stored = json.loads(raw.pages[0].content)
    assert "emails" not in stored and "addresses" not in stored and "omniosint_withheld" in stored


async def test_orcid_unknown_id() -> None:
    client, _ = replay_client("orcid_unknown")
    [record], raw = await run(
        research.OrcidProvider(),
        research.ORCID_RECORD,
        "0000-0000-0000-0001",
        client=client,
        wanted=T.ORCID,
    )
    assert record.attributes["no_record"] is True and len(raw.pages) == 1


# --------------------------------------------------------------------------- news
def _gdelt(status: int, body: bytes, content_type: str) -> SafeHttpClient:
    def answer(request: httpx.Request) -> httpx.Response:
        assert request.url.params["query"] == '"example trading"'
        return httpx.Response(status, content=body, headers={"content-type": content_type})

    return SafeHttpClient(transport=httpx.MockTransport(answer))


GDELT_ARTICLES = {
    "articles": [
        {
            "url": "https://news.example.com/2026/12/example-trading",
            "url_mobile": "",
            "title": "Example Trading opens an office",
            "seendate": "20261220T081500Z",
            "socialimage": "",
            "domain": "news.example.com",
            "language": "English",
            "sourcecountry": "United Kingdom",
        },
        {"url": "javascript:alert(1)", "title": "not an article"},
    ]
}


async def test_news_mentions_are_candidates_with_dates_and_outlets() -> None:
    client = _gdelt(200, json.dumps(GDELT_ARTICLES).encode(), "application/json")
    [mentions], _raw = await run(
        news.GdeltProvider(),
        news.GDELT_MENTIONS,
        "Example Trading",
        client=client,
        wanted=T.ORGANIZATION,
    )
    [article] = mentions.attributes["articles"]
    assert article["seen"] == "2026-12-20T08:15:00Z" and article["outlet"] == "news.example.com"
    assert related(mentions, "mentioned_in") == {article["url"]: article["title"]}
    assert is_inferred("mentioned_in") and "share names" in mentions.attributes["note"]


async def test_gdelt_refusals_are_reported_as_it_sent_them() -> None:
    client = _gdelt(200, b"The specified phrase is too short.", "text/html; charset=utf-8")
    with pytest.raises(ProviderRejectedInput, match="phrase is too short"):
        await run(
            news.GdeltProvider(),
            news.GDELT_MENTIONS,
            "Example Trading",
            client=client,
            wanted=T.ORGANIZATION,
        )
    client = _gdelt(429, b"Please limit requests to one every 5 seconds", "text/plain")
    with pytest.raises(ProviderRateLimited):
        await run(
            news.GdeltProvider(),
            news.GDELT_MENTIONS,
            "Example Trading",
            client=client,
            wanted=T.ORGANIZATION,
        )
    assert news.phrase('A "quoted" name') == '"A quoted name"'


# --------------------------------------------------------------------------- DEV
async def test_dev_profiles() -> None:
    client, _ = replay_client("dev_found")
    [account], _raw = await run(
        profiles.DevProfiles(),
        profiles.DevProfiles.metadata.capabilities[0],
        "thepracticaldev",
        client=client,
        wanted=T.USERNAME,
    )
    values = account.attributes
    assert account.kind == "profile.account" and values["platform"] == "DEV"
    assert (
        values["display_name"] == "dev.to staff" and values["claimed_twitter"] == "ThePracticalDev"
    )
    assert related(account, "candidate_account") == {"https://dev.to/thepracticaldev": None}
    client, _ = replay_client("dev_absent")
    [absent], _raw = await run(
        profiles.DevProfiles(),
        profiles.DevProfiles.metadata.capabilities[0],
        "omniosint_no_such_user",
        client=client,
        wanted=T.USERNAME,
    )
    assert absent.kind == "profile.absent"


# --------------------------------------------------------------------------- modules
def test_modules_are_chosen_by_evidence() -> None:
    assert [module.key for module in modules_for(EntityType.ORGANIZATION)] == [
        "organization",
        "news",
    ]
    assert module_for_evidence(EntityType.DOCUMENT, {"research.work"}).key == "research"  # type: ignore[union-attr]
    assert module_for_evidence(EntityType.DOCUMENT, {"file.analysis"}).key == "file"  # type: ignore[union-attr]
    assert module_for_evidence(EntityType.PERSON_REFERENCE, set()).key == "research"  # type: ignore[union-attr]


def test_documents_that_cite_identifiers_mention_them() -> None:
    from omniosint.indicators.classifier import extract_mentions

    text = "Cites doi:10.1038/nature12373 by 0000-0002-1825-0097; LEI 5493001KJTIIGC8Y1R13."
    found = {(item.type, item.value) for item in extract_mentions(text)}
    assert found == {(T.DOI, "10.1038/nature12373"), (T.ORCID, "0000-0002-1825-0097")}
