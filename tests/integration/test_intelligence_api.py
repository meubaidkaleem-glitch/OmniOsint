"""Phase 4 end to end: collection through the real adapters, then profiles.

The app runs with offline mode off and DNS over HTTPS, and its HTTP client is
answered from the recorded cassettes (tests/fixtures/providers), so the whole
pipeline runs (API, plan, queue, worker, provider manager, adapters, evidence
store, profiles) on real provider answers without touching the network.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from omniosint.api.app import create_app
from omniosint.collection.executor import Collector
from omniosint.core.config import Settings
from omniosint.core.paths import AppPaths
from tests.helpers import ApiUser, make_settings
from tests.integration.test_investigations_api import user_as
from tests.replay import FIXTURES, replay_client

pytestmark = pytest.mark.integration

DOH = "https://dns.google/dns-query"
CASSETTES = sorted(path.stem for path in FIXTURES.glob("*.json"))


@pytest.fixture
def db_settings(app_paths: AppPaths, clean_database: str) -> Settings:
    return make_settings(
        app_paths,
        clean_database,
        collection={"offline_mode": False, "enable_simulated_provider": True},
        dns={"doh_url": DOH},
    )


@pytest.fixture
async def app(db_settings: Settings, app_paths: AppPaths) -> AsyncIterator[FastAPI]:
    application = create_app(db_settings, paths=app_paths)
    async with application.router.lifespan_context(application):
        client, _transport = replay_client(*CASSETTES)
        # Every provider call goes through the manager's client: answer it from
        # the recordings instead of the network.
        application.state.ctx.intel.manager._http = client
        yield application


async def call(
    client: httpx.AsyncClient,
    user: ApiUser,
    method: str,
    path: str,
    body: Any = None,
    **params: Any,
) -> httpx.Response:
    return await client.request(
        method, f"/api/v1{path}", headers=user.headers, json=body, params=params or None
    )


async def collect(
    app: FastAPI,
    client: httpx.AsyncClient,
    user: ApiUser,
    value: str,
    providers: list[str],
    *,
    type: str | None = None,
    case: str | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {"input": value, "providers": providers}
    if type:
        body["type"] = type
    if case:
        body["investigation_id"] = case
    submitted = await call(client, user, "POST", "/collection/requests", body)
    assert submitted.status_code == 201, submitted.text
    context = app.state.ctx
    await Collector(
        context.db, context.settings, context.intel.manager, context.intel.store
    ).drain()
    request = (
        await call(client, user, "GET", f"/collection/requests/{submitted.json()['id']}")
    ).json()
    # Paid capabilities wait for approval when their provider is named; only a
    # failed job is a problem here.
    failures = [job for job in request["jobs"] if job["status"] == "failed"]
    assert not failures, [job["error"] for job in failures]
    assert any(job["status"] == "succeeded" for job in request["jobs"])
    # Concurrent jobs persist overlapping entities: none may have needed a retry
    # (a deadlock or crash would show as a second attempt).
    ran = [job for job in request["jobs"] if job["status"] in ("succeeded", "failed")]
    assert all(job["attempt"] == 1 for job in ran), ran
    return dict(request)


def section(profile: dict[str, Any], key: str) -> dict[str, Any]:
    return next(item for item in profile["sections"] if item["key"] == key)


def facts(profile: dict[str, Any], key: str) -> dict[str, Any]:
    return {fact["label"]: fact for fact in section(profile, key)["facts"]}


async def test_a_domain_profile_cites_its_evidence(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    await collect(app, client, admin, "example.com", ["dns", "rdap"])
    response = await call(
        client, admin, "GET", "/intelligence/profiles", module="domain", value="example.com"
    )
    assert response.status_code == 200, response.text
    profile = response.json()
    assert profile["module"] == {"key": "domain", "title": "Domain", "section": "infrastructure"}
    rows = {row["cells"]["type"]: row for row in section(profile, "dns")["table"]["rows"]}
    assert {"A", "AAAA", "MX", "NS", "TXT"} <= set(rows)
    registration = facts(profile, "registration")
    assert "Internet Assigned Numbers Authority" in registration["Registrar"]["value"]
    assert registration["DNSSEC"]["value"] == "signed"
    email = facts(profile, "email_security")
    assert email["Mail exchangers"]["value"].startswith("Null MX")
    spf_policy = email["SPF policy for other senders"]
    assert spf_policy["tone"] == "good" and spf_policy["derived"]
    assert email["DMARC policy"]["value"].startswith("p=reject")
    dns_hosting = facts(profile, "hosting")["DNS hosted by"]
    assert dns_hosting["value"] == "Cloudflare" and "nameserver" in dns_hosting["derived"]

    # Every statement leads to evidence that exists and is about this domain.
    cited = {
        evidence_id
        for item in profile["sections"]
        for fact in item["facts"]
        for evidence_id in fact["evidence_ids"]
    }
    assert cited
    for evidence_id in cited:
        evidence = await call(client, admin, "GET", f"/evidence/{evidence_id}")
        assert evidence.status_code == 200
    coverage = {item["capability_id"]: item["status"] for item in profile["coverage"]}
    assert coverage["dns.records"] == coverage["rdap.domain"] == "collected"
    assert coverage["crtsh.search"] == "not_collected"
    assert profile["simulated_left_out"] == 0

    by_id = await call(client, admin, "GET", f"/intelligence/profiles/{profile['entity']['id']}")
    assert by_id.json()["sections"] == profile["sections"]


async def test_ip_and_username_profiles(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    await collect(app, client, admin, "8.8.8.8", ["dns", "rdap"])
    profile = (
        await call(client, admin, "GET", "/intelligence/profiles", module="ip", value="8.8.8.8")
    ).json()
    assert facts(profile, "network")["Holder"]["value"] == "Google LLC"
    assert facts(profile, "reverse_dns")["PTR"]["value"] == "dns.google"

    await collect(app, client, admin, "gitlab", ["gitlab"], type="username")
    profile = (
        await call(
            client, admin, "GET", "/intelligence/profiles", module="username", value="gitlab"
        )
    ).json()
    [row] = section(profile, "accounts")["table"]["rows"]
    assert row["cells"]["platform"] == "GitLab" and row["cells"]["result"] == "Account found"
    assert any("candidate" in caveat for caveat in profile["caveats"])


async def test_email_asn_and_phone_profiles(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    # Each module collected on its own, with only its own sources.
    await collect(app, client, admin, "postmaster@gmail.com", ["dns"])
    profile = (
        await call(
            client,
            admin,
            "GET",
            "/intelligence/profiles",
            module="email",
            value="postmaster@gmail.com",
        )
    ).json()
    address = facts(profile, "address")
    assert address["Domain"]["value"] == "gmail.com" and address["Domain"]["derived"]
    email = facts(profile, "email_security")
    assert "gmail-smtp-in.l.google.com" in email["Mail exchangers"]["value"]
    assert email["Mail provider"]["value"] == "Google (Gmail or Google Workspace)"
    assert email["DMARC policy"]["value"].startswith("p=none")
    assert any("mailbox exists is not checked" in caveat for caveat in profile["caveats"])

    await collect(app, client, admin, "AS3333", ["rdap", "ripestat"])
    profile = (
        await call(client, admin, "GET", "/intelligence/profiles", module="asn", value="AS3333")
    ).json()
    assert facts(profile, "registration")["Name"]["value"] == "RIPE-NCC-AS"
    routing = facts(profile, "routing")
    assert routing["Announced"]["value"] == "yes"
    assert routing["IPv4 prefixes announced"]["value"] == 6
    assert len(section(profile, "routing")["table"]["rows"]) == 8

    await collect(app, client, admin, "+31 20 535 4444", ["libphonenumber"])
    profile = (
        await call(
            client, admin, "GET", "/intelligence/profiles", module="phone", value="+31205354444"
        )
    ).json()
    number = facts(profile, "number")
    assert number["Valid"]["value"] == "yes" and number["Region"]["value"] == "NL"
    assert any("identifies the subscriber" in caveat for caveat in profile["caveats"])
    for item in profile["sections"]:
        assert all(fact["evidence_ids"] for fact in item["facts"])


async def test_simulated_evidence_never_enters_a_profile(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    await collect(app, client, admin, "192.0.2.40", ["simulated"])
    profile = (
        await call(client, admin, "GET", "/intelligence/profiles", module="ip", value="192.0.2.40")
    ).json()
    assert profile["simulated_left_out"] == 3
    assert all(not item["facts"] and not item["table"] for item in profile["sections"])


async def test_profiles_respect_case_visibility(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    casey = await user_as(client, admin, "casey", "analyst")
    robin = await user_as(client, admin, "robin", "analyst")
    created = await call(client, casey, "POST", "/investigations", {"title": "Private lookups"})
    case_id = created.json()["investigation"]["id"]
    await collect(app, client, casey, "example.com", ["dns"], case=case_id)

    lookup = {"module": "domain", "value": "example.com"}
    assert (await call(client, casey, "GET", "/intelligence/profiles", **lookup)).status_code == 200
    assert (await call(client, admin, "GET", "/intelligence/profiles", **lookup)).status_code == 200
    hidden = await call(client, robin, "GET", "/intelligence/profiles", **lookup)
    assert hidden.status_code == 404, "an outsider must not learn the case looked it up"
    # Entities that the case's evidence only mentions stay hidden too.
    mentioned = await call(
        client, robin, "GET", "/intelligence/profiles", module="domain", value="cloudflare.com"
    )
    assert mentioned.status_code == 404


async def test_modules_report_their_sources(
    app: FastAPI,
    client: httpx.AsyncClient,
    admin: ApiUser,
    app_paths: AppPaths,
    clean_database: str,
) -> None:
    online = (await call(client, admin, "GET", "/intelligence/modules")).json()
    assert online["offline_mode"] is False
    modules = {item["key"]: item for item in online["items"]}
    assert set(modules) == {
        "domain",
        "ip",
        "asn",
        "email",
        "phone",
        "username",
        "exposure",
        "threat",
        "vulnerability",
        "software",
        "file",
        "geospatial",
        "organization",
        "news",
        "research",
    }
    # Analysing a file uses no provider; place names come from OpenStreetMap.
    assert modules["file"]["providers"] == []
    assert {item["provider_id"] for item in modules["geospatial"]["providers"]} >= {"nominatim"}
    assert "nominatim.search" not in {
        item["capability_id"] for item in modules["geospatial"]["providers"]
    }
    # Each Phase 9 module lists only its own category of source.
    assert {item["provider_id"] for item in modules["organization"]["providers"]} == {
        "gleif",
        "companies_house",
    }
    assert {item["provider_id"] for item in modules["news"]["providers"]} == {"gdelt"}
    assert {item["provider_id"] for item in modules["research"]["providers"]} == {
        "crossref",
        "openalex",
        "orcid",
    }
    domain_sources = {
        item["capability_id"]: item["status"] for item in modules["domain"]["providers"]
    }
    assert domain_sources["dns.records"] == "available"
    assert not any(item["provider_id"] == "simulated" for item in modules["ip"]["providers"])
    # Each module draws on its own sources: internet asset providers feed only the
    # exposure module, which uses nothing else.
    assert "shodan.host" not in {item["capability_id"] for item in modules["ip"]["providers"]}
    exposure = {item["provider_id"]: item for item in modules["exposure"]["providers"]}
    assert set(exposure) == {
        "shodan_internetdb",
        "shodan",
        "censys",
        "fofa",
        "zoomeye",
        "netlas",
        "onyphe",
    }
    assert exposure["shodan_internetdb"]["status"] == "available"
    assert exposure["shodan_internetdb"]["verified_live"] is True
    assert exposure["shodan"]["status"] == "not_configured"
    assert exposure["shodan"]["verified_live"] is False

    offline_app = create_app(make_settings(app_paths, clean_database), paths=app_paths)
    async with offline_app.router.lifespan_context(offline_app):
        transport = httpx.ASGITransport(app=offline_app, client=("127.0.0.1", 50001))
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8765"
        ) as other:
            offline = (await call(other, admin, "GET", "/intelligence/modules")).json()
    assert offline["offline_mode"] is True
    offline_modules = {item["key"]: item for item in offline["items"]}
    assert all(item["status"] == "disabled" for item in offline_modules["domain"]["providers"])
    assert [item["status"] for item in offline_modules["phone"]["providers"]] == ["available"]


async def test_profile_command(
    tmp_path: Path, app: FastAPI, client: httpx.AsyncClient, admin: ApiUser, clean_database: str
) -> None:
    from tests.integration.test_cli import cli_env, run_cli

    await collect(app, client, admin, "+31 20 535 4444", ["libphonenumber"])
    env = cli_env(tmp_path, clean_database)
    shown = run_cli("profile", "+31 20 535 4444", env=env)
    assert shown.returncode == 0, shown.stdout + shown.stderr
    assert "Amsterdam" in shown.stdout and "Number type: fixed line" in shown.stdout
    missing = run_cli("profile", "example.net", env=env)
    assert missing.returncode == 1 and "Nothing has been collected" in missing.stderr


async def test_organisation_and_research_profiles(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    await collect(app, client, admin, "5493001KJTIIGC8Y1R12", ["gleif"])
    profile = (
        await call(
            client,
            admin,
            "GET",
            "/intelligence/profiles",
            module="organization",
            value="5493001KJTIIGC8Y1R12",
        )
    ).json()
    assert profile["module"]["section"] == "social_media"
    lei = facts(profile, "lei")
    assert lei["Legal name"]["value"] == "Bloomberg Finance L.P."
    assert lei["Direct parent"]["value"] == "Bloomberg L.P. (549300B56MD0ZC402L06)"
    assert lei["Direct parent"]["evidence_ids"]

    await collect(app, client, admin, "10.1038/nature12373", ["crossref", "openalex"])
    work = (
        await call(
            client,
            admin,
            "GET",
            "/intelligence/profiles",
            module="research",
            value="10.1038/nature12373",
        )
    ).json()
    crossref = facts(work, "research_work")
    assert crossref["Title"]["value"] == "Nanometre-scale thermometry in a living cell"
    assert facts(work, "research_work_record")["Retracted"]["value"] is False
    # Without a module the profile is chosen by its evidence: research, not software.
    by_id = (
        await call(client, admin, "GET", f"/intelligence/profiles/{work['entity']['id']}")
    ).json()
    assert by_id["module"]["key"] == "research"

    await collect(app, client, admin, "0000-0002-1825-0097", ["orcid", "openalex"])
    person = (
        await call(
            client,
            admin,
            "GET",
            "/intelligence/profiles",
            module="research",
            value="0000-0002-1825-0097",
        )
    ).json()
    assert facts(person, "orcid")["Name"]["value"] == "Josiah Carberry"
    # OpenAlex's grouping disagrees with the researcher's own record, and the profile says so.
    differs = facts(person, "openalex_author")["Name differs from the ORCID record"]
    assert differs["tone"] == "warn" and len(differs["evidence_ids"]) == 2
