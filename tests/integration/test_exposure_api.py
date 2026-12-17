"""Phase 5 end to end: provider keys, collection from internet asset providers,
and the exposure profile.

Keys are set through the API; collection runs through the real pipeline
(plan, approval, queue, worker, provider manager, adapters, evidence store);
the profile compares providers port by port.

The keyed providers answer with the constructed, documentation-shaped answers
of ``tests/documented.py``, about documentation addresses (RFC 5737). The
adapters refuse non-public addresses before sending anything, so for this test
only that guard is lifted; everything else is the production path.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select

from omniosint.api.app import create_app
from omniosint.collection.executor import Collector
from omniosint.core.config import Settings
from omniosint.core.paths import AppPaths
from omniosint.database.models import AuditEvent, Evidence
from omniosint.providers import censys, fofa, netlas, onyphe, shodan, zoomeye
from omniosint.providers.base import IntelligenceProvider
from omniosint.providers.registry import BUILTIN_ADAPTERS
from tests import documented as docs
from tests.helpers import ApiUser, make_settings
from tests.integration.test_investigations_api import user_as

pytestmark = pytest.mark.integration

KEYS = {
    "shodan": shodan.KEY,
    "censys": censys.TOKEN,
    "fofa": fofa.KEY,
    "zoomeye": zoomeye.KEY,
    "netlas": netlas.KEY,
    "onyphe": onyphe.KEY,
}
ASSET_PROVIDERS = ["shodan_internetdb", *KEYS]
# InternetDB's documented shape, constructed for the documentation address: it
# lists 8443, which no other provider reports, and repeats Shodan's 22 and 443.
INTERNETDB = {
    "ip": docs.HOST_IP,
    "ports": [22, 443, 8443],
    "hostnames": ["www.example.com"],
    "cpes": [],
    "tags": [],
    "vulns": [],
}


@pytest.fixture
def documentation_addresses(monkeypatch: pytest.MonkeyPatch) -> None:
    for adapter in BUILTIN_ADAPTERS:
        if adapter.metadata.category == "internet_assets":
            monkeypatch.setattr(adapter, "not_applicable", _anything)


def _anything(self: IntelligenceProvider, indicator: Any, capability: Any) -> None:
    return None


@pytest.fixture
def db_settings(app_paths: AppPaths, clean_database: str) -> Settings:
    return make_settings(
        app_paths,
        clean_database,
        collection={"offline_mode": False, "approval_credit_threshold": 0},
    )


@pytest.fixture
async def app(
    db_settings: Settings, app_paths: AppPaths, documentation_addresses: None
) -> AsyncIterator[FastAPI]:
    application = create_app(db_settings, paths=app_paths)
    async with application.router.lifespan_context(application):
        routes = docs.default_routes()
        routes[("internetdb.shodan.io", f"/{docs.HOST_IP}")] = (200, INTERNETDB)
        routes[("www.onyphe.io", f"/api/v2/summary/domain/{docs.DOMAIN}")] = (
            200,
            docs.ONYPHE_EMPTY,
        )
        client, _transport = docs.documented_client(routes)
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


async def set_keys(client: httpx.AsyncClient, admin: ApiUser) -> None:
    for provider_id, name in KEYS.items():
        response = await call(
            client,
            admin,
            "PUT",
            f"/providers/{provider_id}/credentials/{name}",
            {"value": docs.TEST_KEY},
        )
        assert response.status_code == 200, response.text
        assert response.json() == {
            "name": name,
            "required": True,
            "configured": True,
            "help": response.json()["help"],
        }


async def collect(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser, value: str, providers: list[str]
) -> dict[str, Any]:
    submitted = await call(
        client, admin, "POST", "/collection/requests", {"input": value, "providers": providers}
    )
    assert submitted.status_code == 201, submitted.text
    request_id = submitted.json()["id"]
    request = (await call(client, admin, "GET", f"/collection/requests/{request_id}")).json()
    # Paid and unknown-cost lookups wait for a person.
    waiting = [job for job in request["jobs"] if job["status"] == "awaiting_approval"]
    assert waiting, "keyed lookups must wait for approval"
    for job in waiting:
        approved = await call(client, admin, "POST", f"/collection/jobs/{job['id']}/approve")
        assert approved.status_code == 200, approved.text
    context = app.state.ctx
    await Collector(
        context.db, context.settings, context.intel.manager, context.intel.store
    ).drain()
    request = (await call(client, admin, "GET", f"/collection/requests/{request_id}")).json()
    failures = [
        (job["capability_id"], job["error"]) for job in request["jobs"] if job["status"] == "failed"
    ]
    assert not failures, failures
    return dict(request)


def section(profile: dict[str, Any], key: str) -> dict[str, Any]:
    return next(item for item in profile["sections"] if item["key"] == key)


def facts(profile: dict[str, Any], key: str) -> dict[str, Any]:
    return {fact["label"]: fact for fact in section(profile, key)["facts"]}


async def test_keys_are_set_by_administrators_and_never_shown(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    before = {
        item["id"]: item
        for item in (await call(client, admin, "GET", "/providers/adapters")).json()["items"]
    }
    assert before["shodan"]["status"] == "not_configured"
    assert before["shodan"]["credentials"] == [
        {
            "name": shodan.KEY,
            "required": True,
            "configured": False,
            "help": before["shodan"]["credentials"][0]["help"],
        }
    ]
    assert before["shodan_internetdb"]["status"] == "available"

    analyst = await user_as(client, admin, "casey", "analyst")
    refused = await call(
        client,
        analyst,
        "PUT",
        f"/providers/shodan/credentials/{shodan.KEY}",
        {"value": docs.TEST_KEY},
    )
    assert refused.status_code == 403
    unknown = await call(
        client, admin, "PUT", "/providers/shodan/credentials/shodan.password", {"value": "x"}
    )
    assert unknown.status_code == 422
    spaced = await call(
        client, admin, "PUT", f"/providers/shodan/credentials/{shodan.KEY}", {"value": "a b"}
    )
    assert spaced.status_code == 422

    await set_keys(client, admin)
    listing = await call(client, admin, "GET", "/providers/adapters")
    assert docs.TEST_KEY not in listing.text
    after = {item["id"]: item for item in listing.json()["items"]}
    assert all(after[provider_id]["status"] == "available" for provider_id in KEYS)
    assert after["censys"]["credentials"][1]["name"] == censys.ORGANIZATION
    assert after["censys"]["credentials"][1]["required"] is False

    health = (await call(client, admin, "POST", "/providers/shodan/health")).json()
    assert health["status"] == "ok" and health["quota"]["remaining"] == 87
    dashboard = (await call(client, admin, "GET", "/dashboard")).json()
    [quota] = dashboard["provider_quotas"]
    assert (quota["provider_id"], quota["plan"], quota["remaining"], quota["limit"]) == (
        "shodan",
        "dev",
        87,
        100,
    )

    removed = await call(client, admin, "DELETE", f"/providers/shodan/credentials/{shodan.KEY}")
    assert removed.json()["configured"] is False
    adapters = {
        item["id"]: item
        for item in (await call(client, admin, "GET", "/providers/adapters")).json()["items"]
    }
    assert adapters["shodan"]["status"] == "not_configured"
    assert adapters["shodan"]["message"] == "Not configured — API credentials required."
    # Each provider is configured on its own: the others keep their keys.
    assert all(adapters[other]["status"] == "available" for other in KEYS if other != "shodan")

    async with app.state.ctx.db.session() as session:
        events = (
            (
                await session.execute(
                    select(AuditEvent).where(AuditEvent.action.like("provider.credential.%"))
                )
            )
            .scalars()
            .all()
        )
    assert {event.action for event in events} == {
        "provider.credential.set",
        "provider.credential.removed",
    }
    assert all(docs.TEST_KEY not in str(event.details) for event in events)


async def test_an_address_compared_across_providers(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    await set_keys(client, admin)
    await collect(app, client, admin, docs.HOST_IP, ASSET_PROVIDERS)
    response = await call(
        client, admin, "GET", "/intelligence/profiles", module="exposure", value=docs.HOST_IP
    )
    assert response.status_code == 200, response.text
    profile = response.json()
    assert profile["module"]["key"] == "exposure"
    assert profile["module"]["section"] == "internet_assets"

    summary = facts(profile, "summary")
    assert summary["Open ports reported"]["value"] == "22, 443, 8443"
    assert "derived" in summary["Open ports reported"] and summary["Open ports reported"]["derived"]
    rows = {
        row["cells"]["port"]: row["cells"]
        for row in section(profile, "comparison")["table"]["rows"]
    }
    # 443: Shodan, Censys, FOFA, ZoomEye, Netlas, ONYPHE and InternetDB; InternetDB
    # draws on Shodan, so six independent sources.
    assert rows[443]["independent_sources"] == 6
    # 8443: only InternetDB lists it, and only in its summary.
    assert rows[8443]["independent_sources"] == 1
    assert rows[8443]["providers"] == "Shodan InternetDB"
    assert "8443" not in summary["Ports seen by more than one independent source"]["value"]
    assert rows[22]["software"] != "-"

    vulnerabilities = section(profile, "reported_vulnerabilities")
    [reported] = vulnerabilities["table"]["rows"]
    assert reported["cells"]["identifier"] == "CVE-2023-48795"
    assert "not verified" in vulnerabilities["note"]
    certificates = section(profile, "certificates")["table"]["rows"]
    assert certificates[0]["cells"]["sha256"] == docs.CERT
    names = {row["cells"]["name"] for row in section(profile, "names")["table"]["rows"]}
    assert "www.example.com" in names
    assert any(
        "Example Hosting" in row["cells"]["organization"]
        for row in section(profile, "network")["table"]["rows"]
    )

    # Every statement cites evidence that exists.
    cited = {
        evidence_id
        for item in profile["sections"]
        for entry in [*item["facts"], *((item["table"] or {}).get("rows") or [])]
        for evidence_id in entry["evidence_ids"]
    }
    assert cited
    for evidence_id in list(cited)[:20]:
        assert (await call(client, admin, "GET", f"/evidence/{evidence_id}")).status_code == 200

    coverage = {item["provider_id"] for item in profile["coverage"]}
    assert coverage == set(ASSET_PROVIDERS)
    # The address's main profile keeps its own sources.
    main = (
        await call(client, admin, "GET", "/intelligence/profiles", value=docs.HOST_IP, module="ip")
    ).json()
    assert not {item["provider_id"] for item in main["coverage"]} & set(ASSET_PROVIDERS)
    by_id = await call(
        client, admin, "GET", f"/intelligence/profiles/{profile['entity']['id']}", module="exposure"
    )
    assert by_id.json()["sections"] == profile["sections"]

    # The key is in no stored URL or raw answer.
    async with app.state.ctx.db.session() as session:
        stored = (await session.execute(select(Evidence))).scalars().all()
    assert stored and all(docs.TEST_KEY not in (item.source_url or "") for item in stored)
    shodan_item = next(item for item in stored if item.provider_id == "shodan")
    raw = await call(client, admin, "GET", f"/evidence/{shodan_item.id}/raw")
    assert raw.status_code == 200 and docs.TEST_KEY not in raw.text


async def test_history_and_a_domain(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    await set_keys(client, admin)
    await collect(app, client, admin, docs.HOST_IP, ["shodan", "censys"])
    request = await call(
        client,
        admin,
        "POST",
        "/collection/requests",
        {"input": docs.HOST_IP, "providers": ["shodan", "censys"], "force_refresh": True},
    )
    assert request.status_code == 201
    profile = (
        await call(
            client, admin, "GET", "/intelligence/profiles", module="exposure", value=docs.HOST_IP
        )
    ).json()
    history = section(profile, "history")
    whats = {row["cells"]["what"] for row in history["table"]["rows"]}
    assert "port 22: OpenSSH 7.4" in whats and "service scanned" in whats
    assert facts(profile, "history")["Ports seen before, not in the newest records"]["value"] == (
        "8080"
    )

    await collect(app, client, admin, docs.DOMAIN, ["shodan", "fofa", "onyphe"])
    domain = (
        await call(
            client, admin, "GET", "/intelligence/profiles", module="exposure", value=docs.DOMAIN
        )
    ).json()
    hosts = {
        row["cells"]["address"]: row["cells"] for row in section(domain, "hosts")["table"]["rows"]
    }
    assert set(hosts) == {docs.HOST_IP, docs.OTHER_IP}
    assert hosts[docs.OTHER_IP]["names"] == "example.com, shop.example.com"
    assert facts(domain, "hosts")["Providers that found nothing"]["value"] == "ONYPHE"
    subdomains = {row["cells"]["name"] for row in section(domain, "subdomains")["table"]["rows"]}
    assert {"www.example.com", "mail.example.com", "example.com"} <= subdomains
