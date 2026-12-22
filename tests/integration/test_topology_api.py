"""Phase 8 end to end: scoped discovery, imports, inventory and topology.

Nmap is replaced by a stand-in executable that prints Nmap XML recorded in the
discovery test lab (tests/fixtures/network), so the whole pipeline (plan,
scope check with ports, approval, worker, adapter, evidence, topology) runs
without scanning anything. Imports use the recorded lldpd JSON and the Cisco
text built from Cisco's documented layout.
"""

from __future__ import annotations

import stat
from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select

from omniosint.api.app import create_app
from omniosint.core.config import Settings
from omniosint.core.paths import AppPaths
from omniosint.core.timeutil import isoformat, utcnow
from omniosint.database.models import Entity
from tests.helpers import ApiUser, make_settings
from tests.integration.test_investigations_api import call, new_case, run_jobs, user_as

pytestmark = pytest.mark.integration

NETWORK = Path(__file__).parent.parent / "fixtures" / "network"


def fixture(name: str) -> bytes:
    return (NETWORK / name).read_bytes()


@pytest.fixture
def fake_nmap(tmp_path: Path) -> Path:
    script = tmp_path / "nmap"
    script.write_text(
        "#!/bin/sh\n"
        f'echo "$@" >> {tmp_path / "calls"}\n'
        'case " $* " in\n'
        f'  *" -sn "*) cat {NETWORK / "nmap_lab_hosts.xml"} ;;\n'
        f"  *) cat {NETWORK / 'nmap_lab_ports.xml'} ;;\n"
        "esac\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


@pytest.fixture
def db_settings(app_paths: AppPaths, clean_database: str, fake_nmap: Path) -> Settings:
    return make_settings(
        app_paths,
        clean_database,
        collection={"offline_mode": False},
        discovery={"nmap_path": str(fake_nmap)},
        server={"serve_frontend": False, "max_upload_bytes": 256 * 1024},
    )


@pytest.fixture
async def app(db_settings: Settings, app_paths: AppPaths) -> AsyncIterator[FastAPI]:
    application = create_app(db_settings, paths=app_paths)
    async with application.router.lifespan_context(application):
        yield application


async def new_scope(
    client: httpx.AsyncClient,
    admin: ApiUser,
    name: str = "Lab network",
    *,
    mode: str = "authorized_discovery",
    rules: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    body = {
        "name": name,
        "mode": mode,
        "authorized_by": "Owner of the test lab (test letter)",
        "valid_until": isoformat(utcnow() + timedelta(days=7)),
        "authorization_confirmed": True,
        "rules": rules or [{"kind": "cidr", "value": "10.77.0.0/24", "ports": [22, 80]}],
    }
    response = await call(client, admin, "POST", "/scopes", body)
    assert response.status_code == 201, response.text
    return dict(response.json()["scope"])


async def upload(
    client: httpx.AsyncClient, user: ApiUser, scope_id: str, content: bytes, **params: Any
) -> httpx.Response:
    return await client.post(
        f"/api/v1/topology/networks/{scope_id}/imports",
        headers={**user.headers, "Content-Type": "application/octet-stream"},
        content=content,
        params=params or None,
    )


async def entities_named(app: FastAPI, display: str) -> list[Entity]:
    async with app.state.ctx.db.session() as session:
        rows = await session.execute(select(Entity).where(Entity.display_name == display))
        return list(rows.scalars())


def nmap_calls(settings: Settings) -> list[str]:
    calls = Path(str(settings.discovery.nmap_path)).parent / "calls"
    return calls.read_text().splitlines() if calls.exists() else []


# --------------------------------------------------------------------------- scope gating
async def test_discovery_runs_only_in_scope_on_permitted_ports_after_approval(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser, db_settings: Settings
) -> None:
    scope = await new_scope(client, admin)
    analyst = await user_as(client, admin, "netanalyst", "analyst")

    def body(target: str, **extra: Any) -> dict[str, Any]:
        return {
            "input": target,
            "mode": "active",
            "scope_id": scope["id"],
            "providers": ["nmap"],
            **extra,
        }

    # The default port list goes beyond what the scope permits: blocked.
    plan = (await call(client, analyst, "POST", "/collection/plan", body("10.77.0.3"))).json()
    ports_step = next(s for s in plan["steps"] if s["capability_id"] == "nmap.ports")
    assert ports_step["status"] == "blocked", ports_step
    assert ports_step["scope_decision"]["code"] == "port_not_permitted"
    hosts_step = next(s for s in plan["steps"] if s["capability_id"] == "nmap.hosts")
    assert hosts_step["scope_decision"]["code"] == "port_not_permitted"

    # Narrowed to the permitted ports, it needs approval.
    narrowed = body("10.77.0.3", provider_options={"ports": [22, 80]})
    plan = (await call(client, analyst, "POST", "/collection/plan", narrowed)).json()
    ports_step = next(s for s in plan["steps"] if s["capability_id"] == "nmap.ports")
    assert ports_step["status"] == "needs_approval", ports_step
    assert ports_step["ports"] == [22, 80]

    # Outside the scope: blocked whatever the ports.
    outside = body("10.78.0.3", provider_options={"ports": [22]})
    plan = (await call(client, analyst, "POST", "/collection/plan", outside)).json()
    active = [s for s in plan["steps"] if s["active"] and s["provider_id"] == "nmap"]
    assert active and all(s["status"] == "blocked" for s in active), active
    assert {(s["scope_decision"] or {}).get("code") for s in active} == {"target_not_in_scope"}, (
        active
    )

    submitted = await call(client, analyst, "POST", "/collection/requests", narrowed)
    assert submitted.status_code == 201, submitted.text
    await run_jobs(app)
    assert nmap_calls(db_settings) == []  # nothing runs before approval
    request = await call(client, admin, "GET", f"/collection/requests/{submitted.json()['id']}")
    job = next(j for j in request.json()["jobs"] if j["capability"] == "nmap.ports")
    assert job["status"] == "awaiting_approval"
    assert (
        await call(client, admin, "POST", f"/collection/jobs/{job['id']}/approve")
    ).status_code == 200
    await run_jobs(app)
    final = (await call(client, admin, "GET", f"/collection/jobs/{job['id']}")).json()
    assert final["job"]["status"] == "succeeded", final
    [argv] = nmap_calls(db_settings)
    assert " -p 22,80 " in f" {argv} " and argv.endswith("10.77.0.3")

    # The host is recorded in the scope's network, not as a bare private address.
    # (The typed indicator stays a bare, unplaced address: it names no network.)
    keys = {item.canonical_key for item in await entities_named(app, "10.77.0.3")}
    assert keys == {"10.77.0.3", f"10.77.0.3@scope:{scope['id']}"}


async def test_a_passive_scope_and_a_viewer_cannot_import(
    client: httpx.AsyncClient, admin: ApiUser
) -> None:
    passive = await new_scope(
        client, admin, "Passive", mode="passive", rules=[{"kind": "cidr", "value": "10.9.0.0/24"}]
    )
    refused = await upload(client, admin, passive["id"], fixture("lldpd_lab_h1.json"))
    assert refused.status_code == 409, refused.text
    scope = await new_scope(client, admin)
    viewer = await user_as(client, admin, "netviewer", "viewer")
    assert (
        await upload(client, viewer, scope["id"], fixture("lldpd_lab_h1.json"))
    ).status_code == 403
    garbage = await upload(client, admin, scope["id"], b"not a network file")
    assert garbage.status_code == 422


# --------------------------------------------------------------------------- imports and views
async def test_imports_build_the_inventory_and_topology(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    scope = await new_scope(client, admin)
    lldpd = await upload(
        client, admin, scope["id"], fixture("lldpd_lab_h1.json"), file_name="h1.json"
    )
    assert lldpd.status_code == 201, lldpd.text
    assert lldpd.json()["format"] == "lldpd_json" and lldpd.json()["warnings"] == []
    hosts = await upload(client, admin, scope["id"], fixture("nmap_lab_hosts.xml"))
    assert hosts.status_code == 201 and hosts.json()["hosts"] == 3
    unnamed = await upload(client, admin, scope["id"], fixture("cisco_cdp_documented.txt"))
    cdp = await upload(
        client,
        admin,
        scope["id"],
        fixture("cisco_cdp_documented.txt"),
        device_type="switch",
    )
    # The CDP text names its device in the prompt; it is marked as not checked live.
    assert unnamed.status_code == 201 and cdp.status_code == 201, cdp.text
    assert cdp.json()["warnings"] and "not checked" in cdp.json()["warnings"][0]

    networks = (await call(client, admin, "GET", "/topology/networks")).json()
    [network] = networks["items"]
    assert network["scope_id"] == scope["id"] and network["name"] == "Lab network"
    assert set(networks["formats"]) == {"lldpd_json", "nmap_xml", "cisco_cdp", "cisco_lldp"}

    inventory = (
        await call(client, admin, "GET", f"/topology/networks/{scope['id']}/inventory")
    ).json()
    devices = {item["label"]: item for item in inventory["devices"]}
    assert {"lab-h1", "lab-r1", "core-sw1", "edge-r1"} <= set(devices)
    assert devices["lab-r1"]["type"] == "router"
    assert "10.77.0.2" in devices["lab-r1"]["addresses"]
    assert [item["label"] for item in inventory["hosts"]] == ["10.77.0.1", "10.77.0.2", "10.77.0.3"]
    r1_host = next(item for item in inventory["hosts"] if item["label"] == "10.77.0.2")
    assert r1_host["mac"] == "02:77:00:00:00:02" and r1_host["public"] is False

    view = (await call(client, admin, "GET", f"/topology/networks/{scope['id']}")).json()
    graph = view["graph"]
    internal = f"internal:scope:{scope['id']}"
    labels = {node["id"]: node["label"] for node in graph["nodes"]}
    assert {zone["id"] for zone in view["zones"]} == {internal}
    assert view["zones"][0]["label"] == "Internal network: Lab network"
    assert set(view["node_zones"].values()) == {internal}
    types = {(labels[e["source"]], e["type"], labels[e["target"]]) for e in graph["edges"]}
    assert ("lab-h1", "lldp_neighbor", "lab-r1") in types
    assert ("lab-r1", "has_address", "10.77.0.2") in types
    assert all(edge["basis"] == "evidence" for edge in graph["edges"])
    assert all(edge["status"] in ("observed", "supported", "verified") for edge in graph["edges"])


async def test_an_assertion_without_evidence_is_not_drawn(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    scope = await new_scope(client, admin)
    case = await new_case(client, admin, title="Lab topology")
    attached = await call(
        client, admin, "POST", f"/investigations/{case['id']}/scopes", {"scope_id": scope["id"]}
    )
    assert attached.status_code in (200, 201), attached.text
    other = await new_case(client, admin, title="Not attached")
    refused = await upload(
        client, admin, scope["id"], fixture("lldpd_lab_h1.json"), investigation_id=other["id"]
    )
    assert refused.status_code == 422, refused.text
    imported = await upload(
        client, admin, scope["id"], fixture("lldpd_lab_h1.json"), investigation_id=case["id"]
    )
    assert imported.status_code == 201, imported.text

    before = (await call(client, admin, "GET", f"/topology/investigations/{case['id']}")).json()
    nodes = {node["label"]: node["id"] for node in before["graph"]["nodes"]}
    assert {"lab-h1", "lab-r1", "10.77.0.2"} <= set(nodes)
    asserted = await call(
        client,
        admin,
        "POST",
        f"/graph/investigations/{case['id']}/relationships",
        {
            "source_entity_id": nodes["lab-h1"],
            "target_entity_id": nodes["10.77.0.2"],
            "type": "associated_with",
            "note": "An analyst's hunch, with no evidence.",
        },
    )
    assert asserted.status_code == 201, asserted.text
    after = (await call(client, admin, "GET", f"/topology/investigations/{case['id']}")).json()
    assert {e["id"] for e in after["graph"]["edges"]} == {e["id"] for e in before["graph"]["edges"]}
    # The relationship graph itself still shows the assertion, as a candidate.
    full = (await call(client, admin, "GET", f"/graph/investigations/{case['id']}")).json()
    assert any(e["type"] == "associated_with" for e in full["edges"])


# --------------------------------------------------------------------------- public vs private
async def test_private_addresses_stay_in_their_network_and_never_merge_with_public_ones(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    first = await new_scope(client, admin, "Site A")
    second = await new_scope(client, admin, "Site B")
    for scope in (first, second):
        assert (
            await upload(client, admin, scope["id"], fixture("nmap_lab_hosts.xml"))
        ).status_code == 201
    same = await entities_named(app, "10.77.0.2")
    assert sorted(item.canonical_key for item in same) == sorted(
        f"10.77.0.2@scope:{scope['id']}" for scope in (first, second)
    )

    # A synthetic scan file that also lists a public address (the scope covers it):
    # the public host is the one public entity, with no network context.
    public_scope = await new_scope(
        client,
        admin,
        "Site C",
        rules=[{"kind": "cidr", "value": "10.77.0.0/24"}, {"kind": "ip", "value": "8.8.8.8"}],
    )
    synthetic = fixture("nmap_lab_hosts.xml").replace(b'"10.77.0.1"', b'"8.8.8.8"')
    imported = await upload(client, admin, public_scope["id"], synthetic)
    assert imported.status_code == 201, imported.text
    [public] = await entities_named(app, "8.8.8.8")
    assert public.canonical_key == "8.8.8.8"
    # A host the scope does not cover is left out, with a warning.
    narrow = await new_scope(client, admin, "Site D", rules=[{"kind": "ip", "value": "10.77.0.2"}])
    partial = (await upload(client, admin, narrow["id"], fixture("nmap_lab_hosts.xml"))).json()
    assert partial["hosts"] == 1 and "outside the scope" in partial["warnings"][0]

    case = await new_case(client, admin, title="Merge attempt")
    proposed = await call(
        client,
        admin,
        "POST",
        f"/graph/investigations/{case['id']}/candidates",
        {
            "entity_a_id": str(public.id),
            "entity_b_id": str(same[0].id),
            "rationale": "Trying to merge a public and a private address.",
        },
    )
    assert proposed.status_code == 422, proposed.text
    view = (await call(client, admin, "GET", f"/topology/networks/{public_scope['id']}")).json()
    zones = {zone["id"] for zone in view["zones"]}
    assert zones == {"internet", f"internal:scope:{public_scope['id']}"}
    public_node = next(n for n in view["graph"]["nodes"] if n["label"] == "8.8.8.8")
    assert view["node_zones"][public_node["id"]] == "internet"
