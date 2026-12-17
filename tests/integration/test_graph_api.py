"""Phase 7 end to end: the relationship graph of an investigation.

Collection runs through the whole pipeline on the recorded provider answers
(tests/fixtures/providers), so the graph is built from real evidence: DNS and
RDAP for a domain, RDAP for an address, libphonenumber for a phone number.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import AsyncIterator
from typing import Any
from xml.etree import ElementTree as ET

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select

from omniosint.api.app import create_app
from omniosint.core.config import Settings
from omniosint.core.paths import AppPaths
from omniosint.core.timeutil import utcnow
from omniosint.database.models import Entity, Relationship, RelationshipEvidence
from omniosint.evidence.service import Provenance, record_observation
from omniosint.indicators.types import EntityType
from omniosint.providers.base import Observation
from tests.helpers import ApiUser, make_settings
from tests.integration.test_intelligence_api import CASSETTES, DOH, call, collect
from tests.integration.test_investigations_api import new_case, user_as
from tests.replay import replay_client

pytestmark = pytest.mark.integration

PHONE = "+447400123456"  # a UK mobile range allocated to Three (libphonenumber data)


@pytest.fixture
def db_settings(app_paths: AppPaths, clean_database: str) -> Settings:
    return make_settings(
        app_paths,
        clean_database,
        collection={"offline_mode": False},
        dns={"doh_url": DOH},
        server={"serve_frontend": False},
    )


@pytest.fixture
async def app(db_settings: Settings, app_paths: AppPaths) -> AsyncIterator[FastAPI]:
    application = create_app(db_settings, paths=app_paths)
    async with application.router.lifespan_context(application):
        client, _transport = replay_client(*CASSETTES)
        application.state.ctx.intel.manager._http = client
        yield application


async def add_indicator(
    client: httpx.AsyncClient, user: ApiUser, case: str, value: str, kind: str | None = None
) -> dict[str, Any]:
    body: dict[str, Any] = {"input": value}
    if kind:
        body["type"] = kind
    response = await call(client, user, "POST", f"/investigations/{case}/indicators", body)
    assert response.status_code == 201, response.text
    return dict(response.json())


async def investigation(app: FastAPI, client: httpx.AsyncClient, user: ApiUser) -> str:
    """A case with a domain, an email address, an IP address and a phone number,
    collected from the recorded services."""
    case = (await new_case(client, user, title="Graph"))["id"]
    await add_indicator(client, user, case, "example.com")
    await add_indicator(client, user, case, "contact@example.com")
    await add_indicator(client, user, case, "8.8.8.8")
    await add_indicator(client, user, case, PHONE)
    await collect(app, client, user, "example.com", ["dns", "rdap"], case=case)
    await collect(app, client, user, "8.8.8.8", ["rdap"], case=case)
    await collect(app, client, user, PHONE, ["libphonenumber"], type="phone", case=case)
    return case


async def graph_of(client: httpx.AsyncClient, user: ApiUser, case: str, **params: Any) -> Any:
    response = await call(client, user, "GET", f"/graph/investigations/{case}", **params)
    assert response.status_code == 200, response.text
    return response.json()


def edges_by(graph: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    return [edge for edge in graph["edges"] if edge["type"] == kind]


def node(graph: dict[str, Any], label: str) -> dict[str, Any]:
    return next(item for item in graph["nodes"] if item["label"].lower() == label.lower())


def typed(graph: dict[str, Any], kind: str) -> dict[str, Any]:
    return next(item for item in graph["nodes"] if item["type"] == kind)


async def test_email_phone_ip_domain_and_organisations_share_one_graph(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    case = await investigation(app, client, admin)
    graph = await graph_of(client, admin, case)
    types = {item["type"] for item in graph["nodes"]}
    assert {"email", "phone", "ip_address", "domain", "organization"} <= types
    # Every relationship has provenance: evidence (with its sources), an
    # analyst, or the identifiers themselves.
    assert graph["edges"]
    for edge in graph["edges"]:
        if edge["basis"] == "evidence":
            assert edge["evidence_count"] >= 1 and edge["evidence_ids"], edge
            assert edge["sources"], edge
        elif edge["basis"] == "identifier":
            assert edge["status"] == "derived" and edge["reason"], edge
        assert edge["reason"]
    # The email address joins its domain by its identifier alone.
    address_at = edges_by(graph, "address_at")
    assert address_at and address_at[0]["status"] == "derived"
    assert address_at[0]["source"] == node(graph, "contact@example.com")["id"]
    assert address_at[0]["target"] == node(graph, "example.com")["id"]
    # The phone number's range carrier is an inference: a candidate, not confirmed.
    carrier = edges_by(graph, "number_range_holder")
    assert len(carrier) == 1
    assert carrier[0]["status"] == "candidate" and not carrier[0]["confirmed"]
    assert carrier[0]["inferred"] and node(graph, "Three")["type"] == "organization"
    # Observations from the recorded services: the domain resolves to addresses,
    # the address is held by an organisation.
    resolves = edges_by(graph, "resolves_to")
    assert resolves and all(edge["status"] == "observed" for edge in resolves)
    holder = edges_by(graph, "network_holder")
    assert holder and holder[0]["source"] == node(graph, "8.8.8.8")["id"]
    assert graph["stats"]["nodes"] == len(graph["nodes"])
    assert not graph["truncated"]


async def test_a_relationship_is_verified_only_on_verified_evidence(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    case = await investigation(app, client, admin)
    graph = await graph_of(client, admin, case)
    edge = edges_by(graph, "network_holder")[0]
    detail = await call(
        client, admin, "GET", f"/graph/investigations/{case}/relationships/{edge['id']}"
    )
    assert detail.status_code == 200, detail.text
    body = detail.json()
    assert body["edge"]["status"] == "observed"
    assert body["source"]["label"] == "8.8.8.8" and body["evidence"]
    computed = {item["dimension"]: item for item in body["confidence"]["computed"]}
    assert set(computed) == {
        "source_reliability",
        "relationship",
        "factual_verification",
        "freshness",
    }
    assert computed["source_reliability"]["value"] == "unknown"
    evidence_id = body["evidence"][0]["id"]
    reviews = f"/graph/investigations/{case}/relationships/{edge['id']}/reviews"

    refused = await call(
        client,
        admin,
        "POST",
        reviews,
        {"decision": "verified", "rationale": "RDAP says so", "evidence_ids": [evidence_id]},
    )
    assert refused.status_code == 422
    assert "reviewed as verified" in refused.json()["error"]["message"]

    reviewed = await call(
        client,
        admin,
        "POST",
        f"/investigations/{case}/evidence/{evidence_id}/reviews",
        {"status": "verified", "rationale": "Checked against the RIR record."},
    )
    assert reviewed.status_code == 201, reviewed.text
    verified = await call(
        client,
        admin,
        "POST",
        reviews,
        {"decision": "verified", "rationale": "RDAP record checked", "evidence_ids": [evidence_id]},
    )
    assert verified.status_code == 201, verified.text
    after = await graph_of(client, admin, case)
    edge = next(item for item in after["edges"] if item["id"] == edge["id"])
    assert edge["status"] == "verified" and edge["confirmed"]
    cleared = await call(
        client, admin, "POST", reviews, {"decision": "cleared", "rationale": "Re-open it"}
    )
    assert cleared.status_code == 201
    again = await graph_of(client, admin, case)
    edge = next(item for item in again["edges"] if item["id"] == edge["id"])
    assert edge["status"] == "observed" and not edge["confirmed"]
    detail = (
        await call(client, admin, "GET", f"/graph/investigations/{case}/relationships/{edge['id']}")
    ).json()
    assert [item["decision"] for item in detail["reviews"]] == ["cleared", "verified"]

    # Rejected edges leave the graph unless asked for.
    await call(client, admin, "POST", reviews, {"decision": "rejected", "rationale": "Stale"})
    hidden = await graph_of(client, admin, case)
    assert all(item["id"] != edge["id"] for item in hidden["edges"])
    shown = await graph_of(client, admin, case, include_rejected="true")
    assert any(item["id"] == edge["id"] and item["status"] == "rejected" for item in shown["edges"])

    # The dashboard counts what is marked for review and findings on verified evidence.
    await call(client, admin, "POST", reviews, {"decision": "needs_review", "rationale": "Check"})
    finding = await call(
        client,
        admin,
        "POST",
        f"/investigations/{case}/findings",
        {"title": "Google network", "summary": "Per RDAP.", "evidence_ids": [evidence_id]},
    )
    assert finding.status_code == 201, finding.text
    dashboard = (await call(client, admin, "GET", "/dashboard")).json()
    metrics = {item["key"]: item["value"] for item in dashboard["metrics"]}
    assert metrics["reviews_pending"] == 1
    assert metrics["findings_verified"] == 1


async def test_an_assertion_is_a_candidate_visible_only_in_its_case(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    case = await investigation(app, client, admin)
    graph = await graph_of(client, admin, case)
    phone, google = typed(graph, "phone"), node(graph, "Google LLC")
    asserted = await call(
        client,
        admin,
        "POST",
        f"/graph/investigations/{case}/relationships",
        {
            "source_entity_id": phone["id"],
            "target_entity_id": google["id"],
            "type": "contact_for",
            "note": "Listed on a supplier page",
        },
    )
    assert asserted.status_code == 201, asserted.text
    assert asserted.json()["status"] == "candidate"
    again = await call(
        client,
        admin,
        "POST",
        f"/graph/investigations/{case}/relationships",
        {
            "source_entity_id": phone["id"],
            "target_entity_id": google["id"],
            "type": "contact_for",
            "note": "Twice",
        },
    )
    assert again.status_code == 409
    unknown = await call(
        client,
        admin,
        "POST",
        f"/graph/investigations/{case}/relationships",
        {
            "source_entity_id": phone["id"],
            "target_entity_id": google["id"],
            "type": "address_at",
            "note": "Structural types are not asserted",
        },
    )
    assert unknown.status_code == 422
    graph = await graph_of(client, admin, case)
    edge = edges_by(graph, "contact_for")[0]
    assert edge["basis"] == "analyst" and edge["status"] == "candidate"
    assert edge["evidence_count"] == 0 and not edge["confirmed"]

    # Another analyst, not a member, sees neither the case nor its evidence.
    outsider = await user_as(client, admin, "outsider", "analyst")
    assert (await call(client, outsider, "GET", f"/graph/investigations/{case}")).status_code == 404
    neighbourhood = await call(client, outsider, "GET", f"/graph/entities/{phone['id']}")
    assert neighbourhood.status_code == 404
    detail = await call(
        client, outsider, "GET", f"/graph/investigations/{case}/relationships/{edge['id']}"
    )
    assert detail.status_code == 404


async def test_neighbourhood_paths_filters_and_scope(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    case = await investigation(app, client, admin)
    graph = await graph_of(client, admin, case)
    domain, address = node(graph, "example.com"), node(graph, "8.8.8.8")
    registrar = edges_by(graph, "registrar")[0]
    resolved = edges_by(graph, "resolves_to")[0]

    around = await call(client, admin, "GET", f"/graph/entities/{domain['id']}", depth=1)
    assert around.status_code == 200
    assert {item["type"] for item in around.json()["edges"]} >= {"resolves_to", "registrar"}

    found = await call(
        client,
        admin,
        "GET",
        "/graph/paths",
        **{"from": resolved["target"], "to": registrar["target"], "max_depth": 3},
    )
    assert found.status_code == 200, found.text
    body = found.json()
    assert body["paths"] and len(body["paths"][0]) == 5  # address, edge, domain, edge, org
    assert body["paths"][0][0] == resolved["target"] and body["paths"][0][2] == domain["id"]
    nowhere = await call(
        client, admin, "GET", "/graph/paths", **{"from": address["id"], "to": domain["id"]}
    )
    assert nowhere.status_code == 200 and nowhere.json()["paths"] == []

    only_dns = await graph_of(
        client, admin, case, relation_types="resolves_to", include_derived="false"
    )
    assert {item["type"] for item in only_dns["edges"]} == {"resolves_to"}
    no_orgs = await graph_of(client, admin, case, entity_types="domain")
    assert "organization" not in {item["type"] for item in no_orgs["nodes"] if not item["seed"]}
    seeds_only = await graph_of(client, admin, case, depth=0)
    assert all(item["seed"] for item in seeds_only["nodes"])
    candidates_only = await graph_of(client, admin, case, statuses="candidate")
    assert {item["status"] for item in candidates_only["edges"]} == {"candidate"}


async def test_exports_keep_status_and_provenance(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    case = await investigation(app, client, admin)
    path = f"/graph/investigations/{case}/export"
    as_json = await call(client, admin, "GET", path, format="json")
    assert as_json.status_code == 200
    assert as_json.headers["content-type"].startswith("application/json")
    document = json.loads(as_json.text)
    assert document["format"] == "omniosint.graph/1" and document["nodes"]
    statuses = {edge["status"] for edge in document["edges"]}
    assert {"derived", "candidate", "observed"} <= statuses

    graphml = await call(client, admin, "GET", path, format="graphml")
    assert graphml.headers["content-type"].startswith("application/graphml+xml")
    root = ET.fromstring(graphml.text)  # noqa: S314 - our own export
    ns = "{http://graphml.graphdrawing.org/xmlns}"
    assert len(root.findall(f"{ns}graph/{ns}node")) == len(document["nodes"])
    assert len(root.findall(f"{ns}graph/{ns}edge")) == len(document["edges"])

    nodes = await call(client, admin, "GET", path, format="nodes.csv")
    rows = list(csv.DictReader(io.StringIO(nodes.text)))
    assert len(rows) == len(document["nodes"]) and "simulated" in rows[0]
    edges = await call(client, admin, "GET", path, format="edges.csv")
    rows = list(csv.DictReader(io.StringIO(edges.text)))
    assert {row["status"] for row in rows} == statuses
    assert all(row["evidence_ids"] for row in rows if row["basis"] == "evidence")
    assert 'filename="' in edges.headers["content-disposition"]

    audit = await call(client, admin, "GET", "/admin/audit-events", action="graph.exported")
    assert audit.status_code == 200
    assert len(audit.json()["items"]) == 4


async def test_snapshots_keep_the_graph_and_layout(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    case = await investigation(app, client, admin)
    graph = await graph_of(client, admin, case)
    first = graph["nodes"][0]["id"]
    saved = await call(
        client,
        admin,
        "POST",
        f"/graph/investigations/{case}/snapshots",
        {"label": "Before review", "positions": {first: {"x": 10, "y": 20}, "nope": {"x": 1}}},
    )
    assert saved.status_code == 201, saved.text
    assert saved.json()["stats"]["nodes"] == len(graph["nodes"])
    listed = await call(client, admin, "GET", f"/graph/investigations/{case}/snapshots")
    assert [item["label"] for item in listed.json()["items"]] == ["Before review"]
    detail = await call(client, admin, "GET", f"/graph/snapshots/{saved.json()['id']}")
    content = detail.json()["content"]
    assert content["positions"] == {first: {"x": 10.0, "y": 20.0}}
    assert len(content["graph"]["nodes"]) == len(graph["nodes"])
    outsider = await user_as(client, admin, "outsider", "analyst")
    hidden = await call(client, outsider, "GET", f"/graph/snapshots/{saved.json()['id']}")
    assert hidden.status_code == 404


async def _observe(app: FastAPI, entity_type: EntityType, value: str) -> str:
    async with app.state.ctx.db.session() as session:
        evidence = await record_observation(
            session,
            Observation(
                kind="analyst.observation",
                entity_type=entity_type,
                entity_value=value,
                attributes={"seen_on": "a public page"},
            ),
            Provenance(
                source_id="omniosint.input",
                provider_id="omniosint.input",
                adapter_version="1",
                capability="analyst.input",
                job_id=None,
                result_id=None,
                raw_sha256=None,
                collected_at=utcnow(),
                simulated=False,
            ),
        )
        await session.commit()
        return str(evidence.id)


async def test_entity_resolution_merges_only_on_review(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    case = (await new_case(client, admin, title="Resolution"))["id"]
    attached = []
    for kind, value in (
        (EntityType.DOMAIN, "www.example.org"),
        (EntityType.SUBDOMAIN, "www.example.org"),
        (EntityType.ORGANIZATION, "Example Org"),
        (EntityType.ORGANIZATION, "Example Organisation"),
    ):
        evidence_id = await _observe(app, kind, value)
        response = await call(
            client, admin, "POST", f"/investigations/{case}/evidence", {"evidence_id": evidence_id}
        )
        assert response.status_code == 201, response.text
        attached.append(evidence_id)

    listed = await call(client, admin, "GET", f"/graph/investigations/{case}/candidates")
    assert listed.status_code == 200
    body = listed.json()
    assert body["can_resolve"]
    assert [item["rule"] for item in body["items"]] == ["same_name_domain_and_subdomain"]
    pair = body["items"][0]
    dashboard = (await call(client, admin, "GET", "/dashboard")).json()
    assert {item["key"]: item["value"] for item in dashboard["metrics"]}["merges_pending"] == 1
    survivor = next(side for side in (pair["a"], pair["b"]) if side["type"] == "domain")
    merged = await call(
        client,
        admin,
        "POST",
        f"/graph/investigations/{case}/candidates/{pair['id']}/decision",
        {"decision": "merge", "rationale": "Same host name", "survivor_id": survivor["id"]},
    )
    assert merged.status_code == 200, merged.text
    assert merged.json()["status"] == "merged"
    graph = await graph_of(client, admin, case)
    hosts = [item for item in graph["nodes"] if item["label"] == "www.example.org"]
    assert len(hosts) == 1 and hosts[0]["id"] == survivor["id"]
    assert [alias["type"] for alias in hosts[0]["aliases"]] == ["subdomain"]

    other = next(side for side in (pair["a"], pair["b"]) if side["id"] != survivor["id"])
    undone = await call(
        client,
        admin,
        "POST",
        f"/graph/investigations/{case}/entities/{other['id']}/unmerge",
        {"rationale": "Keep them apart"},
    )
    assert undone.status_code == 200 and undone.json()["merged_into_id"] is None
    graph = await graph_of(client, admin, case)
    assert len([item for item in graph["nodes"] if item["label"] == "www.example.org"]) == 2

    # Two organisations are never merged on their names alone.
    organisations = [item for item in graph["nodes"] if item["type"] == "organization"]
    proposed = await call(
        client,
        admin,
        "POST",
        f"/graph/investigations/{case}/candidates",
        {
            "entity_a_id": organisations[0]["id"],
            "entity_b_id": organisations[1]["id"],
            "rationale": "Similar names",
        },
    )
    assert proposed.status_code == 201, proposed.text
    candidate = proposed.json()
    assert candidate["rule"] == "analyst_proposed" and candidate["status"] == "pending"
    decide = f"/graph/investigations/{case}/candidates/{candidate['id']}/decision"
    refused = await call(
        client,
        admin,
        "POST",
        decide,
        {
            "decision": "merge",
            "rationale": "Names look alike",
            "survivor_id": organisations[0]["id"],
            "evidence_ids": attached[2:],
        },
    )
    assert refused.status_code == 422
    assert "never merged on a name" in refused.json()["error"]["message"]
    rejected = await call(
        client, admin, "POST", decide, {"decision": "reject", "rationale": "Different firms"}
    )
    assert rejected.status_code == 200 and rejected.json()["status"] == "rejected"

    viewer = await user_as(client, admin, "watcher", "viewer")
    denied = await call(
        client,
        viewer,
        "POST",
        f"/graph/investigations/{case}/candidates",
        {
            "entity_a_id": organisations[0]["id"],
            "entity_b_id": organisations[1]["id"],
            "rationale": "x" * 5,
        },
    )
    assert denied.status_code == 403

    events = await call(client, admin, "GET", "/admin/audit-events", action="entity.merged")
    assert len(events.json()["items"]) == 1


async def test_relationships_are_recorded_with_their_evidence(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    await collect(app, client, admin, "example.com", ["dns"])
    await collect(app, client, admin, "example.com", ["dns"])  # a second report
    async with app.state.ctx.db.session() as session:
        domain = (
            await session.execute(
                select(Entity).where(Entity.type == "domain", Entity.canonical_key == "example.com")
            )
        ).scalar_one()
        rows = list(
            (
                await session.execute(
                    select(Relationship).where(Relationship.source_entity_id == domain.id)
                )
            ).scalars()
        )
        assert rows and all(row.origin == "evidence" for row in rows)
        assert len({(row.target_entity_id, row.type) for row in rows}) == len(rows)
        links = (
            await session.execute(
                select(func.count())
                .select_from(RelationshipEvidence)
                .where(RelationshipEvidence.relationship_id == rows[0].id)
            )
        ).scalar_one()
        assert links >= 1


async def test_source_reliability_is_assessed_with_a_reason(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    response = await call(
        client,
        admin,
        "PUT",
        "/sources/rdap/reliability",
        {"reliability": "high", "rationale": "Registry operators' own records"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["reliability"] == "high"
    analyst = await user_as(client, admin, "analyst1", "analyst")
    denied = await call(
        client,
        analyst,
        "PUT",
        "/sources/rdap/reliability",
        {"reliability": "low", "rationale": "No"},
    )
    assert denied.status_code == 403
    case = await investigation(app, client, admin)
    graph = await graph_of(client, admin, case)
    edge = edges_by(graph, "network_holder")[0]
    detail = (
        await call(client, admin, "GET", f"/graph/investigations/{case}/relationships/{edge['id']}")
    ).json()
    computed = {item["dimension"]: item for item in detail["confidence"]["computed"]}
    assert computed["source_reliability"]["value"] == "high"
    assessed = await call(
        client,
        admin,
        "POST",
        f"/graph/investigations/{case}/relationships/{edge['id']}/confidence",
        {"dimension": "freshness", "value": "low", "rationale": "The record is a year old"},
    )
    assert assessed.status_code == 204
    detail = (
        await call(client, admin, "GET", f"/graph/investigations/{case}/relationships/{edge['id']}")
    ).json()
    assert [item["dimension"] for item in detail["confidence"]["analyst"]] == ["freshness"]
    assert detail["confidence"]["analyst"][0]["method"] == "analyst"


def test_the_graph_from_the_command_line(tmp_path: Any, clean_database: str) -> None:
    from tests.integration.test_cli import cli_env, run_cli
    from tests.integration.test_collection_cli import as_json
    from tests.integration.test_phase6_api import SBOM

    env = cli_env(tmp_path, clean_database)
    created = run_cli("cases", "create", "--title", "Supply chain", "--json", env=env)
    assert created.returncode == 0, created.stdout + created.stderr
    case = as_json(created)["investigation"]["case_ref"]
    bom = tmp_path / "bom.json"
    bom.write_text(json.dumps(SBOM), encoding="utf-8")
    imported = run_cli("sbom", "import", str(bom), "--case", case, "--json", env=env)
    assert imported.returncode == 0, imported.stdout + imported.stderr

    shown = run_cli("graph", "show", case, "--json", env=env)
    assert shown.returncode == 0, shown.stdout + shown.stderr
    body = as_json(shown)
    assert {edge["type"] for edge in body["edges"]} >= {"component", "depends_on"}
    assert {node["type"] for node in body["nodes"]} == {"document", "package"}
    text = run_cli("graph", "show", case, env=env)
    assert "depends on" in text.stdout and "Observed" in text.stdout

    target = tmp_path / "graph.graphml"
    exported = run_cli("graph", "export", case, "--format", "graphml", "-o", str(target), env=env)
    assert exported.returncode == 0, exported.stdout + exported.stderr
    assert "<graphml" in target.read_text(encoding="utf-8")
    refused = run_cli("graph", "export", case, "--format", "png", env=env)
    assert refused.returncode != 0

    found = run_cli(
        "graph", "path", "pkg:pypi/markupsafe@2.1.5", "pkg:npm/lodash@4.17.20", "--json", env=env
    )
    assert found.returncode == 0, found.stdout + found.stderr
    paths = as_json(found)["paths"]
    assert paths and len(paths[0]) >= 5
    unknown = run_cli("graph", "path", "nothing.invalid", "pkg:npm/lodash@4.17.20", env=env)
    assert unknown.returncode != 0
