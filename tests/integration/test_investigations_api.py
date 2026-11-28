"""Investigation management over the HTTP API (Phase 3 acceptance).

* Create and reopen cases.
* Attach evidence.
* Search investigations.
* Preserve collection history.
* Case permissions are enforced (members, roles, and what case data shows elsewhere).
"""

from __future__ import annotations

import hashlib
import re
from datetime import timedelta
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from omniosint.cases.service import purge_due_cases
from omniosint.collection.executor import Collector
from omniosint.core.config import Settings
from omniosint.core.paths import AppPaths
from omniosint.core.timeutil import isoformat, utcnow
from omniosint.evidence.service import Provenance, record_observation
from omniosint.indicators.types import EntityType
from omniosint.providers.base import Observation
from omniosint.workers.housekeeping import purge_raw_objects
from tests.helpers import (
    USER_PASSWORD,
    ApiUser,
    create_user,
    execute_sql,
    fetch_all,
    login_bearer,
    make_settings,
)

pytestmark = pytest.mark.integration


@pytest.fixture
def db_settings(app_paths: AppPaths, clean_database: str) -> Settings:
    return make_settings(
        app_paths,
        clean_database,
        collection={"enable_simulated_provider": True, "retry_base_seconds": 0.1},
    )


async def user_as(client: httpx.AsyncClient, admin: ApiUser, username: str, *roles: str) -> ApiUser:
    await create_user(client, admin, username=username, roles=list(roles))
    return await login_bearer(client, username, USER_PASSWORD)


async def run_jobs(app: FastAPI) -> int:
    context = app.state.ctx
    intel = context.intel
    return await Collector(context.db, context.settings, intel.manager, intel.store).drain()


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


async def new_case(client: httpx.AsyncClient, user: ApiUser, **body: Any) -> dict[str, Any]:
    response = await call(client, user, "POST", "/investigations", {"title": "Case", **body})
    assert response.status_code == 201, response.text
    return dict(response.json()["investigation"])


async def collect(
    client: httpx.AsyncClient, user: ApiUser, indicator: str, case_id: str | None = None
) -> dict[str, Any]:
    body: dict[str, Any] = {"input": indicator}
    if case_id:
        body["investigation_id"] = case_id
    response = await call(client, user, "POST", "/collection/requests", body)
    assert response.status_code == 201, response.text
    return dict(response.json())


async def real_evidence(app: FastAPI, value: str) -> str:
    """Evidence that is not simulated: an analyst's own recorded observation."""
    async with app.state.ctx.db.session() as session:
        evidence = await record_observation(
            session,
            Observation(
                kind="analyst.observation",
                entity_type=EntityType.DOMAIN,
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


# --------------------------------------------------------------------------- acceptance
async def test_cases_are_created_searched_and_reopened(
    client: httpx.AsyncClient, admin: ApiUser
) -> None:
    first = await new_case(
        client,
        admin,
        title="Phishing kit infrastructure",
        objective="Map the hosting of the kit.",
        tags=["Phishing", "infra"],
    )
    assert re.fullmatch(r"CASE-\d{4}-0001", first["case_ref"])
    assert first["status"] == "draft" and first["role"] == "owner"
    assert first["tags"] == ["phishing", "infra"]
    second = await new_case(client, admin, title="Unrelated", status="planned")

    added = await call(
        client, admin, "POST", f"/investigations/{first['id']}/indicators", {"input": "example.org"}
    )
    assert added.status_code == 201 and added.json()["label"] == "Domain"
    duplicate = await call(
        client, admin, "POST", f"/investigations/{first['id']}/indicators", {"input": "example.org"}
    )
    assert duplicate.status_code == 409

    async def search(**params: Any) -> list[str]:
        response = await call(client, admin, "GET", "/investigations", **params)
        assert response.status_code == 200, response.text
        return [item["case_ref"] for item in response.json()["items"]]

    assert await search(q="phish") == [first["case_ref"]]
    assert await search(q="example.org") == [first["case_ref"]], "indicator values match"
    assert await search(q=second["case_ref"].lower()) == [second["case_ref"]]
    assert await search(status="planned") == [second["case_ref"]]
    assert await search(tag="infra") == [first["case_ref"]]
    assert await search(created_from=isoformat(utcnow() + timedelta(days=1))) == []
    assert len(await search()) == 2

    by_ref = await call(client, admin, "GET", f"/investigations/{first['case_ref']}")
    assert by_ref.status_code == 200 and by_ref.json()["investigation"]["id"] == first["id"]

    case = f"/investigations/{first['id']}"
    assert (
        await call(client, admin, "POST", f"{case}/status", {"status": "paused"})
    ).status_code == 409
    for status in ("running", "completed"):
        changed = await call(client, admin, "POST", f"{case}/status", {"status": status})
        assert changed.status_code == 200 and changed.json()["investigation"]["status"] == status
    closed = await call(client, admin, "POST", f"{case}/notes", {"body": "late thought"})
    assert closed.status_code == 409, "a completed case is read-only"

    reopened = await call(client, admin, "POST", f"{case}/reopen", {"reason": "new lead"})
    assert reopened.status_code == 200
    assert reopened.json()["investigation"]["status"] == "running"
    archived = await call(client, admin, "POST", f"{case}/archive")
    assert archived.json()["investigation"]["archived_at"] is not None
    assert (await call(client, admin, "POST", f"{case}/archive")).status_code == 409
    reopened = await call(client, admin, "POST", f"{case}/reopen")
    assert reopened.json()["investigation"]["archived_at"] is None

    activity = (await call(client, admin, "GET", f"{case}/activity")).json()["items"]
    actions = [item["action"] for item in reversed(activity)]
    assert actions == [
        "case.created",
        "case.indicator_added",
        "case.status_changed",
        "case.status_changed",
        "case.reopened",
        "case.archived",
        "case.reopened",
    ]


async def test_collection_history_and_evidence_stay_with_the_case(
    client: httpx.AsyncClient, admin: ApiUser, app: FastAPI
) -> None:
    case = await new_case(client, admin, title="Domain case")
    path = f"/investigations/{case['id']}"
    submitted = await collect(client, admin, "example.org", case["id"])
    assert submitted["investigation_id"] == case["id"] and submitted["indicator_id"]
    detail = (await call(client, admin, "GET", path)).json()
    assert detail["investigation"]["status"] == "running", "collection starts the work"
    assert [row["value"] for row in detail["indicators"]] == ["example.org"]
    assert await run_jobs(app) == 1

    history = (await call(client, admin, "GET", f"{path}/requests")).json()["items"]
    assert len(history) == 1 and history[0]["jobs"][0]["status"] == "succeeded"
    assert history[0]["jobs"][0]["investigation_id"] == case["id"]

    results = (await call(client, admin, "GET", f"{path}/evidence")).json()
    assert results["total"] == 3
    assert {row["attached"] for row in results["items"]} == {"collected"}
    assert all(row["evidence"]["investigation_id"] == case["id"] for row in results["items"])
    assert "simulated" in results["facets"]["sources"]
    filtered = await call(client, admin, "GET", f"{path}/evidence", kind="simulated.attribute")
    assert filtered.json()["total"] == 1

    collected_id = results["items"][0]["evidence"]["id"]
    detach = await call(client, admin, "DELETE", f"{path}/evidence/{collected_id}")
    assert detach.status_code == 409, "collected evidence is part of the history"

    entities = (await call(client, admin, "GET", f"{path}/entities")).json()["items"]
    assert entities[0]["entity"]["canonical_key"] == "example.org"
    assert entities[0]["from_indicator"] is True

    kinds = {
        item["kind"]
        for item in (await call(client, admin, "GET", f"{path}/timeline")).json()["items"]
    }
    assert {"observation", "collection", "status"} <= kinds

    csv_export = await call(client, admin, "GET", f"{path}/evidence", format="csv")
    assert csv_export.headers["content-type"].startswith("text/csv")
    assert len(csv_export.text.strip().splitlines()) == 4

    exported = await call(client, admin, "GET", f"{path}/export")
    assert exported.status_code == 200
    assert exported.headers["x-content-sha256"] == hashlib.sha256(exported.content).hexdigest()
    document = exported.json()
    assert document["format"] == "omniosint-case-export"
    assert len(document["evidence"]) == 3 and "raw" not in document["evidence"][0]
    assert len(document["collection"]["requests"]) == 1
    with_raw = (await call(client, admin, "GET", f"{path}/export", include_raw="true")).json()
    assert with_raw["evidence"][0]["raw"]["simulated"] is True

    # The cache serves the same case again, never a different one or a request
    # made outside any case.
    plan_in_case = await call(
        client,
        admin,
        "POST",
        "/collection/plan",
        {"input": "example.org", "investigation_id": case["id"]},
    )
    plan_outside = await call(client, admin, "POST", "/collection/plan", {"input": "example.org"})

    def lookup_status(plan: httpx.Response) -> str:
        return next(
            s["status"] for s in plan.json()["steps"] if s["capability_id"] == "simulated.lookup"
        )

    assert lookup_status(plan_in_case) == "cached"
    assert lookup_status(plan_outside) == "ready"

    await call(client, admin, "POST", f"{path}/archive")
    refused = await call(
        client,
        admin,
        "POST",
        "/collection/requests",
        {"input": "example.org", "investigation_id": case["id"]},
    )
    assert refused.status_code == 409
    assert len((await call(client, admin, "GET", f"{path}/requests")).json()["items"]) == 1


async def test_evidence_is_attached_cited_noted_and_reviewed(
    client: httpx.AsyncClient, admin: ApiUser, app: FastAPI
) -> None:
    await collect(client, admin, "example.net")
    assert await run_jobs(app) == 1
    global_evidence = (await call(client, admin, "GET", "/evidence")).json()["items"]
    simulated_id = global_evidence[0]["id"]
    real_id = await real_evidence(app, "real.example.com")

    case = await new_case(client, admin, title="Attachments")
    path = f"/investigations/{case['id']}"
    for evidence_id in (simulated_id, real_id):
        attached = await call(
            client, admin, "POST", f"{path}/evidence", {"evidence_id": evidence_id}
        )
        assert attached.status_code == 201, attached.text
        assert attached.json()["attached"] == "attached"
    again = await call(client, admin, "POST", f"{path}/evidence", {"evidence_id": real_id})
    assert again.status_code == 409

    unsupported = await call(
        client,
        admin,
        "POST",
        f"{path}/findings",
        {"title": "T", "summary": "S", "status": "supported"},
    )
    assert unsupported.status_code == 422
    finding = await call(
        client,
        admin,
        "POST",
        f"{path}/findings",
        {
            "title": "Shared hosting",
            "summary": "Both names resolve to one host.",
            "severity": "medium",
            "status": "supported",
            "evidence_ids": [simulated_id],
        },
    )
    assert finding.status_code == 201, finding.text
    finding_id = finding.json()["id"]
    assert finding.json()["cites_simulated"] is True
    last = await call(
        client, admin, "DELETE", f"{path}/findings/{finding_id}/evidence/{simulated_id}"
    )
    assert last.status_code == 409
    detach = await call(client, admin, "DELETE", f"{path}/evidence/{simulated_id}")
    assert detach.status_code == 409, "a finding cites it"
    cited = await call(
        client, admin, "POST", f"{path}/findings/{finding_id}/evidence", {"evidence_id": real_id}
    )
    assert cited.json()["cites_simulated"] is True and len(cited.json()["evidence_ids"]) == 2
    removed = await call(
        client, admin, "DELETE", f"{path}/findings/{finding_id}/evidence/{simulated_id}"
    )
    assert removed.json()["cites_simulated"] is False
    assert (
        await call(client, admin, "DELETE", f"{path}/evidence/{simulated_id}")
    ).status_code == 204

    note = await call(client, admin, "POST", f"{path}/notes", {"body": "Check the registrar."})
    assert note.status_code == 201 and note.json()["target_type"] == "investigation"
    on_evidence = await call(
        client,
        admin,
        "POST",
        f"{path}/notes",
        {"body": "Seen twice.", "target_type": "evidence", "target_id": real_id},
    )
    assert on_evidence.status_code == 201
    not_attached = await call(
        client,
        admin,
        "POST",
        f"{path}/notes",
        {"body": "x", "target_type": "evidence", "target_id": simulated_id},
    )
    assert not_attached.status_code == 422

    simulated_review = await call(
        client,
        admin,
        "POST",
        f"/evidence/{simulated_id}/reviews",
        {"status": "verified", "rationale": "looks right"},
    )
    assert simulated_review.status_code == 409
    review = await call(
        client,
        admin,
        "POST",
        f"{path}/evidence/{real_id}/reviews",
        {"status": "corroborated", "rationale": "Matches the registrar record."},
    )
    assert review.status_code == 201 and review.json()["investigation_id"] == case["id"]

    detail = (await call(client, admin, "GET", f"{path}/evidence/{real_id}")).json()
    assert detail["verification"]["status"] == "corroborated"
    assert [item["id"] for item in detail["findings"]] == [finding_id]
    assert [item["body"] for item in detail["notes"]] == ["Seen twice."]
    global_detail = (await call(client, admin, "GET", f"/evidence/{real_id}")).json()
    assert global_detail["verification"]["status"] == "corroborated"
    assert [item["case_ref"] for item in global_detail["cases"]] == [case["case_ref"]]
    verified = await call(client, admin, "GET", f"{path}/evidence", verification="corroborated")
    assert [row["evidence"]["id"] for row in verified.json()["items"]] == [real_id]

    assert (await call(client, admin, "DELETE", f"{path}/findings/{finding_id}")).status_code == 204
    assert (await call(client, admin, "GET", f"{path}/findings")).json()["items"] == []


async def test_case_permissions_are_enforced(
    client: httpx.AsyncClient, admin: ApiUser, app: FastAPI
) -> None:
    analyst = await user_as(client, admin, "casey", "analyst")
    other = await user_as(client, admin, "robin", "analyst")
    viewer = await user_as(client, admin, "vic", "viewer")
    auditor = await user_as(client, admin, "aud", "auditor")
    case = await new_case(client, analyst, title="Confidential")
    path = f"/investigations/{case['id']}"
    request = await collect(client, analyst, "example.org", case["id"])
    assert await run_jobs(app) == 1
    evidence_id = (await call(client, analyst, "GET", f"{path}/evidence")).json()["items"][0][
        "evidence"
    ]["id"]

    # Outsiders are told the case does not exist, and nothing of it shows elsewhere.
    for outsider in (other, viewer):
        assert (await call(client, outsider, "GET", path)).status_code == 404
        assert (await call(client, outsider, "GET", "/investigations")).json()["items"] == []
    assert (
        await call(client, other, "GET", f"/collection/requests/{request['id']}")
    ).status_code == 404
    assert (await call(client, other, "GET", "/collection/requests")).json()["items"] == []
    assert (await call(client, other, "GET", "/evidence")).json()["items"] == []
    assert (await call(client, other, "GET", f"/evidence/{evidence_id}")).status_code == 404
    entities = (await call(client, other, "GET", "/entities", search="example")).json()["items"]
    assert entities == []
    job_id = (await call(client, analyst, "GET", f"{path}/requests")).json()["items"][0]["jobs"][0][
        "id"
    ]
    assert (
        await call(client, other, "POST", f"/collection/jobs/{job_id}/retry")
    ).status_code == 404

    # Oversight: auditors read every case, administrators manage every case.
    as_auditor = await call(client, auditor, "GET", path)
    assert as_auditor.status_code == 200 and as_auditor.json()["investigation"]["role"] == "viewer"
    assert (await call(client, auditor, "POST", f"{path}/notes", {"body": "x"})).status_code == 403
    assert (
        await call(client, auditor, "POST", "/investigations", {"title": "x"})
    ).status_code == 403
    assert (await call(client, admin, "GET", path)).json()["investigation"]["role"] == "owner"

    # Members see what their role allows.
    added = await call(client, analyst, "PUT", f"{path}/members", {"user": "vic", "role": "viewer"})
    assert added.status_code == 200 and added.json()["role"] == "viewer"
    as_viewer = await call(client, viewer, "GET", path)
    assert as_viewer.status_code == 200 and as_viewer.json()["can_edit"] is False
    assert (await call(client, viewer, "GET", f"{path}/evidence")).json()["total"] == 3
    assert (await call(client, viewer, "GET", f"{path}/evidence/{evidence_id}")).status_code == 200
    assert (await call(client, viewer, "GET", "/evidence")).status_code == 403, (
        "no global evidence:read"
    )
    assert (await call(client, viewer, "POST", f"{path}/notes", {"body": "x"})).status_code == 403
    assert (await call(client, viewer, "PATCH", path, {"title": "x"})).status_code == 403

    editor = await call(
        client, analyst, "PUT", f"{path}/members", {"user": "robin", "role": "editor"}
    )
    assert editor.status_code == 200
    assert (await call(client, other, "POST", f"{path}/notes", {"body": "ok"})).status_code == 201
    assert (await call(client, other, "PATCH", path, {"title": "x"})).status_code == 403, (
        "owners only"
    )
    assert (await call(client, other, "GET", f"/evidence/{evidence_id}")).status_code == 200

    last_owner = await call(
        client, analyst, "PUT", f"{path}/members", {"user": "casey", "role": "editor"}
    )
    assert last_owner.status_code == 409
    assert (await call(client, analyst, "DELETE", f"{path}/members/vic")).status_code == 204
    assert (await call(client, viewer, "GET", path)).status_code == 404

    # Deletion needs cases:delete, and can be undone until the purge.
    assert (await call(client, analyst, "DELETE", path)).status_code == 403
    deleted = await call(client, admin, "DELETE", path)
    assert deleted.status_code == 200 and deleted.json()["purge_after"] is not None
    assert (await call(client, analyst, "GET", path)).status_code == 404
    listed = (await call(client, admin, "GET", "/investigations", deleted="true")).json()["items"]
    assert [item["id"] for item in listed] == [case["id"]]
    assert (await call(client, admin, "POST", f"{path}/restore")).status_code == 200
    assert (await call(client, analyst, "GET", path)).status_code == 200


async def test_duplicate_and_compare(client: httpx.AsyncClient, admin: ApiUser) -> None:
    original = await new_case(client, admin, title="Original", tags=["brand"])
    for value in ("example.org", "example.net"):
        await call(
            client, admin, "POST", f"/investigations/{original['id']}/indicators", {"input": value}
        )
    copy = await call(client, admin, "POST", f"/investigations/{original['id']}/duplicate")
    assert copy.status_code == 201
    copied = copy.json()
    assert copied["investigation"]["title"] == "Copy of Original"
    assert copied["investigation"]["duplicated_from_id"] == original["id"]
    assert copied["investigation"]["status"] == "draft"
    assert sorted(row["value"] for row in copied["indicators"]) == ["example.net", "example.org"]
    await call(
        client,
        admin,
        "POST",
        f"/investigations/{copied['investigation']['id']}/indicators",
        {"input": "192.0.2.10"},
    )
    compared = (
        await call(
            client,
            admin,
            "GET",
            "/investigations/compare",
            a=original["case_ref"],
            b=copied["investigation"]["case_ref"],
        )
    ).json()
    assert len(compared["indicators"]["both"]) == 2
    assert compared["indicators"]["only_b"] == [{"type": "ipv4", "value": "192.0.2.10"}]
    assert compared["indicators"]["only_a"] == []


async def test_scopes_attached_to_a_case_authorise_its_active_work(
    client: httpx.AsyncClient, admin: ApiUser, app: FastAPI
) -> None:
    scope = await call(
        client,
        admin,
        "POST",
        "/scopes",
        {
            "name": "Documentation network",
            "mode": "authorized_discovery",
            "authorized_by": "Owner of the test network",
            "valid_until": isoformat(utcnow() + timedelta(days=5)),
            "authorization_confirmed": True,
            "rules": [{"kind": "cidr", "value": "192.0.2.0/24"}],
        },
    )
    assert scope.status_code == 201, scope.text
    scope_id = scope.json()["scope"]["id"]
    case = await new_case(client, admin, title="Active work")
    body = {
        "input": "192.0.2.30",
        "mode": "active",
        "scope_id": scope_id,
        "investigation_id": case["id"],
    }
    assert (await call(client, admin, "POST", "/collection/plan", body)).status_code == 422
    attached = await call(
        client, admin, "POST", f"/investigations/{case['id']}/scopes", {"scope_id": scope_id}
    )
    assert attached.status_code == 201
    plan = (await call(client, admin, "POST", "/collection/plan", body)).json()
    probe = next(step for step in plan["steps"] if step["capability_id"] == "simulated.probe")
    assert probe["status"] == "needs_approval"
    submitted = await call(client, admin, "POST", "/collection/requests", body)
    assert submitted.status_code == 201
    jobs = (await call(client, admin, "GET", f"/investigations/{case['id']}/requests")).json()[
        "items"
    ][0]["jobs"]
    waiting = next(job for job in jobs if job["capability"] == "simulated.probe")
    assert waiting["status"] == "awaiting_approval" and waiting["investigation_id"] == case["id"]
    approved = await call(client, admin, "POST", f"/collection/jobs/{waiting['id']}/approve")
    assert approved.status_code == 200 and approved.json()["status"] == "queued"

    # A duplicate carries the scope over only while it can still authorise work.
    duplicate_path = f"/investigations/{case['id']}/duplicate"
    copied = (await call(client, admin, "POST", duplicate_path)).json()
    assert [row["id"] for row in copied["scopes"]] == [scope_id]
    revoked = await call(
        client, admin, "POST", f"/scopes/{scope_id}/revoke", {"reason": "Engagement ended"}
    )
    assert revoked.status_code == 200, revoked.text
    copied = (await call(client, admin, "POST", duplicate_path)).json()
    assert copied["scopes"] == []
    again = await call(
        client,
        admin,
        "POST",
        f"/investigations/{copied['investigation']['id']}/scopes",
        {"scope_id": scope_id},
    )
    assert again.status_code == 409


async def test_raw_responses_cited_by_a_finding_outlive_their_retention(
    client: httpx.AsyncClient, admin: ApiUser, app: FastAPI, clean_database: str
) -> None:
    case = await new_case(client, admin, title="Retention")
    path = f"/investigations/{case['id']}"
    await collect(client, admin, "example.org", case["id"])
    assert await run_jobs(app) == 1
    evidence = (await call(client, admin, "GET", f"{path}/evidence")).json()["items"]
    cited = evidence[0]["evidence"]
    assert cited["raw_sha256"], "the simulated provider keeps its raw response"
    finding_ids = []
    for title in ("Hosting", "Registrar"):
        finding = await call(
            client,
            admin,
            "POST",
            f"{path}/findings",
            {"title": title, "summary": "Seen here.", "evidence_ids": [cited["id"]]},
        )
        assert finding.status_code == 201, finding.text
        finding_ids.append(finding.json()["id"])
    await execute_sql(
        clean_database, "UPDATE raw_objects SET retain_until = now() - interval '1 day'"
    )
    store = app.state.ctx.intel.store

    async def purge() -> int:
        async with app.state.ctx.db.session() as session:
            return await purge_raw_objects(session, store)

    # One collection call, one raw response, shared by the three observations.
    assert await purge() == 0, "a finding cites evidence derived from it"
    assert store.get(cited["raw_sha256"])
    raw = await call(client, admin, "GET", f"{path}/evidence/{cited['id']}/raw")
    assert raw.status_code == 200

    uncited = await call(
        client, admin, "DELETE", f"{path}/findings/{finding_ids[0]}/evidence/{cited['id']}"
    )
    assert uncited.status_code == 200, uncited.text
    assert await purge() == 0, "the other finding still cites it"
    deleted = await call(client, admin, "DELETE", f"{path}/findings/{finding_ids[1]}")
    assert deleted.status_code == 204
    assert await purge() == 1, "a deleted finding no longer holds it"
    remaining = await fetch_all(clean_database, "SELECT count(*) FROM raw_objects")
    assert remaining == [(0,)]
    gone = await call(client, admin, "GET", f"{path}/evidence/{cited['id']}/raw")
    assert gone.status_code == 404
    integrity = (await call(client, admin, "GET", f"{path}/evidence/{cited['id']}")).json()
    assert integrity["integrity"]["content_hash_valid"] is True
    assert integrity["integrity"]["raw_available"] is False


async def test_deleted_cases_are_purged_but_their_history_stays(
    client: httpx.AsyncClient, admin: ApiUser, app: FastAPI, clean_database: str
) -> None:
    case = await new_case(client, admin, title="To be purged")
    path = f"/investigations/{case['id']}"
    await collect(client, admin, "example.org", case["id"])
    assert await run_jobs(app) == 1
    await call(client, admin, "POST", f"{path}/notes", {"body": "will go"})
    assert (await call(client, admin, "DELETE", path)).status_code == 200
    await execute_sql(
        clean_database, "UPDATE investigations SET purge_after = now() - interval '1 minute'"
    )
    async with app.state.ctx.db.session() as session:
        assert await purge_due_cases(session) == 1
    assert (
        await call(
            client,
            admin,
            "GET",
            path,
        )
    ).status_code == 404
    kept = await fetch_all(
        clean_database,
        "SELECT count(*), count(investigation_id) FROM collection_requests",
    )
    assert kept == [(1, 0)], "the request is kept, without its case"
    evidence = await fetch_all(clean_database, "SELECT count(*) FROM evidence")
    assert evidence == [(3,)]
    notes = await fetch_all(clean_database, "SELECT count(*) FROM analyst_notes")
    assert notes == [(0,)]
    purged = await fetch_all(
        clean_database, "SELECT count(*) FROM audit_events WHERE action = 'case.purged'"
    )
    assert purged == [(1,)]
