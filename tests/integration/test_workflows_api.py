"""Phase 12 end to end: a saved workflow runs in a case, each stage records
its attempts, input and output, and failed stages retry without repeating
work already done.

DNS answers come from a stub DNS-over-HTTPS server; the runner is driven
pass by pass with its own clock and the collection worker drains the jobs.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from omniosint.api.app import create_app
from omniosint.collection.executor import Collector
from omniosint.core.config import Settings
from omniosint.core.paths import AppPaths
from omniosint.workflows import engine
from omniosint.workflows.engine import WorkflowRunner
from tests.dns_stub import DnsStub, stub_client
from tests.helpers import ApiUser, make_settings
from tests.integration.test_investigations_api import call, new_case, user_as

pytestmark = pytest.mark.integration

DOH = "https://dns.example.net/dns-query"

CHAIN = {
    "stages": [
        {"key": "lookup", "type": "collect", "params": {"providers": ["dns"]}},
        {
            "key": "servers",
            "type": "extract",
            "source": "lookup",
            "params": {"entity_types": ["domain", "subdomain"], "relations": ["nameserver"]},
        },
        {
            "key": "servers_dns",
            "type": "collect",
            "source": "servers",
            "params": {"providers": ["dns"]},
        },
        {
            "key": "addresses",
            "type": "extract",
            "source": "servers_dns",
            "params": {"entity_types": ["ip_address"]},
        },
        {
            "key": "keep",
            "type": "filter",
            "source": "addresses",
            "params": {"contains": ["198.51.100."]},
        },
        {"key": "summary", "type": "note", "source": "keep", "params": {"heading": "Name servers"}},
    ]
}


@pytest.fixture
def db_settings(app_paths: AppPaths, clean_database: str) -> Settings:
    return make_settings(
        app_paths,
        clean_database,
        collection={"offline_mode": False},
        dns={"doh_url": DOH},
        workflows={"retry_base_seconds": 60, "max_attempts": 3},
    )


@pytest.fixture
def stub() -> DnsStub:
    return DnsStub(
        {
            ("example.com", "NS"): ["ns1.example.net.", "ns2.example.net."],
            ("example.com", "A"): ["192.0.2.10"],
            ("ns1.example.net", "A"): ["198.51.100.7"],
            ("ns2.example.net", "A"): ["203.0.113.9"],
        }
    )


@pytest.fixture
async def app(db_settings: Settings, app_paths: AppPaths, stub: DnsStub) -> AsyncIterator[FastAPI]:
    application = create_app(db_settings, paths=app_paths)
    async with application.router.lifespan_context(application):
        application.state.ctx.intel.manager._http = stub_client(stub)
        yield application


class Clock:
    def __init__(self) -> None:
        self.now = datetime.now(UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now += timedelta(seconds=seconds)


def runner_for(app: FastAPI, clock: Clock) -> WorkflowRunner:
    context = app.state.ctx
    return WorkflowRunner(context.db, context.intel, context.settings, owner="test", clock=clock)


async def drain(app: FastAPI) -> None:
    context = app.state.ctx
    await Collector(
        context.db, context.settings, context.intel.manager, context.intel.store
    ).drain()


async def settle(app: FastAPI, runner: WorkflowRunner, *, rounds: int = 12) -> None:
    """Advance the run and collect what it asks for until nothing changes."""
    for _ in range(rounds):
        result = await runner.run_pass()
        await drain(app)
        if result.advanced == 0:
            break


async def save(client: httpx.AsyncClient, user: ApiUser, definition: Any) -> dict[str, Any]:
    response = await call(
        client, user, "POST", "/workflows", {"name": "Name servers", "definition": definition}
    )
    assert response.status_code == 201, response.text
    return dict(response.json())


async def run_of(client: httpx.AsyncClient, user: ApiUser, run_id: str) -> dict[str, Any]:
    response = await call(client, user, "GET", f"/workflows/runs/{run_id}")
    assert response.status_code == 200, response.text
    return dict(response.json())


async def test_a_saved_workflow_runs_and_records_each_stage(
    client: httpx.AsyncClient, app: FastAPI, admin: ApiUser
) -> None:
    analyst = await user_as(client, admin, "wf_analyst", "analyst")
    viewer = await user_as(client, admin, "wf_viewer", "viewer")
    case = await new_case(client, analyst, title="Workflow case")

    # Definitions are checked: stages read from earlier stages only, and
    # extraction reads from a collect stage.
    bad = await call(
        client,
        analyst,
        "POST",
        "/workflows",
        {
            "name": "Broken",
            "definition": {
                "stages": [
                    {"key": "a", "type": "filter", "source": "b"},
                    {"key": "b", "type": "extract", "source": "a", "params": {"entity_types": []}},
                ]
            },
        },
    )
    assert bad.status_code == 422
    fields = {item["field"] for item in bad.json()["error"]["details"]}
    assert {"stages.0.source", "stages.1.source"} <= fields
    # A viewer may not save workflows.
    denied = await call(client, viewer, "POST", "/workflows", {"name": "x", "definition": CHAIN})
    assert denied.status_code == 403

    workflow = await save(client, analyst, CHAIN)
    assert workflow["current_version"] == 1 and workflow["stages"] == 6
    assert workflow["definition"]["stages"][1]["label"] == "Extract related"

    # Running needs edit rights on the case: a viewer outside it sees nothing.
    hidden = await call(
        client,
        viewer,
        "POST",
        f"/workflows/{workflow['id']}/runs",
        {"investigation_id": case["id"], "inputs": [{"input": "example.com"}]},
    )
    assert hidden.status_code == 403

    started = await call(
        client,
        analyst,
        "POST",
        f"/workflows/{workflow['id']}/runs",
        {"investigation_id": case["id"], "inputs": [{"input": "example.com"}]},
    )
    assert started.status_code == 201, started.text
    run = started.json()
    assert run["status"] == "queued" and run["version"] == 1
    assert run["indicators"] == [{"type": "domain", "value": "example.com", "input": "example.com"}]

    # Saving a new version does not change the run's.
    changed = await call(
        client,
        analyst,
        "PATCH",
        f"/workflows/{workflow['id']}",
        {"definition": {"stages": CHAIN["stages"][:2]}, "note": "Shorter"},
    )
    assert changed.status_code == 200
    assert changed.json()["current_version"] == 2
    assert [item["version"] for item in changed.json()["versions"]] == [2, 1]

    clock = Clock()
    await settle(app, runner_for(app, clock))
    detail = await run_of(client, analyst, run["id"])
    assert detail["status"] == "completed", detail
    assert len(detail["definition"]["stages"]) == 6
    steps = {step["stage_key"]: step for step in detail["steps"]}
    assert list(steps) == ["lookup", "servers", "servers_dns", "addresses", "keep", "summary"]
    assert all(step["attempt"] == 1 and step["status"] == "completed" for step in steps.values())

    lookup = steps["lookup"]["output"]
    assert lookup["evidence_ids"] and len(lookup["requests"]) == 1
    assert lookup["simulated_evidence"] == 0
    servers = steps["servers"]["output"]["indicators"]
    assert sorted(item["value"] for item in servers) == ["ns1.example.net", "ns2.example.net"]
    # Each extracted indicator names the evidence it came from.
    assert all(set(item["from"]) <= set(lookup["evidence_ids"]) for item in servers)
    assert steps["servers_dns"]["input"]["indicators"] == servers
    assert len(steps["servers_dns"]["output"]["requests"]) == 2
    addresses = sorted(item["value"] for item in steps["addresses"]["output"]["indicators"])
    assert addresses == ["198.51.100.7", "203.0.113.9"]
    kept = steps["keep"]["output"]
    assert [item["value"] for item in kept["indicators"]] == ["198.51.100.7"]
    assert kept["removed"] == 1

    # The note is on the case and says what each stage did.
    notes = await call(client, analyst, "GET", f"/investigations/{case['id']}/notes")
    bodies = [item["body"] for item in notes.json()["items"]]
    assert any(body.startswith("Name servers") and "servers_dns" in body for body in bodies)
    assert not any("simulated" in body for body in bodies)

    # The viewer outside the case cannot see the run.
    assert (await call(client, viewer, "GET", f"/workflows/runs/{run['id']}")).status_code == 404
    listed = await call(client, viewer, "GET", "/workflows/runs")
    assert listed.json()["items"] == []
    mine = await call(client, analyst, "GET", "/workflows/runs", workflow_id=workflow["id"])
    assert [item["id"] for item in mine.json()["items"]] == [run["id"]]

    # Archived workflows cannot be started.
    await call(client, analyst, "PATCH", f"/workflows/{workflow['id']}", {"archived": True})
    refused = await call(
        client,
        analyst,
        "POST",
        f"/workflows/{workflow['id']}/runs",
        {"investigation_id": case["id"], "inputs": [{"input": "example.com"}]},
    )
    assert refused.status_code == 409


async def test_a_failed_stage_retries_without_repeating_work(
    client: httpx.AsyncClient,
    app: FastAPI,
    admin: ApiUser,
    stub: DnsStub,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    analyst = await user_as(client, admin, "wf_retry", "analyst")
    case = await new_case(client, analyst, title="Retry case")
    workflow = await save(client, analyst, {"stages": CHAIN["stages"][:2]})

    real = engine.run_extract
    failures = {"left": 1}

    async def flaky(ctx: engine.Context, params: Any) -> engine.Outcome:
        if failures["left"]:
            failures["left"] -= 1
            raise RuntimeError("temporary")
        return await real(ctx, params)

    monkeypatch.setattr(engine, "run_extract", flaky)
    started = await call(
        client,
        analyst,
        "POST",
        f"/workflows/{workflow['id']}/runs",
        {"investigation_id": case["id"], "inputs": [{"input": "example.com"}]},
    )
    run_id = started.json()["id"]
    clock = Clock()
    runner = runner_for(app, clock)
    await settle(app, runner)
    detail = await run_of(client, analyst, run_id)
    assert detail["status"] == "running"
    failed = detail["steps"][-1]
    assert failed["stage_key"] == "servers" and failed["status"] == "failed"
    assert failed["retryable"] and failed["next_attempt_at"]
    assert "Unexpected error (RuntimeError)" in failed["message"]
    questions = len(stub.questions)

    # Not before the wait is over.
    await settle(app, runner)
    assert len((await run_of(client, analyst, run_id))["steps"]) == 2

    clock.advance(61)
    await settle(app, runner)
    detail = await run_of(client, analyst, run_id)
    assert detail["status"] == "completed"
    attempts = [(step["stage_key"], step["attempt"], step["status"]) for step in detail["steps"]]
    assert attempts == [
        ("lookup", 1, "completed"),
        ("servers", 1, "failed"),
        ("servers", 2, "completed"),
    ]
    # The collect stage before it was not run again.
    assert len(stub.questions) == questions


async def test_a_collect_stage_whose_lookups_all_fail_is_retried_and_then_fails(
    client: httpx.AsyncClient, app: FastAPI, admin: ApiUser
) -> None:
    analyst = await user_as(client, admin, "wf_fail", "analyst")
    case = await new_case(client, analyst, title="Failing case")
    workflow = await save(client, analyst, {"stages": CHAIN["stages"][:1]})

    app.state.ctx.intel.manager._http = stub_client(_Refusing())
    started = await call(
        client,
        analyst,
        "POST",
        f"/workflows/{workflow['id']}/runs",
        {"investigation_id": case["id"], "inputs": [{"input": "example.com"}]},
    )
    run_id = started.json()["id"]
    clock = Clock()
    runner = runner_for(app, clock)
    for _ in range(3):
        await settle(app, runner)
        clock.advance(3600)
    detail = await run_of(client, analyst, run_id)
    assert detail["status"] == "failed", [
        (step["attempt"], step["status"], step["message"]) for step in detail["steps"]
    ]
    steps = detail["steps"]
    assert [step["attempt"] for step in steps] == [1, 2, 3]
    assert all(step["status"] == "failed" for step in steps)
    assert steps[0]["message"].startswith("All 2 lookups failed")
    assert steps[0]["message"].endswith("Trying again (attempt 2).")
    # Each attempt asked again only for the requests whose lookups all failed.
    requests = [step["state"]["failed_requests"] for step in steps]
    assert len(set(requests[-1])) == 3
    assert detail["message"].startswith("Stage Collect (lookup) failed")

    # A retry by hand is another attempt.
    retried = await call(client, analyst, "POST", f"/workflows/runs/{run_id}/retry")
    assert retried.status_code == 200
    assert retried.json()["status"] == "running"
    assert retried.json()["steps"][-1]["attempt"] == 4
    cancelled = await call(client, analyst, "POST", f"/workflows/runs/{run_id}/cancel")
    assert cancelled.status_code == 200
    await runner.run_pass()
    final = await run_of(client, analyst, run_id)
    assert final["status"] == "cancelled"
    assert final["steps"][-1]["status"] == "cancelled"


class _Refusing(httpx.AsyncBaseTransport):
    """A DNS-over-HTTPS service whose answers cannot be read, so every lookup
    fails at once (the collector does not retry a malformed response)."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        return httpx.Response(
            200, headers={"content-type": "application/dns-message"}, content=b"\x00"
        )


async def test_analytics_count_what_the_reader_may_see(
    client: httpx.AsyncClient, app: FastAPI, admin: ApiUser
) -> None:
    analyst = await user_as(client, admin, "an_analyst", "analyst")
    other = await user_as(client, admin, "an_other", "analyst")
    first = await new_case(client, analyst, title="First case")
    second = await new_case(client, analyst, title="Second case")
    workflow = await save(client, analyst, {"stages": CHAIN["stages"][:1]})
    for case in (first, second):
        started = await call(
            client,
            analyst,
            "POST",
            f"/workflows/{workflow['id']}/runs",
            {"investigation_id": case["id"], "inputs": [{"input": "example.com"}]},
        )
        assert started.status_code == 201
    await settle(app, runner_for(app, Clock()))

    overview = await call(client, analyst, "GET", "/analytics/overview", days=7)
    assert overview.status_code == 200, overview.text
    body = overview.json()
    assert len(body["days"]) in (7, 8)
    assert sum(day["lookups_completed"] for day in body["days"]) == 4
    assert sum(day["workflow_runs"] for day in body["days"]) == 2
    dns = next(row for row in body["providers"] if row["provider_id"] == "dns")
    assert dns["completed"] == 4 and dns["failed"] == 0 and dns["failure_rate"] == 0.0
    assert dns["median_seconds"] is not None and dns["evidence"] >= 2
    assert {"key": "completed", "count": 2} in body["workflow_statuses"]

    shared = await call(client, analyst, "GET", "/analytics/shared-entities")
    items = shared.json()["items"]
    example = next(item for item in items if item["label"] == "example.com")
    assert sorted(case["title"] for case in example["cases"]) == ["First case", "Second case"]
    # Another analyst sees neither case: no runs, no shared entities.
    assert (await call(client, other, "GET", "/analytics/shared-entities")).json()["items"] == []
    theirs = (await call(client, other, "GET", "/analytics/overview")).json()
    assert sum(day["workflow_runs"] for day in theirs["days"]) == 0
    assert sum(day["lookups_completed"] for day in theirs["days"]) == 0

    graph = await call(client, analyst, "GET", f"/analytics/cases/{first['id']}/graph")
    assert graph.status_code == 200, graph.text
    measures = graph.json()
    assert measures["nodes"] >= 3 and measures["edges"] >= 2
    assert measures["top_degree"][0]["label"] == "example.com"
    assert measures["notes"][0].startswith("Measures describe the case's graph")
    hidden = await call(client, other, "GET", f"/analytics/cases/{first['id']}/graph")
    assert hidden.status_code == 404


async def test_two_runners_never_advance_the_same_run(
    client: httpx.AsyncClient, app: FastAPI, admin: ApiUser
) -> None:
    import asyncio

    analyst = await user_as(client, admin, "wf_race", "analyst")
    case = await new_case(client, analyst, title="Race case")
    workflow = await save(client, analyst, {"stages": CHAIN["stages"][:1]})
    started = await call(
        client,
        analyst,
        "POST",
        f"/workflows/{workflow['id']}/runs",
        {"investigation_id": case["id"], "inputs": [{"input": "example.com"}]},
    )
    run_id = started.json()["id"]
    context = app.state.ctx
    clock = Clock()
    first, second = (
        WorkflowRunner(context.db, context.intel, context.settings, owner=name, clock=clock)
        for name in ("worker-a", "worker-b")
    )
    results = await asyncio.gather(first.run_pass(), second.run_pass())
    # Exactly one runner holds the lease and starts the stage.
    assert sorted(result.advanced for result in results) == [0, 1]
    detail = await run_of(client, analyst, run_id)
    assert [(step["stage_key"], step["attempt"]) for step in detail["steps"]] == [("lookup", 1)]
    assert len(detail["steps"][0]["state"]["requests"]) == 1
    await settle(app, first)
    detail = await run_of(client, analyst, run_id)
    assert detail["status"] == "completed"
    # The stage's lookups were submitted once, not twice.
    assert len(detail["steps"][0]["output"]["requests"]) == 1
