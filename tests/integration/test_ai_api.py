"""Phase 10: the AI investigation engine over the HTTP API.

* The AI prepares a plan and runs it only once approved.
* Tool calls that change anything wait for an analyst; tool permissions hold.
* Every finding links to evidence; claims without it are flagged.
* Local-only mode, keys and per-case consent gate the cloud model.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from omniosint.ai.engine import Engine
from omniosint.ai.model import (
    Capabilities,
    Message,
    ModelRequest,
    ModelResponse,
    ProviderInfo,
    StopReason,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
    Usage,
)
from omniosint.ai.providers.base import LLMProvider
from omniosint.ai.runner import AiRunner
from omniosint.cases.service import purge_due_cases
from omniosint.collection.executor import Collector
from omniosint.core.config import Settings
from omniosint.core.paths import AppPaths
from tests.helpers import ApiUser, execute_sql, fetch_all, make_settings
from tests.integration.test_investigations_api import (
    call,
    collect,
    new_case,
    real_evidence,
    run_jobs,
    user_as,
)

pytestmark = pytest.mark.integration


@pytest.fixture
def db_settings(app_paths: AppPaths, clean_database: str) -> Settings:
    return make_settings(
        app_paths,
        clean_database,
        collection={"enable_simulated_provider": True, "retry_base_seconds": 0.1},
        # The local model is named but never contacted: the tests that start a
        # "local" session give the engine a scripted provider instead.
        ai={"simulated": True, "collection_wait_seconds": 5, "local": {"model": "scripted-1"}},
    )


def db(app: FastAPI) -> str:
    return str(app.state.ctx.settings.database.url.get_secret_value())


async def run_ai(app: FastAPI, *, engine: Engine | None = None) -> int:
    """Run queued sessions to their next pause, with the collector running alongside."""
    context = app.state.ctx
    intel = context.intel
    stop = asyncio.Event()
    collector = Collector(context.db, context.settings, intel.manager, intel.store)
    collecting = asyncio.create_task(collector.run_forever(stop))
    try:
        runner = AiRunner(context.db, intel, context.settings, engine=engine)
        return await runner.run_once()
    finally:
        stop.set()
        await collecting


async def start(
    client: httpx.AsyncClient, user: ApiUser, case_id: str, provider: str = "simulated"
) -> httpx.Response:
    return await call(
        client,
        user,
        "POST",
        "/ai/sessions",
        {
            "investigation_id": case_id,
            "objective": "What is known about this domain?",
            "provider": provider,
        },
    )


async def detail(client: httpx.AsyncClient, user: ApiUser, session_id: str) -> dict[str, Any]:
    response = await call(client, user, "GET", f"/ai/sessions/{session_id}")
    assert response.status_code == 200, response.text
    return dict(response.json())


# --------------------------------------------------------------------------- simulated flow
async def test_a_simulated_session_plans_waits_collects_and_reports(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    owner = await user_as(client, admin, "aiowner", "analyst")
    case = await new_case(client, owner, title="Domain review")
    await collect(client, owner, "example.com", case["id"])
    await run_jobs(app)

    status = (await call(client, owner, "GET", "/ai/status")).json()
    assert status["local_only"] is True
    providers = {item["id"]: item for item in status["providers"]}
    assert providers["anthropic"]["status"] == "blocked"
    assert "30-day data retention" in providers["anthropic"]["data_note"]
    assert providers["simulated"]["kind"] == "simulated"
    assert {tool["name"] for tool in status["tools"] if tool["needs_approval"]} == {
        "start_collection"
    }

    started = await start(client, owner, case["id"])
    assert started.status_code == 201, started.text
    session_id = started.json()["id"]
    assert started.json()["is_simulated"] is True
    assert started.json()["status"] == "queued"

    # Plan: nothing runs until it is approved.
    assert await run_ai(app) == 1
    found = await detail(client, owner, session_id)
    assert found["status"] == "awaiting_approval", found["status_message"]
    assert found["stage"] == "plan"
    steps = found["plan"]["steps"]
    assert [step["agent"] for step in steps] == ["collection", "analysis"]
    assert [call_["tool"] for call_ in found["tool_calls"]] == ["case_overview", "submit_plan"]
    assert await run_ai(app) == 0  # waiting, not queued

    approved = await call(
        client, owner, "POST", f"/ai/sessions/{session_id}/plan", {"approve": True}
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["stage"] == "execute"
    assert [run["seq"] for run in approved.json()["runs"]] == [0, 1, 2]

    # The collection step proposes a collection, which waits for a decision.
    await run_ai(app)
    found = await detail(client, owner, session_id)
    assert found["status"] == "awaiting_approval", found["status_message"]
    [proposed] = [item for item in found["tool_calls"] if item["status"] == "proposed"]
    assert proposed["tool"] == "start_collection"
    assert proposed["needs_approval"] is True
    assert proposed["arguments"]["indicator"] == "example.com"
    jobs_before = len(await fetch_all(db(app), "SELECT id FROM collection_jobs"))

    decided = await call(
        client,
        owner,
        "POST",
        f"/ai/sessions/{session_id}/tool-calls/{proposed['id']}",
        {"approve": True, "note": "Passive only."},
    )
    assert decided.status_code == 200, decided.text
    assert decided.json()["status"] == "approved"

    await run_ai(app)
    found = await detail(client, owner, session_id)
    assert found["status"] == "completed", found["status_message"]
    assert len(await fetch_all(db(app), "SELECT id FROM collection_jobs")) > jobs_before
    assert all(run["status"] == "completed" for run in found["runs"]), found["runs"]

    report = found["report"]
    assert report["simulated"] is True
    assert report["counts"] == {"findings": 2, "supported": 1, "unsupported": 1}
    supported, flagged = report["findings"]
    assert supported["verification"]["status"] == "supported"
    assert supported["verification"]["simulated"] is True
    assert supported["evidence_ids"]
    assert flagged["verification"]["status"] == "unsupported"
    assert flagged["verification"]["problems"] == ["Cites no evidence."]

    # Simulated findings are never investigation results.
    promoted = await call(client, owner, "POST", f"/ai/sessions/{session_id}/findings/0/promote")
    assert promoted.status_code == 409

    transcript = (await call(client, owner, "GET", f"/ai/sessions/{session_id}/transcript")).json()
    assert any(
        block["type"] == "tool_result" for item in transcript["items"] for block in item["blocks"]
    )
    assert found["usage"]["model_calls"] > 0
    assert found["usage"]["cost_estimate"] is None

    events = {
        row[0]
        for row in await fetch_all(
            db(app), "SELECT action FROM audit_events WHERE action LIKE 'ai.%'"
        )
    }
    assert {"ai.session_started", "ai.plan_approved", "ai.tool_call_approved"} <= events


async def test_denied_tools_and_rejected_plans(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    owner = await user_as(client, admin, "aidenier", "analyst")
    case = await new_case(client, owner, title="Denied")
    await collect(client, owner, "example.org", case["id"])
    await run_jobs(app)

    rejected_id = (await start(client, owner, case["id"])).json()["id"]
    await run_ai(app)
    rejected = await call(
        client,
        owner,
        "POST",
        f"/ai/sessions/{rejected_id}/plan",
        {"approve": False, "note": "Not now."},
    )
    assert rejected.json()["status"] == "cancelled"
    assert all(step["approved"] is False for step in rejected.json()["plan"]["steps"])

    session_id = (await start(client, owner, case["id"])).json()["id"]
    await run_ai(app)
    # Only the collection step: the denied call must not run.
    await call(
        client, owner, "POST", f"/ai/sessions/{session_id}/plan", {"approve": True, "steps": [1]}
    )
    await run_ai(app)
    found = await detail(client, owner, session_id)
    [proposed] = [item for item in found["tool_calls"] if item["status"] == "proposed"]
    jobs_before = len(await fetch_all(db(app), "SELECT id FROM collection_jobs"))
    denied = await call(
        client,
        owner,
        "POST",
        f"/ai/sessions/{session_id}/tool-calls/{proposed['id']}",
        {"approve": False, "note": "Out of scope."},
    )
    assert denied.json()["status"] == "denied"
    await run_ai(app)
    found = await detail(client, owner, session_id)
    assert found["status"] == "completed", found["status_message"]
    assert len(await fetch_all(db(app), "SELECT id FROM collection_jobs")) == jobs_before
    step = next(run for run in found["runs"] if run["seq"] == 1)
    assert "did not run" in (step["summary"] or "")
    # Nothing was retrieved, so the report can only flag.
    assert found["report"]["counts"]["supported"] == 0


async def test_session_permissions(app: FastAPI, client: httpx.AsyncClient, admin: ApiUser) -> None:
    owner = await user_as(client, admin, "aiperm", "analyst")
    reader = await user_as(client, admin, "aireader", "analyst")
    outsider = await user_as(client, admin, "aioutsider", "analyst")
    viewer = await user_as(client, admin, "aiviewer", "viewer")
    case = await new_case(client, owner, title="Permissions")
    added = await call(
        client,
        owner,
        "PUT",
        f"/investigations/{case['id']}/members",
        {"user": "aireader", "role": "viewer"},
    )
    assert added.status_code == 200, added.text

    assert (await start(client, viewer, case["id"])).status_code == 403  # no ai:use
    assert (await start(client, reader, case["id"])).status_code == 403  # read-only member
    assert (await start(client, outsider, case["id"])).status_code == 404

    session_id = (await start(client, owner, case["id"])).json()["id"]
    await run_ai(app)
    assert (await call(client, reader, "GET", f"/ai/sessions/{session_id}")).status_code == 200
    assert (await call(client, outsider, "GET", f"/ai/sessions/{session_id}")).status_code == 404
    listed = (await call(client, outsider, "GET", "/ai/sessions")).json()["items"]
    assert listed == []
    assert (
        await call(client, reader, "POST", f"/ai/sessions/{session_id}/plan", {"approve": True})
    ).status_code == 403
    cancelled = await call(client, owner, "POST", f"/ai/sessions/{session_id}/cancel")
    assert cancelled.json()["status"] == "cancelled"
    assert (
        await call(client, owner, "POST", f"/ai/sessions/{session_id}/cancel")
    ).status_code == 409


async def test_sessions_are_purged_with_their_investigation(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    owner = await user_as(client, admin, "aipurge", "analyst")
    case = await new_case(client, owner, title="Short-lived")
    session_id = (await start(client, owner, case["id"])).json()["id"]
    await run_ai(app)
    deleted = await call(client, admin, "DELETE", f"/investigations/{case['id']}")
    assert deleted.status_code == 200, deleted.text
    await execute_sql(
        db(app), "UPDATE investigations SET purge_after = now() - interval '1 minute'"
    )
    async with app.state.ctx.db.session() as session:
        assert await purge_due_cases(session) == 1
    for table in ("ai_sessions", "agent_runs", "ai_messages", "ai_tool_calls"):
        rows = await fetch_all(db(app), f"SELECT count(*) FROM {table}")  # noqa: S608
        assert rows[0][0] == 0, table
    assert (await call(client, owner, "GET", f"/ai/sessions/{session_id}")).status_code == 404


# --------------------------------------------------------------------------- local only
async def test_local_only_mode_refuses_the_cloud_model(
    client: httpx.AsyncClient, admin: ApiUser
) -> None:
    owner = await user_as(client, admin, "ailocal", "analyst")
    case = await new_case(client, owner, title="Local only")
    blocked = await start(client, owner, case["id"], "anthropic")
    assert blocked.status_code == 409
    assert "Local-only mode is on" in blocked.json()["error"]["message"]


# --------------------------------------------------------------------------- verification
class ScriptedProvider(LLMProvider):
    """Answers with fixed turns, for checking what the engine does with them."""

    id = "scripted"
    kind = "local"
    capabilities = Capabilities(tools=True)

    def __init__(self, script: list[list[Any]]) -> None:
        self._script = script
        self.requests: list[ModelRequest] = []

    @property
    def model(self) -> str:
        return "scripted-1"

    def info(self) -> ProviderInfo:
        return ProviderInfo("scripted", "Scripted", "local", "scripted-1", True, "configured")

    async def complete(self, request: ModelRequest) -> ModelResponse:
        self.requests.append(request)
        blocks = tuple(self._script.pop(0))
        stop = (
            StopReason.TOOL_USE
            if any(isinstance(block, ToolUseBlock) for block in blocks)
            else StopReason.END_TURN
        )
        return ModelResponse(
            Message("assistant", blocks), stop, Usage(10, 5), "scripted-1", raw_stop_reason="x"
        )


async def test_findings_are_checked_against_evidence_and_promoted(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    owner = await user_as(client, admin, "aiverify", "analyst")
    case = await new_case(client, owner, title="Verification")
    cited = await real_evidence(app, "cited.example")
    attached = await call(
        client, owner, "POST", f"/investigations/{case['id']}/evidence", {"evidence_id": cited}
    )
    assert attached.status_code == 201, attached.text
    unread = await real_evidence(app, "unread.example")
    missing = str(uuid.uuid4())

    def report(evidence_ids: list[str], title: str) -> dict[str, Any]:
        return {
            "title": title,
            "statement": title,
            "evidence_ids": evidence_ids,
            "confidence": "medium",
        }

    script: list[list[Any]] = [
        # plan
        [
            ToolUseBlock(
                "p1",
                "submit_plan",
                {
                    "summary": "Read.",
                    "steps": [
                        {
                            "agent": "analysis",
                            "objective": "Read the evidence.",
                            "rationale": "Basis.",
                        }
                    ],
                },
            )
        ],
        # analysis step: reads one piece of evidence, then summarises
        [ToolUseBlock("a1", "get_evidence", {"evidence_id": cited})],
        [ToolUseBlock("a2", "start_collection", {"indicator": "example.com"})],
        [TextBlock(f"Read [{cited}].")],
        # report: one sound finding and three that are not
        [
            ToolUseBlock(
                "r1",
                "submit_report",
                {
                    "summary": "Done.",
                    "findings": [
                        report([cited], "Read and cited"),
                        report([unread], "Never read"),
                        report([missing], "Not evidence"),
                        report(["not-an-id"], "Malformed"),
                    ],
                    "open_questions": [],
                },
            )
        ],
    ]
    provider = ScriptedProvider(script)
    context = app.state.ctx
    engine = Engine(
        context.db, context.intel, context.settings, provider_factory=lambda _row: provider
    )
    started = await start(client, owner, case["id"], "local")
    assert started.json()["is_simulated"] is False
    session_id = started.json()["id"]
    await run_ai(app, engine=engine)
    await call(client, owner, "POST", f"/ai/sessions/{session_id}/plan", {"approve": True})
    await run_ai(app, engine=engine)
    found = await detail(client, owner, session_id)
    assert found["status"] == "completed", found["status_message"]

    # A tool the step was not given is refused, and the model is told.
    refused = next(item for item in found["tool_calls"] if item["tool"] == "start_collection")
    assert refused["status"] == "refused"
    results = [
        block
        for message in provider.requests[3].messages
        for block in message.blocks
        if isinstance(block, ToolResultBlock)
    ]
    assert results[-1].is_error and "no tool 'start_collection'" in results[-1].content
    # Every tool result of a response goes back in one user message.
    assert provider.requests[2].messages[-1].role == "user"

    findings = found["report"]["findings"]
    statuses = [item["verification"]["status"] for item in findings]
    assert statuses == ["supported", "unsupported", "unsupported", "unsupported"]
    assert "no tool returned in this session" in findings[1]["verification"]["problems"][0]
    assert "not evidence you can see" in findings[2]["verification"]["problems"][0]
    assert "not evidence identifiers" in findings[3]["verification"]["problems"][0]
    assert findings[0]["verification"]["simulated"] is False

    assert (
        await call(client, owner, "POST", f"/ai/sessions/{session_id}/findings/1/promote")
    ).status_code == 409
    promoted = await call(client, owner, "POST", f"/ai/sessions/{session_id}/findings/0/promote")
    assert promoted.status_code == 201, promoted.text
    findings_out = (
        await call(client, owner, "GET", f"/investigations/{case['id']}/findings")
    ).json()["items"]
    [finding] = findings_out
    assert finding["status"] == "candidate"
    assert finding["evidence_ids"] == [cited]
    again = await call(client, owner, "POST", f"/ai/sessions/{session_id}/findings/0/promote")
    assert again.status_code == 409
    assert found["usage"]["input_tokens"] == 50
