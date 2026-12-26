"""A workflow fed by the simulated provider says so: its collect stage counts
the simulated records and the note it writes calls them test data."""

from __future__ import annotations

from collections.abc import AsyncIterator

import httpx
import pytest
from fastapi import FastAPI

from omniosint.api.app import create_app
from omniosint.core.config import Settings
from omniosint.core.paths import AppPaths
from tests.helpers import ApiUser, make_settings
from tests.integration.test_investigations_api import call, new_case, user_as
from tests.integration.test_workflows_api import Clock, run_of, runner_for, save, settle

pytestmark = pytest.mark.integration


@pytest.fixture
def db_settings(app_paths: AppPaths, clean_database: str) -> Settings:
    return make_settings(
        app_paths,
        clean_database,
        collection={"offline_mode": True, "enable_simulated_provider": True},
    )


@pytest.fixture
async def app(db_settings: Settings, app_paths: AppPaths) -> AsyncIterator[FastAPI]:
    application = create_app(db_settings, paths=app_paths)
    async with application.router.lifespan_context(application):
        yield application


async def test_simulated_evidence_is_labelled_in_the_run_and_its_note(
    client: httpx.AsyncClient, app: FastAPI, admin: ApiUser
) -> None:
    analyst = await user_as(client, admin, "wf_sim", "analyst")
    case = await new_case(client, analyst, title="Simulated workflow")
    workflow = await save(
        client,
        analyst,
        {
            "stages": [
                {"key": "lookup", "type": "collect", "params": {"providers": ["simulated"]}},
                {"key": "summary", "type": "note", "source": "lookup"},
            ]
        },
    )
    started = await call(
        client,
        analyst,
        "POST",
        f"/workflows/{workflow['id']}/runs",
        {"investigation_id": case["id"], "inputs": [{"input": "example.com"}]},
    )
    assert started.status_code == 201, started.text
    await settle(app, runner_for(app, Clock()))
    detail = await run_of(client, analyst, started.json()["id"])
    assert detail["status"] == "completed", detail
    lookup = detail["steps"][0]
    assert lookup["output"]["simulated_evidence"] == len(lookup["output"]["evidence_ids"]) > 0
    assert "simulated test data, not real findings" in lookup["message"]
    notes = await call(client, analyst, "GET", f"/investigations/{case['id']}/notes")
    body = notes.json()["items"][0]["body"]
    assert "simulated test data from the simulated provider; it is not a real finding" in body
