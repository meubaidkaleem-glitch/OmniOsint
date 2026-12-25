"""Phase 10: the cloud model needs local-only mode off, a key and the case's consent."""

from __future__ import annotations

import httpx
import pytest
from fastapi import FastAPI

from omniosint.core.config import Settings
from omniosint.core.paths import AppPaths
from tests.helpers import ApiUser, fetch_all, make_settings
from tests.integration.test_ai_api import db, detail, start
from tests.integration.test_investigations_api import call, new_case, user_as

pytestmark = pytest.mark.integration


@pytest.fixture
def db_settings(app_paths: AppPaths, clean_database: str) -> Settings:
    return make_settings(app_paths, clean_database, ai={"local_only": False})


async def test_the_cloud_model_needs_local_only_off_a_key_and_consent(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    owner = await user_as(client, admin, "aicloud", "analyst")
    editor = await user_as(client, admin, "aieditor", "analyst")
    case = await new_case(client, owner, title="Cloud")
    added = await call(
        client,
        owner,
        "PUT",
        f"/investigations/{case['id']}/members",
        {"user": "aieditor", "role": "editor"},
    )
    assert added.status_code == 200, added.text

    missing = await start(client, owner, case["id"], "anthropic")
    assert missing.status_code == 409
    assert "Not configured — API credentials required" in missing.json()["error"]["message"]

    assert (
        await call(
            client, owner, "PUT", "/ai/credentials/anthropic.api_key", {"value": "sk-ant-test-0000"}
        )
    ).status_code == 403
    stored = await call(
        client, admin, "PUT", "/ai/credentials/anthropic.api_key", {"value": "sk-ant-test-0000"}
    )
    assert stored.json() == {
        "name": "anthropic.api_key",
        "description": "The Anthropic API key for the cloud model.",
        "configured": True,
    }
    audit = await fetch_all(
        db(app), "SELECT details::text AS d FROM audit_events WHERE action = 'ai.credential.set'"
    )
    assert "sk-ant" not in audit[0][0]

    no_consent = await start(client, owner, case["id"], "anthropic")
    assert no_consent.status_code == 409
    assert "not consented" in no_consent.json()["error"]["message"]

    consent_url = f"/ai/cases/{case['id']}/consent"
    assert (
        await call(client, editor, "PUT", consent_url, {"acknowledged": True})
    ).status_code == 403
    assert (
        await call(client, owner, "PUT", consent_url, {"acknowledged": False})
    ).status_code == 422
    granted = await call(client, owner, "PUT", consent_url, {"acknowledged": True})
    assert granted.status_code == 201, granted.text
    assert "30-day data retention" in granted.json()["terms"]

    started = await start(client, editor, case["id"], "anthropic")
    assert started.status_code == 201, started.text
    assert started.json()["mode"] == "cloud"
    assert started.json()["model"] == "claude-opus-5-6"

    assert (await call(client, owner, "DELETE", consent_url)).status_code == 204
    found = await detail(client, owner, started.json()["id"])
    assert found["status"] == "cancelled"
    assert "withdrawn" in found["status_message"]
    consents = (await call(client, owner, "GET", consent_url)).json()["items"]
    assert [item["active"] for item in consents] == [False]
