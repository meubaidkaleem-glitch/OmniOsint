"""Phase 9 end to end: the map's points, settings and place search."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from omniosint.api.app import create_app
from omniosint.core.config import Settings
from omniosint.core.paths import AppPaths
from tests import file_samples as samples
from tests.helpers import ApiUser, make_settings
from tests.integration.test_files_api import submit
from tests.integration.test_investigations_api import call, new_case, user_as
from tests.replay import replay_client

pytestmark = pytest.mark.integration


@pytest.fixture
def db_settings(app_paths: AppPaths, clean_database: str, tmp_path: Path) -> Settings:
    return make_settings(
        app_paths,
        clean_database,
        collection={"offline_mode": False},
        files={"tesseract_path": str(tmp_path / "no-tesseract")},
        geo={"tile_url": "https://tiles.example.net/{z}/{x}/{y}.png"},
        server={"serve_frontend": False, "max_upload_bytes": 2 * 1024 * 1024},
    )


@pytest.fixture
async def app(db_settings: Settings, app_paths: AppPaths) -> AsyncIterator[FastAPI]:
    application = create_app(db_settings, paths=app_paths)
    async with application.router.lifespan_context(application):
        yield application


async def test_points_come_from_evidence_with_caveats_and_follow_cases(
    client: httpx.AsyncClient, admin: ApiUser
) -> None:
    owner = await user_as(client, admin, "mapowner", "analyst")
    other = await user_as(client, admin, "mapother", "analyst")
    case = await new_case(client, owner, title="Holiday photos")
    uploaded = await submit(client, owner, samples.photo_with_gps(), investigation_id=case["id"])
    assert uploaded.status_code == 201, uploaded.text

    points = (await call(client, owner, "GET", "/geo/points")).json()
    [point] = points["items"]
    assert point["layer"] == "stated_in_file"
    assert (point["latitude"], point["longitude"]) == (51.5, -0.1275)
    assert "not proof that any person was there" in point["caveat"]
    assert point["time"].startswith("2024-05-01T11:30:00")
    assert any("tracked live" in note for note in points["notes"])
    in_case = (await call(client, owner, "GET", "/geo/points", investigation_id=case["id"])).json()
    assert len(in_case["items"]) == 1
    # Filters by the point's own time.
    later = await call(client, owner, "GET", "/geo/points", since="2024-06-01T00:00:00Z")
    assert later.json()["items"] == []
    only_ip = await call(client, owner, "GET", "/geo/points", layer="ip_estimate")
    assert only_ip.json()["items"] == []
    # Another analyst sees nothing of the case, nor can name it.
    assert (await call(client, other, "GET", "/geo/points")).json()["items"] == []
    hidden = await call(client, other, "GET", "/geo/points", investigation_id=case["id"])
    assert hidden.status_code == 404

    # The location's profile names the file that states it.
    profile = (
        await call(client, owner, "GET", f"/intelligence/profiles/{point['entity_id']}")
    ).json()
    assert profile["module"]["key"] == "geospatial"
    sections = {section["key"]: section for section in profile["sections"]}
    assert len(sections["stated_by_files"]["table"]["rows"]) == 1


async def test_tiles_are_announced_in_settings_and_the_security_policy(
    client: httpx.AsyncClient, admin: ApiUser
) -> None:
    response = await call(client, admin, "GET", "/geo/settings")
    body = response.json()
    assert body["tiles"]["enabled"] is True
    assert body["tiles"]["url"] == "https://tiles.example.net/{z}/{x}/{y}.png"
    assert "tiles.example.net" in body["tiles"]["note"]
    policy = response.headers["content-security-policy"]
    assert "img-src 'self' data: blob: https://tiles.example.net;" in policy


async def test_place_search_goes_through_the_provider_and_is_cached(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    replay, transport = replay_client("nominatim_search_eiffel")
    app.state.ctx.intel.manager._http = replay
    found = await call(client, admin, "GET", "/geo/search", q="Eiffel  Tower")
    assert found.status_code == 200, found.text
    body = found.json()
    assert body["items"][0]["name"] == "Eiffel Tower" and body["cached"] is False
    again = (await call(client, admin, "GET", "/geo/search", q="eiffel tower")).json()
    assert again["cached"] is True and len(transport.requests) == 1
    viewer = await user_as(client, admin, "mapviewer", "viewer")
    assert (await call(client, viewer, "GET", "/geo/search", q="Paris")).status_code == 403
    events = await call(client, admin, "GET", "/admin/audit-events", action="geo.place_search")
    assert events.json()["items"][0]["details"]["query"] == "Eiffel Tower"


async def test_offline_mode_turns_off_tiles_and_search(
    app_paths: AppPaths, clean_database: str, tmp_path: Path
) -> None:
    from tests.helpers import ADMIN_PASSWORD, complete_setup, login_bearer

    settings = make_settings(
        app_paths,
        clean_database,
        collection={"offline_mode": True},
        geo={"tile_url": "https://tiles.example.net/{z}/{x}/{y}.png"},
        server={"serve_frontend": False},
    )
    application = create_app(settings, paths=app_paths)
    async with application.router.lifespan_context(application):
        transport = httpx.ASGITransport(app=application, client=("127.0.0.1", 50000))
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8765"
        ) as client:
            await complete_setup(client, app_paths)
            admin = await login_bearer(client, "admin", ADMIN_PASSWORD)
            response = await call(client, admin, "GET", "/geo/settings")
            assert response.json()["tiles"]["enabled"] is False
            assert response.json()["place_search"] is False
            assert "tiles.example.net" not in response.headers["content-security-policy"]
            refused = await call(client, admin, "GET", "/geo/search", q="Paris")
            assert refused.status_code == 409
