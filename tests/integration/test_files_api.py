"""Phase 9 end to end: submitting images and documents.

The samples are built in memory (``tests/file_samples.py``). OCR uses a
stand-in Tesseract that prints a fixed reading, so the result does not depend
on whether Tesseract is installed where the tests run.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from omniosint.api.app import create_app
from omniosint.core.config import Settings
from omniosint.core.paths import AppPaths
from tests import file_samples as samples
from tests.helpers import ApiUser, make_settings, stand_in_tool
from tests.integration.test_investigations_api import call, new_case, user_as

pytestmark = pytest.mark.integration


@pytest.fixture
def db_settings(app_paths: AppPaths, clean_database: str, tmp_path: Path) -> Settings:
    reading = tmp_path / "ocr.txt"
    reading.write_text("Call 0800 or write to help@example.org\n", encoding="utf-8")
    tesseract = stand_in_tool(
        tmp_path, "tesseract", record_to=tmp_path / "ocr_calls", outputs={"": reading}
    )
    return make_settings(
        app_paths,
        clean_database,
        files={"tesseract_path": str(tesseract)},
        server={"serve_frontend": False, "max_upload_bytes": 2 * 1024 * 1024},
    )


@pytest.fixture
async def app(db_settings: Settings, app_paths: AppPaths) -> AsyncIterator[FastAPI]:
    application = create_app(db_settings, paths=app_paths)
    async with application.router.lifespan_context(application):
        yield application


async def submit(
    client: httpx.AsyncClient, user: ApiUser, content: bytes, **params: Any
) -> httpx.Response:
    return await client.post(
        "/api/v1/files",
        headers={**user.headers, "Content-Type": "application/octet-stream"},
        content=content,
        params=params or None,
    )


async def test_a_photo_is_recorded_with_its_stated_location_and_similar_images(
    client: httpx.AsyncClient, admin: ApiUser
) -> None:
    case = await new_case(client, admin, title="Photos")
    first = await submit(
        client,
        admin,
        samples.photo_with_gps(),
        file_name="C:\\photos\\beach.jpg",
        investigation_id=case["id"],
    )
    assert first.status_code == 201, first.text
    photo = first.json()
    assert photo["entity_type"] == "image" and photo["file_name"] == "beach.jpg"
    assert photo["metadata"]["camera_make"] == "ExampleCam"
    assert photo["location"]["latitude"] == 51.5 and photo["location"]["longitude"] == -0.1275
    assert any("not proof that any person was there" in item for item in photo["caveats"])
    assert photo["ocr"]["status"] == "done"
    assert {item["value"] for item in photo["mentions"]} == {"help@example.org"}
    assert photo["similar"] == []

    copy = await submit(
        client, admin, samples.similar_copy(), file_name="copy.png", investigation_id=case["id"]
    )
    assert copy.status_code == 201, copy.text
    [similar] = copy.json()["similar"]
    assert similar["sha256"] == photo["sha256"] and similar["distance"] <= 8
    assert similar["entity_id"] == photo["entity_id"]
    assert any("not proof of identity" in item for item in copy.json()["caveats"])
    other = await submit(client, admin, samples.unrelated_image(), ocr="false")
    assert other.status_code == 201 and other.json()["similar"] == []
    assert other.json()["ocr"]["status"] == "skipped"

    graph = (await call(client, admin, "GET", f"/graph/investigations/{case['id']}")).json()
    edges = {edge["type"]: edge for edge in graph["edges"]}
    assert edges["visually_similar_to"]["inferred"] is True
    assert edges["visually_similar_to"]["status"] == "candidate"
    assert edges["embedded_location"]["status"] != "verified"
    location = next(node for node in graph["nodes"] if node["type"] == "geographic_location")
    assert location["label"] == "51.5,-0.1275" or "51.5" in location["label"]

    detail = await call(client, admin, "GET", f"/files/{photo['sha256']}")
    assert detail.status_code == 200 and detail.json()["image"]["hashes"]["phash"]
    listed = (await call(client, admin, "GET", "/files", kind="image")).json()["items"]
    assert len(listed) == 3 and any(item["has_location"] for item in listed)


async def test_documents_yield_text_mentions_links_and_flags(
    client: httpx.AsyncClient, admin: ApiUser
) -> None:
    word = await submit(client, admin, samples.docx(macros=True), file_name="plan.docx")
    assert word.status_code == 201, word.text
    body = word.json()
    assert body["entity_type"] == "document" and body["format"] == "Word document"
    assert body["flags"]["macros"] is True
    assert body["metadata"]["author"] == "Author A"
    assert {item["value"] for item in body["mentions"]} >= {"ops@example.org", "CVE-2024-3094"}
    assert body["links"] == ["https://intranet.example.com/plan"]
    assert body["ocr"]["status"] == "skipped"

    message = await submit(client, admin, samples.email_message(), file_name="invoice.eml")
    assert message.status_code == 201, message.text
    assert message.json()["attachments"][0]["name"] == "invoice.pdf"
    report = await submit(client, admin, samples.pdf(), file_name="q1.pdf")
    assert report.status_code == 201 and report.json()["metadata"]["pages"] == 1
    assert "198.51.100.7" in {item["value"] for item in report.json()["mentions"]}


@pytest.mark.parametrize(
    "content",
    [samples.EXECUTABLE, samples.zip_archive(), samples.zip_bomb_docx(), b""],
    ids=["executable", "archive", "zip-bomb", "empty"],
)
async def test_unsafe_files_are_refused_and_not_stored(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser, content: bytes
) -> None:
    refused = await submit(client, admin, content, file_name="x.docx")
    assert refused.status_code == 422, refused.text
    assert (await call(client, admin, "GET", "/files")).json()["items"] == []
    root = app.state.ctx.intel.store.root
    assert [path for path in root.rglob("*") if path.is_file()] == []
    if content:
        events = await call(client, admin, "GET", "/admin/audit-events", action="files.refused")
        [event] = events.json()["items"]
        assert event["outcome"] == "failure" and event["details"]["reason"]


async def test_access_follows_permissions_and_cases(
    client: httpx.AsyncClient, admin: ApiUser
) -> None:
    viewer = await user_as(client, admin, "fileviewer", "viewer")
    assert (await submit(client, viewer, samples.pdf())).status_code == 403
    owner = await user_as(client, admin, "fileowner", "analyst")
    other = await user_as(client, admin, "fileother", "analyst")
    case = await new_case(client, owner, title="Private photos")
    first = await submit(client, owner, samples.photo_with_gps(), investigation_id=case["id"])
    assert first.status_code == 201, first.text
    sha256 = first.json()["sha256"]
    # The other analyst cannot see the case's file, nor learn of it through similarity.
    assert (await call(client, other, "GET", f"/files/{sha256}")).status_code == 404
    copy = await submit(client, other, samples.similar_copy())
    assert copy.status_code == 201 and copy.json()["similar"] == []
    assert (await call(client, owner, "GET", f"/files/{sha256}")).status_code == 200


async def test_status_reports_ocr_and_limits(client: httpx.AsyncClient, admin: ApiUser) -> None:
    status = (await call(client, admin, "GET", "/files/status")).json()
    assert status["ocr_available"] is True and status["max_upload_bytes"] == 2 * 1024 * 1024
    assert status["formats"]


async def test_profiles_choose_the_module_by_evidence(
    client: httpx.AsyncClient, admin: ApiUser
) -> None:
    word = (await submit(client, admin, samples.docx(macros=True), file_name="plan.docx")).json()
    profile = (
        await call(client, admin, "GET", f"/intelligence/profiles/{word['entity_id']}")
    ).json()
    assert profile["module"]["key"] == "file"
    sections = {section["key"]: section for section in profile["sections"]}
    facts = {fact["label"]: fact["value"] for fact in sections["file"]["facts"]}
    assert facts["Contains macros"] == "Yes"
    stated = {fact["label"]: fact["value"] for fact in sections["metadata"]["facts"]}
    assert stated["Author (as stated)"] == "Author A"
    assert "identifies no one" in " ".join(profile["caveats"])


def test_the_command_line_reads_a_file(tmp_path: Path, clean_database: str) -> None:
    from tests.integration.test_cli import cli_env, run_cli
    from tests.integration.test_collection_cli import as_json

    env = cli_env(tmp_path, clean_database)
    env["OMNIOSINT_FILES__TESSERACT_PATH"] = str(tmp_path / "no-tesseract")
    photo = tmp_path / "photo.jpg"
    photo.write_bytes(samples.photo_with_gps())
    read = run_cli("file", "analyse", str(photo), "--json", env=env)
    assert read.returncode == 0, read.stdout + read.stderr
    summary = as_json(read)
    assert summary["location"]["latitude"] == 51.5 and summary["ocr"] == "not_installed"
    shown = run_cli("profile", summary["sha256"], "--type", "image", env=env)
    assert shown.returncode == 0, shown.stdout + shown.stderr
    assert "ExampleCam" in shown.stdout and "not proof" in shown.stdout
    bad = tmp_path / "tool.exe"
    bad.write_bytes(samples.EXECUTABLE)
    refused = run_cli("file", "analyse", str(bad), env=env)
    assert refused.returncode != 0 and "Executable" in refused.stderr
    status = run_cli("file", "status", env=env)
    assert status.returncode == 0 and "Not installed" in status.stdout
