"""Phase 6 end to end: SBOM import, vulnerability and threat profiles, and
findings that keep "product observed" apart from "vulnerability verified".

The app's HTTP client is answered from the cassettes recorded from the live
services (tests/fixtures/providers), so OSV, NVD, KEV, EPSS, CWE and OTX run
through the whole pipeline (API, plan, queue, worker, provider manager,
adapters, evidence store, profiles) without touching the network.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from omniosint.api.app import create_app
from omniosint.core.config import Settings
from omniosint.core.paths import AppPaths
from tests.helpers import ApiUser, make_settings
from tests.integration.test_intelligence_api import CASSETTES, call, collect, facts
from tests.integration.test_investigations_api import (
    new_case,
    real_evidence,
    run_jobs,
    user_as,
)
from tests.replay import replay_client

pytestmark = pytest.mark.integration

# The components match the recorded OSV batch check (osv_sbom_demo).
SBOM: dict[str, Any] = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "metadata": {"component": {"bom-ref": "app", "name": "demo-app", "version": "1.0"}},
    "components": [
        {
            "bom-ref": "lodash",
            "name": "lodash",
            "version": "4.17.20",
            "purl": "pkg:npm/lodash@4.17.20",
        },
        {
            "bom-ref": "markupsafe",
            "name": "MarkupSafe",
            "version": "2.1.5",
            "purl": "pkg:pypi/markupsafe@2.1.5",
        },
        {"bom-ref": "jinja", "name": "Jinja2", "version": "3.1.6", "purl": "pkg:pypi/jinja2@3.1.6"},
        {"bom-ref": "internal", "name": "internal-lib", "version": "0.1"},
    ],
    "dependencies": [
        {"ref": "app", "dependsOn": ["lodash", "jinja"]},
        {"ref": "jinja", "dependsOn": ["markupsafe"]},
    ],
}


@pytest.fixture
def db_settings(app_paths: AppPaths, clean_database: str) -> Settings:
    return make_settings(
        app_paths,
        clean_database,
        collection={"offline_mode": False},
        server={"serve_frontend": False, "max_upload_bytes": 64 * 1024},
    )


@pytest.fixture
async def app(db_settings: Settings, app_paths: AppPaths) -> AsyncIterator[FastAPI]:
    application = create_app(db_settings, paths=app_paths)
    async with application.router.lifespan_context(application):
        client, _transport = replay_client(*CASSETTES)
        application.state.ctx.intel.manager._http = client
        yield application


async def upload(
    client: httpx.AsyncClient, user: ApiUser, content: bytes, **params: Any
) -> httpx.Response:
    return await client.post(
        "/api/v1/software/sboms",
        headers={**user.headers, "Content-Type": "application/json"},
        content=content,
        params=params or None,
    )


async def test_an_sbom_is_imported_as_evidence_and_checked_against_osv(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    imported = await upload(client, admin, json.dumps(SBOM).encode(), file_name="bom.json")
    assert imported.status_code == 201, imported.text
    body = imported.json()
    assert body["format"] == "CycloneDX" and body["name"] == "demo-app 1.0"
    assert (body["components"], body["with_purl"], body["checkable"]) == (4, 3, 3)
    assert body["check_request_id"], body["check_message"]
    assert await run_jobs(app) == 1
    check = await call(client, admin, "GET", f"/collection/requests/{body['check_request_id']}")
    [job] = check.json()["jobs"]
    assert (job["provider_id"], job["capability"]) == ("osv", "osv.sbom"), job
    assert job["status"] == "succeeded", job

    listing = (await call(client, admin, "GET", "/software/sboms")).json()["items"]
    assert [item["sha256"] for item in listing] == [body["sha256"]]
    assert listing[0]["file_name"] == "bom.json" and listing[0]["components"] == 4

    profile = (
        await call(
            client,
            admin,
            "GET",
            f"/intelligence/profiles/{body['document_entity_id']}",
            module="software",
        )
    ).json()
    keys = [item["key"] for item in profile["sections"]]
    assert keys[0] == "sbom", keys
    overview = facts(profile, "sbom")
    assert overview["Format"]["value"].startswith("CycloneDX")
    text = json.dumps(profile)
    assert "pkg:npm/lodash@4.17.20" in text and "CVE-2021-23337" in text
    assert "not verified" in text.lower(), "an affected range is not a verified vulnerability"
    cited = {
        evidence_id
        for item in profile["sections"]
        for fact in item["facts"]
        for evidence_id in fact["evidence_ids"]
    }
    assert cited

    package = await call(
        client,
        admin,
        "GET",
        "/intelligence/profiles",
        module="software",
        value="pkg:npm/lodash@4.17.20",
    )
    assert package.status_code == 200, package.text
    assert "CVE-2021-23337" in package.text

    audit = await call(client, admin, "GET", "/admin/audit-events", action="software.sbom_imported")
    assert audit.json()["items"], "imports are audited"


async def test_sbom_import_refuses_bad_files_and_needs_permission(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    not_json = await upload(client, admin, b"<bom/>")
    assert not_json.status_code == 422 and "JSON" in not_json.text
    empty = await upload(client, admin, json.dumps({**SBOM, "components": []}).encode())
    assert empty.status_code == 422
    too_big = await upload(client, admin, b" " * (64 * 1024 + 1))
    assert too_big.status_code == 413
    viewer = await user_as(client, admin, "vera", "viewer")
    refused = await upload(client, viewer, json.dumps(SBOM).encode())
    assert refused.status_code == 403
    unchecked = await upload(client, admin, json.dumps(SBOM).encode(), check="false")
    assert unchecked.status_code == 201 and unchecked.json()["check_request_id"] is None
    assert await run_jobs(app) == 0, "nothing is sent when the check is off"


async def test_a_vulnerability_profile_is_source_linked(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    await collect(
        app,
        client,
        admin,
        "CVE-2021-44228",
        ["nvd", "cisa_kev", "epss", "cwe", "osv"],
    )
    response = await call(
        client,
        admin,
        "GET",
        "/intelligence/profiles",
        module="vulnerability",
        value="CVE-2021-44228",
    )
    assert response.status_code == 200, response.text
    profile = response.json()
    assert profile["module"]["section"] == "vulnerability"
    for item in profile["sections"]:
        for fact in item["facts"]:
            assert fact["evidence_ids"] or fact.get("derived"), (item["key"], fact)
    text = json.dumps(profile)
    assert "Log4j2" in text and "CWE-502" in text and "2021-12-10" in text
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" in text
    coverage = {item["capability_id"]: item["status"] for item in profile["coverage"]}
    assert {
        coverage[capability]
        for capability in ("nvd.cve", "cisa_kev.cve", "epss.cve", "cwe.cve", "osv.vulnerability")
    } == {"collected"}


async def test_a_threat_profile_keeps_each_providers_verdict(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    await collect(app, client, admin, "example.com", ["otx"])
    profile = (
        await call(
            client, admin, "GET", "/intelligence/profiles", module="threat", value="example.com"
        )
    ).json()
    text = json.dumps(profile)
    assert "AlienVault OTX" in text and "allowlist" in text
    assert "score" not in {item["key"] for item in profile["sections"]}, (
        "verdicts are not combined into a score"
    )


async def test_findings_keep_product_observed_apart_from_vulnerability_verified(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    case = await new_case(client, admin, title="Exposure")
    path = f"/investigations/{case['id']}"
    observed = await real_evidence(app, "www.example.com")
    attached = await call(client, admin, "POST", f"{path}/evidence", {"evidence_id": observed})
    assert attached.status_code == 201

    def finding(**body: Any) -> dict[str, Any]:
        return {"title": "Old web server", "summary": "Banner shows an old version.", **body}

    no_id = await call(
        client,
        admin,
        "POST",
        f"{path}/findings",
        finding(kind="product_observed", evidence_ids=[observed]),
    )
    assert no_id.status_code == 422 and "vulnerability" in no_id.text
    bad_id = await call(
        client,
        admin,
        "POST",
        f"{path}/findings",
        finding(kind="product_observed", vulnerability="log4shell", evidence_ids=[observed]),
    )
    assert bad_id.status_code == 422
    no_evidence = await call(
        client,
        admin,
        "POST",
        f"{path}/findings",
        finding(kind="product_observed", vulnerability="CVE-2021-44228"),
    )
    assert no_evidence.status_code == 422
    created = await call(
        client,
        admin,
        "POST",
        f"{path}/findings",
        finding(kind="product_observed", vulnerability="cve-2021-44228", evidence_ids=[observed]),
    )
    assert created.status_code == 201, created.text
    item = created.json()
    assert item["kind"] == "product_observed" and item["vulnerability"] == "CVE-2021-44228"
    assert item["verified_evidence_ids"] == [] and item["kind_warning"] is None

    # Verified needs evidence an analyst has reviewed as verified.
    upgrade = await call(
        client,
        admin,
        "PATCH",
        f"{path}/findings/{item['id']}",
        {"kind": "vulnerability_verified"},
    )
    assert upgrade.status_code == 422 and "reviewed as verified" in upgrade.text
    review = await call(
        client,
        admin,
        "POST",
        f"{path}/evidence/{observed}/reviews",
        {"status": "verified", "rationale": "Confirmed with the owner's patch records."},
    )
    assert review.status_code == 201, review.text
    upgrade = await call(
        client,
        admin,
        "PATCH",
        f"{path}/findings/{item['id']}",
        {"kind": "vulnerability_verified"},
    )
    assert upgrade.status_code == 200, upgrade.text
    assert upgrade.json()["verified_evidence_ids"] == [observed]

    # The last basis cannot be uncited; a later review that withdraws it is shown.
    uncite = await call(
        client, admin, "DELETE", f"{path}/findings/{item['id']}/evidence/{observed}"
    )
    assert uncite.status_code in (409, 422), uncite.text
    downgrade = await call(
        client,
        admin,
        "POST",
        f"{path}/evidence/{observed}/reviews",
        {"status": "disputed", "rationale": "The patch records were for another host."},
    )
    assert downgrade.status_code == 201, downgrade.text
    findings = (await call(client, admin, "GET", f"{path}/findings")).json()["items"]
    [current] = findings
    assert current["kind"] == "vulnerability_verified"
    assert current["kind_warning"], "a verified finding whose basis was withdrawn says so"

    general = await call(client, admin, "POST", f"{path}/findings", finding())
    assert general.status_code == 201 and general.json()["kind"] == "general"
    assert general.json()["vulnerability"] is None


def test_sbom_import_from_the_command_line(tmp_path: Path, clean_database: str) -> None:
    from tests.integration.test_cli import cli_env, run_cli
    from tests.integration.test_collection_cli import as_json

    env = cli_env(tmp_path, clean_database)
    path = tmp_path / "bom.json"
    path.write_text(json.dumps(SBOM), encoding="utf-8")
    imported = run_cli("sbom", "import", str(path), "--json", env=env)
    assert imported.returncode == 0, imported.stdout + imported.stderr
    summary = as_json(imported)
    assert summary["components"] == 4 and summary["checkable"] == 3
    # The command line runs in offline mode here: nothing is sent, and it says so.
    assert summary["check_request"] is None and "offline" in str(summary["note"]).lower()
    shown = run_cli("profile", str(summary["sha256"]), "--type", "document", env=env)
    assert shown.returncode == 0, shown.stdout + shown.stderr
    assert "demo-app" in shown.stdout and "lodash" in shown.stdout
    bad = tmp_path / "bad.json"
    bad.write_text("<bom/>", encoding="utf-8")
    refused = run_cli("sbom", "import", str(bad), env=env)
    assert refused.returncode != 0 and "JSON" in refused.stderr
