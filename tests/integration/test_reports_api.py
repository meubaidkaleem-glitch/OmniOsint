"""Reports: generated from a case in five formats, citing their evidence,
stored encrypted, readable only by those who can read the case, audited."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid
from typing import Any

import httpx
import pypdf
import pytest
from fastapi import FastAPI

from omniosint.core.config import Settings
from omniosint.core.paths import AppPaths
from omniosint.core.timeutil import utcnow
from omniosint.evidence.service import Provenance, record_observation
from omniosint.indicators.types import EntityType
from omniosint.providers.base import Observation
from tests.helpers import ApiUser, make_settings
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
        reports={"organisation": "Test Org"},
    )


async def prepared_case(
    client: httpx.AsyncClient, app: FastAPI, owner: ApiUser
) -> tuple[dict[str, Any], list[str]]:
    case = await new_case(client, owner, title="Report subject")
    path = f"/investigations/{case['id']}"
    await collect(client, owner, "example.org", case["id"])
    assert await run_jobs(app) >= 1
    real_id = await real_evidence(app, "real.example.com")
    attached = await call(client, owner, "POST", f"{path}/evidence", {"evidence_id": real_id})
    assert attached.status_code == 201, attached.text
    evidence = (await call(client, owner, "GET", f"{path}/evidence")).json()["items"]
    ids = [item["evidence"]["id"] if "evidence" in item else item["id"] for item in evidence]
    finding = await call(
        client,
        owner,
        "POST",
        f"{path}/findings",
        {
            "title": "Name resolves",
            "summary": "The name resolves.",
            "severity": "low",
            "status": "supported",
            "evidence_ids": [real_id],
        },
    )
    assert finding.status_code == 201, finding.text
    candidate = await call(
        client,
        owner,
        "POST",
        f"{path}/findings",
        {"title": "Maybe shared", "summary": "Unclear.", "evidence_ids": [ids[0]]},
    )
    assert candidate.status_code == 201, candidate.text
    return case, ids


async def generate(
    client: httpx.AsyncClient, user: ApiUser, case_id: str, report_type: str, fmt: str, **extra: Any
) -> httpx.Response:
    return await call(
        client,
        user,
        "POST",
        "/reports",
        {"investigation": case_id, "report_type": report_type, "format": fmt, **extra},
    )


async def download(client: httpx.AsyncClient, user: ApiUser, report_id: str) -> httpx.Response:
    return await call(client, user, "GET", f"/reports/{report_id}/download")


async def test_every_type_and_format_cites_evidence_and_matches_its_hash(
    client: httpx.AsyncClient, app: FastAPI, admin: ApiUser
) -> None:
    analyst = await user_as(client, admin, "rep_owner", "analyst")
    case, evidence_ids = await prepared_case(client, app, analyst)

    types = (await call(client, analyst, "GET", "/reports/types")).json()
    assert [item["key"] for item in types["items"]] == [
        "summary",
        "findings",
        "evidence",
        "entities",
        "collection",
    ]
    for kind in types["items"]:
        for fmt in kind["formats"]:
            created = await generate(
                client, analyst, case["case_ref"], kind["key"], fmt["key"], tlp="amber"
            )
            assert created.status_code == 201, created.text
            report = created.json()
            assert report["evidence_count"] == len(evidence_ids)
            assert report["includes_simulated"] is True
            got = await download(client, analyst, report["id"])
            assert got.status_code == 200
            assert got.headers["x-content-sha256"] == report["sha256"]
            assert hashlib.sha256(got.content).hexdigest() == report["sha256"]
            assert "sandbox" in got.headers["content-security-policy"]

    refused = await generate(client, analyst, case["id"], "collection", "stix")
    assert refused.status_code == 422

    listing = (await call(client, analyst, "GET", "/reports", investigation=case["id"])).json()
    by_kind = {(item["report_type"], item["format"]): item for item in listing["items"]}
    assert len(by_kind) == 24

    summary_json = json.loads(
        (await download(client, analyst, by_kind[("summary", "json")]["id"])).content
    )
    refs = {item["id"]: item["ref"] for item in summary_json["evidence"]}
    assert sorted(refs) == sorted(evidence_ids)
    supported = next(item for item in summary_json["findings"] if item["status"] == "supported")
    assert supported["evidence_refs"] == [refs[supported["evidence_ids"][0]]]
    assert any("simulated test data" in text for text in summary_json["notices"])
    assert summary_json["report"]["organisation"] == "Test Org"
    assert all("raw" not in item for item in summary_json["evidence"])

    html = (await download(client, analyst, by_kind[("summary", "html")]["id"])).text
    assert "<script" not in html and "TLP:AMBER" in html
    assert "Supported findings" in html and "Candidate findings" in html
    assert 'href="#E1"' in html

    pdf = pypdf.PdfReader(
        io.BytesIO((await download(client, analyst, by_kind[("findings", "pdf")]["id"])).content)
    )
    text = "".join(page.extract_text() for page in pdf.pages)
    assert "Name resolves" in text and "TLP:AMBER" in text

    rows = list(
        csv.reader(
            io.StringIO(
                (
                    await download(client, analyst, by_kind[("evidence", "csv")]["id"])
                ).content.decode("utf-8-sig")
            )
        )
    )
    assert rows[0][0] == "Ref" and len(rows) == len(evidence_ids) + 1

    bundle = json.loads(
        (await download(client, analyst, by_kind[("summary", "stix")]["id"])).content
    )
    kinds = [item["type"] for item in bundle["objects"]]
    assert bundle["type"] == "bundle"
    assert {"identity", "marking-definition", "observed-data", "note", "grouping"} <= set(kinds)
    assert "indicator" not in kinds
    observed = [item for item in bundle["objects"] if item["type"] == "observed-data"]
    assert {item["x_omniosint_evidence_id"] for item in observed} <= set(evidence_ids)


async def test_access_follows_the_case_and_everything_is_audited(
    client: httpx.AsyncClient, app: FastAPI, admin: ApiUser
) -> None:
    owner = await user_as(client, admin, "rep_case_owner", "analyst")
    outsider = await user_as(client, admin, "rep_outsider", "analyst")
    reader = await user_as(client, admin, "rep_reader", "viewer")
    case, _ = await prepared_case(client, app, owner)
    path = f"/investigations/{case['id']}"
    added = await call(
        client, owner, "PUT", f"{path}/members", {"user": "rep_reader", "role": "viewer"}
    )
    assert added.status_code == 200, added.text

    created = (await generate(client, owner, case["id"], "summary", "html")).json()
    assert (await generate(client, outsider, case["id"], "summary", "html")).status_code == 404
    assert (await download(client, outsider, created["id"])).status_code == 404
    assert (await call(client, outsider, "GET", "/reports")).json()["items"] == []

    # A viewer can generate and read, but cannot delete someone else's report.
    mine = await generate(client, reader, case["id"], "entities", "csv")
    assert mine.status_code == 201, mine.text
    assert (await download(client, reader, created["id"])).status_code == 200
    denied = await call(client, reader, "DELETE", f"/reports/{created['id']}")
    assert denied.status_code == 403
    own = await call(client, reader, "DELETE", f"/reports/{mine.json()['id']}")
    assert own.status_code == 204
    gone = await call(client, owner, "DELETE", f"/reports/{created['id']}")
    assert gone.status_code == 204
    assert (await download(client, owner, created["id"])).status_code == 404

    events = (
        await call(
            client, admin, "GET", "/admin/audit-events", investigation_id=case["id"], limit=200
        )
    ).json()
    actions = [event["action"] for event in events["items"]]
    assert actions.count("report.generated") == 2
    assert "report.downloaded" in actions and actions.count("report.deleted") == 2
    generated = next(e for e in events["items"] if e["action"] == "report.generated")
    assert len(generated["details"]["sha256"]) == 64


async def test_redaction_is_on_by_default(
    client: httpx.AsyncClient, app: FastAPI, admin: ApiUser
) -> None:
    case = await new_case(client, admin, title="Redaction")
    async with app.state.ctx.db.session() as session:
        evidence = await record_observation(
            session,
            Observation(
                kind="analyst.observation",
                entity_type=EntityType.DOMAIN,
                entity_value="leaky.example.com",
                attributes={"api_key": "abcd1234secret", "banner": "token=s3cr3tvalue"},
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
        evidence_id = str(evidence.id)
    attached = await call(
        client,
        admin,
        "POST",
        f"/investigations/{case['id']}/evidence",
        {"evidence_id": evidence_id},
    )
    assert attached.status_code == 201, attached.text
    masked = (await generate(client, admin, case["id"], "evidence", "json")).json()
    body = (await download(client, admin, masked["id"])).text
    assert "abcd1234secret" not in body and "s3cr3tvalue" not in body
    assert masked["parameters"]["redact"] is True
    plain = (await generate(client, admin, case["id"], "evidence", "json", redact=False)).json()
    assert "abcd1234secret" in (await download(client, admin, plain["id"])).text


async def test_retention_purges_old_reports_and_audit_events(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    from datetime import timedelta

    from sqlalchemy import func, select, update

    from omniosint.database.models import AuditEvent, Report
    from omniosint.reporting.service import purge_reports
    from omniosint.workers import housekeeping

    case, _ = await prepared_case(client, app, admin)
    old = (await generate(client, admin, case["id"], "summary", "html")).json()
    new = (await generate(client, admin, case["id"], "findings", "json")).json()
    store = app.state.ctx.intel.report_store
    stray = store.put(b"a file no report refers to").sha256
    long_ago = utcnow() - timedelta(days=400)
    async with app.state.ctx.db.session() as session:
        await session.execute(
            update(Report).where(Report.id == uuid.UUID(old["id"])).values(generated_at=long_ago)
        )
        # Audit rows cannot be updated, so an old one is written as old.
        session.add(
            AuditEvent(
                occurred_at=long_ago,
                category="report",
                action="report.generated",
                outcome="success",
                actor_label="test",
                details={},
            )
        )
        await session.commit()

    async with app.state.ctx.db.session() as session:
        # Unset retention keeps everything; recent stray files are left for an hour.
        assert await purge_reports(session, store, None) == 0
        assert store.exists(stray)
        assert await purge_reports(session, store, 365) == 1
    assert store.exists(new["sha256"]) and not store.exists(old["sha256"])
    gone = await call(client, admin, "GET", f"/reports/{old['id']}")
    assert gone.status_code == 404

    async with app.state.ctx.db.session() as session:
        assert await housekeeping.purge_audit_events(session, None) == 0
        before = await session.scalar(select(func.count()).select_from(AuditEvent))
        assert await housekeeping.purge_audit_events(session, 365) == 1
        after = await session.scalar(select(func.count()).select_from(AuditEvent))
        assert after == before, "one removed, one audit.purged written"
        oldest = await session.scalar(select(func.min(AuditEvent.occurred_at)))
        assert oldest is not None and oldest > long_ago
        actions = set((await session.execute(select(AuditEvent.action))).scalars())
    assert {"audit.purged", "report.purged"} <= actions
