"""Report documents and their five renderings, without a database: evidence
references, simulated labels, redaction, TLP, escaping, CSV formula cells,
the PDF's structure and the STIX 2.1 bundle."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

import pypdf
import pytest

from omniosint.reporting import stix
from omniosint.reporting.csv_writer import neutralise
from omniosint.reporting.document import ReportOptions, build_document
from omniosint.reporting.pdf_writer import text_width, wrap
from omniosint.reporting.service import render
from omniosint.reporting.types import REPORT_TYPES


def case_export() -> dict[str, Any]:
    ev = []
    for i, (t, v, obs) in enumerate(
        [
            ("domain", "example.org", "dns"),
            ("ip_address", "93.184.216.34", "geo"),
            ("email", "a@example.org", "breach"),
            ("asn", "AS15133", "bgp"),
            ("file_hash", "d41d8cd98f00b204e9800998ecf8427e", "hash"),
            ("phone", "+441234", "carrier"),
            ("vulnerability", "CVE-2024-1234", "nvd"),
            ("organization", "\u041f\u0440\u0438\u043c\u0435\u0440 \u041e\u041e\u041e", "registry"),
        ]
    ):
        ev.append(
            {
                "id": f"00000000-0000-0000-0000-00000000000{i}",
                "attached": "collected",
                "entity": {"type": t, "value": v},
                "observation": obs,
                "source": "simulated",
                "source_name": "Simulated",
                "provider_object_id": None,
                "source_url": "https://example.org/x" if i == 0 else None,
                "collected_at": f"2026-12-26T08:00:0{i}+00:00",
                "observed_at": None,
                "normalized": {
                    "records": [{"type": "A", "value": "1.2.3.4"}],
                    "api_key": "secret123",
                    "note": "token=abc =cmd",
                },
                "content_hash": "ab" * 32,
                "raw_sha256": None,
                "transformation_history": [],
                "verification": "unreviewed",
                "reviews": [],
                "simulated": i % 2 == 0,
            }
        )
    export = {
        "investigation": {
            "id": "c1",
            "case_ref": "OMNI-2026-0001",
            "title": "Test case",
            "description": "Desc",
            "objective": "Obj",
            "status": "running",
            "tags": ["x"],
            "created_at": "2026-12-25T00:00:00+00:00",
            "updated_at": "2026-12-26T00:00:00+00:00",
            "counts": {"indicators": 1, "evidence": 8, "findings": 2, "requests": 1},
        },
        "members": [
            {"username": "admin", "display_name": "Morgan", "role": "owner", "assignee": True}
        ],
        "scopes": [],
        "indicators": [
            {
                "id": "i1",
                "type": "domain",
                "value": "example.org",
                "display": "example.org",
                "added_at": "2026-12-25T00:00:00+00:00",
            }
        ],
        "collection": {
            "requests": [
                {
                    "id": "r1",
                    "indicator_type": "domain",
                    "indicator": "example.org",
                    "mode": "passive",
                    "strategy": "x",
                    "status": "completed",
                    "simulated": True,
                    "created_at": "2026-12-25T00:00:00+00:00",
                    "finished_at": None,
                    "plan": {},
                }
            ],
            "jobs": [
                {
                    "id": "j1",
                    "request_id": "r1",
                    "provider": "simulated",
                    "capability": "dns",
                    "active": False,
                    "status": "failed",
                    "attempts": 2,
                    "error": {"message": "timeout"},
                    "outcome": None,
                    "created_at": "x",
                    "finished_at": "2026-12-25T00:00:00+00:00",
                }
            ],
        },
        "evidence": ev,
        "findings": [
            {
                "id": "f1",
                "title": "Domain resolves",
                "summary": "It resolves.",
                "category": "x",
                "severity": "low",
                "status": "supported",
                "evidence_ids": [ev[0]["id"], ev[1]["id"]],
                "cites_simulated_evidence": True,
                "kind": "general",
                "vulnerability": None,
                "verified_evidence_ids": [],
                "kind_warning": None,
                "created_at": "2026-12-25T00:00:00+00:00",
            },
            {
                "id": "f2",
                "title": "Maybe vuln",
                "summary": "",
                "category": "x",
                "severity": "high",
                "status": "candidate",
                "evidence_ids": [ev[6]["id"]],
                "cites_simulated_evidence": False,
                "kind": "product_observed",
                "vulnerability": {"cve": "CVE-2024-1234"},
                "verified_evidence_ids": [],
                "kind_warning": None,
                "created_at": "2026-12-25T00:00:00+00:00",
            },
        ],
        "notes": [],
    }
    return export


def document(report_type: str = "summary", **options: Any) -> dict[str, Any]:
    return build_document(
        case_export(),
        report_type,
        ReportOptions(**{"tlp": "amber", "organisation": "Acme", **options}),
        generated_at="2026-12-26T09:00:00+00:00",
        generated_by="admin",
        app_version="0.13.0",
    )


def test_evidence_references_and_simulated_notice() -> None:
    doc = document()
    refs = [item["ref"] for item in doc["evidence"]]
    assert refs == [f"E{n}" for n in range(1, len(refs) + 1)]
    by_id = {item["id"]: item["ref"] for item in doc["evidence"]}
    for finding in doc["findings"]:
        assert finding["evidence_refs"] == [by_id[i] for i in finding["evidence_ids"]]
    assert doc["counts"]["simulated_evidence"] == 4
    assert any("simulated test data" in notice for notice in doc["notices"])
    # Candidate findings are kept apart from supported ones.
    ids = [section["id"] for section in doc["sections"]]
    assert "findings-supported" in ids and "findings-open" in ids


def test_redaction_is_the_default_and_can_be_turned_off() -> None:
    masked = json.dumps(document("evidence")["evidence"])
    assert "secret123" not in masked and "token=abc" not in masked
    plain = json.dumps(document("evidence", redact=False)["evidence"])
    assert "secret123" in plain


@pytest.mark.parametrize("report_type", sorted(REPORT_TYPES))
def test_every_type_renders_in_its_formats(report_type: str) -> None:
    doc = document(report_type)
    for fmt in REPORT_TYPES[report_type].formats:
        content = render(doc, fmt)
        assert content, (report_type, fmt)


def test_html_escapes_everything_and_forbids_scripts() -> None:
    export = case_export()
    export["investigation"]["title"] = "<script>alert(1)</script>"
    doc = build_document(
        export,
        "summary",
        ReportOptions(tlp="red"),
        generated_at="2026-12-26T09:00:00+00:00",
        generated_by="admin",
        app_version="0.13.0",
    )
    html = render(doc, "html").decode()
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "default-src 'none'" in html
    assert "TLP:RED" in html


def test_csv_cells_cannot_run_as_formulas() -> None:
    for dangerous in ("=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx"):
        assert neutralise(dangerous).startswith("'")
    assert neutralise("plain") == "plain" and neutralise(None) == ""
    content = render(document("evidence"), "csv")
    assert content.startswith(b"\xef\xbb\xbf") and b"\r\n" in content
    rows = list(csv.reader(io.StringIO(content.decode("utf-8-sig"))))
    assert rows[0][0] == "Ref" and rows[1][0] == "E1"


def test_pdf_has_every_page_marked_and_numbered() -> None:
    pdf = render(document("evidence"), "pdf")
    reader = pypdf.PdfReader(io.BytesIO(pdf))
    pages = [page.extract_text() for page in reader.pages]
    assert len(pages) >= 1
    for number, text in enumerate(pages, 1):
        assert "TLP:AMBER" in text
        assert f"page {number} of {len(pages)}" in text
    assert "E1" in "".join(pages)
    # Text that Helvetica cannot draw is replaced and the report says so.
    assert "appear as ?" in pages[0]


def test_wrapping_respects_the_width() -> None:
    lines = wrap("word " * 200 + "x" * 300, "F1", 10, 200)
    assert all(text_width(line, "F1", 10) <= 200.01 for line in lines)
    assert "".join(lines).replace(" ", "") == ("word" * 200 + "x" * 300)


def test_stix_bundle_uses_deterministic_ids_and_never_indicators() -> None:
    bundle = json.loads(render(document(), "stix"))
    assert bundle["type"] == "bundle"
    kinds = {item["type"] for item in bundle["objects"]}
    assert "indicator" not in kinds
    assert {"grouping", "identity", "observed-data", "note", "marking-definition"} <= kinds
    domain = next(item for item in bundle["objects"] if item["type"] == "domain-name")
    assert domain["id"] == stix.sco_id("domain-name", {"value": "example.org"})
    marking = "marking-definition--" + stix.TLP_MARKINGS["amber"][0]
    for item in bundle["objects"]:
        if item["type"] not in ("marking-definition", "identity") and "created" in item:
            assert marking in item.get("object_marking_refs", []), item["type"]
    observed = [item for item in bundle["objects"] if item["type"] == "observed-data"]
    assert any(item.get("x_omniosint_simulated") for item in observed)
