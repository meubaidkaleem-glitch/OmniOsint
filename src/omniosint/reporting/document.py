"""Builds a report document from a case export.

The document is format-neutral: sections made of paragraphs, fact lists,
tables and items. The HTML and PDF writers render it, the JSON format is the
document itself, and the CSV format is its main table. Nothing is added that
the case does not hold: every statement about a finding or an entity points at
evidence references (E1, E2, ...) listed in the same report with their
identifiers and hashes.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from omniosint.ai.redaction import mask
from omniosint.reporting.types import REPORT_TYPES

DOCUMENT_FORMAT = "omniosint-report"
DOCUMENT_VERSION = 1

_STATUS_LABELS = {
    "supported": "Supported",
    "candidate": "Candidate",
    "needs_review": "Needs review",
    "rejected": "Rejected",
}
_KIND_LABELS = {
    "general": "General",
    "product_observed": "Vulnerable product observed (not verified)",
    "vulnerability_verified": "Vulnerability verified",
}
_MAX_FACTS = 40
_MAX_VALUE = 300


@dataclass(frozen=True, slots=True)
class ReportOptions:
    tlp: str | None = None
    redact: bool = True
    include_notes: bool = False
    include_rejected: bool = False
    include_details: bool = True
    organisation: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "tlp": self.tlp,
            "redact": self.redact,
            "include_notes": self.include_notes,
            "include_rejected": self.include_rejected,
            "include_details": self.include_details,
        }


# --------------------------------------------------------------------------- helpers
def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list | tuple):
        return ", ".join(_text(item) for item in value)
    if isinstance(value, dict):
        return ", ".join(f"{key}: {_text(item)}" for key, item in value.items())
    text = str(value)
    return text if len(text) <= _MAX_VALUE else text[: _MAX_VALUE - 1] + "…"


def flatten(value: Any, prefix: str = "", limit: int = _MAX_FACTS) -> list[list[str]]:
    """``value`` as ``[key path, text]`` pairs, at most ``limit`` of them."""
    pairs: list[list[str]] = []

    def walk(item: Any, path: str) -> None:
        if len(pairs) > limit:
            return
        if isinstance(item, dict):
            if not item:
                return
            for key, child in item.items():
                walk(child, f"{path}.{key}" if path else str(key))
        elif isinstance(item, list) and item and any(isinstance(x, dict | list) for x in item):
            for index, child in enumerate(item):
                walk(child, f"{path}[{index}]")
        elif item not in (None, "", []):
            pairs.append([path or "value", _text(item)])

    walk(value, prefix)
    if len(pairs) > limit:
        pairs = [*pairs[:limit], ["…", "further values are in the JSON report"]]
    return pairs


def _day(value: str | None) -> str:
    return value[:19].replace("T", " ") + " UTC" if value else ""


def _paragraph(text: str) -> dict[str, Any]:
    return {"kind": "paragraph", "text": text}


def _notice(text: str) -> dict[str, Any]:
    return {"kind": "notice", "text": text}


def _facts(items: list[list[str]]) -> dict[str, Any]:
    return {"kind": "facts", "items": [item for item in items if item[1]]}


def _table(columns: list[str], rows: list[list[str]], mono: tuple[int, ...] = ()) -> dict[str, Any]:
    return {"kind": "table", "columns": columns, "rows": rows, "mono": list(mono)}


def _refs(refs: list[str], label: str = "Evidence") -> dict[str, Any]:
    return {"kind": "refs", "label": label, "refs": refs}


def _section(key: str, title: str, blocks: list[dict[str, Any]]) -> dict[str, Any]:
    return {"id": key, "title": title, "blocks": blocks}


# --------------------------------------------------------------------------- builder
class _Builder:
    def __init__(self, export: dict[str, Any], options: ReportOptions) -> None:
        self.export = export
        self.options = options
        evidence = export.get("evidence", [])
        if options.redact:
            evidence = [{**item, "normalized": mask(item.get("normalized"))} for item in evidence]
        self.evidence = evidence
        self.refs = {item["id"]: f"E{index}" for index, item in enumerate(evidence, start=1)}
        findings = export.get("findings", [])
        if not options.include_rejected:
            findings = [item for item in findings if item.get("status") != "rejected"]
        self.findings = findings
        self.simulated = sum(1 for item in evidence if item.get("simulated"))

    # ------------------------------------------------------------ shared parts
    def ref_list(self, ids: list[str]) -> list[str]:
        known = [self.refs[item] for item in ids if item in self.refs]
        return sorted(known, key=lambda ref: int(ref[1:]))

    def notices(self) -> list[str]:
        notes = []
        counts = self.export["investigation"].get("counts", {})
        if self.simulated:
            notes.append(
                f"{self.simulated} of the evidence records cited here are simulated test data "
                "from the simulated provider. They are not real findings."
            )
        total = counts.get("evidence")
        if isinstance(total, int) and total > len(self.evidence):
            notes.append(
                f"The case holds {total} evidence records; this report lists the "
                f"{len(self.evidence)} most recently collected."
            )
        if self.options.redact:
            notes.append(
                "Values that look like credentials (keys, tokens, passwords) are masked. "
                "Raw provider responses are not included; their SHA-256 hashes are."
            )
        return notes

    def overview(self) -> dict[str, Any]:
        case = self.export["investigation"]
        counts = case.get("counts", {})
        members = ", ".join(
            f"{item['display_name'] or item['username']} ({item['role']})"
            for item in self.export.get("members", [])
        )
        blocks = [
            _facts(
                [
                    ["Reference", case.get("case_ref", "")],
                    ["Title", case.get("title", "")],
                    ["Status", str(case.get("status", "")).replace("_", " ")],
                    ["Objective", _text(case.get("objective"))],
                    ["Created", _day(case.get("created_at"))],
                    ["Last changed", _day(case.get("updated_at"))],
                    ["Members", members],
                    ["Tags", _text(case.get("tags"))],
                    [
                        "Counts",
                        f"{counts.get('indicators', 0)} indicators, "
                        f"{counts.get('evidence', 0)} evidence records, "
                        f"{counts.get('findings', 0)} findings, "
                        f"{counts.get('requests', 0)} collection requests",
                    ],
                ]
            )
        ]
        if case.get("description"):
            blocks.append(_paragraph(str(case["description"])))
        return _section("overview", "Overview", blocks)

    def scope(self) -> dict[str, Any] | None:
        scopes = self.export.get("scopes", [])
        if not scopes:
            return None
        rows = [
            [
                item["name"],
                item["mode"],
                _text(item.get("authorized_by")),
                _text(item.get("authorization_reference")),
                f"{_day(item.get('valid_from'))} to {_day(item.get('valid_until'))}",
                "revoked" if item.get("revoked_at") else "",
            ]
            for item in scopes
        ]
        return _section(
            "scope",
            "Scope",
            [
                _paragraph("Active work in this case was allowed only inside these scopes."),
                _table(["Scope", "Mode", "Authorised by", "Reference", "Valid", ""], rows),
            ],
        )

    def indicators(self) -> dict[str, Any]:
        items = self.export.get("indicators", [])
        rows = [
            [item["type"], item.get("display") or item["value"], _day(item.get("added_at"))]
            for item in items
        ]
        blocks: list[dict[str, Any]] = (
            [_table(["Type", "Indicator", "Added"], rows, mono=(1,))]
            if rows
            else [_paragraph("The case has no indicators.")]
        )
        return _section("indicators", "Indicators", blocks)

    def finding_item(self, finding: dict[str, Any], detailed: bool) -> dict[str, Any]:
        refs = self.ref_list(finding.get("evidence_ids", []))
        badges = [
            _STATUS_LABELS.get(finding["status"], finding["status"]),
            f"Severity {finding['severity']}",
        ]
        if finding.get("kind") and finding["kind"] != "general":
            badges.append(_KIND_LABELS.get(finding["kind"], finding["kind"]))
        blocks: list[dict[str, Any]] = []
        if finding.get("summary"):
            blocks.append(_paragraph(str(finding["summary"])))
        if finding.get("vulnerability"):
            blocks.append(_facts([["Vulnerability", _text(finding["vulnerability"])]]))
        if refs:
            blocks.append(_refs(refs))
        else:
            blocks.append(_notice("This finding cites no evidence listed in this report."))
        verified = self.ref_list(finding.get("verified_evidence_ids", []))
        if verified:
            blocks.append(_refs(verified, "Verified by"))
        if finding.get("cites_simulated_evidence"):
            blocks.append(_notice("It cites simulated test data; it is not a real finding."))
        if finding.get("kind_warning"):
            blocks.append(_notice(str(finding["kind_warning"])))
        if detailed:
            by_id = {item["id"]: item for item in self.evidence}
            for evidence_id in finding.get("evidence_ids", []):
                if evidence_id in by_id:
                    blocks.append(self.evidence_item(by_id[evidence_id], nested=True))
        return {
            "kind": "item",
            "title": finding["title"],
            "badges": badges,
            "blocks": blocks,
            "anchor": f"F-{finding['id']}",
        }

    def findings_sections(self, detailed: bool) -> list[dict[str, Any]]:
        groups: list[tuple[str, str, tuple[str, ...], str]] = [
            (
                "findings-supported",
                "Supported findings",
                ("supported",),
                "Findings an analyst marked as supported by the evidence they cite.",
            ),
            (
                "findings-open",
                "Candidate findings",
                ("candidate", "needs_review"),
                "Hypotheses not yet supported: candidates and findings waiting for review. "
                "They are not conclusions.",
            ),
        ]
        if self.options.include_rejected:
            groups.append(
                (
                    "findings-rejected",
                    "Rejected findings",
                    ("rejected",),
                    "Findings an analyst rejected, listed for completeness.",
                )
            )
        sections = []
        for key, title, statuses, intro in groups:
            chosen = [item for item in self.findings if item["status"] in statuses]
            blocks: list[dict[str, Any]] = [_paragraph(intro)]
            if chosen:
                blocks.extend(self.finding_item(item, detailed) for item in chosen)
            else:
                blocks.append(_paragraph("None."))
            sections.append(_section(key, title, blocks))
        return sections

    def evidence_item(self, item: dict[str, Any], *, nested: bool = False) -> dict[str, Any]:
        ref = self.refs[item["id"]]
        badges = [item.get("verification") or "unreviewed"]
        if item.get("simulated"):
            badges.append("Simulated test data")
        facts = [
            ["Entity", f"{item['entity']['type']}: {item['entity']['value']}"],
            ["Observation", item.get("observation", "")],
            ["Source", item.get("source_name") or item.get("source", "")],
            ["Source address", _text(item.get("source_url"))],
            ["Collected", _day(item.get("collected_at"))],
            ["Observed", _day(item.get("observed_at"))],
            ["Evidence id", item["id"]],
            ["Content SHA-256", _text(item.get("content_hash"))],
            ["Raw response SHA-256", _text(item.get("raw_sha256"))],
        ]
        blocks: list[dict[str, Any]] = [_facts(facts)]
        if self.options.include_details:
            details = flatten(item.get("normalized"))
            if details:
                blocks.append(_table(["Field", "Value"], details, mono=(0,)))
        reviews = item.get("reviews") or []
        if reviews:
            blocks.append(
                _table(
                    ["Review", "By", "When", "Rationale"],
                    [
                        [
                            review["status"],
                            _text(review.get("reviewer")),
                            _day(review.get("reviewed_at")),
                            _text(review.get("rationale")),
                        ]
                        for review in reviews
                    ],
                )
            )
        return {
            "kind": "item",
            "title": f"{ref} · {item['entity']['value']} ({item.get('observation', '')})",
            "badges": badges,
            "blocks": blocks,
            "anchor": None if nested else ref,
        }

    def register_rows(self) -> list[list[str]]:
        return [
            [
                self.refs[item["id"]],
                item["entity"]["type"],
                item["entity"]["value"],
                item.get("observation", ""),
                item.get("source_name") or item.get("source", ""),
                _day(item.get("collected_at")),
                item.get("verification") or "unreviewed",
                "yes" if item.get("simulated") else "",
            ]
            for item in self.evidence
        ]

    REGISTER_COLUMNS = [
        "Ref",
        "Entity type",
        "Entity",
        "Observation",
        "Source",
        "Collected",
        "Verification",
        "Simulated",
    ]

    def register(self) -> dict[str, Any]:
        blocks: list[dict[str, Any]] = [
            _paragraph(
                "Each reference names one evidence record: what one source returned about one "
                "entity at one time. Identifiers and hashes are in the evidence register report "
                "and the JSON format."
            )
        ]
        rows = self.register_rows()
        if rows:
            blocks.append(_table(self.REGISTER_COLUMNS, rows, mono=(0, 2)))
        else:
            blocks.append(_paragraph("No evidence is attached to the case."))
        return _section("evidence", "Evidence register", blocks)

    def entity_rows(self) -> list[list[str]]:
        grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for item in self.evidence:
            grouped[(item["entity"]["type"], item["entity"]["value"])].append(item)
        rows = []
        for (kind, value), items in sorted(grouped.items()):
            times = sorted(item["collected_at"] for item in items if item.get("collected_at"))
            sources = sorted({item.get("source_name") or item.get("source", "") for item in items})
            rows.append(
                [
                    kind,
                    value,
                    str(len(items)),
                    ", ".join(sources),
                    _day(times[0]) if times else "",
                    _day(times[-1]) if times else "",
                    ", ".join(self.ref_list([item["id"] for item in items])[:12]),
                ]
            )
        return rows

    ENTITY_COLUMNS = ["Type", "Entity", "Records", "Sources", "First", "Last", "Evidence"]

    def method(self) -> dict[str, Any]:
        jobs = self.export.get("collection", {}).get("jobs", [])
        requests = self.export.get("collection", {}).get("requests", [])
        sources = sorted({item.get("source_name") or item["source"] for item in self.evidence})
        failed = [job for job in jobs if job.get("status") == "failed"]
        active = [job for job in jobs if job.get("active")]
        blocks = [
            _paragraph(
                f"{len(requests)} collection requests ran {len(jobs)} lookups"
                + (f", {len(active)} of them active (inside a recorded scope)" if active else "")
                + f". {len(failed)} lookups failed; the collection log report lists why."
            ),
            _facts([["Sources in the evidence", ", ".join(sources) or "none"]]),
            _paragraph(
                "This report states what the listed sources returned at the times shown. A "
                "source can be wrong, out of date or incomplete, and the absence of a record "
                "is not evidence that something does not exist. Findings are an analyst's "
                "reading of the evidence they cite; candidates are hypotheses."
            ),
        ]
        return _section("method", "Method and limitations", blocks)

    def notes(self) -> dict[str, Any] | None:
        notes = self.export.get("notes", [])
        if not self.options.include_notes or not notes:
            return None
        blocks: list[dict[str, Any]] = [
            {
                "kind": "item",
                "title": f"{_text(note.get('author'))}, {_day(note.get('created_at'))}",
                "badges": [str(note.get("about", ""))],
                "blocks": [_paragraph(str(note.get("body", "")))],
                "anchor": None,
            }
            for note in notes
        ]
        return _section("notes", "Analyst notes", blocks)

    def collection_sections(self) -> tuple[list[dict[str, Any]], list[list[str]]]:
        collection = self.export.get("collection", {})
        requests = collection.get("requests", [])
        jobs = collection.get("jobs", [])
        request_rows = [
            [
                item["indicator_type"],
                item["indicator"],
                item["mode"],
                item["status"],
                _day(item.get("created_at")),
                _day(item.get("finished_at")),
                "yes" if item.get("simulated") else "",
            ]
            for item in requests
        ]
        indicator_of = {item["id"]: item["indicator"] for item in requests}
        job_rows = [
            [
                indicator_of.get(job["request_id"], ""),
                job["provider"],
                job["capability"],
                "active" if job.get("active") else "passive",
                job["status"],
                str(job.get("attempts", "")),
                _text((job.get("error") or {}).get("message") if job.get("error") else ""),
                _day(job.get("finished_at")),
            ]
            for job in jobs
        ]
        sections = [
            _section(
                "requests",
                "Collection requests",
                [
                    _paragraph("Each request asked the sources in its plan about one indicator."),
                    _table(
                        ["Type", "Indicator", "Mode", "Status", "Asked", "Finished", "Simulated"],
                        request_rows,
                        mono=(1,),
                    )
                    if request_rows
                    else _paragraph("No collection was run for this case."),
                ],
            ),
            _section(
                "lookups",
                "Lookups",
                [
                    _paragraph(
                        "One row per source asked. A failed lookup says why, as the source or "
                        "the network reported it."
                    ),
                    _table(
                        [
                            "Indicator",
                            "Source",
                            "Capability",
                            "Kind",
                            "Status",
                            "Attempts",
                            "Error",
                            "Finished",
                        ],
                        job_rows,
                        mono=(0,),
                    )
                    if job_rows
                    else _paragraph("None."),
                ],
            ),
        ]
        return sections, job_rows


def build_document(
    export: dict[str, Any],
    report_type: str,
    options: ReportOptions,
    *,
    generated_at: str,
    generated_by: str,
    app_version: str,
) -> dict[str, Any]:
    """The report document for ``report_type`` from a case export."""
    kind = REPORT_TYPES[report_type]
    builder = _Builder(export, options)
    case = export["investigation"]
    sections: list[dict[str, Any]] = []
    csv_columns: list[str]
    csv_rows: list[list[str]]

    if report_type == "summary":
        sections.append(builder.overview())
        scope = builder.scope()
        if scope:
            sections.append(scope)
        sections.append(builder.indicators())
        sections.extend(builder.findings_sections(detailed=False))
        sections.append(builder.register())
        notes = builder.notes()
        if notes:
            sections.append(notes)
        sections.append(builder.method())
        csv_columns, csv_rows = builder.REGISTER_COLUMNS, builder.register_rows()
    elif report_type == "findings":
        sections.append(builder.overview())
        sections.extend(builder.findings_sections(detailed=True))
        sections.append(builder.method())
        csv_columns = ["Title", "Status", "Severity", "Kind", "Summary", "Evidence", "Simulated"]
        csv_rows = [
            [
                item["title"],
                _STATUS_LABELS.get(item["status"], item["status"]),
                item["severity"],
                _KIND_LABELS.get(item.get("kind", "general"), item.get("kind", "")),
                _text(item.get("summary")),
                " ".join(builder.ref_list(item.get("evidence_ids", []))),
                "yes" if item.get("cites_simulated_evidence") else "",
            ]
            for item in builder.findings
        ]
    elif report_type == "evidence":
        sections.append(builder.overview())
        sections.append(builder.register())
        sections.append(
            _section(
                "evidence-detail",
                "Evidence records",
                [builder.evidence_item(item) for item in builder.evidence]
                or [_paragraph("No evidence is attached to the case.")],
            )
        )
        csv_columns = [*builder.REGISTER_COLUMNS, "Evidence id", "Content SHA-256", "Source URL"]
        csv_rows = [
            [
                *row,
                item["id"],
                _text(item.get("content_hash")),
                _text(item.get("source_url")),
            ]
            for row, item in zip(builder.register_rows(), builder.evidence, strict=True)
        ]
    elif report_type == "entities":
        sections.append(builder.overview())
        rows = builder.entity_rows()
        sections.append(
            _section(
                "entities",
                "Entities",
                [
                    _paragraph(
                        "Entities named in the case's evidence. A count says how many records "
                        "mention an entity, not how important it is."
                    ),
                    _table(builder.ENTITY_COLUMNS, rows, mono=(1,))
                    if rows
                    else _paragraph("No evidence is attached to the case."),
                ],
            )
        )
        sections.append(builder.register())
        csv_columns, csv_rows = builder.ENTITY_COLUMNS, rows
    else:  # collection
        sections.append(builder.overview())
        collection_sections, csv_rows = builder.collection_sections()
        sections.extend(collection_sections)
        csv_columns = [
            "Indicator",
            "Source",
            "Capability",
            "Kind",
            "Status",
            "Attempts",
            "Error",
            "Finished",
        ]

    return {
        "format": DOCUMENT_FORMAT,
        "version": DOCUMENT_VERSION,
        "report": {
            "type": report_type,
            "type_title": kind.title,
            "title": f"{kind.title}: {case.get('case_ref', '')} {case.get('title', '')}".strip(),
            "generated_at": generated_at,
            "generated_by": generated_by,
            "app_version": app_version,
            "organisation": options.organisation,
            "options": options.as_dict(),
        },
        "investigation": {
            key: case.get(key)
            for key in (
                "id",
                "case_ref",
                "title",
                "status",
                "objective",
                "created_at",
                "updated_at",
                "counts",
            )
        },
        "notices": builder.notices(),
        "sections": sections,
        "evidence": [
            {
                "ref": builder.refs[item["id"]],
                **{key: item.get(key) for key in _EVIDENCE_KEYS},
                **({"normalized": item.get("normalized")} if options.include_details else {}),
            }
            for item in builder.evidence
        ],
        "findings": [
            {
                **{key: item.get(key) for key in _FINDING_KEYS},
                "evidence_refs": builder.ref_list(item.get("evidence_ids", [])),
            }
            for item in builder.findings
        ],
        "csv": {"columns": csv_columns, "rows": csv_rows},
        "counts": {
            "evidence": len(builder.evidence),
            "findings": len(builder.findings),
            "simulated_evidence": builder.simulated,
        },
    }


_EVIDENCE_KEYS = (
    "id",
    "entity",
    "observation",
    "source",
    "source_name",
    "source_url",
    "collected_at",
    "observed_at",
    "content_hash",
    "raw_sha256",
    "verification",
    "reviews",
    "simulated",
)
_FINDING_KEYS = (
    "id",
    "title",
    "summary",
    "category",
    "severity",
    "status",
    "kind",
    "vulnerability",
    "evidence_ids",
    "verified_evidence_ids",
    "cites_simulated_evidence",
    "created_at",
)
