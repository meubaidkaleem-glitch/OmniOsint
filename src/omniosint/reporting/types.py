"""The report types and the formats each can be written in.

Report types are defined in code, not as editable templates: each decides
which parts of a case it shows. All of them cite evidence by a reference
(E1, E2, ...) that resolves to the evidence record's identifier and hash.
"""

from __future__ import annotations

from dataclasses import dataclass

FORMATS: dict[str, tuple[str, str]] = {
    # format: (media type, file extension)
    "html": ("text/html; charset=utf-8", "html"),
    "pdf": ("application/pdf", "pdf"),
    "json": ("application/json", "json"),
    "csv": ("text/csv; charset=utf-8", "csv"),
    "stix": ("application/stix+json;version=2.1", "stix.json"),
}

FORMAT_LABELS = {
    "html": "HTML",
    "pdf": "PDF",
    "json": "JSON",
    "csv": "CSV",
    "stix": "STIX 2.1",
}

TLP_LEVELS = ("clear", "green", "amber", "red")


@dataclass(frozen=True, slots=True)
class ReportType:
    key: str
    title: str
    description: str
    formats: tuple[str, ...]
    csv_table: str


REPORT_TYPES: dict[str, ReportType] = {
    item.key: item
    for item in (
        ReportType(
            key="summary",
            title="Investigation summary",
            description=(
                "The case, its scope and indicators, findings with the evidence they cite, "
                "an evidence register, the method and its limitations."
            ),
            formats=("html", "pdf", "json", "csv", "stix"),
            csv_table="the evidence register",
        ),
        ReportType(
            key="findings",
            title="Findings report",
            description=(
                "Findings grouped by status, supported ones apart from candidates, each with "
                "the evidence it cites in full."
            ),
            formats=("html", "pdf", "json", "csv", "stix"),
            csv_table="one row per finding",
        ),
        ReportType(
            key="evidence",
            title="Evidence register",
            description=(
                "Every evidence record attached to the case: source, times, what it says, "
                "hashes, reviews and verification."
            ),
            formats=("html", "pdf", "json", "csv", "stix"),
            csv_table="one row per evidence record",
        ),
        ReportType(
            key="entities",
            title="Entity inventory",
            description=(
                "Each entity the evidence is about, by type, with how many records and "
                "sources mention it and when it was first and last collected."
            ),
            formats=("html", "pdf", "json", "csv", "stix"),
            csv_table="one row per entity",
        ),
        ReportType(
            key="collection",
            title="Collection log",
            description=(
                "What was asked of which source and when, how each lookup ended and why "
                "failures failed: the method appendix of an investigation."
            ),
            formats=("html", "pdf", "json", "csv"),
            csv_table="one row per lookup",
        ),
    )
}
