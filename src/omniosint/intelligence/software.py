"""The software and supply chain profile (Phase 6): packages and SBOMs.

For a package version: what SBOMs say about it (licences, dependencies, which
SBOMs list it and which components require it) and the vulnerabilities OSV
records for that version. For an imported SBOM: the document, its components
and dependency map, and the result of its OSV check.

A component in an affected version range is affected according to OSV; that
is a product observed, never a verified vulnerability.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.cases.access import Visibility
from omniosint.core.timeutil import isoformat
from omniosint.database.models import Entity, Evidence
from omniosint.indicators.software import parse_purl
from omniosint.indicators.types import EntityType
from omniosint.intelligence.profile import (
    MAX_MENTIONS,
    Fact,
    Loaded,
    Section,
    Table,
    attrs,
    ids,
    mentions,
)
from omniosint.providers.osv import AFFECTED_NOTE
from omniosint.software.sbom import COMPONENT, SBOM

AFFECTED = "software.affected"
CHECK = "software.sbom_check"
OBSERVED = "Affected according to OSV — not verified"
MAX_ROWS = 2000


def _cves(values: dict[str, Any]) -> str | None:
    names = [values.get("id"), *(values.get("aliases") or [])]
    return ", ".join(dict.fromkeys(str(name) for name in names if name)) or None


def _related(item: Evidence, relation: str) -> list[str]:
    return [
        str(entry.get("value"))
        for entry in (item.normalized or {}).get("related") or []
        if entry.get("relation") == relation
    ]


def _subject(item: Evidence) -> str | None:
    value = ((item.normalized or {}).get("entity") or {}).get("value")
    return str(value) if value else None


# ---------------------------------------------------------------- a package
async def package_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    package = Section("package", "Package", None)
    parsed = parse_purl(entity.canonical_key)
    if parsed:
        details = parsed[0].details
        for key, label in (
            ("ecosystem_name", "Ecosystem"),
            ("namespace", "Namespace"),
            ("name", "Name"),
            ("version", "Version"),
        ):
            if details.get(key):
                package.facts.append(
                    Fact(label, details[key], [], derived="Read from the package URL.")
                )
        if not details.get("version"):
            package.note = (
                "No version is given, so OSV cannot say which vulnerabilities apply. Look up "
                "a specific version (pkg:ecosystem/name@version)."
            )
    component = loaded.latest(COMPONENT)
    if component is not None:
        values = attrs(component)
        if values.get("licenses"):
            package.facts.append(
                Fact("Licences (as the SBOM states)", ", ".join(values["licenses"]), ids(component))
            )
        if values.get("type"):
            package.facts.append(Fact("Component type", values["type"], ids(component)))

    vulnerabilities = Section(
        "package_vulnerabilities",
        "Known vulnerabilities (OSV)",
        "OSV records whose affected ranges include this version.",
        note=AFFECTED_NOTE,
    )
    affected = loaded.latest_run(AFFECTED)
    found = [item for item in affected if not attrs(item).get("no_record")]
    if affected and not found:
        vulnerabilities.facts.append(
            Fact("OSV", attrs(affected[0]).get("note"), ids(affected[0]), tone="good")
        )
    if found:
        vulnerabilities.table = Table(
            [
                ("id", "Record"),
                ("also", "Also known as"),
                ("summary", "Summary"),
                ("fixed", "Fixed in"),
                ("status", "Status"),
            ],
            [
                (
                    {
                        "id": attrs(item).get("id"),
                        "also": ", ".join(attrs(item).get("aliases") or []) or None,
                        "summary": attrs(item).get("summary"),
                        "fixed": ", ".join(attrs(item).get("fixed_versions") or [])
                        or "No fix listed",
                        "status": OBSERVED,
                    },
                    ids(item),
                )
                for item in found[:MAX_ROWS]
            ],
        )

    usage = Section(
        "package_sboms", "In SBOMs", "Imported SBOMs that list this package, and what it requires."
    )
    listed_in: dict[str, list[Evidence]] = defaultdict(list)
    for item in loaded.kind(COMPONENT):
        for sbom in _related(item, "listed_in_sbom"):
            listed_in[str(attrs(item).get("sbom") or sbom)].append(item)
    required_by = [
        item
        for item in await mentions(session, entity.id, visibility, [COMPONENT])
        if entity.canonical_key in _related(item, "depends_on")
    ]
    rows: list[tuple[dict[str, Any], list[uuid.UUID]]] = [
        (
            {
                "sbom": name,
                "depends_on": ", ".join(attrs(items[0]).get("depends_on") or []) or "-",
                "imported": isoformat(items[0].collected_at),
            },
            ids(*items),
        )
        for name, items in sorted(listed_in.items())
    ]
    if rows:
        usage.table = Table(
            [("sbom", "SBOM"), ("depends_on", "Depends on"), ("imported", "Imported")], rows
        )
    if required_by:
        usage.facts.append(
            Fact(
                "Required by",
                ", ".join(sorted({str(_subject(item)) for item in required_by})),
                ids(*required_by),
            )
        )
    return [package, vulnerabilities, usage]


# ---------------------------------------------------------------- an SBOM
async def sbom_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    document = loaded.latest(SBOM)
    values = attrs(document)
    overview = Section("sbom", "SBOM", values.get("note"))
    if document is None:
        overview.note = "No SBOM has been imported for this document."
        return [overview]
    for key, label in (
        ("name", "Describes"),
        ("format", "Format"),
        ("spec_version", "Version of the format"),
        ("file_name", "File"),
        ("created", "Created (as stated)"),
    ):
        if values.get(key):
            overview.facts.append(Fact(label, values[key], ids(document)))
    if values.get("tools"):
        overview.facts.append(Fact("Generated by", ", ".join(values["tools"]), ids(document)))
    overview.facts.append(
        Fact(
            "Components",
            f"{values.get('component_count')} listed, {values.get('with_purl')} with a package "
            f"URL, {values.get('checkable')} with a version that can be checked",
            ids(document),
        )
    )
    overview.facts.append(Fact("Imported", isoformat(document.collected_at), ids(document)))
    if values.get("warnings"):
        overview.facts.append(
            Fact("Warnings", "; ".join(values["warnings"][:10]), ids(document), tone="warn")
        )

    # The newest OSV check of this SBOM, and the components it found affected.
    check = loaded.latest(CHECK)
    check_values = attrs(check)
    affected_by_purl: dict[str, list[Evidence]] = defaultdict(list)
    if check is not None:
        found = await mentions(session, entity.id, visibility, [AFFECTED])
        for item in found:
            if item.job_id == check.job_id and _subject(item):
                affected_by_purl[str(_subject(item))].append(item)
        overview.facts.append(
            Fact(
                "OSV check",
                f"{check_values.get('checked_components')} components checked, "
                f"{check_values.get('affected_components')} affected, "
                f"{check_values.get('vulnerabilities') or 0} vulnerability records",
                ids(check),
                tone="warn" if check_values.get("affected_components") else "good",
            )
        )
        if check_values.get("details_missing"):
            overview.facts.append(
                Fact("Incomplete", check_values["details_missing"], ids(check), tone="warn")
            )
        if len(found) >= MAX_MENTIONS:
            overview.note = f"Only the first {MAX_MENTIONS} affected components are shown."
    else:
        overview.facts.append(
            Fact("OSV check", "Not run yet.", [], derived="No OSV check is recorded.")
        )

    components = Section(
        "sbom_components",
        "Components",
        "As the SBOM lists them. Vulnerabilities are from the newest OSV check.",
    )
    listed = values.get("components") or []
    if listed:
        components.table = Table(
            [
                ("name", "Name"),
                ("version", "Version"),
                ("purl", "Package URL"),
                ("licenses", "Licences"),
                ("direct", "Direct dependency"),
                ("vulnerabilities", "Vulnerabilities (OSV)"),
            ],
            [
                (
                    {
                        "name": item.get("name"),
                        "version": item.get("version"),
                        "purl": item.get("purl") or "None (cannot be checked)",
                        "licenses": ", ".join(item.get("licenses") or []) or None,
                        "direct": {True: "Yes", False: "No"}.get(item.get("direct"), "Unknown"),
                        "vulnerabilities": (
                            len(affected_by_purl.get(str(item.get("purl")), []))
                            if check is not None and item.get("purl")
                            else None
                        ),
                    },
                    ids(document, *affected_by_purl.get(str(item.get("purl")), [])),
                )
                for item in listed[:MAX_ROWS]
            ],
        )

    dependencies = Section(
        "sbom_dependencies",
        "Dependency map",
        "Which component depends on which, as the SBOM records it.",
    )
    edges = values.get("dependencies") or []
    if edges:
        dependencies.table = Table(
            [("from", "Component"), ("to", "Depends on")],
            [
                ({"from": edge.get("from"), "to": ", ".join(edge.get("to") or [])}, ids(document))
                for edge in edges[:MAX_ROWS]
            ],
        )
    elif listed:
        dependencies.note = "The SBOM records no dependency relationships."

    vulnerable = Section(
        "sbom_vulnerabilities",
        "Affected components",
        "Components whose versions fall in an OSV record's affected ranges.",
        note=AFFECTED_NOTE,
    )
    rows = [
        (
            {
                "component": purl,
                "record": attrs(item).get("id"),
                "cves": _cves(attrs(item)),
                "summary": attrs(item).get("summary"),
                "fixed": ", ".join(attrs(item).get("fixed_versions") or []) or "No fix listed",
                "status": OBSERVED,
            },
            ids(item),
        )
        for purl, items in sorted(affected_by_purl.items())
        for item in items
    ]
    if rows:
        vulnerable.table = Table(
            [
                ("component", "Component"),
                ("record", "Record"),
                ("cves", "Identifiers"),
                ("summary", "Summary"),
                ("fixed", "Fixed in"),
                ("status", "Status"),
            ],
            rows[:MAX_ROWS],
        )
    return [overview, components, dependencies, vulnerable]


async def software_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    if EntityType(entity.type) is EntityType.DOCUMENT:
        return await sbom_sections(session, entity, loaded, visibility)
    return await package_sections(session, entity, loaded, visibility)
