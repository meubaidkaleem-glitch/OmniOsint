"""Profiles of organisations, their news mentions, and published research (Phase 9)."""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.cases.access import Visibility
from omniosint.core.timeutil import isoformat
from omniosint.database.models import Entity
from omniosint.intelligence.profile import Fact, Loaded, Section, Table, attrs, ids


def _address(value: Any) -> str | None:
    if not isinstance(value, dict):
        return None
    parts = [
        *(value.get("lines") or []),
        value.get("city"),
        value.get("postal_code"),
        value.get("country"),
    ]
    return ", ".join(str(part) for part in parts if part) or None


async def organization_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    sections: list[Section] = []
    record = loaded.latest("organization.lei_record")
    if record is not None:
        values = attrs(record)
        source = ids(record)
        lei = Section("lei", "Legal entity (GLEIF)", note=values.get("parents_note"))
        if values.get("no_record"):
            lei.facts.append(Fact("LEI", values.get("lei"), source))
            lei.note = values.get("note")
        else:
            for label, key in (
                ("Legal name", "legal_name"),
                ("LEI", "lei"),
                ("Jurisdiction", "jurisdiction"),
                ("Legal form (ISO 20275)", "legal_form"),
                ("Category", "category"),
                ("Entity status", "entity_status"),
                ("Founded", "created"),
                ("Registered as", "registered_as"),
                ("Registration authority", "registered_at"),
                ("LEI status", "registration_status"),
                ("Corroboration", "corroboration"),
                ("Last updated", "last_updated"),
            ):
                if values.get(key):
                    lei.facts.append(Fact(label, values[key], source))
            for label, key in (
                ("Legal address", "legal_address"),
                ("Headquarters", "headquarters_address"),
            ):
                if _address(values.get(key)):
                    lei.facts.append(Fact(label, _address(values.get(key)), source))
            if values.get("addresses_withheld"):
                lei.facts.append(Fact("Addresses", values["addresses_withheld"], source))
            for label, key in (
                ("Direct parent", "direct_parent"),
                ("Ultimate parent", "ultimate_parent"),
            ):
                parent = values.get(key)
                if isinstance(parent, dict):
                    lei.facts.append(
                        Fact(
                            label,
                            f"{parent.get('legal_name') or ''} ({parent.get('lei')})".strip(),
                            source,
                        )
                    )
            if not values.get("parents_reported"):
                lei.facts.append(Fact("Parents", "None reported to GLEIF", source))
            names = values.get("other_names") or []
            if names:
                lei.facts.append(
                    Fact(
                        "Other names",
                        "; ".join(str(item.get("name")) for item in names if item.get("name")),
                        source,
                    )
                )
        sections.append(lei)

    for kind, title, rows_key, columns in (
        (
            "organization.name_search",
            "Registered entities with matching names (GLEIF)",
            "matches",
            [
                ("legal_name", "Legal name"),
                ("lei", "LEI"),
                ("jurisdiction", "Jurisdiction"),
                ("entity_status", "Status"),
            ],
        ),
        (
            "organization.company_search",
            "UK companies with matching names (Companies House)",
            "companies",
            [
                ("name", "Name"),
                ("company_number", "Number"),
                ("status", "Status"),
                ("incorporated", "Incorporated"),
                ("registered_office", "Registered office"),
                ("url", "Register entry"),
            ],
        ),
    ):
        item = loaded.latest(kind)
        if item is None:
            continue
        values = attrs(item)
        section = Section(kind.split(".")[1], title, note=values.get("note"))
        rows = [(row, ids(item)) for row in values.get(rows_key) or [] if isinstance(row, dict)]
        if rows:
            section.table = Table(columns, rows)
        else:
            section.facts.append(Fact("Matches", "None", ids(item)))
        if values.get("total_matches"):
            section.facts.append(
                Fact("Matches in the registry", values["total_matches"], ids(item))
            )
        sections.append(section)

    news = loaded.latest("news.mentions")
    if news is not None:
        values = attrs(news)
        section = Section(
            "news",
            "News mentions (GDELT)",
            f"Articles naming {values.get('query')} over the {values.get('period')}, newest first.",
            note=values.get("note"),
        )
        rows = [(row, ids(news)) for row in values.get("articles") or [] if isinstance(row, dict)]
        if rows:
            section.table = Table(
                [
                    ("seen", "Seen"),
                    ("title", "Title"),
                    ("outlet", "Outlet"),
                    ("language", "Language"),
                    ("url", "Article"),
                ],
                rows,
            )
        else:
            section.facts.append(Fact("Articles", "None found", ids(news)))
        section.facts.append(Fact("Checked", isoformat(news.collected_at), ids(news)))
        sections.append(section)

    if not sections:
        sections.append(
            Section(
                "none", "Nothing collected", note="Look up the name or LEI to query the registries."
            )
        )
    return sections


async def research_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    sections: list[Section] = []
    for kind, title in (
        ("research.work", "Registered metadata (Crossref)"),
        ("research.work_record", "OpenAlex record"),
    ):
        item = loaded.latest(kind)
        if item is None:
            continue
        values = attrs(item)
        section = Section(kind.replace(".", "_"), title, note=values.get("note"))
        if values.get("no_record"):
            section.facts.append(Fact("Record", "None", ids(item)))
        for label, key in (
            ("Title", "title"),
            ("Type", "type"),
            ("Published in", "venue"),
            ("Publisher", "publisher"),
            ("Published", "published"),
            ("Year", "year"),
            ("Cited by", "cited_by"),
            ("Retracted", "retracted"),
            ("Open access", "open_access"),
            ("Open-access copy", "open_access_url"),
            ("DOI landing page", "url"),
        ):
            if values.get(key) is not None:
                tone = "bad" if key == "retracted" and values[key] else None
                section.facts.append(Fact(label, values[key], ids(item), tone=tone))
        for update in values.get("updates") or []:
            section.facts.append(
                Fact("Update", f"{update.get('type')}: {update.get('doi')}", ids(item), tone="warn")
            )
        authors = [(row, ids(item)) for row in values.get("authors") or [] if isinstance(row, dict)]
        if authors:
            section.table = Table(
                [("name", "Author"), ("orcid", "ORCID iD"), ("position", "Position")], authors
            )
        sections.append(section)

    orcid = loaded.latest("research.orcid_record")
    if orcid is not None:
        values = attrs(orcid)
        section = Section("orcid", "ORCID record (the researcher's own)", note=values.get("note"))
        if values.get("no_record"):
            section.facts.append(Fact("Record", "None", ids(orcid)))
        for label, key in (("Name", "name"), ("Biography", "biography"), ("Record", "url")):
            if values.get(key):
                section.facts.append(Fact(label, values[key], ids(orcid)))
        for label, key in (("Other names", "other_names"), ("Keywords", "keywords")):
            if values.get(key):
                section.facts.append(Fact(label, "; ".join(values[key]), ids(orcid)))
        for link in values.get("links") or []:
            section.facts.append(
                Fact(
                    link.get("name") or "Link",
                    {"text": link.get("url"), "url": link.get("url")},
                    ids(orcid),
                )
            )
        works = [(row, ids(orcid)) for row in values.get("works") or [] if isinstance(row, dict)]
        if works:
            section.table = Table(
                [("title", "Work"), ("year", "Year"), ("doi", "DOI"), ("type", "Type")], works
            )
        sections.append(section)

    author = loaded.latest("research.author_record")
    if author is not None:
        values = attrs(author)
        section = Section("openalex_author", "OpenAlex author record", note=values.get("note"))
        for label, key in (
            ("Name in OpenAlex", "display_name"),
            ("Works", "works"),
            ("Cited by", "cited_by"),
            ("h-index", "h_index"),
            ("Institutions listed", "institution_count"),
        ):
            if values.get(key) is not None:
                section.facts.append(Fact(label, values[key], ids(author)))
        institutions = [
            (row, ids(author)) for row in values.get("institutions") or [] if isinstance(row, dict)
        ]
        if institutions:
            section.table = Table(
                [("name", "Institution (first ten)"), ("country", "Country")], institutions
            )
        if (
            (orcid_name := attrs(orcid).get("name"))
            and values.get("display_name")
            and orcid_name != values["display_name"]
        ):
            section.facts.append(
                Fact(
                    "Name differs from the ORCID record",
                    f"ORCID: {orcid_name}; OpenAlex: {values['display_name']}",
                    ids(orcid, author),
                    derived="Compared the two records' names.",
                    tone="warn",
                )
            )
        sections.append(section)
    if not sections:
        sections.append(
            Section(
                "none",
                "Nothing collected",
                note="Look up the DOI or ORCID iD to query the sources.",
            )
        )
    return sections
