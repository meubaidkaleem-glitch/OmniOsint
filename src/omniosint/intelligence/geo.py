"""Profiles of geographic locations (Phase 9)."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.cases.access import Visibility
from omniosint.core.timeutil import isoformat
from omniosint.database.models import Entity
from omniosint.files.service import EMBEDDED_LOCATION, LOCATION_CAVEAT
from omniosint.geo.service import PLACE
from omniosint.intelligence.profile import Fact, Loaded, Section, Table, attrs, ids

ADDRESS_LABELS = (
    ("quarter", "Quarter"),
    ("neighbourhood", "Neighbourhood"),
    ("suburb", "Suburb"),
    ("village", "Village"),
    ("town", "Town"),
    ("city", "City"),
    ("county", "County"),
    ("state", "State or region"),
    ("postcode", "Postcode"),
    ("country", "Country"),
)


async def geo_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    point = Section("coordinates", "Coordinates")
    latitude, _, longitude = entity.canonical_key.partition(",")
    point.facts.append(
        Fact("Latitude, longitude", f"{latitude}, {longitude}", [], derived="The entity's key.")
    )
    sections = [point]

    place = loaded.latest(PLACE)
    named = Section("place", "Place (OpenStreetMap)")
    values = attrs(place)
    if place is None:
        named.note = "No place name has been looked up. Investigate the coordinates to ask."
    elif values.get("no_record"):
        named.facts.append(Fact("Place", "None mapped here", ids(place)))
        named.note = values.get("note")
    else:
        source = ids(place)
        if values.get("display_name"):
            named.facts.append(Fact("Name", values["display_name"], source))
        address = values.get("address") or {}
        for key, label in ADDRESS_LABELS:
            if address.get(key):
                named.facts.append(Fact(label, address[key], source))
        if values.get("type"):
            named.facts.append(
                Fact("Kind of place", f"{values.get('category')} / {values['type']}", source)
            )
        named.facts.append(Fact("Precision asked for", values.get("precision"), source))
        named.facts.append(Fact("Looked up", isoformat(place.collected_at), source))
        named.note = f"{values.get('note', '')} {values.get('licence', '')}".strip()
    sections.append(named)

    stated = loaded.kind(EMBEDDED_LOCATION)
    files = Section(
        "stated_by_files",
        "Files that state this location",
        "Images whose EXIF GPS names these coordinates.",
        note=LOCATION_CAVEAT,
    )
    files.table = Table(
        [("file", "File"), ("sha256", "SHA-256"), ("time", "GPS time"), ("analysed", "Analysed")],
        [
            (
                {
                    "file": attrs(item).get("file_name") or "(unnamed)",
                    "sha256": attrs(item).get("file_sha256"),
                    "time": attrs(item).get("timestamp_utc"),
                    "analysed": isoformat(item.collected_at),
                },
                ids(item),
            )
            for item in stated
        ],
    )
    sections.append(files)
    return sections
