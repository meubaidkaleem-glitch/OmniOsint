"""Profiles of images and documents analysts submitted (Phase 9).

Everything shown is what the file says about itself or what was read from it.
Names in its metadata are shown as the file states them, never as an
identification; a stated location is a point the file names; similar images
are leads to check.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.cases.access import Visibility
from omniosint.core.timeutil import isoformat
from omniosint.database.models import Entity
from omniosint.files.service import (
    ANALYSIS,
    LOCATION_CAVEAT,
    METADATA_CAVEAT,
    SIMILARITY_CAVEAT,
)
from omniosint.intelligence.profile import Fact, Loaded, Section, Table, attrs, ids, mentions

MAX_TEXT_SHOWN = 4000

METADATA_LABELS = {
    "title": "Title",
    "subject": "Subject",
    "author": "Author (as stated)",
    "artist": "Artist (as stated)",
    "last_modified_by": "Last modified by (as stated)",
    "revision_and_comment_authors": "Revision and comment authors (as stated)",
    "company": "Company (as stated)",
    "manager": "Manager (as stated)",
    "creator": "Created with",
    "producer": "Produced with",
    "application": "Application",
    "software": "Software",
    "camera_make": "Camera make",
    "camera_model": "Camera model",
    "taken": "Taken (camera clock, no time zone)",
    "created": "Created (as stated)",
    "modified": "Modified (as stated)",
    "last_printed": "Last printed (as stated)",
    "pages": "Pages",
    "sheets": "Sheets",
    "from": "From (as stated)",
    "reply_to": "Reply-To (as stated)",
    "to": "To (as stated)",
    "cc": "Cc (as stated)",
    "subject_line": "Subject",
    "date": "Date (as stated)",
    "message_id": "Message-ID",
    "x_mailer": "Mailer",
}
FLAG_LABELS = {
    "macros": ("Contains macros", "bad"),
    "javascript": ("Contains JavaScript", "bad"),
    "embedded_objects": ("Embedded objects", "warn"),
    "encrypted": ("Encrypted", "warn"),
    "forms": ("Has form fields", None),
    "scripts_ignored": ("Had scripts (ignored, never run)", "warn"),
}


def _value(value: Any) -> str:
    if isinstance(value, list):
        return ", ".join(str(item) for item in value[:20])
    return str(value)


async def file_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    analysis = loaded.latest(ANALYSIS)
    values = attrs(analysis)
    overview = Section("file", "File", "What was read from the file, and when.")
    if analysis is None:
        overview.note = "This file has not been analysed. Submit it under Images and documents."
        return [overview]
    source = ids(analysis)
    for key, label in (
        ("file_name", "Name"),
        ("format", "Format"),
        ("media_type", "Media type"),
        ("sha256", "SHA-256"),
    ):
        if values.get(key):
            overview.facts.append(Fact(label, values[key], source))
    if values.get("size") is not None:
        overview.facts.append(Fact("Size", f"{values['size']:,} bytes", source))
    overview.facts.append(Fact("Analysed", isoformat(analysis.collected_at), source))
    ocr = values.get("ocr") or {}
    if ocr.get("status") == "done":
        overview.facts.append(
            Fact("Text recognition (OCR)", f"{ocr.get('chars', 0)} characters read", source)
        )
    elif ocr.get("status") in ("not_installed", "failed"):
        overview.facts.append(
            Fact("Text recognition (OCR)", ocr.get("message") or ocr["status"], source, tone="warn")
        )
    for name, flag in (values.get("flags") or {}).items():
        label, tone = FLAG_LABELS.get(name, (name.replace("_", " ").capitalize(), None))
        if flag:
            overview.facts.append(
                Fact(label, _value(flag) if flag is not True else "Yes", source, tone=tone)
            )
    for warning in (values.get("warnings") or [])[:10]:
        overview.facts.append(Fact("Warning", warning, source, tone="warn"))
    sections = [overview]

    metadata = values.get("metadata") or {}
    stated = Section("metadata", "What the file says about itself", None, note=METADATA_CAVEAT)
    for key, value in metadata.items():
        if key in ("received", "comments", "lines", "slide_parts", "pdf_version"):
            continue
        label = METADATA_LABELS.get(key, key.replace("_", " ").capitalize())
        stated.facts.append(Fact(label, _value(value), source))
    if metadata.get("received"):
        stated.table = Table(
            [("hop", "Hop"), ("line", "Received line (as recorded)")],
            [
                ({"hop": index + 1, "line": line}, source)
                for index, line in enumerate(metadata["received"][:30])
            ],
        )
    sections.append(stated)

    image = values.get("image") or {}
    if image:
        picture = Section("image", "Image")
        picture.facts.append(
            Fact("Dimensions", f"{image.get('width')} by {image.get('height')} pixels", source)
        )
        if (image.get("frames") or 1) > 1:
            picture.facts.append(Fact("Frames", image["frames"], source))
        hashes = image.get("hashes") or {}
        if hashes:
            picture.facts.append(
                Fact(
                    "Perceptual hashes",
                    ", ".join(f"{name} {value}" for name, value in sorted(hashes.items())),
                    source,
                )
            )
        exif = image.get("exif") or {}
        if exif:
            picture.table = Table(
                [("field", "EXIF field"), ("value", "Value (as written)")],
                [
                    ({"field": name, "value": _value(value)}, source)
                    for name, value in exif.items()
                    if not name.endswith("_iso")
                ],
            )
        sections.append(picture)
        gps = image.get("gps")
        place = Section(
            "stated_location", "Location stated in the file", None, note=LOCATION_CAVEAT
        )
        if gps:
            place.facts.append(
                Fact("Coordinates", f"{gps['latitude']}, {gps['longitude']}", source)
            )
            for key, label in (
                ("altitude_m", "Altitude (m)"),
                ("accuracy_m", "Stated accuracy (m)"),
                ("timestamp_utc", "GPS time (UTC)"),
            ):
                if gps.get(key) is not None:
                    place.facts.append(Fact(label, gps[key], source))
        else:
            place.note = "The image states no location."
        sections.append(place)

    similar_values = values.get("similar") or []
    if image:
        similar = Section(
            "similar_images",
            "Similar images",
            "Earlier images whose perceptual hashes are close (0 of 64 bits: same picture).",
            note=SIMILARITY_CAVEAT,
        )
        # Images submitted later name this one: those matches are shown too.
        later = await mentions(session, entity.id, visibility, [ANALYSIS])
        rows: list[tuple[dict[str, Any], list[Any]]] = [
            (
                {
                    "file": item.get("name") or item["sha256"][:16],
                    "sha256": item["sha256"],
                    "distance": item["distance"],
                    "found": "when this file was analysed",
                },
                source,
            )
            for item in similar_values
        ]
        for item in later:
            other = attrs(item)
            mine = next(
                (
                    entry
                    for entry in other.get("similar") or []
                    if entry.get("sha256") == values.get("sha256")
                ),
                None,
            )
            if mine is not None:
                rows.append(
                    (
                        {
                            "file": other.get("file_name") or str(item.raw_sha256)[:16],
                            "sha256": str(item.raw_sha256),
                            "distance": mine.get("distance"),
                            "found": "when that file was analysed",
                        },
                        ids(item),
                    )
                )
        similar.table = Table(
            [
                ("file", "File"),
                ("sha256", "SHA-256"),
                ("distance", "Bits different"),
                ("found", "Found"),
            ],
            rows,
        )
        if not rows:
            similar.note = "No similar image has been submitted. " + SIMILARITY_CAVEAT
        sections.append(similar)

    named = values.get("mentions") or []
    found = Section(
        "mentions",
        "Identifiers in the text",
        "Identifiers that appear in the file's text: the file names them, nothing more.",
    )
    found.table = Table(
        [("label", "Type"), ("value", "Value")],
        [({"label": item.get("label"), "value": item.get("value")}, source) for item in named],
    )
    sections.append(found)
    links = values.get("links") or []
    if links or values.get("attachments"):
        linked = Section("links", "Links and attachments", "Listed, never opened or followed.")
        linked.table = Table(
            [("kind", "Kind"), ("value", "Target or name"), ("sha256", "SHA-256")],
            [({"kind": "Link", "value": link, "sha256": None}, source) for link in links]
            + [
                (
                    {"kind": "Attachment", "value": item.get("name"), "sha256": item.get("sha256")},
                    source,
                )
                for item in values.get("attachments") or []
            ],
        )
        sections.append(linked)
    text = str(values.get("text") or "")
    content = Section("text", "Text", f"{values.get('text_chars', 0):,} characters read.")
    if text:
        shown = text[:MAX_TEXT_SHOWN]
        more = len(text) > MAX_TEXT_SHOWN or values.get("text_truncated")
        content.note = shown + ("\n…" if more else "")
    else:
        content.note = "No text was read from the file."
    sections.append(content)
    return sections
