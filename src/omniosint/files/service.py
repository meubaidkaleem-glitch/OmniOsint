"""Image and document intelligence: turning a submitted file into evidence.

The file is read in the parsing worker (``files.sandbox``), optionally run
through the user's Tesseract, stored encrypted, and recorded as evidence:

* the file itself (an ``image`` or ``document`` entity keyed by its SHA-256),
  with its metadata, flags (macros, scripts, encryption), warnings and an
  excerpt of its text;
* the identifiers its text names (``mentions``), its links (``links_to``),
  an email's stated addresses and relays, and the hashes of attachments;
* coordinates written into an image (``embedded_location``), recorded as a
  location the file states, never as where a person was;
* earlier images the caller can see whose perceptual hashes are close
  (``visually_similar_to``): an inferred candidate, never an identification.

Names in metadata (authors, editors, companies) are kept as attributes of the
file; they are not turned into person or organisation entities, so nothing is
merged or identified on a name a file claims (ADR-045).
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from email.utils import getaddresses
from pathlib import PurePath
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.audit.service import Actor, RequestInfo, record
from omniosint.cases.access import Caller, visibility_for
from omniosint.collection.runtime import IntelRuntime
from omniosint.core.errors import ValidationFailed
from omniosint.database.models import Evidence
from omniosint.evidence.imports import open_case_for_import, record_upload, store_upload
from omniosint.evidence.objectstore import sha256_hex
from omniosint.evidence.sources import FILE_IMPORT
from omniosint.files.ocr import OcrResult, recognise
from omniosint.files.sandbox import ParseFailed, parse_isolated
from omniosint.indicators.classifier import extract_mentions
from omniosint.indicators.geo import coordinate_key
from omniosint.indicators.types import EntityType
from omniosint.providers.base import Observation, RelatedEntity

ANALYSIS = "file.analysis"
EMBEDDED_LOCATION = "location.embedded"
MAX_MENTIONS = 200
MAX_RELATED_LINKS = 200
MAX_COMPARED_IMAGES = 20_000

LOCATION_CAVEAT = (
    "Coordinates written into the file by the camera, phone or editing software. They can "
    "be removed, edited or wrong, and show at most where the device was told it was when "
    "the file was written: not proof that any person was there."
)
SIMILARITY_CAVEAT = (
    "Visual similarity is not proof of identity: different photographs of similar scenes, "
    "and edited copies of unrelated images, can have close hashes."
)
METADATA_CAVEAT = (
    "Metadata is what the file says about itself. Anyone can edit it, and software often "
    "fills it in from its own settings, so a name here is not an identification."
)


def _refused(message: str) -> ValidationFailed:
    return ValidationFailed(message, details=[{"field": "file", "message": message}])


@dataclass(slots=True)
class SimilarImage:
    entity_id: uuid.UUID
    sha256: str
    name: str | None
    distance: int


@dataclass(slots=True)
class FileAnalysis:
    sha256: str
    entity_id: uuid.UUID
    entity_type: EntityType
    kind: str
    format: str
    media_type: str
    file_name: str | None
    size: int
    evidence_ids: list[uuid.UUID]
    metadata: dict[str, Any]
    flags: dict[str, Any]
    warnings: list[str]
    text_excerpt: str
    text_chars: int
    mentions: list[dict[str, str]]
    links: int
    attachments: list[dict[str, Any]]
    location: dict[str, Any] | None
    similar: list[SimilarImage]
    ocr: OcrResult
    image: dict[str, Any] | None = None
    caveats: list[str] = field(default_factory=list)


def hamming(left: str, right: str) -> int:
    """Bits that differ between two hex hashes of equal length."""
    return (int(left, 16) ^ int(right, 16)).bit_count()


def _addresses(values: Any) -> list[str]:
    items = values if isinstance(values, list) else [values] if values else []
    found = []
    for _name, address in getaddresses([str(item) for item in items]):
        if "@" in address and address not in found:
            found.append(address.strip().lower())
    return found


def _received_addresses(lines: list[str]) -> list[str]:
    found: list[str] = []
    for line in lines:
        for item in extract_mentions(line.replace("[", " ").replace("]", " "), limit=20):
            if item.entity_type is not EntityType.IP_ADDRESS:
                continue
            try:
                address = ipaddress.ip_address(item.value)
            except ValueError:
                continue
            if address.is_global and item.value not in found:
                found.append(item.value)
    return found


def _related(
    parsed: dict[str, Any], text: str, location: dict[str, Any] | None
) -> tuple[list[RelatedEntity], list[dict[str, str]]]:
    related: list[RelatedEntity] = []
    seen: set[tuple[str, str, str]] = set()

    def add(entity_type: EntityType, value: str, relation: str) -> None:
        key = (entity_type.value, value, relation)
        if key not in seen and value:
            seen.add(key)
            related.append(RelatedEntity(type=entity_type, value=value[:2048], relation=relation))

    metadata = parsed.get("metadata") or {}
    if parsed.get("kind") == "email":
        for header, relation in (
            ("from", "message_from"),
            ("sender", "message_from"),
            ("reply_to", "message_reply_to"),
            ("to", "message_to"),
            ("cc", "message_cc"),
        ):
            for address in _addresses(metadata.get(header)):
                add(EntityType.EMAIL, address, relation)
        for address in _received_addresses(list(metadata.get("received") or [])):
            add(EntityType.IP_ADDRESS, address, "received_from")
    for link in (parsed.get("links") or [])[:MAX_RELATED_LINKS]:
        if link.startswith(("http://", "https://")):
            add(EntityType.URL, link, "links_to")
    mentions: list[dict[str, str]] = []
    for item in extract_mentions(text, limit=MAX_MENTIONS):
        if item.entity_type is None:
            continue
        mentions.append({"type": item.type.value, "value": item.value, "label": item.label})
        add(item.entity_type, item.value, "mentions")
    for attachment in parsed.get("attachments") or []:
        digest = attachment.get("sha256")
        if isinstance(digest, str) and len(digest) == 64:
            add(EntityType.FILE_HASH, digest, "has_attachment")
    if location is not None:
        add(
            EntityType.GEOGRAPHIC_LOCATION,
            coordinate_key(location["latitude"], location["longitude"]),
            "embedded_location",
        )
    return related, mentions


async def _similar_images(
    session: AsyncSession, caller: Caller, sha256: str, hashes: dict[str, str], limit: int
) -> list[SimilarImage]:
    """Earlier images the caller can see whose pHash (and dHash) are close."""
    visibility = await visibility_for(session, caller)
    rows = (
        await session.execute(
            select(Evidence.entity_id, Evidence.raw_sha256, Evidence.normalized)
            .where(
                Evidence.observation_kind == ANALYSIS,
                Evidence.normalized["entity"]["type"].astext == EntityType.IMAGE.value,
                visibility.evidence(),
            )
            .order_by(Evidence.collected_at.desc())
            .limit(MAX_COMPARED_IMAGES)
        )
    ).all()
    best: dict[uuid.UUID, SimilarImage] = {}
    for entity_id, raw_sha256, normalized in rows:
        if raw_sha256 == sha256:
            continue
        attributes = (normalized or {}).get("attributes") or {}
        other = (attributes.get("image") or {}).get("hashes") or {}
        try:
            distance = hamming(hashes["phash"], other["phash"])
            # Both hashes must agree: pHash alone matches some unrelated flat images.
            if hamming(hashes["dhash"], other["dhash"]) > limit * 2:
                continue
        except (KeyError, ValueError, TypeError):
            continue
        if distance <= limit and (entity_id not in best or distance < best[entity_id].distance):
            best[entity_id] = SimilarImage(
                entity_id=entity_id,
                sha256=str(raw_sha256),
                name=attributes.get("file_name"),
                distance=distance,
            )
    return sorted(best.values(), key=lambda item: (item.distance, item.sha256))[:50]


async def analyse_file(
    session: AsyncSession,
    runtime: IntelRuntime,
    content: bytes,
    *,
    file_name: str | None,
    actor: Actor,
    caller: Caller,
    ocr: bool = True,
    investigation_id: uuid.UUID | None = None,
    request: RequestInfo | None = None,
) -> FileAnalysis:
    """Read, store and record a submitted image or document. Commits."""
    settings = runtime.settings.files
    if not content:
        raise _refused("The file is empty.")
    name = PurePath(file_name.replace("\\", "/")).name[:200] if file_name else None
    sha256 = sha256_hex(content)
    try:
        answer = await parse_isolated(content, settings)
    except ParseFailed as error:
        raise _refused(str(error)) from error
    if answer.result is None:
        record(
            session,
            action="files.refused",
            actor=actor,
            outcome="failure",
            target_type="file",
            target_id=None,
            request=request,
            details={"sha256": sha256, "file_name": name, "reason": answer.refused},
            investigation_id=investigation_id,
        )
        await session.commit()
        raise _refused(answer.refused or "The file was not read.")
    parsed = answer.result
    if investigation_id is not None:
        await open_case_for_import(session, investigation_id, caller)
    kind = str(parsed["kind"])
    entity_type = EntityType.IMAGE if kind in ("image", "svg") else EntityType.DOCUMENT
    image: dict[str, Any] | None = parsed.get("image")
    warnings = list(parsed.get("warnings") or [])
    ocr_result = OcrResult("skipped")
    if kind == "image" and ocr:
        ocr_result = await recognise(content, settings)
        if ocr_result.status == "failed" and ocr_result.message:
            warnings.append(ocr_result.message)
    text = str(parsed.get("text") or "")
    if ocr_result.text:
        text = f"{text}\n{ocr_result.text}" if text else ocr_result.text
    location = (image or {}).get("gps") if image else None
    related, mentions = _related(parsed, text, location)
    similar: list[SimilarImage] = []
    hashes = (image or {}).get("hashes")
    if isinstance(hashes, dict):
        similar = await _similar_images(
            session, caller, sha256, hashes, settings.similarity_max_distance
        )
        for item in similar:
            related.append(
                RelatedEntity(
                    type=EntityType.IMAGE,
                    value=item.sha256,
                    display=item.name,
                    relation="visually_similar_to",
                )
            )
    excerpt = text[: settings.stored_text_chars]
    caveats = [METADATA_CAVEAT]
    if location is not None:
        caveats.append(LOCATION_CAVEAT)
    if similar:
        caveats.append(SIMILARITY_CAVEAT)
    if ocr_result.status == "done":
        caveats.append("Text read from the image by OCR is a machine reading and can be wrong.")
    attributes: dict[str, Any] = {
        "file_name": name,
        "sha256": sha256,
        "size": len(content),
        "kind": kind,
        "format": parsed["format"],
        "media_type": parsed["media_type"],
        "metadata": parsed.get("metadata") or {},
        "flags": parsed.get("flags") or {},
        "warnings": warnings,
        "text": excerpt,
        "text_chars": len(text),
        "text_truncated": bool(parsed.get("text_truncated")) or len(text) > len(excerpt),
        "links": (parsed.get("links") or [])[:MAX_RELATED_LINKS],
        "link_count": len(parsed.get("links") or []),
        "attachments": parsed.get("attachments") or [],
        "mentions": mentions,
        "ocr": {
            "status": ocr_result.status,
            "message": ocr_result.message,
            "languages": ocr_result.languages,
            "chars": len(ocr_result.text),
        },
        "similar": [
            {"sha256": item.sha256, "name": item.name, "distance": item.distance}
            for item in similar
        ],
        "caveats": caveats,
    }
    if image is not None:
        attributes["image"] = image
    label = name or f"{parsed['format']} {sha256[:12]}"
    items = [
        Observation(
            kind=ANALYSIS,
            entity_type=entity_type,
            entity_value=sha256,
            entity_display=label,
            attributes=attributes,
            related=tuple(related),
        )
    ]
    if location is not None:
        items.append(
            Observation(
                kind=EMBEDDED_LOCATION,
                entity_type=EntityType.GEOGRAPHIC_LOCATION,
                entity_value=coordinate_key(location["latitude"], location["longitude"]),
                attributes={
                    **location,
                    "source": "exif_gps",
                    "precision": "stated by the file",
                    "file_sha256": sha256,
                    "file_name": name,
                    "caveat": LOCATION_CAVEAT,
                },
            )
        )
    stored = await store_upload(session, runtime, content, str(parsed["media_type"]))
    try:
        recorded = await record_upload(
            session,
            stored,
            items,
            source_id=FILE_IMPORT,
            capability=f"files.{kind}",
            investigation_id=investigation_id,
        )
        record(
            session,
            action="files.analysed",
            actor=actor,
            target_type="evidence",
            target_id=recorded[0].id,
            request=request,
            details={
                "sha256": sha256,
                "file_name": name,
                "format": parsed["format"],
                "size": len(content),
                "mentions": len(mentions),
                "location": location is not None,
                "similar": len(similar),
                "ocr": ocr_result.status,
            },
            investigation_id=investigation_id,
        )
        await session.commit()
    except Exception:
        stored.discard()
        raise
    return FileAnalysis(
        sha256=sha256,
        entity_id=recorded[0].entity_id,
        entity_type=entity_type,
        kind=kind,
        format=str(parsed["format"]),
        media_type=str(parsed["media_type"]),
        file_name=name,
        size=len(content),
        evidence_ids=[item.id for item in recorded],
        metadata=attributes["metadata"],
        flags=attributes["flags"],
        warnings=warnings,
        text_excerpt=excerpt,
        text_chars=len(text),
        mentions=mentions,
        links=attributes["link_count"],
        attachments=attributes["attachments"],
        location=location,
        similar=similar,
        ocr=ocr_result,
        image=image,
        caveats=caveats,
    )
