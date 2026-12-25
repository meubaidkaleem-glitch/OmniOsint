"""Images and documents (Phase 9).

Submitting a file needs ``collection:run``; reading needs ``evidence:read``,
and shows only files whose evidence the caller may see.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Path, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from omniosint.api.deps import (
    IntelDep,
    RequestInfoDep,
    SessionDep,
    caller_of,
    permission_doc,
    require,
)
from omniosint.api.schemas.common import ERROR_RESPONSES
from omniosint.auth.permissions import Permission
from omniosint.auth.service import Principal
from omniosint.cases.access import visibility_for
from omniosint.core.errors import NotFound
from omniosint.database.models import Evidence
from omniosint.files.ocr import ocr_status
from omniosint.files.service import ANALYSIS, FileAnalysis, analyse_file

router = APIRouter(prefix="/files", tags=["files"])

UPLOAD_PATH = "/api/v1/files"
CanRun = Annotated[Principal, Depends(require(Permission.COLLECTION_RUN))]
CanRead = Annotated[Principal, Depends(require(Permission.EVIDENCE_READ))]
Sha256 = Annotated[str, Path(pattern=r"^[0-9a-f]{64}$")]


class SimilarOut(BaseModel):
    entity_id: uuid.UUID | None = None
    sha256: str
    name: str | None
    distance: int = Field(description="Bits that differ between the pHashes, of 64.")


class OcrOut(BaseModel):
    status: Literal["done", "not_installed", "failed", "skipped"]
    message: str | None = None
    languages: str | None = None
    chars: int = 0


class FileOut(BaseModel):
    """What was read from a file. Metadata is the file's own statement."""

    evidence_id: uuid.UUID
    entity_id: uuid.UUID
    entity_type: Literal["image", "document"]
    sha256: str
    file_name: str | None
    kind: str = Field(description="image, svg, pdf, office, email, html or text.")
    format: str
    media_type: str
    size: int
    metadata: dict[str, Any]
    flags: dict[str, Any]
    warnings: list[str]
    text: str = Field(description="The text read from the file, up to files.stored_text_chars.")
    text_chars: int
    text_truncated: bool
    links: list[str]
    link_count: int
    attachments: list[dict[str, Any]]
    mentions: list[dict[str, str]]
    image: dict[str, Any] | None
    location: dict[str, Any] | None
    similar: list[SimilarOut]
    ocr: OcrOut
    caveats: list[str]
    investigation_id: uuid.UUID | None
    analysed_at: datetime


class FileSummaryOut(BaseModel):
    evidence_id: uuid.UUID
    entity_id: uuid.UUID
    entity_type: Literal["image", "document"]
    sha256: str
    file_name: str | None
    format: str | None
    size: int | None
    mentions: int
    has_location: bool
    similar: int
    investigation_id: uuid.UUID | None
    analysed_at: datetime


class FileList(BaseModel):
    items: list[FileSummaryOut]


class FileStatusOut(BaseModel):
    ocr_available: bool
    ocr_message: str
    max_upload_bytes: int
    parse_timeout_seconds: float
    max_image_pixels: int
    max_pdf_pages: int
    similarity_max_distance: int
    formats: list[str]


FORMATS = [
    "JPEG, PNG, GIF, BMP, TIFF and WebP images (metadata, EXIF, GPS, perceptual hashes; "
    "text by OCR when Tesseract is installed)",
    "SVG images (text and links; scripts are never run)",
    "PDF documents (metadata, text, links, attachment names)",
    "Word, Excel and PowerPoint documents (.docx, .xlsx, .pptx)",
    "Email messages (.eml): headers, text and attachment hashes",
    "HTML pages and plain text",
]


def _out(item: Evidence) -> FileOut:
    values: dict[str, Any] = (item.normalized or {}).get("attributes") or {}
    entity = (item.normalized or {}).get("entity") or {}
    image = values.get("image")
    return FileOut(
        evidence_id=item.id,
        entity_id=item.entity_id,
        entity_type="image" if entity.get("type") == "image" else "document",
        sha256=str(item.raw_sha256),
        file_name=values.get("file_name"),
        kind=str(values.get("kind") or ""),
        format=str(values.get("format") or ""),
        media_type=str(values.get("media_type") or ""),
        size=int(values.get("size") or 0),
        metadata=values.get("metadata") or {},
        flags=values.get("flags") or {},
        warnings=values.get("warnings") or [],
        text=str(values.get("text") or ""),
        text_chars=int(values.get("text_chars") or 0),
        text_truncated=bool(values.get("text_truncated")),
        links=values.get("links") or [],
        link_count=int(values.get("link_count") or 0),
        attachments=values.get("attachments") or [],
        mentions=values.get("mentions") or [],
        image=image,
        location=(image or {}).get("gps"),
        similar=[SimilarOut(**entry) for entry in values.get("similar") or []],
        ocr=OcrOut(**(values.get("ocr") or {"status": "skipped"})),
        caveats=values.get("caveats") or [],
        investigation_id=item.investigation_id,
        analysed_at=item.collected_at,
    )


def _analysis_out(result: FileAnalysis, evidence: Evidence) -> FileOut:
    out = _out(evidence)
    ids = {item.sha256: item.entity_id for item in result.similar}
    out.similar = [
        SimilarOut(entity_id=ids.get(item.sha256), **item.model_dump(exclude={"entity_id"}))
        for item in out.similar
    ]
    return out


@router.get(
    "/status",
    response_model=FileStatusOut,
    summary="What file analysis can do here",
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses={code: ERROR_RESPONSES[code] for code in (401, 403)},
)
async def file_status(principal: CanRead, intel: IntelDep) -> FileStatusOut:
    settings = intel.settings
    available, message = ocr_status(settings.files)
    return FileStatusOut(
        ocr_available=available,
        ocr_message=message,
        max_upload_bytes=settings.server.max_upload_bytes,
        parse_timeout_seconds=settings.files.parse_timeout_seconds,
        max_image_pixels=settings.files.max_image_pixels,
        max_pdf_pages=settings.files.max_pdf_pages,
        similarity_max_distance=settings.files.similarity_max_distance,
        formats=FORMATS,
    )


@router.post(
    "",
    response_model=FileOut,
    status_code=status.HTTP_201_CREATED,
    summary="Analyse an image or document",
    description=(
        "The request body is the file itself. It is read in a separate process with time "
        "and memory limits; nothing in it is run, rendered or fetched. The file is stored "
        "encrypted as evidence with its metadata, text, the identifiers its text mentions, "
        "its links, any coordinates written into it, and earlier images that look similar. "
        "Executables, archives and unrecognised binary files are refused (422)."
    ),
    openapi_extra={
        **permission_doc(Permission.COLLECTION_RUN),
        "requestBody": {
            "required": True,
            "content": {
                "application/octet-stream": {"schema": {"type": "string", "format": "binary"}}
            },
        },
    },
    responses={
        **{code: ERROR_RESPONSES[code] for code in (401, 403, 404, 409, 422)},
        413: {"description": "The file is larger than server.max_upload_bytes."},
    },
)
async def submit_file(
    request: Request,
    principal: CanRun,
    intel: IntelDep,
    session: SessionDep,
    info: RequestInfoDep,
    file_name: Annotated[str | None, Query(max_length=200)] = None,
    ocr: Annotated[
        bool, Query(description="Read text in images with Tesseract, if installed.")
    ] = True,
    investigation_id: uuid.UUID | None = None,
) -> FileOut:
    content = await request.body()
    result = await analyse_file(
        session,
        intel,
        content,
        file_name=file_name,
        actor=principal.actor,
        caller=caller_of(principal),
        ocr=ocr,
        investigation_id=investigation_id,
        request=info,
    )
    evidence = await session.get(Evidence, result.evidence_ids[0])
    assert evidence is not None
    return _analysis_out(result, evidence)


@router.get(
    "",
    response_model=FileList,
    summary="List analysed images and documents",
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses={code: ERROR_RESPONSES[code] for code in (401, 403)},
)
async def list_files(
    principal: CanRead,
    session: SessionDep,
    kind: Annotated[Literal["image", "document"] | None, Query()] = None,
    investigation_id: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> FileList:
    visibility = await visibility_for(session, caller_of(principal))
    query = select(Evidence).where(Evidence.observation_kind == ANALYSIS, visibility.evidence())
    if kind is not None:
        query = query.where(Evidence.normalized["entity"]["type"].astext == kind)
    if investigation_id is not None:
        query = query.where(Evidence.investigation_id == investigation_id)
    rows = (
        await session.execute(query.order_by(Evidence.collected_at.desc()).limit(limit))
    ).scalars()
    items = []
    for item in rows:
        values: dict[str, Any] = (item.normalized or {}).get("attributes") or {}
        entity = (item.normalized or {}).get("entity") or {}
        items.append(
            FileSummaryOut(
                evidence_id=item.id,
                entity_id=item.entity_id,
                entity_type="image" if entity.get("type") == "image" else "document",
                sha256=str(item.raw_sha256),
                file_name=values.get("file_name"),
                format=values.get("format"),
                size=values.get("size"),
                mentions=len(values.get("mentions") or []),
                has_location=bool((values.get("image") or {}).get("gps")),
                similar=len(values.get("similar") or []),
                investigation_id=item.investigation_id,
                analysed_at=item.collected_at,
            )
        )
    return FileList(items=items)


@router.get(
    "/{sha256}",
    response_model=FileOut,
    summary="What was read from a file",
    description="The most recent analysis of the file that the caller may see.",
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses={code: ERROR_RESPONSES[code] for code in (401, 403, 404)},
)
async def get_file(principal: CanRead, session: SessionDep, sha256: Sha256) -> FileOut:
    visibility = await visibility_for(session, caller_of(principal))
    item = (
        await session.execute(
            select(Evidence)
            .where(
                Evidence.observation_kind == ANALYSIS,
                Evidence.raw_sha256 == sha256,
                visibility.evidence(),
            )
            .order_by(Evidence.collected_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if item is None:
        raise NotFound("No analysis of this file was found.")
    out = _out(item)
    if out.similar:
        rows = (
            await session.execute(
                select(Evidence.raw_sha256, Evidence.entity_id).where(
                    Evidence.observation_kind == ANALYSIS,
                    Evidence.raw_sha256.in_([entry.sha256 for entry in out.similar]),
                    visibility.evidence(),
                )
            )
        ).all()
        ids = {str(digest): entity for digest, entity in rows}
        # Only images the caller can still see are listed.
        out.similar = [
            entry.model_copy(update={"entity_id": ids[entry.sha256]})
            for entry in out.similar
            if entry.sha256 in ids
        ]
    return out
