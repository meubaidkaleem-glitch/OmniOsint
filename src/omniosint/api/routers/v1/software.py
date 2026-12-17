"""Software and supply chain: SBOM import (Phase 6)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, status
from pydantic import BaseModel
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
from omniosint.database.models import Evidence
from omniosint.software.sbom import SBOM, import_sbom

router = APIRouter(prefix="/software", tags=["software"])

SBOM_PATH = "/api/v1/software/sboms"
# Paths whose request bodies are files: they have their own size limit.
UPLOAD_PATHS = (SBOM_PATH,)

CanRun = Annotated[Principal, Depends(require(Permission.COLLECTION_RUN))]
CanRead = Annotated[Principal, Depends(require(Permission.EVIDENCE_READ))]


class SbomImportOut(BaseModel):
    sha256: str
    document_entity_id: uuid.UUID
    evidence_count: int
    format: str
    spec_version: str | None
    name: str | None
    components: int
    with_purl: int
    checkable: int
    warnings: list[str]
    check_request_id: uuid.UUID | None
    check_message: str | None


class SbomOut(BaseModel):
    evidence_id: uuid.UUID
    document_entity_id: uuid.UUID
    sha256: str
    name: str | None
    file_name: str | None
    format: str | None
    components: int | None
    investigation_id: uuid.UUID | None
    imported_at: datetime


class SbomList(BaseModel):
    items: list[SbomOut]


@router.post(
    "/sboms",
    response_model=SbomImportOut,
    status_code=status.HTTP_201_CREATED,
    summary="Import an SBOM",
    description=(
        "The request body is the SBOM file itself: CycloneDX (1.2 to 1.6) or SPDX (2.2, 2.3) "
        "in JSON. It is stored encrypted as evidence with its components and dependencies, "
        "and, unless `check` is false, its components with package URLs and versions are "
        "queued for an OSV check. Nothing in the file is executed or fetched."
    ),
    openapi_extra={
        **permission_doc(Permission.COLLECTION_RUN),
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": {"type": "object"}}},
        },
    },
    responses={
        **{code: ERROR_RESPONSES[code] for code in (401, 403, 404, 409, 422)},
        413: {"description": "The file is larger than server.max_upload_bytes."},
    },
)
async def import_sbom_file(
    request: Request,
    principal: CanRun,
    intel: IntelDep,
    session: SessionDep,
    info: RequestInfoDep,
    file_name: Annotated[str | None, Query(max_length=200)] = None,
    check: bool = True,
    investigation_id: uuid.UUID | None = None,
) -> SbomImportOut:
    content = await request.body()
    result = await import_sbom(
        session,
        intel,
        content,
        file_name=file_name,
        actor=principal.actor,
        caller=caller_of(principal),
        check=check,
        investigation_id=investigation_id,
        request=info,
    )
    parsed = result.parsed
    return SbomImportOut(
        sha256=result.sha256,
        document_entity_id=result.document_entity_id,
        evidence_count=len(result.evidence_ids),
        format=parsed.format,
        spec_version=parsed.spec_version,
        name=parsed.name,
        components=len(parsed.components),
        with_purl=len(parsed.purls),
        checkable=len(parsed.checkable),
        warnings=parsed.warnings,
        check_request_id=result.check_request.id if result.check_request else None,
        check_message=result.check_message,
    )


@router.get(
    "/sboms",
    response_model=SbomList,
    summary="List imported SBOMs",
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses={code: ERROR_RESPONSES[code] for code in (401, 403)},
)
async def list_sboms(
    principal: CanRead,
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> SbomList:
    visibility = await visibility_for(session, caller_of(principal))
    rows = (
        await session.execute(
            select(Evidence)
            .where(Evidence.observation_kind == SBOM, visibility.evidence())
            .order_by(Evidence.collected_at.desc())
            .limit(limit)
        )
    ).scalars()
    items: list[SbomOut] = []
    for item in rows:
        values: dict[str, Any] = (item.normalized or {}).get("attributes") or {}
        items.append(
            SbomOut(
                evidence_id=item.id,
                document_entity_id=item.entity_id,
                sha256=str(item.raw_sha256),
                name=values.get("name"),
                file_name=values.get("file_name"),
                format=values.get("format"),
                components=values.get("component_count"),
                investigation_id=item.investigation_id,
                imported_at=item.collected_at,
            )
        )
    return SbomList(items=items)
