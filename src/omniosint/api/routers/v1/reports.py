"""Reports (Phase 13).

Generating and reading reports needs ``cases:read`` and read access to the
case: a report shows only what its reader could already see, and never raw
provider responses. Deleting one needs the right to change the case, or having
generated it. Every generation, download and deletion is audited with the
file's SHA-256, which is also sent with each download.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, Field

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
from omniosint.cases.service import open_case
from omniosint.reporting import service
from omniosint.reporting.types import FORMAT_LABELS, REPORT_TYPES

router = APIRouter(prefix="/reports", tags=["reports"])

CanRead = Annotated[Principal, Depends(require(Permission.CASES_READ))]
ReportType = Literal["summary", "findings", "evidence", "entities", "collection"]
ReportFormat = Literal["html", "pdf", "json", "csv", "stix"]
Tlp = Literal["clear", "green", "amber", "red"]
_DOC = permission_doc(Permission.CASES_READ)


def _errors(*codes: int) -> dict[int | str, dict[str, Any]]:
    return {code: ERROR_RESPONSES[code] for code in codes}


class FormatOut(BaseModel):
    key: ReportFormat
    label: str


class ReportTypeOut(BaseModel):
    key: ReportType
    title: str
    description: str
    formats: list[FormatOut]
    csv_table: str


class ReportTypeList(BaseModel):
    items: list[ReportTypeOut]
    tlp_levels: list[Tlp]


class ReportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    investigation: str = Field(description="The case's identifier or reference.", max_length=64)
    report_type: ReportType
    format: ReportFormat
    tlp: Tlp | None = Field(
        default=None, description="Traffic Light Protocol label printed on every page."
    )
    redact: bool = Field(
        default=True, description="Mask values that look like credentials (on by default)."
    )
    include_notes: bool = Field(default=False, description="Add analyst notes (summary only).")
    include_rejected: bool = Field(default=False, description="List rejected findings too.")
    include_details: bool = Field(
        default=True, description="Show what each evidence record says, not only its source."
    )


class ReportOut(BaseModel):
    id: uuid.UUID
    investigation_id: uuid.UUID
    case_ref: str
    case_title: str
    report_type: ReportType
    format: ReportFormat
    title: str
    parameters: dict[str, Any]
    sha256: str
    size: int
    media_type: str
    file_name: str
    evidence_count: int
    finding_count: int
    includes_simulated: bool
    generated_by: str
    generated_at: datetime


class ReportList(BaseModel):
    items: list[ReportOut]
    next_cursor: str | None


def _out(view: service.ReportView) -> ReportOut:
    report = view.report
    return ReportOut(
        id=report.id,
        investigation_id=report.investigation_id,
        case_ref=view.case_ref,
        case_title=view.case_title,
        report_type=report.report_type,
        format=report.format,
        title=report.title,
        parameters=report.parameters,
        sha256=report.sha256,
        size=report.size,
        media_type=report.media_type,
        file_name=report.file_name,
        evidence_count=report.evidence_count,
        finding_count=report.finding_count,
        includes_simulated=report.includes_simulated,
        generated_by=report.generated_by_label,
        generated_at=report.generated_at,
    )


@router.get(
    "/types",
    response_model=ReportTypeList,
    summary="Report types and formats",
    description="The report types, what each shows, and the formats each can be written in.",
    openapi_extra=_DOC,
    responses=_errors(401, 403),
)
async def report_types(principal: CanRead) -> ReportTypeList:
    return ReportTypeList(
        items=[
            ReportTypeOut(
                key=kind.key,
                title=kind.title,
                description=kind.description,
                formats=[FormatOut(key=fmt, label=FORMAT_LABELS[fmt]) for fmt in kind.formats],
                csv_table=kind.csv_table,
            )
            for kind in REPORT_TYPES.values()
        ],
        tlp_levels=["clear", "green", "amber", "red"],
    )


@router.get(
    "",
    response_model=ReportList,
    summary="List reports",
    description="Newest first; only reports of cases the caller may read.",
    openapi_extra=_DOC,
    responses=_errors(401, 403, 404, 422),
)
async def list_reports(
    principal: CanRead,
    session: SessionDep,
    investigation: Annotated[str | None, Query(max_length=64)] = None,
    limit: Annotated[int | None, Query(ge=1, le=200)] = None,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> ReportList:
    caller = caller_of(principal)
    case_id = None
    if investigation:
        case_id = (await open_case(session, investigation, caller)).case.id
    page = await service.list_reports(
        session,
        await visibility_for(session, caller),
        investigation_id=case_id,
        limit=limit,
        cursor=cursor,
    )
    return ReportList(items=[_out(view) for view in page.items], next_cursor=page.next_cursor)


@router.post(
    "",
    response_model=ReportOut,
    status_code=201,
    summary="Generate a report",
    description=(
        "Renders the report from the case as it is now and stores it encrypted. Raw provider "
        "responses are never included. Credential-like values are masked unless `redact` is "
        "false. Audited with the file's SHA-256."
    ),
    openapi_extra=_DOC,
    responses=_errors(401, 403, 404, 422),
)
async def generate_report(
    body: ReportIn,
    principal: CanRead,
    session: SessionDep,
    intel: IntelDep,
    info: RequestInfoDep,
) -> ReportOut:
    view = await service.generate(
        session,
        caller_of(principal),
        body.investigation,
        service.ReportRequest(
            report_type=body.report_type,
            format=body.format,
            tlp=body.tlp,
            redact=body.redact,
            include_notes=body.include_notes,
            include_rejected=body.include_rejected,
            include_details=body.include_details,
        ),
        store=intel.report_store,
        settings=intel.settings,
        info=info,
    )
    return _out(view)


@router.get(
    "/{report_id}",
    response_model=ReportOut,
    summary="A report's record",
    openapi_extra=_DOC,
    responses=_errors(401, 403, 404),
)
async def get_report(report_id: str, principal: CanRead, session: SessionDep) -> ReportOut:
    return _out(await service.open_report(session, caller_of(principal), report_id))


@router.get(
    "/{report_id}/download",
    summary="Download a report",
    description=(
        "The file as generated. `X-Content-SHA256` carries its hash, which matches the record "
        "and the audit trail. Audited."
    ),
    openapi_extra=_DOC,
    responses={
        **_errors(401, 403, 404),
        200: {
            "description": "The report file",
            "content": {
                "text/html": {},
                "application/pdf": {},
                "application/json": {},
                "text/csv": {},
                "application/stix+json": {},
            },
        },
    },
)
async def download_report(
    report_id: str,
    principal: CanRead,
    session: SessionDep,
    intel: IntelDep,
    info: RequestInfoDep,
) -> Response:
    view, content = await service.read_content(
        session, caller_of(principal), report_id, store=intel.report_store, info=info
    )
    report = view.report
    return Response(
        content=content,
        media_type=report.media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{report.file_name}"',
            "X-Content-SHA256": report.sha256,
            "X-Content-Type-Options": "nosniff",
            # An HTML report must not run anything even if opened from here.
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
        },
    )


@router.delete(
    "/{report_id}",
    status_code=204,
    summary="Delete a report",
    description="Needs the right to change the case, or having generated the report. Audited.",
    openapi_extra=_DOC,
    responses=_errors(401, 403, 404),
)
async def delete_report(
    report_id: str,
    principal: CanRead,
    session: SessionDep,
    intel: IntelDep,
    info: RequestInfoDep,
) -> Response:
    await service.delete_report(
        session, caller_of(principal), report_id, store=intel.report_store, info=info
    )
    return Response(status_code=204)
