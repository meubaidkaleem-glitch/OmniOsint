"""Generating, listing, reading and deleting reports.

A report is rendered when it is asked for, from the case as it is then, and
stored encrypted in the report store (an object store of its own, under the
installation's object key). The record keeps its SHA-256, which is also in
the audit trail and sent with every download, so a copy can be checked later.

Generating needs read access to the case: a report shows nothing its reader
could not already see. Raw provider responses are never included. Deleting a
report needs edit rights on the case, or being the one who generated it.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import Select, delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint import __version__
from omniosint.audit.service import SYSTEM_ACTOR, RequestInfo, record
from omniosint.cases.access import Caller, Visibility, allows
from omniosint.cases.service import open_case
from omniosint.cases.views import export_case
from omniosint.core.config import Settings
from omniosint.core.errors import NotFound, PermissionDenied, ValidationFailed
from omniosint.core.pagination import Page, clamp_limit, decode_cursor, encode_cursor
from omniosint.core.timeutil import isoformat, utcnow
from omniosint.database.models import Investigation, Report
from omniosint.evidence.objectstore import ObjectStore, ObjectStoreError
from omniosint.reporting.csv_writer import write_csv
from omniosint.reporting.document import ReportOptions, build_document
from omniosint.reporting.html_writer import write_html
from omniosint.reporting.pdf_writer import write_pdf
from omniosint.reporting.stix import write_stix
from omniosint.reporting.types import FORMATS, REPORT_TYPES, TLP_LEVELS

_UNSAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass(frozen=True, slots=True)
class ReportRequest:
    report_type: str
    format: str
    tlp: str | None = None
    redact: bool = True
    include_notes: bool = False
    include_rejected: bool = False
    include_details: bool = True


@dataclass(frozen=True, slots=True)
class ReportView:
    report: Report
    case_ref: str
    case_title: str


def _validate(request: ReportRequest) -> None:
    errors = []
    kind = REPORT_TYPES.get(request.report_type)
    if kind is None:
        errors.append({"field": "report_type", "message": "Unknown report type."})
    elif request.format not in kind.formats:
        errors.append(
            {
                "field": "format",
                "message": f"A {kind.title.lower()} can be written as "
                + ", ".join(kind.formats)
                + ".",
            }
        )
    if request.format not in FORMATS:
        errors.append({"field": "format", "message": "Unknown format."})
    if request.tlp is not None and request.tlp not in TLP_LEVELS:
        errors.append({"field": "tlp", "message": "Choose clear, green, amber or red."})
    if errors:
        raise ValidationFailed("The report cannot be generated.", details=errors)


def render(document: dict[str, object], fmt: str) -> bytes:
    if fmt == "html":
        return write_html(document)
    if fmt == "pdf":
        return write_pdf(document)
    if fmt == "csv":
        return write_csv(document)
    if fmt == "stix":
        return write_stix(document)
    body = {key: value for key, value in document.items() if key != "csv"}
    return json.dumps(body, ensure_ascii=False, indent=2, default=str).encode("utf-8")


async def generate(
    session: AsyncSession,
    caller: Caller,
    case_identifier: str | uuid.UUID,
    request: ReportRequest,
    *,
    store: ObjectStore,
    settings: Settings,
    info: RequestInfo | None = None,
) -> ReportView:
    """Render the report, store it encrypted, record it and audit it."""
    _validate(request)
    opened = await open_case(session, case_identifier, caller)
    case = opened.case
    label = caller.actor.label
    export = await export_case(session, case, exported_by=label, include_raw=False)
    now = utcnow()
    options = ReportOptions(
        tlp=request.tlp,
        redact=request.redact,
        include_notes=request.include_notes,
        include_rejected=request.include_rejected,
        include_details=request.include_details,
        organisation=settings.reports.organisation,
    )
    document = build_document(
        export,
        request.report_type,
        options,
        generated_at=isoformat(now) or "",
        generated_by=label,
        app_version=__version__,
    )
    content = render(document, request.format)
    stored = store.put(content)
    media_type, extension = FORMATS[request.format]
    stamp = now.strftime("%Y%m%d-%H%M%S")
    file_name = _UNSAFE_NAME.sub("-", f"{case.case_ref}-{request.report_type}-{stamp}.{extension}")
    counts = document["counts"]
    assert isinstance(counts, dict)
    report = Report(
        investigation_id=case.id,
        report_type=request.report_type,
        format=request.format,
        title=str(document["report"]["title"])[:300],
        parameters=options.as_dict(),
        sha256=stored.sha256,
        size=stored.size,
        media_type=media_type,
        file_name=file_name[:200],
        evidence_count=int(counts["evidence"]),
        finding_count=int(counts["findings"]),
        includes_simulated=bool(counts["simulated_evidence"]),
        generated_by=caller.user_id,
        generated_by_label=label[:150],
        generated_at=now,
    )
    session.add(report)
    await session.flush()
    record(
        session,
        action="report.generated",
        actor=caller.actor,
        target_type="report",
        target_id=report.id,
        request=info,
        details={
            "case": case.case_ref,
            "type": request.report_type,
            "format": request.format,
            "sha256": stored.sha256,
            "size": stored.size,
            "evidence": report.evidence_count,
            "findings": report.finding_count,
            "options": options.as_dict(),
        },
        investigation_id=case.id,
    )
    await session.commit()
    return ReportView(report, case.case_ref, case.title)


def _visible[*T](query: Select[*T], visibility: Visibility) -> Select[*T]:
    if visibility.all_cases:
        return query
    if not visibility.case_ids:
        return query.where(Report.id.is_(None))
    return query.where(Report.investigation_id.in_(visibility.case_ids))


async def list_reports(
    session: AsyncSession,
    visibility: Visibility,
    *,
    investigation_id: uuid.UUID | None = None,
    limit: int | None = None,
    cursor: str | None = None,
) -> Page[ReportView]:
    """Newest first; only reports of cases the caller may read."""
    page_size = clamp_limit(limit)
    query = _visible(
        select(Report, Investigation.case_ref, Investigation.title).join(
            Investigation, Investigation.id == Report.investigation_id
        ),
        visibility,
    ).where(Investigation.deleted_at.is_(None))
    if investigation_id is not None:
        query = query.where(Report.investigation_id == investigation_id)
    if cursor:
        raw_time, raw_id = decode_cursor(cursor, parts=2)
        try:
            cursor_time = datetime.fromisoformat(str(raw_time).replace("Z", "+00:00"))
            cursor_id = uuid.UUID(str(raw_id))
        except ValueError as exc:
            raise ValidationFailed("The cursor is not valid.") from exc
        query = query.where(
            (Report.generated_at < cursor_time)
            | ((Report.generated_at == cursor_time) & (Report.id < cursor_id))
        )
    rows = list(
        (
            await session.execute(
                query.order_by(Report.generated_at.desc(), Report.id.desc()).limit(page_size + 1)
            )
        ).all()
    )
    items = [ReportView(row[0], row[1], row[2]) for row in rows[:page_size]]
    next_cursor = None
    if len(rows) > page_size and items:
        last = items[-1].report
        next_cursor = encode_cursor([isoformat(last.generated_at), str(last.id)])
    return Page(items=items, next_cursor=next_cursor)


async def open_report(
    session: AsyncSession, caller: Caller, report_id: str | uuid.UUID, need: str = "read"
) -> ReportView:
    try:
        identifier = report_id if isinstance(report_id, uuid.UUID) else uuid.UUID(str(report_id))
    except ValueError as exc:
        raise NotFound("The report was not found.") from exc
    report = await session.get(Report, identifier)
    if report is None:
        raise NotFound("The report was not found.")
    try:
        opened = await open_case(session, report.investigation_id, caller)
    except NotFound as exc:
        raise NotFound("The report was not found.") from exc
    if need == "delete" and not (
        allows(opened.role, "edit") or (caller.user_id and caller.user_id == report.generated_by)
    ):
        raise PermissionDenied(
            "Only someone who can change the investigation, or who generated the report, "
            "can delete it."
        )
    return ReportView(report, opened.case.case_ref, opened.case.title)


async def read_content(
    session: AsyncSession,
    caller: Caller,
    report_id: str | uuid.UUID,
    *,
    store: ObjectStore,
    info: RequestInfo | None = None,
) -> tuple[ReportView, bytes]:
    """The report's bytes, checked against its hash; the download is audited."""
    view = await open_report(session, caller, report_id)
    try:
        content = store.get(view.report.sha256)
    except ObjectStoreError as exc:
        raise NotFound("The report file is missing or damaged; generate the report again.") from exc
    record(
        session,
        action="report.downloaded",
        actor=caller.actor,
        target_type="report",
        target_id=view.report.id,
        request=info,
        details={"case": view.case_ref, "sha256": view.report.sha256},
        investigation_id=view.report.investigation_id,
    )
    await session.commit()
    return view, content


async def delete_report(
    session: AsyncSession,
    caller: Caller,
    report_id: str | uuid.UUID,
    *,
    store: ObjectStore,
    info: RequestInfo | None = None,
) -> None:
    view = await open_report(session, caller, report_id, need="delete")
    report = view.report
    sha256 = report.sha256
    record(
        session,
        action="report.deleted",
        actor=caller.actor,
        target_type="report",
        target_id=report.id,
        request=info,
        details={"case": view.case_ref, "sha256": sha256, "type": report.report_type},
        investigation_id=report.investigation_id,
    )
    await session.delete(report)
    await session.commit()
    await _drop_unreferenced(session, store, [sha256])


async def _drop_unreferenced(session: AsyncSession, store: ObjectStore, hashes: list[str]) -> int:
    """Delete stored files no report refers to any more (identical reports share one)."""
    if not hashes:
        return 0
    used = set(
        (await session.execute(select(Report.sha256).where(Report.sha256.in_(hashes)))).scalars()
    )
    removed = 0
    for sha256 in set(hashes) - used:
        removed += int(store.delete(sha256))
    return removed


async def referenced_hashes(session: AsyncSession) -> set[str]:
    return set((await session.execute(select(Report.sha256).distinct())).scalars())


async def purge_reports(
    session: AsyncSession, store: ObjectStore, retention_days: int | None
) -> int:
    """Housekeeping: delete reports past ``reports.retention_days``, then any
    stored file no report refers to (a purged case's reports, for instance)."""
    removed = 0
    dropped: set[str] = set()
    if retention_days is not None:
        cutoff = utcnow() - timedelta(days=retention_days)
        result = await session.execute(
            delete(Report).where(Report.generated_at < cutoff).returning(Report.sha256)
        )
        hashes = list(result.scalars())
        removed, dropped = len(hashes), set(hashes)
        if removed:
            record(
                session,
                action="report.purged",
                actor=SYSTEM_ACTOR,
                target_type="report",
                details={"removed": removed, "older_than_days": retention_days},
            )
        await session.commit()
    keep = await referenced_hashes(session)
    # The purged reports' files go now; other files no report refers to only
    # after an hour, so a report being generated right now is not touched.
    for sha256 in dropped - keep:
        store.delete(sha256)
    store.prune(keep, older_than_seconds=3600)
    return removed
