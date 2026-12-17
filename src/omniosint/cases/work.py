"""Findings and analyst notes: the analyst's own work inside a case.

A finding states a conclusion and cites evidence attached to the case. In
this phase an analyst sets its status by hand; confidence assessment and
verification arrive with the confidence engine (Phase 7). A finding marked
supported must cite evidence, and one that cites simulated evidence says so.

A finding about a vulnerability says which of two things it states (Phase 6):

* ``product_observed``: a product, version or package that a vulnerability
  affects was seen (a provider's banner, an SBOM component). It must cite real
  evidence of the observation. It does not claim the vulnerability is present.
* ``vulnerability_verified``: the vulnerability was confirmed. It must cite
  real evidence that an analyst has reviewed as verified; a version match alone
  is never enough. If that review is later superseded, the finding says so.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.audit.service import RequestInfo
from omniosint.cases.access import Caller, allows
from omniosint.cases.service import _audit, _clean, _field, ensure_writable, is_attached, open_case
from omniosint.core.errors import Conflict, NotFound, PermissionDenied
from omniosint.core.timeutil import utcnow
from omniosint.database.models import (
    AnalystNote,
    Evidence,
    Finding,
    FindingEvidence,
    Indicator,
    Investigation,
    InvestigationEvidence,
)
from omniosint.database.models.case import (
    FINDING_KINDS,
    FINDING_SEVERITIES,
    FINDING_STATUSES,
    NOTE_TARGETS,
)
from omniosint.evidence.reviews import current_verification

FINDING_STATUS_LABELS = {
    "candidate": "Candidate",
    "needs_review": "Needs review",
    "supported": "Supported",
    "rejected": "Rejected",
}
FINDING_KIND_LABELS = {
    "general": "General",
    "product_observed": "Product observed",
    "vulnerability_verified": "Vulnerability verified",
}
VULNERABILITY_ID = re.compile(r"^[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9][A-Za-z0-9._:-]{1,62}$")


# --------------------------------------------------------------------------- findings
@dataclass(frozen=True, slots=True)
class FindingInput:
    title: str
    summary: str
    category: str | None = None
    severity: str = "info"
    status: str = "candidate"
    evidence_ids: Sequence[uuid.UUID] = ()
    kind: str = "general"
    vulnerability: str | None = None


@dataclass(frozen=True, slots=True)
class FindingChanges:
    title: str | None = None
    summary: str | None = None
    category: str | None = None
    severity: str | None = None
    status: str | None = None
    kind: str | None = None
    vulnerability: str | None = None


@dataclass(frozen=True, slots=True)
class FindingView:
    finding: Finding
    evidence_ids: list[uuid.UUID]
    cites_simulated: bool
    # Cited evidence whose latest review is "verified".
    verified_evidence_ids: list[uuid.UUID]

    @property
    def kind_warning(self) -> str | None:
        """Why a finding's kind is not (or no longer) supported by what it cites."""
        if self.finding.kind == "vulnerability_verified" and not self.verified_evidence_ids:
            return (
                "No cited evidence is currently reviewed as verified, so the vulnerability is "
                "no longer shown to be verified."
            )
        return None


def _check_choice(value: str, choices: tuple[str, ...], name: str) -> str:
    if value not in choices:
        raise _field(name, f"The {name} must be one of: {', '.join(choices)}.")
    return value


async def _evidence_ids(session: AsyncSession, finding_id: uuid.UUID) -> list[uuid.UUID]:
    rows = await session.execute(
        select(FindingEvidence.evidence_id)
        .where(FindingEvidence.finding_id == finding_id)
        .order_by(FindingEvidence.added_at)
    )
    return list(rows.scalars())


async def _verified(session: AsyncSession, evidence_ids: Sequence[uuid.UUID]) -> list[uuid.UUID]:
    """The real evidence among ``evidence_ids`` whose latest review is "verified"."""
    if not evidence_ids:
        return []
    items = (
        (
            await session.execute(
                select(Evidence).where(
                    Evidence.id.in_(list(evidence_ids)), Evidence.is_simulated.is_(False)
                )
            )
        )
        .scalars()
        .all()
    )
    reviews = await current_verification(session, items)
    return [item.id for item in items if reviews[item.id].status == "verified"]


async def _view(session: AsyncSession, finding: Finding) -> FindingView:
    ids = await _evidence_ids(session, finding.id)
    simulated = bool(ids) and bool(
        (
            await session.execute(
                select(func.count())
                .select_from(Evidence)
                .where(Evidence.id.in_(ids), Evidence.is_simulated.is_(True))
            )
        ).scalar_one()
    )
    verified = await _verified(session, ids) if finding.kind != "general" else []
    return FindingView(finding, ids, simulated, verified)


def _vulnerability(value: str | None) -> str | None:
    text = (value or "").strip()
    if not text:
        return None
    normalized = text.upper() if text.upper().startswith("CVE-") else text
    if not VULNERABILITY_ID.match(normalized):
        raise _field("vulnerability", "Give a vulnerability identifier such as CVE-2021-44228.")
    return normalized


async def _check_kind(
    session: AsyncSession, kind: str, vulnerability: str | None, evidence_ids: Sequence[uuid.UUID]
) -> None:
    """Refuse a kind the finding's evidence does not support (see the module notes)."""
    if kind == "general":
        return
    if vulnerability is None:
        raise _field("vulnerability", "Say which vulnerability the finding is about.")
    if kind == "product_observed":
        real = (
            await session.execute(
                select(func.count())
                .select_from(Evidence)
                .where(Evidence.id.in_(list(evidence_ids)), Evidence.is_simulated.is_(False))
            )
        ).scalar_one()
        if not real:
            raise _field(
                "kind",
                "A product observed finding must cite real evidence of the observation.",
            )
        return
    if not await _verified(session, evidence_ids):
        raise _field(
            "kind",
            "A vulnerability verified finding must cite evidence an analyst has reviewed as "
            "verified. A product or version match shows a product observed, not a verified "
            "vulnerability.",
        )


async def list_findings(
    session: AsyncSession, case: Investigation, *, status: str | None = None
) -> list[FindingView]:
    query = select(Finding).where(Finding.investigation_id == case.id, Finding.deleted_at.is_(None))
    if status:
        query = query.where(Finding.status == _check_choice(status, FINDING_STATUSES, "status"))
    rows = (await session.execute(query.order_by(Finding.created_at.desc()))).scalars().all()
    return [await _view(session, finding) for finding in rows]


async def _finding(session: AsyncSession, case: Investigation, finding_id: uuid.UUID) -> Finding:
    finding = await session.get(Finding, finding_id)
    if finding is None or finding.investigation_id != case.id or finding.deleted_at is not None:
        raise NotFound("The finding is not part of this investigation.")
    return finding


async def get_finding(
    session: AsyncSession, case: Investigation, finding_id: uuid.UUID
) -> FindingView:
    return await _view(session, await _finding(session, case, finding_id))


async def _require_attached(
    session: AsyncSession, case: Investigation, evidence_ids: Sequence[uuid.UUID]
) -> None:
    for evidence_id in evidence_ids:
        if not await is_attached(session, case.id, evidence_id):
            raise _field(
                "evidence_ids",
                "A finding can only cite evidence attached to its investigation.",
            )


async def create_finding(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    data: FindingInput,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> FindingView:
    case = (await open_case(session, identifier, caller, "edit", lock=True)).case
    ensure_writable(case)
    title = _clean(data.title, "title", 200, required=True)
    summary = _clean(data.summary, "summary", 20_000, required=True)
    evidence_ids = list(dict.fromkeys(data.evidence_ids))
    await _require_attached(session, case, evidence_ids)
    status = _check_choice(data.status, FINDING_STATUSES, "status")
    if status == "supported" and not evidence_ids:
        raise _field("status", "A supported finding must cite at least one piece of evidence.")
    kind = _check_choice(data.kind, FINDING_KINDS, "kind")
    vulnerability = _vulnerability(data.vulnerability)
    await _check_kind(session, kind, vulnerability, evidence_ids)
    finding = Finding(
        investigation_id=case.id,
        title=title,
        summary=summary,
        category=_clean(data.category, "category", 64),
        severity=_check_choice(data.severity, FINDING_SEVERITIES, "severity"),
        status=status,
        kind=kind,
        vulnerability=vulnerability,
        created_by=caller.user_id,
    )
    session.add(finding)
    await session.flush()
    for evidence_id in evidence_ids:
        session.add(
            FindingEvidence(finding_id=finding.id, evidence_id=evidence_id, added_by=caller.user_id)
        )
    _audit(
        session,
        "case.finding_created",
        caller,
        case,
        request,
        target_type="finding",
        target_id=finding.id,
        title=finding.title,
        severity=finding.severity,
        status=finding.status,
        kind=finding.kind,
        vulnerability=finding.vulnerability,
        evidence=len(evidence_ids),
    )
    await session.commit()
    return await _view(session, finding)


async def update_finding(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    finding_id: uuid.UUID,
    changes: FindingChanges,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> FindingView:
    case = (await open_case(session, identifier, caller, "edit", lock=True)).case
    ensure_writable(case)
    finding = await _finding(session, case, finding_id)
    changed: dict[str, str | None] = {}
    if changes.title is not None:
        finding.title = _clean(changes.title, "title", 200, required=True) or finding.title
        changed["title"] = finding.title
    if changes.summary is not None:
        finding.summary = _clean(changes.summary, "summary", 20_000, required=True) or ""
        changed["summary"] = "changed"
    if changes.category is not None:
        finding.category = _clean(changes.category, "category", 64)
        changed["category"] = finding.category
    if changes.severity is not None:
        finding.severity = _check_choice(changes.severity, FINDING_SEVERITIES, "severity")
        changed["severity"] = finding.severity
    if changes.status is not None:
        status = _check_choice(changes.status, FINDING_STATUSES, "status")
        if status == "supported" and not await _evidence_ids(session, finding.id):
            raise _field("status", "A supported finding must cite at least one piece of evidence.")
        if status != finding.status:
            changed["status"] = status
            changed["previous_status"] = finding.status
            finding.status = status
    if changes.kind is not None or changes.vulnerability is not None:
        kind = _check_choice(changes.kind or finding.kind, FINDING_KINDS, "kind")
        vulnerability = (
            _vulnerability(changes.vulnerability)
            if changes.vulnerability is not None
            else finding.vulnerability
        )
        if kind == "general" and changes.vulnerability is None:
            vulnerability = None
        if (kind, vulnerability) != (finding.kind, finding.vulnerability):
            await _check_kind(
                session, kind, vulnerability, await _evidence_ids(session, finding.id)
            )
            changed["kind"] = kind
            changed["previous_kind"] = finding.kind
            changed["vulnerability"] = vulnerability
            finding.kind, finding.vulnerability = kind, vulnerability
    if changed:
        _audit(
            session,
            "case.finding_updated",
            caller,
            case,
            request,
            target_type="finding",
            target_id=finding.id,
            changes=changed,
        )
    await session.commit()
    return await _view(session, finding)


async def delete_finding(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    finding_id: uuid.UUID,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> None:
    case = (await open_case(session, identifier, caller, "edit", lock=True)).case
    ensure_writable(case)
    finding = await _finding(session, case, finding_id)
    finding.deleted_at = utcnow()
    _audit(
        session,
        "case.finding_deleted",
        caller,
        case,
        request,
        target_type="finding",
        target_id=finding.id,
        title=finding.title,
    )
    await session.commit()


async def cite_evidence(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    finding_id: uuid.UUID,
    evidence_id: uuid.UUID,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> FindingView:
    case = (await open_case(session, identifier, caller, "edit", lock=True)).case
    ensure_writable(case)
    finding = await _finding(session, case, finding_id)
    await _require_attached(session, case, [evidence_id])
    statement = insert(FindingEvidence).values(
        finding_id=finding.id, evidence_id=evidence_id, added_by=caller.user_id
    )
    await session.execute(statement.on_conflict_do_nothing())
    _audit(
        session,
        "case.finding_evidence_added",
        caller,
        case,
        request,
        target_type="finding",
        target_id=finding.id,
        evidence_id=str(evidence_id),
    )
    await session.commit()
    return await _view(session, finding)


async def uncite_evidence(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    finding_id: uuid.UUID,
    evidence_id: uuid.UUID,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> FindingView:
    case = (await open_case(session, identifier, caller, "edit", lock=True)).case
    ensure_writable(case)
    finding = await _finding(session, case, finding_id)
    cited = await _evidence_ids(session, finding.id)
    if evidence_id not in cited:
        raise NotFound("The finding does not cite that evidence.")
    if finding.status == "supported" and len(cited) == 1:
        raise Conflict(
            "A supported finding must cite evidence; change its status before removing the last "
            "piece."
        )
    remaining = [item for item in cited if item != evidence_id]
    if finding.kind == "product_observed" and not remaining:
        raise Conflict(
            "A product observed finding must cite evidence; change its kind before removing the "
            "last piece."
        )
    if (
        finding.kind == "vulnerability_verified"
        and evidence_id in await _verified(session, cited)
        and not await _verified(session, remaining)
    ):
        raise Conflict(
            "This is the only verified evidence of a vulnerability verified finding; change its "
            "kind before removing it."
        )
    await session.execute(
        delete(FindingEvidence).where(
            FindingEvidence.finding_id == finding.id, FindingEvidence.evidence_id == evidence_id
        )
    )
    _audit(
        session,
        "case.finding_evidence_removed",
        caller,
        case,
        request,
        target_type="finding",
        target_id=finding.id,
        evidence_id=str(evidence_id),
    )
    await session.commit()
    return await _view(session, finding)


async def findings_citing(
    session: AsyncSession, case: Investigation, evidence_id: uuid.UUID
) -> list[Finding]:
    rows = await session.execute(
        select(Finding)
        .join(FindingEvidence, FindingEvidence.finding_id == Finding.id)
        .where(
            Finding.investigation_id == case.id,
            Finding.deleted_at.is_(None),
            FindingEvidence.evidence_id == evidence_id,
        )
        .order_by(Finding.created_at)
    )
    return list(rows.scalars())


# --------------------------------------------------------------------------- notes
async def _check_target(
    session: AsyncSession, case: Investigation, target_type: str, target_id: uuid.UUID | None
) -> uuid.UUID:
    if target_type not in NOTE_TARGETS:
        raise _field("target_type", f"A note can be about: {', '.join(NOTE_TARGETS)}.")
    if target_type == "investigation":
        return case.id
    if target_id is None:
        raise _field("target_id", "Say which item the note is about.")
    if target_type == "indicator":
        row = await session.get(Indicator, target_id)
        if row is None or row.investigation_id != case.id:
            raise _field("target_id", "The indicator is not part of this investigation.")
    elif target_type == "evidence":
        if not await is_attached(session, case.id, target_id):
            raise _field("target_id", "The evidence is not attached to this investigation.")
    elif target_type == "finding":
        await _finding(session, case, target_id)
    elif target_type == "entity":
        in_case = (
            await session.execute(
                select(func.count())
                .select_from(InvestigationEvidence)
                .join(Evidence, Evidence.id == InvestigationEvidence.evidence_id)
                .where(
                    InvestigationEvidence.investigation_id == case.id,
                    Evidence.entity_id == target_id,
                )
            )
        ).scalar_one() or (
            await session.execute(
                select(func.count())
                .select_from(Indicator)
                .where(Indicator.investigation_id == case.id, Indicator.entity_id == target_id)
            )
        ).scalar_one()
        if not in_case:
            raise _field("target_id", "The entity does not appear in this investigation.")
    return target_id


async def list_notes(
    session: AsyncSession,
    case: Investigation,
    *,
    target_type: str | None = None,
    target_id: uuid.UUID | None = None,
) -> list[AnalystNote]:
    query = select(AnalystNote).where(
        AnalystNote.investigation_id == case.id, AnalystNote.deleted_at.is_(None)
    )
    if target_type:
        query = query.where(AnalystNote.target_type == target_type)
    if target_id is not None:
        query = query.where(AnalystNote.target_id == target_id)
    rows = await session.execute(query.order_by(AnalystNote.created_at.desc()))
    return list(rows.scalars())


async def add_note(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    body: str,
    *,
    caller: Caller,
    target_type: str = "investigation",
    target_id: uuid.UUID | None = None,
    request: RequestInfo | None = None,
) -> AnalystNote:
    case = (await open_case(session, identifier, caller, "edit", lock=True)).case
    ensure_writable(case)
    target = await _check_target(session, case, target_type, target_id)
    note = AnalystNote(
        investigation_id=case.id,
        target_type=target_type,
        target_id=target,
        body=_clean(body, "body", 20_000, required=True),
        author_id=caller.user_id,
        author_label=caller.actor.label,
    )
    session.add(note)
    await session.flush()
    _audit(
        session,
        "case.note_added",
        caller,
        case,
        request,
        target_type="note",
        target_id=note.id,
        about=target_type,
        about_id=str(target),
    )
    await session.commit()
    return note


async def _note(session: AsyncSession, case: Investigation, note_id: uuid.UUID) -> AnalystNote:
    note = await session.get(AnalystNote, note_id)
    if note is None or note.investigation_id != case.id or note.deleted_at is not None:
        raise NotFound("The note is not part of this investigation.")
    return note


def _may_change_note(note: AnalystNote, caller: Caller, role: str) -> bool:
    if caller.operator or allows(role, "manage"):
        return True
    return note.author_id is not None and note.author_id == caller.user_id


async def edit_note(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    note_id: uuid.UUID,
    body: str,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> AnalystNote:
    opened = await open_case(session, identifier, caller, "edit", lock=True)
    ensure_writable(opened.case)
    note = await _note(session, opened.case, note_id)
    if not _may_change_note(note, caller, opened.role):
        raise PermissionDenied("Only the author or an owner of the investigation can edit a note.")
    note.body = _clean(body, "body", 20_000, required=True) or note.body
    _audit(
        session,
        "case.note_edited",
        caller,
        opened.case,
        request,
        target_type="note",
        target_id=note.id,
    )
    await session.commit()
    return note


async def delete_note(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    note_id: uuid.UUID,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> None:
    opened = await open_case(session, identifier, caller, "edit", lock=True)
    ensure_writable(opened.case)
    note = await _note(session, opened.case, note_id)
    if not _may_change_note(note, caller, opened.role):
        raise PermissionDenied(
            "Only the author or an owner of the investigation can delete a note."
        )
    note.deleted_at = utcnow()
    _audit(
        session,
        "case.note_deleted",
        caller,
        opened.case,
        request,
        target_type="note",
        target_id=note.id,
    )
    await session.commit()


def note_timestamp(note: AnalystNote) -> datetime:
    return note.updated_at or note.created_at
