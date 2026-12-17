"""Investigations: creating, finding and changing cases, their members,
scopes, indicators and attached evidence.

Every change commits its own unit of work together with an audit event that
names the case, so the case's activity log is the audit trail seen from it.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, Text, cast, delete, func, or_, select, text, update
from sqlalchemy.dialects.postgresql import JSONB, insert
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.audit.service import SYSTEM_ACTOR, RequestInfo, record
from omniosint.auth.permissions import Permission
from omniosint.cases.access import Caller, allows, effective_role, member_roles
from omniosint.core.errors import Conflict, NotFound, PermissionDenied, ValidationFailed
from omniosint.core.timeutil import ensure_utc, utcnow
from omniosint.database.models import (
    AnalystNote,
    CollectionJob,
    CollectionRequest,
    Evidence,
    Finding,
    FindingEvidence,
    Indicator,
    Investigation,
    InvestigationEvidence,
    InvestigationMember,
    InvestigationScope,
    Relationship,
    Scope,
    User,
)
from omniosint.database.models.case import CASE_NUMBER, CASE_ROLES, CASE_STATUSES
from omniosint.evidence.entities import canonical_value, upsert_entity
from omniosint.indicators.model import Classification
from omniosint.providers.base import Indicator as ProviderIndicator
from omniosint.scopes.service import scope_status

STATUS_LABELS = {
    "draft": "Draft",
    "planned": "Planned",
    "running": "Running",
    "paused": "Paused",
    "awaiting_review": "Awaiting review",
    "completed": "Completed",
    "archived": "Archived",
}
# Statuses set by the status action. Archiving and reopening are their own
# actions, kept for owners.
TRANSITIONS: dict[str, frozenset[str]] = {
    "draft": frozenset({"planned", "running"}),
    "planned": frozenset({"draft", "running"}),
    "running": frozenset({"paused", "awaiting_review", "completed"}),
    "paused": frozenset({"running"}),
    "awaiting_review": frozenset({"running", "completed"}),
    "completed": frozenset(),
    "archived": frozenset(),
}
# A completed or archived case is read-only until it is reopened.
WRITABLE = frozenset({"draft", "planned", "running", "paused", "awaiting_review"})
# New collection runs only while the work is in progress.
COLLECTABLE = frozenset({"draft", "planned", "running"})
ACTIVE = frozenset({"planned", "running", "paused", "awaiting_review"})
# A scope in one of these states cannot authorise work, so it is neither
# attached to a case nor carried over when a case is duplicated.
UNUSABLE_SCOPE_STATUSES = frozenset({"revoked", "expired", "not_approved"})

_CASE_REF = re.compile(r"^CASE-\d{4}-\d{4,}$", re.IGNORECASE)
_TAG = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
MAX_TAGS = 20


def _field(name: str, message: str) -> ValidationFailed:
    return ValidationFailed(message, details=[{"field": name, "message": message}])


def _clean(value: str | None, name: str, limit: int, *, required: bool = False) -> str | None:
    text = (value or "").strip()
    if not text:
        if required:
            raise _field(name, f"The {name} is required.")
        return None
    if len(text) > limit:
        raise _field(name, f"The {name} may be at most {limit} characters.")
    return text


def normalize_tags(tags: Sequence[str]) -> list[str]:
    """Lower-case, hyphenated, at most 32 characters each and 20 in all, no duplicates."""
    result: list[str] = []
    for raw in tags:
        tag = "-".join(str(raw).strip().lower().split())
        if not tag:
            continue
        if not _TAG.fullmatch(tag):
            raise _field(
                "tags",
                f"Tag {raw!r}: use letters, digits, '.', '_' or '-', at most 32 characters.",
            )
        if tag not in result:
            result.append(tag)
    if len(result) > MAX_TAGS:
        raise _field("tags", f"A case may have at most {MAX_TAGS} tags.")
    return result


def _audit(
    session: AsyncSession,
    action: str,
    caller: Caller,
    case: Investigation,
    request: RequestInfo | None,
    *,
    target_type: str = "investigation",
    target_id: uuid.UUID | str | None = None,
    **details: Any,
) -> None:
    record(
        session,
        action=action,
        actor=caller.actor,
        target_type=target_type,
        target_id=target_id if target_id is not None else case.id,
        request=request,
        details={"case": case.case_ref, **details},
        investigation_id=case.id,
    )


# --------------------------------------------------------------------------- finding cases
async def _by_identifier(
    session: AsyncSession, identifier: str | uuid.UUID, *, include_deleted: bool = False
) -> Investigation | None:
    if isinstance(identifier, uuid.UUID):
        condition = Investigation.id == identifier
    else:
        text = identifier.strip()
        try:
            condition = Investigation.id == uuid.UUID(text)
        except ValueError:
            if not _CASE_REF.fullmatch(text):
                return None
            condition = Investigation.case_ref == text.upper()
    query = select(Investigation).where(condition)
    if not include_deleted:
        query = query.where(Investigation.deleted_at.is_(None))
    return (await session.execute(query)).scalar_one_or_none()


@dataclass(frozen=True, slots=True)
class OpenCase:
    case: Investigation
    role: str


async def open_case(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    caller: Caller,
    need: str = "read",
    *,
    include_deleted: bool = False,
    lock: bool = False,
) -> OpenCase:
    """The case and the caller's role in it, or NotFound for a case they cannot read."""
    case = await _by_identifier(session, identifier, include_deleted=include_deleted)
    role = await effective_role(session, caller, case.id) if case is not None else None
    if case is None or role is None:
        raise NotFound("The investigation was not found.")
    if not allows(role, need):
        verb = "change it" if need == "edit" else "manage it"
        raise PermissionDenied(f"You can read this investigation but not {verb}.")
    if lock:
        await session.refresh(case, with_for_update=True)
    return OpenCase(case, role)


def ensure_writable(case: Investigation) -> None:
    if case.status not in WRITABLE:
        raise Conflict(
            f"The investigation is {STATUS_LABELS[case.status].lower()}; reopen it to change it."
        )


# --------------------------------------------------------------------------- create and change
@dataclass(frozen=True, slots=True)
class CaseInput:
    title: str
    description: str | None = None
    objective: str | None = None
    tags: Sequence[str] = ()
    assignee: str | uuid.UUID | None = None
    status: str = "draft"
    # An owner besides the creator: the command line has no signed-in creator.
    owner: str | uuid.UUID | None = None


async def next_case_ref(session: AsyncSession, now: datetime | None = None) -> str:
    number = (await session.execute(select(CASE_NUMBER.next_value()))).scalar_one()
    return f"CASE-{(now or utcnow()).year}-{int(number):04d}"


async def _user(session: AsyncSession, reference: str | uuid.UUID, name: str) -> User:
    query = select(User).where(User.deleted_at.is_(None))
    if isinstance(reference, uuid.UUID):
        query = query.where(User.id == reference)
    else:
        text = reference.strip()
        try:
            query = query.where(User.id == uuid.UUID(text))
        except ValueError:
            query = query.where(User.username == text.lower())
    user = (await session.execute(query)).scalar_one_or_none()
    if user is None:
        raise _field(name, "No such user.")
    if not user.is_active:
        raise _field(name, f"{user.username} is deactivated.")
    return user


async def _set_membership(
    session: AsyncSession, case: Investigation, user: User, role: str, caller: Caller
) -> None:
    statement = insert(InvestigationMember).values(
        investigation_id=case.id, user_id=user.id, role=role, added_by=caller.user_id
    )
    await session.execute(
        statement.on_conflict_do_update(
            index_elements=[InvestigationMember.investigation_id, InvestigationMember.user_id],
            set_={"role": role},
        )
    )


async def create_case(
    session: AsyncSession,
    data: CaseInput,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
    duplicated_from: Investigation | None = None,
) -> Investigation:
    """Create a case. The creator becomes its owner. Commits."""
    if not caller.has(Permission.CASES_CREATE.value):
        raise PermissionDenied("Creating investigations needs the cases:create permission.")
    if data.status not in ("draft", "planned"):
        raise _field("status", "A new investigation starts as draft or planned.")
    title = _clean(data.title, "title", 200, required=True)
    assert title is not None
    now = utcnow()
    case = Investigation(
        case_ref=await next_case_ref(session, now),
        title=title,
        description=_clean(data.description, "description", 20_000),
        objective=_clean(data.objective, "objective", 5_000),
        status=data.status,
        tags=normalize_tags(data.tags),
        created_by=caller.user_id,
        duplicated_from_id=duplicated_from.id if duplicated_from else None,
    )
    session.add(case)
    await session.flush()
    creator = await session.get(User, caller.user_id) if caller.user_id else None
    if creator is not None:
        await _set_membership(session, case, creator, "owner", caller)
    if data.owner:
        owner = await _user(session, data.owner, "owner")
        await _set_membership(session, case, owner, "owner", caller)
    if data.assignee:
        assignee = await _user(session, data.assignee, "assignee")
        case.assignee_id = assignee.id
        if creator is None or assignee.id != creator.id:
            await _set_membership(session, case, assignee, "editor", caller)
    _audit(
        session,
        "case.duplicated" if duplicated_from else "case.created",
        caller,
        case,
        request,
        title=case.title,
        status=case.status,
        duplicated_from=duplicated_from.case_ref if duplicated_from else None,
    )
    await session.commit()
    return case


@dataclass(frozen=True, slots=True)
class CaseChanges:
    """Fields to change; ``None`` leaves a field as it is."""

    title: str | None = None
    description: str | None = None
    objective: str | None = None
    tags: Sequence[str] | None = None
    assignee: str | uuid.UUID | None = None
    clear_assignee: bool = False


async def update_case(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    changes: CaseChanges,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> Investigation:
    opened = await open_case(session, identifier, caller, "manage", lock=True)
    case = opened.case
    ensure_writable(case)
    changed: dict[str, Any] = {}
    if changes.title is not None:
        title = _clean(changes.title, "title", 200, required=True)
        if title != case.title:
            case.title = title or case.title
            changed["title"] = case.title
    if changes.description is not None:
        description = _clean(changes.description, "description", 20_000)
        if description != case.description:
            case.description = description
            changed["description"] = "changed"
    if changes.objective is not None:
        objective = _clean(changes.objective, "objective", 5_000)
        if objective != case.objective:
            case.objective = objective
            changed["objective"] = "changed"
    if changes.tags is not None:
        tags = normalize_tags(changes.tags)
        if tags != case.tags:
            case.tags = tags
            changed["tags"] = tags
    if changes.clear_assignee and case.assignee_id is not None:
        case.assignee_id = None
        changed["assignee"] = None
    elif changes.assignee:
        assignee = await _user(session, changes.assignee, "assignee")
        if assignee.id != case.assignee_id:
            case.assignee_id = assignee.id
            roles = await member_roles(session, assignee.id)
            if case.id not in roles:
                await _set_membership(session, case, assignee, "editor", caller)
            changed["assignee"] = assignee.username
    if changed:
        _audit(session, "case.updated", caller, case, request, changes=changed)
    await session.commit()
    return case


async def _change_status(
    session: AsyncSession,
    case: Investigation,
    status: str,
    caller: Caller,
    request: RequestInfo | None,
    *,
    action: str = "case.status_changed",
    reason: str | None = None,
) -> None:
    previous = case.status
    case.status = status
    case.status_changed_at = utcnow()
    if status == "archived":
        case.archived_at = case.status_changed_at
    elif previous == "archived":
        case.archived_at = None
    _audit(session, action, caller, case, request, previous=previous, status=status, reason=reason)


async def set_status(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    status: str,
    *,
    caller: Caller,
    reason: str | None = None,
    request: RequestInfo | None = None,
) -> Investigation:
    if status not in CASE_STATUSES:
        raise _field("status", f"Unknown status {status!r}.")
    if status == "archived":
        return await archive_case(session, identifier, caller=caller, request=request)
    opened = await open_case(session, identifier, caller, "edit", lock=True)
    case = opened.case
    if status == case.status:
        return case
    if case.status in ("completed", "archived"):
        raise Conflict(
            f"The investigation is {STATUS_LABELS[case.status].lower()}; reopen it first."
        )
    if status not in TRANSITIONS[case.status]:
        options = sorted(TRANSITIONS[case.status])
        allowed = ", ".join(STATUS_LABELS[item].lower() for item in options)
        raise Conflict(
            f"A {STATUS_LABELS[case.status].lower()} investigation can move to: {allowed}."
        )
    await _change_status(
        session, case, status, caller, request, reason=_clean(reason, "reason", 500)
    )
    await session.commit()
    return case


async def archive_case(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> Investigation:
    opened = await open_case(session, identifier, caller, "manage", lock=True)
    case = opened.case
    if case.status == "archived":
        raise Conflict("The investigation is already archived.")
    await _change_status(session, case, "archived", caller, request, action="case.archived")
    await session.commit()
    return case


async def reopen_case(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    *,
    caller: Caller,
    reason: str | None = None,
    request: RequestInfo | None = None,
) -> Investigation:
    opened = await open_case(session, identifier, caller, "manage", lock=True)
    case = opened.case
    if case.status not in ("completed", "archived"):
        raise Conflict("Only a completed or archived investigation can be reopened.")
    await _change_status(
        session,
        case,
        "running",
        caller,
        request,
        action="case.reopened",
        reason=_clean(reason, "reason", 500),
    )
    await session.commit()
    return case


async def duplicate_case(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    *,
    caller: Caller,
    title: str | None = None,
    request: RequestInfo | None = None,
) -> Investigation:
    """A new draft case with the same description, objective, tags, indicators and,
    when the caller may read scopes, the same scopes that could still be attached
    (not revoked, expired or unapproved). Evidence, findings, notes and members
    stay with the original."""
    source = (await open_case(session, identifier, caller, "read")).case
    copy = await create_case(
        session,
        CaseInput(
            title=title or f"Copy of {source.title}"[:200],
            description=source.description,
            objective=source.objective,
            tags=list(source.tags),
        ),
        caller=caller,
        request=request,
        duplicated_from=source,
    )
    indicators = (
        (await session.execute(select(Indicator).where(Indicator.investigation_id == source.id)))
        .scalars()
        .all()
    )
    for item in indicators:
        session.add(
            Indicator(
                investigation_id=copy.id,
                input_text=item.input_text,
                type=item.type,
                value=item.value,
                display=item.display,
                entity_id=item.entity_id,
                readings=item.readings,
                note=item.note,
                created_by=caller.user_id,
            )
        )
    copied_scopes = 0
    if caller.has(Permission.SCOPES_READ.value):
        for scope in await case_scopes(session, source.id):
            if scope_status(scope) in UNUSABLE_SCOPE_STATUSES:
                continue
            session.add(
                InvestigationScope(
                    investigation_id=copy.id, scope_id=scope.id, added_by=caller.user_id
                )
            )
            copied_scopes += 1
    _audit(
        session,
        "case.duplicate_filled",
        caller,
        copy,
        request,
        indicators=len(indicators),
        scopes=copied_scopes,
    )
    await session.commit()
    return copy


async def delete_case(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    *,
    caller: Caller,
    retention_days: int,
    request: RequestInfo | None = None,
) -> Investigation:
    """Hide the case and schedule its purge. It can be restored until then."""
    if not caller.has(Permission.CASES_DELETE.value):
        raise PermissionDenied("Deleting investigations needs the cases:delete permission.")
    case = await _by_identifier(session, identifier)
    if case is None:
        raise NotFound("The investigation was not found.")
    now = utcnow()
    case.deleted_at = now
    case.deleted_by = caller.user_id
    case.purge_after = now + timedelta(days=retention_days)
    _audit(session, "case.deleted", caller, case, request, purge_after=case.purge_after.isoformat())
    await session.commit()
    return case


async def restore_case(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> Investigation:
    if not caller.has(Permission.CASES_DELETE.value):
        raise PermissionDenied("Restoring investigations needs the cases:delete permission.")
    case = await _by_identifier(session, identifier, include_deleted=True)
    if case is None or case.deleted_at is None:
        raise NotFound("No deleted investigation with that reference.")
    case.deleted_at = None
    case.deleted_by = None
    case.purge_after = None
    _audit(session, "case.restored", caller, case, request)
    await session.commit()
    return case


async def purge_due_cases(session: AsyncSession, *, now: datetime | None = None) -> int:
    """Purge cases deleted longer ago than the retention period. Their collection
    requests and jobs, the evidence and the audit trail are kept. Commits."""
    due = (
        (
            await session.execute(
                select(Investigation)
                .where(Investigation.purge_after < (now or utcnow()))
                .with_for_update(skip_locked=True)
                .limit(100)
            )
        )
        .scalars()
        .all()
    )
    for case in due:
        # The case's own assertions of relationships go with it (and their
        # decisions, which the append-only guard lets this purge remove).
        await session.execute(text("SET LOCAL omniosint.evidence_purge = 'on'"))
        await session.execute(
            delete(Relationship).where(
                Relationship.origin == "analyst", Relationship.investigation_id == case.id
            )
        )
        record(
            session,
            action="case.purged",
            actor=SYSTEM_ACTOR,
            target_type="investigation",
            target_id=case.id,
            details={"case": case.case_ref, "title": case.title},
            investigation_id=case.id,
        )
        await session.delete(case)
    await session.commit()
    return len(due)


# --------------------------------------------------------------------------- listing
@dataclass(frozen=True, slots=True)
class CaseQuery:
    text: str | None = None
    statuses: Sequence[str] = ()
    tag: str | None = None
    assignee: uuid.UUID | None = None
    created_from: datetime | None = None
    created_to: datetime | None = None
    deleted: bool = False
    sort: str = "updated"
    offset: int = 0
    limit: int = 50


@dataclass(frozen=True, slots=True)
class CaseList:
    items: list[Investigation]
    total: int
    roles: dict[uuid.UUID, str] = field(default_factory=dict)


_SORTS = {
    "updated": (Investigation.updated_at.desc(), Investigation.id.desc()),
    "created": (Investigation.created_at.desc(), Investigation.id.desc()),
    "title": (func.lower(Investigation.title).asc(), Investigation.id.asc()),
    "reference": (Investigation.case_ref.desc(),),
}


def _like(text: str) -> str:
    escaped = text.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


async def list_cases(session: AsyncSession, caller: Caller, query: CaseQuery) -> CaseList:
    """Cases the caller can open, filtered, with their total count."""
    if query.sort not in _SORTS:
        raise _field("sort", f"Sort by one of: {', '.join(_SORTS)}.")
    for status in query.statuses:
        if status not in CASE_STATUSES:
            raise _field("status", f"Unknown status {status!r}.")
    roles = await member_roles(session, caller.user_id)
    conditions: list[ColumnElement[bool]] = []
    if query.deleted:
        if not caller.has(Permission.CASES_DELETE.value):
            raise PermissionDenied("Listing deleted investigations needs cases:delete.")
        conditions.append(Investigation.deleted_at.is_not(None))
    else:
        conditions.append(Investigation.deleted_at.is_(None))
    if not caller.reads_all_cases:
        if not caller.has(Permission.CASES_READ.value) or not roles:
            return CaseList([], 0, roles)
        conditions.append(Investigation.id.in_(roles))
    if query.statuses:
        conditions.append(Investigation.status.in_(list(query.statuses)))
    if query.tag:
        tags = normalize_tags([query.tag])
        if tags:
            conditions.append(Investigation.tags.contains(cast(tags, JSONB)))
    if query.assignee is not None:
        conditions.append(Investigation.assignee_id == query.assignee)
    if query.created_from is not None:
        conditions.append(Investigation.created_at >= ensure_utc(query.created_from))
    if query.created_to is not None:
        conditions.append(Investigation.created_at < ensure_utc(query.created_to))
    if query.text and query.text.strip():
        pattern = _like(query.text.strip()[:200])
        indicator_match = (
            select(Indicator.id)
            .where(
                Indicator.investigation_id == Investigation.id,
                or_(
                    func.lower(Indicator.value).like(pattern, escape="\\"),
                    func.lower(Indicator.display).like(pattern, escape="\\"),
                ),
            )
            .exists()
        )
        conditions.append(
            or_(
                func.lower(Investigation.title).like(pattern, escape="\\"),
                func.lower(Investigation.case_ref).like(pattern, escape="\\"),
                func.lower(func.coalesce(Investigation.description, "")).like(pattern, escape="\\"),
                func.lower(func.coalesce(Investigation.objective, "")).like(pattern, escape="\\"),
                func.lower(cast(Investigation.tags, Text)).like(pattern, escape="\\"),
                indicator_match,
            )
        )
    total = (
        await session.execute(select(func.count()).select_from(Investigation).where(*conditions))
    ).scalar_one()
    limit = max(1, min(200, query.limit))
    offset = max(0, query.offset)
    items = list(
        (
            await session.execute(
                select(Investigation)
                .where(*conditions)
                .order_by(*_SORTS[query.sort])
                .offset(offset)
                .limit(limit)
            )
        ).scalars()
    )
    return CaseList(items, int(total), roles)


# --------------------------------------------------------------------------- members
@dataclass(frozen=True, slots=True)
class MemberView:
    user_id: uuid.UUID
    username: str
    display_name: str
    role: str
    added_at: datetime
    is_assignee: bool


async def list_members(session: AsyncSession, case: Investigation) -> list[MemberView]:
    rows = await session.execute(
        select(InvestigationMember, User)
        .join(User, User.id == InvestigationMember.user_id)
        .where(InvestigationMember.investigation_id == case.id)
        .order_by(InvestigationMember.added_at, User.username)
    )
    return [
        MemberView(
            user_id=user.id,
            username=user.username,
            display_name=user.display_name,
            role=member.role,
            added_at=member.added_at,
            is_assignee=case.assignee_id == user.id,
        )
        for member, user in rows.all()
    ]


async def _owner_count(session: AsyncSession, case_id: uuid.UUID) -> int:
    return int(
        (
            await session.execute(
                select(func.count())
                .select_from(InvestigationMember)
                .where(
                    InvestigationMember.investigation_id == case_id,
                    InvestigationMember.role == "owner",
                )
            )
        ).scalar_one()
    )


async def set_member(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    user_reference: str | uuid.UUID,
    role: str,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> MemberView:
    if role not in CASE_ROLES:
        raise _field("role", f"The role must be one of: {', '.join(CASE_ROLES)}.")
    case = (await open_case(session, identifier, caller, "manage", lock=True)).case
    ensure_writable(case)
    user = await _user(session, user_reference, "user")
    previous = (await member_roles(session, user.id)).get(case.id)
    if previous == "owner" and role != "owner" and await _owner_count(session, case.id) <= 1:
        raise Conflict("An investigation needs at least one owner.")
    await _set_membership(session, case, user, role, caller)
    _audit(
        session,
        "case.member_set",
        caller,
        case,
        request,
        target_type="user",
        target_id=user.id,
        username=user.username,
        role=role,
        previous=previous,
    )
    await session.commit()
    return next(item for item in await list_members(session, case) if item.user_id == user.id)


async def remove_member(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    user_reference: str | uuid.UUID,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> None:
    case = (await open_case(session, identifier, caller, "manage", lock=True)).case
    ensure_writable(case)
    user = await _user(session, user_reference, "user")
    previous = (await member_roles(session, user.id)).get(case.id)
    if previous is None:
        raise NotFound(f"{user.username} is not a member of this investigation.")
    if previous == "owner" and await _owner_count(session, case.id) <= 1:
        raise Conflict("An investigation needs at least one owner.")
    await session.execute(
        delete(InvestigationMember).where(
            InvestigationMember.investigation_id == case.id,
            InvestigationMember.user_id == user.id,
        )
    )
    if case.assignee_id == user.id:
        case.assignee_id = None
    _audit(
        session,
        "case.member_removed",
        caller,
        case,
        request,
        target_type="user",
        target_id=user.id,
        username=user.username,
        role=previous,
    )
    await session.commit()


# --------------------------------------------------------------------------- scopes
async def case_scope_ids(session: AsyncSession, case_id: uuid.UUID) -> list[uuid.UUID]:
    rows = await session.execute(
        select(InvestigationScope.scope_id)
        .where(InvestigationScope.investigation_id == case_id)
        .order_by(InvestigationScope.added_at)
    )
    return list(rows.scalars())


async def case_scopes(session: AsyncSession, case_id: uuid.UUID) -> list[Scope]:
    rows = await session.execute(
        select(Scope)
        .join(InvestigationScope, InvestigationScope.scope_id == Scope.id)
        .where(InvestigationScope.investigation_id == case_id)
        .order_by(InvestigationScope.added_at)
    )
    return list(rows.scalars())


async def attach_scope(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    scope_id: uuid.UUID,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> Scope:
    """Let the case's active work use a recorded scope. Owners only."""
    if not caller.has(Permission.SCOPES_READ.value):
        raise PermissionDenied("Attaching a scope needs the scopes:read permission.")
    case = (await open_case(session, identifier, caller, "manage", lock=True)).case
    ensure_writable(case)
    scope = await session.get(Scope, scope_id)
    if scope is None:
        raise _field("scope_id", "No such scope.")
    status = scope_status(scope)
    if status in UNUSABLE_SCOPE_STATUSES:
        raise Conflict(f"The scope is {status.replace('_', ' ')}; it cannot authorise work.")
    statement = insert(InvestigationScope).values(
        investigation_id=case.id, scope_id=scope.id, added_by=caller.user_id
    )
    await session.execute(statement.on_conflict_do_nothing())
    _audit(
        session,
        "case.scope_attached",
        caller,
        case,
        request,
        target_type="scope",
        target_id=scope.id,
        scope=scope.name,
    )
    await session.commit()
    return scope


async def detach_scope(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    scope_id: uuid.UUID,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> None:
    case = (await open_case(session, identifier, caller, "manage", lock=True)).case
    ensure_writable(case)
    result = await session.execute(
        delete(InvestigationScope).where(
            InvestigationScope.investigation_id == case.id,
            InvestigationScope.scope_id == scope_id,
        )
    )
    if not getattr(result, "rowcount", 0):
        raise NotFound("That scope is not attached to this investigation.")
    _audit(
        session,
        "case.scope_detached",
        caller,
        case,
        request,
        target_type="scope",
        target_id=scope_id,
    )
    await session.commit()


# --------------------------------------------------------------------------- indicators
async def _entity_for(session: AsyncSession, indicator: ProviderIndicator) -> uuid.UUID | None:
    if indicator.entity_type is None:
        return None
    try:
        key, display = canonical_value(indicator.entity_type, indicator.value)
    except ValueError:
        key, display = indicator.value, indicator.display
    return await upsert_entity(
        session,
        indicator.entity_type,
        key,
        indicator.display or display,
        observed_at=None,
        simulated=False,
    )


def _readings(classification: Classification) -> list[dict[str, Any]]:
    return [
        {"type": item.type.value, "value": item.value, "rank": item.rank, "label": item.label}
        for item in classification.candidates
    ]


async def find_or_add_indicator(
    session: AsyncSession,
    case: Investigation,
    indicator: ProviderIndicator,
    classification: Classification,
    *,
    caller: Caller,
    note: str | None = None,
    request: RequestInfo | None = None,
) -> tuple[Indicator, bool]:
    """The case's indicator for this reading, created if new. Does not commit."""
    existing = (
        await session.execute(
            select(Indicator).where(
                Indicator.investigation_id == case.id,
                Indicator.type == indicator.type.value,
                Indicator.value == indicator.value,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        return existing, False
    row = Indicator(
        investigation_id=case.id,
        input_text=classification.input[:4000],
        type=indicator.type.value,
        value=indicator.value,
        display=indicator.display,
        entity_id=await _entity_for(session, indicator),
        readings=_readings(classification),
        note=_clean(note, "note", 2_000),
        created_by=caller.user_id,
    )
    session.add(row)
    await session.flush()
    _audit(
        session,
        "case.indicator_added",
        caller,
        case,
        request,
        target_type="indicator",
        target_id=row.id,
        type=row.type,
        value=row.value,
    )
    return row, True


async def add_indicator(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    indicator: ProviderIndicator,
    classification: Classification,
    *,
    caller: Caller,
    note: str | None = None,
    request: RequestInfo | None = None,
) -> Indicator:
    case = (await open_case(session, identifier, caller, "edit", lock=True)).case
    ensure_writable(case)
    row, created = await find_or_add_indicator(
        session, case, indicator, classification, caller=caller, note=note, request=request
    )
    if not created:
        raise Conflict(f"{row.display} is already an indicator of this investigation.")
    await session.commit()
    return row


async def list_indicators(session: AsyncSession, case: Investigation) -> list[Indicator]:
    rows = await session.execute(
        select(Indicator)
        .where(Indicator.investigation_id == case.id)
        .order_by(Indicator.created_at, Indicator.id)
    )
    return list(rows.scalars())


async def remove_indicator(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    indicator_id: uuid.UUID,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> None:
    """Remove an indicator from the case. Its collection history is kept."""
    case = (await open_case(session, identifier, caller, "edit", lock=True)).case
    ensure_writable(case)
    row = await session.get(Indicator, indicator_id)
    if row is None or row.investigation_id != case.id:
        raise NotFound("The indicator is not part of this investigation.")
    _audit(
        session,
        "case.indicator_removed",
        caller,
        case,
        request,
        target_type="indicator",
        target_id=row.id,
        type=row.type,
        value=row.value,
    )
    await session.delete(row)
    await session.commit()


# --------------------------------------------------------------------------- collection
async def prepare_collection(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    indicator: ProviderIndicator,
    classification: Classification,
    *,
    caller: Caller,
    scope_id: uuid.UUID | None,
    request: RequestInfo | None = None,
) -> tuple[Investigation, Indicator]:
    """Check that collection may run in the case, record the indicator, and move
    a draft or planned case to running. Does not commit: the caller submits the
    collection in the same transaction."""
    case = (await open_case(session, identifier, caller, "edit", lock=True)).case
    if case.status not in COLLECTABLE:
        raise Conflict(
            f"The investigation is {STATUS_LABELS[case.status].lower()}; collection runs only "
            "while it is draft, planned or running."
        )
    if scope_id is not None and scope_id not in await case_scope_ids(session, case.id):
        raise _field("scope_id", "The scope is not attached to this investigation.")
    row, _created = await find_or_add_indicator(
        session, case, indicator, classification, caller=caller, request=request
    )
    if case.status in ("draft", "planned"):
        await _change_status(
            session, case, "running", caller, request, reason="Collection started."
        )
    return case, row


async def check_case_scope(
    session: AsyncSession, identifier: str | uuid.UUID, caller: Caller, scope_id: uuid.UUID | None
) -> Investigation:
    """For plan previews in a case: the caller can read it and the scope belongs to it."""
    case = (await open_case(session, identifier, caller, "read")).case
    if scope_id is not None and scope_id not in await case_scope_ids(session, case.id):
        raise _field("scope_id", "The scope is not attached to this investigation.")
    return case


# --------------------------------------------------------------------------- evidence
async def attach_evidence(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    evidence: Evidence,
    *,
    caller: Caller,
    note: str | None = None,
    request: RequestInfo | None = None,
) -> InvestigationEvidence:
    """Attach evidence the caller can see to the case."""
    case = (await open_case(session, identifier, caller, "edit", lock=True)).case
    ensure_writable(case)
    existing = await session.get(InvestigationEvidence, (case.id, evidence.id))
    if existing is not None:
        raise Conflict("The evidence is already attached to this investigation.")
    row = InvestigationEvidence(
        investigation_id=case.id,
        evidence_id=evidence.id,
        reason="attached",
        note=_clean(note, "note", 2_000),
        added_by=caller.user_id,
    )
    session.add(row)
    _audit(
        session,
        "case.evidence_attached",
        caller,
        case,
        request,
        target_type="evidence",
        target_id=evidence.id,
        simulated=evidence.is_simulated,
    )
    await session.commit()
    return row


async def detach_evidence(
    session: AsyncSession,
    identifier: str | uuid.UUID,
    evidence_id: uuid.UUID,
    *,
    caller: Caller,
    request: RequestInfo | None = None,
) -> None:
    """Detach evidence an analyst attached. What the case collected stays: it is
    part of its collection history."""
    case = (await open_case(session, identifier, caller, "edit", lock=True)).case
    ensure_writable(case)
    row = await session.get(InvestigationEvidence, (case.id, evidence_id))
    if row is None:
        raise NotFound("The evidence is not attached to this investigation.")
    if row.reason != "attached":
        raise Conflict(
            "Evidence collected for this investigation stays attached: it is part of its "
            "collection history."
        )
    linked = (
        await session.execute(
            select(func.count())
            .select_from(FindingEvidence)
            .join(Finding, Finding.id == FindingEvidence.finding_id)
            .where(
                Finding.investigation_id == case.id,
                Finding.deleted_at.is_(None),
                FindingEvidence.evidence_id == evidence_id,
            )
        )
    ).scalar_one()
    if linked:
        raise Conflict("A finding cites this evidence; remove it from the finding first.")
    await session.delete(row)
    _audit(
        session,
        "case.evidence_detached",
        caller,
        case,
        request,
        target_type="evidence",
        target_id=evidence_id,
    )
    await session.commit()


async def attach_collected(
    session: AsyncSession, case_id: uuid.UUID, evidence_ids: Sequence[uuid.UUID], reason: str
) -> None:
    """Attach what a case's job collected or reused. Does not commit."""
    if not evidence_ids:
        return
    statement = insert(InvestigationEvidence).values(
        [
            {"investigation_id": case_id, "evidence_id": evidence_id, "reason": reason}
            for evidence_id in evidence_ids
        ]
    )
    await session.execute(statement.on_conflict_do_nothing())


async def is_attached(session: AsyncSession, case_id: uuid.UUID, evidence_id: uuid.UUID) -> bool:
    return await session.get(InvestigationEvidence, (case_id, evidence_id)) is not None


# --------------------------------------------------------------------------- summary
@dataclass(frozen=True, slots=True)
class CaseCounts:
    indicators: int
    members: int
    scopes: int
    requests: int
    failed_jobs: int
    running_jobs: int
    evidence: int
    simulated_evidence: int
    findings: int
    notes: int


async def case_counts(session: AsyncSession, case_id: uuid.UUID) -> CaseCounts:
    async def count(statement: Any) -> int:
        return int((await session.execute(statement)).scalar_one())

    evidence_rows = (
        select(func.count())
        .select_from(InvestigationEvidence)
        .where(InvestigationEvidence.investigation_id == case_id)
    )
    simulated_rows = (
        select(func.count())
        .select_from(InvestigationEvidence)
        .join(Evidence, Evidence.id == InvestigationEvidence.evidence_id)
        .where(InvestigationEvidence.investigation_id == case_id, Evidence.is_simulated.is_(True))
    )
    return CaseCounts(
        indicators=await count(
            select(func.count()).select_from(Indicator).where(Indicator.investigation_id == case_id)
        ),
        members=await count(
            select(func.count())
            .select_from(InvestigationMember)
            .where(InvestigationMember.investigation_id == case_id)
        ),
        scopes=await count(
            select(func.count())
            .select_from(InvestigationScope)
            .where(InvestigationScope.investigation_id == case_id)
        ),
        requests=await count(
            select(func.count())
            .select_from(CollectionRequest)
            .where(CollectionRequest.investigation_id == case_id)
        ),
        failed_jobs=await count(
            select(func.count())
            .select_from(CollectionJob)
            .where(CollectionJob.investigation_id == case_id, CollectionJob.status == "failed")
        ),
        running_jobs=await count(
            select(func.count())
            .select_from(CollectionJob)
            .where(
                CollectionJob.investigation_id == case_id,
                CollectionJob.status.in_(("queued", "running", "awaiting_approval")),
            )
        ),
        evidence=await count(evidence_rows),
        simulated_evidence=await count(simulated_rows),
        findings=await count(
            select(func.count())
            .select_from(Finding)
            .where(Finding.investigation_id == case_id, Finding.deleted_at.is_(None))
        ),
        notes=await count(
            select(func.count())
            .select_from(AnalystNote)
            .where(AnalystNote.investigation_id == case_id, AnalystNote.deleted_at.is_(None))
        ),
    )


async def touch(session: AsyncSession, case_id: uuid.UUID) -> None:
    """Mark a case as changed (its list order follows ``updated_at``). Does not commit."""
    await session.execute(
        update(Investigation).where(Investigation.id == case_id).values(updated_at=func.now())
    )
