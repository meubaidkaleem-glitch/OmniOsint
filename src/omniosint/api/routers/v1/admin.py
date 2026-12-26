"""Administration: users, roles and the audit trail."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response, status

from omniosint.api.deps import ContextDep, RequestInfoDep, SessionDep, permission_doc, require
from omniosint.api.schemas.admin import (
    AuditEventList,
    AuditEventOut,
    PasswordReset,
    PermissionOut,
    RoleList,
    RoleOut,
    UserCreate,
    UserList,
    UserUpdate,
)
from omniosint.api.schemas.auth import UserOut
from omniosint.api.schemas.common import ERROR_RESPONSES, ErrorResponse
from omniosint.audit import service as audit
from omniosint.auth.permissions import Permission
from omniosint.auth.service import Principal
from omniosint.core.pagination import DEFAULT_LIMIT, MAX_LIMIT
from omniosint.reporting.csv_writer import neutralise
from omniosint.users.service import UNSET

router = APIRouter(prefix="/admin", tags=["admin"])

CanReadUsers = Annotated[Principal, Depends(require(Permission.USERS_READ))]
CanManageUsers = Annotated[Principal, Depends(require(Permission.USERS_MANAGE))]
CanReadRoles = Annotated[Principal, Depends(require(Permission.ROLES_READ))]
CanReadAudit = Annotated[Principal, Depends(require(Permission.AUDIT_READ))]

LimitQuery = Annotated[
    int, Query(ge=1, le=MAX_LIMIT, description="Maximum number of items to return.")
]
CursorQuery = Annotated[
    str | None,
    Query(max_length=512, description="Opaque cursor from a previous page's `next_cursor`."),
]

_AUTH_ERRORS: dict[int | str, dict[str, Any]] = {
    401: ERROR_RESPONSES[401],
    403: ERROR_RESPONSES[403],
}
_NOT_FOUND: dict[int | str, dict[str, Any]] = {
    404: {"model": ErrorResponse, "description": "No such user."}
}
_CONFLICT: dict[int | str, dict[str, Any]] = {
    409: {"model": ErrorResponse, "description": "The change conflicts with the current state."}
}


# --------------------------------------------------------------------------- users
@router.get(
    "/users",
    response_model=UserList,
    summary="List users",
    openapi_extra=permission_doc(Permission.USERS_READ),
    responses=_AUTH_ERRORS,
)
async def list_users(
    _principal: CanReadUsers,
    context: ContextDep,
    session: SessionDep,
    limit: LimitQuery = DEFAULT_LIMIT,
    cursor: CursorQuery = None,
    search: Annotated[
        str | None,
        Query(max_length=128, description="Matches username, display name or email."),
    ] = None,
) -> UserList:
    page = await context.users.list_users(session, limit=limit, cursor=cursor, search=search)
    return UserList(
        items=[UserOut.from_user(user) for user in page.items],
        next_cursor=page.next_cursor,
        total=page.total or 0,
    )


@router.post(
    "/users",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create a user",
    openapi_extra=permission_doc(Permission.USERS_MANAGE),
    responses={**_AUTH_ERRORS, **_CONFLICT},
)
async def create_user(
    payload: UserCreate,
    principal: CanManageUsers,
    context: ContextDep,
    session: SessionDep,
    info: RequestInfoDep,
) -> UserOut:
    user = await context.users.create_user(
        session,
        actor=principal.actor,
        username=payload.username,
        display_name=payload.display_name,
        email=payload.email,
        password=payload.password,
        roles=payload.roles,
        must_change_password=payload.must_change_password,
        request=info,
    )
    return UserOut.from_user(user)


@router.get(
    "/users/{user_id}",
    response_model=UserOut,
    summary="Get a user",
    openapi_extra=permission_doc(Permission.USERS_READ),
    responses={**_AUTH_ERRORS, **_NOT_FOUND},
)
async def get_user(
    user_id: uuid.UUID, _principal: CanReadUsers, context: ContextDep, session: SessionDep
) -> UserOut:
    return UserOut.from_user(await context.users.get_user(session, user_id))


@router.patch(
    "/users/{user_id}",
    response_model=UserOut,
    summary="Change a user",
    description=(
        "Only the fields sent are changed. A change that would leave no active "
        "administrator is refused."
    ),
    openapi_extra=permission_doc(Permission.USERS_MANAGE),
    responses={**_AUTH_ERRORS, **_NOT_FOUND, **_CONFLICT},
)
async def update_user(
    user_id: uuid.UUID,
    payload: UserUpdate,
    principal: CanManageUsers,
    context: ContextDep,
    session: SessionDep,
    info: RequestInfoDep,
) -> UserOut:
    sent = payload.model_fields_set
    user = await context.users.update_user(
        session,
        user_id,
        actor=principal.actor,
        display_name=payload.display_name
        if "display_name" in sent and payload.display_name is not None
        else UNSET,
        email=payload.email if "email" in sent else UNSET,
        is_active=payload.is_active
        if "is_active" in sent and payload.is_active is not None
        else UNSET,
        roles=payload.roles if "roles" in sent and payload.roles is not None else UNSET,
        request=info,
    )
    return UserOut.from_user(user)


@router.post(
    "/users/{user_id}/reset-password",
    response_model=UserOut,
    summary="Set a new password for a user",
    description="Ends all of the user's sessions and clears any lockout.",
    openapi_extra=permission_doc(Permission.USERS_MANAGE),
    responses={**_AUTH_ERRORS, **_NOT_FOUND},
)
async def reset_password(
    user_id: uuid.UUID,
    payload: PasswordReset,
    principal: CanManageUsers,
    context: ContextDep,
    session: SessionDep,
    info: RequestInfoDep,
) -> UserOut:
    user = await context.users.reset_password(
        session,
        user_id,
        actor=principal.actor,
        new_password=payload.new_password,
        must_change_password=payload.must_change_password,
        request=info,
    )
    return UserOut.from_user(user)


@router.post(
    "/users/{user_id}/unlock",
    response_model=UserOut,
    summary="Clear a sign-in lockout",
    openapi_extra=permission_doc(Permission.USERS_MANAGE),
    responses={**_AUTH_ERRORS, **_NOT_FOUND},
)
async def unlock_user(
    user_id: uuid.UUID,
    principal: CanManageUsers,
    context: ContextDep,
    session: SessionDep,
    info: RequestInfoDep,
) -> UserOut:
    user = await context.users.unlock_user(session, user_id, actor=principal.actor, request=info)
    return UserOut.from_user(user)


@router.delete(
    "/users/{user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a user",
    description=(
        "The account is deactivated and can no longer sign in. Its username stays "
        "reserved so that earlier audit entries remain unambiguous."
    ),
    openapi_extra=permission_doc(Permission.USERS_MANAGE),
    responses={**_AUTH_ERRORS, **_NOT_FOUND, **_CONFLICT},
)
async def delete_user(
    user_id: uuid.UUID,
    principal: CanManageUsers,
    context: ContextDep,
    session: SessionDep,
    info: RequestInfoDep,
) -> None:
    await context.users.delete_user(session, user_id, actor=principal.actor, request=info)


# --------------------------------------------------------------------------- roles
@router.get(
    "/roles",
    response_model=RoleList,
    summary="List roles and their permissions",
    openapi_extra=permission_doc(Permission.ROLES_READ),
    responses=_AUTH_ERRORS,
)
async def list_roles(
    _principal: CanReadRoles, context: ContextDep, session: SessionDep
) -> RoleList:
    roles = await context.users.list_roles(session)
    counts = await context.users.role_member_counts(session)
    return RoleList(
        items=[
            RoleOut(
                id=role.id,
                name=role.name,
                description=role.description,
                is_system=role.is_system,
                permissions=[
                    PermissionOut(code=permission.code, description=permission.description)
                    for permission in role.permissions
                ],
                member_count=counts.get(role.id, 0),
            )
            for role in roles
        ]
    )


# --------------------------------------------------------------------------- audit
_AuditOutcome = Annotated[Literal["success", "failure", "denied"] | None, Query()]
_EXPORT_LIMIT = 50_000


@router.get(
    "/audit-events",
    response_model=AuditEventList,
    summary="Read the audit trail",
    description=(
        "Newest first. Filters combine: category, action, outcome, the actor (by id, or by a "
        "part of their label), the target, an investigation and a time range."
    ),
    openapi_extra=permission_doc(Permission.AUDIT_READ),
    responses=_AUTH_ERRORS,
)
async def list_audit_events(
    _principal: CanReadAudit,
    session: SessionDep,
    limit: LimitQuery = DEFAULT_LIMIT,
    cursor: CursorQuery = None,
    category: Annotated[str | None, Query(max_length=32)] = None,
    action: Annotated[str | None, Query(max_length=96)] = None,
    outcome: _AuditOutcome = None,
    actor_user_id: Annotated[uuid.UUID | None, Query()] = None,
    actor: Annotated[str | None, Query(max_length=128, description="Part of the label.")] = None,
    target_type: Annotated[str | None, Query(max_length=64)] = None,
    target_id: Annotated[str | None, Query(max_length=128)] = None,
    investigation_id: Annotated[uuid.UUID | None, Query()] = None,
    since: Annotated[datetime | None, Query(description="Inclusive lower bound.")] = None,
    until: Annotated[datetime | None, Query(description="Exclusive upper bound.")] = None,
) -> AuditEventList:
    page = await audit.list_events(
        session,
        limit=limit,
        cursor=cursor,
        category=category,
        action=action,
        outcome=outcome,
        actor_user_id=actor_user_id,
        actor=actor,
        target_type=target_type,
        target_id=target_id,
        investigation_id=investigation_id,
        since=since,
        until=until,
    )
    return AuditEventList(
        items=[AuditEventOut.from_event(event) for event in page.items],
        next_cursor=page.next_cursor,
    )


@router.get(
    "/audit-events/export",
    summary="Export the audit trail as CSV",
    description=(
        "The events matching the same filters as the listing, newest first, at most 50,000. "
        "Cells a spreadsheet would run as a formula are prefixed with an apostrophe. The export "
        "itself is audited with the file's SHA-256, which `X-Content-SHA256` also carries."
    ),
    openapi_extra=permission_doc(Permission.AUDIT_READ),
    responses={**_AUTH_ERRORS, 200: {"description": "CSV", "content": {"text/csv": {}}}},
)
async def export_audit_events(
    principal: CanReadAudit,
    session: SessionDep,
    info: RequestInfoDep,
    category: Annotated[str | None, Query(max_length=32)] = None,
    action: Annotated[str | None, Query(max_length=96)] = None,
    outcome: _AuditOutcome = None,
    actor_user_id: Annotated[uuid.UUID | None, Query()] = None,
    actor: Annotated[str | None, Query(max_length=128)] = None,
    target_type: Annotated[str | None, Query(max_length=64)] = None,
    target_id: Annotated[str | None, Query(max_length=128)] = None,
    investigation_id: Annotated[uuid.UUID | None, Query()] = None,
    since: Annotated[datetime | None, Query()] = None,
    until: Annotated[datetime | None, Query()] = None,
) -> Response:
    filters = {
        "category": category,
        "action": action,
        "outcome": outcome,
        "actor_user_id": actor_user_id,
        "actor": actor,
        "target_type": target_type,
        "target_id": target_id,
        "investigation_id": investigation_id,
        "since": since,
        "until": until,
    }
    page = await audit.list_events(session, max_limit=_EXPORT_LIMIT, **filters)  # type: ignore[arg-type]
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(
        [
            "occurred_at",
            "category",
            "action",
            "outcome",
            "actor",
            "actor_user_id",
            "target_type",
            "target_id",
            "investigation_id",
            "ip_address",
            "request_id",
            "details",
        ]
    )
    for event in page.items:
        writer.writerow(
            [
                neutralise(value)
                for value in (
                    event.occurred_at.isoformat(),
                    event.category,
                    event.action,
                    event.outcome,
                    event.actor_label,
                    event.actor_user_id,
                    event.target_type,
                    event.target_id,
                    event.investigation_id,
                    event.ip_address,
                    event.request_id,
                    json.dumps(event.details, ensure_ascii=False, sort_keys=True, default=str),
                )
            ]
        )
    body = buffer.getvalue().encode("utf-8-sig")
    digest = hashlib.sha256(body).hexdigest()
    audit.record(
        session,
        action="audit.exported",
        actor=principal.actor,
        request=info,
        details={
            "events": len(page.items),
            "truncated": page.next_cursor is not None,
            "sha256": digest,
            "filters": {key: str(value) for key, value in filters.items() if value is not None},
        },
    )
    await session.commit()
    return Response(
        content=body,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="omniosint-audit.csv"',
            "X-Content-SHA256": digest,
        },
    )
