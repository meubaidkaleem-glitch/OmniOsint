"""Who may see and change an investigation, and what that hides elsewhere.

A case is visible to its members, to holders of ``cases:read_all`` (read
only) and ``cases:manage_all`` (as owner), and to the local operator using the
command line. Everyone else is told it does not exist.

Collection requests, jobs and evidence created for a case belong to it:
listings outside the case show them only to people who can open the case.
Entities are shown when something visible refers to them.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import ColumnElement, exists, false, or_, select, true
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.audit.service import CLI_ACTOR, Actor
from omniosint.auth.permissions import Permission
from omniosint.database.models import (
    CollectionJob,
    CollectionRequest,
    Entity,
    Evidence,
    InvestigationEvidence,
    InvestigationMember,
)

ROLE_RANK = {"viewer": 1, "editor": 2, "owner": 3}
NEED_RANK = {"read": 1, "edit": 2, "manage": 3}


@dataclass(frozen=True, slots=True)
class Caller:
    """Whoever asks: a signed-in user, or the local operator on the command line."""

    actor: Actor
    permissions: frozenset[str] = field(default_factory=frozenset)
    operator: bool = False

    @property
    def user_id(self) -> uuid.UUID | None:
        return self.actor.user_id

    def has(self, permission: str) -> bool:
        return self.operator or permission in self.permissions

    @property
    def reads_all_cases(self) -> bool:
        return self.has(Permission.CASES_READ_ALL.value) or self.has(
            Permission.CASES_MANAGE_ALL.value
        )

    @property
    def manages_all_cases(self) -> bool:
        return self.has(Permission.CASES_MANAGE_ALL.value)

    @classmethod
    def local_operator(cls) -> Caller:
        """The person at the machine using ``omniosint``: full access, recorded as ``cli``."""
        everything = frozenset(item.value for item in Permission)
        return cls(actor=CLI_ACTOR, permissions=everything, operator=True)

    @classmethod
    def of(cls, actor: Actor, permissions: Iterable[str]) -> Caller:
        return cls(actor=actor, permissions=frozenset(permissions))


async def member_roles(session: AsyncSession, user_id: uuid.UUID | None) -> dict[uuid.UUID, str]:
    if user_id is None:
        return {}
    rows = await session.execute(
        select(InvestigationMember.investigation_id, InvestigationMember.role).where(
            InvestigationMember.user_id == user_id
        )
    )
    return {case_id: str(role) for case_id, role in rows.all()}


async def effective_role(
    session: AsyncSession, caller: Caller, investigation_id: uuid.UUID
) -> str | None:
    """The caller's role in a case: their membership, raised by global permissions."""
    if caller.manages_all_cases:
        return "owner"
    role = None
    if caller.user_id is not None:
        role = (
            await session.execute(
                select(InvestigationMember.role).where(
                    InvestigationMember.investigation_id == investigation_id,
                    InvestigationMember.user_id == caller.user_id,
                )
            )
        ).scalar_one_or_none()
    if role is None and caller.reads_all_cases:
        return "viewer"
    if role is not None and not caller.has(Permission.CASES_READ.value):
        return None  # membership without the permission to use cases at all
    return role


def allows(role: str | None, need: str) -> bool:
    return role is not None and ROLE_RANK[role] >= NEED_RANK[need]


@dataclass(frozen=True, slots=True)
class Visibility:
    """Which case-owned records a caller may see outside the case."""

    all_cases: bool
    case_ids: frozenset[uuid.UUID]

    def _in_cases(self, column: Any) -> ColumnElement[bool]:
        if not self.case_ids:
            return false()
        condition: ColumnElement[bool] = column.in_(self.case_ids)
        return condition

    def requests(self) -> ColumnElement[bool]:
        if self.all_cases:
            return true()
        column = CollectionRequest.investigation_id
        return or_(column.is_(None), self._in_cases(column))

    def jobs(self) -> ColumnElement[bool]:
        if self.all_cases:
            return true()
        column = CollectionJob.investigation_id
        return or_(column.is_(None), self._in_cases(column))

    def evidence(self) -> ColumnElement[bool]:
        """Evidence collected outside any case, for a visible case, or attached to one."""
        if self.all_cases:
            return true()
        attached = exists().where(
            InvestigationEvidence.evidence_id == Evidence.id,
            self._in_cases(InvestigationEvidence.investigation_id),
        )
        return or_(
            Evidence.investigation_id.is_(None),
            self._in_cases(Evidence.investigation_id),
            attached,
        )

    def entities(self) -> ColumnElement[bool]:
        """Entities that visible evidence or a visible request is about."""
        if self.all_cases:
            return true()
        about = exists().where(Evidence.entity_id == Entity.id, self.evidence())
        requested = exists().where(CollectionRequest.entity_id == Entity.id, self.requests())
        return or_(about, requested)

    def allows_case(self, investigation_id: uuid.UUID | None) -> bool:
        return self.all_cases or investigation_id is None or investigation_id in self.case_ids


EVERYTHING = Visibility(all_cases=True, case_ids=frozenset())


async def visibility_for(session: AsyncSession, caller: Caller) -> Visibility:
    if caller.reads_all_cases:
        return EVERYTHING
    if not caller.has(Permission.CASES_READ.value):
        return Visibility(all_cases=False, case_ids=frozenset())
    return Visibility(
        all_cases=False, case_ids=frozenset(await member_roles(session, caller.user_id))
    )
