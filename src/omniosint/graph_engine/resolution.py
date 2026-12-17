"""Entity resolution: finding entities that may be the same thing, and merging
them only when an analyst confirms it.

The registry already makes one entity per normalised identifier; resolution
handles what normalisation cannot. Candidates come from two places:

* identifier rules that are true by construction: the same host name
  registered once as a domain and once as a subdomain; an IPv6 address that
  is an IPv4-mapped form of an IPv4 address;
* an analyst proposing a pair.

Nothing is merged automatically. A merge needs an analyst's rationale and,
unless an identifier rule produced the pair, evidence about the entities. A
name, username, avatar or location is never enough on its own: merging
entities of those kinds needs evidence reviewed as verified. Merges are
reversible (``unmerge``), and both are audited.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.audit.service import Actor, RequestInfo, record
from omniosint.cases.access import Visibility
from omniosint.core.errors import Conflict, NotFound, ValidationFailed
from omniosint.core.timeutil import utcnow
from omniosint.database.models import Entity, EntityCandidate, Evidence, Relationship
from omniosint.evidence.reviews import current_verification
from omniosint.indicators.types import EntityType
from omniosint.net.context import DEVICE_TYPE_VALUES, address_key, split_key, zone_of

IDENTIFIER_RULES = {
    "same_name_domain_and_subdomain": (
        "The same host name is registered once as a domain and once as a subdomain."
    ),
    "ipv4_mapped_address": "An IPv4-mapped IPv6 address and the IPv4 address it maps.",
    "same_device_identifier": (
        "The same device identifier (chassis MAC or name) in the same network, recorded "
        "as two different kinds of device."
    ),
}
ANALYST_RULE = "analyst_proposed"
RULE_LABELS = {**IDENTIFIER_RULES, ANALYST_RULE: "Proposed by an analyst."}
# Kinds where the identifier says little about who or what is behind it.
NAME_LIKE = frozenset(
    {
        EntityType.USERNAME.value,
        EntityType.ORGANIZATION.value,
        EntityType.PERSON_REFERENCE.value,
        EntityType.IMAGE.value,
        EntityType.GEOGRAPHIC_LOCATION.value,
    }
)
HOST_TYPES = frozenset({EntityType.DOMAIN.value, EntityType.SUBDOMAIN.value})
MAX_CITED = 20


def compatible(a: str, b: str) -> bool:
    return a == b or {a, b} == HOST_TYPES or {a, b} <= DEVICE_TYPE_VALUES


def crosses_zones(a: Entity, b: Entity) -> bool:
    """One is on the public Internet and the other inside an internal network."""
    kinds = {
        zone.kind
        for zone in (zone_of(a.type, a.canonical_key), zone_of(b.type, b.canonical_key))
        if zone is not None
    }
    return kinds == {"internet", "internal"}


def _ordered(a: uuid.UUID, b: uuid.UUID) -> tuple[uuid.UUID, uuid.UUID]:
    return (a, b) if str(a) < str(b) else (b, a)


def _mapped_forms(entity: Entity) -> list[str]:
    """The other spelling of an address: IPv4 for a mapped IPv6, and back (in
    the same network context, if the address has one)."""
    identifier, context = split_key(entity.canonical_key)
    try:
        address = ipaddress.ip_address(identifier)
    except ValueError:
        return []
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        other = address.ipv4_mapped.compressed
    elif isinstance(address, ipaddress.IPv4Address):
        other = ipaddress.IPv6Address(f"::ffff:{address}").compressed
    else:
        return []
    return [address_key(other, context)]


async def _upsert_candidate(
    session: AsyncSession,
    a: uuid.UUID,
    b: uuid.UUID,
    rule: str,
    features: dict[str, Any],
    proposer: str,
    investigation_id: uuid.UUID | None = None,
) -> EntityCandidate:
    first, second = _ordered(a, b)
    # Two readers can detect the same pair at once: insert or keep the first.
    await session.execute(
        insert(EntityCandidate)
        .values(
            entity_a_id=first,
            entity_b_id=second,
            rule=rule,
            features=features,
            proposed_by_label=proposer,
            investigation_id=investigation_id,
        )
        .on_conflict_do_nothing(constraint="uq_entity_candidates_pair")
    )
    candidate: EntityCandidate = (
        await session.execute(
            select(EntityCandidate)
            .where(EntityCandidate.entity_a_id == first, EntityCandidate.entity_b_id == second)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    return candidate


async def detect(session: AsyncSession, entity_ids: Collection[uuid.UUID]) -> int:
    """Record identifier-rule candidates involving ``entity_ids``. Does not
    commit; returns how many pairs were found."""
    ids = list(entity_ids)
    if not ids:
        return 0
    entities = list(
        (
            await session.execute(
                select(Entity).where(
                    Entity.id.in_(ids),
                    Entity.deleted_at.is_(None),
                    Entity.merged_into_id.is_(None),
                )
            )
        ).scalars()
    )
    wanted: list[tuple[Entity, str, str, str]] = []  # entity, type, key, rule
    for entity in entities:
        if entity.type in HOST_TYPES:
            other_type = next(iter(HOST_TYPES - {entity.type}))
            wanted.append(
                (entity, other_type, entity.canonical_key, "same_name_domain_and_subdomain")
            )
        elif entity.type == EntityType.IP_ADDRESS.value:
            for form in _mapped_forms(entity):
                wanted.append((entity, EntityType.IP_ADDRESS.value, form, "ipv4_mapped_address"))
        elif entity.type in DEVICE_TYPE_VALUES:
            # A device is one thing whatever kind each source took it for.
            for other_type in sorted(DEVICE_TYPE_VALUES - {entity.type}):
                wanted.append((entity, other_type, entity.canonical_key, "same_device_identifier"))
    if not wanted:
        return 0
    condition = or_(
        *(and_(Entity.type == kind, Entity.canonical_key == key) for _, kind, key, _ in wanted)
    )
    matches = {
        (item.type, item.canonical_key): item
        for item in (
            await session.execute(
                select(Entity).where(
                    condition, Entity.deleted_at.is_(None), Entity.merged_into_id.is_(None)
                )
            )
        ).scalars()
    }
    found = 0
    for entity, kind, key, rule in wanted:
        match = matches.get((kind, key))
        if match is None or match.id == entity.id:
            continue
        if entity.is_simulated or match.is_simulated:
            continue
        await _upsert_candidate(
            session,
            entity.id,
            match.id,
            rule,
            {"identifier": entity.canonical_key, "types": sorted({entity.type, match.type})},
            "omniosint",
        )
        found += 1
    return found


async def features(session: AsyncSession, a: Entity, b: Entity) -> dict[str, Any]:
    """What the two entities share, to help an analyst decide. Shared
    neighbours and sources are context, not proof."""

    async def neighbours(entity_id: uuid.UUID) -> set[uuid.UUID]:
        rows = await session.execute(
            select(Relationship.source_entity_id, Relationship.target_entity_id).where(
                or_(
                    Relationship.source_entity_id == entity_id,
                    Relationship.target_entity_id == entity_id,
                )
            )
        )
        return {item for pair in rows.all() for item in pair} - {entity_id}

    async def sources(entity_id: uuid.UUID) -> set[str]:
        rows = await session.execute(
            select(func.distinct(Evidence.source_id)).where(Evidence.entity_id == entity_id)
        )
        return set(rows.scalars())

    shared_neighbours = (await neighbours(a.id)) & (await neighbours(b.id))
    return {
        "same_type": a.type == b.type,
        "same_identifier": a.canonical_key == b.canonical_key,
        "shared_neighbours": len(shared_neighbours),
        "shared_sources": sorted((await sources(a.id)) & (await sources(b.id))),
    }


@dataclass(frozen=True, slots=True)
class Pair:
    a: Entity
    b: Entity


async def _entity(session: AsyncSession, entity_id: uuid.UUID, *, lock: bool = False) -> Entity:
    query = select(Entity).where(Entity.id == entity_id, Entity.deleted_at.is_(None))
    if lock:
        query = query.with_for_update()
    entity = (await session.execute(query)).scalar_one_or_none()
    if entity is None:
        raise NotFound("The entity was not found.")
    return entity


async def propose(
    session: AsyncSession,
    a_id: uuid.UUID,
    b_id: uuid.UUID,
    rationale: str,
    *,
    actor: Actor,
    investigation_id: uuid.UUID | None = None,
    request: RequestInfo | None = None,
) -> EntityCandidate:
    """An analyst's proposal that two entities are the same. Commits."""
    if a_id == b_id:
        raise ValidationFailed("Choose two different entities.")
    text = _rationale(rationale)
    a, b = await _entity(session, a_id), await _entity(session, b_id)
    if a.merged_into_id or b.merged_into_id:
        raise Conflict("One of the entities is already merged into another.")
    if not compatible(a.type, b.type):
        raise ValidationFailed(
            "Only entities of the same type (or a domain and a subdomain, or two kinds of "
            "device) can be the same thing."
        )
    if crosses_zones(a, b):
        raise ValidationFailed(
            "A public Internet asset and something inside an internal network are never "
            "the same thing."
        )
    if a.is_simulated or b.is_simulated:
        raise Conflict("Simulated entities describe nothing real; they cannot be resolved.")
    candidate = await _upsert_candidate(
        session,
        a.id,
        b.id,
        ANALYST_RULE,
        await features(session, a, b),
        actor.label,
        investigation_id,
    )
    if candidate.status != "pending":
        candidate.status = "pending"
        candidate.reviewed_at = None
        candidate.reviewed_by_id = None
        candidate.reviewed_by_label = None
        candidate.survivor_id = None
    candidate.rationale = text
    record(
        session,
        action="entity.merge_proposed",
        actor=actor,
        target_type="entity_candidate",
        target_id=candidate.id,
        request=request,
        details={"entities": [str(a.id), str(b.id)]},
        investigation_id=investigation_id,
    )
    await session.commit()
    return candidate


def _rationale(value: str) -> str:
    text = (value or "").strip()
    if not 3 <= len(text) <= 4_000:
        raise ValidationFailed(
            "Say why (3 to 4000 characters).",
            details=[{"field": "rationale", "message": "Give the reason."}],
        )
    return text


async def decide(
    session: AsyncSession,
    candidate_id: uuid.UUID,
    decision: str,
    rationale: str,
    *,
    actor: Actor,
    visibility: Visibility,
    survivor_id: uuid.UUID | None = None,
    evidence_ids: Sequence[uuid.UUID] = (),
    investigation_id: uuid.UUID | None = None,
    request: RequestInfo | None = None,
) -> EntityCandidate:
    """Merge the pair or reject the candidate. Commits."""
    candidate = (
        await session.execute(
            select(EntityCandidate).where(EntityCandidate.id == candidate_id).with_for_update()
        )
    ).scalar_one_or_none()
    if candidate is None:
        raise NotFound("The candidate was not found.")
    if candidate.status != "pending":
        raise Conflict("The candidate was already decided.")
    if decision not in ("merge", "reject"):
        raise ValidationFailed("The decision must be merge or reject.")
    text = _rationale(rationale)
    a = await _entity(session, candidate.entity_a_id, lock=True)
    b = await _entity(session, candidate.entity_b_id, lock=True)
    cited = await _cited(session, evidence_ids, {a.id, b.id}, visibility)
    if decision == "merge":
        if a.merged_into_id or b.merged_into_id:
            raise Conflict("One of the entities is already merged into another.")
        if crosses_zones(a, b):
            raise ValidationFailed(
                "A public Internet asset and something inside an internal network are never "
                "the same thing."
            )
        if survivor_id not in (a.id, b.id):
            raise ValidationFailed(
                "Choose which of the two entities survives.",
                details=[{"field": "survivor_id", "message": "One of the pair."}],
            )
        if candidate.rule not in IDENTIFIER_RULES and not cited:
            raise ValidationFailed(
                "Cite evidence about the entities that shows they are the same.",
                details=[{"field": "evidence_ids", "message": "At least one."}],
            )
        if a.type in NAME_LIKE or b.type in NAME_LIKE:
            reviews = await current_verification(session, cited)
            if not any(item.status == "verified" for item in reviews.values()):
                raise ValidationFailed(
                    "Entities are never merged on a name, username, avatar or location "
                    "alone: cite evidence reviewed as verified that shows they are the same.",
                    details=[{"field": "evidence_ids", "message": "Needs verified evidence."}],
                )
        survivor, merged = (a, b) if survivor_id == a.id else (b, a)
        merged.merged_into_id = survivor.id
        # Keep merges one level deep: what was merged into the loser now
        # points at the survivor.
        await session.execute(
            update(Entity)
            .where(Entity.merged_into_id == merged.id)
            .values(merged_into_id=survivor.id)
        )
        candidate.status = "merged"
        candidate.survivor_id = survivor.id
    else:
        candidate.status = "rejected"
    candidate.rationale = text
    candidate.evidence_ids = [str(item.id) for item in cited]
    candidate.reviewed_by_id = actor.user_id
    candidate.reviewed_by_label = actor.label
    candidate.reviewed_at = utcnow()
    record(
        session,
        action="entity.merged" if decision == "merge" else "entity.merge_rejected",
        actor=actor,
        target_type="entity_candidate",
        target_id=candidate.id,
        request=request,
        details={
            "entities": [str(a.id), str(b.id)],
            "survivor": str(candidate.survivor_id) if candidate.survivor_id else None,
            "evidence": [str(item.id) for item in cited],
        },
        investigation_id=investigation_id,
    )
    await session.commit()
    return candidate


async def _cited(
    session: AsyncSession,
    evidence_ids: Sequence[uuid.UUID],
    about: set[uuid.UUID],
    visibility: Visibility,
) -> list[Evidence]:
    ids = list(dict.fromkeys(evidence_ids))
    if len(ids) > MAX_CITED:
        raise ValidationFailed(f"Cite at most {MAX_CITED} pieces of evidence.")
    if not ids:
        return []
    rows = list(
        (
            await session.execute(
                select(Evidence).where(Evidence.id.in_(ids), visibility.evidence())
            )
        ).scalars()
    )
    if len(rows) != len(ids):
        raise ValidationFailed(
            "Some of the cited evidence was not found.",
            details=[{"field": "evidence_ids", "message": "Unknown evidence."}],
        )
    if any(item.entity_id not in about for item in rows):
        raise ValidationFailed(
            "Cited evidence must be about one of the two entities.",
            details=[{"field": "evidence_ids", "message": "Evidence about another entity."}],
        )
    if any(item.is_simulated for item in rows):
        raise ValidationFailed("Simulated evidence describes nothing real; it cannot be cited.")
    return rows


async def unmerge(
    session: AsyncSession,
    entity_id: uuid.UUID,
    rationale: str,
    *,
    actor: Actor,
    investigation_id: uuid.UUID | None = None,
    request: RequestInfo | None = None,
) -> Entity:
    """Separate an entity from the one it was merged into. Commits."""
    text = _rationale(rationale)
    entity = await _entity(session, entity_id, lock=True)
    if entity.merged_into_id is None:
        raise Conflict("The entity is not merged into another.")
    survivor_id = entity.merged_into_id
    entity.merged_into_id = None
    first, second = _ordered(entity.id, survivor_id)
    candidate = (
        await session.execute(
            select(EntityCandidate).where(
                EntityCandidate.entity_a_id == first, EntityCandidate.entity_b_id == second
            )
        )
    ).scalar_one_or_none()
    if candidate is not None and candidate.status == "merged":
        candidate.status = "unmerged"
        candidate.rationale = text
        candidate.reviewed_by_id = actor.user_id
        candidate.reviewed_by_label = actor.label
        candidate.reviewed_at = utcnow()
    record(
        session,
        action="entity.unmerged",
        actor=actor,
        target_type="entity",
        target_id=entity.id,
        request=request,
        details={"was_merged_into": str(survivor_id), "rationale": text},
        investigation_id=investigation_id,
    )
    await session.commit()
    return entity


async def list_candidates(
    session: AsyncSession,
    *,
    entity_ids: Collection[uuid.UUID] | None = None,
    statuses: Sequence[str] = ("pending",),
    limit: int = 200,
) -> list[EntityCandidate]:
    query = select(EntityCandidate)
    if statuses:
        query = query.where(EntityCandidate.status.in_(list(statuses)))
    if entity_ids is not None:
        ids = list(entity_ids)
        if not ids:
            return []
        query = query.where(
            or_(EntityCandidate.entity_a_id.in_(ids), EntityCandidate.entity_b_id.in_(ids))
        )
    rows = await session.execute(query.order_by(EntityCandidate.proposed_at.desc()).limit(limit))
    return list(rows.scalars())
