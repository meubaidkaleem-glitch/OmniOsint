"""Inventory and topology (Phase 8).

Nothing here is stored separately: the inventory and the topology are read
from the evidence the discovery adapters and imports recorded, and from the
relationships that evidence supports.

* A **network** is an internal network: the one an approved discovery scope
  covers (docs/ARCHITECTURE.md, ADR-040). Its addresses, segments and
  devices carry the scope's context in their keys, so they never merge with
  the public Internet or with another network.
* The **topology** draws only relationships backed by evidence the reader may
  see, at the status observed, supported or verified. Analyst assertions
  without evidence, provider inferences and identifier-derived links are
  left out: an edge is something a source reported.
* Each node sits in a **zone**: the public Internet, one internal network, or
  "unplaced" (a private address typed into a search, which names no network).
"""

from __future__ import annotations

import ipaddress
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.cases import service as cases
from omniosint.cases.access import Caller, visibility_for
from omniosint.core.errors import NotFound
from omniosint.database.models import Entity, Evidence, Scope
from omniosint.graph_engine.builder import MAX_NODES, Graph, GraphFilters, build_graph
from omniosint.graph_engine.service import case_seeds
from omniosint.graph_engine.store import EdgeScope, PostgresGraphStore
from omniosint.indicators.types import EntityType
from omniosint.net.context import (
    DEVICE_TYPE_VALUES,
    NETWORK_CONTEXT,
    Zone,
    context_for_scope,
    scope_of_context,
    split_key,
    zone_of,
)
from omniosint.providers.nmap import HOST, SCAN
from omniosint.topology.devices import ADVERTISED, DEVICE, NEIGHBOURS

TOPOLOGY_KINDS = (HOST, SCAN, DEVICE, NEIGHBOURS, ADVERTISED)
INTERNAL_RELATIONS = frozenset(
    {"has_address", "attached_to", "arp_neighbor", "lldp_neighbor", "cdp_neighbor"}
)
# Relations that describe where public infrastructure sits.
PUBLIC_RELATIONS = frozenset(
    {
        "resolves_to",
        "alias_of",
        "mail_exchanger",
        "nameserver",
        "reverse_dns",
        "within_network",
        "network_holder",
        "origin_as",
        "as_holder",
        "announced_in",
        "announced_by",
        "originated_by",
        "announces",
        "hosted_at",
        "cloud_range",
    }
)
TOPOLOGY_RELATIONS = INTERNAL_RELATIONS | PUBLIC_RELATIONS
SHOWN_STATUSES = frozenset({"observed", "supported", "verified"})
NETWORK_TYPES = frozenset(
    {EntityType.IP_ADDRESS.value, EntityType.NETWORK_PREFIX.value, *DEVICE_TYPE_VALUES}
)
MAX_INVENTORY = 5000
MAX_SEEDS = 2000


def _context_of(evidence: Evidence) -> str | None:
    attributes = evidence.normalized.get("attributes") or {}
    value = attributes.get(NETWORK_CONTEXT)
    return value if isinstance(value, str) else None


def _context_filter(context: str) -> Any:
    return Evidence.normalized["attributes"][NETWORK_CONTEXT].astext == context


# ----------------------------------------------------------------------------- networks
@dataclass(slots=True)
class NetworkSummary:
    scope_id: uuid.UUID
    context: str
    name: str | None
    mode: str | None
    evidence: int
    devices: int
    hosts: int
    last_seen: datetime | None


async def networks(session: AsyncSession, caller: Caller) -> list[NetworkSummary]:
    """The internal networks the caller can see discovery or import evidence for."""
    visibility = await visibility_for(session, caller)
    context = Evidence.normalized["attributes"][NETWORK_CONTEXT].astext
    rows = (
        await session.execute(
            select(
                context,
                func.count(),
                func.count().filter(Evidence.observation_kind == HOST),
                func.max(func.coalesce(Evidence.observed_at, Evidence.collected_at)),
            )
            .where(
                Evidence.observation_kind.in_(TOPOLOGY_KINDS),
                context.is_not(None),
                visibility.evidence(),
            )
            .group_by(context)
        )
    ).all()
    found: dict[uuid.UUID, NetworkSummary] = {}
    for value, count, hosts, last_seen in rows:
        scope_id = scope_of_context(value)
        if scope_id is None:
            continue
        found[scope_id] = NetworkSummary(scope_id, value, None, None, count, 0, hosts, last_seen)
    if not found:
        return []
    for scope in (await session.execute(select(Scope).where(Scope.id.in_(list(found))))).scalars():
        found[scope.id].name = scope.name
        found[scope.id].mode = scope.mode
    for summary in found.values():
        summary.devices = (
            await session.execute(
                select(func.count()).where(
                    Entity.type.in_(DEVICE_TYPE_VALUES),
                    Entity.canonical_key.like(f"%@{summary.context}"),
                    Entity.deleted_at.is_(None),
                    Entity.merged_into_id.is_(None),
                )
            )
        ).scalar_one()
    return sorted(found.values(), key=lambda item: (item.name or "", str(item.scope_id)))


async def _network_name(session: AsyncSession, scope_id: uuid.UUID) -> Scope:
    scope = await session.get(Scope, scope_id)
    if scope is None:
        raise NotFound("The scope was not found.")
    return scope


# ----------------------------------------------------------------------------- inventory
@dataclass(slots=True)
class InventoryItem:
    entity_id: uuid.UUID
    type: str
    key: str
    label: str
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    sources: set[str] = field(default_factory=set)
    evidence: int = 0
    simulated: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "type": self.type,
            "key": self.key,
            "label": self.label,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "sources": sorted(self.sources),
            "evidence": self.evidence,
            "simulated": self.simulated,
            **self.details,
        }


@dataclass(slots=True)
class Inventory:
    scope_id: uuid.UUID
    context: str
    name: str
    devices: list[InventoryItem]
    hosts: list[InventoryItem]
    segments: list[InventoryItem]
    scans: list[dict[str, Any]]
    truncated: bool
    notes: list[str]


def _seen(evidence: Evidence) -> datetime:
    return evidence.observed_at or evidence.collected_at


def _merge_seen(item: InventoryItem, evidence: Evidence) -> None:
    seen = _seen(evidence)
    item.first_seen = min(item.first_seen or seen, seen)
    item.last_seen = max(item.last_seen or seen, seen)
    item.sources.add(evidence.provider_id or evidence.source_id)
    item.evidence += 1
    item.simulated = item.simulated or evidence.is_simulated


async def inventory(session: AsyncSession, caller: Caller, scope_id: uuid.UUID) -> Inventory:
    """Devices, hosts and segments recorded in one internal network.

    Each value is the latest a source reported; nothing is combined into a
    claim no source made (open ports, for one, are those of the latest scan).
    """
    scope = await _network_name(session, scope_id)
    context = context_for_scope(scope.id)
    visibility = await visibility_for(session, caller)
    rows: list[tuple[Evidence, Entity]] = [
        (row[0], row[1])
        for row in (
            await session.execute(
                select(Evidence, Entity)
                .join(Entity, Entity.id == Evidence.entity_id)
                .where(
                    Evidence.observation_kind.in_(TOPOLOGY_KINDS),
                    _context_filter(context),
                    visibility.evidence(),
                    Entity.deleted_at.is_(None),
                )
                .order_by(func.coalesce(Evidence.observed_at, Evidence.collected_at))
                .limit(MAX_INVENTORY + 1)
            )
        ).all()
    ]
    truncated = len(rows) > MAX_INVENTORY
    rows = rows[:MAX_INVENTORY]
    # Evidence about an entity merged into another counts for the survivor.
    survivors = {
        item.id: item
        for item in (
            await session.execute(
                select(Entity).where(
                    Entity.id.in_({e.merged_into_id for _, e in rows if e.merged_into_id})
                )
            )
        ).scalars()
    }
    rows = [
        (
            evidence,
            survivors.get(entity.merged_into_id, entity) if entity.merged_into_id else entity,
        )
        for evidence, entity in rows
    ]
    devices: dict[uuid.UUID, InventoryItem] = {}
    hosts: dict[uuid.UUID, InventoryItem] = {}
    segments: dict[str, InventoryItem] = {}
    scans: list[dict[str, Any]] = []

    def item_for(table: dict[Any, InventoryItem], key: Any, entity: Entity) -> InventoryItem:
        if key not in table:
            table[key] = InventoryItem(
                entity.id, entity.type, entity.canonical_key, entity.display_name
            )
        return table[key]

    for evidence, entity in rows:
        attributes = evidence.normalized.get("attributes") or {}
        related = evidence.normalized.get("related") or []
        kind = evidence.observation_kind
        if kind == HOST:
            item = item_for(hosts, entity.id, entity)
            _merge_seen(item, evidence)
            # Ordered oldest first: the latest scan's values win.
            item.details.update(
                {
                    "address": attributes.get("address") or entity.display_name,
                    "public": zone_of(entity.type, entity.canonical_key) == Zone("internet"),
                    "mac": attributes.get("mac"),
                    "mac_vendor": attributes.get("mac_vendor"),
                    "open_ports": attributes.get("open_ports", []),
                    "ports": attributes.get("ports", []),
                    "ports_as_of": _seen(evidence),
                }
            )
        elif kind == SCAN:
            scans.append(
                {
                    "evidence_id": evidence.id,
                    "target": entity.display_name,
                    "technique": attributes.get("technique"),
                    "hosts_up": attributes.get("hosts_up"),
                    "ports": attributes.get("ports"),
                    "at": _seen(evidence),
                    "simulated": evidence.is_simulated,
                }
            )
        elif entity.type in DEVICE_TYPE_VALUES:
            item = item_for(devices, entity.id, entity)
            _merge_seen(item, evidence)
            addresses = item.details.setdefault("addresses", [])
            for entry in related:
                if entry.get("relation") == "has_address":
                    shown = split_key(str(entry.get("value", "")))[0]
                    if shown not in addresses:
                        addresses.append(shown)
                if entry.get("relation") == "attached_to":
                    _segment(segments, entry, evidence)
            if kind == DEVICE:
                item.details.update(
                    {
                        "system_name": attributes.get("system_name"),
                        "description": attributes.get("description"),
                        "location": attributes.get("location"),
                        "interfaces": len(attributes.get("interfaces", [])),
                    }
                )
            elif kind == ADVERTISED:
                for name in ("system_name", "description", "platform", "capabilities"):
                    if attributes.get(name) is not None:
                        item.details.setdefault(name, attributes[name])
                heard = item.details.setdefault("heard_by", [])
                if attributes.get("heard_by") and attributes["heard_by"] not in heard:
                    heard.append(attributes["heard_by"])
            elif kind == NEIGHBOURS:
                item.details["neighbours"] = attributes.get("count", 0)
            item.details.setdefault("type_basis", attributes.get("type_basis"))
    notes = []
    if truncated:
        notes.append(f"Only the first {MAX_INVENTORY} records were read.")
    if not rows:
        notes.append(
            "Nothing has been discovered or imported in this network yet: run an approved "
            "discovery job in the scope, or import a file."
        )
    return Inventory(
        scope_id=scope.id,
        context=context,
        name=scope.name,
        devices=sorted(devices.values(), key=lambda item: item.label.lower()),
        hosts=sorted(hosts.values(), key=lambda item: _sort_address(item.label)),
        segments=sorted(segments.values(), key=lambda item: item.label),
        scans=sorted(scans, key=lambda item: item["at"], reverse=True)[:100],
        truncated=truncated,
        notes=notes,
    )


def _segment(table: dict[str, InventoryItem], entry: dict[str, Any], evidence: Evidence) -> None:
    key = str(entry.get("value", ""))
    entity_id = entry.get("entity_id")
    if not entity_id:
        return
    if key not in table:
        table[key] = InventoryItem(
            uuid.UUID(entity_id), EntityType.NETWORK_PREFIX.value, key, split_key(key)[0]
        )
    _merge_seen(table[key], evidence)


def _sort_address(text: str) -> tuple[int, str]:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return (2, text)
    return (address.version, f"{int(address):040d}")


# ----------------------------------------------------------------------------- topology
@dataclass(slots=True)
class Topology:
    graph: Graph
    zones: list[dict[str, Any]]
    node_zones: dict[str, str | None]
    filters: GraphFilters


def topology_filters(include_public: bool = True) -> GraphFilters:
    return GraphFilters(
        relation_types=frozenset(TOPOLOGY_RELATIONS if include_public else INTERNAL_RELATIONS),
        statuses=SHOWN_STATUSES,
        include_rejected=False,
        include_derived=False,
    )


def _supported_only(graph: Graph) -> None:
    """Drop what no evidence reported: analyst assertions on their own, and
    the nodes they leave unconnected (seeds stay)."""
    for edge_id, edge in list(graph.edges.items()):
        if edge.basis != "evidence" or edge.status not in SHOWN_STATUSES or edge.inferred:
            del graph.edges[edge_id]
    connected = {end for edge in graph.edges.values() for end in (edge.source, edge.target)}
    for node_id, node in list(graph.nodes.items()):
        if node_id not in connected and not node.seed:
            del graph.nodes[node_id]
    for node in graph.nodes.values():
        node.degree = sum(
            1 for edge in graph.edges.values() if node.id in (edge.source, edge.target)
        )


async def _zones(
    session: AsyncSession, graph: Graph
) -> tuple[list[dict[str, Any]], dict[str, str | None]]:
    node_zones: dict[str, str | None] = {}
    zones: dict[str, Zone] = {}
    for node in graph.nodes.values():
        zone = zone_of(node.type, node.key)
        node_zones[str(node.id)] = zone.id if zone else None
        if zone is not None:
            zones[zone.id] = zone
    scope_ids = [
        scope_id
        for zone in zones.values()
        if zone.context and (scope_id := scope_of_context(zone.context))
    ]
    names: dict[str, str] = {}
    if scope_ids:
        for scope in (
            await session.execute(select(Scope).where(Scope.id.in_(scope_ids)))
        ).scalars():
            names[context_for_scope(scope.id)] = scope.name
    counts = Counter(value for value in node_zones.values() if value)
    labels = {"internet": "Public Internet", "unplaced": "Not placed in a network"}
    out = []
    for zone in sorted(zones.values(), key=lambda item: (item.kind != "internet", item.id)):
        label = labels.get(zone.kind) or (
            f"Internal network: {names[zone.context]}"
            if zone.context in names
            else "Internal network"
        )
        out.append({**zone.as_dict(), "label": label, "nodes": counts[zone.id]})
    return out, node_zones


async def network_topology(
    session: AsyncSession,
    caller: Caller,
    scope_id: uuid.UUID,
    *,
    include_public: bool = True,
    max_nodes: int = MAX_NODES,
) -> Topology:
    """The topology of one internal network, with the public assets it reaches
    when ``include_public``."""
    scope = await _network_name(session, scope_id)
    context = context_for_scope(scope.id)
    visibility = await visibility_for(session, caller)
    seeds = list(
        (
            await session.execute(
                select(Evidence.entity_id)
                .where(
                    Evidence.observation_kind.in_(TOPOLOGY_KINDS),
                    _context_filter(context),
                    visibility.evidence(),
                )
                .group_by(Evidence.entity_id)
                .limit(MAX_SEEDS)
            )
        ).scalars()
    )
    filters = topology_filters(include_public)
    graph = await build_graph(
        PostgresGraphStore(session),
        EdgeScope(visibility=visibility),
        seeds,
        depth=1,
        filters=filters,
        max_nodes=max_nodes,
    )
    _supported_only(graph)
    zones, node_zones = await _zones(session, graph)
    if not seeds:
        graph.notes.append(
            "Nothing has been discovered or imported in this network yet: run an approved "
            "discovery job in the scope, or import a file."
        )
    return Topology(graph, zones, node_zones, filters)


async def case_topology(
    session: AsyncSession,
    caller: Caller,
    case_id: str | uuid.UUID,
    *,
    include_public: bool = True,
    max_nodes: int = MAX_NODES,
) -> Topology:
    """The infrastructure of a case: its network entities and what evidence
    attached to the case says connects them."""
    opened = await cases.open_case(session, case_id, caller)
    visibility = await visibility_for(session, caller)
    seed_ids = await case_seeds(session, opened.case)
    types = dict(
        (await session.execute(select(Entity.id, Entity.type).where(Entity.id.in_(seed_ids)))).all()
    )
    seeds = [item for item in seed_ids if types.get(item) in NETWORK_TYPES | _PUBLIC_TYPES]
    filters = topology_filters(include_public)
    graph = await build_graph(
        PostgresGraphStore(session),
        EdgeScope(visibility=visibility, case_id=opened.case.id, case_only=True),
        seeds,
        depth=2,
        filters=filters,
        max_nodes=max_nodes,
    )
    _supported_only(graph)
    zones, node_zones = await _zones(session, graph)
    if not seeds:
        graph.notes.append("The case has no addresses, networks, hosts or devices yet.")
    return Topology(graph, zones, node_zones, filters)


_PUBLIC_TYPES = frozenset(
    {
        EntityType.DOMAIN.value,
        EntityType.SUBDOMAIN.value,
        EntityType.ASN.value,
        EntityType.URL.value,
        EntityType.CLOUD_ASSET.value,
    }
)
