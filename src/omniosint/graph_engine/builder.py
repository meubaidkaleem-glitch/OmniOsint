"""Building graphs: a case graph, an entity's neighbourhood, paths between
two entities.

Expansion is breadth-first, one layer per query, bounded by depth and a node
limit; nodes merged by entity resolution are drawn as their survivor, with
the merged entities listed on it. Edges that follow from identifiers alone
(an email address and its domain) are added between nodes and marked
``derived``. Nothing is added that the reader may not see.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from omniosint.graph_engine.relations import relation
from omniosint.graph_engine.status import CONFIRMED, STATUS_LABELS, derive_status
from omniosint.graph_engine.store import EdgeRecord, EdgeScope, GraphStore, NodeRecord
from omniosint.indicators.types import ENTITY_LABELS, EntityType
from omniosint.indicators.web import domain_facts, split_url

MAX_DEPTH = 3
MAX_NODES = 1000
DEFAULT_NODES = 300
MAX_PATH_DEPTH = 6
MAX_PATHS = 5
PATH_EXPLORE_LIMIT = 5000


@dataclass(frozen=True, slots=True)
class GraphFilters:
    entity_types: frozenset[str] = frozenset()
    relation_types: frozenset[str] = frozenset()
    statuses: frozenset[str] = frozenset()
    include_rejected: bool = False
    include_derived: bool = True
    min_independent_sources: int = 0

    def keeps_status(self, status: str) -> bool:
        if self.statuses:
            return status in self.statuses
        return status != "rejected" or self.include_rejected

    def keeps_type(self, entity_type: str) -> bool:
        return not self.entity_types or entity_type in self.entity_types

    def describe(self) -> dict[str, Any]:
        return {
            "entity_types": sorted(self.entity_types),
            "relation_types": sorted(self.relation_types),
            "statuses": sorted(self.statuses),
            "include_rejected": self.include_rejected,
            "include_derived": self.include_derived,
            "min_independent_sources": self.min_independent_sources,
        }


@dataclass(slots=True)
class GraphNode:
    id: uuid.UUID
    type: str
    key: str
    label: str
    simulated: bool
    seed: bool
    depth: int
    first_seen: datetime | None
    last_seen: datetime | None
    aliases: list[dict[str, str]] = field(default_factory=list)
    degree: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": str(self.id),
            "type": self.type,
            "type_label": _type_label(self.type),
            "key": self.key,
            "label": self.label,
            "simulated": self.simulated,
            "seed": self.seed,
            "depth": self.depth,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "aliases": self.aliases,
            "degree": self.degree,
        }


@dataclass(slots=True)
class GraphEdge:
    id: str
    relationship_ids: list[uuid.UUID]
    source: uuid.UUID
    target: uuid.UUID
    type: str
    status: str
    reason: str
    basis: str  # "evidence", "analyst" or "identifier"
    inferred: bool
    evidence_count: int
    sources: list[str]
    independent_sources: int
    first_seen: datetime | None
    last_seen: datetime | None
    simulated: bool
    evidence_ids: list[uuid.UUID]
    decision: str | None
    investigation_id: uuid.UUID | None

    def as_dict(self) -> dict[str, Any]:
        meaning = relation(self.type)
        return {
            "id": self.id,
            "relationship_ids": [str(item) for item in self.relationship_ids],
            "source": str(self.source),
            "target": str(self.target),
            "type": self.type,
            "label": meaning.label,
            "inverse_label": meaning.inverse,
            "description": meaning.description or None,
            "status": self.status,
            "status_label": STATUS_LABELS[self.status],
            "confirmed": self.status in CONFIRMED,
            "reason": self.reason,
            "basis": self.basis,
            "inferred": self.inferred,
            "evidence_count": self.evidence_count,
            "sources": self.sources,
            "independent_sources": self.independent_sources,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "simulated": self.simulated,
            "evidence_ids": [str(item) for item in self.evidence_ids],
            "decision": self.decision,
        }


@dataclass(slots=True)
class Graph:
    nodes: dict[uuid.UUID, GraphNode] = field(default_factory=dict)
    edges: dict[str, GraphEdge] = field(default_factory=dict)
    truncated: bool = False
    notes: list[str] = field(default_factory=list)
    index: dict[tuple[uuid.UUID, uuid.UUID, str], str] = field(default_factory=dict)
    parts: dict[str, list[EdgeRecord]] = field(default_factory=dict)

    def stats(self) -> dict[str, Any]:
        degree: Counter[uuid.UUID] = Counter()
        for edge in self.edges.values():
            degree[edge.source] += 1
            degree[edge.target] += 1
        for node in self.nodes.values():
            node.degree = degree[node.id]
        return {
            "nodes": len(self.nodes),
            "edges": len(self.edges),
            "node_types": dict(sorted(Counter(n.type for n in self.nodes.values()).items())),
            "edge_statuses": dict(sorted(Counter(e.status for e in self.edges.values()).items())),
            "relation_types": dict(sorted(Counter(e.type for e in self.edges.values()).items())),
            "components": _components(self),
            "simulated_nodes": sum(1 for node in self.nodes.values() if node.simulated),
        }

    def as_dict(self, filters: GraphFilters | None = None) -> dict[str, Any]:
        stats = self.stats()
        return {
            "nodes": [node.as_dict() for node in self.nodes.values()],
            "edges": [edge.as_dict() for edge in self.edges.values()],
            "stats": stats,
            "truncated": self.truncated,
            "notes": self.notes,
            "filters": (filters or GraphFilters()).describe(),
        }


def _type_label(value: str) -> str:
    try:
        return ENTITY_LABELS[EntityType(value)]
    except (ValueError, KeyError):
        return value


def _components(graph: Graph) -> int:
    parent = {node: node for node in graph.nodes}

    def find(item: uuid.UUID) -> uuid.UUID:
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    for edge in graph.edges.values():
        if edge.source in parent and edge.target in parent:
            parent[find(edge.source)] = find(edge.target)
    return len({find(node) for node in parent})


class _Walker:
    """Shared state of one graph read: nodes seen, merge aliases, upstream."""

    def __init__(self, store: GraphStore, scope: EdgeScope, filters: GraphFilters) -> None:
        self.store = store
        self.scope = scope
        self.filters = filters
        self.records: dict[uuid.UUID, NodeRecord] = {}
        self.upstream: dict[str, list[str]] = {}

    async def start(self) -> None:
        self.upstream = await self.store.upstream()

    async def load(self, ids: Iterable[uuid.UUID]) -> None:
        """Load nodes and, for merged ones, their survivors."""
        pending = {item for item in ids if item not in self.records}
        for _ in range(8):  # merge chains are kept flat; this only guards a cycle
            if not pending:
                return
            for record in await self.store.nodes(pending):
                self.records[record.id] = record
            pending = {
                record.merged_into
                for record in self.records.values()
                if record.merged_into is not None and record.merged_into not in self.records
            }

    def survivor(self, entity_id: uuid.UUID) -> uuid.UUID | None:
        current = entity_id
        for _ in range(8):
            record = self.records.get(current)
            if record is None:
                return None
            if record.merged_into is None:
                return current
            current = record.merged_into
        return None

    async def expand_ids(self, survivors: Collection[uuid.UUID]) -> set[uuid.UUID]:
        """The survivors and every entity merged into them."""
        merged = await self.store.merged_into(survivors)
        for record in merged:
            self.records.setdefault(record.id, record)
        return set(survivors) | {record.id for record in merged}

    def edge(self, record: EdgeRecord, source: uuid.UUID, target: uuid.UUID) -> GraphEdge:
        derivation = derive_status(
            decision=record.decision,
            evidence_count=record.evidence_count,
            real_sources=record.sources,
            upstream=self.upstream,
            inferred=record.inferred,
            disputed=record.disputed,
            simulated_only=record.simulated_only,
        )
        return GraphEdge(
            id=str(record.id),
            relationship_ids=[record.id],
            source=source,
            target=target,
            type=record.type,
            status=derivation.status,
            reason=derivation.reason,
            basis="analyst" if record.origin == "analyst" else "evidence",
            inferred=record.inferred,
            evidence_count=record.evidence_count,
            sources=record.sources,
            independent_sources=derivation.independent_sources,
            first_seen=record.first_seen,
            last_seen=record.last_seen,
            simulated=record.simulated_only,
            evidence_ids=record.evidence_ids,
            decision=record.decision,
            investigation_id=record.investigation_id,
        )

    def keeps(self, edge: GraphEdge) -> bool:
        if self.filters.relation_types and edge.type not in self.filters.relation_types:
            return False
        if not self.filters.keeps_status(edge.status):
            return False
        return edge.independent_sources >= self.filters.min_independent_sources or (
            edge.basis == "analyst" and edge.evidence_count == 0
        )

    async def resolve_edges(
        self, records: list[EdgeRecord]
    ) -> list[tuple[EdgeRecord, uuid.UUID, uuid.UUID]]:
        await self.load({r.source for r in records} | {r.target for r in records})
        resolved = []
        for record in records:
            source, target = self.survivor(record.source), self.survivor(record.target)
            if source is None or target is None or source == target:
                continue
            resolved.append((record, source, target))
        return resolved


DECISION_PRECEDENCE = ("rejected", "conflicting", "needs_review", "verified")


def combine(records: list[EdgeRecord]) -> EdgeRecord:
    """One record for rows drawn as one edge: a reported edge and the cases'
    assertions of it, or edges whose ends were merged."""
    if len(records) == 1:
        return records[0]
    reported = [item for item in records if item.origin == "evidence"]
    decisions = {item.decision for item in records if item.decision}
    analyst = next((item for item in records if item.origin == "analyst"), None)
    first = records[0]
    counted = sum(item.evidence_count for item in records)
    return EdgeRecord(
        id=(reported or records)[0].id,
        source=first.source,
        target=first.target,
        type=first.type,
        origin="evidence" if reported else "analyst",
        inferred=bool(reported) and all(item.inferred for item in reported),
        decision=next((name for name in DECISION_PRECEDENCE if name in decisions), None),
        investigation_id=analyst.investigation_id if analyst else None,
        note=analyst.note if analyst else first.note,
        created_at=min(item.created_at for item in records),
        evidence_count=counted,
        sources=sorted({source for item in records for source in item.sources}),
        first_seen=min((i.first_seen for i in records if i.first_seen), default=None),
        last_seen=max((i.last_seen for i in records if i.last_seen), default=None),
        simulated_only=counted > 0
        and all(item.simulated_only for item in records if item.evidence_count),
        verified=sum(item.verified for item in records),
        disputed=sum(item.disputed for item in records),
        evidence_ids=[e for item in records for e in item.evidence_ids][:20],
    )


async def single_edge(store: GraphStore, scope: EdgeScope, records: list[EdgeRecord]) -> GraphEdge:
    """The edge drawn for ``records`` (rows with the same ends and type)."""
    walker = _Walker(store, scope, GraphFilters(include_rejected=True))
    await walker.start()
    merged = combine(records)
    edge = walker.edge(merged, merged.source, merged.target)
    edge.relationship_ids = [item.id for item in records]
    return edge


def _add_edge(
    graph: Graph, walker: _Walker, record: EdgeRecord, source: uuid.UUID, target: uuid.UUID
) -> None:
    """Add, drawing rows with the same ends and type as one edge."""
    slot = (source, target, record.type)
    known = graph.index.get(slot)
    if known is None:
        edge = walker.edge(record, source, target)
        graph.edges[edge.id] = edge
        graph.index[slot] = edge.id
        graph.parts[edge.id] = [record]
        return
    parts = graph.parts[known]
    if any(item.id == record.id for item in parts):
        return
    parts.append(record)
    merged = walker.edge(combine(parts), source, target)
    merged.id = known
    merged.relationship_ids = [item.id for item in parts]
    graph.edges[known] = merged


def _node(record: NodeRecord, *, seed: bool, depth: int) -> GraphNode:
    return GraphNode(
        id=record.id,
        type=record.type,
        key=record.key,
        label=record.label,
        simulated=record.is_simulated,
        seed=seed,
        depth=depth,
        first_seen=record.first_seen,
        last_seen=record.last_seen,
    )


async def build_graph(
    store: GraphStore,
    scope: EdgeScope,
    seeds: Iterable[uuid.UUID],
    *,
    depth: int = 1,
    filters: GraphFilters | None = None,
    max_nodes: int = DEFAULT_NODES,
) -> Graph:
    """The graph around ``seeds``, ``depth`` relationships out."""
    filters = filters or GraphFilters()
    depth = max(0, min(depth, MAX_DEPTH))
    max_nodes = max(1, min(max_nodes, MAX_NODES))
    walker = _Walker(store, scope, filters)
    await walker.start()
    graph = Graph()
    seed_ids = list(dict.fromkeys(seeds))
    await walker.load(seed_ids)
    for seed in seed_ids:
        survivor = walker.survivor(seed)
        if survivor is None or survivor in graph.nodes:
            continue
        if len(graph.nodes) >= max_nodes:
            graph.truncated = True
            break
        graph.nodes[survivor] = _node(walker.records[survivor], seed=True, depth=0)

    frontier = set(graph.nodes)
    for level in range(depth + 1):
        if not frontier:
            break
        closing = level == depth  # the last pass only joins nodes already drawn
        records = await store.edges_touching(await walker.expand_ids(frontier), scope)
        next_frontier: set[uuid.UUID] = set()
        for record, source, target in await walker.resolve_edges(records):
            edge = walker.edge(record, source, target)
            if not walker.keeps(edge):
                continue
            for end in (source, target):
                if end in graph.nodes:
                    continue
                if closing or not filters.keeps_type(walker.records[end].type):
                    break
                if len(graph.nodes) >= max_nodes:
                    graph.truncated = True
                    break
                graph.nodes[end] = _node(walker.records[end], seed=False, depth=level + 1)
                next_frontier.add(end)
            if source in graph.nodes and target in graph.nodes:
                _add_edge(graph, walker, record, source, target)
        frontier = next_frontier
    if filters.include_derived:
        await _derived_edges(graph, walker, scope, max_nodes)
    await annotate_aliases(graph, store)
    _note(graph)
    return graph


def structural_targets(node: GraphNode) -> list[tuple[str, tuple[str, str]]]:
    """Edges that follow from an identifier: (relation, (entity type, key))."""
    found: list[tuple[str, tuple[str, str]]] = []
    if node.type == EntityType.EMAIL.value:
        domain = node.key.rpartition("@")[2]
        facts = domain_facts(domain)
        if facts is not None and facts.is_public:
            kind = EntityType.SUBDOMAIN if facts.is_subdomain else EntityType.DOMAIN
            found.append(("address_at", (kind.value, facts.ascii)))
    elif node.type == EntityType.SUBDOMAIN.value:
        facts = domain_facts(node.key)
        if facts is not None and facts.registrable and facts.registrable != facts.ascii:
            found.append(("subdomain_of", (EntityType.DOMAIN.value, facts.registrable)))
    elif node.type == EntityType.URL.value:
        parsed = split_url(node.key)
        if parsed is not None:
            if parsed.host_type == "domain" and parsed.domain is not None:
                facts = parsed.domain
                if facts.is_public:
                    kind = EntityType.SUBDOMAIN if facts.is_subdomain else EntityType.DOMAIN
                    found.append(("hosted_at", (kind.value, facts.ascii)))
            elif parsed.host_type in ("ipv4", "ipv6"):
                found.append(("hosted_at", (EntityType.IP_ADDRESS.value, parsed.host)))
    return found


async def _derived_edges(graph: Graph, walker: _Walker, scope: EdgeScope, max_nodes: int) -> None:
    wanted: list[tuple[GraphNode, str, tuple[str, str]]] = [
        (node, name, key)
        for node in list(graph.nodes.values())
        for name, key in structural_targets(node)
    ]
    if not wanted:
        return
    found = {(r.type, r.key): r for r in await walker.store.find({key for _, _, key in wanted})}
    await walker.load(record.id for record in found.values())
    outside = {
        record.id for record in found.values() if walker.survivor(record.id) not in graph.nodes
    }
    visible = await walker.store.visible_entities(outside, scope) if outside else set()
    for node, name, key in wanted:
        record = found.get(key)
        if record is None:
            continue
        target = walker.survivor(record.id)
        if target is None or target == node.id:
            continue
        if target not in graph.nodes:
            if record.id not in visible or not walker.filters.keeps_type(record.type):
                continue
            if len(graph.nodes) >= max_nodes:
                graph.truncated = True
                continue
            graph.nodes[target] = _node(walker.records[target], seed=False, depth=node.depth + 1)
        edge_id = f"derived:{node.id}:{target}:{name}"
        if edge_id in graph.edges:
            continue
        edge = GraphEdge(
            id=edge_id,
            relationship_ids=[],
            source=node.id,
            target=target,
            type=name,
            status="derived",
            reason="Follows from the identifiers themselves; nothing was observed.",
            basis="identifier",
            inferred=False,
            evidence_count=0,
            sources=[],
            independent_sources=0,
            first_seen=None,
            last_seen=None,
            simulated=False,
            evidence_ids=[],
            decision=None,
            investigation_id=None,
        )
        if walker.filters.keeps_status("derived") and (
            not walker.filters.relation_types or name in walker.filters.relation_types
        ):
            graph.edges[edge_id] = edge


def _note(graph: Graph) -> None:
    if graph.truncated:
        graph.notes.append(
            "The graph was cut at the node limit; narrow it with filters or a smaller depth."
        )
    if any(node.simulated for node in graph.nodes.values()):
        graph.notes.append(
            "Some nodes come only from the simulated provider: they describe nothing real."
        )
    if any(node.aliases for node in graph.nodes.values()):
        graph.notes.append("Merged entities are drawn as one node; the node lists them.")


async def annotate_aliases(graph: Graph, store: GraphStore) -> None:
    merged = await store.merged_into(list(graph.nodes))
    for record in merged:
        survivor = graph.nodes.get(record.merged_into) if record.merged_into else None
        if survivor is not None:
            survivor.aliases.append(
                {"id": str(record.id), "label": record.label, "type": record.type}
            )


# --------------------------------------------------------------------------- paths
@dataclass(slots=True)
class PathResult:
    paths: list[list[str]]  # alternating node and edge ids, from start to end
    graph: Graph
    explored: int
    limited: bool


@dataclass(slots=True)
class _PathSide:
    """One end of a bidirectional search: depths and shortest-path parents."""

    root: uuid.UUID
    depth: int = 0
    frontier: set[uuid.UUID] = field(default_factory=set)
    depth_of: dict[uuid.UUID, int] = field(default_factory=dict)
    parents: dict[uuid.UUID, list[tuple[uuid.UUID, GraphEdge]]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.frontier = {self.root}
        self.depth_of = {self.root: 0}
        self.parents = {self.root: []}

    def trails(self, node: uuid.UUID, limit: int) -> list[list[str]]:
        """Up to ``limit`` shortest trails from the root to ``node``, as
        alternating node and edge ids."""
        found: list[list[str]] = []
        stack: list[tuple[uuid.UUID, list[str]]] = [(node, [str(node)])]
        while stack and len(found) < max(limit, 0):
            here, trail = stack.pop()
            if here == self.root:
                found.append(list(reversed(trail)))
                continue
            for parent, edge in self.parents.get(here, []):
                stack.append((parent, [*trail, edge.id, str(parent)]))
        return found


async def shortest_paths(
    store: GraphStore,
    scope: EdgeScope,
    start: uuid.UUID,
    end: uuid.UUID,
    *,
    max_depth: int = 4,
    filters: GraphFilters | None = None,
    limit: int = MAX_PATHS,
) -> PathResult:
    """Up to ``limit`` shortest paths between two entities, edges read in
    either direction, through what the reader may see."""
    filters = filters or GraphFilters()
    max_depth = max(1, min(max_depth, MAX_PATH_DEPTH))
    walker = _Walker(store, scope, filters)
    await walker.start()
    await walker.load([start, end])
    origin, goal = walker.survivor(start), walker.survivor(end)
    result = Graph()
    if origin is None or goal is None:
        return PathResult([], result, 0, False)
    # Bidirectional breadth-first search, a whole layer at a time from the
    # smaller side. When the two sides first meet, the shortest length is the
    # smallest depth-from-start plus depth-from-end over the meeting nodes.
    sides = (_PathSide(origin), _PathSide(goal))
    meeting: set[uuid.UUID] = {origin} if origin == goal else set()
    limited = False
    while not meeting and sides[0].depth + sides[1].depth < max_depth:
        side = min(sides, key=lambda item: len(item.frontier))
        other = sides[1] if side is sides[0] else sides[0]
        if not side.frontier:
            break
        records = await store.edges_touching(await walker.expand_ids(side.frontier), scope)
        reached: set[uuid.UUID] = set()
        for record, source, target in await walker.resolve_edges(records):
            edge = walker.edge(record, source, target)
            if not walker.keeps(edge):
                continue
            for here, there in ((source, target), (target, source)):
                if here not in side.frontier:
                    continue
                if not filters.keeps_type(walker.records[there].type) and there not in (
                    origin,
                    goal,
                ):
                    continue
                if there not in side.depth_of:
                    side.depth_of[there] = side.depth + 1
                    side.parents[there] = []
                    reached.add(there)
                if side.depth_of[there] == side.depth + 1:
                    side.parents[there].append((here, edge))
        side.depth += 1
        side.frontier = reached
        meeting = reached & other.depth_of.keys()
        if len(sides[0].depth_of) + len(sides[1].depth_of) > PATH_EXPLORE_LIMIT:
            limited = not meeting
            break
    if meeting:
        start_side, end_side = sides
        shortest = min(start_side.depth_of[node] + end_side.depth_of[node] for node in meeting)
        meeting = {
            node
            for node in meeting
            if start_side.depth_of[node] + end_side.depth_of[node] == shortest
        }
    paths: list[list[str]] = []
    for node in sorted(meeting, key=str):
        for head in sides[0].trails(node, limit - len(paths)):
            for tail in sides[1].trails(node, limit - len(paths)):
                if len(paths) >= limit:
                    break
                # head runs start ... node; tail runs end ... node.
                paths.append([*head, *list(reversed(tail))[1:]])
    if goal == origin:
        paths = [[str(origin)]]
    used_edges = {item for path in paths for item in path[1::2]}
    for side in sides:
        for links in side.parents.values():
            for _parent, edge in links:
                if edge.id in used_edges:
                    result.edges.setdefault(edge.id, edge)
    used = {uuid.UUID(item) for path in paths for item in path[0::2]}
    for node_id in used:
        depth = sides[0].depth_of.get(node_id)
        result.nodes[node_id] = _node(
            walker.records[node_id],
            seed=node_id in (origin, goal),
            depth=depth if depth is not None else sides[1].depth_of.get(node_id, 0),
        )
    explored = len(sides[0].depth_of.keys() | sides[1].depth_of.keys())
    return PathResult(paths, result, explored, limited)
