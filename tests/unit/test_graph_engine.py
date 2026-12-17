"""The graph engine's pure parts, run against an in-memory ``GraphStore``."""

from __future__ import annotations

import csv
import io
import itertools
import uuid
from collections.abc import Collection
from datetime import UTC, datetime
from xml.etree import ElementTree as ET

import pytest

from omniosint.cases.access import EVERYTHING
from omniosint.graph_engine.builder import (
    GraphFilters,
    build_graph,
    combine,
    shortest_paths,
)
from omniosint.graph_engine.export import export
from omniosint.graph_engine.relations import RELATION_TYPES, is_inferred, relation
from omniosint.graph_engine.status import derive_status, independent_groups
from omniosint.graph_engine.store import EdgeRecord, EdgeScope, NodeRecord

NOW = datetime(2026, 1, 1, tzinfo=UTC)
SCOPE = EdgeScope(visibility=EVERYTHING)


class MemoryStore:
    """A ``GraphStore`` over dictionaries."""

    def __init__(self) -> None:
        self.nodes_by_id: dict[uuid.UUID, NodeRecord] = {}
        self.edges: list[EdgeRecord] = []
        self.lineage: dict[str, list[str]] = {}

    def node(self, kind: str, value: str, *, merged_into: uuid.UUID | None = None) -> uuid.UUID:
        node_id = uuid.uuid4()
        self.nodes_by_id[node_id] = NodeRecord(
            id=node_id,
            type=kind,
            key=value,
            label=value,
            is_simulated=False,
            merged_into=merged_into,
            first_seen=NOW,
            last_seen=NOW,
        )
        return node_id

    def edge(
        self,
        source: uuid.UUID,
        target: uuid.UUID,
        kind: str = "resolves_to",
        *,
        sources: tuple[str, ...] = ("dns",),
        origin: str = "evidence",
        decision: str | None = None,
        disputed: int = 0,
    ) -> EdgeRecord:
        record = EdgeRecord(
            id=uuid.uuid4(),
            source=source,
            target=target,
            type=kind,
            origin=origin,
            inferred=is_inferred(kind),
            decision=decision,
            investigation_id=None,
            note=None,
            created_at=NOW,
            evidence_count=len(sources),
            sources=list(sources),
            first_seen=NOW if sources else None,
            last_seen=NOW if sources else None,
            simulated_only=False,
            verified=0,
            disputed=disputed,
            evidence_ids=[uuid.uuid4() for _ in sources],
        )
        self.edges.append(record)
        return record

    async def edges_touching(
        self, entity_ids: Collection[uuid.UUID], scope: EdgeScope
    ) -> list[EdgeRecord]:
        wanted = set(entity_ids)
        return [edge for edge in self.edges if edge.source in wanted or edge.target in wanted]

    async def edges_by_id(
        self, relationship_ids: Collection[uuid.UUID], scope: EdgeScope
    ) -> list[EdgeRecord]:
        wanted = set(relationship_ids)
        return [edge for edge in self.edges if edge.id in wanted]

    async def nodes(self, entity_ids: Collection[uuid.UUID]) -> list[NodeRecord]:
        return [self.nodes_by_id[item] for item in entity_ids if item in self.nodes_by_id]

    async def merged_into(self, survivor_ids: Collection[uuid.UUID]) -> list[NodeRecord]:
        wanted = set(survivor_ids)
        return [node for node in self.nodes_by_id.values() if node.merged_into in wanted]

    async def find(self, keys: Collection[tuple[str, str]]) -> list[NodeRecord]:
        wanted = set(keys)
        return [node for node in self.nodes_by_id.values() if (node.type, node.key) in wanted]

    async def visible_entities(
        self, entity_ids: Collection[uuid.UUID], scope: EdgeScope
    ) -> set[uuid.UUID]:
        return set(entity_ids) & set(self.nodes_by_id)

    async def upstream(self) -> dict[str, list[str]]:
        return self.lineage


# --------------------------------------------------------------------------- status
def test_sources_sharing_an_upstream_count_once() -> None:
    lineage = {"mirror": ["origin"], "origin": []}
    assert len(independent_groups(["origin", "mirror", "other"], lineage)) == 2
    assert len(independent_groups(["a", "b"], {"a": ["x"], "b": ["x"]})) == 1


@pytest.mark.parametrize(
    ("kwargs", "status"),
    [
        ({"real_sources": ["dns"]}, "observed"),
        ({"real_sources": ["dns", "rdap"]}, "supported"),
        ({"real_sources": ["dns", "rdap"], "upstream": {"rdap": ["dns"]}}, "observed"),
        ({"real_sources": ["dns"], "inferred": True}, "candidate"),
        ({"real_sources": ["dns", "rdap"], "disputed": 1}, "needs_review"),
        ({"evidence_count": 0, "real_sources": []}, "candidate"),
        ({"real_sources": ["dns", "rdap"], "decision": "rejected"}, "rejected"),
        ({"real_sources": [], "simulated_only": True}, "observed"),
    ],
)
def test_status_is_derived_from_the_evidence(kwargs: dict[str, object], status: str) -> None:
    arguments: dict[str, object] = {
        "decision": None,
        "evidence_count": 1,
        "real_sources": [],
        "upstream": {},
        "inferred": False,
        "disputed": 0,
        "simulated_only": False,
    }
    arguments.update(kwargs)
    assert derive_status(**arguments).status == status  # type: ignore[arg-type]


def test_inferred_relations_never_read_as_observations() -> None:
    for kind in ("reported_vulnerability", "candidate_account", "number_range_holder"):
        assert relation(kind).inferred
    assert not relation("resolves_to").inferred
    assert all(item.label and item.inverse for item in RELATION_TYPES.values())


# --------------------------------------------------------------------------- builder
async def test_mixed_entity_types_share_one_graph_with_provenance() -> None:
    store = MemoryStore()
    email = store.node("email", "a@example.com")
    domain = store.node("domain", "example.com")
    address = store.node("ip", "192.0.2.1")
    org = store.node("organization", "Example Org")
    phone = store.node("phone", "+447400123456")
    carrier = store.node("organization", "Carrier")
    store.edge(domain, address, sources=("dns", "passive"))
    store.edge(domain, org, "registrant", sources=("rdap",))
    store.edge(phone, carrier, "number_range_holder", sources=("phone",))

    graph = await build_graph(store, SCOPE, [email, domain, phone], depth=1)
    document = graph.as_dict(None)
    types = {node["type"] for node in document["nodes"]}
    assert {"email", "domain", "ip", "organization", "phone"} <= types
    by_type = {edge["type"]: edge for edge in document["edges"]}
    assert by_type["resolves_to"]["status"] == "supported"
    assert by_type["registrant"]["status"] == "observed"
    assert by_type["number_range_holder"]["status"] == "candidate"
    assert by_type["number_range_holder"]["confirmed"] is False
    # The email address joins its domain by a derived edge, marked as such.
    assert by_type["address_at"]["status"] == "derived"
    assert by_type["address_at"]["basis"] == "identifier"
    for edge in document["edges"]:
        if edge["basis"] == "evidence":
            assert edge["evidence_ids"] and edge["sources"]


async def test_rejected_edges_are_hidden_unless_asked_for() -> None:
    store = MemoryStore()
    a, b = store.node("domain", "a.example"), store.node("ip", "192.0.2.9")
    store.edge(a, b, decision="rejected")
    hidden = await build_graph(store, SCOPE, [a], depth=1)
    assert not hidden.edges and b not in hidden.nodes
    shown = await build_graph(
        store, SCOPE, [a], depth=1, filters=GraphFilters(include_rejected=True)
    )
    assert [edge.status for edge in shown.edges.values()] == ["rejected"]


async def test_merged_entities_are_drawn_as_their_survivor() -> None:
    store = MemoryStore()
    survivor = store.node("domain", "example.com")
    alias = store.node("domain", "www.example.com", merged_into=survivor)
    address = store.node("ip", "192.0.2.5")
    store.edge(alias, address)
    graph = await build_graph(
        store, SCOPE, [alias], depth=1, filters=GraphFilters(include_derived=False)
    )
    assert set(graph.nodes) == {survivor, address}
    assert graph.nodes[survivor].aliases[0]["id"] == str(alias)


async def test_the_node_cap_truncates() -> None:
    store = MemoryStore()
    hub = store.node("domain", "hub.example")
    for index in range(20):
        store.edge(hub, store.node("ip", f"192.0.2.{index}"))
    graph = await build_graph(store, SCOPE, [hub], depth=1, max_nodes=5)
    assert len(graph.nodes) == 5 and graph.truncated


def test_combining_rows_keeps_every_source_and_the_strongest_decision() -> None:
    store = MemoryStore()
    a, b = store.node("domain", "a.example"), store.node("ip", "192.0.2.1")
    reported = store.edge(a, b, sources=("dns",))
    asserted = store.edge(a, b, sources=(), origin="analyst")
    merged = combine([reported, asserted])
    assert merged.evidence_count == 1 and merged.sources == ["dns"]


# --------------------------------------------------------------------------- paths
async def test_every_shortest_path_is_found_from_both_ends() -> None:
    store = MemoryStore()
    start, end = store.node("email", "a@example.com"), store.node("organization", "Org")
    left, right = store.node("domain", "left.example"), store.node("domain", "right.example")
    far = [store.node("ip", f"198.51.100.{index}") for index in range(3)]
    store.edge(start, left, "mentions")
    store.edge(start, right, "mentions")
    store.edge(left, end, "registrant")
    store.edge(end, right, "registrant")  # read in either direction
    previous = start
    for node in far:  # a longer way round, which is not a shortest path
        store.edge(previous, node)
        previous = node
    store.edge(previous, end)

    found = await shortest_paths(store, SCOPE, start, end, max_depth=6)
    assert len(found.paths) == 2 and not found.limited
    for path in found.paths:
        assert path[0] == str(start) and path[-1] == str(end) and len(path) == 5
    assert {path[2] for path in found.paths} == {str(left), str(right)}
    assert set(found.graph.nodes) == {start, end, left, right}
    assert len(found.graph.edges) == 4


async def test_paths_respect_the_depth_limit() -> None:
    store = MemoryStore()
    chain = [store.node("domain", f"n{index}.example") for index in range(6)]
    for here, there in itertools.pairwise(chain):
        store.edge(here, there, "subdomain_of")
    assert not (await shortest_paths(store, SCOPE, chain[0], chain[-1], max_depth=4)).paths
    found = await shortest_paths(store, SCOPE, chain[0], chain[-1], max_depth=5)
    assert len(found.paths) == 1 and len(found.paths[0]) == 11
    same = await shortest_paths(store, SCOPE, chain[2], chain[2])
    assert same.paths == [[str(chain[2])]]


# --------------------------------------------------------------------------- exports
async def test_exports_keep_status_and_neutralise_formulas() -> None:
    store = MemoryStore()
    a = store.node("domain", '=HYPERLINK("http://x")')
    b = store.node("ip", "192.0.2.1")
    store.edge(a, b, "resolves_to", sources=("dns",))
    graph = await build_graph(store, SCOPE, [a], depth=1)

    nodes, _ = export(graph, "nodes.csv")
    labels = [row["label"] for row in csv.DictReader(io.StringIO(nodes))]
    assert all(not label.startswith("=") for label in labels)
    edges, media = export(graph, "edges.csv")
    assert media == "text/csv"
    assert next(csv.DictReader(io.StringIO(edges)))["status"] == "observed"

    text, _ = export(graph, "graphml")
    root = ET.fromstring(text)  # noqa: S314 - our own export
    assert root.tag.endswith("graphml")
    assert "observed" in text
    with pytest.raises(ValueError, match="png"):
        export(graph, "png")
