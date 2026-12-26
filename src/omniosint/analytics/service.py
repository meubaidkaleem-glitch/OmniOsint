"""Analytics: counts, rates and graph measures over recorded data.

Nothing here is estimated or sampled: every figure is a count or a measure
over rows the reader may see (``Visibility``), over a stated period. Graph
measures describe the structure of a case's graph as drawn (its candidate and
confirmed relationships); a central entity is well connected in the
collected data, which says nothing about its importance in the world.
"""

from __future__ import annotations

import statistics
import uuid
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Any

from sqlalchemy import Date, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.cases.access import Visibility
from omniosint.database.models import (
    Alert,
    CollectionJob,
    Entity,
    Evidence,
    Investigation,
    WorkflowRun,
)
from omniosint.graph_engine.builder import Graph

MAX_DAYS = 365
TOP = 15
MAX_BETWEENNESS_NODES = 1500


@dataclass(frozen=True, slots=True)
class DayRow:
    day: date
    lookups_completed: int = 0
    lookups_failed: int = 0
    evidence: int = 0
    alerts: int = 0
    workflow_runs: int = 0


@dataclass(frozen=True, slots=True)
class ProviderRow:
    provider_id: str
    lookups: int
    completed: int
    failed: int
    other: int
    failure_rate: float | None
    median_seconds: float | None
    evidence: int


@dataclass(slots=True)
class Overview:
    since: datetime
    until: datetime
    days: list[DayRow]
    providers: list[ProviderRow]
    observation_kinds: list[tuple[str, int]]
    entity_types: list[tuple[str, int]]
    case_statuses: list[tuple[str, int]]
    alert_severities: list[tuple[str, int]]
    workflow_statuses: list[tuple[str, int]]
    simulated_evidence: int
    notes: list[str] = field(default_factory=list)


def _cases(column: Any, visibility: Visibility) -> Any:
    if visibility.all_cases:
        return None
    if not visibility.case_ids:
        return column.is_(None) & column.is_not(None)
    return column.in_(visibility.case_ids)


def _where(query: Any, condition: Any) -> Any:
    return query if condition is None else query.where(condition)


async def overview(
    session: AsyncSession, visibility: Visibility, *, days: int, now: datetime
) -> Overview:
    days = max(1, min(days, MAX_DAYS))
    until = now
    since = now - timedelta(days=days)
    first_day = since.date()
    by_day: dict[date, dict[str, int]] = defaultdict(lambda: defaultdict(int))

    job_day = cast(CollectionJob.created_at, Date)
    jobs = await session.execute(
        select(job_day, CollectionJob.status, func.count())
        .where(CollectionJob.created_at >= since, visibility.jobs())
        .group_by(job_day, CollectionJob.status)
    )
    for day, status, count in jobs.all():
        if status == "succeeded":
            by_day[day]["lookups_completed"] += count
        elif status == "failed":
            by_day[day]["lookups_failed"] += count

    evidence_day = cast(Evidence.collected_at, Date)
    evidence = await session.execute(
        select(evidence_day, func.count())
        .where(Evidence.collected_at >= since, visibility.evidence())
        .group_by(evidence_day)
    )
    for day, count in evidence.all():
        by_day[day]["evidence"] += count

    alert_day = cast(Alert.created_at, Date)
    alerts = await session.execute(
        _where(
            select(alert_day, func.count()).where(Alert.created_at >= since).group_by(alert_day),
            _cases(Alert.investigation_id, visibility),
        )
    )
    for day, count in alerts.all():
        by_day[day]["alerts"] += count

    run_day = cast(WorkflowRun.created_at, Date)
    runs = await session.execute(
        _where(
            select(run_day, func.count()).where(WorkflowRun.created_at >= since).group_by(run_day),
            _cases(WorkflowRun.investigation_id, visibility),
        )
    )
    for day, count in runs.all():
        by_day[day]["workflow_runs"] += count

    rows: list[DayRow] = []
    current = first_day
    while current <= until.date():
        values = by_day.get(current, {})
        rows.append(DayRow(day=current, **values))
        current += timedelta(days=1)

    # Providers: lookups by status, how long completed ones took, evidence.
    provider_counts: dict[str, Counter[str]] = defaultdict(Counter)
    durations: dict[str, list[float]] = defaultdict(list)
    job_rows = await session.execute(
        select(
            CollectionJob.provider_id,
            CollectionJob.status,
            CollectionJob.started_at,
            CollectionJob.finished_at,
        ).where(CollectionJob.created_at >= since, visibility.jobs())
    )
    for provider_id, status, started, finished in job_rows.all():
        provider_counts[provider_id][status] += 1
        if status == "succeeded" and started is not None and finished is not None:
            durations[provider_id].append(max(0.0, (finished - started).total_seconds()))
    evidence_by_provider = dict(
        (
            await session.execute(
                select(Evidence.provider_id, func.count())
                .where(
                    Evidence.collected_at >= since,
                    Evidence.provider_id.is_not(None),
                    visibility.evidence(),
                )
                .group_by(Evidence.provider_id)
            )
        ).all()
    )
    providers: list[ProviderRow] = []
    for provider_id, counts in provider_counts.items():
        total = sum(counts.values())
        completed, failed = counts["succeeded"], counts["failed"]
        settled = completed + failed
        providers.append(
            ProviderRow(
                provider_id=provider_id,
                lookups=total,
                completed=completed,
                failed=failed,
                other=total - settled,
                failure_rate=round(failed / settled, 4) if settled else None,
                median_seconds=(
                    round(statistics.median(durations[provider_id]), 3)
                    if durations[provider_id]
                    else None
                ),
                evidence=int(evidence_by_provider.get(provider_id, 0)),
            )
        )
    providers.sort(key=lambda row: (-row.lookups, row.provider_id))

    kinds = (
        await session.execute(
            select(Evidence.observation_kind, func.count())
            .where(Evidence.collected_at >= since, visibility.evidence())
            .group_by(Evidence.observation_kind)
            .order_by(func.count().desc(), Evidence.observation_kind)
            .limit(TOP)
        )
    ).all()
    entity_types = (
        await session.execute(
            select(Entity.type, func.count(func.distinct(Entity.id)))
            .join(Evidence, Evidence.entity_id == Entity.id)
            .where(Evidence.collected_at >= since, visibility.evidence())
            .group_by(Entity.type)
            .order_by(func.count(func.distinct(Entity.id)).desc(), Entity.type)
            .limit(TOP)
        )
    ).all()
    simulated = int(
        (
            await session.execute(
                select(func.count())
                .select_from(Evidence)
                .where(
                    Evidence.collected_at >= since,
                    Evidence.is_simulated.is_(True),
                    visibility.evidence(),
                )
            )
        ).scalar_one()
    )
    case_statuses = (
        await session.execute(
            _where(
                select(Investigation.status, func.count())
                .where(Investigation.deleted_at.is_(None))
                .group_by(Investigation.status)
                .order_by(Investigation.status),
                _cases(Investigation.id, visibility),
            )
        )
    ).all()
    severities = (
        await session.execute(
            _where(
                select(Alert.severity, func.count())
                .where(Alert.created_at >= since)
                .group_by(Alert.severity),
                _cases(Alert.investigation_id, visibility),
            )
        )
    ).all()
    run_statuses = (
        await session.execute(
            _where(
                select(WorkflowRun.status, func.count())
                .where(WorkflowRun.created_at >= since)
                .group_by(WorkflowRun.status),
                _cases(WorkflowRun.investigation_id, visibility),
            )
        )
    ).all()
    notes: list[str] = []
    if simulated:
        notes.append(
            f"{simulated} evidence records in this period are simulated test data; they are "
            "counted in the figures."
        )
    return Overview(
        since=since,
        until=until,
        days=rows,
        providers=providers,
        observation_kinds=[(str(kind), int(count)) for kind, count in kinds],
        entity_types=[(str(kind), int(count)) for kind, count in entity_types],
        case_statuses=[(str(status), int(count)) for status, count in case_statuses],
        alert_severities=[(str(value), int(count)) for value, count in severities],
        workflow_statuses=[(str(value), int(count)) for value, count in run_statuses],
        simulated_evidence=simulated,
        notes=notes,
    )


# ------------------------------------------------------------------ shared entities
@dataclass(frozen=True, slots=True)
class SharedEntity:
    entity_id: uuid.UUID
    type: str
    label: str
    cases: list[tuple[uuid.UUID, str]]


async def shared_entities(
    session: AsyncSession, visibility: Visibility, *, limit: int = 50
) -> list[SharedEntity]:
    """Entities observed in two or more investigations the reader may see:
    shared infrastructure or identifiers worth a look across cases."""
    limit = max(1, min(limit, 200))
    case_count = func.count(func.distinct(Evidence.investigation_id))
    query = (
        select(Evidence.entity_id, case_count)
        .join(Investigation, Investigation.id == Evidence.investigation_id)
        .where(Evidence.investigation_id.is_not(None), Investigation.deleted_at.is_(None))
        .group_by(Evidence.entity_id)
        .having(case_count >= 2)
        .order_by(case_count.desc(), Evidence.entity_id)
        .limit(limit)
    )
    condition = _cases(Evidence.investigation_id, visibility)
    if condition is not None:
        query = query.where(condition)
    rows = (await session.execute(query)).all()
    if not rows:
        return []
    ids = [row[0] for row in rows]
    entities = {
        item.id: item
        for item in (await session.execute(select(Entity).where(Entity.id.in_(ids)))).scalars()
    }
    pairs_query = (
        select(Evidence.entity_id, Investigation.id, Investigation.title)
        .join(Investigation, Investigation.id == Evidence.investigation_id)
        .where(Evidence.entity_id.in_(ids), Investigation.deleted_at.is_(None))
        .distinct()
    )
    if condition is not None:
        pairs_query = pairs_query.where(condition)
    by_entity: dict[uuid.UUID, list[tuple[uuid.UUID, str]]] = defaultdict(list)
    for entity_id, case_id, title in (await session.execute(pairs_query)).all():
        by_entity[entity_id].append((case_id, title))
    return [
        SharedEntity(
            entity_id=entity_id,
            type=entities[entity_id].type,
            label=entities[entity_id].display_name,
            cases=sorted(by_entity[entity_id], key=lambda item: item[1].lower()),
        )
        for entity_id in ids
        if entity_id in entities
    ]


# ------------------------------------------------------------------ graph measures
@dataclass(frozen=True, slots=True)
class NodeMeasure:
    entity_id: uuid.UUID
    type: str
    label: str
    degree: int
    degree_centrality: float
    betweenness: float | None


@dataclass(slots=True)
class GraphMeasures:
    nodes: int
    edges: int
    components: int
    largest_component: int
    density: float
    isolated: int
    top_degree: list[NodeMeasure]
    top_betweenness: list[NodeMeasure]
    edge_status: list[tuple[str, int]]
    relation_types: list[tuple[str, int]]
    notes: list[str] = field(default_factory=list)


def _adjacency(graph: Graph) -> dict[uuid.UUID, set[uuid.UUID]]:
    adjacency: dict[uuid.UUID, set[uuid.UUID]] = {node: set() for node in graph.nodes}
    for edge in graph.edges.values():
        if edge.source == edge.target:
            continue
        adjacency.setdefault(edge.source, set()).add(edge.target)
        adjacency.setdefault(edge.target, set()).add(edge.source)
    return adjacency


def betweenness(adjacency: dict[uuid.UUID, set[uuid.UUID]]) -> dict[uuid.UUID, float]:
    """Brandes' algorithm for unweighted, undirected graphs, normalised to
    0..1 by the number of node pairs that do not include the node."""
    nodes = list(adjacency)
    score: dict[uuid.UUID, float] = dict.fromkeys(nodes, 0.0)
    for source in nodes:
        stack: list[uuid.UUID] = []
        predecessors: dict[uuid.UUID, list[uuid.UUID]] = {node: [] for node in nodes}
        sigma: dict[uuid.UUID, float] = dict.fromkeys(nodes, 0.0)
        sigma[source] = 1.0
        distance: dict[uuid.UUID, int] = {source: 0}
        queue: deque[uuid.UUID] = deque([source])
        while queue:
            current = queue.popleft()
            stack.append(current)
            for neighbour in adjacency[current]:
                if neighbour not in distance:
                    distance[neighbour] = distance[current] + 1
                    queue.append(neighbour)
                if distance[neighbour] == distance[current] + 1:
                    sigma[neighbour] += sigma[current]
                    predecessors[neighbour].append(current)
        delta: dict[uuid.UUID, float] = dict.fromkeys(nodes, 0.0)
        while stack:
            node = stack.pop()
            for previous in predecessors[node]:
                delta[previous] += sigma[previous] / sigma[node] * (1.0 + delta[node])
            if node != source:
                score[node] += delta[node]
    count = len(nodes)
    # Each pair was counted from both ends in an undirected graph.
    scale = 1.0 / ((count - 1) * (count - 2)) if count > 2 else 0.0
    return {node: value * scale for node, value in score.items()}


def measure(graph: Graph, *, top: int = 10) -> GraphMeasures:
    adjacency = _adjacency(graph)
    count = len(adjacency)
    edge_pairs = {
        tuple(sorted((edge.source, edge.target), key=str))
        for edge in graph.edges.values()
        if edge.source != edge.target
    }
    # Connected components.
    seen: set[uuid.UUID] = set()
    sizes: list[int] = []
    for start in adjacency:
        if start in seen:
            continue
        size = 0
        queue: deque[uuid.UUID] = deque([start])
        seen.add(start)
        while queue:
            current = queue.popleft()
            size += 1
            for neighbour in adjacency[current]:
                if neighbour not in seen:
                    seen.add(neighbour)
                    queue.append(neighbour)
        sizes.append(size)
    notes: list[str] = []
    between: dict[uuid.UUID, float] | None = None
    if count <= MAX_BETWEENNESS_NODES:
        between = betweenness(adjacency)
    else:
        notes.append(
            f"Betweenness is not computed for graphs over {MAX_BETWEENNESS_NODES} entities."
        )
    if graph.truncated:
        notes.append("The graph was cut at its entity limit; measures cover the part drawn.")

    def node_measure(node_id: uuid.UUID) -> NodeMeasure:
        node = graph.nodes.get(node_id)
        degree = len(adjacency[node_id])
        return NodeMeasure(
            entity_id=node_id,
            type=node.type if node else "unknown",
            label=node.label if node else str(node_id),
            degree=degree,
            degree_centrality=round(degree / (count - 1), 4) if count > 1 else 0.0,
            betweenness=round(between[node_id], 4) if between is not None else None,
        )

    by_degree = sorted(adjacency, key=lambda node: (-len(adjacency[node]), str(node)))
    top_degree = [node_measure(node) for node in by_degree[:top] if adjacency[node]]
    top_between: list[NodeMeasure] = []
    if between is not None:
        ranked = sorted(between, key=lambda node: (-between[node], str(node)))
        top_between = [node_measure(node) for node in ranked[:top] if between[node] > 0]
    statuses = Counter(edge.status for edge in graph.edges.values())
    relations = Counter(edge.type for edge in graph.edges.values())
    possible = count * (count - 1) / 2
    return GraphMeasures(
        nodes=count,
        edges=len(edge_pairs),
        components=len(sizes),
        largest_component=max(sizes) if sizes else 0,
        density=round(len(edge_pairs) / possible, 4) if possible else 0.0,
        isolated=sum(1 for node in adjacency if not adjacency[node]),
        top_degree=top_degree,
        top_betweenness=top_between,
        edge_status=sorted(statuses.items(), key=lambda item: (-item[1], item[0])),
        relation_types=sorted(relations.items(), key=lambda item: (-item[1], item[0]))[:TOP],
        notes=notes,
    )
