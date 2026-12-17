"""Measure graph queries on a synthetic graph (the Phase 7 gate of ADR-005).

Empties a TEST database's graph and evidence tables, fills them with N
synthetic entities, each joined to a few others
by relationships backed by evidence rows, times the graph builder's queries,
and removes everything it created. The data is synthetic and marked as
simulated; it never reaches a real installation unless pointed at one, which
the script refuses (the database name must contain "test").

    python scripts/dev/graph_benchmark.py postgresql://user:pw@127.0.0.1/omniosint_test
"""

from __future__ import annotations

import asyncio
import statistics
import sys
import time
import uuid

from sqlalchemy import make_url, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from omniosint.cases.access import EVERYTHING
from omniosint.graph_engine.builder import build_graph, shortest_paths
from omniosint.graph_engine.store import EdgeScope, PostgresGraphStore

MARK = "bench-graph"
SIZES = (10_000, 50_000)
DEGREE = 4

FILL = """
WITH n AS (SELECT generate_series(1, :count) AS i)
INSERT INTO entities (id, type, canonical_key, display_name, is_simulated)
SELECT gen_random_uuid(), 'domain', 'n' || i || '.' || :mark || '.example',
       'n' || i || '.' || :mark || '.example', true
FROM n
"""
EDGES = """
WITH nodes AS (
    SELECT id, row_number() OVER (ORDER BY canonical_key) AS i FROM entities
    WHERE canonical_key LIKE '%.' || :mark || '.example'
), pairs AS (
    SELECT a.id AS source, b.id AS target
    FROM nodes a
    CROSS JOIN generate_series(1, :degree) AS k
    JOIN nodes b ON b.i = 1 + abs(hashtext(a.i || ':' || k)::bigint) % :count
    WHERE a.id <> b.id
)
INSERT INTO relationships (id, source_entity_id, target_entity_id, type, origin)
SELECT gen_random_uuid(), source, target, 'resolves_to', 'evidence' FROM pairs
ON CONFLICT DO NOTHING
"""
EVIDENCE = """
WITH made AS (
    INSERT INTO evidence (id, entity_id, source_id, provider_id, observation_kind, collected_at,
                          normalized, content_hash, is_simulated, transformation_history)
    SELECT gen_random_uuid(), r.source_entity_id, 'simulated', 'simulated', 'bench.edge', now(),
           jsonb_build_object('relationship', r.id), md5(r.id::text) || md5(r.id::text),
           true, '[]'::jsonb
    FROM relationships r
    JOIN entities e ON e.id = r.source_entity_id
    WHERE e.canonical_key LIKE '%.' || :mark || '.example'
    RETURNING id, (normalized->>'relationship')::uuid AS relationship_id
)
INSERT INTO relationship_evidence (relationship_id, evidence_id)
SELECT relationship_id, id FROM made
"""
# The test database is rebuilt by every test run, so emptying the graph and
# evidence tables is the quick way out (deleting rows one by one runs every
# foreign-key check on evidence).
CLEAN = (
    "SET LOCAL omniosint.evidence_purge = 'on'",
    "TRUNCATE relationship_evidence, relationship_reviews, relationships, entity_candidates, "
    "evidence_reviews, investigation_evidence, finding_evidence, evidence, entities CASCADE",
)


async def _clean(session: AsyncSession) -> None:
    for statement in CLEAN:
        await session.execute(text(statement))
    await session.commit()


async def _ids(session: AsyncSession) -> list[uuid.UUID]:
    rows = await session.execute(
        text("SELECT id FROM entities WHERE canonical_key LIKE '%.' || :mark || '.example'"),
        {"mark": MARK},
    )
    return [row[0] for row in rows.all()]


async def _time(label: str, runs: int, work) -> None:  # type: ignore[no-untyped-def]
    samples = []
    result = None
    for _ in range(runs):
        started = time.perf_counter()
        result = await work()
        samples.append((time.perf_counter() - started) * 1000)
    print(
        f"    {label}: median {statistics.median(samples):.0f} ms, max {max(samples):.0f} ms"
        f" ({result})"
    )


async def _measure(sessions: async_sessionmaker[AsyncSession], ids: list[uuid.UUID]) -> None:
    async with sessions() as session:
        store = PostgresGraphStore(session)
        scope = EdgeScope(visibility=EVERYTHING)
        seeds = ids[:10]

        async def neighbourhood(depth: int) -> str:
            graph = await build_graph(store, scope, seeds, depth=depth, max_nodes=1000)
            return f"{len(graph.nodes)} nodes, {len(graph.edges)} edges"

        async def path() -> str:
            found = await shortest_paths(store, scope, ids[0], ids[len(ids) // 2], max_depth=6)
            return f"{len(found.paths)} paths, explored {found.explored}"

        await _time("10 seeds, depth 1", 5, lambda: neighbourhood(1))
        await _time("10 seeds, depth 2 (1000-node cap)", 5, lambda: neighbourhood(2))
        await _time("shortest paths, up to 6 hops", 3, path)


async def main(url: str) -> None:
    if "test" not in (make_url(url).database or ""):
        raise SystemExit("Refusing: the database name must contain 'test' (it is emptied).")
    engine = create_async_engine(make_url(url).set(drivername="postgresql+asyncpg"))
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    try:
        for size in SIZES:
            async with sessions() as session:
                await _clean(session)
                started = time.perf_counter()
                # Commit and analyse after each step: without statistics the
                # planner expects empty tables and joins row by row.
                steps = (
                    (FILL, {"count": size, "mark": MARK}),
                    (EDGES, {"count": size, "degree": DEGREE, "mark": MARK}),
                    (EVIDENCE, {"mark": MARK}),
                )
                for statement, params in steps:
                    await session.execute(text(statement), params)
                    await session.commit()
                    await session.execute(
                        text("ANALYZE entities, relationships, evidence, relationship_evidence")
                    )
                    await session.commit()
                counts = (
                    await session.execute(
                        text(
                            "SELECT (SELECT count(*) FROM relationships), "
                            "(SELECT count(*) FROM relationship_evidence)"
                        )
                    )
                ).one()
                print(
                    f"{size} entities, {counts[0]} relationships, {counts[1]} evidence links"
                    f" (filled in {time.perf_counter() - started:.1f} s)"
                )
                ids = await _ids(session)
            await _measure(sessions, ids)
            async with sessions() as session:
                await _clean(session)
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
