"""Time the main API reads and report generation on a large synthetic data set.

Rebuilds a TEST database (its name must contain "test": the schema is
dropped), fills it with synthetic evidence marked as simulated, attaches part
of it to one investigation, adds audit events, and times requests through the
application in this process (no network). Nothing here reaches a provider.

    python scripts/dev/api_benchmark.py postgresql://user:pw@127.0.0.1/omniosint_test \
        [--entities 20000] [--case-evidence 2000] [--audit 100000]

Used for the Phase 14 performance review (docs/ROADMAP.md); the figures are
recorded in docs/DEVELOPER_GUIDE.md.
"""

from __future__ import annotations

import argparse
import asyncio
import statistics
import sys
import tempfile
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import make_url, text
from sqlalchemy.ext.asyncio import create_async_engine

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.conftest import seed_database
from tests.helpers import (
    ADMIN_PASSWORD,
    async_url,
    complete_setup,
    login_bearer,
    make_settings,
)

from omniosint.api.app import create_app
from omniosint.core.paths import AppPaths
from omniosint.database import migrate

ENTITIES = """
INSERT INTO entities (id, type, canonical_key, display_name, is_simulated)
SELECT gen_random_uuid(), 'domain', 'n' || i || '.bench.example', 'n' || i || '.bench.example',
       true
FROM generate_series(1, :count) AS i
"""
# Two observations per entity, spread over the last 90 days.
EVIDENCE = """
INSERT INTO evidence (id, entity_id, source_id, provider_id, observation_kind, collected_at,
                      normalized, content_hash, is_simulated, transformation_history)
SELECT gen_random_uuid(), e.id, 'simulated', 'simulated', 'dns.records',
       now() - (random() * interval '90 days'),
       jsonb_build_object('records', jsonb_build_array(jsonb_build_object(
           'type', 'A', 'value', '192.0.2.' || (k % 250 + 1)))),
       md5(e.id::text || k) || md5(k || e.id::text), true, '[]'::jsonb
FROM entities e CROSS JOIN generate_series(1, 2) AS k
WHERE e.canonical_key LIKE '%.bench.example'
"""
ATTACH = """
INSERT INTO investigation_evidence (investigation_id, evidence_id, reason, added_at)
SELECT CAST(:case AS uuid), id, 'collected', now()
FROM evidence ORDER BY collected_at DESC LIMIT :count
"""
AUDIT = """
INSERT INTO audit_events (id, occurred_at, category, action, outcome, actor_label,
                          target_type, target_id, details)
SELECT gen_random_uuid(), now() - (i * interval '1 minute'), 'collection',
       'collection.requested', 'success', 'bench', 'collection_request', i::text,
       '{}'::jsonb
FROM generate_series(1, :count) AS i
"""


async def timed(label: str, runs: int, work: Callable[[], Awaitable[str]]) -> None:
    samples: list[float] = []
    note = ""
    for _ in range(runs):
        started = time.perf_counter()
        note = await work()
        samples.append((time.perf_counter() - started) * 1000)
    print(
        f"  {label:<46} median {statistics.median(samples):6.0f} ms"
        f"   max {max(samples):6.0f} ms   {note}"
    )


async def fill(url: str, case_id: str, args: argparse.Namespace) -> None:
    engine = create_async_engine(make_url(url).set(drivername="postgresql+asyncpg"))
    try:
        steps: list[tuple[str, dict[str, Any]]] = [
            (ENTITIES, {"count": args.entities}),
            (EVIDENCE, {}),
            (ATTACH, {"case": case_id, "count": args.case_evidence}),
            (AUDIT, {"count": args.audit}),
        ]
        for statement, params in steps:
            async with engine.begin() as connection:
                await connection.execute(text(statement), params)
        async with engine.begin() as connection:
            await connection.execute(text("ANALYZE"))
    finally:
        await engine.dispose()


async def main(args: argparse.Namespace) -> None:
    url = args.database
    if "test" not in (make_url(url).database or ""):
        raise SystemExit("Refusing: the database name must contain 'test' (it is rebuilt).")
    engine = create_async_engine(make_url(url).set(drivername="postgresql+asyncpg"))
    async with engine.begin() as connection:
        await connection.execute(text("DROP SCHEMA public CASCADE"))
        await connection.execute(text("CREATE SCHEMA public"))
    await engine.dispose()
    await asyncio.to_thread(migrate.upgrade, async_url(url))
    await asyncio.to_thread(seed_database, url)

    with tempfile.TemporaryDirectory(prefix="omniosint-bench-") as home:
        paths = AppPaths.resolve(Path(home))
        paths.ensure()
        settings = make_settings(paths, url)
        app = create_app(settings, paths=paths)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 50000))
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:8765", timeout=600
            ) as client:
                await complete_setup(client, paths)
                admin = await login_bearer(client, "admin", ADMIN_PASSWORD)
                headers = admin.headers
                made = await client.post(
                    "/api/v1/investigations", headers=headers, json={"title": "Benchmark"}
                )
                made.raise_for_status()
                case_id = made.json()["investigation"]["id"]

                started = time.perf_counter()
                await fill(url, case_id, args)
                print(
                    f"{args.entities} entities, {args.entities * 2} evidence records "
                    f"({args.case_evidence} in the investigation), {args.audit} audit events; "
                    f"filled in {time.perf_counter() - started:.1f} s\n"
                )

                def get(path: str, **params: Any) -> Callable[[], Awaitable[str]]:
                    async def work() -> str:
                        response = await client.get(path, headers=headers, params=params)
                        response.raise_for_status()
                        return f"{len(response.content) // 1024} KiB"

                    return work

                def report(kind: str, fmt: str) -> Callable[[], Awaitable[str]]:
                    async def work() -> str:
                        response = await client.post(
                            "/api/v1/reports",
                            headers=headers,
                            json={"investigation": case_id, "report_type": kind, "format": fmt},
                        )
                        response.raise_for_status()
                        return f"{response.json()['size'] // 1024} KiB"

                    return work

                await timed("dashboard", 5, get("/api/v1/dashboard"))
                await timed("evidence list (50)", 5, get("/api/v1/evidence", limit=50))
                await timed("entities list (50)", 5, get("/api/v1/entities", limit=50))
                await timed("investigation", 5, get(f"/api/v1/investigations/{case_id}"))
                await timed(
                    "investigation evidence (50)",
                    5,
                    get(f"/api/v1/investigations/{case_id}/evidence", limit=50),
                )
                await timed(
                    "investigation timeline",
                    3,
                    get(f"/api/v1/investigations/{case_id}/timeline"),
                )
                await timed("audit log (100)", 5, get("/api/v1/admin/audit-events", limit=100))
                await timed(
                    "audit export (50,000 rows max)", 1, get("/api/v1/admin/audit-events/export")
                )
                await timed("analytics overview (30 days)", 3, get("/api/v1/analytics/overview"))
                await timed(
                    "investigation export (JSON)",
                    1,
                    get(f"/api/v1/investigations/{case_id}/export"),
                )
                for kind, fmt in (
                    ("summary", "html"),
                    ("summary", "pdf"),
                    ("evidence", "pdf"),
                    ("evidence", "csv"),
                    ("summary", "stix"),
                ):
                    await timed(f"report: {kind} as {fmt}", 1, report(kind, fmt))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("database")
    parser.add_argument("--entities", type=int, default=20_000)
    parser.add_argument("--case-evidence", type=int, default=2_000)
    parser.add_argument("--audit", type=int, default=100_000)
    asyncio.run(main(parser.parse_args()))
