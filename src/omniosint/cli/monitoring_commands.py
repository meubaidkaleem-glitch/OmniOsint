"""``omniosint monitoring`` and ``omniosint history`` (Phase 11).

Reading commands for watches, alerts and entity history, and ``run-due`` for
one scheduler pass without the worker. Watches are created in the interface
or the API, where they belong to a user whose permissions they run with.
"""

from __future__ import annotations

from typing import Annotated, Any

import typer

from omniosint.cases.access import Caller, visibility_for
from omniosint.cli.collection_commands import JsonOption, _uuid, _with_intel
from omniosint.cli.common import (
    console,
    emit_json,
    escape,
    load_runtime,
    open_database,
    run_async,
    use_json,
)
from omniosint.collection.runtime import IntelRuntime
from omniosint.database.engine import Database
from omniosint.database.models import Alert, Watch

app = typer.Typer(
    help="Monitoring: watches that collect again on a schedule, and change alerts.",
    no_args_is_help=True,
)


def register(root: typer.Typer) -> None:
    root.add_typer(app, name="monitoring")
    root.command("history")(history_command)


def _watch_json(row: Watch) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "investigation_id": str(row.investigation_id),
        "name": row.name,
        "kind": row.kind,
        "indicator_type": row.indicator_type,
        "indicator_value": row.indicator_value,
        "interval_minutes": row.interval_minutes,
        "enabled": row.enabled,
        "paused_reason": row.paused_reason,
        "next_run_at": row.next_run_at.isoformat() if row.next_run_at else None,
        "last_run_at": row.last_run_at.isoformat() if row.last_run_at else None,
        "runs": row.runs,
    }


def _alert_json(row: Alert) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "watch_id": str(row.watch_id),
        "investigation_id": str(row.investigation_id),
        "severity": row.severity,
        "status": row.status,
        "title": row.title,
        "explanation": row.explanation,
        "provider": row.provider,
        "kind": row.kind,
        "simulated": row.is_simulated,
        "created_at": row.created_at.isoformat(),
    }


@app.command("watches")
def watches_command(
    case: Annotated[
        str | None, typer.Option("--case", help="Only this investigation (id).")
    ] = None,
    json_output: JsonOption = False,
) -> None:
    """Every watch, newest first."""
    from omniosint.monitoring import service

    use_json(json_output)
    runtime = load_runtime()
    case_id = _uuid(case, "investigation") if case else None

    async def work() -> list[Watch]:
        async with open_database(runtime) as database, database.session() as session:
            caller = Caller.local_operator()
            page = await service.list_watches(
                session, await visibility_for(session, caller), investigation_id=case_id, limit=200
            )
            return list(page.items)

    rows = run_async(work())
    if json_output:
        emit_json([_watch_json(row) for row in rows])
        return
    if not rows:
        console.print("No watches.")
    for row in rows:
        state = "paused" if not row.enabled else f"every {row.interval_minutes} min"
        console.print(f"{row.id}  {row.kind:<10} {state:<16} {escape(row.name)}")
        console.print(f"    {escape(row.indicator_value)}  runs: {row.runs}")
        if row.paused_reason:
            console.print(f"    paused: {escape(row.paused_reason)}")


@app.command("alerts")
def alerts_command(
    case: Annotated[
        str | None, typer.Option("--case", help="Only this investigation (id).")
    ] = None,
    status: Annotated[
        list[str] | None,
        typer.Option("--status", help="open, acknowledged or suppressed; repeatable."),
    ] = None,
    json_output: JsonOption = False,
) -> None:
    """Alerts, newest first (open ones unless --status says otherwise)."""
    from omniosint.monitoring import service

    use_json(json_output)
    runtime = load_runtime()
    case_id = _uuid(case, "investigation") if case else None
    wanted = tuple(status or ["open"])

    async def work() -> list[Alert]:
        async with open_database(runtime) as database, database.session() as session:
            caller = Caller.local_operator()
            page = await service.list_alerts(
                session,
                await visibility_for(session, caller),
                service.AlertFilter(investigation_id=case_id, status=wanted),
                limit=200,
            )
            return list(page.items)

    rows = run_async(work())
    if json_output:
        emit_json([_alert_json(row) for row in rows])
        return
    if not rows:
        console.print(f"No {'/'.join(wanted)} alerts.")
    for row in rows:
        flag = " [simulated]" if row.is_simulated else ""
        console.print(f"{row.id}  {row.severity:<6} {row.status:<12} {escape(row.title)}{flag}")


@app.command("run-due")
def run_due_command(json_output: JsonOption = False) -> None:
    """One scheduler pass: compare finished runs, start the watches that are due.

    The worker does this continuously when monitoring is enabled; a run started
    here collects only once a worker picks up its jobs.
    """
    from omniosint.monitoring.scheduler import Monitor

    use_json(json_output)
    runtime = load_runtime()

    async def work(database: Database, intel: IntelRuntime) -> dict[str, Any]:
        result = await Monitor(database, intel, intel.settings).run_pass()
        return {
            "started": result.started,
            "skipped": result.skipped,
            "paused": result.paused,
            "evaluated": result.evaluated,
            "alerts": result.alerts,
            "deferred": result.deferred,
        }

    data = run_async(_with_intel(runtime, work))
    if json_output:
        emit_json(data)
        return
    console.print(
        f"Started {data['started']}, compared {data['evaluated']} (alerts: {data['alerts']}), "
        f"skipped {data['skipped']}, paused {data['paused']}, deferred {data['deferred']}."
    )


def history_command(
    entity_id: Annotated[str, typer.Argument(metavar="ENTITY_ID", help="The entity's id.")],
    json_output: JsonOption = False,
) -> None:
    """Every observation of an entity, by source, and where it changed (Phase 11)."""
    from omniosint.history import service

    use_json(json_output)
    runtime = load_runtime()
    identifier = _uuid(entity_id, "entity")

    async def work() -> dict[str, Any]:
        async with open_database(runtime) as database, database.session() as session:
            found = await service.timeline(session, identifier)
            return {
                "entity": {
                    "id": str(found.entity.id),
                    "type": found.entity.type,
                    "display_name": found.entity.display_name,
                },
                "first_seen": found.first_seen.isoformat() if found.first_seen else None,
                "last_seen": found.last_seen.isoformat() if found.last_seen else None,
                "truncated": found.truncated,
                "series": [
                    {
                        "provider": series.provider,
                        "kind": series.kind,
                        "changes": series.changes,
                        "points": [
                            {
                                "evidence_id": str(point.evidence_id),
                                "collected_at": point.collected_at.isoformat(),
                                "changed": point.changed,
                                "simulated": point.is_simulated,
                            }
                            for point in series.points
                        ],
                    }
                    for series in found.series
                ],
            }

    data = run_async(work())
    if json_output:
        emit_json(data)
        return
    console.print(f"{escape(data['entity']['display_name'])} ({data['entity']['type']})")
    if not data["series"]:
        console.print("No observations.")
    for series in data["series"]:
        console.print(
            f"  {series['provider']} · {series['kind']}: {len(series['points'])} observation(s), "
            f"{series['changes']} change(s)"
        )
        for point in series["points"][-5:]:
            mark = "changed" if point["changed"] else "same"
            console.print(f"    {point['collected_at']}  {mark:<7} {point['evidence_id']}")
    console.print("A change happened at some time between two collections, not at a known moment.")
