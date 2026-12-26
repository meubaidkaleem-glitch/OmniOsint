"""``omniosint workflow`` and ``omniosint analytics`` (Phase 12).

Workflows are saved from a JSON file (``{"name", "description",
"definition"}``) and run in a case on behalf of a named user, whose
permissions every stage uses. ``workflow run-pending`` advances runs once
without the worker.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import typer
from sqlalchemy import select

from omniosint.audit.service import Actor
from omniosint.cases.access import Caller, visibility_for
from omniosint.cli.collection_commands import JsonOption, _uuid, _with_intel
from omniosint.cli.common import (
    console,
    emit_json,
    escape,
    fail,
    load_runtime,
    open_database,
    run_async,
    use_json,
)
from omniosint.collection.runtime import IntelRuntime
from omniosint.database.engine import Database
from omniosint.database.models import User, WorkflowRun, WorkflowRunStep

app = typer.Typer(
    help="Saved workflows: versioned pipelines of collect, extract, filter, watch and note.",
    no_args_is_help=True,
)
analytics_app = typer.Typer(help="Figures over recorded collection and evidence.")


def register(root: typer.Typer) -> None:
    root.add_typer(app, name="workflow")
    root.add_typer(analytics_app, name="analytics")


async def _user_caller(session: Any, username: str) -> Caller:
    user = (
        await session.execute(
            select(User).where(User.username == username, User.deleted_at.is_(None))
        )
    ).scalar_one_or_none()
    if user is None or not user.is_active:
        fail(f"There is no active user {username!r}.")
    return Caller.of(
        Actor(user_id=user.id, label=f"{user.username} (command line)"), user.permission_codes
    )


def _run_json(run: WorkflowRun, steps: list[WorkflowRunStep] | None = None) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": str(run.id),
        "workflow_id": str(run.workflow_id),
        "version": run.version,
        "investigation_id": str(run.investigation_id),
        "status": run.status,
        "message": run.message,
        "indicators": run.indicators,
        "created_at": run.created_at.isoformat(),
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
    }
    if steps is not None:
        data["steps"] = [
            {
                "stage": step.stage_key,
                "type": step.stage_type,
                "attempt": step.attempt,
                "status": step.status,
                "message": step.message,
                "output": step.output,
                "error": step.error,
            }
            for step in steps
        ]
    return data


@app.command("list")
def list_command(
    archived: Annotated[bool, typer.Option("--archived", help="Include archived ones.")] = False,
    json_output: JsonOption = False,
) -> None:
    """Saved workflows."""
    from omniosint.workflows import service

    use_json(json_output)
    runtime = load_runtime()

    async def work() -> list[dict[str, Any]]:
        async with open_database(runtime) as database, database.session() as session:
            rows = await service.list_workflows(session, include_archived=archived)
            return [
                {
                    "id": str(workflow.id),
                    "name": workflow.name,
                    "version": workflow.current_version,
                    "stages": [stage["key"] for stage in version.definition["stages"]],
                    "archived": workflow.archived_at is not None,
                }
                for workflow, version in rows
            ]

    rows = run_async(work())
    if json_output:
        emit_json(rows)
        return
    if not rows:
        console.print("No saved workflows.")
    for row in rows:
        flag = " (archived)" if row["archived"] else ""
        console.print(f"{row['id']}  v{row['version']}  {escape(row['name'])}{flag}")
        console.print(f"    {' -> '.join(row['stages'])}")


@app.command("save")
def save_command(
    path: Annotated[Path, typer.Argument(help="JSON file with name, description, definition.")],
    as_user: Annotated[str, typer.Option("--as", help="The user saving it.")],
    workflow_id: Annotated[
        str | None, typer.Option("--id", help="Save as a new version of this workflow.")
    ] = None,
    json_output: JsonOption = False,
) -> None:
    """Save a workflow, or a new version of one."""
    from omniosint.workflows import service

    use_json(json_output)
    runtime = load_runtime()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        fail(f"Cannot read {path}: {error}")
    if not isinstance(data, dict) or "definition" not in data:
        fail("The file must hold an object with a definition.")
    identifier = _uuid(workflow_id, "workflow") if workflow_id else None

    async def work() -> dict[str, Any]:
        async with open_database(runtime) as database, database.session() as session:
            caller = await _user_caller(session, as_user)
            if identifier is None:
                workflow = await service.create_workflow(
                    session,
                    name=str(data.get("name") or path.stem),
                    description=data.get("description"),
                    definition=data["definition"],
                    caller=caller,
                )
            else:
                workflow = await service.update_workflow(
                    session,
                    identifier,
                    caller=caller,
                    definition=data["definition"],
                    note=data.get("note"),
                )
            return {"id": str(workflow.id), "version": workflow.current_version}

    result = run_async(work())
    if json_output:
        emit_json(result)
        return
    console.print(f"Saved workflow {result['id']} (version {result['version']}).")


@app.command("run")
def run_command(
    workflow_id: Annotated[str, typer.Argument(help="The workflow's id.")],
    case: Annotated[str, typer.Option("--case", help="The investigation (id or reference).")],
    as_user: Annotated[str, typer.Option("--as", help="The user the run is carried out for.")],
    inputs: Annotated[list[str], typer.Option("--input", help="An indicator; repeatable.")],
    json_output: JsonOption = False,
) -> None:
    """Queue a run. The worker carries it out."""
    from omniosint.workflows import service

    use_json(json_output)
    runtime = load_runtime()
    identifier = _uuid(workflow_id, "workflow")

    async def work(database: Database, intel: IntelRuntime) -> WorkflowRun:
        async with database.session() as session:
            caller = await _user_caller(session, as_user)
            return await service.start_run(
                session,
                intel.settings,
                identifier,
                investigation_id=case,
                inputs=[service.RunInput(input=item) for item in inputs],
                caller=caller,
            )

    run = run_async(_with_intel(runtime, work))
    if json_output:
        emit_json(_run_json(run))
        return
    console.print(f"Run {run.id} queued; the worker carries it out.")


@app.command("show")
def show_command(run_id: str, json_output: JsonOption = False) -> None:
    """A run and every attempt of every stage."""
    from omniosint.workflows import service

    use_json(json_output)
    runtime = load_runtime()
    identifier = _uuid(run_id, "run")

    async def work() -> tuple[WorkflowRun, list[WorkflowRunStep]]:
        async with open_database(runtime) as database, database.session() as session:
            run, steps, _workflow, _version = await service.get_run(
                session, identifier, Caller.local_operator()
            )
            return run, steps

    run, steps = run_async(work())
    if json_output:
        emit_json(_run_json(run, steps))
        return
    console.print(f"Run {run.id}: {run.status} (version {run.version})")
    if run.message:
        console.print(f"  {escape(run.message)}")
    for step in steps:
        console.print(
            f"  {step.stage_key:<20} attempt {step.attempt}  {step.status:<10} "
            f"{escape(step.message or '')}"
        )


@app.command("runs")
def runs_command(
    case: Annotated[str | None, typer.Option("--case", help="Only this investigation.")] = None,
    json_output: JsonOption = False,
) -> None:
    """Recent runs."""
    from omniosint.workflows import service

    use_json(json_output)
    runtime = load_runtime()
    case_id = _uuid(case, "investigation") if case else None

    async def work() -> list[WorkflowRun]:
        async with open_database(runtime) as database, database.session() as session:
            caller = Caller.local_operator()
            page = await service.list_runs(
                session, await visibility_for(session, caller), investigation_id=case_id, limit=100
            )
            return list(page.items)

    rows = run_async(work())
    if json_output:
        emit_json([_run_json(row) for row in rows])
        return
    if not rows:
        console.print("No workflow runs.")
    for row in rows:
        console.print(f"{row.id}  {row.status:<10} v{row.version}  {escape(row.message or '')}")


@app.command("retry")
def retry_command(
    run_id: str, as_user: Annotated[str, typer.Option("--as", help="The user retrying it.")]
) -> None:
    """Try a failed run's failed stage again."""
    from omniosint.workflows import service

    runtime = load_runtime()
    identifier = _uuid(run_id, "run")

    async def work() -> None:
        async with open_database(runtime) as database, database.session() as session:
            await service.retry_run(
                session, identifier, caller=await _user_caller(session, as_user)
            )

    run_async(work())
    console.print("The failed stage will be tried again.")


@app.command("cancel")
def cancel_command(run_id: str) -> None:
    """Stop a run before its next stage."""
    from omniosint.workflows import service

    runtime = load_runtime()
    identifier = _uuid(run_id, "run")

    async def work() -> None:
        async with open_database(runtime) as database, database.session() as session:
            await service.cancel_run(session, identifier, caller=Caller.local_operator())

    run_async(work())
    console.print("Cancellation requested.")


@app.command("run-pending")
def run_pending_command(json_output: JsonOption = False) -> None:
    """Advance queued and running runs once, without the worker."""
    from omniosint.workflows.engine import WorkflowRunner

    use_json(json_output)
    runtime = load_runtime()

    async def work(database: Database, intel: IntelRuntime) -> dict[str, int]:
        result = await WorkflowRunner(database, intel, intel.settings, owner="cli").run_pass()
        return {
            "advanced": result.advanced,
            "completed": result.completed,
            "failed": result.failed,
            "cancelled": result.cancelled,
        }

    data = run_async(_with_intel(runtime, work))
    if json_output:
        emit_json(data)
        return
    console.print(
        f"Advanced {data['advanced']}: {data['completed']} completed, {data['failed']} failed, "
        f"{data['cancelled']} cancelled."
    )


@analytics_app.command("overview")
def overview_command(
    days: Annotated[int, typer.Option("--days", min=1, max=365)] = 30,
    json_output: JsonOption = False,
) -> None:
    """Lookups, failures and evidence by provider over the last days."""
    from omniosint.analytics import service
    from omniosint.core.timeutil import utcnow

    use_json(json_output)
    runtime = load_runtime()

    async def work() -> service.Overview:
        async with open_database(runtime) as database, database.session() as session:
            visibility = await visibility_for(session, Caller.local_operator())
            return await service.overview(session, visibility, days=days, now=utcnow())

    result = run_async(work())
    if json_output:
        emit_json(
            {
                "since": result.since.isoformat(),
                "providers": [
                    {
                        "provider_id": row.provider_id,
                        "lookups": row.lookups,
                        "succeeded": row.completed,
                        "failed": row.failed,
                        "failure_rate": row.failure_rate,
                        "median_seconds": row.median_seconds,
                        "evidence": row.evidence,
                    }
                    for row in result.providers
                ],
                "evidence": sum(day.evidence for day in result.days),
                "alerts": sum(day.alerts for day in result.days),
                "workflow_runs": sum(day.workflow_runs for day in result.days),
            }
        )
        return
    console.print(f"Last {days} days, since {result.since:%Y-%m-%d}:")
    if not result.providers:
        console.print("  No lookups.")
    for row in result.providers:
        rate = f"{row.failure_rate:.0%}" if row.failure_rate is not None else "-"
        median = f"{row.median_seconds:.2f}s" if row.median_seconds is not None else "-"
        console.print(
            f"  {row.provider_id:<24} {row.lookups:>6} lookups  failed {rate:>4}  "
            f"median {median:>7}  evidence {row.evidence}"
        )
    for note in result.notes:
        console.print(f"  {escape(note)}")
