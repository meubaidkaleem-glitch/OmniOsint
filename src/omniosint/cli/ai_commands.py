"""``omniosint ai``: AI investigation sessions (Phase 10)."""

from __future__ import annotations

from typing import Annotated, Any

import typer
from sqlalchemy import select

from omniosint.ai import service
from omniosint.ai.runner import AiRunner
from omniosint.audit.service import Actor
from omniosint.cases.access import Caller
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
from omniosint.database.models import AiSession, User

app = typer.Typer(
    help="AI investigation: plans that run only once approved, with checked findings.",
    no_args_is_help=True,
)


def register(root: typer.Typer) -> None:
    root.add_typer(app, name="ai")


def _session_json(row: AiSession) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "investigation_id": str(row.investigation_id),
        "objective": row.objective,
        "provider": row.provider,
        "model": row.model,
        "simulated": row.is_simulated,
        "status": row.status,
        "stage": row.stage,
        "status_message": row.status_message,
        "model_calls": row.model_calls,
        "tool_calls": row.tool_calls,
        "input_tokens": row.input_tokens,
        "output_tokens": row.output_tokens,
        "cost_estimate": float(row.cost_estimate) if row.cost_estimate is not None else None,
        "created_at": row.created_at.isoformat(),
    }


@app.command("status")
def status_command(json_output: JsonOption = False) -> None:
    """Model providers, local-only mode and the agents' tools."""
    use_json(json_output)
    runtime = load_runtime()

    async def work(_database: Database, intel: IntelRuntime) -> dict[str, Any]:
        return service.status(intel.settings, intel.secrets)

    data = run_async(_with_intel(runtime, work))
    if json_output:
        emit_json(data)
        return
    console.print(
        f"AI investigation: {'on' if data['enabled'] else 'off'}; local-only mode: "
        f"{'on (nothing is sent to a cloud model)' if data['local_only'] else 'off'}"
    )
    for item in data["providers"]:
        console.print(
            f"  {item['id']:<10} {item['status']:<15} {escape(item['model'] or '-')}  "
            f"{escape(item['detail'])}"
        )


@app.command("start")
def start_command(
    case: Annotated[str, typer.Option("--case", help="Investigation id or reference.")],
    username: Annotated[
        str,
        typer.Option(
            "--as",
            help="The user the session runs as; their permissions apply to every tool call.",
        ),
    ],
    objective: Annotated[str, typer.Option("--objective", help="What to find out.")],
    provider: Annotated[
        str, typer.Option("--provider", help="local, anthropic or simulated.")
    ] = "local",
    json_output: JsonOption = False,
) -> None:
    """Queue a session. The worker plans it; the plan waits for approval."""
    use_json(json_output)
    runtime = load_runtime()

    async def work(database: Database, intel: IntelRuntime) -> AiSession:
        async with database.session() as session:
            user = (
                await session.execute(
                    select(User).where(User.username == username, User.deleted_at.is_(None))
                )
            ).scalar_one_or_none()
            if user is None or not user.is_active:
                fail(f"There is no active user {username!r}.")
            caller = Caller.of(
                Actor(user_id=user.id, label=f"{user.username} (command line)"),
                user.permission_codes,
            )
            return await service.start(
                session,
                intel.settings,
                intel.secrets,
                case,
                caller,
                objective=objective,
                provider=provider,
            )

    row = run_async(_with_intel(runtime, work))
    if json_output:
        emit_json(_session_json(row))
        return
    console.print(f"Session {row.id} queued ({row.provider}, {escape(row.model)}).")
    console.print("The worker prepares a plan; approve it with: omniosint ai plan ID --approve")


@app.command("list")
def list_command(
    case: Annotated[str | None, typer.Option("--case", help="Only this investigation.")] = None,
    json_output: JsonOption = False,
) -> None:
    """Recent sessions."""
    use_json(json_output)
    runtime = load_runtime()

    async def work() -> list[AiSession]:
        async with open_database(runtime) as database, database.session() as session:
            return await service.list_sessions(session, Caller.local_operator(), case_id=case)

    rows = run_async(work())
    if json_output:
        emit_json([_session_json(row) for row in rows])
        return
    if not rows:
        console.print("No AI sessions.")
    for row in rows:
        flag = " [simulated]" if row.is_simulated else ""
        console.print(f"{row.id}  {row.status:<18} {row.stage:<8} {row.provider}{flag}")
        console.print(f"    {escape(row.objective[:100])}")


@app.command("show")
def show_command(session_id: str, json_output: JsonOption = False) -> None:
    """A session's plan, steps, tool calls and report."""
    use_json(json_output)
    runtime = load_runtime()
    identifier = _uuid(session_id, "session")

    async def work() -> dict[str, Any]:
        async with open_database(runtime) as database, database.session() as session:
            found = await service.detail(session, identifier, Caller.local_operator())
            return {
                **_session_json(found.session),
                "case_ref": found.case_ref,
                "plan": found.session.plan,
                "report": found.session.report,
                "runs": [
                    {
                        "seq": run.seq,
                        "agent": run.agent,
                        "status": run.status,
                        "objective": run.objective,
                        "summary": run.summary,
                        "error": run.error,
                    }
                    for run in found.runs
                ],
                "tool_calls": [
                    {
                        "id": str(call.id),
                        "tool": call.tool,
                        "status": call.status,
                        "arguments": call.arguments,
                    }
                    for call in found.tool_calls
                ],
            }

    data = run_async(work())
    if json_output:
        emit_json(data)
        return
    flag = " (SIMULATED: not an investigation result)" if data["simulated"] else ""
    console.print(f"Session {data['id']} on {data['case_ref']}{flag}")
    console.print(
        f"Status: {data['status']} ({data['stage']}) {escape(data['status_message'] or '')}"
    )
    if data["plan"]:
        console.print(f"Plan: {escape(data['plan']['summary'])}")
        for step in data["plan"]["steps"]:
            mark = {True: "approved", False: "not run", None: "proposed"}[step.get("approved")]
            console.print(
                f"  {step['index']}. [{step['agent']}] {escape(step['objective'])} ({mark})"
            )
    waiting = [call for call in data["tool_calls"] if call["status"] == "proposed"]
    for call in waiting:
        console.print(
            f"Waiting for a decision: {call['id']} {call['tool']} {escape(str(call['arguments']))}"
        )
    for run in data["runs"]:
        if run["summary"] or run["error"]:
            console.print(
                f"Step {run['seq']} ({run['agent']}, {run['status']}): "
                f"{escape(run['summary'] or run['error'] or '')}"
            )
    if data["report"]:
        console.print(f"Report: {escape(data['report']['summary'])}")
        for index, item in enumerate(data["report"]["findings"]):
            verdict = item["verification"]["status"].upper()
            console.print(f"  {index}. [{verdict}] {escape(item['title'])}")
            for problem in item["verification"]["problems"]:
                console.print(f"       {escape(problem)}")


@app.command("plan")
def plan_command(
    session_id: str,
    approve: Annotated[bool, typer.Option("--approve/--reject", help="Run it, or not.")],
    step: Annotated[
        list[int] | None, typer.Option("--step", help="Run only these steps (repeatable).")
    ] = None,
    note: Annotated[str | None, typer.Option("--note")] = None,
) -> None:
    """Approve or reject a session's plan."""
    runtime = load_runtime()
    identifier = _uuid(session_id, "session")

    async def work() -> AiSession:
        async with open_database(runtime) as database, database.session() as session:
            return await service.decide_plan(
                session,
                identifier,
                Caller.local_operator(),
                approve=approve,
                steps=step,
                note=note,
            )

    row = run_async(work())
    console.print(escape(row.status_message or row.status))


@app.command("decide")
def decide_command(
    session_id: str,
    call_id: str,
    approve: Annotated[bool, typer.Option("--approve/--deny", help="Let the call run, or not.")],
    note: Annotated[str | None, typer.Option("--note")] = None,
) -> None:
    """Approve or deny a tool call that waits for a decision."""
    runtime = load_runtime()
    identifier = _uuid(session_id, "session")
    call = _uuid(call_id, "tool call")

    async def work() -> str:
        async with open_database(runtime) as database, database.session() as session:
            decided = await service.decide_tool_call(
                session, identifier, call, Caller.local_operator(), approve=approve, note=note
            )
            return decided.status

    console.print(f"The call is {run_async(work())}.")


@app.command("cancel")
def cancel_command(session_id: str) -> None:
    """Cancel a session (a running one stops before its next model call)."""
    runtime = load_runtime()
    identifier = _uuid(session_id, "session")

    async def work() -> AiSession:
        async with open_database(runtime) as database, database.session() as session:
            return await service.cancel(session, identifier, Caller.local_operator())

    console.print(escape(run_async(work()).status_message or "Cancelled."))


@app.command("run")
def run_command() -> None:
    """Work on queued sessions now, until each finishes or waits (the worker
    does this on its own)."""
    runtime = load_runtime()

    async def work(database: Database, intel: IntelRuntime) -> int:
        return await AiRunner(database, intel, runtime.settings).run_once()

    count = run_async(_with_intel(runtime, work))
    console.print(f"Worked on {count} session{'s' if count != 1 else ''}.")
