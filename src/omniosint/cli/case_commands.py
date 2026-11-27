"""`omniosint cases ...`: investigations from the command line.

The command line runs as the local operator, who may open and change every
case; actions are recorded in the audit trail as ``cli``. A case created here
has no signed-in creator, so give it an owner (``--owner``) for it to appear in
someone's list in the web interface.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.table import Table

from omniosint.cases import service as cases
from omniosint.cases import views, work
from omniosint.cases.access import Caller
from omniosint.cli.common import (
    EXIT_USAGE,
    console,
    emit_json,
    escape,
    fail,
    load_runtime,
    open_database,
    run_async,
    use_json,
)
from omniosint.collection.inputs import resolve
from omniosint.collection.runtime import IntelRuntime
from omniosint.core.timeutil import isoformat
from omniosint.database.models import Evidence, Investigation
from omniosint.indicators import IndicatorType

app = typer.Typer(
    help="Investigations: cases, their evidence, findings and notes.", no_args_is_help=True
)

JsonOption = Annotated[bool, typer.Option("--json", help="Machine-readable output.")]
CaseArgument = Annotated[str, typer.Argument(metavar="CASE", help="Case id or reference.")]
OPERATOR = Caller.local_operator()


def _case_dict(case: Investigation) -> dict[str, Any]:
    return {
        "id": str(case.id),
        "case_ref": case.case_ref,
        "title": case.title,
        "status": case.status,
        "tags": case.tags,
        "objective": case.objective,
        "created_at": isoformat(case.created_at),
        "updated_at": isoformat(case.updated_at),
        "archived_at": isoformat(case.archived_at) if case.archived_at else None,
    }


def _done(case: Investigation, message: str, json_output: bool) -> None:
    if json_output:
        emit_json({"ok": True, "investigation": _case_dict(case)})
    else:
        console.print(f"[green]{escape(message)}[/green] {case.case_ref}: {escape(case.title)}")


@app.command("list")
def list_command(
    search: Annotated[str | None, typer.Option("--search", "-q", help="Text to look for.")] = None,
    status: Annotated[
        list[str] | None, typer.Option("--status", help="Only this status (repeatable).")
    ] = None,
    tag: Annotated[str | None, typer.Option(help="Only cases with this tag.")] = None,
    deleted: Annotated[
        bool, typer.Option("--deleted", help="List deleted cases awaiting purge.")
    ] = False,
    limit: Annotated[int, typer.Option(min=1, max=200)] = 50,
    json_output: JsonOption = False,
) -> None:
    """Search investigations, most recently changed first."""
    use_json(json_output)
    runtime = load_runtime()

    async def run() -> cases.CaseList:
        async with open_database(runtime) as database, database.session() as session:
            return await cases.list_cases(
                session,
                OPERATOR,
                cases.CaseQuery(
                    text=search,
                    statuses=tuple(status or ()),
                    tag=tag,
                    deleted=deleted,
                    limit=limit,
                ),
            )

    found = run_async(run())
    if json_output:
        emit_json(
            {"ok": True, "total": found.total, "items": [_case_dict(case) for case in found.items]}
        )
        return
    if not found.items:
        console.print("No investigations match.")
        return
    table = Table("Reference", "Title", "Status", "Tags", "Updated (UTC)")
    for case in found.items:
        table.add_row(
            case.case_ref,
            escape(case.title),
            cases.STATUS_LABELS[case.status],
            escape(", ".join(case.tags)),
            case.updated_at.strftime("%Y-%m-%d %H:%M"),
        )
    console.print(table)
    if found.total > len(found.items):
        console.print(f"[dim]{len(found.items)} of {found.total} shown.[/dim]")


@app.command("show")
def show_command(case: CaseArgument, json_output: JsonOption = False) -> None:
    """An investigation's details, members, scopes, indicators and counts."""
    use_json(json_output)
    runtime = load_runtime()

    async def run() -> dict[str, Any]:
        async with open_database(runtime) as database, database.session() as session:
            opened = await cases.open_case(session, case, OPERATOR)
            return {
                "investigation": _case_dict(opened.case),
                "counts": asdict(await cases.case_counts(session, opened.case.id)),
                "members": [
                    {"username": item.username, "role": item.role, "assignee": item.is_assignee}
                    for item in await cases.list_members(session, opened.case)
                ],
                "scopes": [
                    {"id": str(scope.id), "name": scope.name}
                    for scope in await cases.case_scopes(session, opened.case.id)
                ],
                "indicators": [
                    {"id": str(row.id), "type": row.type, "value": row.display}
                    for row in await cases.list_indicators(session, opened.case)
                ],
            }

    data = run_async(run())
    if json_output:
        emit_json({"ok": True, **data})
        return
    info = data["investigation"]
    console.print(f"[bold]{info['case_ref']}[/bold] {escape(info['title'])}")
    console.print(f"  Status: {cases.STATUS_LABELS[info['status']]}")
    if info["objective"]:
        console.print(f"  Objective: {escape(info['objective'])}")
    if info["tags"]:
        console.print(f"  Tags: {escape(', '.join(info['tags']))}")
    counts = data["counts"]
    console.print(
        f"  {counts['indicators']} indicators, {counts['requests']} collection runs, "
        f"{counts['evidence']} evidence ({counts['simulated_evidence']} simulated), "
        f"{counts['findings']} findings, {counts['notes']} notes"
    )
    for member in data["members"]:
        console.print(f"  Member: {escape(member['username'])} ({member['role']})")
    for scope in data["scopes"]:
        console.print(f"  Scope: {escape(scope['name'])} ({scope['id']})")
    for row in data["indicators"]:
        console.print(f"  Indicator: {row['type']} {escape(row['value'])}")


@app.command("create")
def create_command(
    title: Annotated[str, typer.Option("--title", help="A short name for the investigation.")],
    objective: Annotated[str | None, typer.Option(help="What the investigation is for.")] = None,
    description: Annotated[str | None, typer.Option(help="Background.")] = None,
    tag: Annotated[list[str] | None, typer.Option("--tag", help="A tag (repeatable).")] = None,
    owner: Annotated[
        str | None, typer.Option(help="Username of the owner (so it shows in their list).")
    ] = None,
    assignee: Annotated[str | None, typer.Option(help="Username of the analyst assigned.")] = None,
    planned: Annotated[
        bool, typer.Option("--planned", help="Start as planned, not draft.")
    ] = False,
    json_output: JsonOption = False,
) -> None:
    """Create an investigation."""
    use_json(json_output)
    runtime = load_runtime()

    async def run() -> Investigation:
        async with open_database(runtime) as database, database.session() as session:
            return await cases.create_case(
                session,
                cases.CaseInput(
                    title=title,
                    description=description,
                    objective=objective,
                    tags=tag or (),
                    assignee=assignee,
                    owner=owner,
                    status="planned" if planned else "draft",
                ),
                caller=OPERATOR,
            )

    _done(run_async(run()), "Created", json_output)


@app.command("status")
def status_command(
    case: CaseArgument,
    status: Annotated[str, typer.Argument(help="planned, running, paused, awaiting_review, ...")],
    reason: Annotated[str | None, typer.Option(help="Why, for the activity log.")] = None,
    json_output: JsonOption = False,
) -> None:
    """Change an investigation's status (archive and reopen have their own commands)."""
    use_json(json_output)
    runtime = load_runtime()

    async def run() -> Investigation:
        async with open_database(runtime) as database, database.session() as session:
            return await cases.set_status(session, case, status, caller=OPERATOR, reason=reason)

    _done(run_async(run()), "Status changed:", json_output)


@app.command("archive")
def archive_command(case: CaseArgument, json_output: JsonOption = False) -> None:
    """Archive an investigation (read-only until reopened)."""
    use_json(json_output)
    runtime = load_runtime()

    async def run() -> Investigation:
        async with open_database(runtime) as database, database.session() as session:
            return await cases.archive_case(session, case, caller=OPERATOR)

    _done(run_async(run()), "Archived", json_output)


@app.command("reopen")
def reopen_command(
    case: CaseArgument,
    reason: Annotated[str | None, typer.Option(help="Why, for the activity log.")] = None,
    json_output: JsonOption = False,
) -> None:
    """Reopen a completed or archived investigation."""
    use_json(json_output)
    runtime = load_runtime()

    async def run() -> Investigation:
        async with open_database(runtime) as database, database.session() as session:
            return await cases.reopen_case(session, case, caller=OPERATOR, reason=reason)

    _done(run_async(run()), "Reopened", json_output)


@app.command("duplicate")
def duplicate_command(
    case: CaseArgument,
    title: Annotated[str | None, typer.Option(help="Title of the copy.")] = None,
    json_output: JsonOption = False,
) -> None:
    """Copy an investigation's details, indicators and scopes into a new draft."""
    use_json(json_output)
    runtime = load_runtime()

    async def run() -> Investigation:
        async with open_database(runtime) as database, database.session() as session:
            return await cases.duplicate_case(session, case, caller=OPERATOR, title=title)

    _done(run_async(run()), "Created copy", json_output)


@app.command("add-indicator")
def add_indicator_command(
    case: CaseArgument,
    input_value: Annotated[str, typer.Argument(metavar="INPUT", help="The indicator.")],
    indicator_type: Annotated[
        IndicatorType | None, typer.Option("--type", help="The reading, if ambiguous.")
    ] = None,
    note: Annotated[str | None, typer.Option(help="Why it belongs to the case.")] = None,
    json_output: JsonOption = False,
) -> None:
    """Add an input indicator to an investigation."""
    use_json(json_output)
    runtime = load_runtime()
    indicator, result = resolve(
        input_value, indicator_type, default_region=runtime.settings.collection.default_phone_region
    )

    async def run() -> dict[str, Any]:
        async with open_database(runtime) as database, database.session() as session:
            row = await cases.add_indicator(
                session, case, indicator, result, caller=OPERATOR, note=note
            )
            return {"id": str(row.id), "type": row.type, "value": row.value}

    added = run_async(run())
    if json_output:
        emit_json({"ok": True, "indicator": added})
    else:
        console.print(f"[green]Added[/green] {added['type']} {escape(added['value'])}")


@app.command("note")
def note_command(
    case: CaseArgument,
    text: Annotated[str, typer.Argument(help="The note.")],
    json_output: JsonOption = False,
) -> None:
    """Add a note to an investigation."""
    use_json(json_output)
    runtime = load_runtime()

    async def run() -> str:
        async with open_database(runtime) as database, database.session() as session:
            return str((await work.add_note(session, case, text, caller=OPERATOR)).id)

    note_id = run_async(run())
    if json_output:
        emit_json({"ok": True, "note_id": note_id})
    else:
        console.print("[green]Note added.[/green]")


@app.command("attach")
def attach_command(
    case: CaseArgument,
    evidence_id: Annotated[str, typer.Argument(help="Evidence id.")],
    note: Annotated[str | None, typer.Option(help="Why it is attached.")] = None,
) -> None:
    """Attach existing evidence to an investigation."""
    runtime = load_runtime()
    identifier = _uuid(evidence_id, "evidence")

    async def run() -> None:
        async with open_database(runtime) as database, database.session() as session:
            evidence = await session.get(Evidence, identifier)
            if evidence is None:
                fail("No evidence with that id.", code=EXIT_USAGE)
            await cases.attach_evidence(session, case, evidence, caller=OPERATOR, note=note)

    run_async(run())
    console.print("[green]Attached.[/green]")


def _uuid(value: str, what: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError:
        fail(f"{value!r} is not a valid {what} id.", code=EXIT_USAGE)


@app.command("member")
def member_command(
    case: CaseArgument,
    username: Annotated[str, typer.Argument(help="The user.")],
    role: Annotated[str, typer.Argument(help="owner, editor or viewer.")],
) -> None:
    """Add a member to an investigation, or change their role."""
    runtime = load_runtime()

    async def run() -> None:
        async with open_database(runtime) as database, database.session() as session:
            await cases.set_member(session, case, username, role, caller=OPERATOR)

    run_async(run())
    console.print(f"[green]{escape(username)} is now {role}.[/green]")


@app.command("remove-member")
def remove_member_command(
    case: CaseArgument, username: Annotated[str, typer.Argument(help="The user.")]
) -> None:
    """Remove a member from an investigation."""
    runtime = load_runtime()

    async def run() -> None:
        async with open_database(runtime) as database, database.session() as session:
            await cases.remove_member(session, case, username, caller=OPERATOR)

    run_async(run())
    console.print(f"[green]{escape(username)} removed.[/green]")


@app.command("scope")
def scope_command(
    case: CaseArgument, scope_id: Annotated[str, typer.Argument(help="Scope id.")]
) -> None:
    """Attach a recorded scope, so the investigation's active work may use it."""
    runtime = load_runtime()
    identifier = _uuid(scope_id, "scope")

    async def run() -> str:
        async with open_database(runtime) as database, database.session() as session:
            return (await cases.attach_scope(session, case, identifier, caller=OPERATOR)).name

    console.print(f"[green]Scope attached:[/green] {escape(run_async(run()))}")


@app.command("activity")
def activity_command(
    case: CaseArgument,
    limit: Annotated[int, typer.Option(min=1, max=200)] = 50,
    json_output: JsonOption = False,
) -> None:
    """What was done in an investigation, newest first."""
    use_json(json_output)
    runtime = load_runtime()

    async def run() -> list[dict[str, Any]]:
        async with open_database(runtime) as database, database.session() as session:
            opened = await cases.open_case(session, case, OPERATOR)
            page = await views.activity(session, opened.case, limit=limit)
            return [
                {
                    "at": isoformat(item.occurred_at),
                    "action": item.action,
                    "by": item.actor_label,
                    "details": item.details,
                }
                for item in page.items
            ]

    items = run_async(run())
    if json_output:
        emit_json({"ok": True, "items": items})
        return
    table = Table("When (UTC)", "Action", "By")
    for item in items:
        table.add_row(item["at"][:19].replace("T", " "), item["action"], escape(item["by"]))
    console.print(table)


@app.command("compare")
def compare_command(
    first: Annotated[str, typer.Argument(metavar="CASE_A")],
    second: Annotated[str, typer.Argument(metavar="CASE_B")],
    json_output: JsonOption = False,
) -> None:
    """What two investigations share: indicators, entities, sources."""
    use_json(json_output)
    runtime = load_runtime()

    async def run() -> dict[str, Any]:
        async with open_database(runtime) as database, database.session() as session:
            a = (await cases.open_case(session, first, OPERATOR)).case
            b = (await cases.open_case(session, second, OPERATOR)).case
            return await views.compare(session, a, b)

    result = run_async(run())
    if json_output:
        emit_json({"ok": True, **result})
        return
    console.print(f"{result['a']['case_ref']} and {result['b']['case_ref']}")
    for section in ("indicators", "entities"):
        both = result[section]["both"]
        console.print(
            f"  {section.capitalize()}: {len(both)} shared, "
            f"{len(result[section]['only_a'])} only in A, "
            f"{len(result[section]['only_b'])} only in B"
        )
        for item in both[:20]:
            console.print(f"    {item['type']} {escape(item['value'])}")


@app.command("export")
def export_command(
    case: CaseArgument,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="File to write (default: print).")
    ] = None,
    include_raw: Annotated[
        bool, typer.Option("--include-raw", help="Include raw responses, masked.")
    ] = False,
) -> None:
    """Export an investigation as one JSON document (audited)."""
    runtime = load_runtime()

    async def run() -> bytes:
        async with open_database(runtime) as database:
            intel = await IntelRuntime.build(runtime.settings, runtime.paths, database)
            try:
                async with database.session() as session:
                    opened = await cases.open_case(session, case, OPERATOR)
                    document = await views.export_case(
                        session,
                        opened.case,
                        exported_by=OPERATOR.actor.label,
                        include_raw=include_raw,
                        store=intel.store if include_raw else None,
                    )
                    body = json.dumps(document, ensure_ascii=False, indent=2, default=str)
                    data = body.encode("utf-8")
                    cases._audit(
                        session,
                        "case.exported",
                        OPERATOR,
                        opened.case,
                        None,
                        include_raw=include_raw,
                        sha256=hashlib.sha256(data).hexdigest(),
                        evidence=len(document["evidence"]),
                    )
                    await session.commit()
                    return data
            finally:
                await intel.aclose()

    data = run_async(run())
    if output is None:
        typer.echo(data.decode("utf-8"))
        return
    output.write_bytes(data)
    console.print(
        f"[green]Exported[/green] to {escape(str(output))} "
        f"(SHA-256 {hashlib.sha256(data).hexdigest()})"
    )


@app.command("delete")
def delete_command(
    case: CaseArgument,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")] = False,
) -> None:
    """Delete an investigation; it can be restored until it is purged."""
    runtime = load_runtime()
    days = runtime.settings.cases.deleted_retention_days
    if not yes and not typer.confirm(
        f"Delete {case}? It can be restored for {days} days, then it is purged.", default=False
    ):
        console.print("Nothing was changed.")
        raise typer.Exit(EXIT_USAGE)

    async def run() -> Investigation:
        async with open_database(runtime) as database, database.session() as session:
            return await cases.delete_case(session, case, caller=OPERATOR, retention_days=days)

    deleted = run_async(run())
    console.print(
        f"[yellow]Deleted[/yellow] {deleted.case_ref}; purged after "
        f"{deleted.purge_after.date() if deleted.purge_after else '?'}."
    )


@app.command("restore")
def restore_command(case: CaseArgument, json_output: JsonOption = False) -> None:
    """Restore a deleted investigation."""
    use_json(json_output)
    runtime = load_runtime()

    async def run() -> Investigation:
        async with open_database(runtime) as database, database.session() as session:
            return await cases.restore_case(session, case, caller=OPERATOR)

    _done(run_async(run()), "Restored", json_output)


def register(root: typer.Typer) -> None:
    root.add_typer(app, name="cases")
