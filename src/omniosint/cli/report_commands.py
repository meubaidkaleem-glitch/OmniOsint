"""``omniosint report`` (Phase 13).

Reports are generated on behalf of a named user, whose read access to the case
applies, exactly as in the interface. ``report download`` writes the stored
file and checks it against the SHA-256 in its record.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.table import Table

from omniosint.cases.access import Caller, visibility_for
from omniosint.cli.collection_commands import JsonOption, _with_intel
from omniosint.cli.common import (
    console,
    emit_json,
    escape,
    fail,
    load_runtime,
    run_async,
    use_json,
)
from omniosint.cli.workflow_commands import _user_caller
from omniosint.collection.runtime import IntelRuntime
from omniosint.database.engine import Database
from omniosint.reporting import service
from omniosint.reporting.types import FORMAT_LABELS, REPORT_TYPES, TLP_LEVELS

app = typer.Typer(
    help="Reports from a case as HTML, PDF, JSON, CSV or STIX 2.1.", no_args_is_help=True
)

AsUser = Annotated[
    str, typer.Option("--as", help="Username whose access to the case applies.", show_default=False)
]


def register(root: typer.Typer) -> None:
    root.add_typer(app, name="report")


def _json(view: service.ReportView) -> dict[str, Any]:
    report = view.report
    return {
        "id": str(report.id),
        "investigation": view.case_ref,
        "type": report.report_type,
        "format": report.format,
        "title": report.title,
        "file_name": report.file_name,
        "sha256": report.sha256,
        "size": report.size,
        "evidence": report.evidence_count,
        "findings": report.finding_count,
        "includes_simulated": report.includes_simulated,
        "parameters": report.parameters,
        "generated_by": report.generated_by_label,
        "generated_at": report.generated_at.isoformat(),
    }


@app.command("types")
def types_command(json_output: JsonOption = False) -> None:
    """The report types and the formats each can be written in."""
    use_json(json_output)
    if json_output:
        emit_json(
            [
                {"key": kind.key, "title": kind.title, "formats": list(kind.formats)}
                for kind in REPORT_TYPES.values()
            ]
        )
        return
    table = Table("Type", "Title", "Formats", "What it shows")
    for kind in REPORT_TYPES.values():
        table.add_row(
            kind.key,
            kind.title,
            ", ".join(FORMAT_LABELS[fmt] for fmt in kind.formats),
            kind.description,
        )
    console.print(table)


@app.command("generate")
def generate_command(
    case: Annotated[str, typer.Option("--case", help="The case's identifier or reference.")],
    username: AsUser,
    report_type: Annotated[
        str, typer.Option("--type", help="summary, findings, evidence, entities or collection.")
    ] = "summary",
    output_format: Annotated[
        str, typer.Option("--format", help="html, pdf, json, csv or stix.")
    ] = "pdf",
    tlp: Annotated[str | None, typer.Option("--tlp", help="clear, green, amber or red.")] = None,
    no_redact: Annotated[
        bool,
        typer.Option("--no-redact", help="Do not mask values that look like credentials."),
    ] = False,
    include_notes: Annotated[bool, typer.Option("--notes", help="Add analyst notes.")] = False,
    include_rejected: Annotated[
        bool, typer.Option("--rejected", help="List rejected findings too.")
    ] = False,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Also write the file here.")
    ] = None,
    json_output: JsonOption = False,
) -> None:
    """Generate a report and store it; optionally write a copy."""
    use_json(json_output)
    if tlp is not None and tlp not in TLP_LEVELS:
        fail("--tlp must be clear, green, amber or red.")
    runtime = load_runtime()

    async def work(database: Database, intel: IntelRuntime) -> tuple[dict[str, Any], bytes]:
        async with database.session() as session:
            caller = await _user_caller(session, username)
            view = await service.generate(
                session,
                caller,
                case,
                service.ReportRequest(
                    report_type=report_type,
                    format=output_format,
                    tlp=tlp,
                    redact=not no_redact,
                    include_notes=include_notes,
                    include_rejected=include_rejected,
                ),
                store=intel.report_store,
                settings=runtime.settings,
            )
            return _json(view), intel.report_store.get(view.report.sha256)

    record, content = run_async(_with_intel(runtime, work))
    if output is not None:
        target = output / record["file_name"] if output.is_dir() else output
        target.write_bytes(content)
        record["written_to"] = str(target)
    if json_output:
        emit_json({"ok": True, "report": record})
        return
    console.print(f"[green]Report generated:[/green] {escape(record['title'])}")
    console.print(f"  {record['id']}  {record['format']}  {record['size']} bytes")
    console.print(f"  SHA-256 {record['sha256']}")
    if record["includes_simulated"]:
        console.print("[yellow]It cites simulated test data; that data is not real.[/yellow]")
    if output is not None:
        console.print(f"  Written to {escape(record['written_to'])}")


@app.command("list")
def list_command(
    case: Annotated[str | None, typer.Option("--case", help="Only this case.")] = None,
    username: Annotated[
        str | None,
        typer.Option("--as", help="Only what this user may read (default: every case)."),
    ] = None,
    json_output: JsonOption = False,
) -> None:
    """Generated reports, newest first."""
    use_json(json_output)
    runtime = load_runtime()

    async def work(database: Database, intel: IntelRuntime) -> list[dict[str, Any]]:
        async with database.session() as session:
            caller = await _user_caller(session, username) if username else Caller.local_operator()
            case_id = None
            if case:
                from omniosint.cases.service import open_case

                case_id = (await open_case(session, case, caller)).case.id
            page = await service.list_reports(
                session, await visibility_for(session, caller), investigation_id=case_id, limit=200
            )
            return [_json(view) for view in page.items]

    rows = run_async(_with_intel(runtime, work))
    if json_output:
        emit_json(rows)
        return
    if not rows:
        console.print("No reports.")
        return
    table = Table("Id", "Case", "Type", "Format", "Generated", "By", "SHA-256")
    for row in rows:
        table.add_row(
            row["id"],
            row["investigation"],
            row["type"],
            row["format"],
            row["generated_at"][:19],
            row["generated_by"],
            row["sha256"][:16] + "…",
        )
    console.print(table)


@app.command("download")
def download_command(
    report_id: Annotated[str, typer.Argument(help="The report's id.")],
    username: AsUser,
    output: Annotated[Path, typer.Option("--output", "-o", help="File or directory.")] = Path("."),
    json_output: JsonOption = False,
) -> None:
    """Write a stored report to a file, checked against its SHA-256."""
    use_json(json_output)
    runtime = load_runtime()

    async def work(database: Database, intel: IntelRuntime) -> tuple[dict[str, Any], bytes]:
        async with database.session() as session:
            caller = await _user_caller(session, username)
            view, content = await service.read_content(
                session, caller, report_id, store=intel.report_store
            )
            return _json(view), content

    record, content = run_async(_with_intel(runtime, work))
    if hashlib.sha256(content).hexdigest() != record["sha256"]:
        fail("The stored file does not match its recorded hash.")
    target = output / record["file_name"] if output.is_dir() else output
    target.write_bytes(content)
    if json_output:
        emit_json({"ok": True, "written_to": str(target), "sha256": record["sha256"]})
        return
    console.print(f"Wrote {escape(str(target))} (SHA-256 {record['sha256']})")


@app.command("delete")
def delete_command(
    report_id: Annotated[str, typer.Argument(help="The report's id.")],
    username: AsUser,
    json_output: JsonOption = False,
) -> None:
    """Delete a stored report."""
    use_json(json_output)
    runtime = load_runtime()

    async def work(database: Database, intel: IntelRuntime) -> None:
        async with database.session() as session:
            caller = await _user_caller(session, username)
            await service.delete_report(session, caller, report_id, store=intel.report_store)

    run_async(_with_intel(runtime, work))
    if json_output:
        emit_json({"ok": True})
        return
    console.print("Report deleted.")
