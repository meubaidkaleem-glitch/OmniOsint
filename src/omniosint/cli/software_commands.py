"""``omniosint sbom import``: bring an SBOM in as evidence and check it (Phase 6)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

import typer

from omniosint.audit.service import CLI_ACTOR
from omniosint.cases import service as cases
from omniosint.cases.access import Caller
from omniosint.cli.collection_commands import JsonOption, _settle, _with_intel
from omniosint.cli.common import console, emit_json, escape, fail, load_runtime, run_async, use_json
from omniosint.collection import service as collection
from omniosint.collection.executor import Collector
from omniosint.collection.runtime import IntelRuntime
from omniosint.database.engine import Database
from omniosint.software.sbom import MAX_BYTES, import_sbom
from omniosint.system.health import ComponentState, check_worker

app = typer.Typer(help="Software bills of materials (SBOMs).", no_args_is_help=True)


def register(root: typer.Typer) -> None:
    root.add_typer(app, name="sbom")


@app.command("import")
def import_command(
    path: Annotated[
        Path,
        typer.Argument(
            exists=True, dir_okay=False, readable=True, help="CycloneDX or SPDX JSON file."
        ),
    ],
    check: Annotated[
        bool,
        typer.Option("--check/--no-check", help="Check the components against OSV."),
    ] = True,
    wait: Annotated[
        bool, typer.Option("--wait/--no-wait", help="Wait for the OSV check to finish.")
    ] = True,
    run_here: Annotated[
        bool, typer.Option("--run-here", help="Run the check in this process, not in the worker.")
    ] = False,
    timeout: Annotated[float, typer.Option(help="Seconds to wait for the check.")] = 300.0,
    case: Annotated[
        str | None,
        typer.Option("--case", help="Add the SBOM to this investigation (id or reference)."),
    ] = None,
    json_output: JsonOption = False,
) -> None:
    """Import an SBOM: keep it as evidence with its components and dependency map,
    and check the components' versions against OSV.

    Then: omniosint profile pkg:... for a component, or the Software page.
    """
    use_json(json_output)
    if path.stat().st_size > MAX_BYTES:
        fail(f"The file is larger than {MAX_BYTES // (1024 * 1024)} MB.")
    content = path.read_bytes()
    runtime = load_runtime()
    operator = Caller.local_operator()

    async def work(database: Database, intel: IntelRuntime) -> dict[str, Any]:
        async with database.session() as session:
            case_id = None
            if case is not None:
                case_id = (await cases.open_case(session, case, operator, "edit")).case.id
            result = await import_sbom(
                session,
                intel,
                content,
                file_name=path.name,
                actor=CLI_ACTOR,
                caller=operator,
                check=check,
                investigation_id=case_id,
            )
        note = result.check_message
        check_status = None
        if result.check_request is not None and wait:
            if run_here:
                collector = Collector(database, runtime.settings, intel.manager, intel.store)
                await _settle(database, result.check_request.id, timeout, collector)
            elif (await check_worker(database, runtime.settings)).status is ComponentState.OK:
                await _settle(database, result.check_request.id, timeout, None)
            else:
                note = (
                    "The background worker is not running: the OSV check is queued and runs "
                    "when OmniOSINT is started. Use --run-here to run it now."
                )
        if result.check_request is not None:
            async with database.session() as session:
                detail = await collection.get_request(session, result.check_request.id)
                check_status = detail.request.status
        parsed = result.parsed
        return {
            "sha256": result.sha256,
            "format": parsed.format,
            "spec_version": parsed.spec_version,
            "name": parsed.name,
            "components": len(parsed.components),
            "with_purl": len(parsed.purls),
            "checkable": len(parsed.checkable),
            "warnings": parsed.warnings,
            "evidence": len(result.evidence_ids),
            "check_request": str(result.check_request.id) if result.check_request else None,
            "check_status": check_status,
            "note": note,
        }

    summary = run_async(_with_intel(runtime, work))
    if json_output:
        emit_json({"ok": True, **summary})
        return
    console.print(
        f"Imported {escape(summary['name'] or path.name)} ({summary['format']} "
        f"{summary['spec_version'] or ''}): {summary['components']} components, "
        f"{summary['with_purl']} with a package URL, {summary['checkable']} checkable."
    )
    console.print(f"  Document: {summary['sha256']}")
    for warning in summary["warnings"][:10]:
        console.print(f"  [yellow]{escape(warning)}[/yellow]")
    if summary["check_request"]:
        console.print(
            f"  OSV check: request {summary['check_request']} ({summary['check_status']})"
        )
        console.print(f"  Results: omniosint profile {summary['sha256']} --type document")
    if summary["note"]:
        console.print(f"  [dim]{escape(summary['note'])}[/dim]")
