"""``omniosint topology``: import network data, and read a network's inventory (Phase 8)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

import typer

from omniosint.audit.service import CLI_ACTOR
from omniosint.cases import service as cases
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
from omniosint.topology import service as topology
from omniosint.topology.imports import FORMATS, MAX_BYTES, import_network_data

app = typer.Typer(
    help="Internal networks: import device and scan data, list inventories.",
    no_args_is_help=True,
)


def register(root: typer.Typer) -> None:
    root.add_typer(app, name="topology")


@app.command("import")
def import_command(
    path: Annotated[
        Path,
        typer.Argument(exists=True, dir_okay=False, readable=True, help="The file to import."),
    ],
    scope: Annotated[
        str, typer.Option("--scope", help="The discovery scope (id) the network belongs to.")
    ],
    format_name: Annotated[
        str | None,
        typer.Option("--format", help=f"One of {', '.join(FORMATS)}; detected when omitted."),
    ] = None,
    device: Annotated[
        str | None,
        typer.Option("--device", help="The device the table came from, if the file omits it."),
    ] = None,
    device_type: Annotated[
        str | None,
        typer.Option("--device-type", help="router, switch, firewall, server, ... if known."),
    ] = None,
    case: Annotated[
        str | None, typer.Option("--case", help="Add the evidence to this investigation.")
    ] = None,
    json_output: JsonOption = False,
) -> None:
    """Import lldpd JSON, Nmap XML or Cisco CDP/LLDP text into a scope's network.

    Nothing is contacted. Then: omniosint topology inventory --scope ...
    """
    use_json(json_output)
    if format_name is not None and format_name not in FORMATS:
        fail(f"The format must be one of: {', '.join(FORMATS)}.")
    if path.stat().st_size > MAX_BYTES:
        fail(f"The file is larger than {MAX_BYTES // (1024 * 1024)} MB.")
    content = path.read_bytes()
    scope_id = _uuid(scope, "scope")
    runtime = load_runtime()
    operator = Caller.local_operator()

    async def work(database: Database, intel: IntelRuntime) -> dict[str, Any]:
        async with database.session() as session:
            case_id = None
            if case is not None:
                case_id = (await cases.open_case(session, case, operator, "edit")).case.id
            result = await import_network_data(
                session,
                intel,
                content,
                scope_id=scope_id,
                actor=CLI_ACTOR,
                caller=operator,
                format_name=format_name,
                file_name=path.name,
                device_name=device,
                device_kind=device_type,
                investigation_id=case_id,
            )
        return {
            "sha256": result.sha256,
            "format": result.format,
            "evidence": len(result.evidence_ids),
            "devices": result.devices,
            "hosts": result.hosts,
            "neighbours": result.neighbours,
            "warnings": result.warnings,
        }

    summary = run_async(_with_intel(runtime, work))
    if json_output:
        emit_json({"ok": True, **summary})
        return
    console.print(
        f"Imported {escape(path.name)} ({summary['format']}): {summary['evidence']} records, "
        f"{summary['devices']} device(s), {summary['hosts']} host(s), "
        f"{summary['neighbours']} neighbour entries."
    )
    for warning in summary["warnings"][:10]:
        console.print(f"  [yellow]{escape(warning)}[/yellow]")
    console.print(f"  Inventory: omniosint topology inventory --scope {scope_id}")


@app.command("networks")
def networks_command(json_output: JsonOption = False) -> None:
    """Internal networks that discovery or imports have recorded something in."""
    use_json(json_output)
    runtime = load_runtime()

    async def work() -> list[topology.NetworkSummary]:
        async with open_database(runtime) as database, database.session() as session:
            return await topology.networks(session, Caller.local_operator())

    found = run_async(work())
    if json_output:
        emit_json(
            {
                "ok": True,
                "items": [
                    {
                        "scope_id": str(item.scope_id),
                        "name": item.name,
                        "evidence": item.evidence,
                        "devices": item.devices,
                        "hosts": item.hosts,
                        "last_seen": item.last_seen.isoformat() if item.last_seen else None,
                    }
                    for item in found
                ],
            }
        )
        return
    if not found:
        console.print("No internal network has discovery data yet.")
        return
    for item in found:
        console.print(
            f"{item.scope_id}  {escape(item.name or '?')}: {item.devices} device(s), "
            f"{item.hosts} host record(s), {item.evidence} records"
        )


@app.command("inventory")
def inventory_command(
    scope: Annotated[str, typer.Option("--scope", help="The discovery scope (id).")],
    json_output: JsonOption = False,
) -> None:
    """The devices, hosts and segments recorded in a scope's network."""
    use_json(json_output)
    scope_id = _uuid(scope, "scope")
    runtime = load_runtime()

    async def work() -> topology.Inventory:
        async with open_database(runtime) as database, database.session() as session:
            return await topology.inventory(session, Caller.local_operator(), scope_id)

    found = run_async(work())
    if json_output:
        emit_json(
            {
                "ok": True,
                "scope_id": str(found.scope_id),
                "name": found.name,
                "devices": [item.as_dict() for item in found.devices],
                "hosts": [item.as_dict() for item in found.hosts],
                "segments": [item.as_dict() for item in found.segments],
                "scans": found.scans,
                "notes": found.notes,
            }
        )
        return
    console.print(f"[bold]{escape(found.name)}[/bold] ({found.context})")
    console.print(f"Devices ({len(found.devices)}):")
    for item in found.devices:
        addresses = ", ".join(item.details.get("addresses", [])) or "no address recorded"
        console.print(f"  {item.type:<12} {escape(item.label)}  [{escape(addresses)}]")
    console.print(f"Hosts ({len(found.hosts)}):")
    for item in found.hosts:
        ports = ",".join(str(port) for port in item.details.get("open_ports", [])) or "-"
        mac = item.details.get("mac") or ""
        console.print(f"  {escape(item.label):<40} {mac:<18} open: {ports}")
    console.print(f"Segments ({len(found.segments)}):")
    for item in found.segments:
        console.print(f"  {escape(item.label)}")
    for note in found.notes:
        console.print(f"[dim]{escape(note)}[/dim]")
