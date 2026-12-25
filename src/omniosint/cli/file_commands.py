"""``omniosint file``: read images and documents into evidence (Phase 9)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

import typer

from omniosint.audit.service import CLI_ACTOR
from omniosint.cases import service as cases
from omniosint.cases.access import Caller
from omniosint.cli.collection_commands import JsonOption, _with_intel
from omniosint.cli.common import console, emit_json, escape, fail, load_runtime, run_async, use_json
from omniosint.collection.runtime import IntelRuntime
from omniosint.core.errors import ValidationFailed
from omniosint.database.engine import Database
from omniosint.files.ocr import ocr_status
from omniosint.files.service import analyse_file

app = typer.Typer(help="Images and documents.", no_args_is_help=True)


def register(root: typer.Typer) -> None:
    root.add_typer(app, name="file")


@app.command("analyse")
def analyse_command(
    path: Annotated[
        Path,
        typer.Argument(exists=True, dir_okay=False, readable=True, help="Image or document."),
    ],
    ocr: Annotated[
        bool,
        typer.Option("--ocr/--no-ocr", help="Read text in images with Tesseract, if installed."),
    ] = True,
    case: Annotated[
        str | None,
        typer.Option("--case", help="Add the file to this investigation (id or reference)."),
    ] = None,
    json_output: JsonOption = False,
) -> None:
    """Read an image or document in a separate, limited process and keep what it
    says as evidence: metadata, text, mentioned identifiers, links, any stated
    location, and similar earlier images. Nothing in the file is run or fetched.
    """
    use_json(json_output)
    runtime = load_runtime()
    limit = runtime.settings.server.max_upload_bytes
    if path.stat().st_size > limit:
        fail(f"The file is larger than server.max_upload_bytes ({limit // (1024 * 1024)} MB).")
    content = path.read_bytes()
    operator = Caller.local_operator()

    async def work(database: Database, intel: IntelRuntime) -> dict[str, Any]:
        async with database.session() as session:
            case_id = None
            if case is not None:
                case_id = (await cases.open_case(session, case, operator, "edit")).case.id
            result = await analyse_file(
                session,
                intel,
                content,
                file_name=path.name,
                actor=CLI_ACTOR,
                caller=operator,
                ocr=ocr,
                investigation_id=case_id,
            )
        return {
            "sha256": result.sha256,
            "entity_type": result.entity_type.value,
            "format": result.format,
            "metadata": result.metadata,
            "flags": result.flags,
            "warnings": result.warnings,
            "text_chars": result.text_chars,
            "mentions": result.mentions,
            "links": result.links,
            "location": result.location,
            "similar": [
                {"sha256": item.sha256, "name": item.name, "distance": item.distance}
                for item in result.similar
            ],
            "ocr": result.ocr.status,
            "ocr_message": result.ocr.message,
            "caveats": result.caveats,
        }

    try:
        summary = run_async(_with_intel(runtime, work))
    except ValidationFailed as error:
        fail(f"Not read: {error.message}")
    if json_output:
        emit_json({"ok": True, **summary})
        return
    console.print(f"Read {escape(path.name)} ({summary['format']}): {summary['sha256']}")
    for key, value in summary["metadata"].items():
        console.print(f"  {escape(str(key))}: {escape(str(value))}")
    flags = [key for key, value in summary["flags"].items() if value]
    if flags:
        console.print(f"  [yellow]Flags: {', '.join(flags)}[/yellow]")
    console.print(
        f"  Text: {summary['text_chars']} characters; {len(summary['mentions'])} identifiers "
        f"mentioned; {summary['links']} links. OCR: {summary['ocr']}."
    )
    if summary["location"]:
        place = summary["location"]
        console.print(f"  Stated location: {place['latitude']}, {place['longitude']}")
    for item in summary["similar"]:
        console.print(
            f"  Looks similar to {item['sha256'][:16]} ({escape(item['name'] or '')}), "
            f"{item['distance']} of 64 bits differ"
        )
    for warning in summary["warnings"][:10]:
        console.print(f"  [yellow]{escape(warning)}[/yellow]")
    for caveat in summary["caveats"]:
        console.print(f"  [dim]{escape(caveat)}[/dim]")
    console.print(
        f"  Profile: omniosint profile {summary['sha256']} --type {summary['entity_type']}"
    )


@app.command("status")
def status_command(json_output: JsonOption = False) -> None:
    """Whether OCR is available, and the limits files are read with."""
    use_json(json_output)
    settings = load_runtime().settings
    available, message = ocr_status(settings.files)
    summary: dict[str, Any] = {
        "ocr_available": available,
        "ocr": message,
        "max_upload_bytes": settings.server.max_upload_bytes,
        "parse_timeout_seconds": settings.files.parse_timeout_seconds,
        "max_image_pixels": settings.files.max_image_pixels,
    }
    if json_output:
        emit_json({"ok": True, **summary})
        return
    console.print(f"OCR: {escape(message)}")
    console.print(
        f"Limits: {summary['max_upload_bytes'] // (1024 * 1024)} MB per file, "
        f"{summary['parse_timeout_seconds']:g} s to read it, "
        f"{summary['max_image_pixels']:,} pixels per image."
    )
