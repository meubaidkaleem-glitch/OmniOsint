"""`omniosint backup ...`"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table

from omniosint.backup import encryption
from omniosint.backup import service as backup
from omniosint.cli.common import (
    EXIT_FAILURE,
    EXIT_USAGE,
    console,
    emit_json,
    escape,
    fail,
    load_runtime,
    use_json,
)
from omniosint.runtime import supervisor

app = typer.Typer(
    help="Back up and restore the database and the stored raw responses.", no_args_is_help=True
)


PASSPHRASE_ENV = "OMNIOSINT_BACKUP_PASSPHRASE"  # noqa: S105 - a variable name


def _passphrase(*, confirm: bool) -> str:
    """The backup passphrase from OMNIOSINT_BACKUP_PASSPHRASE, else asked for
    without echo. It is never written anywhere."""
    value = os.environ.get(PASSPHRASE_ENV)
    if value:
        return value
    if not sys.stdin.isatty():
        fail(
            "This needs a backup passphrase.",
            hint=f"Run it in a terminal to be asked, or set {PASSPHRASE_ENV}.",
        )
    entered = str(typer.prompt("Backup passphrase", hide_input=True))
    if confirm and str(typer.prompt("Repeat the passphrase", hide_input=True)) != entered:
        fail("The two passphrases differ.")
    return entered


def _passphrase_for(archive: Path) -> str | None:
    return _passphrase(confirm=False) if encryption.is_encrypted(archive) else None


def _size(size_bytes: int) -> str:
    if size_bytes >= 1024**2:
        return f"{size_bytes / 1024**2:.1f} MiB"
    return f"{size_bytes / 1024:.1f} KiB"


@app.command("create")
def create(
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Directory to write the archive to."),
    ] = None,
    label: Annotated[str | None, typer.Option(help="Short label added to the file name.")] = None,
    raw_responses: Annotated[
        bool,
        typer.Option(
            "--raw-responses/--no-raw-responses",
            help="Include the stored raw provider responses (the default).",
        ),
    ] = True,
    encrypt: Annotated[
        bool,
        typer.Option(
            "--encrypt",
            help=f"Seal the archive with a passphrase (asked for, or {PASSPHRASE_ENV}).",
        ),
    ] = False,
    json_output: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """Create a backup archive (database dump, settings file, raw responses,
    reports, checksums).

    With --encrypt the archive is sealed with a passphrase (scrypt, AES-256-GCM);
    without it, it is readable by anyone who can read the file.
    """
    use_json(json_output)
    runtime = load_runtime()
    passphrase = _passphrase(confirm=True) if encrypt else None
    if passphrase is not None:
        encryption.check_passphrase(passphrase)
    info = backup.create_backup(
        runtime.settings,
        runtime.paths,
        output_dir=output,
        label=label,
        include_raw=raw_responses,
        passphrase=passphrase,
    )
    if json_output:
        emit_json({"ok": True, **info.to_dict()})
        return
    console.print(f"[green]Backup created:[/green] {escape(str(info.path))}")
    console.print(
        f"  {_size(info.size_bytes)}, schema revision {info.schema_revision}, "
        f"PostgreSQL {escape(info.server_version)}"
    )
    if info.raw_responses_included:
        console.print(f"  {info.raw_responses} raw responses included")
    else:
        console.print("  Raw responses left out (--no-raw-responses)")
    if info.raw_responses_not_exported:
        console.print(
            f"[yellow]{info.raw_responses_not_exported} stored raw responses could not be read "
            "(missing or damaged) and are not in this backup.[/yellow]"
        )
    if info.reports:
        console.print(f"  {info.reports} generated reports included")
    if info.encrypted:
        console.print(
            "[green]Encrypted with your passphrase.[/green] It is not stored anywhere: without "
            "it this backup cannot be opened."
        )
    else:
        console.print(
            "[yellow]This archive is not encrypted.[/yellow] It contains password hashes, all "
            "stored data and the raw provider responses in readable form; keep it on an "
            "encrypted volume, or use --encrypt."
        )


@app.command("list")
def list_backups(
    json_output: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """List backups in the backup directory, newest first."""
    use_json(json_output)
    runtime = load_runtime()
    items = backup.list_backups(runtime.paths)
    if json_output:
        emit_json(
            {
                "ok": True,
                "directory": str(runtime.paths.backups_dir),
                "backups": [item.to_dict() for item in items],
            }
        )
        return
    if not items:
        console.print(f"No backups in {escape(str(runtime.paths.backups_dir))}.")
        return
    table = Table("File", "Created (UTC)", "Size", "Version", "Schema", "Encrypted")
    for item in items:
        table.add_row(
            escape(item.path.name),
            item.created_at.replace("T", " ")[:19],
            _size(item.size_bytes),
            escape(item.app_version),
            str(item.schema_revision),
            "yes" if item.encrypted else "no",
        )
    console.print(table)
    console.print(f"[dim]{escape(str(runtime.paths.backups_dir))}[/dim]")


@app.command("verify")
def verify(
    archive: Annotated[Path, typer.Argument(help="Backup archive to check.")],
) -> None:
    """Check that an archive is complete and unmodified (asks for the
    passphrase of an encrypted one)."""
    runtime = load_runtime()
    info = backup.verify_backup(
        archive, passphrase=_passphrase_for(archive), workdir=runtime.paths.run_dir
    )
    console.print(
        f"[green]Valid backup[/green] created {info.created_at} by version "
        f"{escape(info.app_version)} (schema revision {info.schema_revision})."
    )
    if info.raw_responses_included:
        console.print(f"  {info.raw_responses} raw responses, all matching their hashes")
    elif info.format >= 2:
        console.print("  Raw responses were left out of this backup.")
    else:
        console.print("  This backup predates stored raw responses.")
    if info.reports:
        console.print(f"  {info.reports} reports, all matching their hashes")
    if info.encrypted:
        console.print("  Encrypted; the passphrase opened it and every part authenticated.")


@app.command("restore")
def restore(
    archive: Annotated[Path, typer.Argument(help="Backup archive to restore.")],
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")] = False,
    no_safety_backup: Annotated[
        bool,
        typer.Option("--no-safety-backup", help="Skip the backup of the current data."),
    ] = False,
    restore_settings: Annotated[
        bool,
        typer.Option("--restore-settings", help="Also replace the user settings file."),
    ] = False,
) -> None:
    """Replace the current database content and raw responses with a backup.

    OmniOSINT must be stopped. The current data is backed up first unless
    --no-safety-backup is given, and the database restore either completes
    fully or changes nothing.
    """
    runtime = load_runtime()
    passphrase = _passphrase_for(archive)
    info = backup.verify_backup(archive, passphrase=passphrase, workdir=runtime.paths.run_dir)

    state = supervisor.read_state(runtime.paths)
    if state is not None and any(supervisor.is_alive(item) for item in state.processes):
        fail(
            "OmniOSINT is running.",
            hint="Stop it first (stop.bat or `omniosint stop`), then restore.",
            code=EXIT_FAILURE,
        )

    console.print(
        f"About to restore [bold]{escape(info.path.name)}[/bold] "
        f"(created {info.created_at}, version {escape(info.app_version)})."
    )
    console.print(
        "[yellow]All current data in the database, the stored raw responses and the "
        "reports will be replaced.[/yellow]"
        + ("" if no_safety_backup else " A backup of the current data is made first.")
    )
    if not yes and not typer.confirm("Continue?", default=False):
        console.print("Nothing was changed.")
        raise typer.Exit(EXIT_USAGE)

    result = backup.restore_backup(
        runtime.settings,
        runtime.paths,
        archive,
        safety_backup=not no_safety_backup,
        restore_settings=restore_settings,
        passphrase=passphrase,
    )
    console.print(f"[green]Restore complete.[/green] Schema revision {result.schema_revision}.")
    raw = result.raw
    console.print(
        f"Raw responses: {raw.restored} restored, {raw.already_present} already present, "
        f"{raw.removed} no longer referred to and removed."
    )
    if raw.missing:
        console.print(
            f"[yellow]{raw.missing} raw responses the restored data refers to are not in the "
            "backup;[/yellow] their evidence keeps its hashes but the raw content cannot be shown."
        )
    if result.reports.restored or result.reports.missing:
        console.print(
            f"Reports: {result.reports.restored} restored, {result.reports.missing} missing."
        )
    if result.safety_backup is not None:
        console.print(f"The previous data was saved to {escape(str(result.safety_backup.path))}.")
