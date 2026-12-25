"""``omniosint profile``: what the evidence says about an indicator (Phase 4)."""

from __future__ import annotations

import json
from typing import Annotated, Any

import typer
from rich.table import Table

from omniosint.cases.access import EVERYTHING
from omniosint.cli.collection_commands import JsonOption, TypeOption, _with_intel
from omniosint.cli.common import (
    EXIT_FAILURE,
    console,
    emit_json,
    escape,
    fail,
    load_runtime,
    run_async,
    use_json,
)
from omniosint.collection.inputs import resolve
from omniosint.collection.runtime import IntelRuntime
from omniosint.database.engine import Database
from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.intelligence.modules import MODULES
from omniosint.intelligence.profile import Profile, as_dict, build_profile, entity_by_key
from omniosint.providers.base import Indicator

MAX_ROWS = 40


def register(app: typer.Typer) -> None:
    app.command("profile")(profile_command)


def _text(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("text") or value.get("url") or json.dumps(value))
    if isinstance(value, list):
        return "\n".join(_text(item) for item in value)
    return "-" if value in (None, "") else str(value)


def print_profile(profile: Profile) -> None:
    entity = profile.entity
    console.print(f"[bold]{escape(entity.display_name)}[/bold]  [dim]{profile.module.title}[/dim]")
    for caveat in profile.caveats:
        console.print(f"[dim]- {escape(caveat)}[/dim]")
    if profile.simulated_left_out:
        console.print(
            f"[yellow]{profile.simulated_left_out} simulated observation(s) left out.[/yellow]"
        )
    for section in profile.sections:
        console.print(f"\n[bold]{escape(section.title)}[/bold]")
        if section.empty:
            console.print("  [dim]Nothing collected for this yet.[/dim]")
        for fact in section.facts:
            derived = f" [dim](derived: {escape(fact.derived)})[/dim]" if fact.derived else ""
            console.print(f"  {escape(fact.label)}: {escape(_text(fact.value))}{derived}")
        if section.table is not None and section.table.rows:
            table = Table(*[label for _key, label in section.table.columns])
            for cells, _evidence in section.table.rows[:MAX_ROWS]:
                table.add_row(
                    *[escape(_text(cells.get(key))) for key, _label in section.table.columns]
                )
            console.print(table)
            if len(section.table.rows) > MAX_ROWS:
                console.print(
                    f"  [dim]... {len(section.table.rows) - MAX_ROWS} more (--json)[/dim]"
                )
        if section.note:
            console.print(f"  [dim]{escape(section.note)}[/dim]")
    console.print("\n[bold]Sources[/bold]")
    for item in profile.coverage:
        when = f", {item.last_collected_at:%Y-%m-%d %H:%M}" if item.last_collected_at else ""
        console.print(f"  {item.capability_id}: {item.status.replace('_', ' ')}{when}")


def profile_command(
    input_value: Annotated[str, typer.Argument(metavar="INPUT", help="What to show.")],
    indicator_type: TypeOption = None,
    module_key: Annotated[
        str | None,
        typer.Option(
            "--module",
            help="Module to show when several cover the input, e.g. exposure for an IP "
            "address's internet exposure. Default: the main one.",
        ),
    ] = None,
    json_output: JsonOption = False,
) -> None:
    """What the collected evidence says about an indicator, module by module.

    Nothing is collected: run `omniosint investigate INPUT` first.
    """
    use_json(json_output)
    runtime = load_runtime()
    if indicator_type in (IndicatorType.DOCUMENT, IndicatorType.IMAGE):
        # Files are not typed in: an imported one is named by its SHA-256.
        digest = input_value.strip().lower()
        if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
            fail(
                "Give the SHA-256 of an imported file, as `omniosint file analyse` or "
                "`omniosint sbom import` shows."
            )
        indicator = Indicator(
            type=indicator_type,
            value=digest,
            display=digest,
            entity_type=EntityType(indicator_type.value),
        )
    else:
        indicator, _result = resolve(
            input_value,
            indicator_type,
            default_region=runtime.settings.collection.default_phone_region,
        )
    available = [item for item in MODULES if indicator.type in item.indicator_types]
    candidates = available
    if module_key is not None:
        candidates = [item for item in available if item.key == module_key]
        if not candidates:
            known = ", ".join(item.key for item in available) or "none"
            fail(f"No module {module_key!r} for this input. Modules: {known}.")
    module = candidates[0] if candidates else None
    if module is None:
        fail(f"No intelligence module covers {indicator.type.value.replace('_', ' ')} yet.")

    # Without --module, the entity's evidence decides between modules that serve it.
    chosen = module if module_key is not None else None
    entity_types = dict.fromkeys(kind for item in candidates for kind in item.entity_types)

    async def work(database: Database, intel: IntelRuntime) -> Profile | None:
        async with database.session() as session:
            for entity_type in entity_types:
                entity = await entity_by_key(session, EntityType(entity_type), indicator.value)
                if entity is not None:
                    return await build_profile(
                        session,
                        entity,
                        visibility=EVERYTHING,
                        registry=intel.registry,
                        module=chosen,
                    )
        return None

    profile = run_async(_with_intel(runtime, work))
    if profile is None:
        fail(
            f"Nothing has been collected about {indicator.display} yet.",
            hint=f"Run: omniosint investigate {input_value!r}",
            code=EXIT_FAILURE,
        )
    if json_output:
        emit_json({"ok": True, "profile": as_dict(profile)})
        return
    print_profile(profile)
