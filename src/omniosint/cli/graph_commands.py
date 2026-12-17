"""``omniosint graph``: an investigation's relationship graph (Phase 7)."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Annotated, Any

import typer
from sqlalchemy import ColumnElement, or_, select

from omniosint.cli.case_commands import OPERATOR, CaseArgument, JsonOption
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
from omniosint.database.models import Entity
from omniosint.graph_engine import service as graph
from omniosint.graph_engine.builder import GraphFilters
from omniosint.graph_engine.export import FORMATS, export
from omniosint.indicators.types import EntityType

app = typer.Typer(help="Relationship graph of an investigation.", no_args_is_help=True)

DepthOption = Annotated[int, typer.Option("--depth", min=0, max=3, help="Relationships out.")]
ScopeOption = Annotated[
    bool,
    typer.Option(
        "--all-evidence/--case-evidence",
        help="Use all evidence, not only what is attached to the case.",
    ),
]
RejectedOption = Annotated[
    bool, typer.Option("--include-rejected", help="Show relationships analysts rejected.")
]
MARKS = {
    "derived": "~",
    "candidate": "?",
    "observed": "-",
    "supported": "=",
    "verified": "✓",
    "needs_review": "!",
    "conflicting": "!",
    "rejected": "x",
}


def register(root: typer.Typer) -> None:
    root.add_typer(app, name="graph")


def _query(depth: int, all_evidence: bool, rejected: bool) -> graph.GraphQuery:
    return graph.GraphQuery(
        depth=depth,
        case_only=not all_evidence,
        filters=GraphFilters(include_rejected=rejected),
    )


@app.command("show")
def show_command(
    case: CaseArgument,
    depth: DepthOption = 1,
    all_evidence: ScopeOption = False,
    include_rejected: RejectedOption = False,
    json_output: JsonOption = False,
) -> None:
    """The case's entities and relationships, each with its status:
    ~ derived, ? candidate, - observed, = supported, ✓ verified, ! needs review
    or conflicting, x rejected."""
    use_json(json_output)
    runtime = load_runtime()

    async def run() -> dict[str, Any]:
        async with open_database(runtime) as database, database.session() as session:
            opened, built = await graph.case_graph(
                session, OPERATOR, case, _query(depth, all_evidence, include_rejected)
            )
            return {"case": opened.case_ref, **built.as_dict()}

    data = run_async(run())
    if json_output:
        emit_json({"ok": True, **data})
        return
    labels = {node["id"]: node["label"] for node in data["nodes"]}
    stats = data["stats"]
    console.print(
        f"[bold]{data['case']}[/bold]: {stats['nodes']} entities, {stats['edges']} relationships, "
        f"{stats['components']} connected groups"
    )
    for node in sorted(data["nodes"], key=lambda item: (item["type"], item["label"])):
        flags = " (simulated)" if node["simulated"] else ""
        merged = f" + {len(node['aliases'])} merged" if node["aliases"] else ""
        console.print(f"  [{node['type_label']}] {escape(node['label'])}{flags}{merged}")
    for edge in data["edges"]:
        mark = MARKS.get(edge["status"], "?")
        sources = ", ".join(edge["sources"]) or edge["basis"]
        console.print(
            f"  {mark} {escape(labels[edge['source']])} {edge['label']} "
            f"{escape(labels[edge['target']])}  [dim]{edge['status_label']}; {sources}[/dim]"
        )
    for note in data["notes"]:
        console.print(f"  [dim]{escape(note)}[/dim]")


@app.command("export")
def export_command(
    case: CaseArgument,
    output_format: Annotated[
        str, typer.Option("--format", help="json, graphml, nodes.csv or edges.csv.")
    ] = "graphml",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="File to write (default: stdout).")
    ] = None,
    depth: DepthOption = 1,
    all_evidence: ScopeOption = False,
    include_rejected: RejectedOption = False,
) -> None:
    """Export the case graph. Each relationship keeps its status and evidence."""
    if output_format not in FORMATS:
        fail(f"Unknown format {output_format!r}: use {', '.join(FORMATS)}.")
    runtime = load_runtime()
    query = _query(depth, all_evidence, include_rejected)

    async def run() -> str:
        async with open_database(runtime) as database, database.session() as session:
            opened, built = await graph.case_graph(session, OPERATOR, case, query)
            text, _media = export(
                built,
                output_format,
                filters=query.filters,
                context={"investigation": opened.case_ref, "query": query.describe()},
            )
            graph.audit_export(session, OPERATOR, opened, output_format, built, None)
            await session.commit()
            return text

    text = run_async(run())
    if output is None:
        typer.echo(text, nl=not text.endswith("\n"))
    else:
        output.write_text(text, encoding="utf-8", newline="\n")
        console.print(f"Wrote {escape(str(output))}")


async def _entity(session: Any, reference: str) -> uuid.UUID:
    """An entity by id, by ``type:value``, or by a value only one entity has."""
    try:
        return uuid.UUID(reference)
    except ValueError:
        pass
    kind, separator, value = reference.partition(":")
    condition: ColumnElement[bool]
    if separator and kind in {item.value for item in EntityType}:
        condition = (Entity.type == kind) & (
            or_(Entity.canonical_key == value.strip().lower(), Entity.display_name == value.strip())
        )
    else:
        text = reference.strip()
        condition = or_(Entity.canonical_key == text.lower(), Entity.display_name == text)
    rows = list(
        (
            await session.execute(select(Entity).where(condition, Entity.deleted_at.is_(None)))
        ).scalars()
    )
    if not rows:
        fail(f"No entity is registered as {reference!r}.")
    if len(rows) > 1:
        kinds = ", ".join(sorted({row.type for row in rows}))
        fail(f"{reference!r} names more than one entity ({kinds}): write type:value.")
    entity_id: uuid.UUID = rows[0].id
    return entity_id


@app.command("path")
def path_command(
    start: Annotated[str, typer.Argument(metavar="FROM", help="Entity id, type:value or value.")],
    end: Annotated[str, typer.Argument(metavar="TO", help="Entity id, type:value or value.")],
    case: Annotated[
        str | None, typer.Option("--case", help="Only this investigation's evidence.")
    ] = None,
    max_depth: Annotated[int, typer.Option("--max-depth", min=1, max=6)] = 4,
    json_output: JsonOption = False,
) -> None:
    """Shortest paths between two entities (relationships read either way)."""
    use_json(json_output)
    runtime = load_runtime()

    async def run() -> dict[str, Any]:
        async with open_database(runtime) as database, database.session() as session:
            first, second = await _entity(session, start), await _entity(session, end)
            found = await graph.paths(
                session,
                OPERATOR,
                first,
                second,
                graph.GraphQuery(depth=max_depth, case_only=case is not None),
                case_id=case,
            )
            return {
                "paths": found.paths,
                "graph": found.graph.as_dict(),
                "explored": found.explored,
                "limited": found.limited,
            }

    data = run_async(run())
    if json_output:
        emit_json({"ok": True, **data})
        return
    if not data["paths"]:
        console.print(f"No path of at most {max_depth} relationships joins them.")
        return
    labels = {node["id"]: node["label"] for node in data["graph"]["nodes"]}
    edges = {edge["id"]: edge for edge in data["graph"]["edges"]}
    for number, path in enumerate(data["paths"], start=1):
        parts = [escape(labels[path[0]])]
        for index in range(1, len(path), 2):
            edge = edges[path[index]]
            arrow = "→" if edge["source"] == path[index - 1] else "←"
            parts.append(f"{arrow} {edge['label']} ({edge['status']}) {arrow}")
            parts.append(escape(labels[path[index + 1]]))
        console.print(f"  {number}. " + " ".join(parts))
