"""Graph exports: JSON, GraphML and CSV (nodes and edges).

PNG and SVG are drawn by the web interface from what is on screen. Every
format keeps each edge's status, basis, sources and evidence identifiers, so
an export never presents a candidate as confirmed or a simulated node as real.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any
from xml.etree import ElementTree as ET

from omniosint.graph_engine.builder import Graph, GraphFilters

FORMATS = {
    "json": ("application/json", "json"),
    "graphml": ("application/graphml+xml", "graphml"),
    "nodes.csv": ("text/csv", "nodes.csv"),
    "edges.csv": ("text/csv", "edges.csv"),
}

NODE_FIELDS = (
    "id",
    "type",
    "type_label",
    "label",
    "key",
    "seed",
    "simulated",
    "first_seen",
    "last_seen",
    "degree",
    "merged",
)
EDGE_FIELDS = (
    "id",
    "source",
    "target",
    "type",
    "label",
    "status",
    "confirmed",
    "basis",
    "inferred",
    "evidence_count",
    "independent_sources",
    "sources",
    "first_seen",
    "last_seen",
    "simulated",
    "evidence_ids",
    "relationship_ids",
)


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        value = ";".join(
            str(item.get("label", item)) if isinstance(item, dict) else str(item) for item in value
        )
    if hasattr(value, "isoformat"):
        value = value.isoformat()
    text = str(value)
    # Neutralise text a spreadsheet would run as a formula (CSV injection).
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _node_row(node: dict[str, Any]) -> dict[str, Any]:
    return {**node, "merged": node.get("aliases", [])}


def to_csv(rows: list[dict[str, Any]], fields: tuple[str, ...]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(fields)
    for row in rows:
        writer.writerow([_cell(row.get(name)) for name in fields])
    return buffer.getvalue()


def to_graphml(document: dict[str, Any]) -> str:
    ET.register_namespace("", "http://graphml.graphdrawing.org/xmlns")
    ns = "{http://graphml.graphdrawing.org/xmlns}"
    root = ET.Element(f"{ns}graphml")
    for scope, fields in (("node", NODE_FIELDS[1:]), ("edge", EDGE_FIELDS[3:])):
        for name in fields:
            kind = "boolean" if name in ("seed", "simulated", "confirmed", "inferred") else "string"
            if name in ("degree", "evidence_count", "independent_sources"):
                kind = "int"
            ET.SubElement(
                root,
                f"{ns}key",
                {"id": f"{scope}_{name}", "for": scope, "attr.name": name, "attr.type": kind},
            )
    graph = ET.SubElement(root, f"{ns}graph", {"id": "omniosint", "edgedefault": "directed"})
    for node in document["nodes"]:
        element = ET.SubElement(graph, f"{ns}node", {"id": node["id"]})
        row = _node_row(node)
        for name in NODE_FIELDS[1:]:
            data = ET.SubElement(element, f"{ns}data", {"key": f"node_{name}"})
            data.text = _plain(row.get(name))
    for edge in document["edges"]:
        element = ET.SubElement(
            graph,
            f"{ns}edge",
            {"id": edge["id"], "source": edge["source"], "target": edge["target"]},
        )
        for name in EDGE_FIELDS[3:]:
            data = ET.SubElement(element, f"{ns}data", {"key": f"edge_{name}"})
            data.text = _plain(edge.get(name))
    ET.indent(root)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode")


def _plain(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return ";".join(
            str(item.get("label", item)) if isinstance(item, dict) else str(item) for item in value
        )
    if hasattr(value, "isoformat"):
        return str(value.isoformat())
    return str(value)


def export(
    graph: Graph,
    fmt: str,
    *,
    filters: GraphFilters | None = None,
    context: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """The export's text and media type."""
    if fmt not in FORMATS:
        raise ValueError(fmt)
    document = graph.as_dict(filters)
    media, _suffix = FORMATS[fmt]
    if fmt == "json":
        payload = {"format": "omniosint.graph/1", **(context or {}), **document}
        return json.dumps(payload, default=_plain, indent=2, ensure_ascii=False), media
    if fmt == "graphml":
        return to_graphml(document), media
    if fmt == "nodes.csv":
        return to_csv([_node_row(node) for node in document["nodes"]], NODE_FIELDS), media
    return to_csv(document["edges"], EDGE_FIELDS), media
