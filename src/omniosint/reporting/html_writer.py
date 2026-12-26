"""Writes a report document as one self-contained HTML file.

No scripts, no external resources (fonts, images, style sheets): the file can
be opened offline and archived as it is. Every value is escaped. A content
security policy in the file forbids scripts in case it is served later.
"""

from __future__ import annotations

import re
from html import escape
from typing import Any

from omniosint.reporting.types import TLP_LEVELS

_TLP_COLOURS = {
    "clear": ("#ffffff", "#000000"),
    "green": ("#33ff00", "#000000"),
    "amber": ("#ffc000", "#000000"),
    "red": ("#ff2b2b", "#000000"),
}
_REF = re.compile(r"^E\d+$")

_STYLE = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; font: 14px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif;
  color: #1b1f24; background: #ffffff; }
main { max-width: 960px; margin: 0 auto; padding: 32px 40px 64px; }
header.report { border-bottom: 2px solid #1b1f24; padding-bottom: 16px; margin-bottom: 24px; }
header.report .org { font-size: 12px; letter-spacing: .06em; text-transform: uppercase;
  color: #57606a; }
h1 { font-size: 26px; line-height: 1.25; margin: 4px 0 8px; }
h2 { font-size: 19px; margin: 32px 0 12px; padding-bottom: 4px; border-bottom: 1px solid #d0d7de; }
h3 { font-size: 15px; margin: 0; }
p { margin: 8px 0; }
.meta { color: #57606a; font-size: 13px; }
.tlp { display: inline-block; font: 700 12px/1 ui-monospace, Consolas, monospace; padding: 6px 10px;
  background: #000; letter-spacing: .04em; }
.notice { border-left: 4px solid #bf8700; background: #fff8c5; padding: 8px 12px; margin: 8px 0; }
dl.facts { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; margin: 8px 0; }
dl.facts dt { color: #57606a; }
dl.facts dd { margin: 0; overflow-wrap: anywhere; }
table { border-collapse: collapse; width: 100%; margin: 8px 0 12px; font-size: 13px; }
th, td { text-align: left; vertical-align: top; padding: 5px 8px; border-bottom: 1px solid #d0d7de;
  overflow-wrap: anywhere; }
th { background: #f6f8fa; font-weight: 600; }
.mono { font-family: ui-monospace, Consolas, monospace; font-size: 12px; }
.item { border: 1px solid #d0d7de; border-radius: 6px; padding: 12px 16px; margin: 12px 0;
  break-inside: avoid; }
.item .item { margin: 8px 0; background: #f6f8fa; }
.badges { margin: 4px 0 8px; }
.badge { display: inline-block; font-size: 12px; border: 1px solid #d0d7de; border-radius: 10px;
  padding: 0 8px; margin-right: 4px; color: #57606a; }
.refs a { font-family: ui-monospace, Consolas, monospace; margin-right: 6px; }
nav.toc ol { margin: 4px 0; padding-left: 20px; }
footer { margin-top: 40px; padding-top: 12px; border-top: 1px solid #d0d7de; color: #57606a;
  font-size: 12px; }
@media print { main { padding: 0; } a { color: inherit; text-decoration: none; }
  h2 { break-after: avoid; } }
"""


def _e(value: Any) -> str:
    return escape("" if value is None else str(value), quote=True)


def _tlp(level: str | None) -> str:
    if level not in TLP_LEVELS:
        return ""
    colour, background = _TLP_COLOURS[level]
    return (
        f'<span class="tlp" style="color:{colour};background:{background}">'
        f"TLP:{level.upper()}</span>"
    )


def _cell(value: str, mono: bool) -> str:
    if _REF.match(value):
        return f'<td class="mono"><a href="#{_e(value)}">{_e(value)}</a></td>'
    if "," in value and all(_REF.match(part.strip()) for part in value.split(",")):
        links = ", ".join(
            f'<a href="#{_e(part.strip())}">{_e(part.strip())}</a>' for part in value.split(",")
        )
        return f'<td class="mono">{links}</td>'
    return f'<td class="mono">{_e(value)}</td>' if mono else f"<td>{_e(value)}</td>"


def _block(block: dict[str, Any]) -> str:
    kind = block["kind"]
    if kind == "paragraph":
        return f"<p>{_e(block['text'])}</p>"
    if kind == "notice":
        return f'<p class="notice">{_e(block["text"])}</p>'
    if kind == "facts":
        rows = "".join(
            f"<dt>{_e(label)}</dt><dd>{_e(value)}</dd>" for label, value in block["items"]
        )
        return f'<dl class="facts">{rows}</dl>'
    if kind == "table":
        mono = set(block.get("mono", []))
        head = "".join(f"<th>{_e(column)}</th>" for column in block["columns"])
        body = "".join(
            "<tr>" + "".join(_cell(str(cell), i in mono) for i, cell in enumerate(row)) + "</tr>"
            for row in block["rows"]
        )
        return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"
    if kind == "refs":
        links = "".join(f'<a href="#{_e(ref)}">{_e(ref)}</a>' for ref in block["refs"])
        return f'<p class="refs"><span class="meta">{_e(block["label"])}:</span> {links}</p>'
    if kind == "item":
        anchor = f' id="{_e(block["anchor"])}"' if block.get("anchor") else ""
        badges = "".join(f'<span class="badge">{_e(badge)}</span>' for badge in block["badges"])
        inner = "".join(_block(child) for child in block["blocks"])
        return (
            f'<article class="item"{anchor}><h3>{_e(block["title"])}</h3>'
            f'<div class="badges">{badges}</div>{inner}</article>'
        )
    raise ValueError(f"unknown block kind {kind}")


def write_html(document: dict[str, Any]) -> bytes:
    report = document["report"]
    tlp = report["options"].get("tlp")
    sections = document["sections"]
    toc = "".join(
        f'<li><a href="#{_e(section["id"])}">{_e(section["title"])}</a></li>'
        for section in sections
    )
    body = "".join(
        f'<section id="{_e(section["id"])}"><h2>{_e(section["title"])}</h2>'
        + "".join(_block(block) for block in section["blocks"])
        + "</section>"
        for section in sections
    )
    notices = "".join(f'<p class="notice">{_e(text)}</p>' for text in document["notices"])
    organisation = (
        f'<div class="org">{_e(report["organisation"])}</div>' if report.get("organisation") else ""
    )
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="generator" content="OmniOSINT {_e(report["app_version"])}">
<title>{_e(report["title"])}</title>
<style>{_STYLE}</style>
</head>
<body>
<main>
<header class="report">
{organisation}
{_tlp(tlp)}
<h1>{_e(report["title"])}</h1>
<div class="meta">{_e(report["type_title"])} · generated {_e(report["generated_at"])} by
{_e(report["generated_by"])} with OmniOSINT {_e(report["app_version"])}</div>
</header>
{notices}
<nav class="toc"><strong>Contents</strong><ol>{toc}</ol></nav>
{body}
<footer>Generated by OmniOSINT {_e(report["app_version"])} on {_e(report["generated_at"])}.
Evidence references (E1, E2, ...) resolve to the evidence identifiers and content hashes listed
in the evidence register and the JSON form of this report. {_tlp(tlp)}</footer>
</main>
</body>
</html>
"""
    return html.encode("utf-8")
