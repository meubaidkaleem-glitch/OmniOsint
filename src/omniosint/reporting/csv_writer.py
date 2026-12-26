"""Writes a report's main table as CSV.

UTF-8 with a byte-order mark, so spreadsheet programs on Windows read it
correctly. Cells that a spreadsheet would run as a formula (starting with
=, +, -, @, a tab or a carriage return) are prefixed with an apostrophe:
values come from outside sources and must not be executed when opened.
"""

from __future__ import annotations

import csv
import io
from typing import Any

_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def neutralise(value: Any) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


def write_csv(document: dict[str, Any]) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    table = document["csv"]
    writer.writerow([neutralise(column) for column in table["columns"]])
    for row in table["rows"]:
        writer.writerow([neutralise(cell) for cell in row])
    return buffer.getvalue().encode("utf-8-sig")
