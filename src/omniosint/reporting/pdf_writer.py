"""Writes a report document as a PDF, with no third-party library.

A deliberately small writer: A4 pages, the standard Helvetica and Courier
fonts (which every PDF reader has, so nothing is embedded), headings,
paragraphs, fact lists and tables that continue across pages with their
header repeated. Text is encoded as Windows-1252, the encoding the standard
fonts support: characters outside it (for example Cyrillic or CJK names) are
written as "?". The HTML and JSON formats keep every character, and the PDF
says so on its first page when characters were replaced.
"""

from __future__ import annotations

import zlib
from dataclasses import dataclass, field
from typing import Any

from omniosint.reporting.types import TLP_LEVELS

PAGE_WIDTH = 595.28
PAGE_HEIGHT = 841.89
MARGIN = 50.0
CONTENT_WIDTH = PAGE_WIDTH - 2 * MARGIN
TOP = PAGE_HEIGHT - MARGIN - 14
BOTTOM = MARGIN + 18

# Advance widths (1/1000 em) of Helvetica and Helvetica-Bold for ASCII 32-126,
# from the Adobe font metrics of the standard fonts.
_HELVETICA = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
    1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
    333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
    556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
]  # fmt: skip
_HELVETICA_BOLD = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
    975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
    333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611,
    611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
]  # fmt: skip
_FONTS = {"F1": ("Helvetica", _HELVETICA), "F2": ("Helvetica-Bold", _HELVETICA_BOLD)}
_MONO = "F3"  # Courier: every glyph 600/1000 em

_TLP_RGB = {
    "clear": (1.0, 1.0, 1.0),
    "green": (0.2, 1.0, 0.0),
    "amber": (1.0, 0.753, 0.0),
    "red": (1.0, 0.169, 0.169),
}


def encode(text: str) -> bytes:
    return text.encode("cp1252", errors="replace")


def text_width(text: str, font: str, size: float) -> float:
    if font == _MONO:
        return len(encode(text)) * 0.6 * size
    widths = _FONTS[font][1]
    total = 0
    for byte in encode(text):
        total += widths[byte - 32] if 32 <= byte <= 126 else 556
    return total * size / 1000


def wrap(text: str, font: str, size: float, width: float) -> list[str]:
    """``text`` broken into lines no wider than ``width`` (long words are split)."""
    lines: list[str] = []
    for paragraph in str(text).splitlines() or [""]:
        current = ""
        for word in paragraph.split(" "):
            candidate = f"{current} {word}" if current else word
            if text_width(candidate, font, size) <= width:
                current = candidate
                continue
            if current:
                lines.append(current)
            while text_width(word, font, size) > width and len(word) > 1:
                cut = len(word)
                while cut > 1 and text_width(word[:cut], font, size) > width:
                    cut -= 1
                lines.append(word[:cut])
                word = word[cut:]
            current = word
        lines.append(current)
    return lines


def _string(text: str) -> bytes:
    raw = encode(text)
    return b"(" + raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)") + b")"


@dataclass
class _Page:
    ops: list[bytes] = field(default_factory=list)


class _Layout:
    def __init__(self, title: str, tlp: str | None) -> None:
        self.title = title
        self.tlp = tlp if tlp in TLP_LEVELS else None
        self.pages: list[_Page] = []
        self.y = 0.0
        self.replaced = False
        self.new_page()

    # ------------------------------------------------------------ primitives
    def new_page(self) -> None:
        self.pages.append(_Page())
        self.y = TOP

    @property
    def page(self) -> _Page:
        return self.pages[-1]

    def ensure(self, height: float) -> None:
        if self.y - height < BOTTOM:
            self.new_page()

    def text(self, x: float, y: float, text: str, font: str = "F1", size: float = 10) -> None:
        if encode(text).count(b"?") > text.count("?"):
            self.replaced = True
        self.page.ops.append(
            b"BT /%s %.2f Tf %.2f %.2f Td %s Tj ET" % (font.encode(), size, x, y, _string(text))
        )

    def rect(self, x: float, y: float, w: float, h: float, rgb: tuple[float, float, float]) -> None:
        self.page.ops.append(b"%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f 0 g" % (*rgb, x, y, w, h))

    def line(self, x1: float, y1: float, x2: float, y2: float, grey: float = 0.8) -> None:
        self.page.ops.append(b"%.2f G 0.5 w %.2f %.2f m %.2f %.2f l S 0 G" % (grey, x1, y1, x2, y2))

    # ------------------------------------------------------------ blocks
    def heading(self, text: str, size: float) -> None:
        lines = wrap(text, "F2", size, CONTENT_WIDTH)
        self.ensure(len(lines) * size * 1.3 + 30)
        self.y -= size * 0.6
        for line in lines:
            self.y -= size * 1.25
            self.text(MARGIN, self.y, line, "F2", size)
        if size >= 13:
            self.y -= 4
            self.line(MARGIN, self.y, MARGIN + CONTENT_WIDTH, self.y)
        self.y -= 6

    def paragraph(
        self, text: str, *, font: str = "F1", size: float = 10, indent: float = 0.0
    ) -> None:
        leading = size * 1.35
        for line in wrap(text, font, size, CONTENT_WIDTH - indent):
            self.ensure(leading)
            self.y -= leading
            self.text(MARGIN + indent, self.y, line, font, size)
        self.y -= 4

    def notice(self, text: str, indent: float = 0.0) -> None:
        lines = wrap(text, "F1", 9.5, CONTENT_WIDTH - indent - 14)
        height = len(lines) * 12.8 + 8
        self.ensure(height + 4)
        self.rect(MARGIN + indent, self.y - height, CONTENT_WIDTH - indent, height, (1, 0.97, 0.77))
        self.rect(MARGIN + indent, self.y - height, 3, height, (0.75, 0.53, 0.0))
        self.y -= 4
        for line in lines:
            self.y -= 12.8
            self.text(MARGIN + indent + 10, self.y, line, "F1", 9.5)
        self.y -= 10

    def facts(self, items: list[list[str]], indent: float = 0.0) -> None:
        label_width = min(
            150.0, max((text_width(label, "F1", 9.5) for label, _ in items), default=60) + 12
        )
        for label, value in items:
            lines = wrap(value, "F1", 9.5, CONTENT_WIDTH - indent - label_width)
            self.ensure(13)
            first = True
            for line in lines:
                self.ensure(13)
                self.y -= 13
                if first:
                    self.text(MARGIN + indent, self.y, label, "F1", 9.5)
                    first = False
                self.text(MARGIN + indent + label_width, self.y, line, "F1", 9.5)
        self.y -= 6

    def table(
        self, columns: list[str], rows: list[list[str]], mono: set[int], indent: float = 0.0
    ) -> None:
        size = 8.5
        width = CONTENT_WIDTH - indent
        count = len(columns)

        def font(index: int) -> str:
            return _MONO if index in mono else "F1"

        natural = []
        for index in range(count):
            longest = max(
                [text_width(columns[index], "F2", size)]
                + [text_width(str(row[index]), font(index), size) for row in rows[:200]]
            )
            natural.append(min(max(longest, 30.0), width * 0.6) + 8)
        scale = width / sum(natural)
        widths = [value * scale for value in natural]

        def draw_header() -> None:
            lines = [wrap(column, "F2", size, widths[i] - 6) for i, column in enumerate(columns)]
            height = max(len(item) for item in lines) * 11 + 6
            self.ensure(height + 12)
            self.rect(MARGIN + indent, self.y - height, width, height, (0.965, 0.973, 0.98))
            x = MARGIN + indent
            for i, column_lines in enumerate(lines):
                for n, line in enumerate(column_lines):
                    self.text(x + 3, self.y - 10 - n * 11, line, "F2", size)
                x += widths[i]
            self.y -= height

        draw_header()
        for row in rows:
            lines = [wrap(str(cell), font(i), size, widths[i] - 6) for i, cell in enumerate(row)]
            height = max(len(item) for item in lines) * 11 + 5
            if self.y - height < BOTTOM:
                self.new_page()
                draw_header()
            x = MARGIN + indent
            for i, cell_lines in enumerate(lines):
                for n, line in enumerate(cell_lines):
                    self.text(x + 3, self.y - 10 - n * 11, line, font(i), size)
                x += widths[i]
            self.y -= height
            self.line(MARGIN + indent, self.y, MARGIN + indent + width, self.y, grey=0.85)
        self.y -= 8

    def block(self, block: dict[str, Any], indent: float = 0.0) -> None:
        kind = block["kind"]
        if kind == "paragraph":
            self.paragraph(block["text"], indent=indent)
        elif kind == "notice":
            self.notice(block["text"], indent)
        elif kind == "facts":
            if block["items"]:
                self.facts(block["items"], indent)
        elif kind == "table":
            self.table(block["columns"], block["rows"], set(block.get("mono", [])), indent)
        elif kind == "refs":
            self.paragraph(f"{block['label']}: {', '.join(block['refs'])}", indent=indent)
        elif kind == "item":
            self.ensure(40)
            self.y -= 4
            self.paragraph(block["title"], font="F2", size=10.5, indent=indent)
            if block["badges"]:
                self.y += 3
                self.paragraph(" · ".join(block["badges"]), size=8.5, indent=indent)
            for child in block["blocks"]:
                self.block(child, indent + 12)
            self.y -= 4

    # ------------------------------------------------------------ page furniture
    def furniture(self, generated: str) -> None:
        total = len(self.pages)
        for number, page in enumerate(self.pages, start=1):
            extra = []
            if self.tlp:
                label = f"TLP:{self.tlp.upper()}"
                w = text_width(label, "F2", 9) + 12
                for y in (PAGE_HEIGHT - MARGIN + 4, MARGIN - 30):
                    extra.append(
                        b"0 0 0 rg %.2f %.2f %.2f 14 re f" % (PAGE_WIDTH - MARGIN - w, y, w)
                    )
                    extra.append(
                        b"%.3f %.3f %.3f rg BT /F2 9 Tf %.2f %.2f Td %s Tj ET 0 g"
                        % (*_TLP_RGB[self.tlp], PAGE_WIDTH - MARGIN - w + 6, y + 4, _string(label))
                    )
            footer = f"{self.title} · page {number} of {total} · generated {generated}"
            footer_lines = wrap(footer, "F1", 7.5, CONTENT_WIDTH - 90)
            extra.append(
                b"0.35 g BT /F1 7.5 Tf %.2f %.2f Td %s Tj ET 0 g"
                % (MARGIN, MARGIN - 26, _string(footer_lines[0]))
            )
            page.ops = extra + page.ops


def _pdf_date(iso: str) -> str:
    digits = "".join(ch for ch in iso[:19] if ch.isdigit())
    return f"D:{digits}Z"


def write_pdf(document: dict[str, Any]) -> bytes:
    report = document["report"]
    layout = _Layout(report["title"], report["options"].get("tlp"))
    if report.get("organisation"):
        layout.paragraph(str(report["organisation"]).upper(), size=8.5)
    layout.heading(report["title"], 18)
    layout.paragraph(
        f"{report['type_title']} · generated {report['generated_at']} by "
        f"{report['generated_by']} with OmniOSINT {report['app_version']}",
        size=9,
    )
    for text in document["notices"]:
        layout.notice(text)
    for section in document["sections"]:
        layout.heading(section["title"], 14)
        for block in section["blocks"]:
            layout.block(block)
    layout.y -= 8
    layout.paragraph(
        "Evidence references (E1, E2, ...) resolve to the evidence identifiers and content "
        "hashes listed in the evidence register and the JSON form of this report.",
        size=8.5,
    )
    if layout.replaced:
        layout.pages[0].ops.insert(
            0,
            b"BT /F1 8 Tf %.2f %.2f Td %s Tj ET"
            % (
                MARGIN,
                PAGE_HEIGHT - MARGIN + 6,
                _string(
                    "Some characters cannot be shown in PDF's standard fonts and appear as ?; "
                    "the HTML and JSON forms keep them."
                ),
            ),
        )
    layout.furniture(report["generated_at"])
    return _serialise(layout, report)


def _serialise(layout: _Layout, report: dict[str, Any]) -> bytes:
    objects: list[bytes] = []

    def add(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    catalog = add(b"")  # filled in below
    pages_id = add(b"")
    fonts = {
        "F1": add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
        ),
        "F2": add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold "
            b"/Encoding /WinAnsiEncoding >>"
        ),
        "F3": add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"
        ),
    }
    resources = b"<< /Font << %s >> >>" % b" ".join(
        b"/%s %d 0 R" % (name.encode(), number) for name, number in fonts.items()
    )
    page_ids = []
    for page in layout.pages:
        stream = zlib.compress(b"\n".join(page.ops))
        content = add(
            b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream)
            + stream
            + b"\nendstream"
        )
        page_ids.append(
            add(
                b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %.2f %.2f] "
                b"/Resources %s /Contents %d 0 R >>"
                % (pages_id, PAGE_WIDTH, PAGE_HEIGHT, resources, content)
            )
        )
    objects[pages_id - 1] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (
        b" ".join(b"%d 0 R" % number for number in page_ids),
        len(page_ids),
    )
    objects[catalog - 1] = b"<< /Type /Catalog /Pages %d 0 R >>" % pages_id
    info = add(
        b"<< /Title %s /Producer %s /Creator (OmniOSINT) /CreationDate %s >>"
        % (
            _string(report["title"]),
            _string(f"OmniOSINT {report['app_version']}"),
            _string(_pdf_date(report["generated_at"])),
        )
    )

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for offset in offsets:
        out += b"%010d 00000 n \n" % offset
    out += b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1,
        catalog,
        info,
        xref,
    )
    return bytes(out)
