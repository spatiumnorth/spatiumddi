"""PDF rendering of a handbook, with reportlab as the other exports are.

Text comes from operators, so two things matter here. ``Paragraph`` parses
markup, so every string is escaped before it gets there. And the built-in
Helvetica covers Western European text only: Japanese, Chinese and Korean are
set in reportlab's CID fonts (not embedded; the viewer supplies the glyphs),
Greek, Cyrillic and other left-to-right alphabets in an embedded DejaVu Sans
where it is installed, and anything left prints as ``?`` and is counted on the
cover instead of disappearing.

Synchronous: the caller runs it on a worker thread.
"""

from __future__ import annotations

import io
import unicodedata
from functools import cache
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, LETTER
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.cidfonts import UnicodeCIDFont
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    CondPageBreak,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.services.handbook import blocks as b
from app.services.handbook import strings
from app.services.handbook.markdown import numbered
from app.services.pdf_common import GRIDLINE, MUTED, NumberedCanvas, grid

PAGE_SIZES = {"letter": LETTER, "a4": A4}
_MARGIN = 0.75 * inch
_INK = colors.HexColor("#0f172a")

_JAPANESE = "HeiseiKakuGo-W5"
_CHINESE = "STSong-Light"
_KOREAN = "HYSMyeongJo-Medium"

_STYLES = {
    "title": ParagraphStyle("title", fontName="Helvetica-Bold", fontSize=18, leading=23),
    "h2": ParagraphStyle(
        "h2", fontName="Helvetica-Bold", fontSize=15, leading=20, spaceAfter=8, textColor=_INK
    ),
    "h3": ParagraphStyle(
        "h3", fontName="Helvetica-Bold", fontSize=11.5, leading=15, spaceBefore=8, spaceAfter=5
    ),
    "h4": ParagraphStyle(
        "h4", fontName="Helvetica-Bold", fontSize=9.5, leading=13, spaceBefore=4, spaceAfter=4
    ),
    "body": ParagraphStyle(
        "body", fontName="Helvetica", fontSize=9.5, leading=13.5, spaceAfter=6, textColor=_INK
    ),
    "muted": ParagraphStyle(
        "muted", fontName="Helvetica", fontSize=8.5, leading=12, spaceAfter=6, textColor=MUTED
    ),
    "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=8, leading=9.6),
    "figure": ParagraphStyle("figure", fontName="Helvetica-Bold", fontSize=17, leading=21),
    "label": ParagraphStyle(
        "label", fontName="Helvetica", fontSize=7.5, leading=9.5, textColor=MUTED
    ),
}


@cache
def _cid(name: str) -> str:
    pdfmetrics.registerFont(UnicodeCIDFont(name))
    return name


#: Where the distributions put DejaVu (the image installs fonts-dejavu-core).
_DEJAVU_DIRS = ("/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu-sans-fonts")


@cache
def unicode_font() -> str | None:
    """DejaVu Sans, registered and embedded as a subset, for Greek, Cyrillic
    and the other left-to-right alphabets Helvetica lacks. ``None`` where the
    font is not installed."""
    for directory in _DEJAVU_DIRS:
        path = Path(directory) / "DejaVuSans.ttf"
        if path.is_file():
            pdfmetrics.registerFont(TTFont("DejaVuSans", str(path)))
            # One face for bold too: table headers are fixed Latin strings.
            pdfmetrics.registerFontFamily("DejaVuSans", normal="DejaVuSans", bold="DejaVuSans")
            return "DejaVuSans"
    return None


def _dejavu_draws(char: str) -> bool:
    name = unicode_font()
    if name is None:
        return False
    # Right-to-left and complex scripts need layout reportlab does not do:
    # their glyphs would print in the wrong order or unjoined.
    if unicodedata.bidirectional(char) in ("R", "AL", "AN") or unicodedata.combining(char):
        return False
    return ord(char) in pdfmetrics.getFont(name).face.charToGlyph


def _registered(name: str) -> str:
    """``name``, registered with reportlab (DejaVu already is)."""
    return name if name == "DejaVuSans" else _cid(name)


def _latin(char: str) -> bool:
    try:
        char.encode("cp1252")
    except UnicodeEncodeError:
        return False
    return True


def _font_for(char: str) -> str | None:
    """``""`` for Helvetica / Courier, a CID font name, or ``None`` when
    nothing here has the glyph."""
    if _latin(char):
        return ""
    code = ord(char)
    if 0xAC00 <= code <= 0xD7AF or 0x1100 <= code <= 0x11FF or 0x3130 <= code <= 0x318F:
        return _KOREAN
    if 0x3000 <= code <= 0x30FF or 0xFF00 <= code <= 0xFFEF:
        return _JAPANESE
    if 0x3400 <= code <= 0x9FFF or 0xF900 <= code <= 0xFAFF:
        try:
            char.encode("cp932")
        except UnicodeEncodeError:
            return _CHINESE
        return _JAPANESE
    return unicode_font() if _dejavu_draws(char) else None


class _Text:
    """Turns a string into Paragraph markup, counting what cannot be drawn."""

    def __init__(self) -> None:
        self.unprintable = 0

    def runs(self, value: str) -> list[tuple[str, str]]:
        """``value`` split into ``(font, text)`` runs."""
        if value.isascii():
            return [("", value)]
        out: list[tuple[str, str]] = []
        for char in value:
            if char == "\u2011":
                char = "-"
            font = _font_for(char)
            if font is None:
                self.unprintable += 1
                font, char = "", "?"
            if out and out[-1][0] == font:
                out[-1] = (font, out[-1][1] + char)
            else:
                out.append((font, char))
        return out

    def markup(self, value: str) -> str:
        parts = []
        for font, text in self.runs(value):
            text = escape(text).replace("\n", "<br/>")
            parts.append(f'<font name="{_registered(font)}">{text}</font>' if font else text)
        return "".join(parts)

    def one_font(self, value: str) -> tuple[str, str]:
        """``(font, text)`` for a line drawn straight on the canvas, which
        takes one font: the first CID font the line needs (they cover Latin
        too), Helvetica otherwise."""
        runs = self.runs(value)
        font = next((f for f, _ in runs if f), "")
        return (_registered(font) if font else "Helvetica"), "".join(text for _, text in runs)

    def para(self, value: str, style: str) -> Paragraph:
        return Paragraph(self.markup(value), _STYLES[style])


def _cell(text: _Text, value: str, width: float, mono: bool) -> Any:
    """A plain string when it fits on one line (cheap, and most cells do),
    a wrapping Paragraph otherwise."""
    font = "Courier" if mono else "Helvetica"
    if (
        "\n" not in value
        and all(_latin(c) for c in value)
        and pdfmetrics.stringWidth(value, font, 8) <= width - 12
    ):
        return value
    style = _STYLES["cell"]
    if mono:
        style = ParagraphStyle("cellmono", parent=style, fontName="Courier")
    return Paragraph(text.markup(value), style)


def _fit_header(header: list[str], widths: list[float]) -> list[float]:
    """Widen a column its header does not fit, out of the others' spare room.
    A header is a plain string, so reportlab cuts it off rather than wrap it."""
    need = [pdfmetrics.stringWidth(h, "Helvetica-Bold", 8) + 12 for h in header]
    short = sum(max(n - w, 0) for n, w in zip(need, widths, strict=True))
    spare = sum(max(w - n, 0) for n, w in zip(need, widths, strict=True))
    if not short or short > spare:
        return widths
    return [n if w < n else w - (w - n) * short / spare for n, w in zip(need, widths, strict=True)]


def _data_table(text: _Text, table: b.Table, width: float) -> Table:
    weights = table.weights or [1.0] * len(table.header)
    widths = _fit_header(table.header, [width * w / sum(weights) for w in weights])
    rows = [
        [_cell(text, value, widths[i], i in table.mono) for i, value in enumerate(row)]
        for row in table.rows
    ]
    out = grid(list(table.header), rows, widths)
    if table.mono:
        out.setStyle(TableStyle([("FONTNAME", (i, 1), (i, -1), "Courier") for i in table.mono]))
    return out


def _stats(text: _Text, block: b.Stats, width: float) -> Table:
    per_row = 3 if len(block.items) > 3 else max(len(block.items), 1)
    cells = [[text.para(v, "figure"), text.para(label, "label")] for v, label in block.items]
    cells += [""] * (-len(cells) % per_row)  # type: ignore[list-item]
    rows = [cells[i : i + per_row] for i in range(0, len(cells), per_row)]
    table = Table(rows, colWidths=[width / per_row] * per_row, hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("LINEABOVE", (0, 0), (-1, -1), 1.2, _INK),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    return table


def _callout(text: _Text, block: b.Callout, width: float) -> Table:
    danger = block.tone == "danger"
    table = Table([[text.para(block.text, "body")]], colWidths=[width])
    table.setStyle(
        TableStyle(
            [
                ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#b91c1c") if danger else GRIDLINE),
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, -1),
                    colors.HexColor("#fef2f2" if danger else "#f9fafb"),
                ),
                ("LEFTPADDING", (0, 0), (-1, -1), 9),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ]
        )
    )
    return table


def _flowables(text: _Text, block: b.Block, width: float) -> list[Any]:
    gap = Spacer(1, 0.11 * inch)
    if isinstance(block, b.Heading):
        style = f"h{min(max(block.level, 2), 4)}"
        # Keep a heading with the start of what it heads.
        return [CondPageBreak(1.1 * inch), text.para(block.text, style)]
    if isinstance(block, b.Paragraph):
        return [text.para(block.text, "muted" if block.muted else "body")]
    if isinstance(block, b.KeyValues):
        body = "<br/>".join(f"<b>{text.markup(k)}:</b> {text.markup(v)}" for k, v in block.items)
        return [Paragraph(body, _STYLES["body"])]
    if isinstance(block, b.Table):
        return [_data_table(text, block, width), gap]
    if isinstance(block, b.Steps):
        return [
            Paragraph(f"{n}. {text.markup(item)}", _STYLES["body"])
            for n, item in enumerate(block.items, 1)
        ]
    if isinstance(block, b.Callout):
        return [_callout(text, block, width), gap]
    if isinstance(block, b.Stats):
        return [_stats(text, block, width), gap]
    raise TypeError(f"Unknown handbook block: {type(block).__name__}")


#: A section (a site) with at most this many table rows is not split over two
#: pages; a longer one starts where it is and runs on.
_KEEP_ROWS = 30


def _section(text: _Text, section: b.Section, width: float) -> list[Any]:
    flowables = [f for block in section.blocks for f in _flowables(text, block, width)]
    rows = sum(len(block.rows) for block in section.blocks if isinstance(block, b.Table))
    if rows > _KEEP_ROWS:
        return flowables
    return [KeepTogether([f for f in flowables if not isinstance(f, CondPageBreak)])]


def render_pdf(document: b.Document, page_size: str = "letter") -> bytes:
    size = PAGE_SIZES[page_size]
    width = size[0] - 2 * _MARGIN
    text = _Text()
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=size,
        leftMargin=_MARGIN,
        rightMargin=_MARGIN,
        topMargin=0.7 * inch,
        bottomMargin=_MARGIN,
        title=document.title,
        author="SpatiumDDI",
    )

    cover: list[Any] = [text.para(document.title, "title"), Spacer(1, 0.12 * inch)]
    for block in document.cover:
        cover.extend(_flowables(text, block, width))
    story: list[Any] = []
    for heading, chapter in numbered(document):
        story.append(PageBreak())
        story.append(text.para(heading, "h2"))
        for block in chapter.blocks:
            story.extend(_flowables(text, block, width))
        for section in chapter.sections:
            story.extend(_section(text, section, width))
    footer_font, footer = text.one_font(document.footer)
    # Counted after the whole document is laid out, so it covers every chapter.
    if text.unprintable:
        cover.append(text.para(strings.UNPRINTABLE_NOTE.format(count=text.unprintable), "muted"))

    doc.build(
        cover + story,
        # ``invariant`` keeps reportlab's own timestamp and random id out of
        # the file, so two runs differ only where the text does.
        canvasmaker=lambda *a, **kw: NumberedCanvas(
            *a, footer_left=footer, footer_font=footer_font, **{**kw, "invariant": 1}
        ),
    )
    return buffer.getvalue()
