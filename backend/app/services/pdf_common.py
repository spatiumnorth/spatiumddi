"""reportlab helpers shared by the PDF exports (IPAM #82, handbook #6031).

A "Page N of M" canvas and the one table style, so the documents an operator
prints look like each other.
"""

from __future__ import annotations

from typing import Any

from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas as pdfcanvas
from reportlab.platypus import Table, TableStyle

HEADER_BG = colors.HexColor("#1f2937")
ROW_ALT = colors.HexColor("#f3f4f6")
GRIDLINE = colors.HexColor("#d1d5db")
MUTED = colors.HexColor("#6b7280")


class NumberedCanvas(pdfcanvas.Canvas):
    """Canvas that stamps "Page N of M" once the total is known.

    reportlab streams pages, so on the first pass the total page count
    doesn't exist yet. The standard fix, used here: buffer each page's
    state, then on ``save()`` replay them with the total in hand. Without
    it a footer can only say "Page 3", which tells a reader holding a
    printout nothing about whether they're missing page 4.

    ``footer_font`` must be a font that can draw ``footer_left``.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._footer_left: str = kwargs.pop("footer_left", "")
        self._footer_font: str = kwargs.pop("footer_font", "Helvetica")
        super().__init__(*args, **kwargs)
        self._saved: list[dict[str, Any]] = []

    def showPage(self) -> None:  # noqa: N802 — reportlab's API casing
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total = len(self._saved)
        for state in self._saved:
            self.__dict__.update(state)
            self._draw_footer(total)
            super().showPage()
        super().save()

    def _draw_footer(self, total: int) -> None:
        self.setFont(self._footer_font, 7.5)
        self.setFillColor(MUTED)
        width, _ = self._pagesize
        self.drawString(0.75 * inch, 0.5 * inch, self._footer_left)
        if self._footer_font != "Helvetica":
            self.setFont("Helvetica", 7.5)
        self.drawRightString(
            width - 0.75 * inch,
            0.5 * inch,
            f"Page {self._pageNumber} of {total}",
        )


def grid(
    header: list[Any],
    rows: list[list[Any]],
    col_widths: list[float],
    *,
    align_right: tuple[int, ...] = (),
) -> Table:
    """Standard table. ``repeatRows=1`` is what keeps the column headers
    on every page — the other half of "stable headers" alongside the
    numbered footer."""
    style: list[Any] = [
        ("BACKGROUND", (0, 0), (-1, 0), HEADER_BG),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT]),
        ("GRID", (0, 0), (-1, -1), 0.25, GRIDLINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]
    for col in align_right:
        style.append(("ALIGN", (col, 1), (col, -1), "RIGHT"))
    t = Table([header, *rows], colWidths=col_widths, repeatRows=1)
    t.setStyle(TableStyle(style))
    return t
