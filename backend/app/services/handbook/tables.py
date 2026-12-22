"""Small builders the chapters share: capped tables, counts, truncation."""

from __future__ import annotations

from typing import Any

from app.services.handbook import strings
from app.services.handbook.blocks import Block, Paragraph, Table

#: No single table prints more rows than this; the page says how many more.
ROW_CAP = 2000
#: Longest table cell, and longest free-text note, before it is cut.
CELL_CAP = 200
NOTE_CAP = 4000


def cut(value: Any, limit: int = CELL_CAP) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def one_line(value: Any, limit: int = CELL_CAP) -> str:
    return cut(" ".join(str(value or "").split()), limit)


def plural(count: int, noun: str, many: str | None = None) -> str:
    return f"{count:,} {noun if count == 1 else (many or noun + 's')}"


def names(values: list[str], limit: int = 20, width: int | None = None) -> str:
    """A comma list, cut off with "and N more" after ``limit`` names, or
    sooner to stay within ``width`` characters."""
    shown: list[str] = []
    length = 0
    for value in values[:limit]:
        item = cut(value, 80)
        length += len(item) + 2
        # Room for the "and N more." that would follow.
        if width is not None and shown and length > width - 20:
            break
        shown.append(item)
    text = ", ".join(shown)
    if len(values) > len(shown):
        text += ", " + strings.MORE_ROWS.format(count=f"{len(values) - len(shown):,}")
    return text


def capped(
    header: list[str],
    rows: list[list[str]],
    *,
    weights: list[float] | None = None,
    mono: tuple[int, ...] = (),
    cap: int = ROW_CAP,
) -> list[Block]:
    """The table, and a line saying what was left out when it is over ``cap``."""
    if not rows:
        return []
    out: list[Block] = [
        Table(
            header=header,
            rows=[[cut(c) for c in row] for row in rows[:cap]],
            weights=weights or [],
            mono=mono,
        )
    ]
    if len(rows) > cap:
        out.append(
            Paragraph(
                strings.TABLE_CAPPED.format(shown=f"{cap:,}", count=f"{len(rows) - cap:,}"),
                muted=True,
            )
        )
    return out
