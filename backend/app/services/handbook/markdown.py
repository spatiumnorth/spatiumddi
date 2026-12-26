"""Markdown rendering of a handbook: one file, or a zip of one file per
chapter and per site."""

from __future__ import annotations

import io
import re
import zipfile

from app.services.handbook.blocks import (
    Block,
    Callout,
    Chapter,
    Document,
    Heading,
    KeyValues,
    Paragraph,
    Stats,
    Steps,
    Table,
)

# Characters that start inline markup, HTML, or end a table cell. ``_`` is
# handled apart: between two letters it is literal, and hostnames are full of
# it.
_INLINE = re.compile(r"([\\`*\[\]<>|~]|(?<![^\W_])_|_(?![^\W_]))")
# A line that would read as a heading, list item, quote or rule.
_LINE_START = re.compile(r"^(\s*)([#+\-=]|\d+(?=[.)]))")


def escape(text: str) -> str:
    """``text`` as inline Markdown that prints exactly itself."""
    return _INLINE.sub(r"\\\1", text).replace("&", "&amp;")


def _lines(text: str) -> str:
    """A paragraph of operator text: its line breaks kept, no line able to
    open a block of its own."""
    out = []
    for line in text.split("\n"):
        line = escape(line.strip())
        match = _LINE_START.match(line)
        if match:
            start = match.group(2)
            if start.isdigit():
                line = line[: match.end()] + "\\" + line[match.end() :]
            else:
                line = line[: match.start(2)] + "\\" + line[match.start(2) :]
        out.append(line)
    return "  \n".join(line for line in out if line)


def _cell(text: str, mono: bool) -> str:
    flat = " ".join(text.split())
    if mono and flat and "`" not in flat and "|" not in flat:
        return f"`{flat}`"
    return escape(flat)


def _table(table: Table) -> str:
    def row(cells: list[str]) -> str:
        return "| " + " | ".join(cells) + " |"

    out = [
        row([escape(h) for h in table.header]),
        row(["---"] * len(table.header)),
    ]
    out += [row([_cell(c, i in table.mono) for i, c in enumerate(r)]) for r in table.rows]
    return "\n".join(out)


def render_block(block: Block) -> str:
    if isinstance(block, Heading):
        return f"{'#' * block.level} {escape(' '.join(block.text.split()))}"
    if isinstance(block, Paragraph):
        return _lines(block.text)
    if isinstance(block, KeyValues):
        return "  \n".join(
            f"**{escape(k)}:** {escape(' '.join(v.split()))}" for k, v in block.items
        )
    if isinstance(block, Table):
        return _table(block)
    if isinstance(block, Steps):
        return "\n".join(
            f"{n}. {escape(' '.join(item.split()))}" for n, item in enumerate(block.items, 1)
        )
    if isinstance(block, Callout):
        lead = "**Warning:** " if block.tone == "danger" else ""
        return f"> {lead}{escape(' '.join(block.text.split()))}"
    if isinstance(block, Stats):
        return _table(Table([label for _, label in block.items], [[v for v, _ in block.items]]))
    raise TypeError(f"Unknown handbook block: {type(block).__name__}")


def _join(parts: list[str]) -> str:
    return "\n\n".join(p for p in parts if p) + "\n"


def _cover_parts(document: Document) -> list[str]:
    return [f"# {escape(document.title)}", *(render_block(b) for b in document.cover)]


def render_chapter(chapter: Chapter, heading: str) -> str:
    return _join([f"## {escape(heading)}", *(render_block(b) for b in chapter.all_blocks())])


def numbered(document: Document) -> list[tuple[str, Chapter]]:
    """The printed chapters with their headings, numbered in print order."""
    printed = [c for c in document.chapters if c.printed]
    return [(f"{n}. {c.title}", c) for n, c in enumerate(printed, 1)]


def render_markdown(document: Document) -> str:
    parts = [_join(_cover_parts(document))]
    parts += [render_chapter(chapter, heading) for heading, chapter in numbered(document)]
    return "\n".join(parts)


def render_zip(document: Document) -> bytes:
    """``README.md`` (the cover), one file per chapter, and one per site under
    ``sites/``. Entry dates are fixed, so the archive differs between runs
    only where the text does."""
    files: list[tuple[str, str]] = [("README.md", _join(_cover_parts(document)))]
    for heading, chapter in numbered(document):
        intro = [f"## {escape(heading)}", *(render_block(b) for b in chapter.blocks)]
        files.append((f"{chapter.key}.md", _join(intro)))
        files += [
            (f"sites/{section.slug}.md", _join([render_block(b) for b in section.blocks]))
            for section in chapter.sections
        ]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in files:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, text)
    return buffer.getvalue()
