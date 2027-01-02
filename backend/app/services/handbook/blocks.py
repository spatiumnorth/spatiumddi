"""The handbook's block model. Both renderers read these and nothing else.

Every string here is data, not markup: each renderer escapes it for its own
format.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

ChapterState = Literal["included", "empty", "no_permission", "module_off", "not_selected"]


@dataclass
class Heading:
    text: str
    level: int = 3


@dataclass
class Paragraph:
    text: str
    muted: bool = False


@dataclass
class KeyValues:
    """``Label: value`` pairs run together in one paragraph."""

    items: list[tuple[str, str]]


@dataclass
class Table:
    header: list[str]
    rows: list[list[str]]
    #: Column width weights; equal when empty.
    weights: list[float] = field(default_factory=list)
    #: Columns holding addresses or CIDRs, set in a monospace face.
    mono: tuple[int, ...] = ()


@dataclass
class Steps:
    """Numbered steps."""

    items: list[str]


@dataclass
class Callout:
    text: str
    tone: Literal["info", "danger"] = "info"


@dataclass
class Stats:
    """The big figures on the cover: (value, label)."""

    items: list[tuple[str, str]]


Block = Heading | Paragraph | KeyValues | Table | Steps | Callout | Stats


@dataclass
class Section:
    """A part of a chapter that the zip export writes to its own file."""

    slug: str
    blocks: list[Block]


@dataclass
class Chapter:
    key: str
    title: str
    state: ChapterState = "included"
    blocks: list[Block] = field(default_factory=list)
    #: Per-site parts, appended after ``blocks``.
    sections: list[Section] = field(default_factory=list)
    #: Short figure for the chapter list ("3 sites"), and for no_permission
    #: or module_off the reason.
    count_label: str = ""
    reason: str = ""
    #: Parts left out of an included chapter because the caller may not read
    #: them, e.g. "network devices (needs read on manage_network_devices)".
    omitted: list[str] = field(default_factory=list)

    @property
    def printed(self) -> bool:
        return self.state in ("included", "empty")

    def all_blocks(self) -> list[Block]:
        out = list(self.blocks)
        for section in self.sections:
            out.extend(section.blocks)
        return out


@dataclass
class Document:
    title: str
    footer: str
    scope_label: str
    cover: list[Block]
    chapters: list[Chapter]
    totals: dict[str, int | None]
    redacted: int = 0
