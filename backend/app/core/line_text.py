"""Stored or printed text held to one line and to a length.

For values a person or an outside system chose that end up in a column or a
table cell: a line break or control character in them becomes a space, and a
character PostgreSQL cannot hold becomes U+FFFD.
"""

from __future__ import annotations

import re

# C0 controls (line breaks and tabs included), DEL, C1 and the two Unicode
# line / paragraph separators.
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
# NUL and lone surrogates: an INSERT carrying one fails.
_UNSTORABLE = re.compile(r"[\x00\ud800-\udfff]")


def storable(value: str) -> str:
    """``value`` with only what the database cannot hold replaced."""
    return _UNSTORABLE.sub("\ufffd", value)


def is_storable(value: str) -> bool:
    return _UNSTORABLE.search(value) is None


def one_line(value: str) -> str:
    """``value`` as one storable line."""
    return storable(_CONTROL_CHARS.sub(" ", value))


def clip(value: str, limit: int) -> str:
    """``value`` cut to ``limit`` characters, the cut marked with an ellipsis."""
    return value if len(value) <= limit else value[: limit - 1] + "\u2026"
