r"""Hand an archive's plain SQL to ``psql`` in its restricted mode.

``psql`` obeys backslash commands in whatever it reads, and some of them
act on the machine it runs on or move it to another database. An archive's
dump is data from a destination, so it is framed by ``\restrict <key>`` and
``\unrestrict <key>`` with a key made for this run: in between, ``psql``
refuses every other backslash command.

``pg_dump`` frames its own plain dumps the same way, and ``psql`` refuses a
second ``\restrict`` inside the first, so the dump's own pair is left out.
Its ``pg_restore`` script output is framed too and is not passed through here.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterator

_CHUNK_BYTES = 1024 * 1024

# The first line of a dump that is neither blank nor a comment, when it is the
# ``\restrict`` that ``pg_dump`` writes. A comment line's ``\r`` belongs to
# ``[^\n]*`` alone, so each line matches in one way only.
_OWN_RESTRICT = re.compile(rb"\A(?:--[^\n]*\n|\r?\n)*(\\restrict ([A-Za-z0-9]+)\r?\n)")


def _without_own_frame(dump: bytes) -> list[memoryview]:
    """``dump`` minus the pair ``pg_dump`` framed it with, without copying it."""
    view = memoryview(dump)
    opening = _OWN_RESTRICT.match(dump)
    if opening is None:
        return [view]
    start, end = opening.span(1)
    closing = re.compile(rb"^\\unrestrict " + opening.group(2) + rb"\r?\n", re.MULTILINE)
    # ``pg_dump`` writes it last; look for it in the tail only.
    last = closing.search(dump, max(end, len(dump) - 4096))
    if last is None:
        return [view[:start], view[end:]]
    return [view[:start], view[end : last.start()], view[last.end() :]]


def restricted_script(dump: bytes) -> Iterator[bytes]:
    """``dump`` in chunks, framed so that ``psql`` takes SQL and data only."""
    key = secrets.token_hex(32).encode("ascii")
    yield b"\\restrict " + key + b"\n"
    for part in _without_own_frame(dump):
        for offset in range(0, len(part), _CHUNK_BYTES):
            yield bytes(part[offset : offset + _CHUNK_BYTES])
    yield b"\n\\unrestrict " + key + b"\n"
