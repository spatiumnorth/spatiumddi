"""Which blocklist rows a DNS server can load (#6418).

Every list a server applies ends up in one policy zone (BIND9) or one import
call (Technitium), and either refuses the whole of it for one name it cannot
parse. A control plane from #6418 on stores only names and leaves older rows
out of the bundle; an older one, and a bundle cached from it, sends them as
they are, so the agent leaves them out too. The rule is that of the control
plane's ``app.core.blocklist_names.render_name``; keep the two in step.
"""

from __future__ import annotations

import re

_MAX_NAME_LEN = 253
_PLAIN_RE = re.compile(r"[A-Za-z0-9_*-]{1,63}(?:\.[A-Za-z0-9_*-]{1,63})*\Z")
_UNLOADABLE_RE = re.compile(r'[\s;()"\\\x00-\x1f\x7f-\x9f]')


def max_rendered_length(rpz_zone_name: str) -> int:
    """The longest entry that fits under ``rpz_zone_name``, ``*.`` twin
    included (a name is 255 octets on the wire at most)."""
    return 250 - len(rpz_zone_name.rstrip("."))


def render_name(stored: str, max_len: int = _MAX_NAME_LEN) -> str | None:
    """The owner name to render for ``stored``, or None to leave it out."""
    name = stored.rstrip(".")
    if len(name) <= max_len and _PLAIN_RE.match(name):
        return name
    if _UNLOADABLE_RE.search(name):
        return None
    if not name.isascii():
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if not name or len(name) > max_len or name.startswith("$") or name == "@":
        return None
    if any(not label or len(label) > 63 for label in name.split(".")):
        return None
    return name


def exception_name(stored: str) -> str:
    """A stored exception without its ``*.``: an exception always covers the
    name and everything under it."""
    name = stored.rstrip(".")
    while name.startswith("*."):
        name = name[2:]
    return name
