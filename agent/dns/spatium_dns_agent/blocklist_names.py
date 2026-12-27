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

import idna

_MAX_NAME_LEN = 253
_PLAIN_RE = re.compile(r"[A-Za-z0-9_*-]{1,63}(?:\.[A-Za-z0-9_*-]{1,63})*\Z")
_UNLOADABLE_RE = re.compile(r'[\s;()"\\\x00-\x1f\x7f-\x9f]')
_IDN_LABEL_RE = re.compile(r"(?!-)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\Z")


#: A last label BIND reads, in a policy zone, as a trigger on the client's
#: address, the answer or the name server, not on the name asked for.
_TRIGGER_LABELS = frozenset({"rpz-client-ip", "rpz-ip", "rpz-nsdname", "rpz-nsip"})


def _is_trigger(name: str) -> bool:
    return name.rsplit(".", 1)[-1].lower() in _TRIGGER_LABELS


def max_rendered_length(rpz_zone_name: str) -> int:
    """The longest entry that fits under ``rpz_zone_name``, ``*.`` twin
    included (a name is 255 octets on the wire at most)."""
    return 250 - len(rpz_zone_name.rstrip("."))


def render_name(stored: str, max_len: int = _MAX_NAME_LEN) -> str | None:
    """The owner name to render for ``stored``, or None to leave it out."""
    name = stored.rstrip(".")
    if _is_trigger(name):
        return None
    if len(name) <= max_len and _PLAIN_RE.match(name):
        return name
    if _UNLOADABLE_RE.search(name):
        return None
    if not name.isascii():
        try:
            name = ".".join(
                label if label.isascii() else _a_label(label) for label in name.split(".")
            )
        except ValueError:
            return None
    if not name or len(name) > max_len or name.startswith("$") or name == "@":
        return None
    # Asked again: the A-label form folds look-alike letters into ASCII.
    if _is_trigger(name):
        return None
    if any(not label or len(label) > 63 for label in name.split(".")):
        return None
    return name


def _a_label(label: str) -> str:
    """A non-ASCII label as the control plane encodes it (IDNA2008, UTS 46).
    Python's ``idna`` codec is IDNA2003: it spells some names differently, and
    folds a full-width ``;`` or ``(`` into the zone file's own syntax."""
    encoded = idna.encode(label, uts46=True).decode("ascii")
    if not _IDN_LABEL_RE.match(encoded):
        raise ValueError(f"not a DNS label: {encoded}")
    return encoded.lower()


def exception_name(stored: str) -> str:
    """A stored exception without its ``*.``: an exception always covers the
    name and everything under it."""
    name = stored.rstrip(".")
    while name.startswith("*."):
        name = name[2:]
    return name
