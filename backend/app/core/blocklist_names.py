"""What a DNS blocking list may hold (#6418).

Every list a group or view draws on is written into one RPZ zone there, and
named refuses a zone as a whole: one stored line it cannot parse stops every
list of that zone from changing. So the form is checked twice:

* **at input** (:func:`clean_entry_name`, :func:`clean_exception_name`,
  :func:`dedupe_domains`): only a DNS name is stored;
* **at render** (:func:`render_name`): a row stored before that check, or
  written past it (a restore), is left out when named or Technitium could not
  load it. This is deliberately looser than the input rule, so a row that
  loads today keeps blocking.

``spatium_dns_agent.blocklist_names`` applies the render rule on the agent.
"""

from __future__ import annotations

import ipaddress
import re

from app.core.dns_names import MAX_LABEL_LEN, MAX_NAME_LEN, validate_dns_label

#: Nearly every stored name: nothing to look at twice.
_PLAIN_RE = re.compile(r"[a-z0-9_*-]{1,63}(?:\.[a-z0-9_*-]{1,63})*\Z")

#: What breaks (or re-reads) a zone-file line: whitespace, control characters,
#: a comment, a parenthesis, a quote, an escape.
_UNLOADABLE_RE = re.compile(r'[\s;()"\\\x00-\x1f\x7f-\x9f]')

#: A ``#`` or ``!`` comment behind the rest of a pasted line.
_INLINE_COMMENT_RE = re.compile(r"\s+[#!].*\Z")


#: A last label BIND reads, in a policy zone, as a trigger on the client's
#: address, the answer or the name server, not on the name asked for.
_TRIGGER_LABELS = frozenset({"rpz-client-ip", "rpz-ip", "rpz-nsdname", "rpz-nsip"})


def _is_trigger(name: str) -> bool:
    return name.rsplit(".", 1)[-1].lower() in _TRIGGER_LABELS


def max_rendered_length(rpz_zone_name: str) -> int:
    """The longest entry that fits under ``rpz_zone_name``.

    A name is 255 octets on the wire at most, and an entry's owner is the
    entry, its ``*.`` twin included, followed by the policy zone's name.
    """
    return 250 - len(rpz_zone_name.rstrip("."))


def render_name(stored: str, max_len: int = MAX_NAME_LEN) -> str | None:
    """The owner name to render for a stored row, or None to leave it out."""
    name = stored.rstrip(".")
    if _is_trigger(name):
        return None
    if len(name) <= max_len and _PLAIN_RE.match(name):
        return name
    if _UNLOADABLE_RE.search(name):
        return None
    if not name.isascii():
        # Stored as typed, it would load and match no query: clients ask for
        # the A-label.
        try:
            name = ".".join(
                label if label.isascii() else validate_dns_label(label) for label in name.split(".")
            )
        except ValueError:
            return None
    if not name or len(name) > max_len or name.startswith("$") or name == "@":
        return None
    # Asked again: the A-label form folds look-alike letters into ASCII.
    if _is_trigger(name):
        return None
    if any(not label or len(label) > MAX_LABEL_LEN for label in name.split(".")):
        return None
    return name


def exception_name(stored: str) -> str:
    """A stored exception without its ``*.``.

    An exception always covers the name and everything under it, so ``*.name``
    says nothing more than ``name``. Rendered literally it put a second CNAME
    on the owner a ``name`` entry already writes, and named refused the zone.
    """
    name = stored.rstrip(".")
    while name.startswith("*."):
        name = name[2:]
    return name


def _clean(raw: str, *, star: bool) -> str:
    text = raw.strip().lower().strip(".")
    starred = text.startswith("*.")
    body = text[2:] if starred else text
    # ``*.zip`` (every name under a top-level domain) is a name; ``zip`` alone
    # is refused, as it always was.
    if not body or ("." not in body and not starred):
        raise ValueError("Invalid domain")
    if len(text) > MAX_NAME_LEN:
        raise ValueError(
            f"Domain is too long ({len(text)} characters; the maximum is {MAX_NAME_LEN})"
        )
    name = ".".join(validate_dns_label(label, field="domain") for label in body.split("."))
    if _is_ip(name):
        raise ValueError(f"Invalid domain: {name} is an IP address, not a name")
    if _is_trigger(name):
        raise ValueError(f"Invalid domain: {name} ends in a label policy zones reserve")
    full = f"*.{name}" if starred and star else name
    if len(full) > MAX_NAME_LEN:  # an IDN grows in its A-label form
        raise ValueError(
            f"Domain is too long ({len(full)} characters; the maximum is {MAX_NAME_LEN})"
        )
    return full


def clean_entry_name(raw: str) -> str:
    """The form to store for an entry: a name, optionally ``*.``-led (the
    subdomains only, #4037). Raises ``ValueError``."""
    return _clean(raw, star=True)


def clean_exception_name(raw: str) -> str:
    """The form to store for an exception: a name, its ``*.`` taken off (see
    :func:`exception_name`). Raises ``ValueError``."""
    return _clean(raw, star=False)


def _is_ip(token: str) -> bool:
    try:
        ipaddress.ip_address(token)
    except ValueError:
        return False
    return True


def _bulk_line_name(line: str) -> str | None:
    text = line.strip()
    if text.startswith(("#", "!")):
        return None
    parts = _INLINE_COMMENT_RE.sub("", text).split()
    # A hosts-file line, ``0.0.0.0 ads.example.com``: the name is what is
    # listed. With several names behind the address the line is skipped, so
    # that none is dropped without being counted.
    if len(parts) == 2 and _is_ip(parts[0]):
        parts = parts[1:]
    if len(parts) != 1:
        return None
    try:
        return clean_entry_name(parts[0])
    except ValueError:
        return None


def dedupe_domains(domains: list[str]) -> list[str]:
    """The names among pasted lines, lowercased and deduped, in input order.

    A line that is no name is dropped, so the caller counts it as skipped.
    """
    out: dict[str, None] = {}
    for line in domains:
        name = _bulk_line_name(line)
        if name is not None:
            out[name] = None
    return list(out)
