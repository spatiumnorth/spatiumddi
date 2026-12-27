"""The served form of a record's value (#6749, #6797).

The control plane stores a target typed with a letter outside ASCII in its
``xn--`` form, but a row stored before it did reaches the bundle as typed, and
a zone file line written with it is served as raw bytes. The rule is that of
the control plane's ``app.core.dns_names.dns_form_target`` (IDNA2008 with
UTS 46); keep the two in step.
"""

from __future__ import annotations

import re

import idna

_WHOLE_VALUE_NAME_TYPES = frozenset({"CNAME", "NS", "PTR", "DNAME", "ALIAS"})
_LAST_TOKEN_NAME_TYPES = frozenset({"MX", "SRV", "NAPTR"})
_LAST_TOKEN_RE = re.compile(
    r"^(?P<head>(?:.*\s)?)(?P<name>\S+)(?P<tail>\s*)\Z", re.DOTALL
)
_SVCB_TARGET_RE = re.compile(
    r"^(?P<head>\s*\d+\s+)(?P<name>[^\s\"=]+)(?P<tail>.*)\Z", re.DOTALL
)


def _target_parts(rtype: str, value: str) -> tuple[str, str, str]:
    if rtype in _WHOLE_VALUE_NAME_TYPES:
        name = value.strip()
        start = value.find(name)
        return value[:start], name, value[start + len(name) :]
    pattern = None
    if rtype in _LAST_TOKEN_NAME_TYPES:
        pattern = _LAST_TOKEN_RE
    elif rtype in ("SVCB", "HTTPS"):
        pattern = _SVCB_TARGET_RE
    m = pattern.match(value) if pattern else None
    if m is None or m["name"].startswith('"'):
        return value, "", ""
    return m["head"], m["name"], m["tail"]


def dns_form_target(rtype: str, value: str) -> str:
    """``value`` with its target name in DNS form. ASCII labels, their case
    and a final dot stay as written; a name the codec refuses is unchanged."""
    if value.isascii():
        return value
    rtype = rtype.upper()
    before, name, after = _target_parts(rtype, value)
    # A wide space (U+3000) around a whole-value name would be served as
    # part of it.
    if rtype in _WHOLE_VALUE_NAME_TYPES:
        before = before if before.isascii() else ""
        after = after if after.isascii() else ""
    if name.isascii():
        return f"{before}{name}{after}" if name else value
    try:
        name = ".".join(
            label if label.isascii() else idna.encode(label, uts46=True).decode("ascii")
            for label in name.split(".")
        )
    except idna.IDNAError:
        return value
    return f"{before}{name}{after}"


def split_inline_numbers(rtype: str, value: str) -> tuple[str, dict[str, int]]:
    """An MX / SRV value that holds its numbers (``10 mail.example.com.``), as
    the target and the numbers. They win over the record's own fields, as in
    the zone file BIND9 writes. Any other value comes back with no numbers.
    The rule is that of the control plane's ``canonical_record_fields``.
    """
    names = {"MX": ("priority",), "SRV": ("priority", "weight", "port")}.get(rtype)
    tokens = value.split()
    if names is None or len(tokens) != len(names) + 1:
        return value, {}
    numbers = tokens[:-1]
    if not all(t.isascii() and t.isdigit() and int(t) <= 65535 for t in numbers):
        return value, {}
    return tokens[-1], {n: int(t) for n, t in zip(names, numbers, strict=True)}
