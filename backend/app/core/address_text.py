"""Checks for address text an operator typed, before it is stored or written out.

Python's ``ipaddress`` accepts an IPv6 zone index (``fe80::1%eth0``) and takes
what follows the ``%`` as the zone without checking that it names an interface.
``str()`` of the parsed value gives it back. So a value that parses as an
address is not always one a config file can hold.

These helpers are the one rule for address text:

* a prefix, an interface address and an address in a list that matches clients
  take no zone index at all;
* the address of a server to talk to may carry one when the address is
  link-local, and then only an interface name: up to 15 of letters, digits,
  ``_``, ``.`` and ``-``.

Both the API boundary (refuse, with a message) and the renderers (leave the
one entry out) use them, because rows stored before the check existed, or
written by another path such as a restore, are still in the database. The
agents and host runners are separate programs and carry their own copies.
"""

from __future__ import annotations

import ipaddress
import re

Address = ipaddress.IPv4Address | ipaddress.IPv6Address
Network = ipaddress.IPv4Network | ipaddress.IPv6Network
Interface = ipaddress.IPv4Interface | ipaddress.IPv6Interface

_ZONE_ID_RE = re.compile(r"[A-Za-z0-9_.\-]{1,15}")


def _refuse_zone(text: str) -> None:
    if "%" in text:
        raise ValueError(f"{text!r}: a zone index (%...) is not accepted here")


def parse_address(text: str, *, zone_ok: bool = False) -> Address:
    """``ipaddress.ip_address`` with the zone index rule.

    ``zone_ok`` is for the address of a server to talk to. Raises
    ``ValueError``.
    """
    address = ipaddress.ip_address(text)
    if "%" not in text:
        return address
    if not zone_ok:
        _refuse_zone(text)
    zone = text.partition("%")[2]
    if not address.is_link_local or not _ZONE_ID_RE.fullmatch(zone):
        raise ValueError(
            f"{text!r}: a zone index is accepted only on a link-local address, as an "
            "interface name of up to 15 letters, digits, '_', '.' or '-'"
        )
    return address


def parse_network(text: str, *, strict: bool = False) -> Network:
    """``ipaddress.ip_network``, refusing a zone index. Raises ``ValueError``."""
    _refuse_zone(text)
    return ipaddress.ip_network(text, strict=strict)


def parse_interface(text: str) -> Interface:
    """``ipaddress.ip_interface``, refusing a zone index. Raises ``ValueError``."""
    _refuse_zone(text)
    return ipaddress.ip_interface(text)


#: ``!``, an IPv6 address, its zone index and a prefix length.
_ZONED_MATCH_RE = re.compile(
    r"\s*(!?)\s*([0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*)%.*?(/[0-9]{1,3})?\s*", re.S
)


def without_zone_index(text: str) -> str:
    """An entry of a list that matches clients, without its zone index.

    BIND 9 loads ``fe80::1%eth0`` there when the interface exists, and then
    matches the address on every link: the zone index is ignored. So the
    address alone matches the same clients. Leaving the entry out would not:
    a negated one is what keeps a client out. Text that holds no IPv6 address
    is returned as it is.
    """
    match = _ZONED_MATCH_RE.fullmatch(text) if "%" in text else None
    if match is None:
        return text
    bang, address, length = match.groups(default="")
    try:
        ipaddress.ip_network(address + length, strict=False)
    except ValueError:
        return text
    return f"{bang}{address}{length}"


__all__ = ["parse_address", "parse_interface", "parse_network", "without_zone_index"]
