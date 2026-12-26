"""Argument types for an address a Copilot / MCP tool takes as a string.

The same problem as :mod:`app.services.ai.uuid_args` (#6395): a free string
that reaches an ``INET`` / ``MACADDR`` column fails inside the query, and the
MCP endpoint can only answer "Internal error.". These types refuse it before
the tool runs. Every spelling the database accepted still is.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Annotated

import dns.resolver
from pydantic import AfterValidator, BeforeValidator

from app.core.mac import canonicalize_mac
from app.services.ai.uuid_args import _blank_as_omitted

# PostgreSQL also reads a MAC with one-digit groups, ``0:1b:2:...``.
_SHORT_MAC = re.compile(r"^(?:[0-9a-f]{1,2}[:-]){5}[0-9a-f]{1,2}$", re.IGNORECASE)
_DOTTED_QUAD = re.compile(r"^\d+\.\d+\.\d+\.\d+$")


def _mac(value: str) -> str:
    text = value.strip()
    if _SHORT_MAC.match(text):
        text = ":".join(group.zfill(2) for group in re.split("[:-]", text))
    try:
        return canonicalize_mac(text)
    except ValueError as exc:
        raise ValueError("must be a MAC address") from exc


def normalise_ip(value: str) -> str:
    """An address, with its ``/prefix`` when one was given. A ``%zone`` is
    dropped (``INET`` has none) and leading zeros are read as decimal."""
    address, slash, prefix = value.strip().partition("/")
    address = address.split("%", 1)[0]
    if _DOTTED_QUAD.match(address):
        address = ".".join(str(int(octet)) for octet in address.split("."))
    try:
        parsed = ipaddress.ip_interface(f"{address}{slash}{prefix}")
    except ValueError as exc:
        raise ValueError("must be an IP address") from exc
    return str(parsed) if slash else str(parsed.ip)


def _resolvers(value: list[str]) -> list[str]:
    try:
        # dnspython's own rule, applied without reading the host's resolver.
        dns.resolver.Resolver(configure=False).nameservers = value
    except ValueError as exc:
        raise ValueError("must be a list of resolver IP addresses") from exc
    return value


OptionalMacArg = Annotated[
    Annotated[str, AfterValidator(_mac)] | None, BeforeValidator(_blank_as_omitted)
]
OptionalIpArg = Annotated[
    Annotated[str, AfterValidator(normalise_ip)] | None, BeforeValidator(_blank_as_omitted)
]
ResolverList = Annotated[list[str], AfterValidator(_resolvers)]
