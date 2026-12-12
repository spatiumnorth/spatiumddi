"""Per-view filter for answers that map a name to a private address (#4728).

BIND9's ``deny-answer-addresses { <ranges>; } except-from { "<domain>"; };``
makes a recursive view refuse an answer from a remote server whose address
falls in the listed ranges (a DNS-rebinding defence). It never touches the
view's own authoritative zones; ``except-from`` names the domains where a
private answer is intended (a partner whose public name resolves over a VPN).

Both lists reach ``named.conf`` verbatim, so they are validated here to a
closed grammar (CIDRs / bare addresses, and plain domain names) and the agent
re-checks the same shape before it renders.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from app.core.dns_names import validate_fqdn
from app.services.dns.named_conf_validation import ViewValidationError

#: The default address list: RFC 1918, RFC 6598 (CGNAT), loopback,
#: link-local, IPv6 ULA and unspecified. NAT64 (64:ff9b::/96) is left out, so a
#: DNS64 view's synthesised answers are never refused (#3581).
PRIVATE_ANSWER_PRESET: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "0.0.0.0/8",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)

MAX_RANGES = 64
MAX_EXCEPT = 256


def validate_answer_ranges(values: list[str], *, field: str = "deny_answer_ranges") -> list[str]:
    """Canonical CIDR strings; refuses anything that is not an address or network."""
    if len(values) > MAX_RANGES:
        raise ViewValidationError(f"at most {MAX_RANGES} ranges", field=field)
    out: list[str] = []
    for raw in values:
        text = str(raw).strip()
        try:
            # ``ip_network`` accepts an IPv6 zone id (``fe80::1%eth0``) and
            # echoes it back; named.conf does not, and one bad statement stops
            # the whole config from loading.
            if "%" in text:
                raise ValueError("zone id")
            net = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ViewValidationError(
                f"{text!r} is not an IP address or CIDR range", field=field, value=text
            ) from exc
        canon = str(net)
        if canon not in out:
            out.append(canon)
    return out


def validate_except_from(values: list[str], *, field: str = "deny_answer_except_from") -> list[str]:
    """Normalised domain names (no wildcards, no quoting, no trailing dot)."""
    if len(values) > MAX_EXCEPT:
        raise ViewValidationError(f"at most {MAX_EXCEPT} domains", field=field)
    out: list[str] = []
    for raw in values:
        text = str(raw).strip()
        try:
            name = validate_fqdn(text, field=field)
        except ValueError as exc:
            raise ViewValidationError(str(exc), field=field, value=text) from exc
        if name not in out:
            out.append(name)
    return out


def effective_ranges(ranges: list[str] | None) -> list[str]:
    """The ranges a view filters: its own list, or the preset when none is set."""
    return [str(r) for r in ranges] if ranges else list(PRIVATE_ANSWER_PRESET)


def bundle_entry(view: dict[str, Any]) -> dict[str, Any] | None:
    """The ``deny_answers`` block for one view's bundle entry, or None when off."""
    if not view.get("deny_answer_private"):
        return None
    return {
        "addresses": effective_ranges(view.get("deny_answer_ranges")),
        "except_from": [str(d) for d in (view.get("deny_answer_except_from") or [])],
    }
