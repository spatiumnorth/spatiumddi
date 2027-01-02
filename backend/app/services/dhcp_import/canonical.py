"""Canonical IR shared by all DHCP importers (issue #129).

Every source — Kea JSON file, Windows DHCP WinRM live-pull, ISC
``dhcpd.conf`` — parses upstream config into the same neutral shape so
the commit endpoint can stay source-agnostic. The shape is a strict
subset of what ``DHCPScope`` + ``DHCPPool`` + ``DHCPStaticAssignment``
+ ``DHCPClientClass`` carry: enough to recreate a scope tree faithfully,
no source-specific extensions. Anything the source carries that we
can't model lands in ``ImportedScope.parse_warnings`` (per-scope) or
``ImportPreview.unsupported`` (the "didn't import" panel) so the UI
surfaces it on the preview.

Mirrors :mod:`app.services.dns_import.canonical` — same two-call
preview/commit contract, same conflict-action vocabulary, just keyed
on DHCP scopes instead of DNS zones.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

# Stable enum the importer stamps on every row it creates. Keep in
# sync with the values the migration writes into ``import_source``.
ImportSource = Literal["kea", "windows_dhcp", "isc_dhcp"]

# Starts a scope's preview line that names the options it gets from the source
# server's own options (#6987).
SERVER_OPTIONS_NOTE = "From the server's own options, not set on this scope: "

# The longest lease a scope can hold (its columns are int4).
MAX_LEASE_SECONDS = 2**31 - 1

# Per-scope conflict resolution. Unlike the DNS importer there is no
# ``rename`` — a DHCP scope is keyed by its subnet, not a name, and you
# can't meaningfully rename a subnet. ``skip`` leaves the existing scope
# alone; ``overwrite`` replaces its pools + statics and the settings the
# source states, keeping the rest of the scope (#6677) and the reservation
# addresses something hangs off (#6000).
ConflictAction = Literal["skip", "overwrite"]


@dataclass
class ImportedReservation:
    """One DHCP reservation (MAC → IP) in the canonical shape.

    Mirrors the columns ``DHCPStaticAssignment`` needs at create-time.
    ``options`` is a ``{name: value}`` map in SpatiumDDI's canonical
    option-name vocabulary (see ``drivers/dhcp/base.STANDARD_OPTION_NAMES``).
    """

    ip_address: str
    # None only for a DHCPv6 reservation keyed on ``duid`` (#6666).
    mac_address: str | None
    hostname: str = ""
    client_id: str | None = None
    options: dict[str, Any] = field(default_factory=dict)
    duid: str | None = None


@dataclass
class ImportedPool:
    """One pool (range) inside a scope.

    ``pool_type`` ∈ {dynamic, excluded, reserved, pd}. ISC ``range``
    statements + Kea ``pools`` map to ``dynamic``; Windows exclusion
    ranges map to ``excluded``; a DHCPv6 delegated-prefix range (ISC
    ``prefix6``, Kea ``pd-pools``) is ``pd``, whose ``start_ip`` / ``end_ip``
    are the prefix's network address, as the pool form stores it.
    ``options`` are the pool's own, over the scope's.
    """

    start_ip: str
    end_ip: str
    pool_type: str = "dynamic"
    name: str = ""
    class_restriction: str | None = None
    options: dict[str, Any] = field(default_factory=dict)
    pd_prefix: str | None = None
    delegated_length: int | None = None
    excluded_prefix: str | None = None


@dataclass
class ImportedMACBlock:
    """A client the source refuses to answer (ISC ``deny booting``): a
    group-wide MAC block on commit."""

    mac_address: str
    description: str = ""
    # The target group has a block for it that is switched off or expired, and
    # keeps it: the commit does not block this client. Set on the preview.
    kept_off: bool = False


@dataclass
class ImportedClientClass:
    """One client class — group-scoped on commit.

    ``supported`` is ``False`` when the source's classifier expression
    can't be faithfully translated to SpatiumDDI's model (ISC's
    runtime-expression DSL is richer than ours). Unsupported classes
    are surfaced for manual review and NOT created; supported ones
    (Kea ``test`` expressions, which are our native shape) are created
    verbatim.
    """

    name: str
    match_expression: str = ""
    description: str = ""
    # The daemon block the class came from (#1229) — a Kea ``Dhcp6``
    # ``client-classes`` entry is an IPv6 class.
    address_family: str = "ipv4"
    options: dict[str, Any] = field(default_factory=dict)
    supported: bool = True
    warning: str | None = None
    # Set by the preview when the target group has a class of this name, which
    # the commit keeps: with the "same" rule, or a "different" one (#6672).
    existing: Literal["same", "different"] | None = None


@dataclass
class ImportedScope:
    """One DHCP scope in the canonical shape.

    ``subnet_cidr`` is the canonical network (``10.0.0.0/24``).
    ``address_family`` ∈ {ipv4, ipv6}. ``skipped_options`` records
    option values the source carried that we dropped (unmapped /
    unsupported) so the preview can warn without per-option detail.
    ``ha_info`` carries the source's failover / HA partner identity as
    an informational string — we don't reconstruct HA topology, the
    operator does that server-side post-import.
    """

    subnet_cidr: str
    address_family: str  # ipv4 | ipv6
    name: str = ""
    description: str = ""
    lease_time: int = 86400
    min_lease_time: int | None = None
    max_lease_time: int | None = None
    is_active: bool = True
    options: dict[str, Any] = field(default_factory=dict)
    pools: list[ImportedPool] = field(default_factory=list)
    reservations: list[ImportedReservation] = field(default_factory=list)
    # None when the source does not say (#6723): a new scope then has DDNS
    # off, and an Overwrite keeps the scope's own setting.
    ddns_enabled: bool | None = None
    ddns_hostname_policy: str = "client"
    v6_address_mode: str = "stateful"
    # The relay addresses the source selects this subnet by (Kea ``relay``).
    relay_addresses: list[str] = field(default_factory=list)
    skipped_options: dict[str, Any] = field(default_factory=dict)
    ha_info: str | None = None
    parse_warnings: list[str] = field(default_factory=list)
    # The names in ``options`` that come from the source server's own options,
    # not from the scope (Windows Server Options, #6987).
    server_options: list[str] = field(default_factory=list)


@dataclass
class ScopeConflict:
    """A scope whose subnet already has a ``DHCPScope`` in the target
    group, OR whose CIDR matches an existing IPAM subnet.

    ``existing_scope_id`` is set when the target group already serves
    this subnet — that's the blocking conflict the operator resolves
    via ``action`` (skip / overwrite). ``existing_subnet_id`` is
    informational: when set, the commit links the scope to that subnet
    instead of auto-creating one. When ``existing_scope_id`` is None the
    row is advisory (no blocking conflict) — it just tells the UI
    whether the scope will link-or-create its IPAM subnet.
    """

    subnet_cidr: str
    existing_scope_id: str | None = None
    existing_subnet_id: str | None = None
    existing_subnet_name: str | None = None
    existing_pool_count: int = 0
    existing_reservation_count: int = 0
    # True when the matched scope is soft-deleted (in Trash). It still
    # occupies the ``(group_id, subnet_id)`` unique slot, so a plain
    # create would hit an IntegrityError — surfacing it as a conflict
    # lets the operator see why. Overwrite is refused on it (#5815): the
    # operator restores or purges it from Trash first, or skips.
    soft_deleted: bool = False
    action: ConflictAction = "skip"
    # What ``overwrite`` would do to the addresses of the existing scope's
    # reservations (#6000): delete them, keep them (something hangs off them,
    # or the file reserves the address again for the same MAC, #6078),
    # or free them and deactivate their E911 binding (#3964), or give them
    # back to what they were before the reservation took them over (#6786).
    overwrite_removes: list[str] = field(default_factory=list)
    overwrite_keeps: list[str] = field(default_factory=list)
    overwrite_frees: list[str] = field(default_factory=list)
    overwrite_returns: list[str] = field(default_factory=list)
    # What ``overwrite`` changes on the scope, and what of it stays as it is
    # because the source has no word for it (#6677).
    overwrite_changes: list[str] = field(default_factory=list)
    overwrite_settings_kept: list[str] = field(default_factory=list)


@dataclass
class ImportPreview:
    """What ``POST /dhcp/import/{source}/preview`` returns.

    ``scopes`` + ``client_classes`` is the full canonical IR — the
    commit endpoint re-receives it from the operator (the UI passes it
    back) so we don't need to store it server-side between the two
    calls. ``unsupported`` is the "didn't import" panel (hook configs,
    failover keys, classifier rules we couldn't model).
    """

    source: ImportSource
    scopes: list[ImportedScope]
    client_classes: list[ImportedClientClass]
    conflicts: list[ScopeConflict]
    warnings: list[str]
    unsupported: list[str]
    total_pools: int
    total_reservations: int
    address_family_histogram: dict[str, int]
    mac_blocks: list[ImportedMACBlock] = field(default_factory=list)
    # The DHCP server row a live pull read; None for a file.
    source_server_id: uuid.UUID | None = None


def capped(items: list[str], limit: int = 10) -> str:
    """``items`` joined for one preview line, the rest only counted."""
    more = f" and {len(items) - limit} more" if len(items) > limit else ""
    return ", ".join(items[:limit]) + more


# Lines of one kind a preview list shows; a generated file can hold thousands.
_LINES_OF_A_KIND = 20
# A statement nothing reads and nothing is known about: all of one kind, so that
# a file of unknown words cannot grow the list.
_PLAIN_UNKNOWN = re.compile(r"^'(\S+).*' is not imported(?: \(.*\))?\.$")


def _line_kind(line: str) -> str:
    if _PLAIN_UNKNOWN.match(line):
        return "unknown"
    kind = re.sub(r"'(\S+)[^']*'", r"\1", line)
    kind = re.sub(r"\([^)]*\)", "", kind)
    # Addresses, prefixes and numbers differ between lines of one kind.
    return re.sub(r"[0-9a-fA-F:./]*[0-9][0-9a-fA-F:./]*", "#", kind)


def bounded_lines(lines: list[str]) -> list[str]:
    """``lines`` with at most a few of each kind, the rest counted and their
    statements named."""
    kept: list[str] = []
    seen: dict[str, int] = {}
    left: dict[str, list[str]] = {}
    for line in lines:
        kind = _line_kind(line)
        seen[kind] = seen.get(kind, 0) + 1
        if seen[kind] <= _LINES_OF_A_KIND:
            kept.append(line)
        else:
            left.setdefault(kind, []).append(line)
    for kind, rest in left.items():
        if kind == "unknown":
            words = dict.fromkeys(line[1:].split(" ", 1)[0].rstrip("'")[:40] for line in rest)
            kept.append(
                f"... and {len(rest)} more statement(s) not imported: {capped(list(words), 30)}."
            )
        else:
            kept.append(f"... and {len(rest)} more line(s) like: {rest[0][:300]}")
    return kept


def overlaps_a_pool(start: str, end: str, pools: list[ImportedPool]) -> bool:
    """Whether ``start``-``end`` shares an address with one of the address pools."""
    low, high = ipaddress.ip_address(start), ipaddress.ip_address(end)
    for pool in pools:
        if pool.pool_type != "dynamic":
            continue
        first, last = ipaddress.ip_address(pool.start_ip), ipaddress.ip_address(pool.end_ip)
        if first.version == low.version and first <= high and low <= last:
            return True
    return False


def pd_problem(prefix: str | None, length: int | None, excluded: str | None) -> str | None:
    """Why these cannot be a delegated-prefix pool, or None. The pool form's
    rules (``pools._validate_pd``)."""
    try:
        net = ipaddress.IPv6Network(str(prefix))
    except ValueError:
        return "not an IPv6 prefix"
    if length is None or not net.prefixlen <= length <= 128:
        return f"the delegated length must be between {net.prefixlen} and 128"
    if excluded:
        try:
            out = ipaddress.IPv6Network(excluded)
        except ValueError:
            return "its excluded prefix is not an IPv6 prefix"
        if not out.subnet_of(net) or out.prefixlen <= length:
            return "its excluded prefix is not inside it and longer than the delegated length"
    return None


def pool_problem(start: str, end: str, subnet_cidr: str) -> str | None:
    """Why ``start``-``end`` cannot be a pool of ``subnet_cidr``, or None.

    Checked at parse time so the preview names a bad pool; otherwise the
    commit hands the raw string to an INET column and the scope fails
    with the driver's error text.
    """
    try:
        a = ipaddress.ip_address(start)
        b = ipaddress.ip_address(end)
        net = ipaddress.ip_network(subnet_cidr, strict=False)
    except ValueError:
        return "not a valid address range"
    if a.version != b.version or a.version != net.version:
        return "address family does not match the subnet"
    if int(a) > int(b):
        return "start is after end"
    if a not in net or b not in net:
        return f"outside {net}"
    return None


def default_lease_warning(keyword: str, cidrs: list[str], seconds: int, whose: str) -> str:
    """The preview's line for the subnets a file gives no lease time (#6674)."""
    more = f" and {len(cidrs) - 10} more" if len(cidrs) > 10 else ""
    return (
        f"No {keyword} for {', '.join(cidrs[:10])}{more}: imported with a lease time of "
        f"{seconds} seconds, {whose} own default."
    )
