"""Values Kea refuses the WHOLE configuration for (#6542, #6543, #6544).

Kea loads a configuration whole or not at all, so one bad value stops every
later change of the group. The write paths refuse such a value with the
sentences below, and the bundle leaves out the one item that holds a value an
older release stored (``config_bundle``). Every limit here was measured with
``kea-dhcp4 -t`` / ``kea-dhcp6 -t`` 3.2.1.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

# Kea's message says "at most 127 bytes", and that is what a save allows (the
# packet's 128 byte ``file`` field ends in a NUL). The parser itself only
# refuses from 129 on, so a stored 128 byte name still renders.
BOOT_FILE_MAX_BYTES = 127
BOOT_FILE_KEA_REFUSES_ABOVE = 128

# Classes a ``member()`` test may name without anybody defining them. ``DROP``
# and ``SPAWN_*`` are NOT among them (Kea: "Not defined client class").
_MEMBER_BUILTINS = frozenset({"ALL", "KNOWN", "UNKNOWN", "BOOTP"})
_MEMBER_BUILTIN_PREFIXES = ("VENDOR_CLASS_", "HA_", "AFTER_", "EXTERNAL_")

_KEA_STRING = re.compile(r"'[^']*'")
_MEMBER = re.compile(r"\bmember\s*\(\s*'([^']*)'\s*\)")

_IN_FULL = (
    " Kea rejects a malformed configuration in full, so this would stop every "
    "scope and class in this group from converging"
)


def is_member_builtin(name: str) -> bool:
    return name in _MEMBER_BUILTINS or name.startswith(_MEMBER_BUILTIN_PREFIXES)


def member_refs(expression: str | None) -> list[str]:
    """The class names a test's ``member()`` calls name, in order."""
    return list(dict.fromkeys(_MEMBER.findall(expression or "")))


def test_structure_problem(expression: str | None) -> str | None:
    """Why Kea cannot parse a class test, for the typos that can be told
    without Kea's grammar: an open quote or parenthesis, or a double quote."""
    bare = _KEA_STRING.sub("''", expression or "")
    if bare.replace("''", "").count("'"):
        return "Unbalanced quote in the match expression." + _IN_FULL + "."
    if '"' in bare:
        return "The match expression uses a double quote (\"); Kea strings take '." + _IN_FULL + "."
    depth = 0
    for char in bare:
        depth += {"(": 1, ")": -1}.get(char, 0)
        if depth < 0:
            break
    if depth != 0:
        return "Unbalanced parentheses in the match expression." + _IN_FULL + "."
    return None


def boot_file_problem(boot_filename: str) -> str | None:
    size = len(boot_filename.encode("utf-8"))
    if size <= BOOT_FILE_MAX_BYTES:
        return None
    return (
        f"Boot filename / URL is {size} bytes long; Kea takes at most {BOOT_FILE_MAX_BYTES} "
        "bytes (the packet's boot file field)."
    )


def is_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def cache_threshold_problem(value: float | None) -> str | None:
    if value is None or value < 1.0:
        return None
    return (
        "Lease cache threshold must be below 1 (0 turns the cache off); Kea refuses the "
        "whole configuration for 1."
    )


# ── Prefix delegation pools (#6542) ─────────────────────────────────


def excluded_prefix_problem(
    net: ipaddress.IPv6Network, delegated_length: int, excluded: ipaddress.IPv6Network
) -> str | None:
    """Kea's rule for ``excluded-prefix`` (RFC 6603): longer than the delegated
    length, and inside the pool's FIRST delegated prefix."""
    if excluded.prefixlen <= delegated_length:
        return (
            f"excluded_prefix length {excluded.prefixlen} must be greater than "
            f"delegated_length {delegated_length}"
        )
    first = ipaddress.IPv6Network((net.network_address, delegated_length))
    if not excluded.subnet_of(first):
        return (
            f"excluded_prefix {excluded} must lie inside the pool's first delegated prefix "
            f"{first}. It is the part of a delegated prefix used for the link to the "
            "customer (RFC 6603), not a range kept back from the pool."
        )
    return None


def _pd_net(pool: Any) -> ipaddress.IPv6Network | None:
    try:
        net = ipaddress.ip_network(str(pool.pd_prefix), strict=False)
    except ValueError:
        return None
    return net if isinstance(net, ipaddress.IPv6Network) else None


def pools_clash(a: Any, b: Any) -> bool:
    """Would Kea see ``a`` and ``b`` of one scope as overlapping? Only what it
    is given counts: ``dynamic`` ranges and ``pd`` prefixes."""
    if "pd" not in (a.pool_type, b.pool_type):
        return False
    spans: list[tuple[int, int]] = []
    for pool in (a, b):
        if pool.pool_type == "pd":
            net = _pd_net(pool)
            if net is None:
                return False
            spans.append((int(net.network_address), int(net.broadcast_address)))
        elif pool.pool_type == "dynamic":
            start = ipaddress.ip_address(str(pool.start_ip))
            end = ipaddress.ip_address(str(pool.end_ip))
            if start.version != 6 or end.version != 6:
                return False
            spans.append((int(start), int(end)))
        else:
            return False
    return spans[0][0] <= spans[1][1] and spans[1][0] <= spans[0][1]


def loadable_pools(pools: Sequence[Any]) -> tuple[list[Any], list[tuple[Any, str]]]:
    """``(kept, [(pool, why)])``: one scope's pools without the prefix
    delegation pools Kea would refuse. An address pool always stays; of two
    delegation pools that meet, the older one stays."""
    addresses = [p for p in pools if p.pool_type != "pd"]
    kept_pd: list[Any] = []
    dropped: list[tuple[Any, str]] = []
    for pool in sorted(
        (p for p in pools if p.pool_type == "pd"), key=lambda p: (str(p.created_at), str(p.id))
    ):
        net = _pd_net(pool)
        why = None
        if net is not None and pool.excluded_prefix and pool.delegated_length:
            try:
                ex = ipaddress.ip_network(str(pool.excluded_prefix), strict=False)
            except ValueError:
                ex = None  # the renderers leave a malformed one out themselves
            if isinstance(ex, ipaddress.IPv6Network):
                why = excluded_prefix_problem(net, int(pool.delegated_length), ex)
        if why is None and any(pools_clash(pool, other) for other in (*addresses, *kept_pd)):
            why = "it overlaps another pool of the scope"
        if why is None:
            kept_pd.append(pool)
        else:
            dropped.append((pool, why))
    gone = {id(p) for p, _ in dropped}
    return [p for p in pools if id(p) not in gone], dropped


# ── Client classes (#6543, #6544) ───────────────────────────────────


def families(address_family: str | None) -> frozenset[str]:
    family = address_family or "ipv4"
    return frozenset({"ipv4", "ipv6"}) if family == "dual" else frozenset({family})


@dataclass(frozen=True)
class OrderedClass:
    row: Any
    # The daemons the class can be given to; narrower than the row's family
    # when a class it names is not defined in one of them.
    families: frozenset[str]


def order_client_classes(
    rows: Iterable[Any],
) -> tuple[list[OrderedClass], list[tuple[str, str]]]:
    """``(classes in the order Kea needs, [(name, why left out)])``.

    A class follows every class its test names (#6544); between classes that
    do not name each other, the older one comes first, so the answer does not
    depend on how the database happens to return the rows.
    """
    pending = sorted(rows, key=lambda c: (str(c.created_at), str(c.id)))
    dropped: list[tuple[str, str]] = []
    for row in list(pending):
        why = None
        if not row.name:
            why = "it has no name"
        else:
            why = test_structure_problem(row.match_expression)
        if why:
            dropped.append((row.name, why))
            pending.remove(row)
    placed: dict[str, frozenset[str]] = {}
    ordered: list[OrderedClass] = []
    progress = True
    while progress:
        progress = False
        for row in pending:
            fams = families(row.address_family)
            for ref in member_refs(row.match_expression):
                if not is_member_builtin(ref):
                    fams &= placed.get(ref, frozenset())
            if not fams:
                continue
            ordered.append(OrderedClass(row, fams))
            placed[row.name] = fams
            pending.remove(row)
            progress = True
            # Start again from the oldest: this one may have freed an older one.
            break
    for row in pending:
        dropped.append(
            (row.name, "its test names a class that is not defined before it, or names itself")
        )
    return ordered, dropped


def member_problem(
    name: str,
    expression: str | None,
    address_family: str | None,
    others: Mapping[str, tuple[str | None, str | None]],
    *,
    also_known: Collection[str] = (),
) -> str | None:
    """Why a class ``name`` may not be saved with this test. ``others`` maps
    the group's other classes to ``(match_expression, address_family)``;
    ``also_known`` are names defined in every family the caller renders."""
    for ref in member_refs(expression):
        if is_member_builtin(ref) or ref in also_known:
            continue
        if ref == name:
            return f"The match expression names its own class: member('{ref}')."
        if ref not in others:
            return (
                f"member('{ref}') names a client class that does not exist in this server "
                "group. Create it first. (Classes generated from PXE profiles, phone "
                "profiles and device policies are defined after yours and cannot be named.)"
            )
        missing = families(address_family) - families(others[ref][1])
        if missing:
            return (
                f"member('{ref}'): class '{ref}' is not defined for "
                f"{'/'.join(sorted(missing))}, which this class is rendered for."
            )
        # A chain of tests that leads back here.
        seen: set[str] = set()
        todo = [ref]
        while todo:
            current = todo.pop()
            if current in seen:
                continue
            seen.add(current)
            nexts = member_refs(others.get(current, (None, None))[0])
            if name in nexts:
                return (
                    f"member('{ref}') makes a circle: class '{current}' names '{name}' again, "
                    "and Kea can define neither first."
                )
            todo.extend(nexts)
    return None
