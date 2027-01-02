"""Kea JSON config importer (issue #129 Phase 1).

The cleanest source — a Kea ``kea-dhcp4.conf`` / ``kea-dhcp6.conf`` is
exactly the shape SpatiumDDI's own Kea driver renders, just running on
a *non-managed* daemon. We invert the driver's render path: walk the
``Dhcp4`` / ``Dhcp6`` structure and emit the canonical IR.

Pipeline:

1. Operator uploads the raw Kea config file (``.conf`` / ``.json``).
2. We strip Kea's JSON-with-comments extensions (``//`` + ``#`` line
   comments, ``/* */`` block comments — string-aware so a ``#`` inside
   an option value survives) and ``json.loads`` the result.
3. We accept either a wrapped config (top-level ``{"Dhcp4": {...}}``)
   or a bare ``Dhcp4`` body (``{"subnet4": [...]}``) — operators paste
   both.
4. Each ``subnet4`` / ``subnet6`` becomes an :class:`ImportedScope`;
   ``pools`` and ``pd-pools`` → :class:`ImportedPool`, ``reservations`` →
   :class:`ImportedReservation`, ``option-data`` → canonical options.
   A subnet under ``shared-networks`` is flattened into a scope of its
   own, inheriting the network's options, lifetimes, relay and class
   limits (#3336). A global reservation goes to the subnet that holds its
   address. Top-level ``client-classes`` become :class:`ImportedClientClass`.

Two rules hold for everything read here (#6667, #6671, #6673). What a
scope cannot hold is named on the preview, never dropped in silence. And a
limit that cannot be held never widens who is served: the pool is left
out, and an option of one class does not become everybody's.

We deliberately don't carry hook libraries (HA / host-cache /
lease-cmds), control-agent config, or the lease database across — those
are surfaced in the "didn't import" panel; the operator wires HA up
server-side post-import (SpatiumDDI's HA is implicit at the group level).
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from app.drivers.dhcp.kea import _KEA_VENDOR_OPTION_DEFS
from app.services.dhcp.class_refs import (
    is_builtin_or_generated,
    is_device_policy_tagged,
    reserved_name_reason,
)
from app.services.dhcp.option_validation import option_key_code

from .canonical import (
    ImportedClientClass,
    ImportedMACBlock,
    ImportedPool,
    ImportedReservation,
    ImportedScope,
    ImportPreview,
    bounded_lines,
    capped,
    default_lease_warning,
    pd_problem,
    pool_problem,
)
from .options import (
    coerce_option_value,
    kea_code_to_canonical,
    kea_option_to_canonical,
    normalise_mac,
)

# Deeper than any configuration Kea writes; a plan nested further cannot be
# serialised back.
_MAX_DEPTH = 64

# Hard cap on uploaded config. A Kea config with thousands of
# reservations is still well under this; 25 MB stops a pathological
# upload from blowing out memory on parse.
MAX_CONFIG_BYTES = 25 * 1024 * 1024

# Kea top-level keys we explicitly note as "not imported" when present.
_UNSUPPORTED_KEYS: dict[str, str] = {
    "hooks-libraries": "Kea hook libraries (HA / host-cache / lease-cmds) are not imported — "
    "SpatiumDDI's HA is implicit at the server-group level; configure it post-import.",
    "control-socket": "Kea control-socket config is not imported (SpatiumDDI's agent owns the "
    "control channel).",
    "lease-database": "Kea lease database config is not imported — leases are transient and "
    "repopulate from the running daemon once a server is attached.",
    "loggers": "Kea logger config is not imported.",
}


# Subnet-level parameters a scope models; a shared network's value is what
# its members inherit when they do not set their own (#3336).
_INHERITED_SCALARS = (
    "valid-lifetime",
    "min-valid-lifetime",
    "max-valid-lifetime",
    "ddns-send-updates",
)

# Subnet / shared-network parameters that change how Kea serves the subnet
# and that a scope has no field for. Named rather than dropped silently: a
# lost interface binding changes which clients the imported scope answers
# (#3336). The relay, the class limits and the reservation flags are read.
_UNMODELLED_SUBNET_KEYS = (
    "interface",
    "interface-id",
    "require-client-classes",
    "evaluate-additional-classes",
    "match-client-id",
    "authoritative",
    "reservations-out-of-pool",
    "next-server",
    "server-hostname",
    "boot-file-name",
    "preferred-lifetime",
    "min-preferred-lifetime",
    "max-preferred-lifetime",
    "rapid-commit",
)

# What Kea writes into a saved configuration for a setting nobody set
# (``config-write``). At the top of the file, where these keys were never
# named, such a value says nothing.
_KEA_DEFAULTS: dict[str, Any] = {
    "allow-address-registration": True,
    "authoritative": False,
    "match-client-id": True,
    "rapid-commit": False,
    "reservations-out-of-pool": False,
    "next-server": "0.0.0.0",
    "ddns-override-client-update": False,
    "ddns-override-no-update": False,
    "ddns-update-on-renew": False,
    "ddns-replace-client-name": "never",
    "ddns-generated-prefix": "myhost",
    "ddns-conflict-resolution-mode": "check-with-dhcid",
}

# Keys that are read, or that only say how the daemon itself runs and change
# nothing a client is given. Any other key is named (#6667).
_QUIET_KEYS = frozenset("""
    comment user-context calculate-tee-times t1-percent t2-percent cache-threshold
    cache-max-age store-extended-info hostname-char-set hostname-char-replacement
    allocator pd-allocator ip-reservations-unique statistic-default-sample-age
    statistic-default-sample-count decline-probation-period
    """.split())
_TOP_KEYS = _QUIET_KEYS | frozenset("""
    subnet4 subnet6 shared-networks option-data client-classes reservations
    valid-lifetime min-valid-lifetime max-valid-lifetime renew-timer rebind-timer
    ddns-send-updates reservations-global reservations-in-subnet reservation-mode
    host-reservation-identifiers interfaces-config expired-leases-processing
    multi-threading sanity-checks dhcp-queue-control control-sockets compatibility
    parked-packet-limit server-tag dhcp4o6-port server-id data-directory
    mac-sources relay-supplied-options reservations-lookup-first
    early-global-reservations-lookup echo-client-id Dhcp4 Dhcp6 DhcpDdns
    Control-agent Logging
    """.split()) | frozenset(_UNSUPPORTED_KEYS)
_SHARED_KEYS = _QUIET_KEYS | frozenset("""
    name subnet4 subnet6 option-data client-class client-classes relay
    valid-lifetime min-valid-lifetime max-valid-lifetime renew-timer rebind-timer
    ddns-send-updates reservations-global reservations-in-subnet reservation-mode
    """.split())
_SUBNET_KEYS = _QUIET_KEYS | frozenset("""
    id subnet pools pd-pools option-data reservations client-class client-classes
    relay valid-lifetime min-valid-lifetime max-valid-lifetime renew-timer
    rebind-timer ddns-send-updates reservations-global reservations-in-subnet
    reservation-mode
    """.split())
_POOL_KEYS = _QUIET_KEYS | frozenset("pool pool-id option-data client-class client-classes".split())
_PD_POOL_KEYS = _QUIET_KEYS | frozenset(
    "prefix prefix-len delegated-len excluded-prefix excluded-prefix-len pool-id "
    "option-data client-class client-classes".split()
)
_RESERVATION_KEYS = _QUIET_KEYS | frozenset(
    "hw-address duid client-id circuit-id flex-id ip-address ip-addresses hostname "
    "option-data client-classes prefixes".split()
)
_CLASS_KEYS = _QUIET_KEYS | frozenset(
    "name test option-data only-in-additional-list only-if-required".split()
)


def _unmodelled_keys(entry: dict[str, Any], known: frozenset[str]) -> list[str]:
    """The serving-relevant keys ``entry`` sets that no scope field carries."""
    keys = [k for k in _UNMODELLED_SUBNET_KEYS if k in entry]
    keys += sorted(k for k in entry if k.startswith("ddns-") and k != "ddns-send-updates")
    return keys + [k for k in _unread_keys(entry, known) if k not in keys]


def _unread_keys(entry: dict[str, Any], known: frozenset[str]) -> list[str]:
    """Keys nothing here reads, that set something."""
    return sorted(k for k, v in entry.items() if k not in known and _says_something(k, v))


def _says_something(key: str, value: Any) -> bool:
    """Whether a setting is more than what Kea writes when nobody set it."""
    if value is None or value in ("", [], {}):
        return False
    if key in _KEA_DEFAULTS:
        return value != _KEA_DEFAULTS[key]
    if key == "dhcp-ddns":
        return isinstance(value, dict) and bool(value.get("enable-updates"))
    return value is not False


def _key_names(keys: list[str]) -> str:
    return capped([_show(k) for k in keys], 40)


def _top_level_keys(block: dict[str, Any]) -> list[str]:
    keys = [k for k in _unmodelled_keys(block, _TOP_KEYS) if _says_something(k, block[k])]
    # A definition of an option SpatiumDDI defines itself is not lost.
    defs = block.get("option-def")
    if "option-def" in keys and isinstance(defs, list):
        if all(isinstance(d, dict) and _ships_definition(d.get("code")) for d in defs):
            keys.remove("option-def")
    return keys


def _ships_definition(code: Any) -> bool:
    return isinstance(code, int) and code in _KEA_VENDOR_OPTION_DEFS


# Class names one ``client-classes`` list may hold. A longer one is no real
# configuration, and comparing several of them would hold the parser for minutes.
_MAX_CLASS_LIST = 100

# Kea's valid-lifetime when a configuration sets none.
_KEA_DEFAULT_LEASE = 7200


class KeaImportError(ValueError):
    """Raised when the upload itself can't be parsed as Kea JSON.

    Per-scope issues don't raise this — they land in
    ``ImportPreview.warnings`` / ``ImportedScope.parse_warnings`` so the
    operator sees partial success and can fix-and-reupload.
    """


def _strip_jsonc(text: str) -> str:
    """Strip ``//`` + ``#`` line comments and ``/* */`` block comments,
    string-aware so a comment marker inside a quoted value survives."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _split_option_value(data: str) -> Any:
    """Kea ``option-data`` ``data`` is a comma-separated string. Split
    into a list when multi-valued, keep scalar otherwise — matching how
    the Kea driver re-joins lists with ``", "``."""
    if "," in data:
        parts = [p.strip() for p in data.split(",")]
        return parts
    return data.strip()


_KEA_STRING_ESCAPE = re.compile(r"\\([\\,])")


def _is_string_option(key: str) -> bool:
    """One string, in which a comma is part of the value (#6538)."""
    if key in ("tftp-server-name", "bootfile-name"):
        return True
    code = option_key_code(key) if key.startswith("code:") else None
    spec = _KEA_VENDOR_OPTION_DEFS.get(code) if code is not None else None
    return spec is not None and spec["type"] == "string"


def _show(value: Any) -> str:
    """A value of the file, short enough for one preview line."""
    text = str(value)
    return text if len(text) <= 80 else text[:77] + "..."


def _list(value: Any, what: str, notes: list[str]) -> list[Any]:
    """``value`` when it is a list, as Kea has it; anything else is named."""
    if value is None:
        return []
    if not isinstance(value, list):
        notes.append(f"{what} not imported: it is not a list.")
        return []
    return value


def _int(value: Any, what: str, notes: list[str]) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        notes.append(f"{what} {_show(value)!r} not imported: it is not a number.")
        return None


@dataclass
class _Family:
    """What the parts of one ``Dhcp4`` / ``Dhcp6`` block are read against."""

    address_family: str
    wrapper: str
    # Option codes the file's own ``option-def`` names give to a name.
    codes_by_name: dict[str, int] = field(default_factory=dict)
    # Classes of the file that the import creates.
    classes: set[str] = field(default_factory=set)
    # Classes Kea evaluates only where an additional list names them.
    additional_only: set[str] = field(default_factory=set)
    # A ``DROP`` class refuses clients by a rule that cannot be stored.
    drop_refuses: bool = False

    @property
    def reading(self) -> dict[str, Any]:
        """What ``_parse_option_data`` needs of the family."""
        return {"address_family": self.address_family, "codes_by_name": self.codes_by_name}


def _option_space(address_family: str) -> str:
    return "dhcp6" if address_family == "ipv6" else "dhcp4"


def _option_key(
    entry: dict[str, Any], address_family: str, codes_by_name: dict[str, int]
) -> str | None:
    """The key an ``option-data`` entry is stored under: the same one whether
    the file gives a name or a code (#6671)."""
    name = entry.get("name")
    code = entry.get("code")
    if isinstance(code, str) and code.strip().isdigit() and len(code.strip()) <= 5:
        code = int(code)
    if not isinstance(code, int) or isinstance(code, bool) or not 0 < code <= 65535:
        code = None
    if name:
        name = str(name)
        key = kea_option_to_canonical(name, address_family=address_family)
        if option_key_code(key) is not None:
            return key
        if name == "vendor-encapsulated-options" and address_family == "ipv4":
            return "code:43"
        code = code if code is not None else codes_by_name.get(name)
        if code is None:
            return key
    if code is None:
        return None
    return kea_code_to_canonical(code, address_family=address_family)


# The DHCPv4 options Kea answers with from the configuration even when an entry
# says ``never-send``: ``routers``, ``domain-name-servers`` and ``domain-name``.
# Measured on Kea 3.2.1: it takes the first entry of the most specific level and
# sends its data, or an empty option when it has none. DHCPv6 honours the flag.
_KEA_BASIC_V4 = frozenset({"routers", "dns-servers", "domain-name"})


def _parse_option_data(
    raw: Any,
    *,
    address_family: str,
    codes_by_name: dict[str, int] | None = None,
    where: str = "",
    notes: list[str] | None = None,
    never: dict[str, None] | None = None,
    blank: dict[str, None] | None = None,
) -> dict[str, Any]:
    """Translate a Kea ``option-data`` list into a ``{name: value}`` map
    in SpatiumDDI's canonical vocabulary. A code SpatiumDDI has no name for
    becomes ``code:NN``, the shape the Kea driver round-trips.

    What cannot be held is named in ``notes``, each line starting with
    ``where``. An option limited to a client class is not the value of everyone
    and is left out (#6673). ``never`` collects the options ``never-send``
    keeps from clients at every level, for the caller to take out, and
    ``blank`` those this level leaves empty, which only the levels above lose."""
    notes = [] if notes is None else notes
    never = {} if never is None else never
    blank = {} if blank is None else blank
    # Of the basic options, those an entry has answered for at this level.
    answered: set[str] = set()
    out: dict[str, Any] = {}
    for entry in _list(raw, f"{where}option-data", notes):
        if not isinstance(entry, dict):
            notes.append(f"{where}option {_show(entry)!r} not imported: not an option object.")
            continue
        # #6540 — a device policy's copy of an option in a config we rendered
        # ourselves. It answers that policy's devices only, so it is not the
        # scope's value.
        if is_device_policy_tagged(entry):
            continue
        key = _option_key(entry, address_family, codes_by_name or {})
        if key is None:
            notes.append(f"{where}an option with no name and no usable code is not imported.")
            continue
        data = entry.get("data")
        called = f"{where}option {_show(key)!r}"
        space = entry.get("space")
        if space not in (None, "", _option_space(address_family)):
            notes.append(
                f"{called} of the option space {_show(space)!r} is not imported: a scope holds "
                "standard options only."
            )
            continue
        basic = address_family == "ipv4" and key in _KEA_BASIC_V4
        never_send = entry.get("never-send") is True
        # Kea ignores the classes of an entry that is never sent, except for
        # the basic options, which it sends all the same.
        if never_send and not basic:
            never[key] = None
            continue
        tags = entry.get("client-classes") or entry.get("client-class")
        if tags:
            names = [str(t) for t in tags] if isinstance(tags, list) else [str(tags)]
            if "ALL" not in names:
                value = f" ({_show(data)})" if data is not None else ""
                notes.append(
                    f"{called}{value} for the class(es) {_show(capped(names))} only is not "
                    "imported: there is no setting for one class, and every client would "
                    "get it."
                )
                continue
        if basic and (data is not None or never_send):
            # Kea answers with the first entry it has for one of these.
            if key in answered:
                continue
            answered.add(key)
            if never_send and data is None:
                blank[key] = None
                continue
            if never_send:
                notes.append(
                    f"{where}'never-send' of option {_show(key)!r} is not followed: Kea 3.2.1 "
                    "sends it all the same, so it is imported."
                )
        if entry.get("always-send") is True:
            notes.append(
                f"{where}'always-send' of option {_show(key)!r} is not imported: only a client "
                "that asks for it gets it."
            )
        if data is None:
            if not entry.get("always-send"):
                notes.append(f"{called} has no data and is not imported.")
            continue
        if isinstance(data, (dict, list)):
            notes.append(f"{called} is not imported: its data is not a string.")
            continue
        if entry.get("csv-format") is False:
            spec = _KEA_VENDOR_OPTION_DEFS.get(option_key_code(key) or 0)
            if not key.startswith("code:") or spec is None or spec["type"] != "binary":
                notes.append(
                    f"{called} is not imported: its data is written in hexadecimal "
                    "(csv-format false). Set the value by hand."
                )
                continue
            data = re.sub(r"[\s:]", "", str(data)).removeprefix("0x")
        if _is_string_option(key):
            # ``\,`` and ``\\`` are Kea's escapes for a comma and a backslash,
            # which the renderers add again (#6538). Never split: a bare comma
            # is kept, being part of what the value's author typed.
            out[key] = _KEA_STRING_ESCAPE.sub(r"\1", str(data).strip())
        else:
            out[key] = coerce_option_value(_split_option_value(str(data)))
    return out


# ── class limits ─────────────────────────────────────────────────────


@dataclass
class _Limit:
    """One level's class list: the client must be in one of ``names``."""

    names: list[str]
    where: str


def _limits(entry: dict[str, Any], where: str) -> list[_Limit]:
    """``client-class`` and ``client-classes`` of a pool, subnet or shared
    network. A spelling that cannot be read allows nobody, not everybody."""
    out: list[_Limit] = []
    for key in ("client-class", "client-classes"):
        value = entry.get(key)
        if value in (None, "", []):
            continue
        names = [value] if isinstance(value, str) else value
        if (
            not isinstance(names, list)
            or len(names) > _MAX_CLASS_LIST
            or not all(isinstance(n, str) and n for n in names)
        ):
            names = []
        out.append(_Limit(names=names, where=where))
    return out


def _held(name: str, family: _Family) -> bool:
    """Whether a pool limited to ``name`` means here what it means to Kea."""
    if name == "DROP" or len(name) > 255 or name in family.additional_only:
        return False
    if is_builtin_or_generated(name) or name.startswith("spatium-device-"):
        return True
    return reserved_name_reason(name) is None


def _is_ha_share(limit: _Limit) -> bool:
    return bool(limit.names) and all(n.startswith("HA_") for n in limit.names)


def _resolve_limits(
    limits: list[_Limit], *, family: _Family, pool: str, notes: list[str]
) -> tuple[bool, str | None]:
    """The one class restriction that admits nobody the levels refuse, as
    ``(keep the pool, restriction)``. Why a pool is left out is noted."""
    limits = [x for x in limits if "ALL" not in x.names]
    # Kea's ``HA_<server>`` classes share the clients between the two servers of
    # a pair, which between them answer everyone. A group does its own sharing,
    # so kept, they would leave the pool to a server name it may not have.
    shares = [x for x in limits if _is_ha_share(x)]
    if shares:
        limits = [x for x in limits if x not in shares]
        classes = capped(list(dict.fromkeys(n for x in shares for n in x.names)))
        notes.append(
            f"{pool}: the limit to Kea's high availability class(es) {_show(classes)} is not "
            "kept: a server group shares its pools between its servers itself."
        )
    if not limits:
        return True, None
    common = [n for n in dict.fromkeys(limits[-1].names) if all(n in x.names for x in limits)]
    usable = [n for n in common if _held(n, family)]
    every = list(dict.fromkeys(n for x in limits for n in x.names))
    if not usable:
        rules = "; ".join(
            f"the {x.where} is limited to {_show(capped(x.names)) or 'an unreadable or too long list'}"
            for x in limits
        )
        notes.append(
            f"{pool} not imported: {rules}, which a pool cannot hold, and without it other "
            "clients would be served."
        )
        return False, None
    if "KNOWN" in usable:
        name = "KNOWN"
    else:
        name = next((n for n in usable if n in family.classes), usable[0])
    others = [n for n in every if n != name]
    if others:
        notes.append(
            f"{pool}: a pool holds one class. It is limited to {name!r}, and a client that is "
            f"only in {_show(capped([repr(n) for n in others]))} gets no address from it."
        )
    inherited = [x.where for x in limits if x.where != "pool"]
    if inherited:
        notes.append(
            f"{pool} is limited to {name!r} because the {' and the '.join(inherited)} "
            "is: a scope has no class limit of its own."
        )
    # A ``SPAWN_`` class comes from a template class, whose ``template-test`` is
    # not imported.
    if name not in family.classes and (
        name.startswith("SPAWN_") or not is_builtin_or_generated(name)
    ):
        notes.append(
            f"{pool} is limited to the class {_show(name)!r}, whose rule is not imported from "
            "this file: no client gets an address from it unless the server group has a class "
            "of that name."
        )
    return True, name


def _refused_by_drop(pool: str, notes: list[str]) -> None:
    notes.append(
        f"{pool} not imported: the file's class 'DROP' refuses clients by a rule that cannot "
        "be stored, and without it they would be served."
    )


# ── pools ────────────────────────────────────────────────────────────


def _parse_pool(entry: dict[str, Any]) -> ImportedPool | None:
    """Kea pool: ``{"pool": "10.0.0.10 - 10.0.0.100"}`` or
    ``{"pool": "10.0.0.0/25"}``.

    Kea removes every space from the string, then splits at the dash, so
    ``a-b`` and ``a - b`` are the same range. Returns None when the
    string is not a range (or CIDR, or single address) at all; the caller
    turns that into a preview warning.
    """
    raw = entry.get("pool")
    if not raw or not isinstance(raw, str):
        return None
    raw = "".join(raw.split())
    if "-" in raw:
        start_ip, _, end_ip = raw.partition("-")
    elif "/" in raw:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            return None
        start_ip, end_ip = str(net[0]), str(net[-1])
    else:
        # Single address pool.
        start_ip = end_ip = raw
    if not start_ip or not end_ip:
        return None
    return ImportedPool(start_ip=start_ip, end_ip=end_ip, pool_type="dynamic")


def _parse_pd_pool(entry: dict[str, Any]) -> ImportedPool | str:
    """A ``pd-pools`` entry, or why it cannot be a prefix delegation pool."""
    prefix = f"{entry.get('prefix')}/{entry.get('prefix-len')}"
    excluded = None
    if entry.get("excluded-prefix-len"):
        excluded = f"{entry.get('excluded-prefix')}/{entry.get('excluded-prefix-len')}"
    length = entry.get("delegated-len")
    if not isinstance(length, int):
        length = None
    problem = pd_problem(prefix, length, excluded)
    if problem is not None:
        return problem
    address = str(ipaddress.IPv6Network(prefix).network_address)
    return ImportedPool(
        start_ip=address,
        end_ip=address,
        pool_type="pd",
        pd_prefix=str(ipaddress.IPv6Network(prefix)),
        delegated_length=length,
        excluded_prefix=excluded,
    )


def _pool_notes(entry: dict[str, Any], known: frozenset[str], name: str, notes: list[str]) -> None:
    unread = _unread_keys(entry, known)
    if unread:
        notes.append(f"{name}: {_key_names(unread)} not imported.")


def _parse_pools(
    entry: dict[str, Any],
    *,
    canonical: str,
    family: _Family,
    limits: list[_Limit],
    never: dict[str, None],
    notes: list[str],
) -> list[ImportedPool]:
    pools: list[ImportedPool] = []
    for p in _list(entry.get("pools"), "pools", notes):
        if not isinstance(p, dict):
            # Kea wants each pool as an object with a "pool" key; a bare
            # string or number is not one, and dropping it silently would
            # leave the operator no notice of the missing range (#3097).
            notes.append(f"Pool {_show(p)!r} not imported: not a pool object.")
            continue
        pool = _parse_pool(p)
        problem = (
            "not a valid address range"
            if pool is None
            else pool_problem(pool.start_ip, pool.end_ip, canonical)
        )
        if pool is None or problem is not None:
            notes.append(f"Pool {p.get('pool')!r} not imported: {problem}.")
            continue
        name = f"Pool {pool.start_ip} - {pool.end_ip}"
        if family.drop_refuses:
            _refused_by_drop(name, notes)
            continue
        keep, restriction = _resolve_limits(
            limits + _limits(p, "pool"), family=family, pool=name, notes=notes
        )
        if not keep:
            continue
        pool.class_restriction = restriction
        held: dict[str, None] = {}
        pool.options = _parse_option_data(
            p.get("option-data"),
            where=f"{name}: ",
            notes=notes,
            never=held,
            blank=held,
            **family.reading,
        )
        _note_never_below(held, name, notes)
        for key in never:
            pool.options.pop(key, None)
        _pool_notes(p, _POOL_KEYS, name, notes)
        pools.append(pool)

    pd_pools = _list(entry.get("pd-pools"), "pd-pools", notes)
    if pd_pools and family.address_family != "ipv6":
        notes.append("pd-pools not imported: they delegate IPv6 prefixes.")
        return pools
    for p in pd_pools:
        parsed = _parse_pd_pool(p) if isinstance(p, dict) else "not a pool object"
        if isinstance(parsed, str):
            what = p.get("prefix") if isinstance(p, dict) else p
            notes.append(f"Prefix delegation pool {_show(what)!r} not imported: {parsed}.")
            continue
        name = f"Prefix delegation pool {parsed.pd_prefix}"
        if family.drop_refuses:
            _refused_by_drop(name, notes)
            continue
        keep, restriction = _resolve_limits(
            limits + _limits(p, "pool"), family=family, pool=name, notes=notes
        )
        if not keep:
            continue
        parsed.class_restriction = restriction
        if p.get("option-data"):
            notes.append(f"{name}: its option-data is not imported: a prefix pool serves none.")
        _pool_notes(p, _PD_POOL_KEYS, name, notes)
        pools.append(parsed)
    return pools


def _note_never_below(held: dict[str, None], where: str, notes: list[str]) -> None:
    """``never-send`` under the scope's level: the scope's value still goes out."""
    for key in held:
        notes.append(
            f"{where}: 'never-send' of option {_show(key)!r} cannot be stored there, so its "
            "clients are still given any value the scope has."
        )


# ── reservations ─────────────────────────────────────────────────────


@dataclass
class _Reservation:
    """One reservation entry: what it becomes, and what it says besides."""

    reservation: ImportedReservation | None = None
    block: ImportedMACBlock | None = None
    notes: list[str] = field(default_factory=list)
    address: str | None = None


def _parse_reservation(entry: Any, *, family: _Family, never: dict[str, None]) -> _Reservation:
    out = _Reservation()
    if not isinstance(entry, dict):
        out.notes.append(f"Reservation {_show(entry)!r} not imported: not an object.")
        return out
    v6 = family.address_family == "ipv6"
    hw = entry.get("hw-address")
    mac = normalise_mac(hw) if isinstance(hw, str) else None
    duid = entry.get("duid") if v6 and isinstance(entry.get("duid"), str) else None
    if v6:
        addrs = _list(entry.get("ip-addresses"), "ip-addresses", out.notes)
    else:
        addrs = [entry.get("ip-address")] if entry.get("ip-address") else []
    out.address = str(addrs[0]) if addrs else None
    shown = next(
        (
            entry[k]
            for k in ("hw-address", "duid", "client-id", "circuit-id", "flex-id", "hostname")
            if entry.get(k)
        ),
        out.address,
    )
    who = f"Reservation for {_show(shown)!r}"

    classes = entry.get("client-classes")
    names = [str(c) for c in classes] if isinstance(classes, list) else []
    if classes and not isinstance(classes, list):
        names = [str(classes)]
    if "DROP" in names:
        # Kea's way to refuse one client.
        if mac is None:
            out.notes.append(
                f"{who} puts its client in 'DROP', which refuses it: only a MAC address can be "
                "blocked here, so this client is answered."
            )
        else:
            out.block = ImportedMACBlock(
                mac_address=mac, description="Refused by a Kea reservation (class DROP)"
            )
        return out

    if hw and mac is None:
        out.notes.append(f"{who} not imported: hw-address is not a MAC address.")
        return out
    if mac is None and duid is None:
        kind = next(
            (k for k in ("duid", "client-id", "circuit-id", "flex-id") if entry.get(k)), None
        )
        why = (
            f"it names its client by {kind}, which a reservation here cannot be matched on"
            if kind
            else "it names no client"
        )
        out.notes.append(f"{who} not imported: {why}.")
        return out
    if not addrs:
        # A hostname / options-only or prefix-only reservation. Named, not
        # dropped silently (#3336).
        out.notes.append(f"{who} not imported: it reserves no address.")
        return out

    label = f"Reservation {out.address} ({mac or duid})"
    held: dict[str, None] = {}
    options = _parse_option_data(
        entry.get("option-data"),
        where=f"{label}: ",
        notes=out.notes,
        never=held,
        blank=held,
        **family.reading,
    )
    _note_never_below(held, label, out.notes)
    for key in never:
        options.pop(key, None)
    client_id = entry.get("client-id")
    out.reservation = ImportedReservation(
        ip_address=str(addrs[0]),
        mac_address=mac,
        hostname=str(entry.get("hostname") or ""),
        client_id=client_id if isinstance(client_id, str) else None,
        options=options,
        duid=duid,
    )
    # A reservation holds one address; name what a multi-address /
    # prefix-delegation one leaves out rather than dropping it (#3336).
    if len(addrs) > 1:
        out.notes.append(
            f"{label}: further address(es) {_show(', '.join(str(a) for a in addrs[1:]))} not "
            "imported — a reservation holds one address."
        )
    prefixes = entry.get("prefixes")
    if prefixes:
        many = prefixes if isinstance(prefixes, list) else [prefixes]
        out.notes.append(
            f"{label}: delegated prefix(es) {_show(', '.join(str(x) for x in many))} not imported."
        )
    if names:
        out.notes.append(
            f"{label}: client class(es) {_show(capped(names))} not imported — a reservation "
            "gives its client no class here, so a pool or option of that class does not reach it."
        )
    # ``next-server`` and the boot fields among them.
    other = [k for k in _unread_keys(entry, _RESERVATION_KEYS) if entry[k] != "0.0.0.0"]
    if other:
        out.notes.append(f"{label}: {_key_names(other)} not imported.")
    return out


def _flags(levels: Iterable[dict[str, Any]]) -> tuple[bool, bool]:
    """Kea's ``(reservations-global, reservations-in-subnet)`` of a subnet, the
    last level that states one winning. ``reservation-mode`` is the older
    spelling of the pair."""
    modes = {
        "all": (False, True),
        "out-of-pool": (False, True),
        "global": (True, False),
        "disabled": (False, False),
    }
    use_global, in_subnet = False, True
    for level in levels:
        mode = level.get("reservation-mode")
        if isinstance(mode, str) and mode in modes:
            use_global, in_subnet = modes[mode]
        use_global = bool(level.get("reservations-global", use_global))
        in_subnet = bool(level.get("reservations-in-subnet", in_subnet))
    return use_global, in_subnet


def _relay(entry: dict[str, Any], notes: list[str]) -> list[str] | None:
    """The addresses of ``relay``, or None when the level states none."""
    relay = entry.get("relay")
    if relay is None:
        return None
    if not isinstance(relay, dict):
        notes.append("relay not imported: it is not an object.")
        return None
    if relay.get("ip-address"):
        return [str(relay["ip-address"])]
    addresses = _list(relay.get("ip-addresses"), "relay", notes)
    return [str(a) for a in addresses] or None


# ── subnets ──────────────────────────────────────────────────────────


@dataclass
class _Above:
    """What a subnet inherits from the levels over it."""

    options: dict[str, Any]
    never: dict[str, None]
    limits: list[_Limit] = field(default_factory=list)
    relay: list[str] | None = None
    # Options a shared network states itself; Kea takes those before a class's.
    network_keys: set[str] = field(default_factory=set)
    levels: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class _Subnet:
    scope: ImportedScope
    uses_global_reservations: bool
    # Options the scope takes from the top of the file.
    from_top: set[str]


def _parse_subnet(
    entry: dict[str, Any],
    *,
    family: _Family,
    above: _Above,
    top_keys: set[str],
    global_lease_time: int | None,
    global_ddns: Any,
    warnings: list[str],
    unstated: list[str],
    blocks: dict[str, ImportedMACBlock],
) -> _Subnet | None:
    address_family = family.address_family
    cidr = entry.get("subnet")
    if not cidr or not isinstance(cidr, str):
        warnings.append("Skipped a subnet with no 'subnet' CIDR field.")
        return None
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        warnings.append(f"Skipped subnet {_show(cidr)!r} — not a valid CIDR.")
        return None
    canonical = str(net)

    parse_warnings: list[str] = []
    never = dict(above.never)
    blank: dict[str, None] = {}
    # Scope options override global option-data so the imported scope
    # behaves identically without a separate group-options surface.
    scope_options = _parse_option_data(
        entry.get("option-data"),
        notes=parse_warnings,
        never=never,
        blank=blank,
        **family.reading,
    )
    options = {k: v for k, v in above.options.items() if k not in blank} | scope_options
    for key in never:
        options.pop(key, None)
    for key in [*never, *blank]:
        parse_warnings.append(
            f"'never-send' of option {_show(key)!r}: the option is left out of this scope."
        )

    limits = above.limits + _limits(entry, "subnet")
    pools = _parse_pools(
        entry,
        canonical=canonical,
        family=family,
        limits=limits,
        never=never,
        notes=parse_warnings,
    )

    use_global, in_subnet = _flags([*above.levels, entry])
    reservations: list[ImportedReservation] = []
    ignored: list[str] = []
    not_kept = False
    for r in _list(entry.get("reservations"), "reservations", parse_warnings):
        read = _parse_reservation(r, family=family, never=never)
        if not in_subnet and (read.reservation or read.block):
            ignored.append(read.address or "DROP")
            continue
        parse_warnings.extend(read.notes)
        not_kept = not_kept or (read.reservation is None and read.block is None)
        if read.block is not None:
            blocks.setdefault(read.block.mac_address, read.block)
            parse_warnings.append(
                f"{read.block.mac_address} is refused by a reservation: imported as a MAC "
                "block of the whole server group."
            )
        if read.reservation is not None:
            reservations.append(read.reservation)
    if ignored:
        parse_warnings.append(
            f"{len(ignored)} reservation(s) not imported ({capped(ignored)}): "
            "reservations-in-subnet is off here, so Kea did not use them."
        )

    unknown = _unknown_pools(pools)
    if not_kept and unknown:
        parse_warnings.append(
            f"Pool(s) {capped(unknown)} serve unknown clients only. A client of a reservation "
            "that is not imported was known to Kea and can use them here."
        )

    if any("ALL" not in x.names and not _is_ha_share(x) for x in limits):
        names = list(dict.fromkeys(n for x in limits for n in x.names))
        parse_warnings.append(
            f"client-class: Kea served this subnet to the class(es) "
            f"{_show(capped(names)) or 'of an unreadable or too long list'} only. A scope has no such "
            "limit: it is put on the pools, and a reservation here is answered whatever "
            "class its client is in."
        )

    # #1690 — SpatiumDDI has no per-scope T1/T2 setting (Kea is rendered with
    # calculate-tee-times), so say what the import drops instead of dropping it.
    dropped_timers = [k for k in ("renew-timer", "rebind-timer") if entry.get(k) is not None]
    if dropped_timers:
        parse_warnings.append(
            f"{' and '.join(dropped_timers)} "
            f"({', '.join(_show(entry[k]) for k in dropped_timers)} s) "
            "not imported — renew/rebind times are derived from each lease "
            + (
                "(50% / 80% of its preferred lifetime)"
                if address_family == "ipv6"
                else "(options 58/59: 50% / 87.5% of its lifetime)"
            )
            + " and cannot be set per scope."
        )

    unmodelled = _unmodelled_keys(entry, _SUBNET_KEYS)
    if unmodelled:
        parse_warnings.append(
            f"{_key_names(unmodelled)} not imported — the scope has no equivalent; "
            "set it up by hand after the import."
        )

    stated_lease = (
        _int(entry.get("valid-lifetime"), "valid-lifetime", parse_warnings) or global_lease_time
    )
    lease_time = stated_lease or _KEA_DEFAULT_LEASE
    if not stated_lease:
        unstated.append(canonical)
    min_lt = _int(entry.get("min-valid-lifetime"), "min-valid-lifetime", parse_warnings)
    max_lt = _int(entry.get("max-valid-lifetime"), "max-valid-lifetime", parse_warnings)
    stated_ddns = entry.get("ddns-send-updates", global_ddns)
    own_relay = _relay(entry, parse_warnings)
    relay = own_relay if own_relay is not None else above.relay

    scope = ImportedScope(
        subnet_cidr=canonical,
        address_family=address_family,
        name=str(entry.get("comment") or "")[:255],
        lease_time=lease_time,
        min_lease_time=min_lt,
        max_lease_time=max_lt,
        is_active=True,
        options=options,
        pools=pools,
        reservations=reservations,
        ddns_enabled=None if stated_ddns is None else bool(stated_ddns),
        v6_address_mode="stateful",
        relay_addresses=relay or [],
        parse_warnings=parse_warnings,
    )
    return _Subnet(
        scope=scope,
        uses_global_reservations=use_global,
        from_top=set(options) & top_keys - above.network_keys - set(scope_options),
    )


def _unknown_pools(pools: list[ImportedPool]) -> list[str]:
    return [
        p.pd_prefix or f"{p.start_ip} - {p.end_ip}"
        for p in pools
        if p.class_restriction == "UNKNOWN"
    ]


class _Grouped:
    """Lines of one reason, the subjects named once each and capped."""

    def __init__(self) -> None:
        self._by_reason: dict[str, dict[str, None]] = {}

    def add(self, reason: str, subject: str) -> None:
        self._by_reason.setdefault(reason, {})[_show(subject)] = None

    def lines(self) -> list[str]:
        return [f"{reason}: {capped(list(s))}." for reason, s in self._by_reason.items()]


def _place_global_reservations(
    raw: Any,
    subnets: list[_Subnet],
    *,
    family: _Family,
    never: dict[str, None],
    warnings: list[str],
    blocks: dict[str, ImportedMACBlock],
) -> None:
    """Give each global reservation with an address to the subnet that holds it,
    as the ISC import does with a global ``host``; name the rest (#6667)."""
    entries = _list(raw, f"{family.wrapper}: global reservations", warnings)
    if not entries:
        return
    by_length: dict[int, dict[int, _Subnet]] = {}
    for subnet in subnets:
        net = ipaddress.ip_network(subnet.scope.subnet_cidr)
        by_length.setdefault(net.prefixlen, {}).setdefault(int(net.network_address), subnet)
    bits = 128 if family.address_family == "ipv6" else 32

    def holder(address: str | None) -> _Subnet | None:
        try:
            ip = ipaddress.ip_address(str(address))
        except ValueError:
            return None
        if ip.max_prefixlen != bits:
            return None
        for length in sorted(by_length, reverse=True):
            found = by_length[length].get(int(ip) >> (bits - length) << (bits - length))
            if found is not None:
                return found
        return None

    left = _Grouped()
    placed = 0
    anywhere = any(s.uses_global_reservations for s in subnets)
    for entry in entries:
        read = _parse_reservation(entry, family=family, never=never)
        subject = read.address or _show(read.block.mac_address if read.block else _identity(entry))
        if read.block is not None:
            if anywhere:
                blocks.setdefault(read.block.mac_address, read.block)
                left.add("Global reservation(s) refusing a client, imported as MAC blocks", subject)
            else:
                left.add(
                    "Global reservation(s) refusing a client not imported: no subnet has "
                    "reservations-global on, so Kea did not use them",
                    subject,
                )
            continue
        if read.reservation is None:
            warnings.extend(
                f"{family.wrapper}: global {note[:1].lower()}{note[1:]}" for note in read.notes
            )
            continue
        subnet = holder(read.address)
        if subnet is None:
            left.add("Global reservation(s) not imported, in no imported subnet", subject)
        elif not subnet.uses_global_reservations:
            left.add(
                "Global reservation(s) not imported, reservations-global is not on in the "
                "subnet that holds the address, so Kea did not use them there",
                subject,
            )
        else:
            placed += 1
            subnet.scope.parse_warnings.extend(read.notes)
            subnet.scope.reservations.append(read.reservation)
    warnings.extend(f"{family.wrapper}: {line}" for line in left.lines())
    if placed:
        warnings.append(
            f"{family.wrapper}: {placed} global reservation(s) put on the subnet that holds "
            "the address. Kea applied them in every subnet with reservations-global on; here "
            "they apply in that one."
        )
    # Kea counts a client with a global reservation as known everywhere.
    for subnet in subnets:
        unknown = _unknown_pools(subnet.scope.pools)
        if unknown and subnet.uses_global_reservations:
            subnet.scope.parse_warnings.append(
                f"Pool(s) {capped(unknown)} serve unknown clients only. A client whose global "
                "reservation is in another scope, or is not imported, is unknown here and can "
                "use them."
            )


def _identity(entry: Any) -> Any:
    if not isinstance(entry, dict):
        return entry
    keys = ("hw-address", "duid", "client-id", "circuit-id", "flex-id", "hostname")
    return next((entry[k] for k in keys if entry.get(k)), "?")


# ── classes ──────────────────────────────────────────────────────────

_DROP_V4_TERM = re.compile(
    r"hexstring\(\s*pkt4\.mac\s*,\s*':'\s*\)\s*==\s*'((?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})'"
)


def _drop_macs(test: str, address_family: str) -> list[str] | None:
    """The MAC addresses of a ``DROP`` test that lists nothing else, in the form
    our own agent renders a MAC block list; None for any other rule."""
    if address_family == "ipv4":
        found = [_DROP_V4_TERM.fullmatch(t.strip()) for t in re.split(r"\s+or\s+", test.strip())]
        return [m[1].lower() for m in found if m] if all(found) else None
    macs = list(dict.fromkeys(re.findall(r"== 0x([0-9a-f]{12})\)", test)))
    # Exactly the four ways ``_build_drop_expression_v6`` of the agent writes one.
    expected = " or ".join(
        f"(substring(option[1].hex, 0, 4) == 0x00030001 and substring(option[1].hex, 4, 6) == 0x{h})"
        f" or (substring(option[1].hex, 0, 4) == 0x00010001 and substring(option[1].hex, 8, 6) == 0x{h})"
        f" or (substring(relay6[-1].option[79].hex, 0, 2) == 0x0001 and substring(relay6[-1].option[79].hex, 2, 6) == 0x{h})"
        f" or (substring(relay6[0].option[79].hex, 0, 2) == 0x0001 and substring(relay6[0].option[79].hex, 2, 6) == 0x{h})"
        for h in macs
    )
    if not macs or test != expected:
        return None
    return [":".join(h[i : i + 2] for i in range(0, 12, 2)) for h in macs]


def _parse_client_classes(
    raw: Any,
    *,
    family: _Family,
    warnings: list[str],
    blocks: dict[str, ImportedMACBlock],
) -> list[ImportedClientClass]:
    """The block's classes. Also records on ``family`` which of them a pool can
    be limited to, and whether a ``DROP`` class refuses clients."""
    out: list[ImportedClientClass] = []
    for entry in _list(raw, f"{family.wrapper}: client-classes", warnings):
        if not isinstance(entry, dict) or not entry.get("name"):
            warnings.append(f"{family.wrapper}: a client class with no name is not imported.")
            continue
        name = str(entry["name"])
        who = f"{family.wrapper}: class {_show(name)!r}"
        test = str(entry.get("test") or "")
        additional = bool(entry.get("only-in-additional-list") or entry.get("only-if-required"))
        never: dict[str, None] = {}
        options = _parse_option_data(
            entry.get("option-data"),
            where=f"{who}: ",
            notes=warnings,
            never=never,
            blank=never,
            **family.reading,
        )
        _note_never_below(never, who, warnings)
        unread = _unread_keys(entry, _CLASS_KEYS)
        if unread:
            warnings.append(f"{who}: {_key_names(unread)} not imported.")
        # Any other reserved name (``drop``, ``HA_*``, a name SpatiumDDI
        # generates) is shown in the preview but not created.
        reserved = reserved_name_reason(name)
        warning = f"Not imported: {reserved}." if reserved else None
        if name == "DROP":
            macs = _drop_macs(test, family.address_family) if test else []
            # A template class refuses by its ``template-test``.
            if entry.get("template-test"):
                macs = None
            if macs is None:
                family.drop_refuses = True
                warning = (
                    f"{warning} Kea refuses the clients it matches, and SpatiumDDI cannot: "
                    "the pools of this file are not imported. Its reservations are, and a "
                    "client the rule matches is still answered from one."
                )
            elif macs:
                for mac in macs:
                    blocks.setdefault(
                        mac, ImportedMACBlock(mac_address=mac, description="Kea class DROP")
                    )
                warning = f"{warning} Its MAC addresses are imported as MAC blocks."
        elif additional:
            family.additional_only.add(name)
            what = f" and its option(s) {capped(list(options))}" if options else ""
            warnings.append(
                f"{who}: only-in-additional-list{what} not imported: the class is evaluated "
                "for every client here, so it gives no options and no pool is limited to it."
            )
            options = {}
        if not reserved:
            family.classes.add(name)
        out.append(
            ImportedClientClass(
                name=name,
                match_expression=test,
                address_family=family.address_family,
                options=options,
                supported=reserved is None,
                warning=warning,
            )
        )
    return out


def _merge_family_twins(classes: list[ImportedClientClass]) -> list[ImportedClientClass]:
    """One class per name across the Dhcp4 and Dhcp6 blocks (#1229).

    A class defined in both blocks under one name is how a dual-stack Kea
    config spells "this class in both daemons"; the commit keys on the name,
    so the second copy would be skipped as existing and the class would
    silently vanish from Dhcp6. Same test and no conflicting option → one
    ``dual`` class holding both option sets (``options_for_family`` routes
    each). Otherwise the twin cannot be expressed as one row, and it goes to
    manual review rather than being dropped without a word.
    """
    by_name: dict[str, ImportedClientClass] = {}
    out: list[ImportedClientClass] = []
    for cc in classes:
        twin = by_name.get(cc.name)
        if twin is None:
            by_name[cc.name] = cc
            out.append(cc)
            continue
        shared = set(twin.options) & set(cc.options)
        if twin.match_expression == cc.match_expression and all(
            twin.options[k] == cc.options[k] for k in shared
        ):
            twin.address_family = "dual"
            twin.options = {**twin.options, **cc.options}
            continue
        cc.supported = False
        cc.warning = (
            f"class '{cc.name}' is defined in both Dhcp4 and Dhcp6 with a different "
            "test or option values; SpatiumDDI holds one class per name, so the "
            f"{cc.address_family} copy needs recreating by hand"
        )
        out.append(cc)
    return out


def _clean(node: Any) -> Any:
    """``node`` with no string a database or a response cannot take (a NUL or a
    lone surrogate), and refused when nested beyond anything Kea writes."""
    stack: list[tuple[Any, int]] = [(node, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > _MAX_DEPTH:
            raise KeaImportError("Not a Kea config: it is nested too deeply")
        items = current.items() if isinstance(current, dict) else enumerate(current)
        for key, value in list(items):
            if isinstance(value, str):
                current[key] = value.replace("\x00", "").encode("utf-8", "replace").decode()
            elif isinstance(value, (dict, list)):
                stack.append((value, depth + 1))
    return node


def _codes_by_name(raw: Any, space: str) -> dict[str, int]:
    """``{name: code}`` of the file's own ``option-def`` in the standard space."""
    out: dict[str, int] = {}
    for d in raw if isinstance(raw, list) else []:
        if (
            isinstance(d, dict)
            and isinstance(d.get("name"), str)
            and isinstance(d.get("code"), int)
            and d.get("space") in (None, space)
        ):
            out[d["name"]] = d["code"]
    return out


def _class_over_top_warnings(classes: list[ImportedClientClass], from_top: set[str]) -> list[str]:
    """Kea takes a class's option before one of the top of the file. Here that
    one becomes the scope's, which comes before the class's."""
    out: list[str] = []
    for cc in classes:
        both = sorted(set(cc.options) & from_top) if cc.supported else []
        if both:
            out.append(
                f"class {_show(cc.name)!r} and the top of the file both set {capped(both)}: "
                "Kea gave the class's members the class's value, and an imported scope gives "
                "them the top's."
            )
    return out


def _dhcp_block(obj: dict[str, Any], wrapper: str, subnet_key: str) -> dict[str, Any] | None:
    """Resolve the Dhcp4 / Dhcp6 body whether the config is wrapped
    (``{"Dhcp4": {...}}``) or bare (``{"subnet4": [...]}``)."""
    if wrapper in obj and isinstance(obj[wrapper], dict):
        return obj[wrapper]
    if subnet_key in obj:
        return obj
    # A bare body of shared networks alone (#3336): only the family its
    # members are written in, or a v4 body would be read as Dhcp6 too.
    networks = obj.get("shared-networks")
    if isinstance(networks, list) and any(
        isinstance(sn, dict) and subnet_key in sn for sn in networks
    ):
        return obj
    return None


def parse_kea_config(data: bytes) -> ImportPreview:
    """Parse an uploaded Kea config into the canonical import preview."""
    if len(data) > MAX_CONFIG_BYTES:
        raise KeaImportError(f"Upload exceeds {MAX_CONFIG_BYTES // (1024 * 1024)} MB limit")
    if not data:
        raise KeaImportError("Empty upload")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise KeaImportError(f"File is not UTF-8 text: {exc}") from exc

    try:
        obj = json.loads(_strip_jsonc(text))
    except json.JSONDecodeError as exc:
        raise KeaImportError(f"Not valid Kea JSON (after comment stripping): {exc}") from exc
    except (RecursionError, ValueError) as exc:
        raise KeaImportError("Not valid Kea JSON: nested too deeply or a number too long") from exc
    if not isinstance(obj, dict):
        raise KeaImportError("Top-level Kea config must be a JSON object")
    obj = _clean(obj)

    warnings: list[str] = []
    unsupported: list[str] = []
    scopes: list[ImportedScope] = []
    client_classes: list[ImportedClientClass] = []
    blocks: dict[str, ImportedMACBlock] = {}
    over_top: list[str] = []
    # Subnets the file gives no lease time, named in one warning.
    unstated: list[str] = []

    for wrapper, subnet_key, af in (("Dhcp4", "subnet4", "ipv4"), ("Dhcp6", "subnet6", "ipv6")):
        block = _dhcp_block(obj, wrapper, subnet_key)
        if block is None:
            continue
        family = _Family(address_family=af, wrapper=wrapper)
        family.codes_by_name = _codes_by_name(block.get("option-def"), _option_space(af))
        # Classes first: the pools are read against them.
        classes = _parse_client_classes(
            block.get("client-classes"), family=family, warnings=warnings, blocks=blocks
        )
        top_never: dict[str, None] = {}
        global_options = _parse_option_data(
            block.get("option-data"),
            **family.reading,
            where=f"{wrapper}: at the top of the file, ",
            notes=warnings,
            never=top_never,
        )
        for key in top_never:
            global_options.pop(key, None)
        global_lease_time = (
            _int(block.get("valid-lifetime"), f"{wrapper}: valid-lifetime", warnings) or None
        )
        global_ddns = block.get("ddns-send-updates")
        # #6791 — the line on the options at the top goes here, and is written
        # once the subnets show which of them a scope takes.
        options_at = len(warnings)
        # #1690 — the global timers every subnet without its own inherits; the
        # per-subnet ones are warned about in ``_parse_subnet``.
        global_timers = [k for k in ("renew-timer", "rebind-timer") if block.get(k) is not None]
        if global_timers:
            warnings.append(
                f"{wrapper}: global {' and '.join(global_timers)} "
                f"({', '.join(_show(block[k]) for k in global_timers)} s) not imported — "
                "renew/rebind times are derived from each lease and cannot be set."
            )
        top_keys = _top_level_keys(block)
        if top_keys:
            warnings.append(
                f"{wrapper}: the top of the file sets {_key_names(top_keys)}, which the "
                "imported scopes do not carry — set it up by hand after the import."
            )
        lifetimes: dict[str, Any] = {
            k: block[k] for k in ("min-valid-lifetime", "max-valid-lifetime") if k in block
        }
        top = _Above(options=global_options, never=top_never, levels=[block])
        # Subnets under a shared network are flattened into scopes, as the ISC
        # importer does (#3336). A member inherits what the levels over it say
        # and a scope holds; its own value wins. The rest is named.
        members: list[tuple[dict[str, Any], _Above]] = [
            ({**lifetimes, **s}, top)
            for s in _list(block.get(subnet_key), f"{wrapper}: {subnet_key}", warnings)
            if isinstance(s, dict)
        ]
        for sn in _list(block.get("shared-networks"), f"{wrapper}: shared-networks", warnings):
            if not isinstance(sn, dict):
                continue
            sn_name = str(sn.get("name") or "(unnamed)")
            sn_who = f"{wrapper}: shared network {_show(sn_name)!r}"
            sn_subnets = [
                s
                for s in _list(sn.get(subnet_key), f"{sn_who}: {subnet_key}", warnings)
                if isinstance(s, dict)
            ]
            warnings.append(
                f"{wrapper}: shared network {_show(sn_name)!r} flattened — its "
                f"{len(sn_subnets)} member subnet(s) imported individually; SpatiumDDI has "
                "no shared-network grouping."
            )
            not_carried = _unmodelled_keys(sn, _SHARED_KEYS) + [
                k for k in ("renew-timer", "rebind-timer") if sn.get(k) is not None
            ]
            if not_carried:
                warnings.append(
                    f"{sn_who} sets {_key_names(not_carried)}, which its member scopes do not "
                    "carry — set it up by hand after the import."
                )
            never = dict(top_never)
            blank: dict[str, None] = {}
            own = _parse_option_data(
                sn.get("option-data"),
                **family.reading,
                where=f"{sn_who}: ",
                notes=warnings,
                never=never,
                blank=blank,
            )
            above = _Above(
                options={k: v for k, v in global_options.items() if k not in blank} | own,
                never=never,
                limits=_limits(sn, "shared network"),
                relay=_relay(sn, warnings),
                network_keys=set(own),
                levels=[block, sn],
            )
            inherited: dict[str, Any] = dict(lifetimes)
            inherited.update({k: sn[k] for k in _INHERITED_SCALARS if k in sn})
            members.extend(({**inherited, **s}, above) for s in sn_subnets)
        subnets: list[_Subnet] = []
        for raw_subnet, above in members:
            subnet = _parse_subnet(
                raw_subnet,
                family=family,
                above=above,
                top_keys=set(global_options),
                global_lease_time=global_lease_time,
                global_ddns=global_ddns,
                warnings=warnings,
                unstated=unstated,
                blocks=blocks,
            )
            if subnet is not None:
                subnets.append(subnet)
        _place_global_reservations(
            block.get("reservations"),
            subnets,
            family=family,
            never=top_never,
            warnings=warnings,
            blocks=blocks,
        )
        from_top = {k for s in subnets for k in s.from_top}
        if from_top:
            warnings.insert(
                options_at,
                f"{wrapper}: {len(from_top)} option(s) at the top of the file put on each "
                f"imported {af} scope that has no value of its own for them (SpatiumDDI has "
                "no group-wide option surface on import).",
            )
        over_top.extend(_class_over_top_warnings(classes, from_top))
        scopes.extend(s.scope for s in subnets)
        client_classes.extend(classes)
        for key, note in _UNSUPPORTED_KEYS.items():
            if key in block:
                unsupported.append(note)

    client_classes = _merge_family_twins(client_classes)
    warnings.extend(over_top)
    for scope in scopes:
        scope.parse_warnings = bounded_lines(scope.parse_warnings)
    if unstated:
        warnings.append(
            default_lease_warning("valid-lifetime", unstated, _KEA_DEFAULT_LEASE, "Kea's")
        )

    if not scopes and not client_classes:
        raise KeaImportError(
            "No Dhcp4/Dhcp6 subnets or client-classes found — is this a Kea config file?"
        )

    af_hist: dict[str, int] = {}
    for s in scopes:
        af_hist[s.address_family] = af_hist.get(s.address_family, 0) + 1

    return ImportPreview(
        source="kea",
        scopes=scopes,
        client_classes=client_classes,
        conflicts=[],  # populated by the router against the target group
        warnings=bounded_lines(warnings),
        unsupported=sorted(set(unsupported)),
        total_pools=sum(len(s.pools) for s in scopes),
        total_reservations=sum(len(s.reservations) for s in scopes),
        address_family_histogram=af_hist,
        mac_blocks=list(blocks.values()),
    )
