"""DHCP option names and values, checked on write (#1228).

Scope, pool, static, option-template, client-class and device-policy options
are free-form ``{name: value}`` mappings, and until #1228 only the two FQDN
options were checked. That mattered more than it looks, because of how the
two failure modes land:

* a **value** Kea cannot parse — ``routers: "10.0.0.1, bogus"``, an MTU of
  70000, a raw ``code:43`` holding text where hex is required — makes Kea
  reject the ENTIRE config for the server group. Since #882 the agent reverts
  and alerts, but every later change to the group is blocked behind it until
  somebody finds the bad option. The builtin DHCP Editor role can write one;
* a **name** the renderer does not know is dropped by the agent with a log
  line nobody reads. The operator sees the option saved and it is never
  served.

So the vocabulary here is the RENDERER's, not the IANA catalogue's: a name is
accepted only if ``render_kea`` will actually emit it. The tables are imported
from the Kea driver rather than copied, which is the #856 lesson — a second
copy of an option table drifts.

Accepted keys:

* the canonical SpatiumDDI names (``STANDARD_OPTION_NAMES`` for DHCPv4, the
  Kea v6 name map for DHCPv6), each with a value type;
* ``code:NN`` for the raw codes SpatiumDDI ships an ``option-def`` for — the
  agent strips any other raw code, and Kea types an undefined one as binary,
  so no other code can be delivered;
* ``opt-NN``, the Windows DHCP importer's spelling for an option it does not
  canonicalise. Only the Windows driver reads it, and the Windows cmdlet
  checks the value, so only the code range is checked here.

Which raw spelling a group accepts depends on its servers (#1296), because
each driver silently drops the other's: Kea and FortiGate read ``code:NN``
and skip ``opt-NN``, Windows reads ``opt-NN`` and skips ``code:NN``. So the
caller passes ``raw_codes``: ``"code"`` for a group with no Windows member
(Kea, FortiGate, or no servers yet), ``"opt"`` for an all-Windows group, and
``"none"`` for a group mixing Windows with another driver, where neither
spelling reaches every member. (#1110 refuses only the Kea + Windows mix for
new servers; FortiGate + Windows can still be assembled.)

Everything else — including ``option_data``, the raw Kea passthrough that
internal producers (#972) merge in at bundle time — is refused.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from functools import lru_cache
from typing import Any, Protocol

from app.core.address_text import parse_address
from app.core.dns_names import contains_control_chars, validate_fqdn
from app.core.json_equality import json_equal
from app.drivers.dhcp.base import STANDARD_OPTION_NAMES
from app.drivers.dhcp.kea import (
    _KEA_OPTION_NAMES,
    _KEA_OPTION_NAMES_V6,
    _KEA_VENDOR_OPTION_DEFS,
)
from app.services.dhcp.option_codes import get_by_code
from app.services.dhcp.voip_options import load_catalog as load_voip_catalog

# Canonical code → SpatiumDDI name, for list-form entries that carry a code.
CODE_TO_NAME: dict[int, str] = {
    2: "time-offset",
    3: "routers",
    6: "dns-servers",
    15: "domain-name",
    26: "mtu",
    28: "broadcast-address",
    42: "ntp-servers",
    66: "tftp-server-name",
    67: "bootfile-name",
    119: "domain-search",
    150: "tftp-server-address",
}

# Other spellings that collapse onto a canonical name. ``domain-name-servers``
# is what the frontend historically sent for option 6 (#583); the Kea
# spellings are accepted because the agent already reads them (#856) and an
# API client that speaks Kea should not be refused for it.
OPTION_NAME_ALIASES: dict[str, str] = {
    "domain-name-servers": "dns-servers",
    "interface-mtu": "mtu",
    "boot-file-name": "bootfile-name",
}

_RAW_CODE = re.compile(r"^code:(\d+)$")
_WINDOWS_CODE = re.compile(r"^opt-(\d+)$")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_NAME_TO_CODE: dict[str, int] = {v: k for k, v in CODE_TO_NAME.items()}


def option_key_code(key: str) -> int | None:
    """The DHCP option code a stored key stands for, or ``None``.

    Covers the canonical names, their aliases, and the ``code:NN`` /
    ``opt-NN`` raw spellings, so a raw code reads back under its own number
    rather than as ``0``.
    """
    canon = OPTION_NAME_ALIASES.get(key, key)
    if canon in _NAME_TO_CODE:
        return _NAME_TO_CODE[canon]
    m = _RAW_CODE.fullmatch(key) or _WINDOWS_CODE.fullmatch(key)
    return int(m.group(1)) if m else None


def _is_unset(value: Any) -> bool:
    """The renderer skips these for a named option, so they are not an error."""
    return value is None or value == "" or value == []


def _items(value: Any) -> list[Any]:
    """A list option arrives as a list, or as the comma-separated string the
    renderer would have joined it into."""
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        return [p for p in (s.strip() for s in value.split(",")) if p]
    return [value]


def _scalar(value: Any) -> Any:
    """A single-valued option; a one-element list is accepted because the
    Windows importer wraps every value in one."""
    if isinstance(value, list):
        if len(value) != 1:
            raise ValueError("takes a single value, not a list")
        return value[0]
    return value


def _check_ip_list(value: Any, version: int) -> None:
    items = _items(value)
    if not items:
        raise ValueError(f"needs at least one IPv{version} address")
    for item in items:
        if not isinstance(item, str):
            raise ValueError(f"{item!r} is not an IPv{version} address")
        try:
            addr = parse_address(item.strip())
        except ValueError:
            raise ValueError(f"{item!r} is not an IPv{version} address") from None
        if addr.version != version:
            raise ValueError(f"{item!r} is not an IPv{version} address")


def _ipv4_list(value: Any) -> None:
    _check_ip_list(value, 4)


def _ipv6_list(value: Any) -> None:
    _check_ip_list(value, 6)


def _ipv4(value: Any) -> None:
    _check_ip_list([_scalar(value)], 4)


def _string(value: Any) -> None:
    v = _scalar(value)
    if isinstance(v, bool) or not isinstance(v, (str, int)):
        raise ValueError("must be a string")
    text = str(v)
    if not text.strip():
        raise ValueError("must not be blank")
    if contains_control_chars(text):
        raise ValueError("must not contain control characters")


def _integer(low: int, high: int) -> Callable[[Any], None]:
    def check(value: Any) -> None:
        v = _scalar(value)
        if isinstance(v, bool):
            raise ValueError("must be an integer")
        try:
            n = int(str(v).strip())
        except ValueError:
            raise ValueError(f"{v!r} is not an integer") from None
        if not low <= n <= high:
            raise ValueError(f"{n} is outside {low}..{high}")

    return check


def _fqdn(value: Any) -> None:
    v = _scalar(value)
    if not isinstance(v, str) or not v.strip():
        raise ValueError("must not be blank")
    validate_fqdn(v, field="value")


def _fqdn_list(value: Any) -> None:
    items = _items(value)
    if not items:
        raise ValueError("needs at least one domain")
    for item in items:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("contains a blank entry")
        validate_fqdn(item, field="value")


def _hex(value: Any) -> None:
    v = _scalar(value)
    if not isinstance(v, str) or not v:
        raise ValueError("must be hex digits")
    # Measured against kea-dhcp4 3.0.3 with a ``binary`` option-def: a ``0x``
    # prefix, ``:`` separators and an odd digit count are all rejected, and
    # take the whole config with them.
    if not _HEX.fullmatch(v):
        raise ValueError("must be hex digits only, with no 0x prefix and no separators")
    if len(v) % 2:
        raise ValueError("must be an even number of hex digits (whole bytes)")


_V4_CHECKS: dict[str, Callable[[Any], None]] = {
    "routers": _ipv4_list,
    "dns-servers": _ipv4_list,
    "ntp-servers": _ipv4_list,
    "tftp-server-address": _ipv4_list,
    "broadcast-address": _ipv4,
    "domain-name": _fqdn,
    "domain-search": _fqdn_list,
    "tftp-server-name": _string,
    "bootfile-name": _string,
    # RFC 2132 §5.1: the minimum legal MTU is 68.
    "mtu": _integer(68, 65535),
    "time-offset": _integer(-(2**31), 2**31 - 1),
}

_V6_CHECKS: dict[str, Callable[[Any], None]] = {
    "dns-servers": _ipv6_list,
    "ntp-servers": _ipv6_list,
    "domain-search": _fqdn_list,
    "bootfile-name": _string,  # rendered as bootfile-url
}


_TABLES = {"ipv4": _V4_CHECKS, "ipv6": _V6_CHECKS}


def renderer_vocabularies() -> tuple[set[str], set[str], set[str], set[str], set[str]]:
    """The checked names beside the renderer's own tables, for the test that
    pins them equal — adding an option to the Kea driver without a value check
    here then fails CI instead of being refused as unknown."""
    return (
        set(_V4_CHECKS),
        set(STANDARD_OPTION_NAMES),
        set(_KEA_OPTION_NAMES),
        set(_V6_CHECKS),
        set(_KEA_OPTION_NAMES_V6),
    )


def _raw_code_check(code: int) -> Callable[[Any], None]:
    spec = _KEA_VENDOR_OPTION_DEFS[code]
    kind = spec.get("type")
    if kind == "binary":
        return _hex
    if kind == "ipv4-address":
        return _ipv4_list if spec.get("array") else _ipv4
    return _string


def _describe_code(code: int) -> str:
    known = get_by_code(code)
    return f"option {code} ({known.name})" if known else f"option {code}"


# Every stored spelling of options 15 and 119 that reaches a server (#1347):
# the canonical names, and the Windows raw spelling ``opt-NN``, which the
# Windows driver writes as option 15 / 119 just the same. ``code:15`` /
# ``code:119`` are refused on write (no option-def), and a list-form entry
# carrying code 15 / 119 is keyed by its canonical name before this runs.
# Each maps to the rule the write check applies, which gates the rewrite.
_FQDN_OPTION_RULES: dict[str, Callable[[Any], None]] = {
    "domain-name": _fqdn,
    "domain-search": _fqdn_list,
    "opt-15": _fqdn,
    "opt-119": _fqdn_list,
}


def _canonical_str(value: str) -> str | None:
    """The DNS form of one string (comma-separated entries allowed), or
    ``None`` when any entry is refused by ``validate_fqdn``."""
    out: list[str] = []
    for part in (p.strip() for p in value.split(",")):
        if not part:
            continue
        try:
            out.append(validate_fqdn(part, field="value"))
        except ValueError:
            return None
    return ", ".join(out) if out else None


def _canonical_fqdn(value: Any) -> Any:
    """``validate_fqdn``'s DNS form of one value, or the value untouched.

    All or nothing: when any entry is refused by ``validate_fqdn`` (a value
    stored before the write check existed, #597) the WHOLE value is returned
    as it is. Rewriting only the valid entries would make the stored value
    compare unequal to the round-tripped one, and the scope update path
    validates every option that changed (#1228) — so an unrelated edit of a
    scope carrying a grandfathered list would start answering 422.
    A list stays a list; a comma-separated string stays one string.
    """
    if isinstance(value, str):
        canon = _canonical_str(value)
        return value if canon is None else canon
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            canon = _canonical_str(item) if isinstance(item, str) else None
            if canon is None:
                return value
            out.append(canon)
        return out
    return value


def canonical_domain_options(options: Mapping[str, Any] | None) -> dict[str, Any]:
    """Copy of ``options`` with ``domain-name`` / ``domain-search`` in the DNS
    form ``validate_fqdn`` returns (IDNA A-labels, lower case, no root dot, #2924).

    Kea and Windows serve these strings to clients verbatim, and the zones the
    product stores for the same name are A-labels, so the two must agree. Used
    at write time (``normalize_options``) and again at render time, so rows
    stored before the fix are served in the same form without a migration.

    Deterministic and idempotent, so the config-bundle ETag moves once for a
    row stored in another form and is stable after that. A value is rewritten
    only when the rewritten form passes the same check the write path runs:
    otherwise a grandfathered value the check would refuse (a two-entry
    ``domain-name``, say) would read as changed and block an unrelated edit.
    """
    out = dict(options or {})
    for key, rule in _FQDN_OPTION_RULES.items():
        if key not in out or _is_unset(out[key]):
            continue
        canon = _canonical_fqdn(out[key])
        if canon == out[key]:
            continue
        try:
            rule(canon)
        except ValueError:
            continue
        out[key] = canon
    return out


def normalize_options(raw: Any, *, raw_codes: str = "code") -> dict[str, Any]:
    """Accept ``{name: value}`` or ``[{code, name, value}, …]``; return a mapping.

    The domain options come back in their DNS form (see
    ``canonical_domain_options``).
    """
    return canonical_domain_options(_normalize_options_raw(raw, raw_codes=raw_codes))


def _normalize_options_raw(raw: Any, *, raw_codes: str = "code") -> dict[str, Any]:
    """Accept ``{name: value}`` or ``[{code, name, value}, …]``; return a mapping.

    Does not validate. A list entry is keyed by its name when that name is one
    SpatiumDDI renders, else by its code: the custom-options editor sends the
    IANA catalogue name (``vendor-encapsulated-options``), which the renderer
    does not know, alongside a code (43) it can deliver as ``code:43``.

    ``raw_codes`` is the spelling the group's servers read (#1347): a
    catalogue pick on a Windows group is keyed ``opt-43``, which Windows
    serves, rather than ``code:43``, which the write check would refuse.

    Raises ``ValueError`` when two list entries resolve to the same key (by
    name, by code, or one of each): keeping either would silently store a
    value other than the one the client sent (#3614). A dict cannot repeat a
    key, so it never raises.
    """
    if raw is None:
        return {}
    if isinstance(raw, dict):
        return {OPTION_NAME_ALIASES.get(str(k), str(k)): v for k, v in raw.items()}
    if not isinstance(raw, list):
        return {}
    out: dict[str, Any] = {}
    seen: dict[str, dict[str, Any]] = {}
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        name = OPTION_NAME_ALIASES.get(str(name), str(name)) if name else None
        code = entry.get("code")
        try:
            code_int = int(code) if code not in (None, "", 0, "0") else None
        except (TypeError, ValueError):
            code_int = None
        known = name is not None and (
            name in _V4_CHECKS or name in _V6_CHECKS or _is_code_key(name)
        )
        # A raw-code name (``code:43``) that disagrees with the entry's code
        # yields to the code: the options editor updates ``code`` as the
        # operator retypes it and leaves the old name behind, so keying by the
        # name would silently discard the change. Canonical names are left
        # alone — their code differs by family (v6 ``dns-servers`` is 23).
        if (
            known
            and code_int is not None
            and _is_code_key(str(name))
            and option_key_code(str(name)) != code_int
        ):
            known = False
        if known:
            key = str(name)
        elif code_int is not None:
            raw_key = f"opt-{code_int}" if raw_codes == "opt" else f"code:{code_int}"
            key = CODE_TO_NAME.get(code_int) or raw_key
        elif name:
            key = name  # unknown, and validation will say so
        else:
            continue
        if key in seen:
            raise ValueError(
                f"Option {key!r} is given more than once: "
                f"{_describe_entry(seen[key])} and {_describe_entry(entry)}. "
                "Send each option once."
            )
        seen[key] = entry
        out[key] = entry.get("value")
    return out


def _describe_entry(entry: Mapping[str, Any]) -> str:
    parts = [
        f"{k}={entry[k]!r}" for k in ("name", "code", "value") if entry.get(k) not in (None, "")
    ]
    return "{" + ", ".join(parts) + "}"


def _is_code_key(key: str) -> bool:
    return bool(_RAW_CODE.fullmatch(key) or _WINDOWS_CODE.fullmatch(key))


def _supported(address_family: str) -> str:
    if address_family == "ipv6":
        names = set(_V6_CHECKS)
    elif address_family == "dual":
        names = set(_V4_CHECKS) | set(_V6_CHECKS)
    else:
        names = set(_V4_CHECKS)
    return ", ".join(sorted(names))


RAW_CODES_KEA = "code"
RAW_CODES_WINDOWS = "opt"
RAW_CODES_NONE = "none"


def _refuse_raw_spelling(key: str, code: str, raw_codes: str) -> None:
    """Refuse a raw-code key the group's servers would drop (#1296)."""
    if raw_codes == RAW_CODES_NONE:
        raise ValueError(
            f"option '{key}': this group mixes Windows and non-Windows DHCP servers, and "
            "each drops the other's raw option spelling (Windows reads opt-NN, Kea and "
            "FortiGate read code:NN), so no raw code reaches every server; use a named "
            "option, or move the servers into single-driver groups"
        )
    if key.startswith("opt-") and raw_codes != RAW_CODES_WINDOWS:
        raise ValueError(
            f"option '{key}': opt-NN is the Windows DHCP spelling, and this group's "
            f"servers drop it; use code:{code}"
        )
    if key.startswith("code:") and raw_codes == RAW_CODES_WINDOWS:
        raise ValueError(f"option '{key}': Windows DHCP servers drop code:NN; use opt-{code}")


def _check_one(key: str, value: Any, address_family: str, raw_codes: str = RAW_CODES_KEA) -> None:
    """Raise ``ValueError`` naming ``key`` when it cannot be rendered."""
    if key == "option_data":
        raise ValueError(
            "option 'option_data' (raw Kea option-data) cannot be set over the API; "
            "use named options or code:NN"
        )

    raw = _RAW_CODE.fullmatch(key)
    if raw:
        code = int(raw.group(1))
        # Before the spelling check: naming the other spelling on a v6 scope
        # would send the operator to a key that is refused too.
        if address_family == "ipv6":
            raise ValueError(f"option '{key}': raw option codes are DHCPv4 only")
        # (``dual`` accepts one: it renders into Dhcp4 only.)
        _refuse_raw_spelling(key, raw.group(1), raw_codes)
        if code not in _KEA_VENDOR_OPTION_DEFS:
            supported = ", ".join(f"code:{c}" for c in sorted(_KEA_VENDOR_OPTION_DEFS))
            raise ValueError(
                f"option '{key}': SpatiumDDI cannot deliver {_describe_code(code)} "
                f"to Kea; raw codes it can deliver are {supported}"
            )
        if _is_unset(value):
            raise ValueError(f"option '{key}': has no value")
        try:
            _raw_code_check(code)(value)
        except ValueError as exc:
            raise ValueError(f"option '{key}': {exc}") from None
        return

    win = _WINDOWS_CODE.fullmatch(key)
    if win:
        if address_family == "ipv6":
            # Every raw spelling is v4-only: ``code:NN`` above, and Windows
            # writes options with ``Set-DhcpServerv4OptionValue`` alone, so an
            # ``opt-NN`` on a v6 scope reaches no server either (#1347).
            raise ValueError(f"option '{key}': raw option codes are DHCPv4 only")
        _refuse_raw_spelling(key, win.group(1), raw_codes)
        if not 1 <= int(win.group(1)) <= 254:
            raise ValueError(f"option '{key}': option codes run 1..254")
        return

    families = ("ipv4", "ipv6") if address_family == "dual" else (address_family,)
    known_in = [f for f in families if key in _TABLES[f]]
    if not known_in:
        if address_family == "ipv6" and key in _V4_CHECKS:
            raise ValueError(f"option '{key}': has no DHCPv6 equivalent")
        raise ValueError(
            f"unknown DHCP option '{key}'; supported names are "
            f"{_supported(address_family)}, or code:NN for a raw code"
        )
    if _is_unset(value):
        return
    # A ``dual`` client class sends each option to whichever family it is
    # valid in (``options_for_family``), so one family accepting it is enough.
    # The error reported is the first family's: DHCPv4 when the name is in both.
    first: ValueError | None = None
    for fam in known_in:
        try:
            _TABLES[fam][key](value)
            return
        except ValueError as exc:
            first = first or exc
    raise ValueError(f"option '{key}': {first}") from None


def _fits(key: str, value: Any, family: str) -> bool:
    """Would this one option render validly into ``family``'s daemon?"""
    try:
        _check_one(key, value, family)
    except ValueError:
        return False
    return True


def options_for_family(options: Mapping[str, Any], family: str) -> dict[str, Any]:
    """The part of a ``dual`` client class's options that belongs in ``family``.

    ``dns-servers`` exists in both daemons with a different address type, so
    one map cannot be rendered into both (#1295): an IPv4 list reaches Dhcp6
    as an IPv6 option and Kea rejects the whole config. Each option goes to
    the families it is valid in, and a v4-only one (``routers``) stays out of
    Dhcp6 as it always has.

    Keys are checked under their canonical name, so a class stored before
    #583 normalised ``domain-name-servers`` keeps it. And Dhcp4 still gets an
    option neither family accepts — a grandfathered value, stored before the
    write check existed — because before #1229 Dhcp4 received the class's
    whole map; only an option that fits Dhcp6 and not Dhcp4 is withheld from
    it. Dhcp6 gets strictly what it accepts, which is the #1295 fix.
    """
    other = "ipv6" if family == "ipv4" else "ipv4"
    out: dict[str, Any] = {}
    for k, v in options.items():
        key = OPTION_NAME_ALIASES.get(str(k), str(k))
        if _fits(key, v, family) or (family == "ipv4" and not _fits(key, v, other)):
            out[k] = v
    return out


# Kea tokens only one daemon parses (measured with ``kea-dhcp4 -t`` /
# ``kea-dhcp6 -t`` 3.0.3: "pkt4 can only be used in DHCPv4", and the mirror
# image). Named ``option[...]`` lookups are family-specific too, but by option
# name, which no short list covers; Kea's own check (#882) is the backstop.
_FAMILY_TOKENS = {
    "ipv4": re.compile(r"\b(pkt4|relay4)\b"),
    "ipv6": re.compile(r"\b(pkt6|relay6)\b"),
}
# A Kea string literal — ``option[60].text == 'pkt4'`` compares against the
# text, it does not use the token, so literals are blanked before the search.
_KEA_STRING = re.compile(r"'[^']*'")


def validate_class_test(expression: str, address_family: str) -> None:
    """Raise ``ValueError`` when a client-class test uses a token the class's
    family (or one of them, for ``dual``) cannot parse (#1229)."""
    for family, other in (("ipv4", "ipv6"), ("ipv6", "ipv4")):
        if address_family not in (family, "dual"):
            continue
        hit = _FAMILY_TOKENS[other].search(_KEA_STRING.sub("''", expression or ""))
        if hit:
            label = "IPv4" if family == "ipv4" else "IPv6"
            raise ValueError(
                f"match expression uses '{hit.group(1)}', which only "
                f"kea-dhcp{other[-1]} understands; a class rendered for {label} "
                f"cannot use it — set the class's address family to {other}"
            )


# #54 — a test that reads the relay agent information option (option 82):
# ``relay4[N]``, or the option itself by code or by Kea's name for it.
_RELAY_AGENT_TOKENS = re.compile(r"\brelay4\b|\boption\s*\[\s*(?:82|dhcp-agent-options)\s*\]")


class _ClassTest(Protocol):
    @property
    def match_expression(self) -> str | None: ...

    @property
    def address_family(self) -> str | None: ...


def uses_relay_agent_info(expression: str | None) -> bool:
    """Does a Kea class test read option 82 (#54)?

    String literals are blanked first, as in :func:`validate_class_test`: a
    test comparing against the text ``'relay4'`` does not use the token.
    """
    return bool(_RELAY_AGENT_TOKENS.search(_KEA_STRING.sub("''", expression or "")))


def relay_info_retention(classes: Iterable[_ClassTest]) -> bool:
    """Should the group's Kea keep each client's relay agent information (#54)?

    True when any class rendered into Dhcp4 tests option 82. The relay is not
    in the path of a unicast renewal, so the renewal carries no option 82.
    Measured on kea-dhcp4 3.0.3: a lease from a pool restricted to such a class
    is NAKed at every renewal unless BOTH ``stash-agent-options`` and
    ``store-extended-info`` are on; either one alone still NAKs. The bundle
    turns both on from this answer.

    Takes ORM rows or ``ClientClassDef``s. A class built from a structured
    match is covered as well, because it is stored compiled to
    ``match_expression``.
    """
    return any(
        (c.address_family or "ipv4") in ("ipv4", "dual")
        and uses_relay_agent_info(c.match_expression)
        for c in classes
    )


def validate_options(
    options: Mapping[str, Any],
    *,
    address_family: str = "ipv4",
    previous: Mapping[str, Any] | None = None,
    raw_codes: str = RAW_CODES_KEA,
) -> None:
    """Raise ``ValueError`` naming the first option that cannot be rendered.

    ``address_family`` is ``ipv4``, ``ipv6``, or ``dual`` for a client class
    rendered into both daemons, where an option valid in either is accepted
    and ``options_for_family`` routes it. ``raw_codes`` is the raw-code
    spelling the group's servers read; see the module docstring.

    A key whose value is unchanged from ``previous`` is skipped, so an edit
    that round-trips a grandfathered option — stored before this check existed,
    or brought in by an importer — is not blocked by it (the #597 stance).
    """
    for key, value in _changed_options(options, previous):
        _check_one(key, value, address_family, raw_codes)


def _changed_options(
    options: Mapping[str, Any], previous: Mapping[str, Any] | None
) -> list[tuple[str, Any]]:
    """The ``(key, value)`` pairs of ``options`` not unchanged from ``previous``."""
    # Compare against the stored map under canonical names, so a row stored
    # under a legacy alias (``domain-name-servers``, #583) that the write
    # normalised still counts as unchanged.
    prev = {OPTION_NAME_ALIASES.get(str(k), str(k)): v for k, v in (previous or {}).items()}
    return [
        (str(key), value)
        for key, value in options.items()
        if not (str(key) in prev and json_equal(prev[str(key)], value))
    ]


def raw_code_keys(options: Mapping[str, Any]) -> list[str]:
    """The raw-code keys (``code:NN`` / ``opt-NN``) in ``options``."""
    return [str(k) for k in options if _is_code_key(str(k))]


def raw_keys_dropped_by(options: Mapping[str, Any], raw_codes: str) -> list[str]:
    """Raw-code keys a group with spelling ``raw_codes`` would drop (#1347)."""
    out = []
    for key in raw_code_keys(options):
        if raw_codes == RAW_CODES_NONE:
            out.append(key)
        elif key.startswith("opt-") and raw_codes != RAW_CODES_WINDOWS:
            out.append(key)
        elif key.startswith("code:") and raw_codes == RAW_CODES_WINDOWS:
            out.append(key)
    return out


def rekey_raw_options(
    options: Mapping[str, Any], *, raw_codes: str, address_family: str = "ipv4"
) -> tuple[dict[str, Any], list[str]]:
    """Re-spell raw-code keys for a group whose servers read ``raw_codes``.

    For an importer (#1347), which brings options across in the SOURCE
    server's spelling (Windows' ``opt-NN``) whatever the target group's
    servers read. Returns the re-keyed options and the keys that could not
    be carried: raw codes are DHCPv4-only, a mixed group (``none``) serves no
    raw code, and Kea can deliver only the codes it ships a definition for.
    Named options pass through unchanged.
    """
    out: dict[str, Any] = {}
    dropped: list[str] = []
    for key, value in options.items():
        key = str(key)
        match = _RAW_CODE.fullmatch(key) or _WINDOWS_CODE.fullmatch(key)
        if not match:
            out[key] = value
            continue
        code = int(match.group(1))
        if address_family != "ipv4" or raw_codes == RAW_CODES_NONE:
            dropped.append(key)
            continue
        if raw_codes == RAW_CODES_WINDOWS:
            if 1 <= code <= 254:
                out[f"opt-{code}"] = value
            else:
                dropped.append(key)
            continue
        target = f"code:{code}"
        try:
            _check_one(target, value, address_family, raw_codes)
        except ValueError:
            dropped.append(key)
            continue
        out[target] = value
    return out, dropped


def changes_raw_code(options: Mapping[str, Any], previous: Mapping[str, Any] | None = None) -> bool:
    """Whether ``options`` sets a raw-code key (``code:NN`` / ``opt-NN``) that
    ``validate_options`` would check — the only case ``raw_codes`` matters."""
    return any(_is_code_key(key) for key, _ in _changed_options(options, previous))


# ── Phone profiles (#1294) ──────────────────────────────────────────────────

# The value the VoIP starter pack seeds every option with, for the operator to
# replace. A profile is refused ``enabled`` while one is left.
PHONE_PLACEHOLDER = "CHANGE-ME"


def phone_option_key(code: int) -> str:
    """The key a phone-profile option is rendered under (#1294).

    A phone option names its CODE explicitly; the name beside it is a label.
    So the code decides what is delivered: the canonical name when SpatiumDDI
    has one for it (66 → ``tftp-server-name``), else ``code:NN``. Keying by the
    catalogue name (``polycom-config-url``) is what the agent dropped, so
    option 160 never reached a phone.
    """
    return CODE_TO_NAME.get(code) or f"code:{code}"


def _row_code(row: Mapping[str, Any]) -> int:
    """The row's option code, or 0 when it has none usable."""
    raw = row.get("code")
    try:
        return int(raw) if raw is not None else 0
    except (TypeError, ValueError):
        return 0


def _label_code(name: Any) -> int | None:
    """The option code a row's label names, or ``None`` when it names none.

    Covers the renderer's own vocabulary (canonical names, their aliases,
    ``code:NN``) and the VoIP catalogue's names (``polycom-config-url`` → 160).
    """
    if not name:
        return None
    code = option_key_code(str(name))
    if code is not None:
        return code
    return _voip_name_codes().get(str(name))


@lru_cache(maxsize=1)
def _voip_name_codes() -> dict[str, int]:
    return {o.name: o.code for v in load_voip_catalog() for o in v.options}


def _phone_row_key(row: Mapping[str, Any]) -> str | None:
    """The key one phone row renders under, or ``None`` when it renders nothing.

    The code decides. The one exception is a row stored before #1294 whose
    label contradicts its code: the write path refuses those now, but before
    it the LABEL decided when the agent knew it (``tftp-server-address`` or
    ``code:NN``) and the row was dropped when it did not (a catalogue name).
    Such a row keeps that behaviour, so an upgrade neither moves a working
    option to another code nor starts delivering one that never went out.
    """
    if not row.get("value"):
        return None
    code = _row_code(row)
    if not code:
        return None
    name = row.get("name")
    named = _label_code(name)
    if named is None or named == code:
        return phone_option_key(code)
    if option_key_code(str(name)) is None:
        return None  # a catalogue name the agent never knew: never delivered
    canon = OPTION_NAME_ALIASES.get(str(name), str(name))
    return canon if canon in _V4_CHECKS else f"code:{named}"


def phone_options_map(rows: Any) -> dict[str, Any]:
    """``[{code, name, value}, …]`` → the mapping a phone class renders.
    Rows with no value, or no usable code, are skipped."""
    out: dict[str, Any] = {}
    for row in rows or ():
        if not isinstance(row, dict):
            continue
        key = _phone_row_key(row)
        if key is not None:
            out[key] = row["value"]
    return out


def _row_identity(row: Any) -> tuple[int, str, str] | None:
    if not isinstance(row, dict):
        return None
    return (_row_code(row), str(row.get("name") or ""), str(row.get("value") or ""))


def validate_phone_options(
    rows: Any,
    *,
    previous: Any = None,
    going_live: bool = False,
    enabled: bool = False,
) -> None:
    """Raise ``ValueError`` naming the first phone option Kea could not load.

    Checks what ``phone_options_map`` will render, against DHCPv4 (a phone
    class is Dhcp4-only). Also refuses a code listed twice (one would silently
    win) and a label naming a different option than its code. Options
    unchanged from ``previous`` are skipped — the #597 stance, so a stored
    profile stays editable — unless the profile is going live, when every
    option is checked and a starter-pack placeholder left in is refused. A
    changed option on a profile that is (or stays) ``enabled`` is refused the
    placeholder too.
    """
    stored = (
        set()
        if going_live or previous is None
        else {i for i in map(_row_identity, previous or ()) if i is not None}
    )
    seen: dict[int, bool] = {}  # code → that row is unchanged from ``previous``
    for row in rows or ():
        if not isinstance(row, dict) or not row.get("value"):
            continue
        code = _row_code(row)
        if not code:
            raise ValueError(f"option code {row.get('code')!r} is not a DHCP option code")
        unchanged = _row_identity(row) in stored
        if code in seen and not (unchanged and seen[code]):
            raise ValueError(f"option {code} is listed twice")
        seen[code] = unchanged
        if unchanged:
            continue
        name = row.get("name")
        named = _label_code(name)
        if named is not None and named != code:
            raise ValueError(
                f"option {code} is labelled '{name}', which is option {named}; "
                "the code is what is delivered, so fix one or the other"
            )
        if (going_live or enabled) and str(row["value"]).strip() == PHONE_PLACEHOLDER:
            raise ValueError(
                f"option {code} still holds the starter pack's '{PHONE_PLACEHOLDER}' "
                "placeholder; set its real value before enabling the profile"
            )
    validate_options(
        phone_options_map(rows),
        address_family="ipv4",
        previous=None if going_live or previous is None else phone_options_map(previous),
    )


def phone_options_loadable(rows: Any) -> tuple[dict[str, Any], list[str]]:
    """What a phone class may render, and the keys dropped from it (#1294).

    Only options Kea can load: a profile stored before its options were
    checked may hold a value Kea rejects (the starter pack's CHANGE-ME in
    binary option 43), and one bad option rejects the WHOLE config.
    """
    kept: dict[str, Any] = {}
    dropped: list[str] = []
    for key, value in phone_options_map(rows).items():
        try:
            _check_one(key, value, "ipv4")
        except ValueError:
            dropped.append(key)
            continue
        kept[key] = value
    return kept, dropped


# ── option-60 vendor-class match (#1294, #1357) ──────────────────────────────


def vendor_class_match_renderable(value: str | None) -> bool:
    """True when *value* can sit inside Kea's ``=='<match>'`` string literal.

    A phone profile (#1294) and a PXE arch-match (#1357) both render their
    ``vendor_class_match`` as ``substring(option[60].hex,0,N)=='<match>'``.
    A ``'`` ends the literal early and Kea's lexer refuses a newline inside
    one; either rejects the WHOLE config (measured, kea-dhcp4 3.0.3).
    Control characters have no business in option 60 anyway.
    """
    return value is None or ("'" not in value and not contains_control_chars(value))


def check_vendor_class_match(value: str | None) -> str | None:
    """Pydantic validator body for ``vendor_class_match`` on write."""
    if not vendor_class_match_renderable(value):
        raise ValueError(
            f"vendor_class_match {value!r} may not contain ' or control characters — "
            "it is rendered inside a Kea string literal"
        )
    return value


def pxe_vendor_class_match(value: str | None, match_kind: str) -> str | None:
    """The option 60 match a PXE rule's test holds, or ``None`` for none.

    iPXE says it is iPXE in its user class (option 77), not in option 60, which
    carries the same ``PXEClient:...`` as the firmware's. A chain rule tests the
    user class, so ``iPXE`` typed as its vendor class (which the form's
    placeholder used to suggest) adds nothing and would match nobody (#6539).
    """
    if match_kind == "ipxe_chain" and value and value.strip().lower() == "ipxe":
        return None
    return value or None


def vendor_class_match_test(value: str) -> str:
    """The Kea ``test`` term matching an option-60 prefix.

    Measured in bytes, not characters: ``option[60].hex`` is the raw
    option, so a non-ASCII prefix measured in characters never matched.
    The caller must have checked :func:`vendor_class_match_renderable`.

    A non-ASCII prefix renders as a hex literal, not a quoted string. The
    agent writes Kea's config with ``json.dumps``' default ASCII escaping,
    and Kea's JSON lexer reads ``\\u00XX`` as ONE byte and refuses anything
    above ``\\u00ff`` outright (measured, kea-dhcp4 3.0.3): ``'Vendör'``
    would compare six bytes against a seven-byte prefix and never match,
    and ``'V€'`` would reject the group's whole config. ASCII keeps the
    quoted form so an existing bundle's ETag does not move.
    """
    raw = value.encode("utf-8")
    n = len(raw)
    if value.isascii():
        return f"substring(option[60].hex,0,{n})=='{value}'"
    return f"substring(option[60].hex,0,{n})==0x{raw.hex().upper()}"
