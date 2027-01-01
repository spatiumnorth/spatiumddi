"""Neutral ConfigBundle → Kea ``Dhcp4`` + ``Dhcp6`` JSON renderer.

The control plane emits a backend-neutral ConfigBundle describing scopes,
pools, statics, client classes, reservations and global/scope-level options.
This module converts that into a Kea-specific config document carrying BOTH
a ``Dhcp4`` and a ``Dhcp6`` block (the agent runs both daemons always-on;
the ``Dhcp6`` block is an idle skeleton when no v6 scopes exist). The two
blocks are split into separate files by ``sync.py`` because ``kea-dhcp4 -t``
rejects a stray ``Dhcp6`` key (and vice-versa).

A minimal bundle looks like::

    {
        "etag": "sha256:...",
        "schema_version": 1,
        "server": {"name": "dhcp1", "interfaces": ["eth0"]},
        "global_options": {
            "dns_servers": ["1.1.1.1"],
            "ntp_servers": ["192.0.2.123"],   # rendered as DHCP option 42
            "domain_name": "example.com",
            "domain_search": ["example.com"],
            "lease_time": 3600,
        },
        "subnets": [
            {
                "id": 1,
                "subnet": "192.0.2.0/24",
                "pools": [{"pool": "192.0.2.100 - 192.0.2.200"}],
                "options": {"routers": ["192.0.2.1"], "ntp_servers": ["192.0.2.5"]},
                "reservations": [
                    {"hw_address": "aa:bb:cc:dd:ee:ff",
                     "ip_address": "192.0.2.50",
                     "hostname": "printer1"}
                ],
                "client_class": null,
                "valid_lifetime": 3600,
            }
        ],
        "client_classes": [
            {"name": "voip", "test": "substring(option[60].hex,0,12) == 'Cisco-Phone'"}
        ],
    }

NTP servers are REQUIRED to be emitted as DHCP option 42 (RFC 2132). Users
rely on clients receiving the NTP server list via DHCP.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
from typing import Any
from urllib.parse import urlparse, urlunparse

import structlog

from .ha_tls import credential_from_failover, tls_paths
from .lease_files import lease_file_v6 as derive_lease_file_v6

_log = structlog.get_logger(__name__)

# Well-known DHCPv4 option codes we emit by name when present in the bundle.
# Kea accepts ``{"name": "ntp-servers", ...}`` natively; we include explicit
# ``code`` entries for resilience against older Kea versions.
_OPTION_CODES: dict[str, int] = {
    "routers": 3,
    "domain-name-servers": 6,
    "domain-name": 15,
    "ntp-servers": 42,  # RFC 2132 § 8.3 — DO NOT OMIT
    "domain-search": 119,
}

# Map of canonical SpatiumDDI option-name → Kea Dhcp4 ``option-data`` name.
# This MUST stay in step with ``_KEA_OPTION_NAMES`` in
# ``backend/app/drivers/dhcp/kea.py`` and with ``STANDARD_OPTION_NAMES`` in
# ``backend/app/drivers/dhcp/base.py``, which is the vocabulary the bundle
# actually carries.
#
# #856: this table replaces a hand-written list of per-option ``_put(...)``
# lookups that had drifted from that vocabulary. Option 6 is stored
# canonically as ``dns-servers``, but the old code looked only for
# ``dns_servers`` / ``domain-name-servers`` and so dropped it from every
# rendered config — silently, because a missing key is indistinguishable
# from an unset option. ``routers`` survived purely because it happens to
# be spelled the same on both sides. Driving both directions off one table
# is what stops that class of bug recurring: a new option is added in one
# place or it is not supported at all.
_KEA_OPTION_NAMES_V4: dict[str, str] = {
    "routers": "routers",
    "dns-servers": "domain-name-servers",
    "domain-name": "domain-name",
    "broadcast-address": "broadcast-address",
    "ntp-servers": "ntp-servers",
    "tftp-server-name": "tftp-server-name",
    "bootfile-name": "boot-file-name",
    "tftp-server-address": "tftp-server-address",
    "domain-search": "domain-search",
    "mtu": "interface-mtu",
    "time-offset": "time-offset",
}

# Keys that legitimately appear alongside options in an options mapping but
# are NOT options — excluded from the "unsupported option dropped" warning.
# ``lease_time`` rides in ``global_options``; ``option_data`` is the raw
# pass-through list handled separately in ``_options_from_mapping``.
_NON_OPTION_KEYS: frozenset[str] = frozenset({"lease_time", "option_data"})

# Legacy input spellings accepted for backward compatibility with bundles
# from an older control plane (and with hand-written test fixtures). Values
# are canonical names in ``_KEA_OPTION_NAMES_V4``. Kea's own IANA spellings
# are accepted too, so a bundle that already speaks Kea passes through.
# Declaration order is load-bearing: two aliases of the same canonical name
# resolve in this order, so the result never depends on input dict ordering.
_LEGACY_OPTION_ALIASES_V4: dict[str, str] = {
    "dns_servers": "dns-servers",
    "domain-name-servers": "dns-servers",
    "ntp_servers": "ntp-servers",
    "gateway": "routers",
    "domain_name": "domain-name",
    "domain_search": "domain-search",
    "tftp_server": "tftp-server-name",
    "boot_file": "bootfile-name",
    "boot-file-name": "bootfile-name",
    "broadcast_address": "broadcast-address",
    "interface-mtu": "mtu",
    "time_offset": "time-offset",
    "tftp_server_address": "tftp-server-address",
}

# Options Kea has no built-in definition for, mapped to the ``option-def``
# entry that makes them loadable.
#
# Option 150 (Cisco TFTP server address) is NOT a standard Kea option:
# ``kea-dhcp4 -t`` fails the WHOLE config with "definition for the option
# 'dhcp4.tftp-server-address' does not exist", which takes DHCP down rather
# than dropping one option. Verified against Kea 3.0.3. So emitting it
# requires shipping the definition alongside it.
#
# KEYED BY THE RENDERED KEA NAME, not the canonical SpatiumDDI one, because
# that is what ``_collect_option_defs`` sees in the assembled ``option-data``.
# The two happen to be spelled identically for option 150; they are NOT for
# e.g. ``bootfile-name`` → ``boot-file-name``, and keying this table the other
# way would emit that option with no definition and fail the whole config.
_OPTION_DEFS_V4: dict[str, dict[str, Any]] = {
    "tftp-server-address": {
        "name": "tftp-server-address",
        "code": 150,
        "space": "dhcp4",
        "type": "ipv4-address",
        "array": True,
    },
}

# Map of SpatiumDDI / bundle-neutral option-name → Kea Dhcp6 ``option-data``
# name. DHCPv6 uses a different option-code space + names from v4; only
# options with a true v6 equivalent are forwarded. Mirrors
# ``_KEA_OPTION_NAMES_V6`` in ``backend/app/drivers/dhcp/kea.py``. Both the
# snake_case (``dns_servers``) and hyphenated (``dns-servers``) input keys
# the control plane may emit are accepted via the ``_put`` calls in
# ``_options_from_mapping_v6``.
_KEA_OPTION_NAMES_V6: dict[str, str] = {
    "dns-servers": "dns-servers",  # DHCPv6 option 23
    "domain-search": "domain-search",  # DHCPv6 option 24
    "ntp-servers": "sntp-servers",  # DHCPv6 option 31 (SNTP)
    "bootfile-name": "bootfile-url",  # DHCPv6 option 59 (URL form)
}

# Options that have no DHCPv6 equivalent — dropped from v6 scopes with a
# warning so a misconfigured inherited option surfaces to the operator
# instead of Kea silently rejecting the whole config on reload. Mirrors
# ``_DHCP4_ONLY_OPTION_NAMES`` in the backend driver.
_DHCP4_ONLY_OPTION_NAMES: frozenset[str] = frozenset(
    {
        "routers",
        "broadcast-address",
        "mtu",
        "time-offset",
        "domain-name",
        "tftp-server-name",
        "tftp-server-address",
    }
)


#: Kea option names whose data is a list of addresses.
_ADDRESS_OPTION_NAMES = frozenset(
    {"routers", "domain-name-servers", "ntp-servers", "dns-servers", "sntp-servers"}
)


def _without_zone_index(values: list[Any], where: str) -> list[str]:
    """``values`` without any address that carries a zone index (``%...``).

    Kea takes none here, and one it cannot read fails the whole config, so the
    entry is left out and logged.
    """
    out: list[str] = []
    for value in values:
        if "%" in str(value):
            _log.warning("kea_address_dropped_zone_index", where=where, value=str(value)[:80])
            continue
        out.append(str(value))
    return out


def _address_data(name: str, data: str) -> str:
    if name not in _ADDRESS_OPTION_NAMES or "%" not in data:
        return data
    return ", ".join(_without_zone_index([v.strip() for v in data.split(",")], name))


# #6538: the options whose value is one string. Kea splits ``data`` at every
# comma and a string option keeps the first piece, so theirs are escaped (see
# ``_escape_string``). In every other option the comma separates list items.
# The codes are the ``string`` entries of the backend's
# ``_KEA_VENDOR_OPTION_DEFS``; a test there pins the two equal.
_STRING_OPTION_NAMES: frozenset[str] = frozenset(
    {"tftp-server-name", "boot-file-name", "bootfile-url"}
)
_STRING_OPTION_CODES: frozenset[int] = frozenset({132, 160, 161, 176, 242})


def _escape_string(value: str) -> str:
    """``value`` as Kea ``data`` that reaches the client as it was typed (#6538).

    Kea (``isc::util::str::tokens``) splits at an unescaped ``,``, and reads
    ``\\,`` as a comma and ``\\\\`` as one backslash. A ``\\,`` already in the
    value is an operator's hand escape, which has always meant a comma and
    still does. Mirrors ``_escape_string`` in the backend driver.
    """
    value = value.replace("\\,", ",")
    return value.replace("\\", "\\\\").replace(",", "\\,")


def _opt(name: str, value: Any) -> dict[str, Any]:
    """Build one Kea option-data entry."""
    if isinstance(value, list):
        data = ", ".join(str(v) for v in value)
    else:
        data = str(value)
    data = _address_data(name, data)
    if name in _STRING_OPTION_NAMES:
        data = _escape_string(data)
    entry: dict[str, Any] = {"name": name, "data": data}
    if name in _OPTION_CODES:
        entry["code"] = _OPTION_CODES[name]
        entry["space"] = "dhcp4"
    return entry


def _canonicalize_v4(options: dict[str, Any]) -> dict[str, Any]:
    """Resolve legacy / Kea-native input spellings onto canonical names.

    A canonical key already present always wins over an alias resolving onto
    it, and two aliases of the SAME canonical name (``dns_servers`` and
    ``domain-name-servers``) resolve in ``_LEGACY_OPTION_ALIASES_V4``
    declaration order — so the outcome never depends on the input dict's
    ordering either way.
    """
    out: dict[str, Any] = {k: v for k, v in options.items() if k in _KEA_OPTION_NAMES_V4}
    for alias, canon in _LEGACY_OPTION_ALIASES_V4.items():
        if canon in out or alias not in options:
            continue
        out[canon] = options[alias]
    return out


def _options_from_mapping(options: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Translate bundle-neutral keys to Kea Dhcp4 ``option-data`` entries.

    Keys are the canonical SpatiumDDI option names in
    ``_KEA_OPTION_NAMES_V4``; the legacy snake_case and Kea-native spellings
    in ``_LEGACY_OPTION_ALIASES_V4`` are accepted for older bundles (#856).

    Emission order follows ``_KEA_OPTION_NAMES_V4`` rather than the caller's
    dict order, so the rendered file is byte-stable across restarts and an
    unchanged bundle never triggers a spurious config rewrite + Kea reload.
    """
    if not options:
        return []
    canon = _canonicalize_v4(options)
    out: list[dict[str, Any]] = []
    for name, kea_name in _KEA_OPTION_NAMES_V4.items():
        val = canon.get(name)
        if val in (None, "", []):
            continue
        entry = _opt(kea_name, val)
        if entry["data"]:
            out.append(entry)

    # #858 — options addressed by raw code (``code:NN``), which is how phone
    # profiles and the importers carry a vendor option with no canonical name.
    # Emitted in Kea's ``{"code": NN}`` form, mirroring ``_render_option_data``
    # in the backend driver. Kea types an unknown code as BINARY, so a string
    # value only loads when the bundle also ships an ``option-def`` for it —
    # the control plane resolves those (it owns the option catalogues) and
    # ``render()`` emits them; see ``_option_defs_from_bundle``.
    for key, val in options.items():
        if not key.startswith("code:"):
            continue
        try:
            code_int = int(key[5:])
        except ValueError:
            _log.warning("kea_option_bad_code_key", option=key)
            continue
        data = ", ".join(str(x) for x in val) if isinstance(val, list) else str(val)
        if code_int in _STRING_OPTION_CODES:
            data = _escape_string(data)
        out.append({"code": code_int, "data": data})

    # Anything else outside the table is still dropped — emitting an option
    # name Kea has no definition for fails the WHOLE config, which is worse
    # than not serving it. But drop it LOUDLY: #856 was invisible precisely
    # because a dropped key looks identical to an unset option.
    for key in options:
        if key in _NON_OPTION_KEYS or key in _KEA_OPTION_NAMES_V4:
            continue
        if key in _LEGACY_OPTION_ALIASES_V4 or key.startswith("code:"):
            continue
        _log.warning("kea_option_dropped_unsupported", option=key)

    # Pass through any raw Kea-style list already shaped correctly.
    raw = options.get("option_data")
    if isinstance(raw, list):
        out.extend(raw)
    return out


def _strip_undefined_code_options(node: Any, defined_codes: set[int]) -> None:
    """Remove ``{"code": NN}`` option-data entries with no matching definition.

    Mutates in place, walking the same structures ``_collect_option_defs``
    does so subnet / pool / reservation / client-class / global option-data are
    all covered. Emitting an undefined code fails the entire config, so this is
    the guard that keeps a stray vendor option from taking DHCP down.
    """
    if isinstance(node, dict):
        for key, val in node.items():
            if key == "option-data" and isinstance(val, list):
                kept = []
                for entry in val:
                    code = entry.get("code") if isinstance(entry, dict) else None
                    # Entries carrying a name are Kea built-ins, already safe.
                    if (
                        isinstance(code, int)
                        and not (isinstance(entry, dict) and entry.get("name"))
                        and code not in defined_codes
                    ):
                        _log.warning("kea_option_dropped_no_definition", code=code)
                        continue
                    kept.append(entry)
                node[key] = kept
            else:
                _strip_undefined_code_options(val, defined_codes)
    elif isinstance(node, list):
        for item in node:
            _strip_undefined_code_options(item, defined_codes)


def _collect_option_defs(dhcp4: dict[str, Any]) -> list[dict[str, Any]]:
    """``option-def`` entries required by whatever the render actually emitted.

    Kea rejects the ENTIRE config for an option it has no definition for, so
    a non-standard option must ship its definition or not be emitted at all.

    This walks the assembled ``Dhcp4`` block rather than each options mapping
    on the way in, so it cannot miss a source: subnet, pool, reservation,
    client-class and global option-data are all covered by construction, as
    is anything a future caller adds.
    """
    seen: set[str] = set()

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                if key == "option-data" and isinstance(val, list):
                    for entry in val:
                        if isinstance(entry, dict):
                            name = entry.get("name")
                            if isinstance(name, str) and name in _OPTION_DEFS_V4:
                                seen.add(name)
                else:
                    _walk(val)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(dhcp4)
    # Stable order, keyed off ``_OPTION_DEFS_V4`` (Kea names, same namespace
    # as ``seen``) rather than set iteration.
    return [d for n, d in _OPTION_DEFS_V4.items() if n in seen]


def _options_from_mapping_v6(options: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Translate bundle-neutral option keys into Kea ``Dhcp6`` option-data.

    DHCPv6 has a separate option-code space and a different set of names
    from v4 — see ``_KEA_OPTION_NAMES_V6``. v4-only options (routers,
    domain-name, mtu, …) have no v6 analogue and are dropped with a
    warning rather than emitted under the wrong space (which would make
    Kea reject the config on reload). Mirrors ``_render_option_data(
    address_family="ipv6")`` in the backend driver.

    Both snake_case and hyphenated input keys are accepted, matching the
    v4 ``_options_from_mapping`` behaviour.
    """
    if not options:
        return []
    out: list[dict[str, Any]] = []

    def _put(key: str, val: Any) -> None:
        if val in (None, "", []):
            return
        if isinstance(val, list):
            data = ", ".join(str(v) for v in val)
        else:
            data = str(val)
        name = _KEA_OPTION_NAMES_V6[key]
        data = _address_data(name, data)
        if not data:
            return
        if name in _STRING_OPTION_NAMES:
            data = _escape_string(data)
        out.append({"name": name, "data": data})

    _put("dns-servers", options.get("dns_servers") or options.get("dns-servers"))
    _put("domain-search", options.get("domain_search") or options.get("domain-search"))
    _put("ntp-servers", options.get("ntp_servers") or options.get("ntp-servers"))
    _put("bootfile-name", options.get("boot_file") or options.get("bootfile-name"))

    # Warn on any v4-only option the operator inherited onto a v6 scope so
    # the misconfig is visible — the option is simply not emitted.
    for k in options:
        normalized = k.replace("_", "-")
        if normalized in _DHCP4_ONLY_OPTION_NAMES:
            _log.warning("kea_option_skipped_v6_no_equivalent", option=k)
        elif k.startswith("code:"):
            # #858 — raw-code options are v4-only here. The definitions the
            # control plane ships declare ``space: dhcp4``, so emitting the
            # code under Dhcp6 would reference a definition that does not
            # exist in that space and fail the whole config. Dropped, but
            # loudly: the silent version of this is the bug #858 exists to fix.
            _log.warning("kea_option_skipped_v6_raw_code", option=k)

    # Pass through any raw Kea-style list already shaped correctly.
    raw = options.get("option_data")
    if isinstance(raw, list):
        out.extend(raw)
    return out


def _class_in_family(c: dict[str, Any], family: str) -> bool:
    """Does an operator client class belong in ``family``'s daemon (#1229)?

    A class whose test uses ``pkt4`` / ``relay4`` makes kea-dhcp6 reject the
    WHOLE config (and ``pkt6`` / ``relay6`` does the same to kea-dhcp4), which
    reverts the bundle for both daemons. The control plane says which family a
    class is for; a bundle from a control plane older than #1229 carries no
    ``address_family``, and the class goes into both, as it always did.
    """
    return c.get("address_family", "dual") in (family, "dual")


def _class_options(c: dict[str, Any], family: str) -> dict[str, Any] | None:
    """The options a class delivers in ``family`` (#1295). ``dns-servers`` is
    an IPv4 list in Dhcp4 and an IPv6 one in Dhcp6, so one map cannot serve
    both; the control plane splits it. An older control plane sends only
    ``options``, used for both as before."""
    if "address_family" not in c:
        return c.get("options")
    return c.get("options_v6" if family == "ipv6" else "options_v4")


def _reservation_v6(res: dict[str, Any]) -> dict[str, Any]:
    """Render a single Dhcp6 host reservation.

    Dhcp6 reservations use ``ip-addresses`` (plural list) rather than the
    v4 ``ip-address`` scalar. Mirrors ``_render_reservation(
    address_family="ipv6")`` in the backend driver.
    """
    out: dict[str, Any] = {}
    # DHCPv6 clients are identified by DUID (issue #368): when a duid is set we
    # key the reservation on it and drop hw-address, mirroring the backend
    # driver. Otherwise fall back to hw-address (matched via the subnet's
    # host-reservation-identifiers).
    if res.get("duid"):
        out["duid"] = res["duid"]
    else:
        raw_hw = res.get("hw_address") or res.get("mac")
        if raw_hw:
            # Same canonicalization as the v4 path (#476): a non-canonical MAC
            # emitted verbatim makes Kea reject the whole subnet6 on reload.
            # Drop an invalid MAC rather than emit it malformed.
            norm = _normalize_mac_for_kea(str(raw_hw))
            if norm is not None:
                out["hw-address"] = norm
    addr = res.get("ip_address") or res.get("ip")
    if addr:
        out["ip-addresses"] = [addr]
    if res.get("hostname"):
        out["hostname"] = res["hostname"]
    opts = _options_from_mapping_v6(res.get("options"))
    if opts:
        out["option-data"] = opts
    return out


def _pxe_class(p: dict[str, Any], *, additional: bool = False) -> dict[str, Any]:
    """Render a PXE / iPXE client class (#51) — Dhcp4 only.

    The class that carries the boot fields; ``_pxe_classes`` adds its selector.
    ``next-server`` + ``boot-file-name`` on the class win over scope-level
    defaults when Kea matches the packet, which is what lets one scope serve
    a different boot binary per architecture. An empty ``match_expression``
    means "always match" — a low-priority fallthrough — so the key is omitted
    rather than emitted empty, which Kea would reject.

    #2731: ``additional`` renders the class ``only-in-additional-list``, so
    Kea evaluates it only for the subnets that list it, which are the scopes
    bound to its profile (``_scope_to_subnet``). Its boot fields still reach
    the OFFER, and with no ``test`` it is added for every client of those
    subnets (both measured on kea-dhcp4 3.0.3).
    """
    out: dict[str, Any] = {
        "name": p["name"],
        "boot-file-name": p.get("boot_file_name") or "",
    }
    # ``next-server`` must be an IPv4 literal — Kea rejects the WHOLE config on
    # a hostname or a typo, and the control plane only checks the field is a
    # non-empty string. Omitting it falls back to the scope / global value,
    # which is a served lease with a wrong boot server rather than no DHCP.
    next_server = (p.get("next_server") or "").strip()
    if next_server:
        try:
            ipaddress.IPv4Address(next_server)
        except ValueError:
            _log.warning(
                "kea_pxe_next_server_invalid", pxe_class=p.get("name"), value=next_server
            )
        else:
            out["next-server"] = next_server
    if p.get("match_expression"):
        out["test"] = p["match_expression"]
    if additional:
        out["only-in-additional-list"] = True
    return out


# #3404: the suffix of the class that carries a PXE rule's boot fields once the
# classes are scoped. Mirrors ``PXE_BOOT_CLASS_SUFFIX`` in
# ``backend/app/drivers/dhcp/kea.py``.
PXE_BOOT_CLASS_SUFFIX = "-boot"


# #6539: true for iPXE and nothing else (it sends the four letters as its
# user class, option 77, with no length byte). Mirrors the backend's.
IPXE_USER_CLASS_TEST = "substring(option[77].hex,0,4) == 'iPXE'"


def pxe_boot_class_name(name: str) -> str:
    """The name of the class that carries PXE rule ``name``'s boot fields (#3404)."""
    return f"{name}{PXE_BOOT_CLASS_SUFFIX}"


def _pxe_classes(p: dict[str, Any], *, additional: bool = False) -> list[dict[str, Any]]:
    """Render one PXE / iPXE rule as its Kea client classes (Dhcp4 only).

    Mirrors ``_render_pxe_classes`` in ``backend/app/drivers/dhcp/kea.py``.
    Without ``additional`` (a control plane older than #2731) the rule is one
    global class carrying its test and its boot fields, as it always was.

    With ``additional``, two classes (#3404):

    - The selector keeps the rule's name and its test, and carries no boot
      fields. It is an ordinary class, which Kea evaluates for every packet
      before it picks a pool, so a pool restricted to it (``class_restriction``,
      the pool's ``client-class``) serves the clients the rule matches. Kea
      evaluates an ``only-in-additional-list`` class only after it has picked
      the pool and the lease, so a pool restricted to such a class served
      nobody. Evaluated everywhere, the selector still boots no one.
    - The boot class (``pxe_boot_class_name``) carries the boot fields, tests
      ``member('<selector>')`` and is ``only-in-additional-list``. Only the
      subnets of the scopes bound to the rule's profile list it
      (``_scope_to_subnet``), so the boot fields reach those scopes' clients
      and no other (#2731). It is declared after its selector, because Kea
      refuses a ``member()`` of a class not yet defined.

    A rule with no test matches every client. Kea never assigns an ordinary
    class that has no test, so that rule's selector tests ``member('ALL')``
    (every packet is in Kea's built-in ``ALL``), and its boot class keeps no
    test, which Kea adds for every client of a subnet that lists it.
    """
    boot = _pxe_class(p, additional=additional)
    if not additional:
        return [boot]
    name = p["name"]
    selector: dict[str, Any] = {
        "name": name,
        "test": p.get("match_expression") or "member('ALL')",
    }
    boot["name"] = pxe_boot_class_name(name)
    if p.get("match_expression"):
        boot["test"] = f"member('{name}')"
    # #6539: a first-stage rule of a profile that has a chain rule gives iPXE
    # no boot fields. Only the boot class says so: the selector still matches
    # iPXE, so a pool restricted to the rule keeps serving it.
    if p.get("excludes_ipxe"):
        boot["test"] = f"member('{name}') and not ({IPXE_USER_CLASS_TEST})"
    return [selector, boot]


# #6420: the suffix of the class that carries the options of a phone profile
# without a match. Mirrors ``PHONE_OPTIONS_CLASS_SUFFIX`` in
# ``backend/app/drivers/dhcp/kea.py``.
PHONE_OPTIONS_CLASS_SUFFIX = "-options"


def phone_options_class_name(name: str) -> str:
    """The name of the class that carries phone class ``name``'s options (#6420)."""
    return f"{name}{PHONE_OPTIONS_CLASS_SUFFIX}"


def _phone_classes(c: dict[str, Any], *, scoped: bool = False) -> list[dict[str, Any]]:
    """Render a VoIP phone profile as its Kea client class(es).

    Mirrors ``_render_phone_class`` in the backend driver. Vendor options Kea
    does not know by name ride as ``code:NN`` keys, which
    ``_options_from_mapping`` emits in ``{"code": NN}`` form.

    ``scoped`` (#6420): the bundle lists each scope's phone profiles without a
    match. Such a profile is a selector (``member('ALL')``, no option, so a
    pool can be restricted to it) and an ``only-in-additional-list`` options
    class that those subnets list (``_scope_to_subnet``). A bundle from an
    older control plane lists none, and the class renders as it did: with no
    test, which Kea assigns to no client.
    """
    out: dict[str, Any] = {"name": c["name"]}
    if c.get("match_expression"):
        out["test"] = c["match_expression"]
    opts = _options_from_mapping(c.get("options"))
    body: dict[str, Any] = {"option-data": opts} if opts else {}
    if c.get("match_expression") or not scoped:
        return [{**out, **body}]
    return [
        {**out, "test": "member('ALL')"},
        {
            "name": phone_options_class_name(c["name"]),
            "only-in-additional-list": True,
            **body,
        },
    ]


def _device_policy_class(c: dict[str, Any]) -> dict[str, Any] | None:
    """Render a fingerprint-driven device-policy class (#700).

    Mirrors ``_render_device_policy_class`` in ``backend/app/drivers/dhcp/kea.py``.

    **Dhcp4 only, by construction.** The compiled expressions test options
    55 and 60, which are DHCPv4 option codes; under Dhcp6 those numbers
    address entirely different options (and the v6 equivalents are the ORO
    and vendor-class, options 6 and 16). The v6 branch below builds its
    class list from the generic ``client_classes`` alone, so nothing here
    reaches it — same as the v4-only DROP class, and same as the backend
    driver.

    Returns ``None`` — rather than a class with no ``test`` — when the
    expression is missing. The control plane already drops these, so
    reaching here means a hand-crafted or truncated bundle. Failing closed
    is the only safe reading of a malformed device policy: an always-true
    stand-in would hand its option set and lease time to the whole network.
    """
    expr = c.get("match_expression") or c.get("test")
    if not expr:
        _log.warning("kea_device_policy_class_no_test", policy_class=c.get("name"))
        return None
    out: dict[str, Any] = {"name": c["name"], "test": expr}
    lease_time = c.get("lease_time")
    if lease_time is not None:
        out["valid-lifetime"] = lease_time
    opts = _options_from_mapping(c.get("options"))
    if opts:
        out["option-data"] = opts
    return out


# Codes of the options emitted by name, so that one option given by name and by
# code (``tftp-server-address`` / ``code:150``) is one option (#6540).
_CODE_BY_OPTION_NAME: dict[str, int] = {
    "time-offset": 2,
    "routers": 3,
    "domain-name-servers": 6,
    "domain-name": 15,
    "interface-mtu": 26,
    "broadcast-address": 28,
    "ntp-servers": 42,
    "tftp-server-name": 66,
    "boot-file-name": 67,
    "domain-search": 119,
    "tftp-server-address": 150,
}


def _option_ident(entry: dict[str, Any]) -> int | str | None:
    """Which option an ``option-data`` entry sets."""
    code = entry.get("code")
    if isinstance(code, int):
        return code
    name = entry.get("name")
    return _CODE_BY_OPTION_NAME.get(name, name) if isinstance(name, str) else None


def _apply_device_policy_precedence(
    subnets: list[dict[str, Any]], policy_classes: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Give a device policy's options precedence over a scope's and pool's (#6540).

    Kea takes an option from the pool and the subnet before it looks at any
    class, so a class's ``option-data`` alone never reaches a client of a
    subnet that sets the same option. Each subnet and pool that sets an option
    some policy also sets therefore gets the policy's value too, tagged with
    the policy's class (Kea "option class tagging"). An untagged entry, the
    scope's own, is what every other client gets; a host reservation's option
    still comes before both.

    Where several policies set one option, the first of ``policy_classes``
    (priority, then name) wins, as it does for the class options and the lease
    time. Kea does not say in which order it tries tagged entries, so the tags
    must not overlap: a later policy's entry is tagged with a class of its own,
    ``member()`` of its policy and of none before it. Those classes depend on
    the policies alone, so editing a scope does not change the class list.

    Returns those extra classes; they must be declared after the policies'.
    Mirrors ``_apply_device_policy_precedence`` in the backend driver.
    """
    tagged: dict[int | str, list[dict[str, Any]]] = {}
    setters: dict[int | str, list[str]] = {}
    extra: dict[str, dict[str, Any]] = {}
    for cls in policy_classes:
        name = cls["name"]
        for entry in cls.get("option-data") or []:
            ident = _option_ident(entry)
            if ident is None:
                continue
            higher = setters.setdefault(ident, [])
            if name in higher:
                continue
            tag = name
            if higher:
                digest = hashlib.sha256("\n".join(higher).encode()).hexdigest()[:8]
                tag = f"{name}-over-{digest}"
                test = [f"member('{name}')"] + [f"not member('{h}')" for h in higher]
                extra[tag] = {"name": tag, "test": " and ".join(test)}
            higher.append(name)
            tagged.setdefault(ident, []).append({**entry, "client-classes": [tag]})

    if tagged:
        for subnet in subnets:
            for node in [subnet, *(subnet.get("pools") or [])]:
                own = node.get("option-data")
                if not own:
                    continue
                idents = dict.fromkeys(_option_ident(e) for e in own)
                first = [t for i in idents if i is not None for t in tagged.get(i, [])]
                if first:
                    node["option-data"] = first + own
    return list(extra.values())


def _dynamic_pool(p: dict[str, Any], *, address_family: str) -> dict[str, Any]:
    """Render one dynamic address pool, with its per-pool option overrides.

    #858 — ``options_override`` is settable, ETag-hashed and rendered by the
    control-plane driver, but the wire bundle never carried it and this
    renderer never read it, so a per-pool option could not reach Kea at all.
    Mirrors ``_render_pool`` in ``backend/app/drivers/dhcp/kea.py``.

    ``class_restriction`` rides along for the same reason: the backend driver
    emits it as Kea's ``client-class``, scoping the pool to one class.
    """
    out: dict[str, Any] = {"pool": f"{p['start_ip']} - {p['end_ip']}"}
    if p.get("class_restriction"):
        out["client-class"] = p["class_restriction"]
    opts = (
        _options_from_mapping_v6(p.get("options_override"))
        if address_family == "ipv6"
        else _options_from_mapping(p.get("options_override"))
    )
    if opts:
        out["option-data"] = opts
    return out


# Kea has no exclusion ranges, so the scope's ``excluded`` / ``reserved`` ones
# are cut out of its dynamic pools here (#6198). Mirrors
# ``_render_dynamic_pools`` in the backend driver and
# ``app/services/dhcp/pool_ranges.py``.
_WITHHELD_POOL_TYPES = ("excluded", "reserved")


def _pool_bounds(p: dict[str, Any]) -> tuple[int, int] | None:
    try:
        a = int(ipaddress.ip_address(str(p["start_ip"])))
        b = int(ipaddress.ip_address(str(p["end_ip"])))
    except (KeyError, ValueError):
        return None
    return min(a, b), max(a, b)


def _dynamic_pools(
    pools: list[dict[str, Any]], *, address_family: str
) -> list[dict[str, Any]]:
    """Kea's ``pools`` for a scope. A pool that a withheld range overlaps is
    rendered as the parts left of it, each with the pool's class and options;
    one nothing overlaps renders as sent."""
    withheld = sorted(
        b
        for p in pools
        if p.get("pool_type") in _WITHHELD_POOL_TYPES
        and (b := _pool_bounds(p)) is not None
    )
    out: list[dict[str, Any]] = []
    for p in pools:
        if (p.get("pool_type") or "dynamic") != "dynamic":
            continue
        rendered = _dynamic_pool(p, address_family=address_family)
        bounds = _pool_bounds(p)
        cuts = (
            [(s, e) for s, e in withheld if s <= bounds[1] and e >= bounds[0]]
            if bounds
            else []
        )
        if bounds is None or not cuts:
            out.append(rendered)
            continue
        low, end = bounds
        segments: list[tuple[int, int]] = []
        for s, e in cuts:
            if e < low:
                continue
            if s > low:
                segments.append((low, s - 1))
            low = e + 1
        if low <= end:
            segments.append((low, end))
        address = type(ipaddress.ip_address(str(p["start_ip"])))
        out.extend(
            {**rendered, "pool": f"{address(s)} - {address(e)}"} for s, e in segments
        )
    return out


def _pd_pool_v6(p: dict[str, Any]) -> dict[str, Any] | None:
    """Render a DHCPv6 prefix-delegation pool dict (issue #368).

    Mirrors the backend driver's ``_render_pd_pool``. Returns ``None`` on a
    malformed row so one bad pool can't fail the whole render.
    """
    pd_prefix = p.get("pd_prefix")
    delegated = p.get("delegated_length")
    if not pd_prefix or not delegated:
        return None
    try:
        net = ipaddress.ip_network(pd_prefix, strict=False)
    except ValueError:
        return None
    out: dict[str, Any] = {
        "prefix": str(net.network_address),
        "prefix-len": net.prefixlen,
        "delegated-len": int(delegated),
    }
    excluded = p.get("excluded_prefix")
    if excluded:
        try:
            ex = ipaddress.ip_network(excluded, strict=False)
            out["excluded-prefix"] = str(ex.network_address)
            out["excluded-prefix-len"] = ex.prefixlen
        except ValueError:
            # Malformed excluded-prefix: render the pd-pool without it rather
            # than dropping the pool. The control plane validates it on create/
            # update, so this is defensive against an unexpected wire value.
            _log.warning("dhcp_pd_excluded_prefix_invalid", value=excluded)
    if p.get("class_restriction"):
        out["client-class"] = p["class_restriction"]
    return out


def _apply_lease_cache(out: dict[str, Any], scope: dict[str, Any]) -> None:
    """Emit Kea's ``cache-threshold`` / ``cache-max-age`` on a rendered subnet.

    Issue #637. Kea 3.0 enables lease caching by default (``cache-threshold``
    0.25): a client re-requesting a lease with >75% of its lifetime left gets
    the same lease back with an unchanged expiry and NO lease-database write.
    That silently starves SpatiumDDI's lease pipeline, which is driven by
    memfile CSV writes (leases.py tails the file → lease-events → DDNS + the
    IPAM lease mirror), so the control plane renders an explicit value rather
    than inheriting Kea's default.

    ``None`` means "inherit the group". Nothing resolves that here: the key is
    simply OMITTED from the subnet, and Kea itself falls back to the
    ``cache-threshold`` / ``cache-max-age`` emitted on the ``Dhcp4`` / ``Dhcp6``
    root. Do not "fix" this by coalescing None to the group value at the call
    site — the absence of the key IS the inheritance mechanism.

    **0.0 is a real value** (caching explicitly disabled — the pre-3.0
    behaviour), so this guards on ``is not None``; a truthiness check would drop
    it and the subnet would silently inherit the group's threshold instead.
    """
    threshold = scope.get("lease_cache_threshold")
    if threshold is not None:
        out["cache-threshold"] = float(threshold)
    max_age = scope.get("lease_cache_max_age")
    if max_age is not None:
        out["cache-max-age"] = int(max_age)


def _subnet6_interface(
    cidr: str,
    host_addrs: list[tuple[str, str]] | None,
    interfaces: list[str] | tuple[str, ...],
) -> str | None:
    """The host interface a directly attached v6 subnet is on, or ``None``.

    Kea picks a direct (unrelayed) DHCPv6 client's subnet by the interface
    the message arrived on, because the client sends from its link-local
    address and there is nothing in the packet to match a prefix against —
    unlike DHCPv4. Without ``interface`` on the subnet6 every direct SOLICIT
    is answered NoAddrsAvail (#5063). So bind the subnet to the interface
    whose global address (ULA included) lies in the subnet's prefix.

    Binds only when exactly one interface matches (several would be a guess)
    and Kea listens on it (``interfaces-config``: ``"*"`` or the name listed).
    ``host_addrs`` is the same live list #1140 reads, so it is as stale as
    that one — ``sync._recheck_v6_unicast`` re-renders when it changes.
    """
    if not host_addrs:
        return None
    try:
        net = ipaddress.IPv6Network(cidr, strict=False)
    except ValueError:
        return None
    matches = sorted({ifname for ifname, addr in host_addrs if ipaddress.IPv6Address(addr) in net})
    if len(matches) != 1:
        if matches:
            _log.warning("dhcp6_subnet_interface_ambiguous", subnet=cidr, interfaces=matches)
        return None
    ifname = matches[0]
    # ``"iface/addr"`` entries name the same interface as ``"iface"``.
    listened = {str(i).split("/", 1)[0] for i in interfaces}
    if "*" not in listened and ifname not in listened:
        _log.info("dhcp6_subnet_interface_not_listened", subnet=cidr, interface=ifname)
        return None
    return ifname


def _scope_to_subnet6(
    scope: dict[str, Any],
    *,
    host_addrs: list[tuple[str, str]] | None = None,
    interfaces: list[str] | tuple[str, ...] = ("*",),
    bind_interface: bool = True,
) -> dict[str, Any]:
    """Translate a wire-shape v6 ScopeDef dict into a Kea ``subnet6`` entry.

    Mirrors the backend driver's ``_render_scope`` for ``address_family
    == "ipv6"``: the ``v6_address_mode`` discriminator gates what Kea
    serves —

      * ``stateful``  → address pools + option-data
      * ``stateless`` → no pools, option-data only (Information-Request)
      * ``slaac``     → no pools, no option-data (the router's RA does it)

    Wire shape (from ``backend/app/api/v1/dhcp/agents.py``):
      {subnet_cidr, lease_time, options, address_family, v6_address_mode,
       pools:[{start_ip,end_ip,pool_type}],
       statics:[{ip_address,mac_address,hostname}], ddns_enabled}
    """
    cidr = scope["subnet_cidr"]
    mode = scope.get("v6_address_mode") or "stateful"
    serve_addresses = mode == "stateful"
    serve_options = mode in ("stateful", "stateless")

    out: dict[str, Any] = {
        "id": _subnet_id(scope),
        "subnet": cidr,
    }
    # Only dynamic pools become Kea lease pools, less the excluded/reserved
    # ranges inside them. SLAAC / stateless subnets serve no pools.
    if serve_addresses:
        pools = _dynamic_pools(scope.get("pools") or [], address_family="ipv6")
        if pools:
            out["pools"] = pools
        # Prefix-delegation pools (issue #368) — drop malformed rows.
        pd = [
            p
            for p in (scope.get("pools") or [])
            if (p.get("pool_type") or "dynamic") == "pd"
        ]
        if pd:
            rendered_pd = [r for r in (_pd_pool_v6(p) for p in pd) if r is not None]
            if rendered_pd:
                out["pd-pools"] = rendered_pd
    if serve_options:
        opts = _options_from_mapping_v6(scope.get("options"))
        if opts:
            out["option-data"] = opts
    # A pure-SLAAC subnet has no DHCP role, so host reservations (which
    # assign addresses / host-specific options) are dropped too.
    if serve_addresses or serve_options:
        resv = [
            _reservation_v6(
                {
                    "ip_address": s["ip_address"],
                    "hw_address": s["mac_address"],
                    "duid": s.get("duid"),
                    "hostname": s.get("hostname") or "",
                    "options": s.get("options_override"),
                }
            )
            for s in (scope.get("statics") or [])
        ]
        if resv:
            out["reservations"] = resv
    if scope.get("lease_time"):
        out["valid-lifetime"] = int(scope["lease_time"])
    # #430 — honour the per-scope min/max lease bounds (Kea clamps the
    # client-requested lease into [min, max]). Omitted → Kea defaults.
    if scope.get("min_lease_time"):
        out["min-valid-lifetime"] = int(scope["min_lease_time"])
    if scope.get("max_lease_time"):
        out["max-valid-lifetime"] = int(scope["max_lease_time"])
    _apply_lease_cache(out, scope)
    relay = _without_zone_index(scope.get("relay_addresses") or [], "relay_addresses")
    if relay:
        out["relay"] = {"ip-addresses": relay}
    # #5063 — a subnet on one of the host's own links is bound to that
    # interface so direct clients (no relay) get it. A scope WITH relay
    # addresses is bound too: Kea consults ``interface`` only for a message
    # that carries no relay link-address, so relayed selection (link-address /
    # relay address) is unchanged, while a scope that is on the appliance's own
    # link AND fronted by a relay would otherwise still fail its direct
    # clients. Not bound in relay socket mode.
    if bind_interface:
        ifname = _subnet6_interface(cidr, host_addrs, interfaces)
        if ifname:
            out["interface"] = ifname
    return out


def _normalize_mac_for_kea(raw: str) -> str | None:
    """Return a normalized colon-separated lowercase MAC, or None if invalid.

    Kea's ``hexstring(pkt4.mac, ':')`` yields a lowercase colon-separated
    form — we must match that exactly. We accept operator input in the
    common variants (``AA-BB-CC-DD-EE-FF``, ``aabbccddeeff``, etc.) and
    coerce to the canonical shape. Anything that doesn't yield exactly
    12 hex chars is dropped with a warning rather than emitted malformed
    — a single bad row shouldn't take the whole Kea config down.
    """
    cleaned = "".join(ch for ch in raw.lower() if ch in "0123456789abcdef")
    if len(cleaned) != 12:
        _log.warning("drop_mac_invalid", raw=raw)
        return None
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def _add_mac_blocklist_class(
    rendered_classes: list[dict[str, Any]], drop_expr: str, *, family: str
) -> None:
    """Add the MAC blocklist to ``rendered_classes`` as Kea's ``DROP`` class.

    Kea drops any packet in a class named ``DROP``, and only that name does
    it, so the blocklist cannot be rendered under another name. An operator
    class already called ``DROP`` (stored before the API refused the name,
    #2296) is not skipped and not renamed: renaming it would stop it
    dropping the packets it drops today, and skipping the blocklist would
    leave every blocked MAC served. Instead the one ``DROP`` class matches
    either: the operator's test OR the blocklist. A ``DROP`` with no test
    (assigned only by reservations) takes the blocklist as its test, which
    keeps those assignments working. Two classes of one name would make Kea
    reject the whole config, so this is the only shape that keeps both.
    """
    if not drop_expr:
        return
    existing = next((c for c in rendered_classes if c.get("name") == "DROP"), None)
    if existing is None:
        rendered_classes.append({"name": "DROP", "test": drop_expr})
        return
    own = existing.get("test")
    existing["test"] = f"({own}) or ({drop_expr})" if own else drop_expr
    _log.warning("mac_blocklist_merged_into_operator_drop_class", family=family)


def _build_drop_expression(mac_blocks: list[dict[str, Any]]) -> str:
    """Build a Kea client-class ``test`` expression for the DROP list.

    Returns ``""`` when the list is empty — caller skips DROP rendering
    entirely in that case. We use ``hexstring(pkt4.mac, ':') == '...'``
    per MAC and OR them together. Kea has no upper limit on expression
    length in practice; at ~70 chars per clause a 10k-entry blocklist
    is ~700KB which Kea handles (validated against 2.6).
    """
    norms: list[str] = []
    for entry in mac_blocks:
        mac = entry.get("mac_address") if isinstance(entry, dict) else None
        if not mac:
            continue
        n = _normalize_mac_for_kea(str(mac))
        if n is not None:
            norms.append(n)
    if not norms:
        return ""
    return " or ".join(f"hexstring(pkt4.mac, ':') == '{m}'" for m in norms)


def _build_drop_expression_v6(mac_blocks: list[dict[str, Any]]) -> str:
    """Best-effort Kea Dhcp6 ``test`` expression for the MAC blocklist (#2268).

    Kea has no ``pkt6.mac``: a DHCPv6 packet carries no hardware address at
    all. A MAC can only be recovered from (a) the client DUID when it is
    DUID-LLT (type 1) or DUID-LL (type 3) over Ethernet (hwtype 1), or
    (b) the RFC 6939 client link-layer address option (79) a first-hop relay
    appends. Both are matched here, per MAC. A client using DUID-EN /
    DUID-UUID, a randomised DUID, or an unrelayed packet from a relay that
    doesn't add option 79, carries no MAC and cannot be matched.
    """
    clauses: list[str] = []
    for entry in mac_blocks:
        mac = entry.get("mac_address") if isinstance(entry, dict) else None
        if not mac:
            continue
        n = _normalize_mac_for_kea(str(mac))
        if n is None:
            continue
        h = "0x" + n.replace(":", "")
        clauses.append(
            f"(substring(option[1].hex, 0, 4) == 0x00030001 and substring(option[1].hex, 4, 6) == {h})"
            f" or (substring(option[1].hex, 0, 4) == 0x00010001 and substring(option[1].hex, 8, 6) == {h})"
            f" or (substring(relay6[-1].option[79].hex, 0, 2) == 0x0001 and substring(relay6[-1].option[79].hex, 2, 6) == {h})"
            f" or (substring(relay6[0].option[79].hex, 0, 2) == 0x0001 and substring(relay6[0].option[79].hex, 2, 6) == {h})"
        )
    return " or ".join(clauses)


def _reservation(res: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    raw_hw = res.get("hw_address") or res.get("mac")
    if raw_hw:
        # Canonicalize to Kea's lowercase colon form. A reservation MAC
        # entered non-canonically (Cisco-dotted ``aabb.ccdd.eeff`` or
        # run-together ``aabbccddeeff``) would otherwise be emitted verbatim
        # and make Kea REJECT the whole ``subnet4`` on reload, or silently
        # fail to match the client on-wire (#476). Same normalization the
        # DROP-class path already uses. An invalid MAC is dropped with a
        # warning rather than emitted malformed — leaving the reservation to
        # match on client-id / duid if present, instead of tanking the config.
        norm = _normalize_mac_for_kea(str(raw_hw))
        if norm is not None:
            out["hw-address"] = norm
    # #6199 — Kea takes exactly ONE identifier per reservation and refuses the
    # whole config otherwise ("'hw-address' and 'client-id' are mutually
    # exclusive"). The MAC wins, as in the backend driver; the others only
    # stand in for a reservation without a usable MAC.
    #
    # Guard on a truthy value, not key presence: the wire ScopeDef path
    # (``_scope_to_subnet``) always injects ``client_id`` (``None`` when the
    # static has none), and emitting ``"client-id": null`` makes kea-dhcp4
    # REJECT the whole config on reload ("unexpected null, expecting constant
    # string" — issue #537).
    if "hw-address" not in out:
        if res.get("client_id"):
            out["client-id"] = res["client_id"]
        elif res.get("duid"):
            out["duid"] = res["duid"]
    if "ip_address" in res or "ip" in res:
        out["ip-address"] = res.get("ip_address") or res.get("ip")
    if res.get("hostname"):
        out["hostname"] = res["hostname"]
    opts = _options_from_mapping(res.get("options"))
    if opts:
        out["option-data"] = opts
    if res.get("client_classes"):
        out["client-classes"] = list(res["client_classes"])
    return out


def _subnet(subnet: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": int(subnet["id"]),
        "subnet": subnet["subnet"],
    }
    pools = subnet.get("pools") or []
    if pools:
        out["pools"] = [
            {"pool": p["pool"]} if isinstance(p, dict) else {"pool": str(p)}
            for p in pools
        ]
    opts = _options_from_mapping(subnet.get("options"))
    if opts:
        out["option-data"] = opts
    resv = [_reservation(r) for r in (subnet.get("reservations") or [])]
    if resv:
        out["reservations"] = resv
    if subnet.get("valid_lifetime"):
        out["valid-lifetime"] = int(subnet["valid_lifetime"])
    if subnet.get("renew_timer"):
        out["renew-timer"] = int(subnet["renew_timer"])
    if subnet.get("rebind_timer"):
        out["rebind-timer"] = int(subnet["rebind_timer"])
    if subnet.get("client_class"):
        out["client-class"] = subnet["client_class"]
    if subnet.get("require_client_classes"):
        out["require-client-classes"] = list(subnet["require_client_classes"])
    if subnet.get("interface"):
        out["interface"] = subnet["interface"]
    if subnet.get("relay_ips"):
        out["relay"] = {"ip-addresses": list(subnet["relay_ips"])}
    return out


def _subnet_id(scope: dict[str, Any]) -> int:
    """The Kea subnet-id of a wire scope.

    Kea tracks leases by subnet-id and loses them if the id changes between
    renders. The control plane stores it on the scope and sends it as
    ``kea_subnet_id``, so it stays when the CIDR changes (#6867). A bundle
    without it (an older control plane, or one cached from it) gets the number
    made from the CIDR, which is what the stored one was filled with.
    """
    sent = scope.get("kea_subnet_id")
    if isinstance(sent, int) and 0 < sent <= 4294967294:
        return sent
    return _stable_subnet_id(scope["subnet_cidr"])


def _stable_subnet_id(cidr: str) -> int:
    """Derive a deterministic Kea subnet-id from the CIDR.

    Hashes the CIDR into a stable uint32. Never zero (Kea treats 0 as
    "unassigned"). The control plane makes the same number for a new scope
    (``app.models.kea_subnet_id``).
    """
    digest = hashlib.sha256(cidr.encode("utf-8")).digest()
    n = int.from_bytes(digest[:4], "big")
    return n or 1


def _scope_to_subnet(scope: dict[str, Any]) -> dict[str, Any]:
    """Translate a wire-shape ScopeDef dict into a Kea subnet4 entry.

    Wire shape (from ``backend/app/api/v1/dhcp/agents.py``):
      {subnet_cidr, lease_time, options, pools:[{start_ip,end_ip,pool_type}],
       statics:[{ip_address,mac_address,hostname}], ddns_enabled}
    """
    cidr = scope["subnet_cidr"]
    out: dict[str, Any] = {
        "id": _subnet_id(scope),
        "subnet": cidr,
    }
    # Only dynamic pools are Kea lease pools; excluded/reserved ranges must
    # NOT be offered, on their own or inside a dynamic pool (#6198).
    pools = _dynamic_pools(scope.get("pools") or [], address_family="ipv4")
    if pools:
        out["pools"] = pools
    opts = _options_from_mapping(scope.get("options"))
    if opts:
        out["option-data"] = opts
    resv = [
        _reservation(
            {
                "ip_address": s["ip_address"],
                "hw_address": s["mac_address"],
                "hostname": s.get("hostname") or "",
                "client_id": s.get("client_id"),
                "options": s.get("options_override"),
            }
        )
        for s in (scope.get("statics") or [])
    ]
    if resv:
        out["reservations"] = resv
    if scope.get("lease_time"):
        out["valid-lifetime"] = int(scope["lease_time"])
    # #430 — honour the per-scope min/max lease bounds (Kea clamps the
    # client-requested lease into [min, max]). Omitted → Kea defaults.
    if scope.get("min_lease_time"):
        out["min-valid-lifetime"] = int(scope["min_lease_time"])
    if scope.get("max_lease_time"):
        out["max-valid-lifetime"] = int(scope["max_lease_time"])
    _apply_lease_cache(out, scope)
    # Relay-agent matching (issue #337) — Kea selects this subnet for
    # packets whose giaddr is one of these relay IPs. Required for
    # subnets not directly attached to a centralized server.
    relay = _without_zone_index(scope.get("relay_addresses") or [], "relay_addresses")
    if relay:
        out["relay"] = {"ip-addresses": relay}
    # #2731: the classes of the scope's own PXE profile, in the order the
    # control plane sent them. Rendered ``only-in-additional-list`` (see
    # ``render``), they are evaluated for the subnets that list them and no
    # other, so one scope's profile no longer boots every scope's clients.
    # #3404: the subnet lists each rule's boot class; the rule's own name is
    # its selector, an ordinary class that pools can be restricted to.
    # #6420: then the options of its phone profiles without a match.
    additional = [
        pxe_boot_class_name(n) for n in scope.get("pxe_class_names") or []
    ] + [
        phone_options_class_name(n) for n in scope.get("phone_class_names") or []
    ]
    if additional:
        out["evaluate-additional-classes"] = additional
    return out


def _resolve_peer_url(url: str) -> str:
    """Kea's HA hook parses peer URLs with Boost asio directly, so
    ``url`` must resolve to a literal IP address — hostnames aren't
    looked up by Kea itself. We resolve agent-side via the container's
    resolver (Docker DNS on compose, k8s DNS on Kubernetes) so operator-
    friendly hostnames like ``http://dhcp-kea-2:8000/`` keep working.

    Already-IP hosts are passed through unchanged. Resolution failures
    return the original URL so Kea surfaces a readable error instead of
    us silently swallowing a misconfig.
    """
    if not url:
        return url
    try:
        p = urlparse(url)
        host = p.hostname
        if not host:
            return url
        # Already a valid IPv4/IPv6 literal — nothing to do.
        try:
            ipaddress.ip_address(host)
            return url
        except ValueError:
            pass
        ip = socket.gethostbyname(host)
        port_part = f":{p.port}" if p.port else ""
        netloc = f"{ip}{port_part}"
        resolved = urlunparse(
            (p.scheme, netloc, p.path or "/", p.params, p.query, p.fragment)
        )
        _log.info("ha_peer_url_resolved", hostname=host, ip=ip, url=resolved)
        return resolved
    except (OSError, ValueError) as exc:
        _log.warning("ha_peer_url_resolve_failed", url=url, error=str(exc))
        return url


# Where ``sync`` writes the HA peer credential (``<state_dir>/ha-tls``) when
# the caller does not say otherwise.
DEFAULT_HA_TLS_DIR = "/var/lib/spatium-dhcp-agent/ha-tls"


# #980 — see the ``multi-threading`` block in _ha_hook for why the HA hook's
# HTTP pools are pinned rather than left to follow the packet-worker pool.
_HA_HTTP_THREADS = 4


def _https(url: str) -> str:
    """``url`` with an ``https`` scheme (the peer listener speaks TLS).

    The port is kept: a URL with none meant 80 under ``http``, and Kea would
    read the same URL under ``https`` as 443 — moving the listener off the
    port the appliance firewall opened from the stored ``ha_peer_url``.
    """
    p = urlparse(url)
    if p.scheme.lower() != "http":
        return url
    netloc = p.netloc
    if p.port is None:
        netloc = f"{netloc}:80"
    return urlunparse(("https", netloc, p.path or "/", p.params, p.query, p.fragment))


def _ha_hook(failover: dict[str, Any], ha_tls_dir: str = DEFAULT_HA_TLS_DIR) -> dict[str, Any]:
    """Render the ``libdhcp_ha.so`` hook entry from a failover payload.

    Shape mirrors Kea's HA hook reference (ARM §14.3): the hook takes
    a ``parameters`` dict that in turn contains a ``high-availability``
    list with one entry per relationship. Each entry has
    ``this-server-name``, ``mode``, a ``peers`` array, and heartbeat
    tuning.

    When the payload carries the group's peer credential (``failover.tls``),
    the relationship is rendered with ``trust-anchor`` / ``cert-file`` /
    ``key-file`` (written to ``ha_tls_dir`` by ``ha_tls.materialise``) and
    ``require-client-certs``. Kea then runs its dedicated listener as a TLS
    server that refuses any client without a certificate issued by the
    group's CA, and verifies its partner the same way when it is the client.
    That — not ``basic-auth-user`` — is what the listener enforces: in Kea
    3.0 the HA hook only ever SENDS basic-auth, it never checks it on its own
    listener (``CmdResponseCreator::http_auth_config_`` is left unset).
    """
    use_tls = credential_from_failover(failover) is not None
    peers = []
    for p in failover["peers"]:
        url = _resolve_peer_url(p["url"])
        peers.append(
            {
                "name": p["name"],
                # Kea refuses an ``https`` URL without TLS and the listener
                # speaks only TLS once it is configured, so the scheme follows.
                "url": _https(url) if use_tls else url,
                "role": p["role"],
                "auto-failover": bool(p.get("auto-failover", True)),
            }
        )
    relationship = {
        # #980 — pin the HA hook's OWN thread pools.
        #
        # ``http-listener-threads`` / ``http-client-threads`` default to 0,
        # which Kea reads as "same as the core ``thread-pool-size``" — NOT as
        # an independent auto-size. Verified by counting OS threads on
        # kea-dhcp4 3.0.3 with the HA hook loaded: pool=1 gave 8 threads and
        # pool=8 gave 29, a delta of 21 for a pool delta of 7, i.e. three
        # pools of N. So #980's drop of the packet-worker pool to 1 would
        # also have taken HA's peer HTTP concurrency to 1, serialising lease
        # updates to the partner — an unmeasured side effect on a code path
        # #980 never tested, in exactly the device-rush conditions it is
        # about.
        #
        # 4 is a decoupling constant, not a tuned one: the point is that the
        # packet-path fix must not silently change HA's concurrency, and the
        # HA threads do short LAN HTTP POSTs that never contend for the
        # receive thread the pool size exists to protect. With this block the
        # same measurement gives 14 threads at pool=1 and 21 at pool=8 — a
        # delta of exactly the core pool.
        "multi-threading": {
            "enable-multi-threading": True,
            "http-dedicated-listener": True,
            "http-listener-threads": _HA_HTTP_THREADS,
            "http-client-threads": _HA_HTTP_THREADS,
        },
        "this-server-name": failover["this_server_name"],
        "mode": failover["mode"],
        "heartbeat-delay": int(failover.get("heartbeat_delay_ms", 2000)),
        "max-response-delay": int(failover.get("max_response_delay_ms", 60000)),
        "max-ack-delay": int(failover.get("max_ack_delay_ms", 10000)),
        "max-unacked-clients": int(failover.get("max_unacked_clients", 5)),
        # Kea 3.0's default, stated explicitly: the dedicated listener accepts
        # only the commands the HA hook itself sends.
        "restrict-commands": True,
        "peers": peers,
    }
    if use_tls:
        relationship.update(tls_paths(ha_tls_dir))
        relationship["require-client-certs"] = True
    return {
        "library": "/usr/lib/kea/hooks/libdhcp_ha.so",
        "parameters": {"high-availability": [relationship]},
    }


def _log_outputs(daemon: str) -> list[dict[str, Any]]:
    """The two appenders every Kea logger in this config writes to.

    Two outputs by design:
      * stdout — picked up by ``docker logs`` for the existing operator
        workflow.
      * file — tailed by ``LogShipper`` and shipped to the control plane for
        the Logs UI's "DHCP Activity" tab. Kea rotates the file in-process
        via ``maxsize`` / ``maxver`` so we don't need external logrotate.

    Shared by the Dhcp4 and Dhcp6 root loggers so the path is defined once.
    The #980 ``.packets`` override deliberately does NOT use this — it
    inherits instead, so there is only ever one appender per file.
    """
    return [
        {"output": "stdout"},
        {
            "output": f"/var/log/kea/{daemon}.log",
            "maxsize": 50_000_000,
            "maxver": 5,
            "flush": True,
        },
    ]


def _quiet_packet_logger(daemon: str, server: dict[str, Any]) -> list[dict[str, Any]]:
    """The ``kea-dhcpN.packets`` override, or nothing (#980).

    Kea writes four INFO lines per transaction. Two of them —
    ``DHCP4_PACKET_RECEIVED`` and ``DHCP4_PACKET_SEND``, both from the
    ``.packets`` child logger — restate a transaction the ``.dhcp4`` and
    ``.leases`` lines already record, adding the source address and the
    receiving interface. Raising just that child to WARN measured 1.30x more
    packets served on a CPU-constrained node (24,997-26,077 against
    19,026-20,403 at 0.25 CPU and 12,000 offered pkt/s).

    Only that one child. ``kea-dhcpN.dhcpN`` is the obvious-looking second
    candidate and it also carries ``DHCP4_OPEN_SOCKETS_FAILED`` — a genuine
    failure Kea logs at INFO — plus ``DHCP4_CONFIG_COMPLETE``,
    ``DHCP4_STARTED`` and ``DHCP4_MULTI_THREADING_INFO``, which is the line
    that reports whether the #980 pool size took effect. Silencing it would
    trade a diagnosis for a throughput number.

    Absent from the bundle means True — an older control plane's bundle must
    keep the logging its operator can see today.

    **No ``output_options``, deliberately.** A child logger configured with
    only a severity inherits the parent's appenders — verified against
    kea-dhcp4 3.0.3: with the child at DEBUG and no outputs of its own, every
    ``DHCP4_PACKET_RECEIVED`` still reached both stdout and the shipped file,
    and at WARN none did while the parent's INFO lines kept flowing. Giving
    it a copy of the parent's appenders also works, but puts a SECOND
    RollingFileAppender on ``/var/log/kea/<daemon>.log`` with its own
    independent rotation state: at the 50 MB threshold one appender renames
    the file while the other still holds the old descriptor, so lines land in
    the rotated copy and the next rotation clobbers it. Inheriting avoids
    that for free.
    """
    if server.get("kea_packet_logging", True):
        return []
    return [{"name": f"{daemon}.packets", "severity": "WARN"}]


# #1259 — renewal (T1) and rebind (T2) times, derived from each lease's own
# lifetime instead of pinned. The roots used to carry ``renew-timer: 900`` /
# ``rebind-timer: 1800``, so a 1-day lease renewed every 15 minutes (~48x the
# RFC load), a v4 lease of 15 minutes or less got no T1/T2 at all (Kea omits
# a T1 that is not below T2 / the lease), and a short v6 lease got a T1 past
# its own expiry.
#
# The percentages are the RFC ones: RFC 2131 §4.4.5 for v4 (0.5 / 0.875 of
# the lease) and RFC 8415 for v6 (0.5 / 0.8), which are also Kea's own
# defaults. kea-dhcp6 applies them to the PREFERRED lifetime, which defaults to
# 62.5% of the valid one, so a 1-day v6 lease renews after 7.5 h (measured on
# kea-dhcp6 3.0.3). v4 needs ``calculate-tee-times`` turned on (Kea defaults
# it off and then sends no T1/T2 options); v6 already defaults it on, and is
# rendered explicitly anyway so the file says what the server does.
#
# Never put ``renew-timer`` / ``rebind-timer`` back on the roots: Kea prefers
# explicit timers over calculated ones and subnets inherit them, so a global
# value silently disables the calculation everywhere. A per-subnet value (the
# legacy ``_subnet`` path below) still wins for that subnet only.
_TEE_TIMES_V4: dict[str, Any] = {
    "calculate-tee-times": True,
    "t1-percent": 0.5,
    "t2-percent": 0.875,
}
_TEE_TIMES_V6: dict[str, Any] = {
    "calculate-tee-times": True,
    "t1-percent": 0.5,
    "t2-percent": 0.8,
}


# #1283 — Kea's multi-threading packet queue, between the thread that reads
# the sockets and the worker pool. Left unset it holds 64 packets, and when a
# burst outruns the workers Kea evicts the OLDEST queued packet to make room
# for the newest. On Kea 3.0.x nothing counts that: ``pkt4-received`` is
# incremented by the worker that processes a packet, so an evicted packet
# reaches no statistic, and the only trace is a debug-level log line. The
# server reports answering everything it received while clients wait out a
# retransmit (4 s) each. Kea 3.2.1 counts it as ``pkt4-queue-full`` (#6297).
#
# The size bounds how long a request can sit in the queue: size divided by the
# rate the pool serves at. It must hold an arrival burst, and a full queue must
# still drain inside the client's first retransmit, or Kea spends the burst
# answering requests their clients have already re-sent (#952 measured that
# shape as a 34 s DORA). Measured on a three-node cluster's relayed load ramp
# (kea-dhcp4 3.0.3, one worker), with only this value changed between runs:
#
#   size   evicted, counted nowhere   handshakes re-sent   answer latency p99 / max
#   64     2,286                      35.1 %               0.14 s / 0.33 s
#   1024   0                          15.1 %               1.17 s / 1.21 s
#   4096   0                           7.8 %               1.37 s / 1.39 s
#
# At 1024 the queue's deepest point was about 570 by Kea's own 10-packet
# average, so the bursts fit with room to spare. At the roughly 470 packets/s
# one worker served there, a full queue drains in about 2 s. At 4096 it would
# take over 8 s, past the first retransmit. The re-sends left at 1024 and at
# 4096 match the kernel's drops on Kea's raw socket (1,042 and 505), which
# ``socket_drop`` counts (``socket_drops.py``).
#
# Not scaled by ``thread-pool-size``: more workers drain the same queue
# faster, so one size is only ever safer as the pool grows. The backend's
# config preview renders the same value
# (``app.drivers.dhcp.kea.KEA_PACKET_QUEUE_SIZE``).
KEA_PACKET_QUEUE_SIZE = 1024


def _multi_threading(server: dict[str, Any]) -> dict[str, Any]:
    """Render Kea's ``multi-threading`` block from the bundle (#980).

    Kea leaves ``thread-pool-size`` at 0, meaning "one worker per CPU the
    machine reports" — ``hardware_concurrency()``, which knows nothing about
    the cgroup quota or weight the container is actually held to. Those
    workers then compete, inside that one cgroup, with the single thread that
    has to drain the receive socket, and when it is late the kernel drops
    datagrams before Kea can see them. That loss is invisible to every
    counter Kea keeps: measured on kea-dhcp4 3.0.3, a run that lost 9,700
    datagrams that way reported ``pkt4-receive-drop`` 0 throughout.

    Fewer workers measured strictly better at every CPU allocation tried
    (12,000 relayed pkt/s, memfile, median of 4; packets served): at 0.25
    CPU 19,381 for one worker against 11,119 for two and 6,723 for four; with
    four CPUs and no quota, 93,717 / 73,089 / 55,957. Hence the control
    plane's default of 1.

    ``enable-multi-threading`` stays **true** even at a pool of one, so this
    is a resize and not a mode change: the receive thread remains separate
    from the worker (with MT off, one thread must do both, which measured
    15,170 socket drops in a run where a pool of one measured none), and
    host-reservation lookup order and the disabling of ``dhcp-queue-control``
    are unchanged.

    A bundle from a control plane older than #980 carries no value; 1 is
    assumed rather than Kea's 0, because "the field is absent" and "the
    operator asked for auto-sizing" must not render the same way — the whole
    point is that auto is the wrong answer here. An explicit 0 IS honoured
    and hands sizing back to Kea.

    ``packet-queue-size`` is rendered too (#1283); see
    :data:`KEA_PACKET_QUEUE_SIZE` for why and why this number.
    """
    size = server.get("kea_thread_pool_size")
    return {
        "enable-multi-threading": True,
        "thread-pool-size": 1 if size is None else int(size),
        "packet-queue-size": KEA_PACKET_QUEUE_SIZE,
    }


# #6262 — Kea's load balancing decides which server ANSWERS a client, from a
# hash of its identifier (the class ``HA_<server name>``, added by the HA hook
# before any other class is evaluated). It does not decide which addresses that
# server may offer. With one shared pool both servers walk it from the same
# place, and two new clients arriving together are offered the same address.
# The HA manual requires each pool to be split between the two servers, so the
# agent splits it.
#
# Not down the middle. A server with one shared pool hands addresses out from
# the low end, so the leases of a running pair sit there: cut in two, the
# primary's half would be full and the secondary's empty right after the
# upgrade. The pool is cut into thin slices that go to the two servers in turn
# (``_ha_pool_slices``), so both keep about the same number of free addresses
# at any fill level.
#
# Excluded ranges cut a pool into parts first (#6198), and each part is divided
# on its own. A part of one address cannot be: the single addresses take turns
# between the two servers instead, within each block of ``HA_TURN_BLOCK``
# addresses (#6410). A larger part of an odd size leaves one address over, which
# goes to a server by the bits of the part's first address. Where that leaves one
# server more than one address ahead over all the pools of the same restriction
# in the subnet, the topmost such addresses change hands (``_ha_odd_owners``).
# Both servers work all of it out from the configuration alone.
#
# The split alone would renumber about half of an existing pool: a lease lies in
# the other server's share as often as not, and Kea NAKs a renewal of an
# address the client's classes do not allow. A DHCPREQUEST names the address it
# wants, and Kea grants it only when it is free or already this client's, so
# every slice admits a DHCPREQUEST (``HA_REQUEST_CLASS``). Only a DHCPDISCOVER,
# where the server chooses the address, is held to the client's own slices.
HA_REQUEST_CLASS = "SPATIUM_HA_REQUEST"
# The class for one server's slices of a class-restricted pool:
# ``SPATIUM_HA1_<class>``.
HA_SHARE_CLASS_PREFIX = "SPATIUM_HA"
# A pool is cut into at most this many whole slices (one more when it does not
# start on a slice boundary). More would follow a fill level a little closer,
# but every slice is a pool to Kea: with 2,000 scopes, 32 slices took 2.6 s to
# reload and 166 MB, 16 took 1.6 s and 107 MB.
HA_MAX_SLICES = 16
# Single-address parts take turns within aligned blocks of this many addresses
# (#6410). A block starts afresh, so editing the exclusions moves single
# addresses in that block only; a larger block keeps the two more even as a pool
# fills from the low end, and moves more.
HA_TURN_BLOCK = 16
# Classes Kea defines itself, which ``member()`` accepts.
_KEA_BUILTIN_CLASSES = ("ALL", "KNOWN", "UNKNOWN", "BOOTP")


def _ha_active_names(failover: Any) -> tuple[str, str] | None:
    """The two load-balancing servers' names, primary first, or ``None`` when
    the pools are not to be split (any other mode, or no pair)."""
    if not isinstance(failover, dict) or failover.get("mode") != "load-balancing":
        return None
    by_role = {p.get("role"): p.get("name") for p in failover.get("peers") or []}
    first, second = by_role.get("primary"), by_role.get("secondary")
    return (first, second) if first and second else None


def _split_by_hand(
    name: str, names: tuple[str, str], classes: dict[str, dict[str, Any]]
) -> bool:
    """True when a pool restricted to ``name`` already picks an HA server: the
    class is ``HA_<server>``, or its test reaches one through ``member()``.
    Only the pair's own names count: an operator's class that merely starts
    with ``HA_`` (say ``HA_sensors``) is an ordinary restriction, and its pool
    must still be split."""
    own = {f"HA_{n}" for n in names}
    pending, seen = [name], set()
    while pending:
        current = pending.pop()
        if current in own:
            return True
        if current in seen:
            continue
        seen.add(current)
        test = str((classes.get(current) or {}).get("test") or "")
        pending.extend(re.findall(r"member\(\s*'([^']*)'\s*\)", test))
    return False


def _share_classes(
    restriction: str | None,
    names: tuple[str, str],
    classes: dict[str, dict[str, Any]],
) -> tuple[list[str], list[str]] | None:
    """The ``client-classes`` of the primary's and the secondary's slices of a
    pool, or ``None`` to leave the pool whole.

    A pool's classes are alternatives in Kea, so a restricted pool cannot just
    list both conditions: each server's slices get a class testing the
    restriction AND the server. Those classes are added to ``classes``. ``member()`` can only name a
    class Kea evaluates from the packet: one with a test, or a built-in. A
    restriction to any other (assigned by a reservation, or not defined) stays
    on the whole pool.
    """
    if not restriction:
        first, second = ([f"HA_{n}", HA_REQUEST_CLASS] for n in names)
        return first, second
    if _split_by_hand(restriction, names, classes):
        return None
    own = classes.get(restriction)
    testable = (
        bool(own.get("test")) and not own.get("only-in-additional-list")
        if own is not None
        else restriction in _KEA_BUILTIN_CLASSES
        or restriction.startswith("VENDOR_CLASS_")
    )
    if not testable or any("'" in n for n in (restriction, *names)):
        _log.warning("kea_ha_pool_not_split", client_class=restriction)
        return None
    shares = []
    for index, server in enumerate(names, start=1):
        share = f"{HA_SHARE_CLASS_PREFIX}{index}_{restriction}"
        classes.setdefault(
            share,
            {
                "name": share,
                "test": f"member('{restriction}') and "
                f"(member('HA_{server}') or member('{HA_REQUEST_CLASS}'))",
            },
        )
        shares.append([share])
    return shares[0], shares[1]


def _ha_pool_slices(
    start: int, end: int, odd: int | None = None
) -> list[tuple[int, int, int]]:
    """``(first, last, server)`` runs covering ``start``-``end``, in address
    order; server 0 is the primary (#6262).

    The slice width is the smallest power of two that needs no more than
    ``HA_MAX_SLICES`` of them: single addresses up to 16, 16 for a pool of 129
    to 256, 4096 for a /16. Slices lie on multiples of the width, and the even
    ones are the primary's, so moving a pool's start or end leaves the other
    addresses with their server unless the pool grows or shrinks past a width
    step. Where the ends leave one server more than one address ahead, the
    difference is taken from the top of the pool, the part handed out last.
    ``odd`` is the server that gets the one address over of an odd-sized pool,
    by default ``_ha_odd_owner(start)``; a pool of one address is that address.
    """
    size = end - start + 1
    width = 1 << max(0, (size - 1).bit_length() - (HA_MAX_SLICES.bit_length() - 1))
    runs = []
    low = start
    while low <= end:
        high = min(end, (low // width + 1) * width - 1)
        runs.append((low, high, (low // width) % 2))
        low = high + 1
    counts = [sum(b - a + 1 for a, b, m in runs if m == server) for server in (0, 1)]
    if odd is None:
        odd = _ha_odd_owner(start)
    wanted = [size // 2, size // 2]
    wanted[odd] += size % 2
    ahead = 0 if counts[0] > wanted[0] else 1
    excess = counts[ahead] - wanted[ahead]
    for i in range(len(runs) - 1, -1, -1):
        low, high, server = runs[i]
        if excess <= 0:
            break
        if server != ahead:
            continue
        moved = min(excess, high - low + 1)
        kept = [(low, high - moved, server)] if high - moved >= low else []
        runs[i : i + 1] = kept + [(high - moved + 1, high, 1 - server)]
        excess -= moved
    merged = [runs[0]]
    for low, high, server in runs[1:]:
        if merged[-1][2] == server:
            merged[-1] = (merged[-1][0], high, server)
        else:
            merged.append((low, high, server))
    return merged


def _ha_odd_owner(number: int) -> int:
    """0 (primary) or 1 by the parity of ``number``'s bits, not of ``number``:
    with every second address excluded all that is left is even (or all odd),
    and the bits still alternate."""
    return number.bit_count() % 2


def _ha_odd_owners(parts: list[tuple[int, int]]) -> dict[int, int]:
    """For each odd-sized ``(start, end)`` part, keyed by its start, the server
    that gets its one address over (#6410). A part of one address is that
    address.

    The single addresses of a block of ``HA_TURN_BLOCK`` take turns, and the
    block's number says which server begins. A larger part goes by its first
    address, so an odd-sized pool on its own is cut as before. Where that leaves
    one server two or more addresses ahead over all of ``parts``, the topmost of
    its odd addresses go to the other: parts of one address first, then larger
    parts. The totals then differ by at most one. The order of ``parts`` does
    not matter.
    """
    owners: dict[int, int] = {}
    taken: dict[int, int] = {}
    for start, end in sorted(parts):
        if start == end:
            block = start // HA_TURN_BLOCK
            owners[start] = (_ha_odd_owner(block) + taken.get(block, 0)) % 2
            taken[block] = taken.get(block, 0) + 1
        elif (end - start) % 2 == 0:
            owners[start] = _ha_odd_owner(start)
    lead = sum(1 if server == 0 else -1 for server in owners.values())
    ahead = 0 if lead > 0 else 1
    movable = sorted((e > s, -s) for s, e in parts if owners.get(s) == ahead)
    for _, negated in movable[: abs(lead) // 2]:
        owners[-negated] = 1 - ahead
    return owners


def _pool_part(pool: dict[str, Any]) -> tuple[int, int]:
    start, _, end = pool["pool"].partition("-")
    return (
        int(ipaddress.IPv4Address(start.strip())),
        int(ipaddress.IPv4Address(end.strip())),
    )


def _split_pools_for_load_balancing(
    subnets: list[dict[str, Any]],
    rendered_classes: list[dict[str, Any]],
    failover: Any,
) -> None:
    """Cut every dynamic ``subnet4`` pool into slices that belong to the primary
    and the secondary in turn (#6262). Mutates both lists.

    Both servers render the same slices, whichever of them this is. The pools
    of a subnet with the same restriction are balanced together, since they
    serve the same clients: excluded ranges cut one pool into many (#6410).
    Where they hold one address between them, it cannot be cut and stays on
    both. Hot standby has one active server and is left alone, as is DHCPv6,
    which has no HA (#1238).
    """
    names = _ha_active_names(failover)
    if names is None:
        return
    # Defined first: ``member()`` only accepts a class declared before it.
    request = {"name": HA_REQUEST_CLASS, "test": "pkt4.msgtype == 3"}
    classes = {HA_REQUEST_CLASS: request}
    classes.update({c["name"]: c for c in rendered_classes})
    split_any = False
    for subnet in subnets:
        groups: dict[str | None, list[tuple[int, int]]] = {}
        for pool in subnet.get("pools") or []:
            groups.setdefault(pool.get("client-class"), []).append(_pool_part(pool))
        divided = {}
        for restriction, parts in groups.items():
            if sum(end - start + 1 for start, end in parts) < 2:
                continue
            shares = _share_classes(restriction, names, classes)
            if shares is not None:
                divided[restriction] = (shares, _ha_odd_owners(parts))
        if not divided:
            continue
        split_any = True
        pools: list[dict[str, Any]] = []
        for pool in subnet["pools"]:
            if pool.get("client-class") not in divided:
                pools.append(pool)
                continue
            shares, odd = divided[pool.get("client-class")]
            start, end = _pool_part(pool)
            for low, high, server in _ha_pool_slices(start, end, odd.get(start)):
                part = {k: v for k, v in pool.items() if k != "client-class"}
                part["pool"] = (
                    f"{ipaddress.IPv4Address(low)} - {ipaddress.IPv4Address(high)}"
                )
                part["client-classes"] = shares[server]
                pools.append(part)
        subnet["pools"] = pools
    if split_any:
        known = {c["name"] for c in rendered_classes}
        rendered_classes.insert(0, request)
        rendered_classes.extend(
            c for n, c in classes.items() if n not in known and n != HA_REQUEST_CLASS
        )


#: #6330 — have kea-dhcp6 try again for a socket that did not open. It binds an
#: interface's link-local address, which the kernel refuses while duplicate
#: address detection runs (1-2 s after the link comes up, measured), and Kea
#: by default tries once: a fresh container then answered no directly attached
#: client until its next reload. Five tries 2 s apart. Kea retries on a timer,
#: only for what is not open yet, and serves meanwhile; after the last try it
#: logs DHCP6_OPEN_SOCKETS_FAILED and keeps running (``require-all`` stays off).
_V6_SOCKET_RETRY = {
    "service-sockets-max-retries": 5,
    "service-sockets-retry-wait-time": 2000,
}


def _v6_interfaces(
    interfaces: list[str] | tuple[str, ...], unicast: list[tuple[str, str]] | None
) -> list[str]:
    """The bundle's interface list plus ``"<iface>/<address>"`` entries.

    Additive: Kea keeps every socket the plain entries open and adds a
    unicast one per ``iface/addr``. With an explicit interface list rather
    than ``"*"``, only addresses on the listed interfaces are added — an
    entry for an unlisted interface would widen what Kea serves.
    """
    out = list(interfaces)
    wildcard = "*" in out
    for ifname, addr in unicast or []:
        if not wildcard and ifname not in out:
            continue
        entry = f"{ifname}/{addr}"
        if entry not in out:
            out.append(entry)
    return out


def render(
    bundle: dict[str, Any],
    *,
    control_socket: str = "/run/kea/kea4-ctrl-socket",
    lease_file: str = "/var/lib/kea/kea-leases4.csv",
    control_socket_v6: str | None = None,
    lease_file_v6: str | None = None,
    v6_unicast: list[tuple[str, str]] | None = None,
    ha_tls_dir: str = DEFAULT_HA_TLS_DIR,
    extra_hooks: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Render a ConfigBundle into a Kea config document.

    ``extra_hooks`` are additional ``hooks-libraries`` entries for the DHCPv4
    daemon (the subnet_cmds / host_cmds hooks, #3790). The caller passes only
    libraries the image carries: Kea refuses a config naming a missing one.

    Always returns BOTH a ``{"Dhcp4": {...}}`` and a ``{"Dhcp6": {...}}``
    block — the agent container runs kea-dhcp4 AND kea-dhcp6 always-on
    (dual-stack). When the bundle carries no ``address_family == "ipv6"``
    scope the Dhcp6 block is an idle skeleton (empty ``subnet6``, no
    option-data / client-classes) that binds nothing; when v6 scopes are
    present they render into ``subnet6``. Each daemon is a separate Kea
    process with its own control socket + lease store. This mirrors the
    v4/v6 split in ``backend/app/drivers/dhcp/kea.py``.

    NOTE: the two blocks MUST be written to SEPARATE config files —
    ``kea-dhcp4 -t`` rejects a document containing a stray ``Dhcp6`` key
    (and vice-versa). ``sync.py`` splits this combined return into
    ``kea-dhcp4.conf`` (Dhcp4 only) and ``kea-dhcp6.conf`` (Dhcp6 only).

    ``control_socket_v6`` / ``lease_file_v6`` default to the v4 paths with
    the ``4`` swapped for ``6`` (``kea4-ctrl-socket`` → ``kea6-ctrl-socket``,
    ``kea-leases4.csv`` → ``kea-leases6.csv``) so the v6 daemon never
    collides with the v4 daemon's socket / lease store. A lease file whose
    name has no ``leases4`` gets ``-v6`` instead (:mod:`.lease_files`).

    ``v6_unicast`` is the host's bindable global IPv6 addresses
    (``v6_unicast.global_ipv6_addresses``). With v6 scopes present each one
    becomes an ``"<iface>/<address>"`` entry beside the bundle's interfaces,
    so kea-dhcp6 opens the unicast socket a relay's Relay-Forward is sent to
    (#1140). Passed in rather than read here so the render stays a pure
    function of its arguments.
    """
    server = bundle.get("server", {}) or {}
    interfaces = server.get("interfaces") or ["*"]

    dhcp4: dict[str, Any] = {
        "interfaces-config": {
            "interfaces": list(interfaces),
            # Issue #365 — default to ``raw`` (AF_PACKET) so Kea hears
            # broadcast DISCOVERs from directly-attached clients. The
            # control plane sends the resolved value (``raw`` for group
            # socket_mode "direct", ``udp`` for "relay"); the ``raw``
            # fallback only applies to bundles from an older control plane
            # that predates the ``server`` block. ``raw`` needs CAP_NET_RAW
            # (granted on the appliance DaemonSet + compose Kea services).
            "dhcp-socket-type": server.get("dhcp_socket_type", "raw"),
        },
        "control-socket": {
            "socket-type": "unix",
            "socket-name": control_socket,
        },
        "lease-database": {
            "type": "memfile",
            "persist": True,
            "name": lease_file,
            "lfc-interval": 3600,
        },
        "expired-leases-processing": {
            "reclaim-timer-wait-time": 10,
            "flush-reclaimed-timer-wait-time": 25,
            "hold-reclaimed-time": 3600,
            "max-reclaim-leases": 100,
            "max-reclaim-time": 250,
            "unwarned-reclaim-cycles": 5,
        },
        "valid-lifetime": int(
            bundle.get("global_options", {}).get("lease_time") or 3600
        ),
        # #637 — group-wide Kea lease cache. Rendered explicitly (not left to
        # Kea's default) because Kea 3.0 flipped that default from "off" to
        # 0.25, which would silently suppress the memfile writes that drive
        # lease-events → DDNS + the IPAM lease mirror. See _apply_lease_cache.
        "cache-threshold": float(server.get("lease_cache_threshold") or 0.0),
        # #980 — see _multi_threading. Rendered on every bundle, so the ETag
        # already covers it via the "server" block it reads from.
        "multi-threading": _multi_threading(server),
        # #1259 — T1/T2 from the lease lifetime; see _TEE_TIMES_V4.
        **_TEE_TIMES_V4,
        "hooks-libraries": [
            {"library": "/usr/lib/kea/hooks/libdhcp_lease_cmds.so"},
        ],
        "loggers": [
            {
                "name": "kea-dhcp4",
                "output_options": _log_outputs("kea-dhcp4"),
                "severity": "INFO",
            },
            # #980 — appended, not merged into the parent: log4cplus resolves
            # the most specific logger name, so this raises ONLY the two
            # per-packet codes and leaves everything else at INFO.
            *_quiet_packet_logger("kea-dhcp4", server),
        ],
    }

    # #637 — group-wide ``cache-max-age`` is optional (None = uncapped, which is
    # Kea's own default), so it is set conditionally rather than in the literal.
    _global_max_age = server.get("lease_cache_max_age")
    if _global_max_age is not None:
        dhcp4["cache-max-age"] = int(_global_max_age)

    # #54 — the group has a class that tests option 82 (relay4). The relay is
    # not in the path of a unicast renewal, so the renewal carries no option
    # 82 and no longer matches the class; Kea then NAKs any lease from a pool
    # restricted to it. ``stash-agent-options`` replays the relay information
    # kept on the lease, and that is only kept with ``store-extended-info``.
    # Measured on kea-dhcp4 3.0.3: both are needed, either one alone still
    # NAKs. Dhcp4 only; both keys default to false, so nothing is emitted for
    # a group without such a class (or from a control plane that predates it).
    if server.get("relay_info_retention"):
        dhcp4["stash-agent-options"] = True
        dhcp4["store-extended-info"] = True

    # HA hook — only present when the control plane pins this server to
    # a DHCPFailoverChannel. Kea rejects a config that references
    # ``libdhcp_ha.so`` without matching ``libdhcp_lease_cmds.so``, so
    # the lease_cmds hook above is load-bearing here too.
    dhcp4["hooks-libraries"].extend(extra_hooks or [])
    failover = bundle.get("failover")
    if isinstance(failover, dict) and failover.get("peers"):
        dhcp4["hooks-libraries"].append(_ha_hook(failover, ha_tls_dir))

    opts = _options_from_mapping(bundle.get("global_options"))
    if opts:
        dhcp4["option-data"] = opts

    # Prefer the canonical control-plane wire shape (``scopes``). Fall
    # back to the legacy pre-translated ``subnets`` shape for tests /
    # hand-crafted bundles that still use it.
    #
    # Split the canonical wire scopes by address family: v4 scopes render
    # into ``subnet4`` here, v6 scopes into a ``Dhcp6`` block below. The
    # legacy ``subnets`` shape is v4-only by construction.
    scopes = bundle.get("scopes")
    v4_scopes: list[dict[str, Any]] = []
    v6_scopes: list[dict[str, Any]] = []
    if scopes is not None:
        v4_scopes = [s for s in scopes if (s.get("address_family") or "ipv4") != "ipv6"]
        v6_scopes = [s for s in scopes if (s.get("address_family") or "ipv4") == "ipv6"]
        dhcp4["subnet4"] = [_scope_to_subnet(s) for s in v4_scopes]
    else:
        dhcp4["subnet4"] = [_subnet(s) for s in (bundle.get("subnets") or [])]

    # Client classes: wire carries ``match_expression``, legacy/hand-
    # crafted fixtures carry ``test``. Accept either.
    classes = bundle.get("client_classes") or []
    rendered_classes: list[dict[str, Any]] = [
        {
            "name": c["name"],
            **(
                {"test": c.get("test") or c.get("match_expression")}
                if (c.get("test") or c.get("match_expression"))
                else {}
            ),
            **(
                {"option-data": _options_from_mapping(_class_options(c, "ipv4"))}
                if _class_options(c, "ipv4")
                else {}
            ),
        }
        for c in classes
        if _class_in_family(c, "ipv4")
    ]

    # #858 — PXE + phone classes. Both were folded into the bundle ETag and
    # rendered by the control-plane driver, but never serialized onto the wire
    # and never read here, so neither could reach agent-managed Kea — which is
    # how both the appliance and the Compose stack run DHCP. Order matches the
    # backend driver: operator classes, then PXE, then phone. Kea evaluates
    # client-classes in declaration order, so this is behaviour, not style.
    #
    # #2731: a PXE class belongs to the scopes bound to its profile. Each of
    # those subnets lists it (``_scope_to_subnet``) and Kea evaluates it there
    # and nowhere else. A bundle from a control plane older than #2731 lists
    # no scope's classes, and they stay global, as they always were.
    # #3404: scoped, each rule renders as a selector (an ordinary class, which
    # pools can be restricted to) and a boot class that the subnets list; see
    # ``_pxe_classes``.
    pxe_scoped = any("pxe_class_names" in s for s in v4_scopes)
    rendered_classes += [
        cls
        for p in (bundle.get("pxe_classes") or [])
        for cls in _pxe_classes(p, additional=pxe_scoped)
    ]
    # #6420: a phone profile without a match is scoped the same way.
    phone_scoped = any("phone_class_names" in s for s in v4_scopes)
    rendered_classes += [
        cls
        for p in (bundle.get("phone_classes") or [])
        for cls in _phone_classes(p, scoped=phone_scoped)
    ]
    # #700 — device policies last, matching the backend driver's order, so an
    # operator's own class of the same shape is evaluated first. Kea stops at
    # the first match, so this is precedence rather than presentation.
    policy_classes = [
        rc
        for rc in (
            _device_policy_class(c)
            for c in (bundle.get("device_policy_classes") or [])
        )
        if rc is not None
    ]
    rendered_classes += policy_classes

    # MAC blocklist — render as Kea's reserved ``DROP`` class. Any packet
    # whose hardware address matches the OR-ed expression is silently
    # dropped before allocation. ``DROP`` is a Kea built-in name, not
    # something the operator can reuse. The API refuses the name since #2296,
    # but a class stored before that may still carry it: see
    # ``_add_mac_blocklist_class``, which keeps that class dropping what it
    # dropped and enforces the blocklist too.
    drop_expr = _build_drop_expression(bundle.get("mac_blocks") or [])
    _add_mac_blocklist_class(rendered_classes, drop_expr, family="ipv4")

    # #6262 — after every other class, so a pool's restriction is defined.
    _split_pools_for_load_balancing(dhcp4["subnet4"], rendered_classes, failover)

    # #6540 — after the split, so every slice of a pool is tagged.
    rendered_classes += _apply_device_policy_precedence(dhcp4["subnet4"], policy_classes)

    if rendered_classes:
        dhcp4["client-classes"] = rendered_classes

    # #856 — ship definitions for any non-standard option we just emitted.
    # Must run after every option-data producer above, and Kea requires
    # ``option-def`` to precede nothing in particular, so placement is free.
    #
    # #858 — plus the definitions the control plane resolved for raw-code
    # vendor options. Those cannot be derived here: the type comes from the
    # option catalogues, which live in the backend package. Deduplicated by
    # code so a definition supplied both ways is emitted once — Kea rejects a
    # duplicate definition for the same code.
    option_defs = _collect_option_defs(dhcp4)
    seen_def_codes = {d.get("code") for d in option_defs}
    for d in bundle.get("option_defs") or []:
        if isinstance(d, dict) and d.get("code") not in seen_def_codes:
            option_defs.append(d)
            seen_def_codes.add(d.get("code"))

    # A raw-code option is only safe to emit once a definition for it exists:
    # Kea types an undefined code as BINARY and REJECTS THE WHOLE CONFIG when
    # the value isn't hex. Dropping one option is survivable; a rejected config
    # is not, and `sync.py` writes the file before `kea-dhcp4 -t`, so a bad
    # render outlives the process that made it.
    #
    # This also covers the two cases where no definitions arrive at all: the
    # on-disk last-known-good cache written before #858, and an older control
    # plane that doesn't send them. Both then behave exactly as they did before
    # #858 — the option is dropped, loudly — rather than wedging the daemon at
    # the moment the cache matters most (non-negotiable #5).
    _strip_undefined_code_options(dhcp4, {c for c in seen_def_codes if isinstance(c, int)})

    if option_defs:
        dhcp4["option-def"] = option_defs

    out: dict[str, Any] = {"Dhcp4": dhcp4}

    # Dhcp6 block — ALWAYS emitted. The agent container runs kea-dhcp6
    # always-on (dual-stack), so a valid Dhcp6 doc must always be
    # rendered. When the bundle carries no v6 scopes the block is an
    # idle skeleton: no host interfaces bound (``interfaces: []``, safe
    # on IPv6-less hosts), empty ``subnet6``, and no global option-data /
    # client-classes. When v6 scopes ARE present the daemon binds the
    # bundle's interfaces and serves them. The Dhcp6 daemon is a separate
    # Kea process with its own control socket + lease store; option-data
    # renders through the v6 name map (v4-only options dropped with a
    # warning), and reservations use the v6 ``ip-addresses`` (plural)
    # shape. Mirrors the ``Dhcp6`` block in
    # ``backend/app/drivers/dhcp/kea.py``.
    ctrl6 = control_socket_v6 or control_socket.replace("kea4", "kea6")
    lease6 = lease_file_v6 or derive_lease_file_v6(lease_file)
    # Idle skeleton binds nothing; an active v6 config binds the bundle's
    # interfaces just like Dhcp4, plus a unicast socket per global address
    # the agent found on the host (#1140) — ``"*"`` alone binds link-local
    # and ff02::1:2 only, so a relay's Relay-Forward to the server's global
    # address had no socket to land on. See ``v6_unicast`` for why the
    # addresses are detected live rather than configured.
    v6_interfaces = _v6_interfaces(interfaces, v6_unicast) if v6_scopes else []
    dhcp6: dict[str, Any] = {
        "interfaces-config": {
            "interfaces": v6_interfaces,
            # #6330 — the idle skeleton opens nothing, so has nothing to retry.
            **(_V6_SOCKET_RETRY if v6_scopes else {}),
        },
        # Match host reservations on DUID (v6-native, issue #368) then
        # hw-address. Mirrors the backend Dhcp6 block.
        "host-reservation-identifiers": ["duid", "hw-address"],
        "control-socket": {
            "socket-type": "unix",
            "socket-name": ctrl6,
        },
        "lease-database": {
            "type": "memfile",
            "persist": True,
            "name": lease6,
            "lfc-interval": 3600,
        },
        "expired-leases-processing": {
            "reclaim-timer-wait-time": 10,
            "flush-reclaimed-timer-wait-time": 25,
            "hold-reclaimed-time": 3600,
            "max-reclaim-leases": 100,
            "max-reclaim-time": 250,
            "unwarned-reclaim-cycles": 5,
        },
        "valid-lifetime": int(
            bundle.get("global_options", {}).get("lease_time") or 3600
        ),
        # #637 — see the Dhcp4 block. Same group-wide lease-cache default.
        "cache-threshold": float(server.get("lease_cache_threshold") or 0.0),
        # #980 — same pool size as Dhcp4. kea-dhcp6 is a separate process with
        # its own pool, and it shares the node's CPU with kea-dhcp4, so
        # leaving it on auto would put back most of the threads Dhcp4 just
        # dropped.
        "multi-threading": _multi_threading(server),
        # #1259 — see _TEE_TIMES_V6.
        **_TEE_TIMES_V6,
        "hooks-libraries": [
            {"library": "/usr/lib/kea/hooks/libdhcp_lease_cmds.so"},
        ],
        "subnet6": [
            _scope_to_subnet6(
                s,
                host_addrs=v6_unicast,
                interfaces=interfaces,
                bind_interface=server.get("dhcp_socket_type", "raw") != "udp",
            )
            for s in v6_scopes
        ],
        "loggers": [
            {
                "name": "kea-dhcp6",
                "output_options": _log_outputs("kea-dhcp6"),
                "severity": "INFO",
            },
            # #980 — see the Dhcp4 block.
            *_quiet_packet_logger("kea-dhcp6", server),
        ],
    }
    # #637 — see the Dhcp4 block. Optional, so set conditionally.
    if _global_max_age is not None:
        dhcp6["cache-max-age"] = int(_global_max_age)

    # Global option-data + client classes only apply when v6 scopes are
    # being served — the idle skeleton stays bare so it can't reject on
    # an inherited v4-only global option.
    if v6_scopes:
        opts6 = _options_from_mapping_v6(bundle.get("global_options"))
        if opts6:
            dhcp6["option-data"] = opts6
        # Client classes render through the v6 name map. The MAC blocklist
        # DROP class is rendered best-effort from the DUID / relay option 79
        # (#2268) — Kea v6 has no ``pkt6.mac``.
        rendered_classes_v6: list[dict[str, Any]] = [
            {
                "name": c["name"],
                **(
                    {"test": c.get("test") or c.get("match_expression")}
                    if (c.get("test") or c.get("match_expression"))
                    else {}
                ),
                **(
                    {"option-data": _options_from_mapping_v6(_class_options(c, "ipv6"))}
                    if _class_options(c, "ipv6")
                    else {}
                ),
            }
            for c in classes
            if _class_in_family(c, "ipv6")
        ]
        drop_expr_v6 = _build_drop_expression_v6(bundle.get("mac_blocks") or [])
        _add_mac_blocklist_class(rendered_classes_v6, drop_expr_v6, family="ipv6")
        if rendered_classes_v6:
            dhcp6["client-classes"] = rendered_classes_v6
    out["Dhcp6"] = dhcp6

    return out
