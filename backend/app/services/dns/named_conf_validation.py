"""Validation for the free-text that reaches ``named.conf``.

Views and their address-match-lists came first (#876); named ACLs joined
when the agent learned to render them (#899). Both are operator-supplied
strings interpolated **verbatim** into the config an agent applies, so
they share one gate.

View scoping shipped with #24 but was only reachable through the API, so
the values in ``DNSView.match_clients`` were whatever an operator's script
put there. #876 puts a form in front of it, which makes validation
load-bearing rather than nice-to-have — both fields are interpolated
**verbatim** into ``named.conf``:

    view "{{ view.name }}" {
        match-clients { {% for c in view.match_clients %}{{ c }}; {% endfor %}};

Two ways that goes wrong, and neither is hypothetical:

* **A typo takes the group offline.** BIND rejects a malformed
  ``match-clients`` element, and the agent runs ``named-checkconf`` before
  swapping config in — so one bad CIDR doesn't corrupt one view, it stops
  the whole group's config converging, silently, until somebody reads the
  agent log. Same blast radius as the malformed-RPZ-zone bugs in #878.
* **The view name is also a directory name.** The agent writes RPZ zone
  files to ``/var/cache/bind/rpz/<view name>/`` and zone files to
  ``zones/<view name>/``, so a name containing ``/`` or ``..`` is a path
  traversal, and one containing a quote or brace escapes the ``view "…"``
  statement it is embedded in.

So this module is the gate. It rejects rather than sanitises: silently
rewriting an operator's ACL into something that "works" would be worse
than telling them it is wrong.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from app.core.dns_names import MAX_NAME_LEN, validate_fqdn

__all__ = [
    "ADDRESS_MATCH_LIST_OPTIONS",
    "BUILTIN_ACLS",
    "PATH_OPTION_PREFIXES",
    "RESERVED_VIEW_NAMES",
    "AclCycleError",
    "ViewValidationError",
    "bind9_refused_prefix",
    "is_name_reference",
    "UPDATE_POLICY_NAMED_SCOPES",
    "UPDATE_POLICY_RR_TYPES",
    "key_reference",
    "order_acls_for_render",
    "split_zone_forwarders",
    "validate_acl_name",
    "validate_address_match_list",
    "validate_server_option",
    "validate_update_acl_entry",
    "validate_view_name",
    "validate_zone_forwarders",
]


class ViewValidationError(ValueError):
    """Carries the offending element so the caller can name it in the 422."""

    def __init__(self, message: str, *, field: str, value: str | None = None) -> None:
        super().__init__(message)
        self.field = field
        self.value = value


# BIND's built-in address-match-list names. `none` and `any` are the two
# an operator actually reaches for; `localhost` / `localnets` are the
# server's own addresses and directly-attached networks.
BUILTIN_ACLS = frozenset({"any", "none", "localhost", "localnets"})

# ``_default`` is the view BIND uses when a client matches nothing and
# ``_bind`` is the built-in CHAOS view — declaring either is an error at
# config-parse time, which is exactly the failure this module exists to
# catch before it reaches a server.
RESERVED_VIEW_NAMES = frozenset({"_default", "_bind"})

# The per-view RPZ zone the agent renders is named
# ``spatium-blocklist-<view>.rpz.`` (see ``services/dns/agent_config.py``),
# and the first label of that name is a DNS label — capped at 63 **octets**
# by RFC 1035. ``spatium-blocklist-`` is 18 of them, so a view name longer
# than 45 renders a zone BIND refuses to load ("label too long"), taking
# the whole group's config down with it. That is the failure this module
# exists to catch, so the cap is enforced here rather than discovered
# later.
_RPZ_ZONE_PREFIX = "spatium-blocklist-"
MAX_VIEW_NAME_LEN = 63 - len(_RPZ_ZONE_PREFIX)

# Conservative: letters, digits, and the three separators that are safe
# both as a BIND identifier and as a single path segment. Deliberately no
# dot — a dotted view name is legal to BIND but reads as a hostname in the
# agent's ``zones/<view>/<zone>`` layout, and the ambiguity buys nothing.
_VIEW_NAME_RE = re.compile(rf"^[A-Za-z0-9][A-Za-z0-9_-]{{0,{MAX_VIEW_NAME_LEN - 1}}}$")

# An ACL name defined via `DNSAcl`. A dot is allowed here (unlike a view
# name, which is also a path segment) because ``DNSAcl.name`` is free text
# up to 255 chars and BIND takes a dotted unquoted string happily — a name
# the operator has already created must not be rejected as "not a valid
# ACL name" when the real objection would be that it isn't defined. The
# character class stays injection-safe: no quote, brace, semicolon or
# whitespace can reach the rendered ``match-clients { … };``.
_ACL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")

_KEY_RE = re.compile(r"^key\s+([A-Za-z0-9][A-Za-z0-9_.-]{0,127})$")


def validate_view_name(name: str, *, field: str = "name") -> str:
    """Return the name, or raise :class:`ViewValidationError`.

    The name ends up in three places — the ``view "…"`` statement, a
    directory under the agent's cache, and the per-view RPZ zone path — so
    it is held to the strictest of the three.
    """
    candidate = (name or "").strip()
    if not candidate:
        raise ViewValidationError("View name is required.", field=field, value=name)
    if candidate.lower() in RESERVED_VIEW_NAMES:
        raise ViewValidationError(
            f"'{candidate}' is reserved by BIND and cannot be used as a view name.",
            field=field,
            value=candidate,
        )
    if not _VIEW_NAME_RE.match(candidate):
        raise ViewValidationError(
            "A view name must start with a letter or digit and contain only "
            f"letters, digits, hyphens and underscores (max {MAX_VIEW_NAME_LEN} "
            "characters). It is used as a BIND view name, as a directory name "
            "on the DNS agent, and as a label in the per-view blocking-list "
            "zone name.",
            field=field,
            value=candidate,
        )
    return candidate


def bind9_refused_prefix(element: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """The network a prefix BIND 9 refuses stands for, or ``None`` (#2695).

    BIND reads a prefix as an address, ``/`` and a decimal length, with no
    host bits set. ``ipaddress`` also reads two forms ``named-checkconf``
    refuses, and each gives its network here:

    * host bits set: ``10.0.0.5/24`` gives ``10.0.0.0/24``
      ("'10.0.0.5/24': address/prefix length mismatch '24'");
    * a mask where the length goes: ``10.0.0.0/255.255.255.0`` gives
      ``10.0.0.0/24`` ("expected prefix length near '255.255.255.0'").

    One element BIND refuses fails the whole group's config. An address, a
    name, a prefix BIND reads and anything malformed give ``None``; a
    leading ``!`` is ignored.
    """
    body = (element or "").strip()
    if body.startswith("!"):
        body = body[1:].strip()
    if "/" not in body:
        return None
    try:
        network = ipaddress.ip_network(body, strict=False)
    except ValueError:
        return None
    length = body.partition("/")[2]
    if not (length.isascii() and length.isdigit()):
        return network
    try:
        ipaddress.ip_network(body)
    except ValueError:
        return network
    return None


def _validate_element(
    element: str,
    field: str,
    known_acls: frozenset[str],
    known_keys: frozenset[str],
    allow_unknown_names: bool = False,
    allow_bind9_refused_prefixes: bool = False,
) -> None:
    raw = (element or "").strip()
    if not raw:
        raise ViewValidationError(
            "Empty entry — remove it or replace it with an address, CIDR or ACL name.",
            field=field,
            value=element,
        )

    # A leading '!' negates the element ("everything except this"). BIND
    # allows whitespace after it; normalise before checking the rest.
    body = raw[1:].strip() if raw.startswith("!") else raw
    if not body:
        raise ViewValidationError(
            "'!' must be followed by an address, CIDR or ACL name.",
            field=field,
            value=element,
        )

    lowered = body.lower()
    if lowered in BUILTIN_ACLS:
        return

    # ``key <name>`` matches queries signed with that TSIG key. The key has
    # to be one the group actually ships to the agent — an undefined key
    # name is an undefined symbol in named.conf, exactly as an undefined
    # ACL name is, and fails the whole bundle rather than the one view.
    key_match = _KEY_RE.match(body)
    if key_match:
        key_name = key_match.group(1)
        if not allow_unknown_names and key_name not in known_keys:
            known = ", ".join(sorted(known_keys)) if known_keys else "none defined"
            raise ViewValidationError(
                f"'{key_name}' is not a TSIG key defined in this server group "
                f"(available: {known}). Define it on the TSIG keys tab first.",
                field=field,
                value=element,
            )
        return

    # An address or prefix. BIND 9 refuses a prefix with host bits set
    # (10.0.0.5/24, "address/prefix length mismatch") and one with a mask
    # where the length goes (10.0.0.0/255.255.255.0, "expected prefix
    # length"), though ``ipaddress`` reads both. Accepting either would stop
    # every BIND9 server in the group loading new config (#2695). Each is
    # refused rather than rewritten: 10.0.0.5/24 may mean the network or the
    # one host.
    if "/" in body:
        try:
            ipaddress.ip_network(body, strict=False)
        except ValueError as exc:
            raise ViewValidationError(
                f"'{body}' is not a valid CIDR prefix ({exc}).",
                field=field,
                value=element,
            ) from exc
        network = None if allow_bind9_refused_prefixes else bind9_refused_prefix(body)
        if network is not None:
            address = body.partition("/")[0].strip()
            if ipaddress.ip_address(address) != network.network_address:
                message = (
                    f"'{body}' has host bits set, which BIND refuses: use {network} for "
                    f"the network, or {address} for the one address."
                )
            else:
                message = (
                    f"'{body}' gives its mask as an address, which BIND refuses: "
                    f"write it as {network}."
                )
            raise ViewValidationError(message, field=field, value=element)
        return
    try:
        ipaddress.ip_address(body)
    except ValueError:
        pass
    else:
        return

    # A named ACL. It has to be one this group actually defines, because
    # the rendered ``match-clients { office; };`` is an undefined symbol
    # otherwise — ``named-checkconf`` fails, the agent declines the whole
    # bundle, and the group stops converging entirely rather than just this
    # one statement.
    #
    # Before #899 this branch rejected every ACL name, because the agent
    # emitted no ``acl {}`` definitions at all and so a reference could
    # never resolve. Now that it does, an ACL the operator defined is a
    # first-class element here.
    if not _ACL_NAME_RE.match(body):
        raise ViewValidationError(
            f"'{body}' is not an IP address, a CIDR prefix, an ACL name, or "
            f"one of {', '.join(sorted(BUILTIN_ACLS))}.",
            field=field,
            value=element,
        )
    if not allow_unknown_names and body not in known_acls:
        known = ", ".join(sorted(known_acls)) if known_acls else "none defined"
        raise ViewValidationError(
            f"'{body}' is not an ACL defined in this server group "
            f"(available: {known}). Create it on the ACLs tab first, or use "
            f"an address or CIDR prefix here.",
            field=field,
            value=element,
        )


def validate_address_match_list(
    elements: list[str] | None,
    *,
    field: str,
    known_acls: frozenset[str] = frozenset(),
    known_keys: frozenset[str] = frozenset(),
    allow_unknown_names: bool = False,
    allow_bind9_refused_prefixes: bool = False,
) -> list[str]:
    """Validate every element of a BIND address-match-list.

    ``allow_unknown_names`` checks syntax only, accepting a bare name
    without asking whether it resolves. The bundle builder uses it to
    decide whether a legacy row is *renderable*; resolution is a separate
    question it answers with its own known-set.

    ``allow_bind9_refused_prefixes`` accepts a prefix BIND 9 refuses, one
    with host bits set (10.0.0.5/24) or a mask where the length goes
    (10.0.0.0/255.255.255.0), which is otherwise refused (#2695). The bundle
    builder passes it too: it ships such a prefix to a BIND 9 server as the
    network it stands for, and as stored to the Technitium and PowerDNS
    agents, which apply that network themselves, so how one renders is a
    per-server question it answers itself.

    ``known_keys`` is the set of TSIG key names the group ships to its
    agents; a ``key <name>`` element naming one that doesn't exist renders a
    ``named.conf`` BIND will not load, so it is rejected here rather than
    discovered when the agent's ``named-checkconf`` refuses the bundle.

    ``known_acls`` is the set of ``DNSAcl`` names defined on the group. A
    name outside it is the same undefined-symbol failure, so it is rejected
    here too.

    Returns the list with each element stripped, so trailing whitespace
    from a paste doesn't reach the template.
    """
    if elements is None:
        return []
    cleaned: list[str] = []
    for element in elements:
        _validate_element(
            element,
            field,
            known_acls,
            known_keys,
            allow_unknown_names,
            allow_bind9_refused_prefixes,
        )
        cleaned.append((element or "").strip())
    return cleaned


# ── named ACLs (issue #899) ───────────────────────────────────────────────


class AclCycleError(ViewValidationError):
    """An ACL references itself, directly or through other ACLs.

    BIND has no way to resolve that, so it is a config error — and since a
    config error fails the whole bundle, catching it at write time is the
    difference between a 422 and a server group that stops converging.
    """


def validate_acl_name(name: str, *, field: str = "name") -> str:
    """Return the ACL name, or raise.

    Looser than a view name: an ACL is never a directory or a DNS label, so
    it only has to be a safe BIND identifier. Dots are allowed because
    ``guest.wifi`` is a name operators reach for and BIND takes it unquoted.
    """
    candidate = (name or "").strip()
    if not candidate:
        raise ViewValidationError("ACL name is required.", field=field, value=name)
    if candidate.lower() in BUILTIN_ACLS:
        raise ViewValidationError(
            f"'{candidate}' is a built-in BIND address-match-list name and "
            f"cannot be redefined as an ACL.",
            field=field,
            value=candidate,
        )
    if not _ACL_NAME_RE.match(candidate):
        raise ViewValidationError(
            "An ACL name must start with a letter or digit and contain only "
            "letters, digits, dots, hyphens and underscores (max 255 "
            "characters). It is rendered into named.conf as "
            'acl "<name>" { … };',
            field=field,
            value=candidate,
        )
    return candidate


def validate_acl_entries(
    entries: list[str] | None,
    *,
    field: str = "entries",
    known_acls: frozenset[str] = frozenset(),
    known_keys: frozenset[str] = frozenset(),
) -> list[str]:
    """Validate the values of one ACL's entries.

    An ACL body is an address-match-list like any other, so this is the
    same gate a view's ``match_clients`` goes through — including the
    ability to reference another ACL by name, which BIND supports and the
    model has always documented.

    Note ``known_acls`` should NOT contain the ACL being edited: a
    self-reference is a cycle, and :func:`order_acls_for_render` would
    refuse to order it anyway. Rejecting it here names the problem while
    the operator is still looking at the form.
    """
    return validate_address_match_list(
        entries, field=field, known_acls=known_acls, known_keys=known_keys
    )


def is_name_reference(value: str) -> str | None:
    """The ACL name an address-match element refers to, or ``None``.

    Only a bare identifier is a reference — an address, a CIDR prefix, a
    built-in (``any`` / ``none`` / …) or a ``key <name>`` never is. Shared
    by the ordering pass and the bundle builder so the two cannot disagree
    about what counts as an edge.
    """
    body = (value or "").strip()
    if body.startswith("!"):
        body = body[1:].strip()
    if not body or body.lower() in BUILTIN_ACLS or _KEY_RE.match(body):
        return None
    if "/" in body:
        return None
    try:
        ipaddress.ip_address(body)
    except ValueError:
        pass
    else:
        return None
    return body if _ACL_NAME_RE.match(body) else None


def order_acls_for_render(acls: list[dict]) -> list[dict]:
    """Order ACLs so every definition precedes its first reference.

    BIND resolves ``acl`` statements top-down: referencing one that is
    declared later in the file is an error, not a forward declaration. The
    operator's own ordering carries no such guarantee — the ACLs tab sorts
    by name — so the bundle emits them sorted by dependency instead, and
    the agent renders the list as given.

    ``acls`` is a list of ``{"name": str, "entries": [{"value", "negate"}]}``
    dicts. Returns the same dicts, reordered.

    Raises :class:`AclCycleError` if the references form a loop. That check
    lives here rather than only at write time because an ACL can also be
    orphaned into a cycle by *deleting* a different one, and a bundle that
    cannot be ordered must fail loudly rather than ship a config the agent
    will reject.
    """
    by_name = {a["name"]: a for a in acls}

    def refs(acl: dict) -> list[str]:
        out = []
        for entry in acl.get("entries") or []:
            target = is_name_reference(str(entry.get("value", "")))
            if target in by_name:
                out.append(str(target))
        return out

    ordered: list[dict] = []
    # 0 = unvisited, 1 = on the current DFS path, 2 = emitted.
    state: dict[str, int] = {}

    def visit(name: str, path: list[str]) -> None:
        mark = state.get(name, 0)
        if mark == 2:
            return
        if mark == 1:
            loop = " → ".join([*path[path.index(name) :], name])
            raise AclCycleError(
                f"ACL '{name}' references itself through {loop}. BIND cannot "
                f"resolve a circular ACL, and the whole server group's config "
                f"would be refused.",
                field="entries",
                value=name,
            )
        state[name] = 1
        for dep in refs(by_name[name]):
            visit(dep, [*path, name])
        state[name] = 2
        ordered.append(by_name[name])

    # Sorted for determinism: the same set of ACLs must render byte-identical
    # every time, or the bundle's sha256 ETag churns and every agent re-pulls
    # a config that did not change.
    for name in sorted(by_name):
        visit(name, [])
    return ordered


# ── server-group options (issue #1244) ───────────────────────────────────
#
# ``DNSServerOptions`` holds the same kind of free text as a view, and the
# renderers interpolate it the same way — verbatim, into ``options { … }``
# (and, for the query-log path, into a ``file "…"`` clause). Until #1244
# ``PUT /dns/groups/{id}/options`` stored it unchecked, so the options
# editor accepted values that could never render: one bad element and
# ``named-checkconf`` refused the bundle, which since #882 the agent reverts
# and alerts on, but which the form had already reported as saved.
#
# The gate is at the API only. A test that wants a group's config to fail
# (#882's end-to-end lever) can still write the row through the ORM or hand
# the agent a bundle directly; what it can no longer do is get an operator
# form to accept the value.

#: Options that are BIND address-match-lists: addresses, prefixes, the
#: built-ins, ``key <name>`` and ACL names, each optionally negated.
ADDRESS_MATCH_LIST_OPTIONS = (
    "allow_query",
    "allow_query_cache",
    "allow_recursion",
    "allow_transfer",
    "allow_notify",
    "blackhole",
    "rrl_exempt_clients",
    "allow_update_forwarding",
)

#: Single-token options rendered bare (``forward only;``,
#: ``notify explicit;``), so anything outside the grammar is a syntax error.
_OPTION_CHOICES: dict[str, frozenset[str]] = {
    "forward_policy": frozenset({"first", "only"}),
    "dnssec_validation": frozenset({"auto", "yes", "no"}),
    "notify_enabled": frozenset({"yes", "no", "explicit", "master-only", "primary-only"}),
    # Only ``file`` (#2265): the agent's QueryLogShipper tails the file
    # channel, so syslog / stderr would silently empty the DNS Queries tab.
    "query_log_channel": frozenset({"file"}),
}

#: Severities that still let a query line through the channel (#2265).
#: named logs queries at ``info``, so a channel threshold of ``notice`` or
#: above drops every line and the DNS Queries tab goes quiet.
_QUERY_LOG_SEVERITIES = frozenset({"info", "dynamic", "debug"})

#: The one path the shipper tails (#2265); ``query_log_file`` may not move.
QUERY_LOG_FIXED_FILE = "/var/log/named/queries.log"

#: ``debug`` may carry a level.
_DEBUG_LEVEL_RE = re.compile(r"^debug\s+\d{1,3}$")

#: Where each path option may point. The query log has to land in the
#: directory the agent's entrypoint chowns to the unprivileged user (and
#: that its shipper tails).
PATH_OPTION_PREFIXES: dict[str, tuple[str, ...]] = {
    "query_log_file": ("/var/log/named/",),
}

# Deliberately narrow: the value sits inside ``"…"`` in named.conf, so a
# quote, a semicolon, a brace, whitespace or a control character would
# either close the string or end the statement.
_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")


def _validate_path(value: str, *, field: str) -> str:
    candidate = (value or "").strip()
    prefixes = PATH_OPTION_PREFIXES[field]
    if not _PATH_RE.match(candidate):
        raise ViewValidationError(
            f"'{value}' is not a usable path: it must be absolute and contain "
            f"only letters, digits, '.', '_', '-' and '/' — it is written "
            f'into named.conf inside "…".',
            field=field,
            value=value,
        )
    if any(part in (".", "..") for part in candidate.split("/")):
        raise ViewValidationError(
            f"'{value}' contains a '.' or '..' segment; give the path directly.",
            field=field,
            value=value,
        )
    if not candidate.startswith(prefixes) or candidate.endswith("/"):
        raise ViewValidationError(
            f"'{value}' must be a file under {' or '.join(prefixes)}.",
            field=field,
            value=value,
        )
    return candidate


def _validate_choice(value: str, *, field: str) -> str:
    candidate = (value or "").strip().lower()
    if field == "query_log_severity":
        if candidate in _QUERY_LOG_SEVERITIES or _DEBUG_LEVEL_RE.match(candidate):
            return candidate
        allowed = ", ".join(sorted(_QUERY_LOG_SEVERITIES)) + ", debug <level>"
    else:
        if candidate in _OPTION_CHOICES[field]:
            return candidate
        allowed = ", ".join(sorted(_OPTION_CHOICES[field]))
    raise ViewValidationError(
        f"'{value}' is not a valid value (one of: {allowed}).",
        field=field,
        value=value,
    )


def _validate_port(port: str, *, field: str, element: str) -> None:
    # ASCII digits only: ``str.isdigit()`` is true for ``²`` and ``int()`` then raises.
    if not (port.isascii() and port.isdigit()) or not 1 <= int(port) <= 65535:
        raise ViewValidationError(
            f"'{port}' is not a port number (1-65535).", field=field, value=element
        )


def _validate_ip(ip: str, *, field: str, element: str) -> None:
    try:
        ipaddress.ip_address(ip)
    except ValueError as exc:
        raise ViewValidationError(
            f"'{ip}' is not an IP address.", field=field, value=element
        ) from exc


def _validate_forwarders(elements: list[str], *, field: str) -> list[str]:
    """``ip`` or ``ip@port`` — the wire shape both renderers split on ``@``."""
    cleaned: list[str] = []
    for element in elements:
        raw = (element or "").strip()
        ip, sep, port = raw.partition("@")
        _validate_ip(ip.strip(), field=field, element=element)
        if sep:
            _validate_port(port.strip(), field=field, element=element)
        cleaned.append(raw)
    return cleaned


def _validate_also_notify(
    elements: list[str], *, field: str, known_keys: frozenset[str]
) -> list[str]:
    """``<ip> [port <n>] [key <name>]`` per entry.

    NOT an address-match-list: ``also-notify`` names servers to send NOTIFY
    to, so a prefix, a negation or an ACL name is a syntax error there.
    """
    cleaned: list[str] = []
    for element in elements:
        raw = (element or "").strip()
        tokens = raw.split()
        if not tokens:
            raise ViewValidationError(
                "Empty entry — remove it or replace it with an IP address.",
                field=field,
                value=element,
            )
        _validate_ip(tokens[0], field=field, element=element)
        rest = tokens[1:]
        if rest[:1] == ["port"] and len(rest) >= 2:
            _validate_port(rest[1], field=field, element=element)
            rest = rest[2:]
        if rest[:1] == ["key"] and len(rest) == 2:
            if rest[1] not in known_keys:
                known = ", ".join(sorted(known_keys)) if known_keys else "none defined"
                raise ViewValidationError(
                    f"'{rest[1]}' is not a TSIG key defined in this server group "
                    f"(available: {known}).",
                    field=field,
                    value=element,
                )
            rest = []
        if rest:
            raise ViewValidationError(
                f"'{raw}' is not '<ip> [port <n>] [key <name>]'.",
                field=field,
                value=element,
            )
        cleaned.append(" ".join(tokens))
    return cleaned


def _refuse_mixed_none(elements: list[str], *, field: str) -> None:
    """Refuse an ``allow_transfer`` list that puts ``none`` beside other entries.

    BIND reads ``none`` as ``!any``: wherever it sits, it denies everyone
    from that point on, so ``["none", "10.0.0.0/8"]`` admits nobody while
    reading like "10/8 only", and ``["10.0.0.0/8", "none"]`` is just
    ``["10.0.0.0/8"]``. One list, two plausible readings — so neither is
    accepted. ``["none"]`` alone, or the entries without it, say one thing.
    """
    if len(elements) < 2:
        return
    for element in elements:
        body = element[1:].strip() if element.startswith("!") else element
        if body.lower() == "none":
            raise ViewValidationError(
                "'none' cannot be combined with other entries: BIND reads it as "
                "'deny everyone from here on'. Use ['none'] on its own to allow "
                "transfers to no one but the group's TSIG keys, or list only the "
                "addresses, prefixes, ACLs or keys that may transfer.",
                field=field,
                value=element,
            )


def validate_server_option(
    field: str,
    value: Any,
    *,
    known_acls: frozenset[str] = frozenset(),
    known_keys: frozenset[str] = frozenset(),
) -> Any:
    """Validate one ``DNSServerOptions`` field; return the cleaned value.

    Also used for a zone's ``allow_query`` / ``allow_transfer`` /
    ``also_notify`` / ``notify_enabled`` (#1316): the zone statement
    carries the same clauses, under the same names, with the same grammar.

    Fields without a named.conf grammar here are returned unchanged — the
    booleans and integers are already typed by the request model.
    """
    if value is None:
        return None
    if field in ADDRESS_MATCH_LIST_OPTIONS:
        cleaned = validate_address_match_list(
            list(value),
            field=field,
            known_acls=known_acls,
            known_keys=known_keys,
        )
        if field == "allow_transfer":
            _refuse_mixed_none(cleaned, field=field)
        return cleaned
    if field == "forwarders":
        return _validate_forwarders(list(value), field=field)
    if field == "also_notify":
        return _validate_also_notify(list(value), field=field, known_keys=known_keys)
    if field in _OPTION_CHOICES or field == "query_log_severity":
        return _validate_choice(str(value), field=field)
    if field == "query_log_file":
        candidate = _validate_path(str(value), field=field)
        if candidate != QUERY_LOG_FIXED_FILE:
            raise ViewValidationError(
                f"The query log is always written to {QUERY_LOG_FIXED_FILE}, the file "
                "the agent's query-log shipper tails; a different path would leave "
                "the DNS Queries tab empty.",
                field=field,
                value=value,
            )
        return candidate
    if field == "query_log_print_time" and value is False:
        raise ViewValidationError(
            "query_log_print_time must stay on: the query-log shipper reads each "
            "line's timestamp.",
            field=field,
            value="false",
        )
    return value


_KEY_TOKEN_RE = re.compile(r"(?:^|\s)key\s+(\S+)")


def key_reference(element: str) -> str | None:
    """The TSIG key name an address-match or ``also-notify`` element cites.

    ``key <name>`` in an address-match-list and ``<ip> [port <n>] key
    <name>`` in ``also-notify`` both name a ``key {}`` the rendered config
    must define — the zone move (#935, #1316) needs to know which ones a
    zone depends on, exactly as it does for ACL names.
    """
    body = (element or "").strip().lstrip("!").strip()
    match = _KEY_TOKEN_RE.search(body)
    # BIND takes ``key "name"`` as well as ``key name``; a row stored before
    # the validators existed may carry the quoted form, and returning the
    # quotes would compare unequal to every defined key and wave it through.
    if match is None:
        return None
    return match.group(1).strip('"') or None


# ── zone forwarders (issue #1357) ────────────────────────────────────────

# ``<ip> port <n>`` — BIND's own spelling. The BIND9 agent splits zone
# forwarders on ``@`` and emits anything without one verbatim, so this form
# rendered correctly over Do53 and a row may carry it; it is normalised to
# the ``ip@port`` wire shape rather than refused.
_FORWARDER_PORT_WORD_RE = re.compile(r"^(\S+)\s+port\s+(\S+)$", re.IGNORECASE)


def validate_zone_forwarders(elements: list[str] | None, *, field: str = "forwarders") -> list[str]:
    """Validate a forward zone's forwarders on a BIND9 group (#1357).

    The BIND9 agent renders each entry into the zone's ``forwarders { … };``
    as an address and optional port, so anything else is a statement BIND
    refuses — and a refused statement fails the whole group's config, not
    the one zone. Same grammar as the group's forwarders (#1244): ``ip`` or
    ``ip@port``; ``ip port <n>`` is accepted, and every entry is returned
    in the canonical ``ip[@port]`` spelling.

    Only for BIND9: a Technitium forward zone may legitimately carry a
    hostname or a DoH URL here (#1316), so the caller decides by driver.
    """
    spelled_out = []
    for element in elements or []:
        raw = (element or "").strip()
        spelled = _FORWARDER_PORT_WORD_RE.match(raw)
        spelled_out.append(f"{spelled.group(1)}@{spelled.group(2)}" if spelled else raw)
    cleaned = _validate_forwarders(spelled_out, field=field)
    # The agent strips around the ``@`` anyway; store the canonical spelling.
    return ["@".join(part.strip() for part in c.split("@", 1)) for c in cleaned]


def split_zone_forwarders(
    elements: list[str] | None, *, field: str = "forwarders"
) -> tuple[list[str], list[tuple[str, str]]]:
    """Partition stored forwarders into renderable and not (#1357).

    For values that were never checked on write — a row stored before
    #1357, or an importer's output — where refusing the whole list is not
    an option. Returns ``(kept, dropped)``: the renderable entries in
    canonical ``ip[@port]`` form, and ``(value, reason)`` for each other.
    """
    kept: list[str] = []
    dropped: list[tuple[str, str]] = []
    for element in elements or []:
        try:
            kept.extend(validate_zone_forwarders([element], field=field))
        except ViewValidationError as exc:
            dropped.append((element, str(exc)))
    return kept, dropped


# ── dynamic-update ACL entries (issue #1357) ─────────────────────────────
#
# A fine-grained ACL entry renders as one ``update-policy`` rule:
#
#     <grant|deny> <key> <ruletype> [<name>] [<types>];
#
# with ``name_pattern`` and every ``record_types`` element interpolated
# verbatim by the BIND9 agent. An unknown type mnemonic or a malformed name
# is a statement BIND refuses, and that fails the whole group's config.

#: Record-type mnemonics BIND 9.20 accepts in an ``update-policy`` type list.
#: A superset of what SpatiumDDI can author (``VALID_RECORD_TYPES`` minus the
#: PowerDNS-only ``ALIAS`` / ``LUA``, which BIND does not know), because the
#: point of a per-type grant is to cover what DDNS clients write — ``DHCID``
#: above all, which Kea's D2 writes beside every A / PTR. ``ANY`` is BIND's
#: "every type except NSEC / NSEC3 / RRSIG". Pinned by a test against the
#: authoring set so a newly authorable type cannot be ungrantable.
UPDATE_POLICY_RR_TYPES = frozenset(
    {
        "A",
        "A6",
        "AAAA",
        "AFSDB",
        "AMTRELAY",
        "ANY",
        "APL",
        "ATMA",
        "AVC",
        "CAA",
        "CDNSKEY",
        "CDS",
        "CERT",
        "CNAME",
        "CSYNC",
        "DHCID",
        "DLV",
        "DNAME",
        "DNSKEY",
        "DOA",
        "DS",
        "EID",
        "EUI48",
        "EUI64",
        "GPOS",
        "HINFO",
        "HIP",
        "HTTPS",
        "IPSECKEY",
        "ISDN",
        "KEY",
        "KX",
        "L32",
        "L64",
        "LOC",
        "LP",
        "MB",
        "MD",
        "MF",
        "MG",
        "MINFO",
        "MR",
        "MX",
        "NAPTR",
        "NID",
        "NIMLOC",
        "NINFO",
        "NS",
        "NSAP",
        "NSAP-PTR",
        "NSEC",
        "NSEC3",
        "NSEC3PARAM",
        "NULL",
        "NXT",
        "OPENPGPKEY",
        "PTR",
        "PX",
        "RESINFO",
        "RKEY",
        "RP",
        "RRSIG",
        "RT",
        "SIG",
        "SINK",
        "SMIMEA",
        "SOA",
        "SPF",
        "SRV",
        "SSHFP",
        "SVCB",
        "TA",
        "TALINK",
        "TLSA",
        "TXT",
        "UID",
        "UINFO",
        "UNSPEC",
        "URI",
        "WALLET",
        "WKS",
        "X25",
        "ZONEMD",
    }
)

# ``A(5)`` — BIND 9.18+ caps how many records of that type a rule permits at
# the name. ``TYPE65280`` — RFC 3597's generic spelling for a type with no
# mnemonic. Both are accepted; the mnemonic must still be known.
_RR_TYPE_TOKEN_RE = re.compile(r"^([A-Z][A-Z0-9-]*)(\(\d{1,5}\))?$")
_GENERIC_TYPE_RE = re.compile(r"^TYPE(\d{1,5})$")

#: Ruletypes whose rule carries a name field (the agent renders it).
UPDATE_POLICY_NAMED_SCOPES = frozenset({"self", "subdomain", "name", "wildcard"})


def _validate_rr_type(token: str, *, field: str) -> str:
    candidate = (token or "").strip().upper()
    match = _RR_TYPE_TOKEN_RE.match(candidate)
    mnemonic = match.group(1) if match else ""
    generic = _GENERIC_TYPE_RE.match(mnemonic)
    if match and (
        mnemonic in UPDATE_POLICY_RR_TYPES or (generic and 0 < int(generic.group(1)) <= 65535)
    ):
        return candidate
    raise ViewValidationError(
        f"'{token}' is not a DNS record type BIND accepts in update-policy "
        "(a mnemonic such as A, AAAA, PTR, TXT, DHCID or ANY; TYPE<n>; "
        "optionally with a count, e.g. A(5)).",
        field=field,
        value=token,
    )


def _validate_update_policy_name(pattern: str, *, name_scope: str | None, field: str) -> str:
    raw = (pattern or "").strip()
    # ``self`` ignores the name field; BIND documents "the identity" or "."
    # there, and ``*`` is the long-standing idiom. A scope that does not
    # render the name at all (``zonesub`` / unset) gets the same latitude,
    # since a value left over from switching scope in the form is harmless.
    lenient = name_scope in (None, "zonesub", "self")
    if lenient and raw in (".", "*"):
        return raw
    body = raw
    prefix = ""
    if raw.startswith("*.") and (lenient or name_scope == "wildcard"):
        body, prefix = raw[2:], "*."
    try:
        normalised = validate_fqdn(body, field=field)
    except ValueError as exc:
        expected = (
            "a DNS name, optionally starting with '*.'"
            if name_scope == "wildcard"
            else "a DNS name"
        )
        raise ViewValidationError(
            f"'{pattern}' is not {expected} ({exc}). It is rendered into the "
            f"zone's update-policy rule as the {name_scope or 'zonesub'} name.",
            field=field,
            value=pattern,
        ) from exc
    # ``validate_fqdn`` capped the BODY at 253; the ``*.`` prefix still has to
    # fit, or BIND refuses the name and the column (String(255)) overflows.
    if len(prefix + normalised) > MAX_NAME_LEN:
        raise ViewValidationError(
            f"'{pattern}' is longer than {MAX_NAME_LEN} characters, the most a "
            "DNS name can carry.",
            field=field,
            value=pattern,
        )
    # Keep the operator's absolute-name dot: named.conf treats both spellings
    # as absolute, and the form's own placeholder carries one.
    return prefix + normalised + ("." if raw.endswith(".") else "")


def validate_update_acl_entry(
    name_scope: str | None,
    name_pattern: str | None,
    record_types: list[str] | None,
) -> tuple[str | None, list[str] | None]:
    """Validate one dynamic-update ACL entry's rendered fields (#1357).

    Returns ``(name_pattern, record_types)`` cleaned: the pattern stripped
    and lower-cased (a blank one becomes ``None``), each type stripped and
    upper-cased with blanks dropped (an empty list becomes ``None``).
    Raises :class:`ViewValidationError` naming the offending element.

    Whether a scope that takes a name actually HAS one is the driver's
    check (``DNSDriver.validate_update_acl``), because a coarse-only
    backend refuses the scope outright; this is only about what reaches
    ``named.conf``.
    """
    pattern = (name_pattern or "").strip() or None
    if pattern is not None:
        pattern = _validate_update_policy_name(pattern, name_scope=name_scope, field="name_pattern")
    types: list[str] | None = None
    if record_types is not None:
        types = [
            _validate_rr_type(t, field="record_types")
            for t in record_types
            if t is not None and str(t).strip()
        ] or None
    return pattern, types


#: BIND 9.20 accepts exactly one NSEC3 iteration count. ``named-checkconf``
#: answers ``dnssec-policy: nsec3 iterations value N not allowed, must be
#: zero`` (verified against 9.20.29), and RFC 9276 §3.1 says the same. A
#: refused ``dnssec-policy`` rejects the WHOLE ``named.conf``, so one such
#: policy stops every structural change on the group converging (#3153, the
#: #876 / #899 class). The salt length is NOT restricted (0-255 loads).
BIND_NSEC3_ITERATIONS = 0
BIND_NSEC3_SALT_MAX = 255


def validate_nsec3_iterations(value: int) -> int:
    """Raise ``ValueError`` (a 422 inside a pydantic validator) unless 0."""
    if value != BIND_NSEC3_ITERATIONS:
        raise ValueError(
            f"nsec3_iterations must be {BIND_NSEC3_ITERATIONS}: BIND 9.20 refuses "
            "any other value (RFC 9276 recommends 0), and a policy it refuses "
            "stops the whole server group's config from applying"
        )
    return value


def validate_nsec3_salt_length(value: int) -> int:
    if not 0 <= value <= BIND_NSEC3_SALT_MAX:
        raise ValueError(f"nsec3_salt_length must be between 0 and {BIND_NSEC3_SALT_MAX}")
    return value


def effective_nsec3_iterations(policy_name: str, value: int | None, log: Any = None) -> int:
    """What a stored policy renders as. Rows saved before the API refused a
    non-zero count still exist; rendering them as stored would make BIND
    reject the whole config, so they render as 0 with a warning."""
    v = int(value or 0)
    if v != BIND_NSEC3_ITERATIONS:
        if log is not None:
            log.warning(
                "dnssec_policy_nsec3_iterations_clamped",
                policy=policy_name,
                stored=v,
                rendered=BIND_NSEC3_ITERATIONS,
            )
        return BIND_NSEC3_ITERATIONS
    return v


#: What BIND 9.20 takes as a ``dnssec-policy`` key ``lifetime``, in days, for a
#: policy as the agents render it (``keys`` only, so BIND's default timings),
#: each bound verified against ``named-checkconf`` 9.20.30 (#3411). 0 renders
#: as ``unlimited``. A negative count is not a duration ("expected ISO 8601
#: duration or TTL value"), past 49710 days it no longer fits BIND's 32-bit
#: seconds ("duration or TTL out of range"), and a KSK under 2 days or a ZSK
#: under 11 is "shorter than the time it takes to do a rollover". Like an NSEC3
#: iteration count, any of them rejects the WHOLE ``named.conf``, so once a
#: zone is signed with the policy no later change on the group applies.
BIND_KEY_LIFETIME_MAX_DAYS = 49710
BIND_KEY_LIFETIME_MIN_DAYS = {"ksk": 2, "zsk": 11, "csk": 11}


def validate_key_lifetime_days(value: int, *, key: str) -> int:
    """Raise ``ValueError`` (a 422 inside a pydantic validator) unless BIND
    takes ``value`` as the lifetime of ``key`` (``ksk``, ``zsk`` or ``csk``)."""
    low = BIND_KEY_LIFETIME_MIN_DAYS[key]
    if value == 0 or low <= value <= BIND_KEY_LIFETIME_MAX_DAYS:
        return value
    if value < 0:
        why = "a negative lifetime"
    elif value > BIND_KEY_LIFETIME_MAX_DAYS:
        why = f"a lifetime past {BIND_KEY_LIFETIME_MAX_DAYS} days"
    else:
        why = f"a {key.upper()} lifetime shorter than the time a rollover takes"
    raise ValueError(
        f"{key}_lifetime_days must be 0 (unlimited) or {low} to "
        f"{BIND_KEY_LIFETIME_MAX_DAYS} days: BIND 9.20 refuses {why}, and a "
        "policy it refuses stops the whole server group's config from applying"
    )


def effective_key_lifetime_days(
    policy_name: str, key: str, value: int | None, log: Any = None
) -> int:
    """What a stored lifetime renders as. Rows saved before the API refused a
    lifetime BIND cannot take still exist (#3411); rendering one as stored
    would make BIND reject the whole config, so it renders as the nearest one
    BIND takes, with a warning: a negative lifetime as 0 (unlimited), a short
    one at the key's floor, a long one at the ceiling."""
    v = int(value or 0)
    low = BIND_KEY_LIFETIME_MIN_DAYS[key]
    if v < 0:
        rendered = 0
    elif 0 < v < low:
        rendered = low
    elif v > BIND_KEY_LIFETIME_MAX_DAYS:
        rendered = BIND_KEY_LIFETIME_MAX_DAYS
    else:
        return v
    if log is not None:
        log.warning(
            "dnssec_policy_key_lifetime_clamped",
            policy=policy_name,
            key=key,
            stored=v,
            rendered=rendered,
        )
    return rendered


# ── dnssec-policy knobs beyond algorithm / lifetimes / NSEC3 (#3573) ────────

#: Operator-settable ``dnssec-policy`` timings: stored field -> (low, high) in
#: the field's own unit (the unit is in the name). NULL = unset, and an unset
#: knob is not rendered, so BIND keeps its own default and a policy that never
#: set one renders byte-identical to before. The bounds are sanity limits; what
#: BIND itself refuses is the cross-field rules in :func:`policy_problems`.
POLICY_KNOB_RANGES: dict[str, tuple[int, int]] = {
    "signatures_validity_days": (2, 3650),
    "signatures_validity_dnskey_days": (2, 3650),
    "signatures_refresh_days": (1, 3650),
    "dnskey_ttl_seconds": (1, 2147483647),
    "max_zone_ttl_seconds": (1, 2147483647),
    "publish_safety_hours": (0, 8760),
    "retire_safety_hours": (0, 8760),
    "purge_keys_days": (0, 3650),
}
#: ``cds-digest-types`` names BIND 9.20 takes (``sha-512`` and the like are
#: "bad cds digest-type", which rejects the whole named.conf).
CDS_DIGEST_TYPES = ("sha-1", "sha-256", "sha-384")
KEY_MODES = ("split", "csk")

#: BIND's defaults, which a cross-field rule has to count when only one side
#: of it is set: ``signatures-validity`` / ``-dnskey`` 14d, ``-refresh`` 5d,
#: ``max-zone-ttl`` 1d, ``dnskey-ttl`` / ``publish-safety`` / ``retire-safety``
#: 1h, and the 1d ``parent-ds-ttl`` a KSK rollover waits out.
_BIND_DEFAULT_VALIDITY_DAYS = 14
_BIND_DEFAULT_REFRESH_DAYS = 5
_BIND_DEFAULT_MAX_ZONE_TTL = 86400
_BIND_DEFAULT_HOUR = 3600
_BIND_PARENT_DS_TTL = 86400


def validate_policy_knob(field: str, value: int | None) -> int | None:
    """Raise ``ValueError`` unless *value* is None (unset) or inside the knob's range."""
    if value is None:
        return None
    low, high = POLICY_KNOB_RANGES[field]
    if not low <= value <= high:
        raise ValueError(f"{field} must be between {low} and {high}")
    return value


def validate_cds_digest_types(value: list[str] | None) -> list[str] | None:
    """Normalise ``cds_digest_types``: lower-cased, de-duplicated, in a fixed
    order. An empty list means unset (BIND's default), not "publish none"."""
    if not value:
        return None
    wanted = {str(v).strip().lower() for v in value}
    bad = sorted(wanted - set(CDS_DIGEST_TYPES))
    if bad:
        raise ValueError(
            f"cds_digest_types must be a subset of {list(CDS_DIGEST_TYPES)}: "
            f"BIND 9.20 refuses {bad[0]!r}, and a policy it refuses stops the "
            "whole server group's config from applying"
        )
    return [t for t in CDS_DIGEST_TYPES if t in wanted]


def policy_problems(v: Any) -> list[str]:
    """Why BIND would refuse the policy's timings, or ``[]``.

    *v* is anything with the policy's attributes (the ORM row, or a namespace
    holding the merged result of an update). Two rules, both measured against
    ``named-checkconf`` 9.20.30: ``signatures-refresh`` must be under 90% of
    both signature validities, and a key that does expire must outlive the
    rollover the timings imply (a conservative sum: it may refuse a combination
    BIND would take, never the reverse). Either refusal rejects the WHOLE
    named.conf.
    """
    out: list[str] = []
    validity = getattr(v, "signatures_validity_days", None)
    validity_dnskey = getattr(v, "signatures_validity_dnskey_days", None)
    refresh = getattr(v, "signatures_refresh_days", None)
    if validity is not None or validity_dnskey is not None or refresh is not None:
        eff_refresh = refresh if refresh is not None else _BIND_DEFAULT_REFRESH_DAYS
        for name, val in (
            ("signatures_validity_days", validity),
            ("signatures_validity_dnskey_days", validity_dnskey),
        ):
            eff = val if val is not None else _BIND_DEFAULT_VALIDITY_DAYS
            if eff_refresh * 10 >= eff * 9:
                out.append(
                    f"signatures_refresh_days ({eff_refresh}, BIND's default 5 when unset) "
                    f"must be under 90% of {name} ({eff}, BIND's default 14 when unset)"
                )
    # BIND skips the "key outlives its rollover" check for a policy that sets
    # none of these timings, and counts every default once one is set, so the
    # defaults are part of the sum from then on.
    if all(getattr(v, f, None) is None for f in POLICY_KNOB_RANGES):
        return out
    day = 86400

    def eff(field: str, default: int, unit: int = 1) -> int:
        val = getattr(v, field, None)
        return default if val is None else val * unit

    ttl = (
        eff("dnskey_ttl_seconds", _BIND_DEFAULT_HOUR)
        + eff("publish_safety_hours", _BIND_DEFAULT_HOUR, 3600)
        + eff("retire_safety_hours", _BIND_DEFAULT_HOUR, 3600)
    )
    sig = (
        eff("signatures_validity_days", _BIND_DEFAULT_VALIDITY_DAYS * day, day)
        + eff("max_zone_ttl_seconds", _BIND_DEFAULT_MAX_ZONE_TTL)
        + ttl
    )
    if getattr(v, "key_mode", "split") == "csk":
        keys = [("csk", getattr(v, "csk_lifetime_days", 0), sig)]
    else:
        keys = [
            ("ksk", getattr(v, "ksk_lifetime_days", 0), ttl + _BIND_PARENT_DS_TTL),
            ("zsk", getattr(v, "zsk_lifetime_days", 0), sig),
        ]
    for key, lifetime, need in keys:
        if lifetime and need > lifetime * day:
            out.append(
                f"{key}_lifetime_days ({lifetime}) is shorter than the {need / day:.1f} days a "
                "rollover of it takes with the signature / TTL / safety timings in force "
                "(BIND's defaults count for the ones left unset): BIND 9.20 refuses a key "
                "that expires before a rollover of it can finish"
            )
    return out


def effective_policy_knobs(policy_name: str, p: Any, log: Any = None) -> dict[str, Any]:
    """The knobs a stored policy ships to the agents, only the ones in force.

    Unset knobs are absent (the agent renders nothing for them), so a policy
    that never used them ships exactly what it did before. ``key_mode`` and
    ``csk_lifetime_days`` ship only for a CSK policy. A row whose timings BIND
    would refuse (stored before the API checked, or restored from a backup)
    ships WITHOUT its timing knobs and with a warning, as an out-of-range
    lifetime is clamped (#3411): one bad row must not stop the group's config.
    """
    out: dict[str, Any] = {}
    if getattr(p, "key_mode", "split") == "csk":
        out["key_mode"] = "csk"
        out["csk_lifetime_days"] = effective_key_lifetime_days(
            policy_name, "csk", getattr(p, "csk_lifetime_days", 0), log
        )
    for field, (low, high) in POLICY_KNOB_RANGES.items():
        val = getattr(p, field, None)
        if val is not None:
            out[field] = min(max(int(val), low), high)
    if getattr(p, "cdnskey", None) is not None:
        out["cdnskey"] = bool(p.cdnskey)
    digests = getattr(p, "cds_digest_types", None)
    if digests:
        out["cds_digest_types"] = [t for t in CDS_DIGEST_TYPES if t in digests]
    problems = policy_problems(p)
    if problems:
        if log is not None:
            log.warning("dnssec_policy_timings_dropped", policy=policy_name, problems=problems)
        for field in POLICY_KNOB_RANGES:
            out.pop(field, None)
    return out
