"""BIND9 agent driver.

Renders ``named.conf`` and zone files under ``/var/lib/spatium-dns-agent/rendered``,
validates with ``named-checkconf``, atomically swaps, and reloads via ``rndc``.
Record ops are applied via ``nsupdate`` over loopback, authenticated with the
TSIG key carried in the config bundle.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import errno
import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import (
    Callable,
    Collection,
    Iterable,
    Iterator,
    Mapping,
    Sequence,
)
from collections.abc import Set as AbstractSet
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, NamedTuple

import structlog

try:
    import dns.flags
    import dns.message
    import dns.name
    import dns.query
    import dns.rdata
    import dns.rdataclass
    import dns.rdatatype
    import dns.tsig
    import dns.tsigkeyring
    import dns.update
    import dns.zone
except ImportError:  # pragma: no cover - runtime-optional
    dns = None  # type: ignore[assignment]

from .. import telemetry as _telemetry
from ..blocklist_entries import entry_count, iter_entries
from ..dnstap import DEFAULT_SOCKET_PATH as _DNSTAP_SOCKET_PATH
from ..blocklist_names import exception_name, max_rendered_length, render_name
from ..dns_form import dns_form_target
from ..ingest import read_seen_keys as _read_seen_keys
from ..oom_watch import cgroup_memory_limit_bytes as _cgroup_memory_limit_bytes
from ._forwarders import bind_zone_forwarder as _bind_zone_forwarder
from ._forwarders import bind_zone_forwarders as _bind_zone_forwarders
from ._forwarders import bind_zone_tls_statement as _bind_zone_tls_statement
from ._forwarders import safe_tls_hostname as _safe_tls_hostname
from ._forwarders import zone_tls_statement_name as _zone_tls_statement_name
from ._process import (
    find_running_daemon,
    is_zombie,
    spawn_guard,
    wait_for_daemon,
)
from ._caa import caa_presentation
from ._txt import quote_txt as _quote_txt
from .base import RRSET_OP_KINDS, SERIAL_UNREAD, DriverBase, HeldZone, holds_render

log = structlog.get_logger(__name__)

# #2935 — ``version`` / ``hostname`` in ``options`` below set what named
# says about itself over CHAOS-class queries. Version and
# stack details are for signed-in users only, and ``version.bind CH TXT`` is
# the first question a DNS fingerprinting scan asks. ``version "none"``
# keeps the query ANSWERED (with the string ``none``) rather than refused,
# so a liveness check that digs it still gets a reply. ``hostname none``
# stops ``hostname.bind`` naming the container (a container id on Compose,
# the node on the appliance's host network). ``server-id`` (``id.server`` +
# NSID) already defaults to none. A static part of the rendered config, not
# a bundle field: no option turns it back on, and the first render after an
# agent upgrade picks it up like any other template change. Mirrored by the
# control plane's ``named.conf.j2``. The heartbeat's ``daemon_version`` is
# unaffected — it reads ``named -v``, not the CHAOS answer.
NAMED_CONF_SKELETON = """\
{acl_statements}{tls_statements}options {{
    directory "/var/cache/bind";
    listen-on {{ any; }};
    listen-on-v6 {{ any; }};
{encrypted_listeners}    recursion {recursion};
{allow_recursion}    allow-query {{ {allow_query}; }};
{allow_query_cache}    {allow_transfer}
{blackhole}{update_forwarding}    dnssec-validation {dnssec};
    trust-anchor-telemetry {trust_anchor_telemetry};
    key-directory "/var/cache/bind/keys";
    check-integrity no;
    version "none";
    hostname none;
{max_cache_size}{query_log}{response_log}{forwarders}{notify_block}{response_policy}{rate_limit}{telemetry}
}};
statistics-channels {{
    inet 127.0.0.1 port 8053 allow {{ 127.0.0.1; }};
}};
{logging_block}{tsig_include}"""

# Query-log channel + category block. The channel is ALWAYS a file at the
# QueryLogShipper default (``/var/log/named/queries.log``) so the shipper
# can tail what the daemon writes — the entrypoint script chowns this
# directory to the unprivileged ``spatium`` user at boot. ``channel`` and
# ``file`` are not operator-settable (the control plane refuses them, #2265):
# syslog / stderr / another path would silently starve the DNS Queries tab.
# ``severity`` and ``print-*`` ARE honoured, within what the shipper can
# still read (see ``_query_log_channel_settings``).
_QUERY_LOG_FILE = "/var/log/named/queries.log"
_QUERY_LOG_DEBUG_RE = re.compile(r"^debug(?:\s+\d{1,3})?$")


def _query_log_channel_settings(opts: dict[str, Any]) -> tuple[str, str, str, str]:
    """``(severity, print-category, print-severity, print-time)`` tokens.

    named logs queries at ``info``, so a channel severity of ``notice`` or
    above would drop every line; a stored value like that (set before the
    control plane refused it) falls back to ``info`` here rather than
    emptying the DNS Queries tab. ``print-time`` is always ``yes`` — the
    shipper reads each line's timestamp. Absent keys (an older control
    plane) render the historical defaults.
    """
    severity = str(opts.get("query_log_severity") or "info").strip().lower()
    if severity != "dynamic" and not _QUERY_LOG_DEBUG_RE.match(severity):
        severity = "info"

    def yn(key: str) -> str:
        return "no" if opts.get(key) is False else "yes"

    return (
        severity,
        yn("query_log_print_category"),
        yn("query_log_print_severity"),
        "yes",
    )


def _query_log_head(opts: dict[str, Any], *, queries: bool = True) -> str:
    """The ``logging {`` opener, the channel, and (``queries``) its categories.

    ``queries=False`` defines the channel alone, for a group with query
    logging off that still ships zone-transfer lines (#4495): a ``queries``
    category in the config would switch query logging on when named starts.
    """
    severity, category, print_sev, print_time = _query_log_channel_settings(opts)
    head = f"""\
logging {{
    channel queries_channel {{
        file "{_QUERY_LOG_FILE}" versions 5 size 50m;
        severity {severity};
        print-category {category};
        print-severity {print_sev};
        print-time {print_time};
    }};
"""
    if queries:
        head += """\
    category queries { queries_channel; };
    category query-errors { queries_channel; };
"""
    return head


#: ``response-policy`` options, shared by the global and per-view forms.
#: ``servfail-until-ready yes`` (#4064): a policy zone of hundreds of
#: thousands of names loads in the background while named is already
#: answering, so a blocked name resolved for the first 5-11 s after every
#: start. Until the zones have loaded named SERVFAILs instead of leaking.
_RPZ_POLICY_OPTIONS = (
    "break-dnssec yes qname-wait-recurse no servfail-until-ready yes"
)

#: Per-zone ``response-policy`` options a list may set (#3575). The control
#: plane validates them; the agent re-checks every one, because the token goes
#: into ``named.conf`` and a bad one would stop named from loading.
_RPZ_EDE_VALUES = frozenset({"none", "forged", "blocked", "censored", "filtered", "prohibited"})
_RPZ_MAX_TTL = 2_147_483_647


def _rpz_zone_option_tokens(options: Any) -> str:
    """`` ede blocked log no ...`` for ``bl["rpz_options"]``, or ``""`` when
    nothing valid is set, so an unconfigured zone renders as it always did."""
    if not isinstance(options, dict):
        return ""
    out = ""
    ede = options.get("ede")
    if isinstance(ede, str) and ede in _RPZ_EDE_VALUES:
        out += f" ede {ede}"
    for key, word in (("log", "log"), ("recursive_only", "recursive-only")):
        val = options.get(key)
        if isinstance(val, bool):
            out += f" {word} {'yes' if val else 'no'}"
    ttl = options.get("max_policy_ttl")
    if isinstance(ttl, int) and not isinstance(ttl, bool) and 0 <= ttl <= _RPZ_MAX_TTL:
        out += f" max-policy-ttl {ttl}"
    return out


# RPZ policy hits (issue #699). named logs a rewrite to its OWN ``rpz``
# category, never to ``queries`` — so without these two lines a blocked
# lookup is invisible to the control plane and every per-client
# attribution the feature exists for reports nothing. The control-plane
# Jinja template has carried them since #699; this renderer, which is
# what every agent-managed BIND9 server actually runs, did not, so the
# ingest's RPZ branch had nothing to parse (issue #914).
#
# PASSTHRU — an exception firing, i.e. an explicit ALLOW — goes to a
# SEPARATE category, so it needs its own line or the passthru half of
# the attribution stays dark and the ``policy != PASSTHRU`` filters in
# services/dns_threat/rpz.py are dead code. Verified against BIND 9.20.
_RPZ_LOG_CATEGORIES = """\
    category rpz { queries_channel; };
    category rpz-passthru { queries_channel; };
"""

# Response logging (issue #914) — the RCODE and section counts, on a
# second line per query. Routed to the same channel for the same reason
# RPZ is: the shipper already tails this file, so no second thread, file
# or bind mount is needed, and the control plane tells the shapes apart
# at ingest.
_RESPONSE_LOG_CATEGORY = """\
    category responses { queries_channel; };
"""


# Zone-transfer lines (issue #4495). A transfer served is logged to
# ``xfer-out``; a refusal to ``security``, the category that also carries
# every denied QUERY, so on a resolver under attack this file is busier than
# the transfers alone would make it: the shipper drops those lines before its
# buffer and spool (``is_security_noise``). Both keep their default destinations: before this they
# went nowhere else, and an operator reading named's stderr must still find
# them there. Same channel as the queries again, so the shipper that already
# tails the file carries them and the outage spool (#1077) covers them.
_XFER_LOG_CATEGORIES = """\
    category xfer-out { queries_channel; default_syslog; default_debug; default_stderr; };
    category security { queries_channel; default_syslog; default_debug; default_stderr; };
"""


def _render_telemetry_options(bundle: dict[str, Any]) -> str:
    """dnstap and per-zone statistics for ``options`` (#5974); "" while both
    are off, so such a group renders byte for byte as before."""
    out = _telemetry.render_dnstap_options(
        (bundle.get("options") or {}).get("dnstap"),
        Path(os.environ.get("DNSTAP_SOCKET_PATH") or _DNSTAP_SOCKET_PATH),
    )
    # Counters only for the selected zones: the statistics channel then lists
    # those alone, however many thousands the server holds.
    if any(_telemetry.statistics_enabled(z) for z in bundle.get("zones") or []):
        out += "    zone-statistics none;\n"
    return "\n" + out.rstrip("\n") if out else ""


def _zone_statistics_clause(zone: dict[str, Any]) -> str:
    return "zone-statistics full; " if _telemetry.statistics_enabled(zone) else ""


def _render_logging_block(opts: dict[str, Any]) -> str:
    """The ``logging { ... }`` statement.

    Always rendered: the zone-transfer categories (#4495) are collected whether
    or not query logging is on, so a group with it off still defines the
    channel the shipper tails, with just those. A ``queries`` category stays
    out of such a config, because named reads its presence as a request to
    log queries at start.

    Response logging is nested inside the query-log gate rather than
    standing on its own: the responses ride the ``queries_channel`` this
    block defines, and the shipper tails the file that channel writes —
    so enabling responses without queries would define nothing to log to
    and ship nothing. The control plane refuses that combination with a
    422; this is the renderer-side half of the same rule.
    """
    if not bool(opts.get("query_log_enabled")):
        return _query_log_head(opts, queries=False) + _XFER_LOG_CATEGORIES + "};\n"
    block = _query_log_head(opts) + _RPZ_LOG_CATEGORIES
    if bool(opts.get("response_log_enabled")):
        block += _RESPONSE_LOG_CATEGORY
    return block + _XFER_LOG_CATEGORIES + "};\n"


def _render_query_log_option(opts: dict[str, Any]) -> str:
    """``querylog yes;`` inside ``options``, or nothing (issue #2249).

    Without the statement BIND decides query logging from the presence
    of a ``queries`` logging category, but only when named STARTS: the
    flag is a runtime switch that ``rndc reconfig`` never touches,
    statement or no statement (verified against BIND 9.20.29). Rendering
    it makes a fresh start agree with what the operator asked for
    without leaning on that defaulting, and gives
    ``Bind9Driver._sync_logging_runtime`` an explicit marker in the
    swapped-in config to read the desired state back from. Omitted when
    query logging is off, so a group with it off renders a byte-identical
    named.conf.
    """
    if bool(opts.get("query_log_enabled")):
        return "    querylog yes;\n"
    return ""


def _render_response_log_option(opts: dict[str, Any]) -> str:
    """``responselog yes;`` inside ``options``, or nothing.

    Two switches, not one: the ``responses`` category says WHERE the
    lines go, ``responselog`` says whether named emits them at all.
    Rendering only the category would leave the operator with a toggle
    that changes named.conf and produces no data.
    """
    if bool(opts.get("query_log_enabled")) and bool(opts.get("response_log_enabled")):
        return "    responselog yes;\n"
    return ""


def _render_allow_update(zone: dict[str, Any], group_key_name: str | None) -> str:
    """Build the ``allow-update { ... };`` clause for a primary zone (issue #641).

    The internal agent loopback grant (the group TSIG key) is ALWAYS
    included so control-plane record ops keep flowing over loopback. When
    the operator enabled dynamic updates, the per-zone ACL entries — source
    CIDRs and named TSIG keys — are appended. P1 renders the coarse
    address-match-list only: ``grant`` entries by ``ip_cidr`` / key name.
    ``deny`` + name-scoped + per-type entries belong to the P2
    ``update-policy`` path and are skipped here (the control plane blocks
    them from ever reaching a coarse render via the driver capability gate).

    Returns "" (no clause) only when there's no group key AND no operator
    grants — i.e. a zone with dynamic updates off and no loopback key.
    """
    items: list[str] = []
    seen_keys: set[str] = set()
    if group_key_name:
        items.append(f'key "{group_key_name}";')
        seen_keys.add(group_key_name)
    if zone.get("dynamic_update_enabled"):
        for e in zone.get("update_acl") or []:
            if e.get("action") != "grant":
                continue
            if e.get("name_scope") or e.get("name_pattern") or e.get("record_types"):
                continue
            kind = e.get("match_kind")
            if kind == "ip" and e.get("ip_cidr"):
                items.extend(
                    f"{c};"
                    for c in _safe_conf_entries([_without_zone_index(str(e["ip_cidr"]))])
                )
            elif kind == "tsig_key" and e.get("tsig_key_name"):
                name = e["tsig_key_name"]
                if name in seen_keys:
                    continue
                seen_keys.add(name)
                items.append(f'key "{name}";')
    if not items:
        return ""
    return f'allow-update {{ {" ".join(items)} }}; '


def _dedupe_key_names(keys: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep the first key per BIND-normalised name (case-folded, no trailing dot).

    Two ``key`` statements for one name are a redefinition: ``named-checkconf``
    rejects the file and the whole bundle is declined (#2295). The control plane
    refuses the clash and dedupes the bundle; this covers an older control plane.
    """
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for k in keys:
        norm = str(k.get("name", "")).strip().lower().rstrip(".")
        if norm in seen:
            log.warning("tsig_key_duplicate_skipped", key=k.get("name"))
            continue
        seen.add(norm)
        out.append(k)
    return out


#: A TSIG key secret as BIND reads it: one base64 string. Anything else in
#: the quoted ``secret "…";`` — a quote, a brace, a semicolon, whitespace — is
#: either a config BIND will not load or text outside the key statement.
_TSIG_SECRET_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
#: Key names: the operator grammar (``[a-z0-9.-]``), the group key
#: (``spatium-<label>``) and the per-view keys (``spatium_xfr_<view>``).
_TSIG_NAME_SAFE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_TSIG_ALGO_SAFE_RE = re.compile(r"^[A-Za-z0-9-]+$")


def _tsig_key_problem(k: dict[str, Any]) -> str | None:
    """Why ``k`` cannot be written as a ``key {}`` stanza, or None.

    The control plane validates secrets on write; a row stored before that
    still reaches the bundle, and the key file is interpolated verbatim, so
    the check is repeated here rather than trusted.
    """
    name = str(k.get("name") or "")
    if not _TSIG_NAME_SAFE_RE.match(name):
        return "name"
    if not _TSIG_ALGO_SAFE_RE.match(str(k.get("algorithm") or "hmac-sha256")):
        return "algorithm"
    secret = str(k.get("secret") or "")
    if len(secret) % 4 or not _TSIG_SECRET_RE.match(secret):
        return "secret"
    try:
        if not base64.b64decode(secret, validate=True):
            return "secret"
    except (binascii.Error, ValueError):
        return "secret"
    return None


def _renderable_tsig_keys(keys: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The keys that can be written to a key file; the rest skipped and logged.

    Filtered once, before any grant, include or ``allow-update`` names them,
    so a skipped key is never referenced by the config either.
    """
    out: list[dict[str, Any]] = []
    for k in keys:
        problem = _tsig_key_problem(k)
        if problem is not None:
            log.warning("tsig_key_unrenderable_skipped", key=k.get("name"), field=problem)
            continue
        out.append(k)
    return out


def _transfer_key_grants(tsig_keys: list[dict[str, Any]]) -> list[str]:
    """``key "name";`` items for every TSIG key in the bundle (issue #734).

    These are what make a zone transfer possible at all on an appliance.
    ``allow-transfer`` defaults to ``none``, and the control plane cannot be
    granted by address — behind an HA VIP the request can arrive from any
    control-plane node, and on the appliance the address isn't knowable at
    render time. So the grant is by key, which is also strictly narrower:
    an address ACL admits anyone who can spoof/occupy the address, a key
    admits only a holder of the secret.

    Every key is granted rather than just the first, so the control plane's
    choice of which one to sign with (``resolve_group_transfer_key``) can
    never disagree with what was granted.
    """
    out: list[str] = []
    seen: set[str] = set()
    for k in tsig_keys or []:
        name = (k.get("name") or "").strip()
        if not name or name in seen:
            continue
        seen.add(name)
        out.append(f'key "{name}";')
    return out


def _view_transfer_keys(views: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """``{view name: key}`` for every view the bundle gives a transfer key (#920).

    Under split-horizon BIND picks the view for a request BEFORE it looks at
    ``allow-transfer``, and it picks by ``match-clients`` — which the operator
    fills with the clients each view is for. The control plane's own zone
    transfers (the drift report, sync-with-servers) come from wherever the api
    runs, an address no operator lists and nobody can know at render time. So
    on a view that does not happen to admit that address the signed transfer
    selects no view at all, and BIND answers it BADKEY — "the key is unknown",
    for a key that is loaded and granted. On a broad view that does admit it,
    the transfer is answered from that view's copy, which is the wrong copy
    whenever the zone lives in another view.

    ``match-clients`` can select by TSIG key as well as by address, so each
    view carries a key of its own (derived by the control plane from the
    group's key, never typed by anyone) that selects exactly that view. A view
    without one — a bundle from a control plane that predates it — renders as
    before.
    """
    out: dict[str, dict[str, Any]] = {}
    for view in views or []:
        name = view.get("name") or ""
        key = view.get("transfer_key")
        if name and isinstance(key, dict) and key.get("name") and key.get("secret"):
            out[name] = key
    return out


def _render_match_clients(
    view: dict[str, Any],
    view_keys: dict[str, dict[str, Any]],
    health: tuple[str, list[str]] | None = None,
) -> str:
    """The body of one view's ``match-clients { … }`` (#920).

    Order is the whole point, because BIND takes the first element that
    matches. This view's own transfer key selects it. Every OTHER view's
    transfer key is refused, so an earlier view whose client list happens to
    match the control plane's address (an ``any`` catch-all, a 10/8) cannot
    capture a transfer meant for a later one. Then the operator's own list,
    exactly as before: a request carrying none of these keys — every client,
    every DDNS update, every transfer an operator runs — is decided by the
    operator's list alone, as it always was.
    """
    vname = view.get("name") or ""
    items: list[str] = []
    if health is not None:
        # #5596 — the view's own health key selects it; every other view's is
        # refused. First, so no operator list can capture a probe.
        items.append(f'key "{health[0]}"')
        items += [f'!key "{o}"' for o in health[1]]
    own = view_keys.get(vname)
    if own is not None:
        items.append(f'key "{own["name"]}"')
    items += [f'!key "{k["name"]}"' for name, k in view_keys.items() if name != vname]
    items += _safe_match_list(view.get("match_clients")) or ["any"]
    return "; ".join(items)


#: The ``notify`` statement's grammar (control-plane validator, #1316).
_NOTIFY_CHOICES = frozenset({"yes", "no", "explicit", "master-only", "primary-only"})
#: ``ixfr-from-differences`` values (#3576); anything else is not rendered.
_IXFR_FROM_DIFFERENCES_CHOICES = frozenset({"yes", "no", "primary", "secondary"})

#: Characters that would break out of a ``{ ... };`` statement in
#: named.conf. The control plane validates these lists on write (#1316),
#: but rows stored before the validators existed still reach the bundle,
#: and one bad entry must not poison the whole group's config.
_UNSAFE_CONF_CHARS = re.compile(r"[;{}\n\r]")


#: The one place a ``%`` belongs in an entry: the zone index of a link-local
#: server address, an interface name, followed by nothing but a port and a key.
#: Python's ``ipaddress`` takes ANY text after the ``%``, so parsing an entry
#: as an address says nothing about what follows it.
_ZONED_SERVER = re.compile(
    r"[Ff][Ee][89ABab][0-9A-Fa-f]:[0-9A-Fa-f:.]*%[A-Za-z0-9_.\-]{1,15}"
    r'(?:[ ]*@[ ]*[0-9]+|(?:[ ]+port[ ]+[0-9]+)?(?:[ ]+key[ ]+"?[A-Za-z0-9._\-]+"?)?)'
)


#: ``!``, an IPv6 address, its zone index and a prefix length.
_ZONED_MATCH_RE = re.compile(
    r"\s*(!?)\s*([0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*)%.*?(/[0-9]{1,3})?\s*", re.S
)


def _without_zone_index(text: str) -> str:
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


#: Bundle lists that name servers to talk to, not clients.
_SERVER_LISTS = frozenset({"also_notify", "forwarders", "masters"})


def _without_zone_indexes(bundle: dict[str, Any]) -> dict[str, Any]:
    """``bundle`` with no zone index on an address that matches clients.

    Returns ``bundle`` itself when it holds none.
    """

    def plain(holder: dict[str, Any]) -> dict[str, Any]:
        changed = {}
        for field, value in holder.items():
            if field in _SERVER_LISTS or not isinstance(value, list):
                continue
            new = [_without_zone_index(v) if isinstance(v, str) else v for v in value]
            if new != value:
                changed[field] = new
        return {**holder, **changed} if changed else holder

    def plain_acl(acl: dict[str, Any]) -> dict[str, Any]:
        entries = acl.get("entries") or []
        if not any("%" in str(e.get("value", "")) for e in entries):
            return acl
        return {
            **acl,
            "entries": [
                {**e, "value": _without_zone_index(str(e.get("value", "")))} for e in entries
            ],
        }

    changed: dict[str, Any] = {}
    options = bundle.get("options")
    if isinstance(options, dict) and (new_options := plain(options)) is not options:
        changed["options"] = new_options
    for key, fix in (("acls", plain_acl), ("views", plain), ("zones", plain)):
        old = bundle.get(key) or []
        new = [fix(item) for item in old]
        if any(a is not b for a, b in zip(new, old, strict=True)):
            changed[key] = new
    return {**bundle, **changed} if changed else bundle


def _zone_index_ok(token: str, *, server: bool) -> bool:
    """Whether ``token`` has no zone index, or a usable one on a server."""
    return "%" not in token or (server and _ZONED_SERVER.fullmatch(token) is not None)


def _safe_conf_entries(entries: Any, *, server: bool = False) -> list[str]:
    """Bundle list entries safe to render inside a named.conf list.

    ``server`` is for lists of name servers to talk to (``masters``,
    ``forwarders``, ``also-notify``), where a link-local address may carry a
    zone index; a list that matches clients takes none. An entry left out is
    logged.
    """
    out: list[str] = []
    for entry in entries or []:
        token = str(entry).strip()
        if not token:
            continue
        if _UNSAFE_CONF_CHARS.search(token) or not _zone_index_ok(token, server=server):
            log.warning("bind9_conf_entry_dropped", entry=token[:80])
            continue
        out.append(token)
    return out


def _safe_match_list(entries: Any) -> list[str]:
    """An address-match list with every unusable entry left out.

    Leaving one out must not widen access: a list that ends up empty, or that
    lost a negated entry, becomes ``none``. An empty or absent list stays
    empty, for the caller to read as unset.
    """
    raw = [str(e).strip() for e in entries or [] if str(e).strip()]
    kept = _safe_conf_entries(raw)
    if len(kept) < len(raw) and (
        not kept or any(e.startswith("!") and e not in kept for e in raw)
    ):
        return ["none"]
    return kept


def _deny_zone_losses(bundle: dict[str, Any]) -> dict[str, Any]:
    """``bundle`` with every list closed that a dropped zone index would widen.

    An ACL that loses an entry to its zone index matches less, so anything that
    negates it admits more: such an ACL ships empty, and such a list ``none``.
    ACLs citing a losing one lose too. Returns ``bundle`` itself when no ACL
    holds a zone index.
    """
    acls = bundle.get("acls") or []
    lost: set[str] = set()
    emptied: set[str] = set()
    for acl in acls:
        for e in acl.get("entries") or []:
            value = str(e.get("value", "")).strip()
            if "%" in value and not _safe_conf_entries([value]):
                lost.add(acl.get("name"))
                if e.get("negate") or value.startswith("!"):
                    emptied.add(acl.get("name"))
    if not lost:
        return bundle
    grew = True
    while grew:
        grew = False
        for acl in acls:
            name = acl.get("name")
            for e in acl.get("entries") or []:
                value = str(e.get("value", "")).strip()
                if value.lstrip("!").strip() not in lost:
                    continue
                if (e.get("negate") or value.startswith("!")) and name not in emptied:
                    emptied.add(name)
                    grew = True
                if name not in lost:
                    lost.add(name)
                    grew = True

    def close(holder: dict[str, Any]) -> dict[str, Any]:
        out = dict(holder)
        for field, value in holder.items():
            if field != "also_notify" and isinstance(value, list):
                if any(
                    isinstance(v, str)
                    and v.strip().startswith("!")
                    and v.strip()[1:].strip() in lost
                    for v in value
                ):
                    out[field] = ["none"]
        return out

    out = dict(bundle)
    out["acls"] = [{**a, "entries": []} if a.get("name") in emptied else a for a in acls]
    for key in ("options",):
        if isinstance(out.get(key), dict):
            out[key] = close(out[key])
    for key in ("views", "zones"):
        if out.get(key):
            out[key] = [close(item) for item in out[key]]
    return out


#: Allow-list for the ``allow-update-forwarding`` grant (#3570): an optionally
#: negated address, prefix, ACL name or ``key <name>``. Stricter than
#: ``_UNSAFE_CONF_CHARS`` because this list hands out update relay: quotes,
#: comment openers and other free text never reach named.conf.
_ACL_ENTRY_RE = re.compile(
    r"^!?\s*(?:key\s+[A-Za-z0-9._-]+|[A-Za-z0-9][A-Za-z0-9.:_/-]*|::[A-Za-z0-9.:/-]*)$"
)


def _update_forwarding_entries(entries: Any) -> list[str]:
    """Entries of an update-forwarding list that fit the allow-list."""
    return [e for e in _safe_conf_entries(entries) if _ACL_ENTRY_RE.match(e)]


def _screened_forwarders(zone: dict[str, Any]) -> dict[str, Any]:
    """A forward zone or view with its unusable ``forwarders`` left out."""
    return {**zone, "forwarders": _safe_conf_entries(zone.get("forwarders"), server=True)}


def _render_blackhole(opts: dict[str, Any]) -> str:
    """The options-level ``blackhole { … };`` statement (#2263).

    Accepted and validated as an address-match list since #1244, and never
    shipped or rendered, so an operator blackholing an abusive client range
    got a 200 and a server that kept answering it. BIND drops a matching
    request before any other ACL is consulted and sends nothing back.

    Empty (the default, and absent from the bundle) renders nothing, so a
    group that does not use it keeps a byte-identical ``named.conf``.
    """
    entries = _safe_conf_entries(opts.get("blackhole"))
    if not entries:
        return ""
    return f"    blackhole {{ {'; '.join(entries)}; }};\n"


def _render_update_forwarding(opts: dict[str, Any]) -> str:
    """The options-level ``allow-update-forwarding { … };`` statement (#3570).

    Lets a secondary forward client RFC 2136 updates to the primary: a grant,
    so it is absent unless the operator lists who may use it. Entries come from
    the control plane's address-match validator; ones that could break out of
    the statement are dropped by ``_safe_conf_entries``. Empty renders nothing
    and BIND keeps its own ``{ none; }``.
    """
    entries = _update_forwarding_entries(opts.get("allow_update_forwarding"))
    if not entries:
        return ""
    return f"    allow-update-forwarding {{ {'; '.join(entries)}; }};\n"


def _render_notify_block(opts: dict[str, Any]) -> str:
    """Server-level NOTIFY statements for the options block (#1523).

    ``notify_enabled`` / ``also_notify`` / ``allow_notify`` were settable,
    validated and stored but never shipped in the bundle, so BIND ran its
    defaults: a stealth primary (``notify no``) still sent NOTIFY, and
    also-notify targets were never notified. Entries are already in BIND
    grammar (``<ip> [port <n>] [key <name>]`` / address-match lists) from
    the #1316 validators; unsafe legacy entries are dropped, not rendered.
    ``notify-defer``, ``ixfr-from-differences`` and ``max-journal-size``
    (#3576) follow, each only when set, so an unset group is byte-identical.
    """
    lines: list[str] = []
    notify = str(opts.get("notify_enabled") or "").strip().lower()
    if notify in _NOTIFY_CHOICES:
        lines.append(f"    notify {notify};\n")
    also = _safe_conf_entries(opts.get("also_notify"), server=True)
    if also:
        lines.append(f"    also-notify {{ {'; '.join(also)}; }};\n")
    allow_notify = _safe_match_list(opts.get("allow_notify"))
    if allow_notify:
        lines.append(f"    allow-notify {{ {'; '.join(allow_notify)}; }};\n")
    # Transfer efficiency + NOTIFY batching (#3576), each only when set.
    if opts.get("notify_defer") is not None:
        lines.append(f"    notify-defer {int(opts['notify_defer'])};\n")
    ixfr = str(opts.get("ixfr_from_differences") or "").strip().lower()
    if ixfr in _IXFR_FROM_DIFFERENCES_CHOICES:
        lines.append(f"    ixfr-from-differences {ixfr};\n")
    if opts.get("max_journal_size") is not None:
        lines.append(f"    max-journal-size {int(opts['max_journal_size'])};\n")
    return "".join(lines)


def _zone_notify_clauses(zone: dict[str, Any]) -> str:
    """Zone-level ``allow-query`` / ``notify`` / ``also-notify`` clauses (#1523).

    Each field is emitted only when the zone carries its own value —
    ``None`` means "inherit the server options", and in BIND a zone-level
    clause shadows the options one, so rendering an inherited value would
    freeze it against later server-level edits.
    """
    clauses = ""
    if zone.get("allow_query") is not None:
        aq = _safe_match_list(zone.get("allow_query"))
        if aq:
            clauses += f"allow-query {{ {'; '.join(aq)}; }}; "
    notify = str(zone.get("notify_enabled") or "").strip().lower()
    if notify in _NOTIFY_CHOICES:
        clauses += f"notify {notify}; "
    if zone.get("also_notify") is not None:
        also = _safe_conf_entries(zone.get("also_notify"), server=True)
        if also:
            clauses += f"also-notify {{ {'; '.join(also)}; }}; "
    return clauses


#: ``check-names`` modes a zone may carry (#3582). BIND's own default for a
#: primary zone is ``fail``, which is also what the agent validates with.
_CHECK_NAMES_CHOICES = frozenset({"fail", "warn", "ignore"})
#: Largest ``max-records-per-type`` rendered (BIND takes a uint32; 0 = no limit).
_MAX_RECORDS_PER_TYPE_CEILING = 1_000_000


def _zone_check_names_mode(zone: dict[str, Any]) -> str | None:
    """The zone's own ``check-names`` mode, or None to leave BIND's default."""
    mode = str(zone.get("check_names") or "").strip().lower()
    return mode if mode in _CHECK_NAMES_CHOICES else None


def _zone_limit_clauses(zone: dict[str, Any]) -> str:
    """``check-names`` / ``max-records-per-type`` for a primary zone (#3582).

    Each is emitted only when the zone carries its own value, so a zone that
    sets neither renders exactly as before and keeps BIND's defaults (fail,
    100 records per type).
    """
    clauses = ""
    mode = _zone_check_names_mode(zone)
    if mode is not None:
        clauses += f"check-names {mode}; "
    limit = zone.get("max_records_per_type")
    if (
        isinstance(limit, int)
        and not isinstance(limit, bool)
        and 0 <= limit <= _MAX_RECORDS_PER_TYPE_CEILING
    ):
        clauses += f"max-records-per-type {limit}; "
    return clauses


#: A primary stanza's own ``_zone_limit_clauses``, which close it (#3582).
_LIMIT_CLAUSES = re.compile(
    r"(?:check-names (fail|warn|ignore); )?(?:max-records-per-type (\d+); )?(?=\};\s*$)"
)


def _stanza_limits(stanza: str | None) -> tuple[str | None, int | None]:
    """A stanza's own ``check-names`` mode and ``max-records-per-type``."""
    match = _LIMIT_CLAUSES.search(stanza or "")
    if match is None:
        return None, None
    return match.group(1), None if match.group(2) is None else int(match.group(2))


def _limits_tightened(old: str | None, new: str | None) -> bool:
    """Whether the stanza ``new`` can refuse a zone file that loaded under the
    stanza ``old``."""
    old_mode, old_limit = _stanza_limits(old)
    new_mode, new_limit = _stanza_limits(new)
    if old_mode in ("warn", "ignore") and new_mode in (None, "fail"):
        return True
    default = _BIND_DEFAULT_MAX_RECORDS_PER_TYPE
    was = default if old_limit is None else old_limit
    now = default if new_limit is None else new_limit
    return now != 0 and (was == 0 or now < was)


#: BIND 9.20's own ``max-records-per-type`` when the zone does not set one.
_BIND_DEFAULT_MAX_RECORDS_PER_TYPE = 100


def _rrset_over_limit(sizes: dict[str, int], zone_limit: Any) -> str | None:
    """Why a render cannot load under ``max-records-per-type``, else None.

    named refuses a zone with more records of one type at one name than the
    limit (the zone's own, else 100; 0 = none), and ``named-checkzone`` does
    not apply it (#3582), so the agent counts what it rendered.
    """
    if isinstance(zone_limit, int) and not isinstance(zone_limit, bool) and zone_limit >= 0:
        limit = zone_limit
    else:
        limit = _BIND_DEFAULT_MAX_RECORDS_PER_TYPE
    if limit == 0 or not sizes:
        return None
    key, size = max(sizes.items(), key=lambda kv: (kv[1], kv[0]))
    if size <= limit:
        return None
    owner, _, rtype = key.rpartition(" ")
    return (
        f"{owner} holds {size} {rtype} records, more than max-records-per-type "
        f"{limit}; named would refuse to load the zone"
    )


def _zone_update_forwarding_clause(zone: dict[str, Any]) -> str:
    """A secondary zone's own ``allow-update-forwarding`` clause (#3570).

    ``None`` inherits the options-level list; an empty list is entries-less
    and renders nothing too. Only secondary zones accept the statement.
    """
    raw = zone.get("allow_update_forwarding")
    if raw is None:
        return ""
    entries = _update_forwarding_entries(raw)
    if not entries:
        # Listed but nothing survived the allow-list: deny, never fall back to
        # the group's (possibly wider) grant. A genuinely empty list inherits,
        # like the zone's other address-match lists.
        return "allow-update-forwarding { none; }; " if raw else ""
    return f"allow-update-forwarding {{ {'; '.join(entries)}; }}; "


def _render_allow_transfer(
    acl: list[Any] | None,
    key_grants: list[str],
    tls_only: bool = False,
    clause: str = "allow-transfer",
) -> str:
    """Build an ``allow-transfer { ... };`` clause (issue #734).

    ``clause`` renames the statement: the catalog zone's ``allow-query`` is
    the same address-match list as its transfer grant (#3578).

    ``acl`` is the operator's own list in BIND's vocabulary (``["any"]``,
    ``["10.0.0.0/8", "192.0.2.1"]``, ``["none"]``, …) from
    ``DNSServerOptions.allow_transfer`` or a zone's override. Both were
    settable in the UI and persisted, but nothing ever rendered them — the
    operator got a 200 and silence.

    The key grants come first and are unioned in unconditionally, INCLUDING
    when the ACL says ``none``. That is deliberate: ``none`` is the default,
    so honouring it literally would lock the control plane out of every zone
    on a stock install and re-break drift the moment this shipped.

    After the key grants the operator's entries are rendered in their own
    order, ``none`` included. BIND compiles ``none`` as ``!any`` — an
    element that matches every request and DENIES it, ending the list — so
    ``["none", "10.0.0.0/8"]`` admits nobody but the key holders. Dropping
    ``none`` from such a list would turn it into "admit 10/8", the opposite
    of what it says, and disagree with the Technitium translation of the
    same list. The control plane refuses a ``none`` mixed with other
    entries on write; this keeps rows stored before that meaning what BIND
    reads them as. A list that is nothing but ``none`` renders as the key
    grants alone, which is the same answer.

    Entries that could break out of the statement (``;``, braces, newlines)
    are dropped, as for the other address-match lists.

    ``tls_only`` (#3568, XFR-over-TLS) renders ``allow-transfer transport tls
    { … };``: BIND then applies the list to transfers over TLS, served by the
    DoT listener, and no longer to the plain TCP ones. The caller passes it
    only while that listener is rendered. It applies to ``allow-transfer``
    only: BIND's ``allow-query`` takes no ``transport`` keyword.
    """
    transport = "transport tls " if tls_only and clause == "allow-transfer" else ""
    items = list(key_grants)
    tokens = _safe_match_list(acl)
    if any(t.lower() != "none" for t in tokens):
        items += [f"{t};" for t in tokens]
    if not items:
        return f"{clause} {transport}{{ none; }}; "
    return f'{clause} {transport}{{ {" ".join(items)} }}; '


_UPDATE_POLICY_NAMED_SCOPES = frozenset({"subdomain", "name", "wildcard"})
#: The ``self`` family (``self`` / ``selfsub`` / ``selfwild``) matches on the signing identity alone. BIND ignores
#: the rule's name field and refuses one that is not the identity itself
#: ("identity and name fields are not the same"), so ``.`` is rendered (#3582).
#: ``tcp-self`` / ``6to4-self`` (they trust a TCP source address) and ``external``
#: (needs a daemon) are deliberately not offered.
_UPDATE_POLICY_IDENTITY_SCOPES = frozenset({"self", "selfsub", "selfwild"})


def _zone_needs_update_policy(zone: dict[str, Any]) -> bool:
    """True when the ACL needs BIND's fine-grained ``update-policy`` clause
    (issue #641 P2) — any grant carries a name scope, a per-type restriction,
    or is a ``deny``. Otherwise the coarse ``allow-update`` clause is used.
    """
    if not zone.get("dynamic_update_enabled"):
        return False
    for e in zone.get("update_acl") or []:
        if (
            e.get("action") == "deny"
            or e.get("name_scope")
            or e.get("name_pattern")
            or e.get("record_types")
        ):
            return True
    return False


def _render_update_policy(
    zone: dict[str, Any], group_key_name: str | None, *, grant_soa: bool = False
) -> str:
    """Build the ``update-policy { ... };`` clause for a fine-grained zone.

    TSIG-identity only (IP entries can't be expressed and are rejected at the
    control plane, so they're skipped defensively here). The group loopback
    key is always granted the whole zone so the agent's own record ops keep
    flowing. Each operator entry renders as
    ``<grant|deny> <keyname> <ruletype> [<name>] [<types>];`` — the type list
    is omitted when unrestricted (BIND then allows the standard rrtype set).
    """
    lines: list[str] = []
    if group_key_name:
        # ``grant_soa`` (#2835): with no type list BIND grants every type
        # EXCEPT RRSIG, NS, SOA, NSEC and NSEC3, which refuses the SOA a
        # record op carries to set the serial (and an apex NS op outright).
        # ``ANY`` is granted only when the loopback key is the product's own
        # group key: in a group without one, ``tsig_keys[0]`` is an operator
        # key external clients hold, and it keeps exactly the grant it had.
        types = " ANY" if grant_soa else ""
        lines.append(f"grant {group_key_name} zonesub{types};")
    for e in zone.get("update_acl") or []:
        if e.get("match_kind") != "tsig_key" or not e.get("tsig_key_name"):
            continue
        action = "deny" if e.get("action") == "deny" else "grant"
        identity = e["tsig_key_name"]
        scope = e.get("name_scope") or "zonesub"
        types = " ".join(str(t) for t in (e.get("record_types") or []) if t)
        type_suffix = f" {types}" if types else ""
        if scope in _UPDATE_POLICY_NAMED_SCOPES:
            name = (e.get("name_pattern") or "").strip()
            if not name:
                continue  # required by validation; skip defensively
            lines.append(f"{action} {identity} {scope} {name}{type_suffix};")
        elif scope in _UPDATE_POLICY_IDENTITY_SCOPES:
            lines.append(f"{action} {identity} {scope} .{type_suffix};")
        else:  # zonesub (default) — whole zone, no name
            lines.append(f"{action} {identity} zonesub{type_suffix};")
    if not lines:
        return ""
    return f'update-policy {{ {" ".join(lines)} }}; '


def _redirect_rdata(target: str) -> str | None:
    """RPZ local-data for a ``redirect`` entry, chosen by target kind.

    A redirect target is "the IP or hostname to return instead", and the
    two need different record types: an IP has to be an A/AAAA, a name
    has to be a CNAME. Emitting ``CNAME 1.2.3.4.`` for an IP yields a
    CNAME pointing at a name that does not exist, so the redirect
    silently resolves to nothing — the failure mode is invisible until
    someone queries the domain.

    Returns None for a target that cannot be a domain name, so the
    caller can drop the entry. ``target`` is free-form on the API and a
    stored row may hold anything; whitespace would split the rdata into
    extra fields, an empty or over-long label is malformed, and any of
    them makes BIND refuse the whole zone rather than just that record. Same
    defend-at-the-render-boundary reasoning as ``strip_control_chars``
    on the domain side (#597). Note that odd-but-parseable targets — a
    pasted URL, ``host:8080`` — do load, so they are left alone here
    rather than second-guessed.

    Used by SafeSearch enforcement (#878), whose targets are hostnames,
    and by any operator redirect pointing at a sinkhole web server.
    """
    text = target.strip()
    if "%" in text:
        # A zone index: neither an address nor a name a zone file can hold.
        return None
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        # The rendered form, not the text: the A-label of a non-ASCII target.
        name = render_name(text.rstrip("."))
        if name is None:
            return None
        return f"CNAME {name}."
    return f"{'AAAA' if ip.version == 6 else 'A'} {ip}"


#: Answer a ``sinkhole`` list gives when it names no address of a family
#: (#2124). The unspecified address is what every DNS sinkhole answers with
#: (Pi-hole, AdGuard Home): a client connecting to it fails at once, rather
#: than waiting out a resolver timeout as ``rpz-drop`` makes it.
DEFAULT_SINKHOLE_V4 = "0.0.0.0"
DEFAULT_SINKHOLE_V6 = "::"


def sinkhole_rdatas(sinkhole_ip: Any) -> tuple[tuple[str, ...], bool]:
    """RPZ local data for a ``sinkhole`` entry: an A *and* an AAAA (#2124).

    Both families are answered, so an AAAA lookup fails fast too instead of
    falling through to NODATA and a retry over v4. The list's
    ``sinkhole_ip`` replaces the default of its own family; the other
    family keeps the unspecified address.

    Returns ``(rdatas, usable)``. ``usable`` is False when ``sinkhole_ip``
    was set but is not an IP address, in which case the defaults are used:
    the API validates the field now, but a legacy row is not, and an
    unparseable address in the rdata would make BIND refuse the WHOLE zone
    (#878) — answering with the unspecified address is the closer reading
    of "sinkhole this" than enforcing nothing.

    Mirrored by ``_sinkhole_rdatas`` in the control plane's BIND9 driver;
    the two implement one contract and must not diverge.
    """
    v4, v6 = DEFAULT_SINKHOLE_V4, DEFAULT_SINKHOLE_V6
    usable = True
    text = str(sinkhole_ip).strip() if sinkhole_ip is not None else ""
    if text:
        try:
            if "%" in text:
                raise ValueError("zone index")
            ip = ipaddress.ip_address(text)
        except ValueError:
            usable = False
        else:
            if ip.version == 6:
                v6 = str(ip)
            else:
                v4 = str(ip)
    return (f"A {v4}", f"AAAA {v6}"), usable


# ── Resolver cache ceiling (issue #1725) ────────────────────────────────────
# BIND's ``max-cache-size`` defaults to 90 % of PHYSICAL memory for every view
# with recursion, and named reads the host's RAM rather than the container's
# cgroup limit. The option sizes ONE cache, and each view has its own (the ARM:
# "the total amount of memory required for cache data is the sum of the cache
# database sizes for all views"), so a server-wide figure in ``options {}``
# is per view. A pod holding a large RPZ (~1.4 kB per entry per zone,
# measured) has nothing left for caches allowed to grow to nine tenths of the
# node each. So the caches get an explicit ceiling: a quarter of the cgroup
# memory limit in total, split across the recursive views.
# ``NAMED_MAX_CACHE_SIZE`` overrides it (a BIND size, e.g. ``512m``; per view,
# as BIND applies it; ``unlimited`` and ``0`` are ignored with a warning).
# The server group's own ``max_cache_size`` (#4185, in the bundle's options)
# wins over both: group setting > ``NAMED_MAX_CACHE_SIZE`` > the derived ceiling.
_CACHE_SHARE_OF_LIMIT = 0.25
_CACHE_MIN_MIB = 32


_BIND_SIZE_RE = r"(?:0*[1-9]\d*[kKmMgG]?|default)"


def _render_max_cache_size(
    environ: Any = None,
    limit_bytes: int | None = None,
    caches: int = 1,
    group_value: str | None = None,
) -> str:
    """``max-cache-size`` line for ``options {}``; "" when there is neither an
    override nor a container memory limit (named then keeps its own default,
    which is the right answer on a host that set no limit on purpose).

    ``caches`` is the number of views that keep a resolver cache (recursion
    on); the quarter of the limit is split between them, since the option in
    ``options {}`` is inherited by every view as its OWN cache's ceiling.

    ``group_value`` is the server group's setting (#4185), the first choice;
    an unusable one (the API refuses them, so only a hand-edited bundle) is
    ignored with a warning like the env override."""
    group_value = (group_value or "").strip()
    if group_value:
        if re.fullmatch(_BIND_SIZE_RE, group_value):
            return f"    max-cache-size {group_value};\n"
        log.warning(
            "bind9_max_cache_size_ignored",
            value=group_value,
            source="server_group",
            hint="use an explicit size such as 512m; BIND 9.21.21+ ignores unlimited and 0",
        )
    env = os.environ if environ is None else environ
    override = (env.get("NAMED_MAX_CACHE_SIZE") or "").strip()
    if override:
        # ``unlimited`` and ``0`` are refused: BIND 9.21.21+ no longer honours
        # them and falls back to its default, 90 % of PHYSICAL memory, the very
        # ceiling this override exists to defeat (#3565). An existing install
        # that still sets one must not fail to start, so it is ignored with a
        # warning and the cgroup-derived ceiling below applies.
        if re.fullmatch(_BIND_SIZE_RE, override):
            return f"    max-cache-size {override};\n"
        log.warning(
            "bind9_max_cache_size_ignored",
            value=override,
            hint="use an explicit size such as 512m; BIND 9.21.21+ ignores unlimited and 0",
        )
    if limit_bytes is None:
        limit_bytes = _cgroup_memory_limit_bytes()
    if limit_bytes is None:
        return ""
    budget_mib = limit_bytes / (1024 * 1024) * _CACHE_SHARE_OF_LIMIT
    mib = max(int(budget_mib / max(caches, 1)), _CACHE_MIN_MIB)
    return f"    max-cache-size {mib}m;\n"


def _resolver_cache_count(bundle: dict[str, Any]) -> int:
    """How many resolver caches named will keep for ``bundle``: one per
    rendered view with recursion on, or one when there are no views.

    A view with recursion off has its own cache too, but BIND keeps it to
    2 MB by default and nothing fills it, so it is not given a share. The
    options-level value does reach it as its ceiling; a ceiling it never
    approaches costs nothing."""
    views = [v for v in (bundle.get("views") or []) if v.get("name")]
    if not views:
        return 1
    if not (bundle.get("options") or {}).get("recursion_enabled", True):
        return 1
    return max(sum(1 for v in views if v.get("recursion", True)), 1)


def _render_rate_limit_block(opts: dict[str, Any]) -> str:
    """Build the named.conf RRL + amplification directives from bundle opts
    (issue #146). Returns "" (no-op) unless something is enabled/set, so the
    options{} block is byte-identical for groups that haven't opted in.

    Emitted inside ``options {}``: ``minimal-responses``, ``tcp-clients``,
    ``clients-per-query``, ``max-clients-per-query``, ``recursive-clients``
    (each only when set), ``stale-answer-enable`` with its TTLs and
    ``stale-refresh-time`` (#3567 / #3570, only when ``serve_stale_enabled``),
    ``max-recursion-queries`` / ``max-query-count`` (#3570, each only when set),
    and the ``rate-limit { … }`` stanza (only when ``rrl_enabled``)."""
    lines: list[str] = []
    if opts.get("minimal_responses"):
        lines.append("    minimal-responses yes;")
    for key, directive in (
        ("tcp_clients", "tcp-clients"),
        ("clients_per_query", "clients-per-query"),
        ("max_clients_per_query", "max-clients-per-query"),
        ("recursive_clients", "recursive-clients"),
    ):
        val = opts.get(key)
        if val is not None:
            lines.append(f"    {directive} {int(val)};")
    if opts.get("serve_stale_enabled"):
        # ``stale-cache-enable`` (BIND's default: no) is what keeps expired
        # records at all. Without it nothing stale is ever served and
        # ``max-stale-ttl`` has no effect (#6419).
        lines.append("    stale-cache-enable yes;")
        lines.append("    stale-answer-enable yes;")
        if opts.get("stale_answer_ttl") is not None:
            lines.append(f"    stale-answer-ttl {int(opts['stale_answer_ttl'])};")
        if opts.get("max_stale_ttl") is not None:
            lines.append(f"    max-stale-ttl {int(opts['max_stale_ttl'])};")
        if opts.get("stale_refresh_time") is not None:
            lines.append(f"    stale-refresh-time {int(opts['stale_refresh_time'])};")
    for key, directive in (
        ("max_recursion_queries", "max-recursion-queries"),
        ("max_query_count", "max-query-count"),
    ):
        if opts.get(key) is not None:
            lines.append(f"    {directive} {int(opts[key])};")
    if opts.get("rrl_enabled"):
        rrl = [
            "    rate-limit {",
            f"        responses-per-second {int(opts.get('rrl_responses_per_second', 15))};",
            f"        window {int(opts.get('rrl_window', 15))};",
            f"        slip {int(opts.get('rrl_slip', 2))};",
        ]
        if opts.get("rrl_qps_scale") is not None:
            rrl.append(f"        qps-scale {int(opts['rrl_qps_scale'])};")
        exempt = _safe_conf_entries(
            c for c in (opts.get("rrl_exempt_clients") or []) if isinstance(c, str)
        )
        if exempt:
            rrl.append("        exempt-clients { " + "; ".join(exempt) + "; };")
        if opts.get("rrl_log_only"):
            rrl.append("        log-only yes;")
        rrl.append("    };")
        lines.extend(rrl)
    return ("\n" + "\n".join(lines)) if lines else ""


# ── Encrypted transports (issue #50) ────────────────────────────────────────
# Stable on-disk paths for the listener cert. Written outside ``rendered.new``
# (like the TSIG key) so the atomic rendered-dir swap can't leave named.conf
# pointing at a path that's mid-rename.
TLS_DIR_NAME = "tls"
TLS_CERT_FILENAME = "listener.crt"
TLS_KEY_FILENAME = "listener.key"

# named.conf identifiers for the tls/http statements we generate. Prefixed so
# they can't collide with anything an operator ever gets to name.
_LOCAL_TLS_ID = "spatium-local-tls"
_LOCAL_HTTP_ID = "spatium-local-http"
_UPSTREAM_TLS_ID = "spatium-upstream-tls"

# CA bundle shipped by Alpine's ca-certificates package (installed in the
# bind9 agent image) — used to validate the UPSTREAM's certificate when
# forwarding over DoT with verification on.
_CA_BUNDLE_PATH = "/etc/ssl/certs/ca-certificates.crt"

# Protocol floor applied to both the listener and the upstream statement.
# Also keeps the ``tls`` block non-empty in the opportunistic-DoT case
# (verification off ⇒ no ca-file / remote-hostname), which BIND rejects.
_TLS_PROTOCOLS_LINE = "    protocols { TLSv1.2; TLSv1.3; };"


def _dot_listener_active(opts: dict[str, Any], has_cert: bool) -> bool:
    return bool(opts.get("dot_enabled")) and has_cert


def _doh_listener_active(opts: dict[str, Any], has_cert: bool) -> bool:
    return bool(opts.get("doh_enabled")) and has_cert


def _forward_over_tls(opts: dict[str, Any]) -> bool:
    return (opts.get("forward_transport") or "do53") == "tls"


def _render_acl_statements(acls: list[dict[str, Any]] | None) -> str:
    """``acl "name" { … };`` blocks for the group's named ACLs (issue #899).

    These come FIRST in named.conf, ahead of ``options``, because BIND
    resolves an ``acl`` statement where it is written: a reference to one
    declared later in the file is an error, not a forward declaration. The
    control plane already emits the list dependency-ordered (an ACL may
    reference another), so this renders it as given.

    Until #899 the bundle carried ``{id, name}`` with no entries and this
    function did not exist — an ACL an operator created on the ACLs tab was
    stored, listed, editable, and applied to nothing. Worse, naming one
    anywhere that reached named.conf left an undefined symbol, so
    ``named-checkconf`` failed and the whole bundle was declined.

    An ACL with no usable entries renders as ``{ none; }`` rather than
    being skipped. Skipping looks tidier and is wrong: the name may already
    be cited by a view or another ACL, and dropping the definition
    re-creates the undefined-symbol outage this whole change exists to
    remove. ``none`` is also the honest meaning of an empty address-match
    list — it matches nothing.
    """
    out = []
    for acl in acls or []:
        name = str(acl.get("name") or "").strip()
        if not name:
            continue
        items = ""
        widened = False
        for e in acl.get("entries") or []:
            value = str(e.get("value", "")).strip()
            if not value:
                continue
            if not _safe_conf_entries([value]):
                # Without a negated entry the list would admit more.
                widened = widened or bool(e.get("negate")) or value.startswith("!")
                continue
            # The control plane stores negation as a flag, but an operator
            # pasting "!10.0.0.0/8" into the entry value is equally valid.
            # Rendering both would emit "!!10.0.0.0/8", which BIND rejects.
            negated = bool(e.get("negate")) or value.startswith("!")
            items += f"{'!' if negated else ''}{value.lstrip('!').strip()}; "
        if widened:
            items = ""
        out.append(f'acl "{name}" {{ {items or "none; "}}};\n')
    return "".join(out)


def _render_tls_statements(
    opts: dict[str, Any], state_dir: Path, has_cert: bool
) -> str:
    """Top-level ``tls`` / ``http`` statements for the encrypted transports.

    Returns "" when nothing is enabled so an install that never opted in
    renders a byte-identical named.conf.

    ``has_cert`` is deliberately separate from the operator's enable flags:
    the cert lives in ``appliance_certificate`` with ``ON DELETE SET NULL``,
    so it can vanish while the flags stay on. Emitting a ``tls`` block whose
    ``cert-file`` doesn't exist makes named refuse to start — losing Do53
    too. Degrading to Do53-only is the safe failure direction.
    """
    blocks: list[str] = []

    if _dot_listener_active(opts, has_cert) or _doh_listener_active(opts, has_cert):
        cert_path = state_dir / TLS_DIR_NAME / TLS_CERT_FILENAME
        key_path = state_dir / TLS_DIR_NAME / TLS_KEY_FILENAME
        blocks.append(
            f"tls {_LOCAL_TLS_ID} {{\n"
            f'    cert-file "{cert_path}";\n'
            f'    key-file "{key_path}";\n'
            f"{_TLS_PROTOCOLS_LINE}\n"
            f"}};\n"
        )

    if _doh_listener_active(opts, has_cert):
        path = (opts.get("doh_path") or "/dns-query").strip()
        blocks.append(
            f'http {_LOCAL_HTTP_ID} {{\n    endpoints {{ "{path}"; }};\n}};\n'
        )

    if _forward_over_tls(opts):
        lines = [f"tls {_UPSTREAM_TLS_ID} {{"]
        # Strict validation needs BOTH a trust store to chain against and a
        # name to match. The control plane refuses verify-on without a
        # hostname, but re-check here — the agent must never silently
        # downgrade a config it can't render faithfully.
        hostname = (opts.get("forward_tls_hostname") or "").strip()
        if opts.get("forward_tls_verify", True) and hostname:
            lines.append(f'    ca-file "{_CA_BUNDLE_PATH}";')
            lines.append(f'    remote-hostname "{hostname}";')
        lines.append(_TLS_PROTOCOLS_LINE)
        lines.append("};\n")
        blocks.append("\n".join(lines))

    return ("\n".join(blocks) + "\n") if blocks else ""


def _view_forwarders(
    view: dict[str, Any], opts: dict[str, Any]
) -> tuple[str, str | None]:
    """``(text, tls_hostname)`` for a view's own default forwarders (#3523).

    ``text`` is the ``forwarders { … }; forward …;`` lines for inside the view
    block, ``""`` when the view sets none, so it inherits the group's from
    ``options {}`` exactly as before. ``tls_hostname`` is the upstream
    certificate name whose top-level ``tls`` statement the lines name.

    A view's transport is its own, like a forward zone's (#2121): it does not
    inherit the group's ``forward_transport``. The policy falls back to the
    group's, and is always written out for a view that forwards: a group set
    to ``forward only`` would otherwise leave a view that asked for ``first``
    forwarding ``only``, because the view block inherits ``options``.

    One BIND refuses to render faithfully (TLS without a usable name, an
    unknown transport) is logged and dropped, leaving the view on the
    group's forwarders, never silently on plain DNS.
    """
    if not view.get("forwarders"):
        return "", None
    tokens, hostname, refusal = _bind_zone_forwarders(_screened_forwarders(view))
    if refusal or not tokens:
        log.warning(
            "bind9_view_forwarders_skipped",
            view=view.get("name"),
            reason=refusal or "no usable forwarder",
        )
        return "", None
    policy = str(view.get("forward_policy") or opts.get("forward_policy") or "first").lower()
    policy = "only" if policy == "only" else "first"
    return (
        f"forwarders {{ {'; '.join(tokens)}; }};\nforward {policy};\n",
        hostname,
    )


_DENY_NAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)


def _view_deny_answers(view: dict[str, Any]) -> str:
    """``deny-answer-addresses`` line(s) for a view's rebinding protection (#4728).

    ``""`` unless the bundle carries a ``deny_answers`` block, so a view that
    does not opt in renders byte-identically. The control plane validates both
    lists, but they are spliced into ``named.conf``, so each element is checked
    again here: an address or CIDR that ``ipaddress`` parses (re-emitted in its
    canonical form, never the original text) and a plain domain name. An
    element that fails is logged and dropped; a view left with no usable
    address renders no filter rather than a half-formed statement.
    """
    block = view.get("deny_answers")
    if not isinstance(block, dict):
        return ""
    addrs: list[str] = []
    for raw in block.get("addresses") or []:
        try:
            text = str(raw).strip()
            if "%" in text:  # an IPv6 zone id parses, but named.conf refuses it
                raise ValueError(text)
            addrs.append(str(ipaddress.ip_network(text, strict=False)))
        except ValueError:
            log.warning("bind9_deny_answer_address_skipped", view=view.get("name"), value=str(raw))
    if not addrs:
        return ""
    names: list[str] = []
    for raw in block.get("except_from") or []:
        name = str(raw).strip().rstrip(".")
        if _DENY_NAME_RE.match(name):
            names.append(name.lower())
        else:
            log.warning("bind9_deny_answer_domain_skipped", view=view.get("name"), value=str(raw))
    out = f"deny-answer-addresses {{ {'; '.join(addrs)}; }}"
    if names:
        out += f" except-from {{ {'; '.join(chr(34) + n + chr(34) for n in names)}; }}"
    return out + ";\n"


def _render_zone_tls_statements(
    zones: list[dict[str, Any]] | None,
    views: list[dict[str, Any]] | None = None,
    opts: dict[str, Any] | None = None,
) -> str:
    """One ``tls`` statement per distinct upstream hostname that a TLS forward
    zone forwards to (#2121) or a secondary zone transfers from over TLS
    (#3568), sorted so the file is stable.

    Rendered with the other top-level tls statements, above ``options`` and
    so above every zone that names one: BIND resolves a tls name where it is
    written. A zone on plain DNS contributes nothing, so a group with no TLS
    forward zone renders exactly what it did before.
    """
    hostnames: set[str] = set()
    for zone in zones or []:
        if zone.get("type") in {"secondary", "slave", "stub"}:
            # Transfer-over-TLS primaries (#3568) name the same kind of
            # statement; one per hostname whichever zone asks for it.
            for opts in (zone.get("master_options") or {}).values():
                host = _safe_tls_hostname((opts or {}).get("tls_hostname"))
                if host:
                    hostnames.add(host)
            continue
        if zone.get("type") != "forward":
            continue
        _tokens, hostname, _refusal = _bind_zone_forwarders(_screened_forwarders(zone))
        if hostname:
            hostnames.add(hostname)
    # A view's own TLS forwarders (#3523) name the same kind of statement.
    for view in views or []:
        hostname = _view_forwarders(view, opts or {})[1]
        if hostname:
            hostnames.add(hostname)
    return "".join(_bind_zone_tls_statement(h) for h in sorted(hostnames))


def _render_encrypted_listeners(opts: dict[str, Any], has_cert: bool) -> str:
    """``listen-on`` clauses for DoT / DoH, rendered inside ``options {}``.

    Additive — the plain ``listen-on { any; }`` pair above these stays, so
    Do53 clients are unaffected by turning an encrypted transport on.
    """
    lines: list[str] = []
    if _dot_listener_active(opts, has_cert):
        port = int(opts.get("dot_port", 853))
        for directive in ("listen-on", "listen-on-v6"):
            lines.append(f"    {directive} port {port} tls {_LOCAL_TLS_ID} {{ any; }};")
    if _doh_listener_active(opts, has_cert):
        port = int(opts.get("doh_port", 443))
        for directive in ("listen-on", "listen-on-v6"):
            lines.append(
                f"    {directive} port {port} tls {_LOCAL_TLS_ID} "
                f"http {_LOCAL_HTTP_ID} {{ any; }};"
            )
    return ("\n".join(lines) + "\n") if lines else ""


def _format_forwarder(entry: str, opts: dict[str, Any]) -> str:
    """Render one of the GROUP's ``forwarders`` tokens, honouring its transport.

    The group's forwarders only: a forward zone's upstreams carry their own
    transport and render through ``_forwarders.bind_zone_forwarders`` (#2121).

    Accepts ``ip`` or ``ip@port`` (the control-plane wire shape, same as
    ``_format_master``). Previously the raw string was emitted verbatim,
    which rendered an unloadable ``1.1.1.1@853;`` for any entry that carried
    a port.

    Over DoT the port defaults to 853 (RFC 7858) rather than 53, so an
    operator who flips the transport without editing every forwarder gets a
    working config instead of a TLS handshake against a Do53 port.
    """
    ip, _, port = entry.strip().partition("@")
    ip = ip.strip()
    port = port.strip()
    over_tls = _forward_over_tls(opts)
    if not port.isdigit():
        port = "853" if over_tls else ""
    out = ip
    if port:
        out += f" port {port}"
    if over_tls:
        out += f" tls {_UPSTREAM_TLS_ID}"
    return out


# #6050 — a top-level ``dnssec-policy`` block as ``_render_dnssec_policies``
# writes it: the only text copied out of named.conf for the second look, so no
# key statement or include goes with it.
_POLICY_BLOCK = re.compile(r'^dnssec-policy "([^"\n]+)" \{\n.*?^\};\n', re.MULTILINE | re.DOTALL)
# For all of the policy checks together.
_POLICY_CHECK_TIMEOUT_S = 30.0
# Refused policies named in one report; the control plane keeps 2000 characters.
_POLICY_REPORT_MAX = 5


def _explain_silent_refusal(conf: str, scratch: Path, silent: str) -> str:
    """What to report when ``named-checkconf`` refused ``conf`` without a word.

    BIND 9.20 prints nothing when it refuses a ``dnssec-policy`` used by a zone
    inside a ``view``, but gives its reason when the policy stands alone. So
    each policy is checked in a file of its own, which also says which one it
    is. ``silent`` is the report of the run that said nothing.
    """
    deadline = time.monotonic() + _POLICY_CHECK_TIMEOUT_S
    refused: list[str] = []
    total = unchecked = 0
    for match in _POLICY_BLOCK.finditer(conf):
        total += 1
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            unchecked += 1
            continue
        try:
            with tempfile.TemporaryDirectory(dir=scratch) as tmp:
                path = Path(tmp) / "policy.conf"
                path.write_text(match.group(0))
                res = subprocess.run(
                    ["named-checkconf", str(path)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=remaining,
                )
        except (OSError, subprocess.TimeoutExpired):
            unchecked += 1
            continue
        if res.returncode < 0:
            unchecked += 1
        elif res.returncode > 0:
            said = (res.stdout or "").strip() or (res.stderr or "").strip()
            own_line = re.compile(rf"^{re.escape(str(path))}:\d+: ")
            reason = "; ".join(own_line.sub("", line) for line in said.splitlines())
            refused.append(
                f'DNSSEC policy "{match.group(1)}" is refused: '
                f"{reason or 'no reason given'}"
            )
    if refused:
        more = len(refused) - _POLICY_REPORT_MAX
        if more > 0:
            refused[_POLICY_REPORT_MAX:] = [f"and {more} more refused policies"]
        return "\n".join(refused)
    if unchecked:
        looked = f"{unchecked} of {total} DNSSEC policies could not be checked on their own"
    elif total:
        looked = f"each DNSSEC policy ({total}) is accepted on its own"
    else:
        looked = "the config defines no DNSSEC policy to check on its own"
    return (
        f"{silent}. named-checkconf gave no reason, and {looked}. Check what "
        "changed last in this server group: its views, the zones in them, its "
        "DNSSEC settings and its options"
    )


#: BIND 9.20's range for a ``dnssec-policy`` key lifetime in days (#3411),
#: verified against named-checkconf 9.20.30: a negative count is not a
#: duration, past 49710 days it no longer fits BIND's 32-bit seconds, and a KSK
#: under 2 days or a ZSK under 11 is shorter than a rollover takes. Any of them
#: rejects the whole named.conf. The control plane refuses such a value and
#: holds a stored one to this range; an older control plane may still ship one.
_LIFETIME_MAX_DAYS = 49710
_LIFETIME_MIN_DAYS = {"ksk": 2, "zsk": 11}


def _lifetime(days: int, *, key: str, policy: str | None = None) -> str:
    """BIND ``lifetime`` token: 0 is unlimited, else ``<days>d`` held to BIND's range."""
    stored = int(days or 0)
    held = stored
    if stored < 0:
        held = 0
    elif 0 < stored < _LIFETIME_MIN_DAYS[key]:
        held = _LIFETIME_MIN_DAYS[key]
    elif stored > _LIFETIME_MAX_DAYS:
        held = _LIFETIME_MAX_DAYS
    if held != stored:
        log.warning(
            "dnssec_policy_key_lifetime_clamped",
            policy=policy,
            key=key,
            stored=stored,
            rendered=held,
        )
    return "unlimited" if not held else f"{held}d"


def _format_master(
    entry: str,
    options: dict[str, Any] | None = None,
    key_names: dict[str, str] | None = None,
) -> str:
    """Render one secondary/stub master entry as a BIND9 ``primaries`` token.

    Accepts ``ip`` or ``ip@port`` (the control-plane wire shape, matching
    the forwarders convention) and emits ``<ip>`` or ``<ip> port <n>``.
    A non-numeric / malformed port suffix is dropped — better to AXFR
    from the default port 53 than to render an un-loadable stanza.

    ``options`` is the master's ``master_options`` entry (#3568): a
    ``tsig_key`` adds ``key "<name>"`` and a ``tls_hostname`` adds
    ``tls <statement>`` (port 853 unless the entry pins one; an explicit
    ``@53`` stays plain DNS). ``key_names`` maps a normalised key name to
    the name the bundle's key file defines: a key it does not hold is left
    off, because ``key`` naming an undefined key makes named refuse the
    whole file.
    """
    entry = entry.strip()
    ip, _, port = entry.partition("@")
    ip = ip.strip()
    port = port.strip()
    options = options or {}
    host = _safe_tls_hostname(options.get("tls_hostname"))
    if not host and not options.get("tsig_key"):
        return f"{ip} port {port}" if port.isdigit() else ip
    out = _bind_zone_forwarder(
        f"{ip}@{port}" if port.isdigit() else ip,
        _zone_tls_statement_name(host) if host else None,
    )
    # BIND's order is ``ip [port n] [key k] [tls t]``.
    out, _sep, tls_part = out.partition(" tls ")
    wanted = str(options.get("tsig_key") or "").strip()
    if wanted:
        name = (key_names or {}).get(wanted.rstrip(".").lower())
        if name and _KEY_NAME_SAFE.match(name):
            out += f' key "{name}"'
        else:
            log.warning("bind9_master_tsig_key_unknown_skipped", master=ip, key=wanted)
    return f"{out} tls {tls_part}" if tls_part else out


_KEY_NAME_SAFE = re.compile(r"^[A-Za-z0-9._-]+$")


def _parses_as_rdata(rtype: str, wire: str, origin: str | None = None) -> bool:
    """Whether dnspython can read ``wire`` as rdata of ``rtype``.

    Used to keep one unreadable sibling from failing a whole-RRset write. Any
    exception counts as "no" — ``from_text`` raises a different type per rdata
    class (SyntaxError, ValueError, dns.exception.*), and the only thing worth
    knowing here is whether the value is usable. ``origin`` is the zone a
    zone-file line is read in: relative names in the rdata are legal there.
    """
    try:
        dns.rdata.from_text(
            dns.rdataclass.IN,
            dns.rdatatype.from_text(rtype),
            wire,
            origin=dns.name.from_text(origin) if origin else None,
        )
    except Exception:  # noqa: BLE001 — see docstring: any failure means unusable
        return False
    return True


# Whitespace of any kind, or a C0 / DEL control character. An owner name
# carrying one cannot be written as the first token of a master-file line.
_OWNER_UNSAFE_RE = re.compile(r"[\s\x00-\x1f\x7f]")
# Any C0 / DEL control character, newline included. Spaces and quotes are
# legal in rdata (CAA, LOC, NAPTR, TXT), control characters never are.
_RDATA_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _zone_line_refusal(name: Any, value: Any) -> str | None:
    """Why ``name`` / ``value`` cannot be written as one zone-file line.

    Returns None when both are safe to interpolate. A blank or
    whitespace-bearing owner would render a line that starts with
    whitespace, which BIND reads as "same owner as the previous record";
    a control character in either field (a newline above all) would end
    the line early and let the rest be read as a record of its own.
    """
    if not isinstance(name, str) or not isinstance(value, str):
        return "its owner or value is not text"
    if _OWNER_UNSAFE_RE.search(name):
        return "its owner name is blank or contains whitespace or a control character"
    if _RDATA_CONTROL_RE.search(value):
        return "its value contains a newline or control character"
    return None


def _address_value_refusal(rtype: str, value: str) -> str | None:
    """An A / AAAA value with a zone index is not an address BIND reads, and
    it would refuse the whole zone over it."""
    if rtype in ("A", "AAAA") and "%" in value:
        return "its address carries a zone index (%...)"
    return None


def _wildcard_ns_refusal(name: str, rtype: str) -> str | None:
    """#6098 — BIND refuses a whole zone that holds an NS record at a wildcard
    owner (``*`` / ``*.x``). The control plane refuses it now; a row stored
    before it did is left out, so the rest of the zone loads."""
    if rtype == "NS" and str(name).split(".", 1)[0] == "*":
        return "BIND does not allow an NS record at a wildcard name (RFC 4592)"
    return None


def _wire_value(rtype: str, value: str, fields: dict[str, Any]) -> str:
    """Compose one RR's presentation form from a record-op payload.

    MX / SRV wire-format requires the priority (and weight+port) to appear
    inline before the target. The control plane stores those as separate
    columns and, historically, only forwarded ``value``. Prefer the explicit
    fields; fall back to the raw value if an already-composed wire string came
    through (legacy path + future-proofing).

    Shared by the op's own record and by every member of the RRset that op
    carries (#773), so a multi-value MX or SRV composes identically either way.
    """
    rtype_u = rtype.upper()
    value = dns_form_target(rtype_u, value)
    if rtype_u == "TXT":
        # TXT must reach the wire quoted (issue #1514): an unquoted
        # value is parsed by BIND as zone-file syntax, so a ``;``
        # truncates SPF/DMARC at a comment and spaces split the value
        # into separate character-strings resolvers concatenate wrong.
        return _quote_txt(value)
    if rtype_u == "CAA":
        # Quoted and escaped (#2943): a bare ``ca.org; account=1`` would lose
        # everything after the ``;`` as a zone-file comment.
        return caa_presentation(value)
    if rtype_u == "MX":
        pri = fields.get("priority")
        if pri is not None and not value.lstrip().split(" ", 1)[0].isdigit():
            return f"{pri} {value}"
    elif rtype_u == "SRV":
        pri = fields.get("priority")
        wt = fields.get("weight")
        prt = fields.get("port")
        if (
            pri is not None
            and wt is not None
            and prt is not None
            and len(value.split()) < 4
        ):
            return f"{pri} {wt} {prt} {value}"
    return value


# ── Zone apex (issue #1153) ──────────────────────────────────────────────────
#
# The one name server the agent ever invents for a zone, and the one address it
# ever invents for it. BIND loads a zone only if its apex has an NS, and only if
# every NS inside the zone has an A/AAAA in it — so when a zone names no name
# server of its own, the agent still has to write one. It is the last resort,
# never written beside a name server the zone does name, and logged whenever it
# is served. The control plane's drift / sync filter for this exact glue (#920,
# ``_AGENT_NS_GLUE``) mirrors these values: keep the two in step.
_PLACEHOLDER_NS_LABEL = "ns1"
_PLACEHOLDER_NS_ADDRESS = "127.0.0.1"
# Sidecar in the rendered tree naming the zones given the placeholder glue.
PLACEHOLDER_GLUE_FILE = "placeholder-glue.json"

#: #5596 — the zone the readiness probe asks. ``.invalid`` is reserved
#: (RFC 6761), so it can never be a real name. Rendered into every view (or the
#: flat config) so that an RD=1 query from loopback is answered only once named
#: serves, which with ``response-policy { ... } servfail-until-ready`` is after
#: every policy zone has loaded. Its file lives under ``health/``, outside
#: ``zones/``, so nothing that walks the zone tree (freeze / reload / serial
#: reads / ingest) ever sees it; it is not in the bundle, never transferred,
#: never notified, and is in no RPZ list.
HEALTH_ZONE = "health.spatium.invalid."
HEALTH_DIR_NAME = "health"
HEALTH_FILE_NAME = "health.db"
#: Per-view health keys (#5596). With split-horizon a query for the health
#: name from loopback is answered by whichever view matches 127.0.0.1, and
#: one the operator's match-clients exclude would REFUSE it for ever. So the
#: agent mints one TSIG key per view (``spatium-health-<n>``, files under
#: ``<state>/health-keys/``, stable across renders) that selects exactly that
#: view, and the probe asks every view, so a pod is Ready only once every
#: view's RPZ has loaded. ``HEALTH_INDEX_NAME`` (in the rendered tree, so it
#: swaps with the config it describes) lists the key files, one path a line.
HEALTH_KEYS_DIR_NAME = "health-keys"
HEALTH_INDEX_NAME = "health-keys.index"
_HEALTH_KEY_NAME = "spatium-health-{n}"
_HEALTH_KEY_SECRET = re.compile(r'secret\s+"([^"]+)"')
_HEALTH_ZONE_TEXT = (
    "$TTL 60\n"
    "@ IN SOA localhost. hostmaster.invalid. 1 3600 600 86400 60\n"
    "@ IN NS localhost.\n"
    '@ IN TXT "ok"\n'
)
_PLACEHOLDER_RNAME_LABEL = "admin"
# The placeholder of a zone whose own name holds a label that is not a host name,
# such as Active Directory's ``_msdcs.<forest root>`` (#3003). Every name inside
# that zone carries the label, and BIND's default check-names for a primary zone
# refuses an SOA MNAME, an NS target or an A owner that is not a host name, and an
# SOA RNAME whose domain part is not: ``ns1.<zone>``, its glue and ``admin.<zone>``
# made named refuse the zone, so it was never served. Such a zone's placeholder
# lives outside it: ``invalid.``, the name RFC 6761 reserves never to resolve, as
# the catalog zone's apex already uses it (``_write_catalog_zone_file``). A name
# server outside the zone needs no glue.
_PLACEHOLDER_OUTSIDE = "invalid."
_PLACEHOLDER_OUTSIDE_RNAME = "invalid."

# Characters a master-file name cannot carry unescaped. The same set as the
# control plane's ``contains_zonefile_unsafe`` (backend app/core/dns_names.py),
# which guards primary_ns / admin_email on write; checked again here because
# rows written before that guard existed still reach the bundle.
_ZONEFILE_UNSAFE_RE = re.compile(r'[\s;$()"@\\]|[\x00-\x1f\x7f]')


def _absolute_name(value: Any) -> str | None:
    """``value`` as an absolute domain name, or None if it cannot be one.

    ``primary_ns`` and ``admin_email`` are stored in SOA form with or without
    the trailing dot — the zone form's placeholders carry it, the importers
    strip it — and the rest of the product reads both spellings as absolute
    (the zone export appends the dot). The zone file has to as well: written
    bare, BIND reads ``ns1.example.com`` relative to the zone and serves
    ``ns1.example.com.<zone>``.
    """
    if not isinstance(value, str):
        return None
    name = value.strip()
    if (
        not name
        or name == "."
        or not name.isascii()
        or name.startswith(".")
        or ".." in name
        or _ZONEFILE_UNSAFE_RE.search(name)
    ):
        return None
    return name if name.endswith(".") else name + "."


_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def _is_host_name(absolute: str) -> bool:
    """Whether absolute ``absolute`` is a usable Primary NS: the control
    plane's ``primary_ns_error`` rule (backend ``app/core/dns_names.py``, kept
    in step by shared test vectors). RFC 1123 labels, at most 63 octets each
    and 253 in all, as BIND's default ``check-names`` requires: a row stored
    before #2075 with ``ns_1.…`` made named refuse the zone and the agent
    revert the whole bundle. And at least two labels: a single label such as
    ``ns1`` is read as absolute and would be served as a name at the root,
    not the ``ns1.<zone>`` the operator meant."""
    body = absolute[:-1] if absolute.endswith(".") else absolute
    if not body or len(body) > 253 or "." not in body:
        return False
    return all(_HOST_LABEL_RE.match(label) for label in body.split("."))


_MAILBOX_LOCAL_RE = re.compile(r"^[\x21-\x7e]+$")


def _is_mailbox_name(absolute: str) -> bool:
    """Whether absolute ``absolute`` is a usable SOA RNAME: the control
    plane's ``admin_email_error`` rule (backend ``app/core/dns_names.py``).
    BIND's check-names reads the RNAME as a mailbox — a local part of any
    printable ASCII, then host-name labels — and refuses the whole zone when
    it is not one; a row stored before #2916 with
    ``hostmaster.under_score.…`` kept the zone from ever being served. At
    least two labels, as for the Primary NS."""
    body = absolute[:-1] if absolute.endswith(".") else absolute
    if not body or len(body) > 253 or "." not in body:
        return False
    local, _, domain = body.partition(".")
    if len(local) > 63 or not _MAILBOX_LOCAL_RE.match(local):
        return False
    return all(_HOST_LABEL_RE.match(label) for label in domain.split("."))


def _zone_file_name(value: str, origin: str) -> str:
    """How BIND reads ``value`` written into the file of zone ``origin``:
    absolute when it ends in a dot, the apex for ``@`` or nothing, otherwise
    relative to the apex. Record owners and NS targets are written verbatim,
    so this is what they mean on the wire."""
    v = (value or "").strip()
    if v in ("", "@"):
        return origin
    return v if v.endswith(".") else f"{v}.{origin}"


def _inside(name: str, origin: str) -> bool:
    """Whether absolute ``name`` is the apex ``origin`` or below it."""
    n, o = name.lower(), origin.lower()
    return n == o or n.endswith("." + o)


def _labels_are_host_names(origin: str) -> bool:
    """Whether every label of absolute ``origin`` is a host-name label, so that
    a name the agent invents inside the zone is one check-names accepts (#3003).
    The zone API allows an underscore in a zone's name (``_msdcs``,
    ``_domainkey``); a host-name label does not. Not ``_is_host_name``: a
    one-label zone (``lan.``) qualifies, since ``ns1.lan.`` is a host name."""
    body = origin.removesuffix(".")
    return not body or all(_HOST_LABEL_RE.match(label) for label in body.split("."))


def _ns_target_has_address(target: str, origin: str, owners: dict[str, set[str]]) -> bool:
    """True when named accepts ``target``, a name inside ``origin``, as a name
    server at the apex (#6242). The control plane's copy, with the rules, is
    ``ns_target_has_address`` in ``app.services.dns.zone_apex``."""
    target, origin = target.lower(), origin.lower()
    labels = target.removesuffix("." + origin).split(".") if target != origin else []
    ancestors = [".".join([*labels[i:], origin]) for i in range(len(labels), 0, -1)]
    for name in ancestors:
        types = owners.get(name, set())
        if "NS" in types and name != origin:
            return True
        if "DNAME" in types:
            return False
    types = owners.get(target, set())
    if target != origin and "NS" in types:
        return True

    def _exists(name: str) -> bool:
        return name in owners or any(o.endswith("." + name) for o in owners)

    if not _exists(target):
        closest = next((n for n in reversed(ancestors) if _exists(n)), origin)
        types = owners.get(f"*.{closest}", set())
    return "CNAME" not in types and bool(types & {"A", "AAAA"})


class ZoneApex(NamedTuple):
    """What a zone file opens with — see ``_zone_apex``."""

    soa_mname: str
    soa_rname: str
    # NS targets written at the apex by the renderer. Empty when the zone has
    # NS records of its own: those are written with the rest of its records.
    ns: tuple[str, ...]
    # Write the placeholder glue ``ns1 IN A 127.0.0.1``.
    placeholder_glue: bool
    # ``(kind, detail)`` pairs, logged once per render by ``_log_apex_notes``.
    notes: tuple[tuple[str, str], ...]


def _zone_apex(zone: dict[str, Any]) -> ZoneApex:
    """The SOA and NS a zone's file opens with (issue #1153).

    The NS set, most specific first:

    1. The zone's own NS records at the apex. They are what the operator
       declared, and what the delegation wizard copies into the parent, so they
       are the whole NS set: nothing is written beside them.
    2. Otherwise ``primary_ns``, if it can resolve: a name outside the zone
       resolves wherever it lives; a name inside it needs an A/AAAA record in
       the zone, and none is invented.
    3. Otherwise the placeholder ``ns1.<zone>``, glued to 127.0.0.1 unless the
       zone holds an address for ``ns1`` itself. That glue sends every
       resolver that follows the zone's own NS set to loopback, so it is noted
       for a warning. A zone whose own name is not a host name (``_msdcs.…``)
       gets ``invalid.`` instead, outside it and with no glue, also noted: no
       name inside it is one BIND's check-names accepts (#3003).

    The SOA MNAME is ``primary_ns``, else the first declared NS, else the
    placeholder; the RNAME is ``admin_email``, else ``admin.<zone>``, or
    ``invalid.`` for a zone whose own name is not a host name. Before
    this, every zone got the placeholder SOA, NS and glue whatever it held:
    ``primary_ns`` and ``admin_email`` never reached the agent, and a zone's own
    NS records were served beside ``ns1.<zone>``.
    """
    raw = str(zone.get("name") or "")
    origin = raw if raw.endswith(".") else raw + "."
    notes: list[tuple[str, str]] = []

    addressed: set[str] = set()
    declared_ns: list[str] = []
    for rec in zone.get("records") or []:
        rtype = str(rec.get("type") or "").upper()
        owner = _zone_file_name(str(rec.get("name") or ""), origin)
        if rtype in ("A", "AAAA"):
            addressed.add(owner.lower())
        elif rtype == "NS" and owner.lower() == origin.lower():
            declared_ns.append(_zone_file_name(str(rec.get("value") or ""), origin))

    primary_ns = _absolute_name(zone.get("primary_ns"))
    if primary_ns is not None and not _is_host_name(primary_ns):
        primary_ns = None  # reported below as an unusable field, then healed
    admin = _absolute_name(zone.get("admin_email"))
    if admin is not None and not _is_mailbox_name(admin):
        admin = None  # reported below as an unusable field, then healed
    for field, parsed in (("primary_ns", primary_ns), ("admin_email", admin)):
        if parsed is None and str(zone.get(field) or "").strip():
            notes.append(("unusable_field", f"{field}={zone.get(field)!r}"))

    if _labels_are_host_names(origin):
        placeholder = f"{_PLACEHOLDER_NS_LABEL}.{origin}"
        rname_fallback = f"{_PLACEHOLDER_RNAME_LABEL}.{origin}"
    else:
        placeholder = _PLACEHOLDER_OUTSIDE
        rname_fallback = _PLACEHOLDER_OUTSIDE_RNAME
    apex_ns: tuple[str, ...]
    if declared_ns:
        apex_ns = ()
        ns_set = declared_ns
    elif primary_ns is not None and (
        not _inside(primary_ns, origin) or primary_ns.lower() in addressed
    ):
        apex_ns = (primary_ns,)
        ns_set = [primary_ns]
    else:
        if primary_ns is not None:
            notes.append(("unaddressed_primary_ns", primary_ns))
        apex_ns = (placeholder,)
        ns_set = [placeholder]
        if not _inside(placeholder, origin):
            notes.append(("placeholder_outside", placeholder))

    ns_lower = {n.lower() for n in ns_set}
    placeholder_glue = (
        _inside(placeholder, origin)
        and placeholder.lower() in ns_lower
        and placeholder.lower() not in addressed
    )
    if placeholder_glue:
        notes.append(("placeholder", placeholder))
    # An address of its own settles it. Only for the rest is every name of the
    # zone indexed: this runs on every render, and a zone can be very large.
    bare = [
        n
        for n in declared_ns
        if _inside(n, origin) and n.lower() != placeholder.lower() and n.lower() not in addressed
    ]
    if bare:
        owners: dict[str, set[str]] = {}
        for rec in zone.get("records") or []:
            owner = _zone_file_name(str(rec.get("name") or ""), origin).lower()
            owners.setdefault(owner, set()).add(str(rec.get("type") or "").upper())
        notes.extend(
            ("unaddressed_ns", n) for n in bare if not _ns_target_has_address(n, origin, owners)
        )

    mname = primary_ns or (declared_ns[0] if declared_ns else placeholder)
    rname = admin or rname_fallback
    return ZoneApex(mname, rname, apex_ns, placeholder_glue, tuple(notes))


# The SOA timers in wire order, each with the value every zone was served with
# before the control plane shipped them (#1171). A bundle from a control plane
# that sends none renders exactly the bytes it did before.
_SOA_TIMERS = (("refresh", 3600), ("retry", 600), ("expire", 86400), ("minimum", 300))
# RFC 2181 section 8's TTL ceiling, and the zone API's (int4) column's.
_SOA_TIMER_MAX = 2**31 - 1


def _soa_timers(zone: dict[str, Any]) -> tuple[str, tuple[tuple[str, str], ...]]:
    """``REFRESH RETRY EXPIRE MINIMUM`` for a zone's SOA, and a note for each
    value that could not be used (issue #1171).

    The zone's own timers are written. One the bundle does not carry (an older
    control plane) is served as every zone was before they shipped; one it
    carries that BIND would refuse — anything but a whole number of seconds
    from 0 to 2^31-1 — is served the same way and noted, rather than making
    named refuse the zone, and with it the group's whole config."""
    values: list[str] = []
    notes: list[tuple[str, str]] = []
    for key, before in _SOA_TIMERS:
        value = zone.get(key)
        if (
            isinstance(value, int)
            and not isinstance(value, bool)
            and 0 <= value <= _SOA_TIMER_MAX
        ):
            values.append(str(value))
            continue
        if value is not None:
            notes.append(("unusable_timer", f"{key}={value!r}"))
        values.append(str(before))
    return " ".join(values), tuple(notes)


_APEX_NOTE_LOG: dict[str, tuple[str, str]] = {
    "placeholder": (
        "bind9_zone_apex_ns_is_loopback",
        (
            "These zones name no name server of their own (no Primary NS, no "
            "NS record at the apex), so they are served with the placeholder "
            "NS ns1.<zone> and its glue ns1 A 127.0.0.1. A resolver that "
            "follows a zone's own NS set is sent to loopback. Set the zone's "
            "Primary NS (with an A/AAAA record for it if it is inside the "
            "zone), or add NS records at the apex."
        ),
    ),
    "placeholder_outside": (
        "bind9_zone_apex_ns_never_resolves",
        (
            "These zones name no name server of their own (no Primary NS, no "
            "NS record at the apex), and their own names hold a label that is "
            "not a host name (an underscore, as in _msdcs), so no name inside "
            "them is one BIND accepts as a name server (check-names). They are "
            "served with the SOA primary name and NS invalid., a name that "
            "never resolves (RFC 6761), so a resolver that follows a zone's own "
            "NS set finds no server. Set the zone's Primary NS to a host name "
            "outside the zone, or add NS records at the apex naming one."
        ),
    ),
    "unaddressed_primary_ns": (
        "bind9_zone_primary_ns_has_no_address",
        (
            "The zone's Primary NS is inside the zone, but the zone holds no "
            "A/AAAA record for it, and BIND will not load a zone whose NS has "
            "no address. The placeholder NS was served instead. Add the "
            "address record."
        ),
    ),
    "unaddressed_ns": (
        "bind9_zone_ns_record_has_no_address",
        (
            "An NS record at the zone apex names a host inside the zone that "
            "has no A/AAAA record in it. BIND will not load such a zone. Add "
            "the address record."
        ),
    ),
    "unusable_field": (
        "bind9_zone_soa_field_unusable",
        (
            "The zone's Primary NS or Admin Email is not a usable domain name "
            "and was ignored."
        ),
    ),
    "unusable_timer": (
        "bind9_zone_soa_timer_unusable",
        (
            "A zone's SOA refresh, retry, expire or minimum is not a whole "
            "number of seconds from 0 to 2147483647, and BIND would refuse the "
            "zone over it. It was served with the value every zone carried "
            "before the timers were rendered (3600/600/86400/300) instead. Fix "
            "the zone's timers."
        ),
    ),
}


def _log_apex_notes(notes: list[tuple[str, str, str]]) -> None:
    """One warning per kind per render, from ``(zone, kind, detail)`` triples.

    Aggregated rather than per zone: the placeholder is still every zone's
    apex on an install where nobody has set a Primary NS, and under views a
    group re-renders on every record change.
    """
    by_kind: dict[str, set[str]] = {}
    for zname, kind, detail in notes:
        placeholder = kind in ("placeholder", "placeholder_outside")
        entry = zname if placeholder else f"{zname} ({detail})"
        by_kind.setdefault(kind, set()).add(entry)
    for kind, entries in by_kind.items():
        event, text = _APEX_NOTE_LOG[kind]
        log.warning(event, count=len(entries), sample=sorted(entries)[:5], detail=text)


# DNSSEC algorithm name → IANA number (issue #49). Used when parsing
# ``rndc dnssec -status`` output, which prints the algorithm by name.
_DNSSEC_ALGO_NUM: dict[str, int] = {
    "RSASHA256": 8,
    "RSASHA512": 10,
    "ECDSAP256SHA256": 13,
    "ECDSAP384SHA384": 14,
    "ED25519": 15,
    "ED448": 16,
}


# Where BIND's dnssec-policy keeps its key files (rendered as key-directory).
DNSSEC_KEY_DIR = "/var/cache/bind/keys"

# ``K<zone>.+<alg>+<tag>.(key|private|state)`` as BIND names them. Anchored on
# the ``.+NNN+NNNNN.`` tail so the zone part is taken exactly: ``Kexample.com.``
# never matches ``sub.example.com`` files (#2309).
_KEYFILE_RE = re.compile(
    r"^K(?P<zone>.+?)\.?\+\d{3}\+\d{5}\.(?:key|private|state)(?:\.backup)?$"
)

# How long a zone's key files outlive its signing (#2309). Unsigning, deleting
# or moving a zone is not undone by re-signing it once its keys are gone: BIND
# generates a new KSK whose DS the parent does not have, so the zone goes bogus
# until the registrar is updated. The grace period turns a mistake, or a
# control plane briefly shipping the wrong zone set, into a no-op instead of a
# broken chain of trust. ``0`` deletes on the first successful apply.
DNSSEC_KEY_PRUNE_GRACE_SECONDS = float(
    os.environ.get("DNSSEC_KEY_PRUNE_GRACE_SECONDS", str(7 * 24 * 3600))
)

# Under ``state_dir``: when each zone with key files was first seen not signed.
DNSSEC_KEY_PRUNE_STATE = "dnssec-key-prune.json"

_PCT_ESCAPE_RE = re.compile(r"%([0-9A-Fa-f]{2})")


def _key_zone(filename: str) -> str | None:
    """Lower-cased, dot-less zone a BIND key file belongs to, or None.

    BIND writes the zone with ``dns_name_tofilenametext``: lower-cased, and
    any byte outside ``[a-z0-9._-]`` as ``%XX`` — an RFC 2317 zone
    ``0/26.2.0.192.in-addr.arpa`` gets ``K0%2F26.2.0.192.in-addr.arpa.+…``
    (checked against named 9.20). Undone here so the name compares equal to
    the bundle's.
    """
    m = _KEYFILE_RE.match(filename)
    if not m:
        return None
    zone = _PCT_ESCAPE_RE.sub(lambda e: chr(int(e.group(1), 16)), m.group("zone"))
    return zone.rstrip(".").lower()


def _zone_key_name(name: str | None) -> str:
    """A bundle zone name in the form ``_key_zone`` returns."""
    return (name or "").rstrip(".").lower()


def _parse_dnssec_status(text: str) -> list[dict[str, Any]]:
    """Parse ``rndc dnssec -status <zone>`` into per-key state dicts.

    The header line ``key: <tag> (<ALGO>), <KSK|ZSK|CSK>`` is stable across
    BIND versions; the per-key body varies, so we derive a coarse state
    ("active" once the key is signing, else "published") + keep the raw
    timing lines. Pure + version-tolerant so it's unit-testable.
    """
    keys: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r"key:\s+(\d+)\s+\(([^)]+)\),\s+(KSK|ZSK|CSK)", line)
        if m:
            if cur is not None:
                keys.append(cur)
            cur = {
                "key_tag": int(m.group(1)),
                "algorithm": _DNSSEC_ALGO_NUM.get(m.group(2).upper(), 0),
                "key_type": m.group(3).lower(),
                "state": "published",
                "ds_records": [],
                "timing": {},
            }
            continue
        if cur is None:
            continue
        low = line.lower()
        if ("key signing:" in low or "zone signing:" in low) and "yes" in low:
            cur["state"] = "active"
        mt = re.match(
            r"(published|active|retire|remove|key signing|zone signing):\s*(.+)", low
        )
        if mt:
            cur["timing"][mt.group(1).replace(" ", "_")] = mt.group(2).strip()
    if cur is not None:
        keys.append(cur)
    return keys


def _keyfile_is_ksk(path: str) -> bool:
    """True if a BIND ``K*.key`` file holds a KSK (DNSKEY flags SEP bit set)."""
    try:
        with open(path) as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith(";"):
                    continue
                m = re.search(r"\bDNSKEY\s+(\d+)\s", s)
                if m:
                    return bool(int(m.group(1)) & 1)  # SEP bit ⇒ KSK
    except OSError:
        return False
    return False


# BIND's own rule for which keys belong in the parent's DS set: the CDS it
# publishes covers exactly the keys whose kasp ``DSState`` is rumoured or
# omnipresent (``syncpublish`` in lib/dns/dnssec.c). A key still hidden has a
# DNSKEY that has not propagated yet; one unretentive or hidden after being
# in the chain is being withdrawn at the end of a rollover.
_DS_SUBMITTABLE_STATES = frozenset({"rumoured", "omnipresent"})


def _key_ds_state(key_path: str) -> str | None:
    """The ``DSState`` from the ``.state`` file beside a ``.key`` file.

    None when there is no state file or it carries no ``DSState`` line,
    i.e. a key BIND does not manage through dnssec-policy.
    """
    state_path = key_path[: -len(".key")] + ".state"
    try:
        with open(state_path) as f:
            for line in f:
                name, sep, value = line.partition(":")
                if sep and name.strip() == "DSState":
                    return value.strip().lower() or None
    except OSError:
        return None
    return None


def _ds_from_key_dir(zone: str, key_dir: str) -> list[str]:
    """SHA-256 DS records (``<zone>. IN DS tag alg 2 HEX``) for a zone's KSKs.

    Same output as ``dnssec-dsfromkey -2`` but computed with dnspython, so it
    needs no BIND tools in the image (#1854). Only keys BIND itself would
    put in its CDS are included: those whose ``DSState`` is rumoured or
    omnipresent. A KSK whose DNSKEY has not propagated yet (hidden) or that
    is being withdrawn after a rollover (unretentive / hidden) is left out,
    so the card never asks the operator to publish a DS the parent must not
    trust yet, or to keep one BIND has finished with. A key with no
    ``.state`` file (not managed by dnssec-policy) is included, as before.

    A signed zone that yields no DS is logged, never reported empty in
    silence: ``dnssec_ds_pending`` when BIND has not made a KSK's DS
    submittable yet, ``dnssec_ds_unavailable`` when there is no key at all.
    """
    import dns.dnssec
    import dns.name
    import dns.rdata
    import dns.rdataclass
    import dns.rdatatype

    out: list[str] = []
    if not os.path.isdir(key_dir):
        log.warning(
            "dnssec_ds_unavailable",
            zone=zone,
            reason="key_dir_missing",
            key_dir=key_dir,
        )
        return out
    origin = dns.name.from_text(zone)
    held: list[str] = []
    for fn in sorted(os.listdir(key_dir)):
        if not fn.endswith(".key") or _key_zone(fn) != _zone_key_name(zone):
            continue
        path = os.path.join(key_dir, fn)
        try:
            if not _keyfile_is_ksk(path):
                continue
            ds_state = _key_ds_state(path)
            if ds_state is not None and ds_state not in _DS_SUBMITTABLE_STATES:
                held.append(f"{fn}:{ds_state}")
                continue
            with open(path) as f:
                for line in f:
                    s = line.strip()
                    if not s or s.startswith(";") or " DNSKEY " not in s:
                        continue
                    rdata_text = s.split(" DNSKEY ", 1)[1]
                    key = dns.rdata.from_text(
                        dns.rdataclass.IN, dns.rdatatype.DNSKEY, rdata_text
                    )
                    ds = dns.dnssec.make_ds(origin, key, "SHA256")
                    out.append(f"{origin.to_text()} IN DS {ds.to_text().upper()}")
                    break
        except (
            Exception
        ) as e:  # noqa: BLE001 — one bad key file must not hide the others
            log.warning("dsfromkey_failed", zone=zone, file=fn, error=str(e))
    if not out:
        if held:
            log.info(
                "dnssec_ds_pending",
                zone=zone,
                reason="ds_not_yet_submittable",
                keys=held,
            )
        else:
            log.warning(
                "dnssec_ds_unavailable",
                zone=zone,
                reason="no_ksk_key_file",
                key_dir=key_dir,
            )
    return out


def _ds_key_tag(ds_record: str) -> int | None:
    """The key tag of a ``<owner> IN DS <tag> <alg> <type> <digest>`` line."""
    parts = ds_record.split()
    try:
        return int(parts[parts.index("DS") + 1])
    except (ValueError, IndexError):
        return None


def _render_dnssec_policies(policies: list[dict[str, Any]]) -> str:
    """Render top-level ``dnssec-policy "<name>" { ... };`` blocks (issue #49).

    BIND's built-in ``default`` policy is never shipped here (zones that use
    it reference it by name without a definition). Each entry is a dict from
    the ConfigBundle: name / algorithm / ksk_lifetime_days / zsk_lifetime_days
    / nsec3 + nsec3_iterations / nsec3_salt_length / nsec3_optout.
    """
    out = ""
    for p in policies:
        name = p.get("name")
        if not name or name == "default":
            continue
        algo = p.get("algorithm") or "ecdsap256sha256"
        ksk = _lifetime(p.get("ksk_lifetime_days", 0), key="ksk", policy=name)
        zsk = _lifetime(p.get("zsk_lifetime_days", 90), key="zsk", policy=name)
        block = (
            f'dnssec-policy "{name}" {{\n'
            "    keys {\n"
            f"        ksk lifetime {ksk} algorithm {algo};\n"
            f"        zsk lifetime {zsk} algorithm {algo};\n"
            "    };\n"
        )
        if p.get("nsec3"):
            optout = "yes" if p.get("nsec3_optout") else "no"
            # BIND 9.20 accepts only 0 (#3153); an older control plane may
            # still ship a stored value, and named-checkconf would reject the
            # whole config over it.
            iterations = int(p.get("nsec3_iterations", 0) or 0)
            if iterations != 0:
                log.warning(
                    "dnssec_policy_nsec3_iterations_clamped",
                    policy=name,
                    stored=iterations,
                )
                iterations = 0
            block += (
                f"    nsec3param iterations {iterations} "
                f"optout {optout} salt-length {int(p.get('nsec3_salt_length', 0))};\n"
            )
        block += "};\n"
        out += block
    return out


# #6011 — a signed zone moving from a KSK + ZSK policy to one combined key (CSK)
# goes through a policy that keeps its KSK beside the new CSK until the old ZSK
# is gone. Moved at once, BIND's pass that removes the ZSK can leave the zone
# with no signatures at all: ``zone_sign()`` (9.20) re-signs with the first key
# of each role, and when the old KSK sorts before the CSK it counts as "a KSK
# has signed", so the CSK is skipped, its ZSK half included. On the transition
# policy ``rndc sign`` has the CSK sign every name while the ZSK's signatures
# are still there (``dnssec_guard``), and the pass finds nothing to re-sign.
# Once the ZSK is gone the zone takes the CSK policy itself and the KSK retires
# as in any KSK rollover.
#
# The KSK has to stay for that: ``rndc sign`` (and unsign + sign) takes a
# RETIRING KSK's signature off the DNSKEY set, which the parent's DS still
# points at. A KSK the policy names is not retiring. Nor does ``csk`` + ``zsk``
# as the step between work: BIND then drops the ZSK's DNSKEY before the CSK has
# signed the names it covers.
_CSK_MOVE_PREFIX = "spatium-csk-move--"
_CSK_LINE = re.compile(r"^([ \t]*)csk lifetime \S+ algorithm (\S+);$", re.MULTILINE)
# BIND's built-in ``default`` policy: one CSK, every other setting at its default.
_BUILTIN_DEFAULT_POLICY = (
    'dnssec-policy "default" {\n'
    "    keys {\n"
    "        csk lifetime unlimited algorithm ecdsap256sha256;\n"
    "    };\n"
    "};\n"
)


def _key_state_files(key_dir: str) -> dict[str, list[str]]:
    """The ``.state`` file names in the key directory, by zone. One listing for
    all zones: the directory holds every zone's keys."""
    out: dict[str, list[str]] = {}
    try:
        names = os.listdir(key_dir)
    except OSError:
        return out
    for name in names:
        if name.endswith(".state") and (zone := _key_zone(name)) is not None:
            out.setdefault(zone, []).append(name)
    return out


def _key_states(names: Iterable[str], key_dir: str) -> list[dict[str, str]]:
    """Each of ``names``' ``.state`` files, as ``{field: value}``."""
    out: list[dict[str, str]] = []
    for name in names:
        try:
            text = Path(key_dir, name).read_text()
        except OSError:
            continue
        fields: dict[str, str] = {}
        for line in text.splitlines():
            key, sep, value = line.partition(":")
            if sep:
                fields[key.strip()] = value.strip().lower()
        out.append(fields)
    return out


def _csk_move_in_progress(names: Iterable[str], algorithm: str, key_dir: str) -> bool:
    """True while a zone, whose key state files are ``names``, still has a KSK
    it has not retired and a separate ZSK in its DNSKEY set, both of the CSK's
    ``algorithm``. Read from BIND's own key state, so it holds across restarts.
    (A different algorithm is an algorithm rollover, which the CSK signs in full
    anyway.)"""
    number = str(_DNSSEC_ALGO_NUM.get(algorithm.upper(), ""))
    keys = [k for k in _key_states(names, key_dir) if k.get("Algorithm") == number]
    kept_ksk = any(
        k.get("KSK") == "yes" and k.get("ZSK") == "no" and k.get("GoalState") == "omnipresent"
        for k in keys
    )
    zsk_published = any(
        k.get("KSK") == "no"
        and k.get("ZSK") == "yes"
        and k.get("DNSKEYState") in ("rumoured", "omnipresent", "unretentive")
        for k in keys
    )
    return kept_ksk and zsk_published


def _csk_move_policy(block: str) -> tuple[str, str] | None:
    """``(block, algorithm)`` of the transition policy for a CSK policy block,
    or None when the policy is not a single CSK."""
    m = _CSK_LINE.search(block)
    name = re.match(r'dnssec-policy "([^"]+)"', block)
    if m is None or name is None:
        return None
    indent, algorithm = m.group(1), m.group(2)
    ksk = f"{indent}ksk lifetime unlimited algorithm {algorithm};\n"
    moved = block[: m.start()] + ksk + block[m.start() :]
    # At the name's own position: a policy may be called "sec" or "policy",
    # which the keyword in front of it contains.
    at = name.start(1)
    return moved[:at] + _CSK_MOVE_PREFIX + moved[at:], algorithm


# How long ``swap_and_reload`` waits for named to report that it loaded the
# zones it was just told to load (#1224, #1239). ``rndc reload <zone>`` only
# QUEUES the load and exits 0 even for a file named cannot parse, so the
# verdict has to be read back afterwards. Generous, because a large zone
# (an RPZ feed runs to a million records) takes real time to load and a
# timeout here reverts a config that was fine.
_ZONE_LOAD_TIMEOUT_S = 60.0
_ZONE_LOAD_POLL_S = 0.5
# How long a freshly started named has to answer ``rndc status``. A daemon
# that exits in this window refused its config; one still alive but silent
# at the end is logged and trusted, since the failure worth catching is the
# exit and a slow first zone load is not one.
_NAMED_START_TIMEOUT_S = 30.0
# After SIGHUP (the no-rndc fallback) there is no channel to ask named
# whether it took the config; this is how long it gets to fall over.
_SIGHUP_SETTLE_S = 1.0
# Per-call bound on the rndc queries those loops make (see ``_rndc_run``).
_RNDC_QUERY_TIMEOUT_S = 10.0
# How long ``swap_and_reload`` waits, before the new render goes in, for named to
# write a zone it has just frozen back to the zone's file (#1407). ``rndc freeze``
# answers once the write is queued, not done. A small zone takes milliseconds; the
# bound is a load's, since a large zone writes as slowly as it loads.
_ZONE_DUMP_TIMEOUT_S = 60.0
_ZONE_DUMP_POLL_S = 0.1
# Bound on the loopback SOA read a record op makes before and after its update
# (#2835). Loopback answers in well under a millisecond; this only stops a
# wedged named holding the op path for rndc's minute.
_SOA_READ_TIMEOUT_S = 5.0
# How long a record op on an inline-signed zone waits for BIND's signer to
# move the signed serial before reporting it unread (#2835, D4).
_SIGNED_SETTLE_TIMEOUT_S = 5.0
_SIGNED_SETTLE_POLL_S = 0.05

# Bulk applies (#2180). Every per-zone step of an apply is a process: one
# ``named-checkzone`` (~63 ms, nearly all of it BIND's library start-up, not the
# zone) and five ``rndc`` calls (~10 ms each, nearly all of it process start).
# Run one zone at a time, a change touching 20,000 zones took ~50 minutes to be
# served. Rendering is ~0.2 ms a zone and was never the cost.
#
# The rndc calls for different zones are independent, so they run on a bounded
# pool; each zone's own calls stay in order. Never wider than the CPUs this
# process may actually use (the cgroup quota, not the host's count, the #980
# lesson), so a small node does what it did before: one at a time.
_APPLY_WORKERS_MAX = 8
# ``named-checkconf -z`` loads every zone in a config in ONE process, so it
# screens a batch of zones for the price of one start-up (500 zones: 0.2 s, where
# named-checkzone took 31 s). It only ever CLEARS zones: a batch that fails, or
# cannot be read as a clean pass, sends each of its zones back through
# ``named-checkzone``, which stays the authority on what is refused and why.
# Below the minimum the per-zone check is as quick; a file over the size bound
# (an RPZ feed runs to a million records) is checked on its own and serially, as
# before, so a batch or the pool never holds several of those in memory at once.
_CHECK_BATCH_MIN_ZONES = 8
_CHECK_BATCH_ZONES = 500
_CHECK_BATCH_MAX_FILE_BYTES = 4 * 1024 * 1024
# And a batch is cut at this many bytes of zone file, so one run stays far inside
# ``_CHECK_TIMEOUT_S`` (named-checkconf loads ~6-7 MiB/s of zone file on one
# core; 500 files near the size bound would be ~300 s, and a timed-out batch is
# all wasted time before the per-zone fallback). Memory does not grow with the
# batch: -z loads and frees one zone at a time.
_CHECK_BATCH_MAX_BYTES = 256 * 1024 * 1024
_CHECK_TIMEOUT_S = 300
_LOADED_LINE = re.compile(r"^zone \S+: loaded serial \d+", re.MULTILINE)


def _cgroup_cpu_quota(root: Path = Path("/sys/fs/cgroup")) -> float | None:
    """CPUs this container may use per its cgroup quota, or None if unbounded.

    cgroup v2 (``cpu.max``: ``<quota|max> <period>``) first, then v1
    (``cpu.cfs_quota_us``, -1 when unbounded). Anything unreadable or
    malformed reads as unbounded; ``_apply_workers`` still caps the pool at
    ``_APPLY_WORKERS_MAX``, so a wrong read can never size it past that, and
    ``_named_worker_threads`` never asks for more than the CPUs named sees.
    """
    try:
        quota, period = (root / "cpu.max").read_text().split()[:2]
        if quota != "max" and int(period) > 0:
            return int(quota) / int(period)
        return None
    except (OSError, ValueError):
        # No cgroup v2 cpu.max (or an unreadable one): try the v1 files.
        pass
    try:
        quota_us = int((root / "cpu" / "cpu.cfs_quota_us").read_text())
        period_us = int((root / "cpu" / "cpu.cfs_period_us").read_text())
        if quota_us > 0 and period_us > 0:
            return quota_us / period_us
    except (OSError, ValueError):
        # No readable v1 quota either: report no limit (the CPU count rules).
        pass
    return None


def _affinity_cpus() -> int:
    """CPUs this process may be scheduled on (sees cpusets, not a CFS quota)."""
    try:
        return len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        return os.cpu_count() or 1


def _named_worker_threads() -> int | None:
    """The ``named -n`` value for this container, or None to leave it to named.

    Without ``-n``, named starts one worker thread per CPU it detects, which
    sees a cpuset but not a CFS quota, and a Kubernetes / Docker CPU limit is
    a quota (#5975). With no quota, nothing is passed.
    """
    quota = _cgroup_cpu_quota()
    if quota is None:
        return None
    return max(1, min(_affinity_cpus(), math.ceil(quota)))


def _apply_workers() -> int:
    """How many per-zone steps of an apply may run at once (#2180)."""
    cpus = _affinity_cpus()
    quota = _cgroup_cpu_quota()
    if quota is not None:
        cpus = min(cpus, max(1, math.ceil(quota)))
    return max(1, min(cpus, _APPLY_WORKERS_MAX))


def _parallel_map[T, R](fn: Callable[[T], R], items: Iterable[T]) -> list[R]:
    """``[fn(i) for i in items]``, on the bounded apply pool, in input order.

    An exception from any call is raised here, as the serial loop would, but
    only once EVERY call has run. ``Executor.map`` cancels the calls still
    queued when one raises; for a thaw pass that strands the zones whose
    thaw never ran frozen, refusing every RFC 2136 update until named
    restarts, so nothing here is cancelled.
    """
    seq = list(items)
    workers = min(_apply_workers(), len(seq))
    if workers <= 1:
        return [fn(i) for i in seq]
    with ThreadPoolExecutor(
        max_workers=workers, thread_name_prefix="bind9-apply"
    ) as ex:
        futures = [ex.submit(fn, i) for i in seq]
    # The ``with`` waited for every call (shutdown without cancel_futures).
    return [f.result() for f in futures]


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _conf_safe(text: str) -> bool:
    """Whether ``text`` can sit inside a quoted named.conf string as-is."""
    return not any(c in text for c in '"\\;{}\n\r')


def _zone_views_under(root: Path) -> list[tuple[str, str | None]]:
    """``(zone_name, view_name)`` for every ``*.db`` under ``root/zones``.

    The layout ``render()`` writes: ``zones/<view>/<zone>.db`` under
    split-horizon, ``zones/<zone>.db`` without views. Every primary, RPZ and
    catalog zone file lands there. A secondary or stub zone's file lands
    there too, but only in the LIVE tree and only once named has transferred
    it: the render never writes one, so a staged tree holds none, while an
    enumeration of the live tree can include them. That is harmless to the
    callers (their serial is whatever named just wrote), but do not assume
    every entry here is a zone we rendered.
    """
    zones = root / "zones"
    out: list[tuple[str, str | None]] = []
    try:
        entries = sorted(zones.iterdir())
    except OSError:
        return out
    for entry in entries:
        if entry.is_dir():
            for zf in sorted(entry.glob("*.db")):
                out.append((_zone_from_fname(zf.name[: -len(".db")]), entry.name))
        elif entry.name.endswith(".db"):
            out.append((_zone_from_fname(entry.name[: -len(".db")]), None))
    return out


_ZONE_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./*-]*\.?$")


def _zone_name_renderable(zname: str) -> bool:
    """True when *zname* is safe to write into ``named.conf`` and a file path.

    Mirrors the control plane's zone-name floor: no quote, whitespace, ``;``,
    brace, backslash or control character, no ``..`` segment; ``/`` is kept
    for RFC 2317 classless reverse zones. The root zone ``.`` is allowed.
    """
    if zname == ".":
        return True
    return bool(
        _ZONE_NAME_RE.match(zname)
        and ".." not in zname
        and "/." not in zname
        and "./" not in zname
    )


def _zone_fname(zname: str) -> str:
    """A zone's file stem: ``/`` of an RFC 2317 classless reverse zone as
    ``%2F`` (#4165), the encoding BIND itself uses in key file names. ``%`` is
    not a legal zone-name character (``_ZONE_NAME_RE``), so it is unambiguous.
    Left as ``/`` the file nests (``zones/<view>/64/26.2.0.192...db``), and
    ``_zone_views_under`` never lists a nested file: the zone was loaded once
    and never reloaded."""
    return zname.replace("/", "%2F")


def _zone_from_fname(stem: str) -> str:
    return stem.replace("%2F", "/")


def _zone_rel(zname: str, view: str | None) -> str:
    fname = _zone_fname(zname)
    return f"zones/{view}/{fname}.db" if view else f"zones/{fname}.db"


def _migrate_nested_zone_files(live: Path, zone_names: list[str]) -> None:
    """Move a classless zone's file (and its sidecars, journal included) from
    the nested layout older renders wrote into the flat one (#4165), so an
    upgrade keeps the zone's dynamic data instead of treating it as new.

    Driven by the bundle's own zone names rather than by guessing from the
    tree, because ``zones/64/26.2.0.192.in-addr.arpa.db`` is ambiguous on its
    own: a classless prefix directory, or a view named ``64``.
    """
    zones = live / "zones"
    try:
        dirs = [zones] + [d for d in zones.iterdir() if d.is_dir()]
    except OSError:
        return
    for zname in zone_names:
        stem = zname.rstrip(".")
        if "/" not in stem:
            continue
        head, tail = stem.rsplit("/", 1)
        for base in dirs:
            old_dir = base / head
            if not old_dir.is_dir():
                continue
            for f in sorted(old_dir.iterdir()):
                if not f.is_file() or not (
                    f.name == tail + ".db" or f.name.startswith(tail + ".db.")
                ):
                    continue
                new = base / (_zone_fname(stem) + f.name[len(tail) :])
                try:
                    if not new.exists():
                        f.rename(new)
                except OSError as exc:
                    log.warning("bind9_nested_zone_file_move_failed", path=str(f), error=str(exc))
            try:
                old_dir.rmdir()
            except OSError:
                pass  # not empty: a view of that name, or a sibling zone's files


_VIEW_OPEN_LINE = re.compile(r'^view "([^"]+)" \{$')
_IN_VIEW_LINE = re.compile(r'^\s*zone "([^"]+)" \{ in-view "([^"]+)"; \};$')


def _in_view_map(tree: Path) -> dict[tuple[str, str], str]:
    """``{(zone, view): defining view}`` for every ``in-view`` reference in
    a rendered tree's ``named.conf`` (#3551).

    The zone is spelled as its file is (no trailing dot), so the keys line up
    with ``_zone_views_under``. Empty when the file cannot be read, or the
    tree predates zone sharing."""
    try:
        text = (tree / "named.conf").read_text(errors="replace")
    except OSError:
        return {}
    out: dict[tuple[str, str], str] = {}
    view: str | None = None
    for line in text.splitlines():
        opened = _VIEW_OPEN_LINE.match(line)
        if opened:
            view = opened.group(1)
            continue
        ref = _IN_VIEW_LINE.match(line)
        if ref and view is not None:
            out[(ref.group(1).rstrip("."), view)] = ref.group(2)
    return out


def _share_would_merge(
    prev: Path,
    prev_in_view: dict[tuple[str, str], str],
    zname: str,
    view: str,
    owner: str,
    staged: Path,
) -> bool:
    """Whether referencing ``owner``'s copy of ``zname`` from ``view`` would
    merge RFC 2136 records named holds in one copy into the other (#3551).

    The bundle says what the control plane renders, not what named serves: a
    dynamic zone's live copy can hold records a third party wrote into one
    view only (#2850). Sharing such a pair would drop the referencing view's
    records with its file, or show it the defining view's, which split-horizon
    exists to keep apart. So a pair shares only when it already did, or when
    neither live copy holds anything beyond a render. Otherwise each keeps its
    own copy, exactly as before sharing existed.

    Keeping a copy apart preserves what named holds of it only while the copy
    is not reloaded, and it is reloaded exactly when its file changes
    (``_zones_differing``). ``staged`` is the defining view's copy in this
    render, which is the bytes either copy would render; a live copy whose
    file differs from it is reloaded from the render either way, so it is no
    reason to stay apart.

    No ``.owned`` test (#3632): that sidecar is written only while the zone
    takes updates, so once updates are turned off a copy holding names a
    client added has none. Neither the journal: the render after the
    switch-off replaces both copies' files with renders and sets the journal
    aside with the old tree, while named still serves the names from memory.
    That render marks such a copy (``_unrendered_marker``), so the renders
    after it see it too."""
    if prev_in_view.get((zname, view)) == owner:
        return False
    for v in (view, owner):
        live = prev / _zone_rel(zname, v)
        if _may_hold_unrendered(live) and _same_file_bytes(staged, live):
            return True
    return False


def _same_file_bytes(a: Path, b: Path) -> bool:
    """Whether two files hold the same bytes; False when either is unreadable."""
    try:
        return a.read_bytes() == b.read_bytes()
    except OSError:
        return False


def _view_carry_sources(
    new_dir: Path, prev: Path
) -> dict[tuple[str, str | None], tuple[str, str | None]]:
    """Each zone copy of the render that is new to its view because that view
    referenced another view's copy with ``in-view`` in the tree it replaces,
    mapped to that defining copy (#3551).

    What named served in the view was the defining view's zone, RFC 2136
    records included, so that is what the copy carries them from when the
    view takes a copy of its own again."""
    out: dict[tuple[str, str | None], tuple[str, str | None]] = {}
    if not prev.exists():
        return out
    for (zname, view), owner in _in_view_map(prev).items():
        if (
            (new_dir / _zone_rel(zname, view)).is_file()
            and not (prev / _zone_rel(zname, view)).exists()
            and (prev / _zone_rel(zname, owner)).is_file()
        ):
            out[(zname, view)] = (zname, owner)
    return out


def _zone_accepts_updates(zone: dict[str, Any], *, foreign_loopback: bool = False) -> bool:
    """Whether the zone takes RFC 2136 updates from clients. The render adds
    the operator's ``allow-update`` / ``update-policy`` grants (beyond the
    loopback key) only behind ``dynamic_update_enabled``, the same switch the
    ``.owned`` sidecar keys on.

    The loopback grant, on every primary zone, is a client grant too when
    the key standing in for it is not the control plane's own
    (``foreign_loopback``): a group with no usable group key renders its
    first operator key there (#2835), and clients hold that key."""
    if zone.get("dynamic_update_enabled"):
        return True
    return foreign_loopback and zone.get("type", "primary") not in {
        "forward",
        "secondary",
        "slave",
        "stub",
    }


def _view_share_key(
    zone: dict[str, Any], view: dict[str, Any], *, foreign_loopback: bool = False
) -> str | None:
    """What a view's copy of ``zone`` must match to share an earlier view's
    copy through ``in-view`` (#3551), or None when it can never share.

    Under split-horizon every zone used to load once per view, so memory
    scaled with views × data. A copy that would render identically is now
    loaded once and referenced from the later views. The zone stanza and
    file are a pure function of the bundle copy (plus render-wide state such
    as the group key), so two copies equal apart from ``view_name`` render
    the same bytes: same records (a ``view_id`` record makes the copies
    differ, #24), same ``allow-update`` / ``allow-transfer`` / notify /
    DNSSEC options.

    The view's own ``allow-query`` is part of the key too. A shared zone
    takes its query ACL from the view that DEFINES it, so referencing it
    from a view with a wider ``allow-query`` would refuse that view's
    clients (verified against BIND 9.20: REFUSED).

    Forward zones never share: BIND refuses ``in-view`` of one (they are
    resolver configuration, not zone data, and cost nothing to repeat).

    Neither does a zone that accepts client updates: one shared copy takes
    an update sent through any view and answers every view with it, which
    split-horizon exists to keep apart. Each view keeps its own copy
    (``_zone_accepts_updates``).
    """
    if not zone.get("name") or zone.get("type", "primary") == "forward":
        return None
    if _zone_accepts_updates(zone, foreign_loopback=foreign_loopback):
        return None
    body = {k: v for k, v in zone.items() if k != "view_name"}
    return hashlib.sha256(
        json.dumps(
            [body, [str(c) for c in (view.get("allow_query") or [])]],
            sort_keys=True,
            default=str,
        ).encode("utf-8")
    ).hexdigest()


# ── A signed zone's longest TTL (#6541) ─────────────────────────────────────
#
# named holds a signed zone to its dnssec-policy's ``max-zone-ttl``, one day in
# every policy this agent renders, and does not load a zone over it. Neither
# ``named-checkconf`` nor a plain ``named-checkzone`` knows about the policy.

_SIGNED_ZONE_MAX_TTL = 86400
#: What ``named-checkzone -l`` (and named's own load) says of a TTL over it.
_TTL_OVER_VERDICT = "exceeds configured max-zone-ttl"
_ZONE_STANZA_LINE = re.compile(r'^\s*zone "([^"]+)" \{ type ')
_SIGNING_CLAUSE = re.compile(r'dnssec-policy "[^"]*"; inline-signing yes; ')


def _zone_stanzas(tree: Path) -> dict[tuple[str, str | None], str]:
    """``{(zone, view): stanza}`` of a rendered tree's ``named.conf``, keyed
    like ``_zone_views_under``. Empty when the file cannot be read."""
    try:
        text = (tree / "named.conf").read_text(errors="replace")
    except OSError:
        return {}
    out: dict[tuple[str, str | None], str] = {}
    view: str | None = None
    for line in text.splitlines():
        opened = _VIEW_OPEN_LINE.match(line)
        if opened:
            view = opened.group(1)
            continue
        stanza = _ZONE_STANZA_LINE.match(line)
        if stanza:
            out[(stanza.group(1).rstrip("."), view)] = line.strip()
    return out


def _stanza_signed(stanza: str | None) -> bool:
    return bool(stanza and _SIGNING_CLAUSE.search(stanza))


def _edit_stanzas(
    tree: Path,
    zones: Collection[tuple[str, str | None]],
    edit: Callable[[tuple[str, str | None], str], str],
) -> None:
    """Put ``edit(zone, line)`` in place of each of these zones' stanzas in
    ``tree``'s named.conf."""
    conf = tree / "named.conf"
    out: list[str] = []
    view: str | None = None
    for line in conf.read_text().splitlines(keepends=True):
        opened = _VIEW_OPEN_LINE.match(line.rstrip("\n"))
        if opened:
            view = opened.group(1)
        stanza = _ZONE_STANZA_LINE.match(line)
        if stanza:
            zv = (stanza.group(1).rstrip("."), view)
            if zv in zones:
                line = edit(zv, line)
        out.append(line)
    conf.write_text("".join(out))


def _unsign_stanzas(tree: Path, zones: Collection[tuple[str, str | None]]) -> None:
    """Take the signing out of these zones' stanzas in ``tree``'s named.conf."""
    _edit_stanzas(tree, zones, lambda _zv, line: _SIGNING_CLAUSE.sub("", line))


def _zone_file_line(path: Path, reason: str) -> str:
    """The zone file line a ``<file>:<n>:`` diagnostic names, or ""."""
    match = re.search(rf"{re.escape(path.name)}:(\d+):", reason)
    if not match:
        return ""
    try:
        with path.open(errors="replace") as fh:
            for n, line in enumerate(fh, start=1):
                if n == int(match.group(1)):
                    return line.strip()[:120]
    except OSError:
        pass  # the reason stands without the line
    return ""


def _zone_label(zname: str, view: str | None) -> str:
    return f"{zname} (view {view})" if view else zname


# ── Unchanged RPZ zones are not rewritten (#2157) ───────────────────────────
#
# Every structural apply used to re-serialise every RPZ zone from scratch: a
# catalog feed is ~186k entries and an ~11 MB file, written again on every
# agent for an edit that touched no blocklist (removing a forward zone,
# changing a group option), and deleted again one apply later as
# ``rendered.prev``. The control plane now ships a content hash per RPZ zone
# (``rpz_sha256``), and the render records it beside the file it wrote, in a
# ``<zone>.db.sha256`` sidecar. When the next bundle's hash matches a tree's
# sidecar, the file is hard-linked into ``rendered.new`` instead of rendered:
# no serialisation, no bytes written, and — because the live and backup trees
# then share the inode — no extra blocks for ``rendered.prev`` either.
#
# That sharing is only safe while nothing ever writes INTO a rendered file.
# Every write to a rendered tree therefore lands as a new inode (a temp file
# renamed over the name, ``_write_new_inode``): a write through the name of a
# hard-linked file would silently change the backup the #882 revert restores
# from, and the live tree named serves, at the same time.

#: Bumped whenever ``_rpz_zone_lines`` would write different bytes for the
#: same zone dict. The control plane's hash covers the INPUT; this covers the
#: renderer, so an agent upgrade that changes the output re-renders every RPZ
#: file once instead of hard-linking the old renderer's bytes forever.
#:
#: 2 (#2124): a ``sinkhole`` entry renders as A + AAAA local data instead of
#: ``CNAME rpz-drop.``. An entry whose list names no address ships the same
#: bytes as before, so its ``rpz_sha256`` does not move and only this bump
#: stops a #2157 agent's dropping file from being linked forward.
#:
#: 3 (#4191): a ``*.N`` owner is written once however many entries name it.
#:
#: 4 (#6418): a row named cannot load is left out, and a ``*.N`` exception
#: renders as ``N``.
#:
#: 5: a sinkhole or redirect address with a zone index is left out, and so is
#: a row ending in a policy-zone trigger label. The control plane's hash does not
#: say which agent wrote a file, so without this one from before is linked
#: forward.
_RPZ_RENDER_REVISION = 5
_RPZ_HASH_SUFFIX = ".sha256"


def _rpz_sidecar(path: Path) -> Path:
    """The hash sidecar of an RPZ zone file. Not ``*.db``, so neither the
    zone enumeration nor the byte comparison ever mistakes it for a zone."""
    return path.with_name(path.name + _RPZ_HASH_SUFFIX)


def _hash_file(path: Path) -> str:
    """sha256 of ``path``'s bytes, streamed so a 20 MB zone costs 1 MiB."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def _write_rpz_sidecar(path: Path, key: str, digest: str | None = None) -> None:
    """Record ``key`` beside the RPZ file at ``path``, if the name can exist.

    The sidecar holds ``<key> <size> <sha256 of the file>`` (#4080). ``digest``
    is passed by a caller that has just hashed the file; otherwise it is hashed
    here.

    The sidecar is an optimisation: a zone without one is rendered every
    time, as for a bundle with no hash. A zone name within ~14 bytes of the
    file system's limit leaves no room for ``.sha256`` (#3672); that zone is
    served, just never reused.
    """
    try:
        if digest is None:
            digest = _hash_file(path)
        _write_new_inode(
            _rpz_sidecar(path), f"{key} {path.stat().st_size} {digest}\n".encode()
        )
    except OSError as exc:
        if not _name_too_long(exc):
            raise


def _rpz_render_key(bl: dict[str, Any]) -> str | None:
    """What a reusable file's sidecar must say, or None when this bundle
    carries no hash (a control plane from before #2157): then the zone is
    rendered every time, exactly as before, and no sidecar is written."""
    digest = bl.get("rpz_sha256")
    if not isinstance(digest, str) or not digest or any(c.isspace() for c in digest):
        return None
    return f"r{_RPZ_RENDER_REVISION}:{digest}"


def _rpz_serial(bl: dict[str, Any]) -> int:
    """The SOA serial of an RPZ zone's file: derived from its content.

    Never the render time: the same zone must render the same bytes, or the
    byte comparison reloads it on every apply. It was a constant 1, which is
    deterministic too, but left ``_verify_zones_loaded`` nothing to check —
    every version of the zone carried the same serial, so "named is still on
    the old copy" and "named loaded the new one" read the same. A serial that
    moves with the content makes the load verifiable like any other zone's.
    RFC 1982 order means nothing here (nothing transfers an RPZ zone from
    us), so a hash is fine; 0 is skipped because the render reads it as "no
    serial". A bundle without a hash keeps the old constant, and its bytes.
    """
    key = _rpz_render_key(bl)
    if key is None:
        return 1
    return (
        int(hashlib.sha256(key.encode("utf-8")).hexdigest()[:8], 16) % (2**32 - 1) + 1
    )


def _rpz_reusable(src: Path, key: str) -> str | None:
    """The file's sha256 when ``src`` is a regular file whose sidecar records
    ``key`` and whose bytes still hash to what the sidecar recorded, else None.

    The content is the check, not the size (#4080): damage that keeps the size
    (a flipped byte, a partial restore) used to be linked forward, and named
    then failed to load the zone while the server reported ok. A file truncated
    by a crash fails it too. The stream-hash costs far less than a render.
    """
    try:
        recorded = _rpz_sidecar(src).read_text(encoding="utf-8").split()
        if not src.is_file() or src.is_symlink():
            return None
        if len(recorded) != 3 or recorded[0] != key:
            return None
        if recorded[1] != str(src.stat().st_size):
            return None
        digest = _hash_file(src)
    except (OSError, UnicodeDecodeError):
        return None
    return digest if digest == recorded[2] else None


def _fsync_path(path: Path) -> None:
    """Flush ``path``'s data to disk before anything vouches for it.

    An RPZ file's sidecar is that vouching (#2157): once it exists, the file
    is linked forward instead of re-rendered, and is never again run through
    ``named-checkzone``. So the file's bytes must be durable before its
    sidecar is written. The sidecar itself needs no fsync: losing it only
    costs one re-render. The size recorded in the sidecar still catches the
    commonest crash shape (a delayed-allocation file that comes back empty);
    this closes the rest, at one fsync per RPZ file actually written."""
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_new_inode(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` as a NEW inode: a temp file renamed over it.

    Never opens ``path`` itself for writing, so a file hard-linked into
    another tree (#2157) keeps its bytes there."""
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("wb") as fh:
        fh.write(data)
    os.replace(tmp, path)


def _copy_new_inode(src: Path, dst: Path) -> None:
    """A private copy of ``src`` at ``dst``, as a new inode."""
    tmp = dst.with_name(dst.name + ".tmp")
    try:
        shutil.copyfile(src, tmp)
    except OSError as exc:
        if exc.errno != errno.ENAMETOOLONG:
            raise
        # ``dst`` fits a file name and its temp name does not (#3672): a zone
        # name within 4 bytes of the limit. Unlinking first still leaves
        # ``dst`` a new inode, so a hard link into another tree keeps its
        # bytes; only the atomic rename is lost, in a staging tree.
        dst.unlink(missing_ok=True)
        shutil.copyfile(src, dst)
        _fsync_path(dst)
        return
    _fsync_path(tmp)
    os.replace(tmp, dst)


#: The longest name a single path component may have (Linux ``NAME_MAX``).
#: A zone's file is ``<zone>.db``; its sidecars add more (#3672).
_NAME_MAX = 255


def _name_too_long(exc: OSError) -> bool:
    return exc.errno == errno.ENAMETOOLONG


#: What named appends to a zone's file name for the files it keeps beside it
#: (#3672). It opens the journal on every load of a primary zone, dynamic or
#: not, and a journal name past ``NAME_MAX`` is "journal open failed: unexpected
#: error ... not loaded due to errors", verified against BIND 9.20. Inline-
#: signing adds the signed copy and its journal, opened the same way.
_NAMED_JOURNAL_SUFFIX = ".jnl"
_NAMED_SIGNED_JOURNAL_SUFFIX = ".signed.jnl"
# #6139 / #6138 — what named keeps of an inline-signed zone beside the file the
# agent renders: the signed copy and its journal, which only load as a pair.
# The raw zone's journals (``.jnl``, ``.jbk``) belong to the file being
# replaced and are not carried.
_SIGNED_COPY_SUFFIXES = (".signed", _NAMED_SIGNED_JOURNAL_SUFFIX)
# Zones the signature watch found served without signatures (#6011): their
# copy is not carried into a start.
_UNSIGNED_ZONES_FILE = "dnssec-unsigned.json"
#: #6215 — zone name → the serial it was served at, for a zone that changed
#: views while no new file of it could be served.
_SERIAL_FLOORS_FILE = "serial-floors.json"


def _named_files_fit(path: Path, signed: bool) -> bool:
    """Whether named can name every file it keeps beside the zone file at
    ``path`` (#3672). A zone whose files it cannot name is one named will not
    load: written anyway, it passes ``named-checkzone`` (which opens no
    journal) and then fails the reload verification, and with it the whole
    apply."""
    suffix = _NAMED_SIGNED_JOURNAL_SUFFIX if signed else _NAMED_JOURNAL_SUFFIX
    return len(path.name.encode()) + len(suffix) <= _NAME_MAX


#: A signed zone's key files are ``K<zone>.+AAA+IIIII.private`` (also ``.key``
#: and ``.state``): the algorithm and key id are fixed width, so the name is the
#: zone name plus this many characters whatever the policy (#3750).
_KEY_FILE_EXTRA_CHARS = 20
#: The longest key file name BIND 9.20.30 managed to write. BIND creates a key
#: file through a longer temporary name, so it fails well below ``NAME_MAX``:
#: measured, a 214-character zone (``.private`` name 234) signs and a
#: 215-character one (235) gets a ``.key`` and ``.state`` but no ``.private``,
#: and from 216 no key file at all. The zone is then served unsigned, with
#: DNSSEC reading as on and no key.
_KEY_FILE_NAME_MAX = 234


def _key_files_fit(zname: str) -> bool:
    """Whether BIND can write the key files of a signed zone named ``zname``
    (#3750)."""
    return len(zname.rstrip(".")) + _KEY_FILE_EXTRA_CHARS <= _KEY_FILE_NAME_MAX


def _key_file_refusal(zname: str) -> str:
    """The held-back reason for a signed zone whose key files cannot be written
    (#3750)."""
    limit = _KEY_FILE_NAME_MAX - _KEY_FILE_EXTRA_CHARS
    return (
        f"the zone name is {len(zname)} characters, too long to sign with "
        f"DNSSEC: the DNS server cannot write the key files it names after the "
        f"zone, and would serve the zone unsigned. A signed zone's name can be "
        f"at most {limit} characters. Shorten the zone name or turn DNSSEC off "
        f"(if the parent holds a DS record for it, remove that first and wait out its TTL)"
    )


def _file_name_refusal(zname: str) -> str:
    """The held-back reason for a zone whose files cannot be named (#3672)."""
    return (
        f"the zone name is {len(zname)} characters, too long for the agent to "
        f"store the zone: its file, or a file kept beside it (such as the DNS "
        f"server's journal, or with DNSSEC its signed copy), would need a name "
        f"longer than the file system's {_NAME_MAX} bytes. Shorten the zone name"
    )


def _discard(path: Path, zone: str) -> None:
    """Remove a staged file of a held-back zone, never failing the apply.

    A name too long to exist (#3672) names a file that was never written, so
    there is nothing to remove; it used to raise out of the hold-back and
    reject the whole config, the #1403 failure again. Any other error is
    logged and the zone is still held back: a stale staged file of one zone
    is that zone's problem, not every other zone's.
    """
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        if _name_too_long(exc):
            return
        log.warning(
            "bind9_hold_back_cleanup_failed", zone=zone, path=str(path), error=str(exc)
        )


def _link_or_copy(src: Path, dst: Path) -> str:
    """Put ``src``'s bytes at ``dst`` without writing them, when the
    filesystem allows: a hard link. A copy when it does not (another device,
    a filesystem without links). Returns which one it was."""
    tmp = dst.with_name(dst.name + ".tmp")
    tmp.unlink(missing_ok=True)
    try:
        os.link(src, tmp)
        how = "link"
    except OSError:
        shutil.copyfile(src, tmp)
        _fsync_path(tmp)
        how = "copy"
    os.replace(tmp, dst)
    return how


def _link_last_good(last_good: Path, staged: Path) -> None:
    """A refused zone's last good file and journal in the new tree by name
    alone, which takes no space (#6147): what staging does where it cannot
    write (a full disk). No temp name, which may not fit (#3672)."""
    for suffix in ("", _NAMED_JOURNAL_SUFFIX):
        src = last_good.with_name(last_good.name + suffix)
        dst = staged.with_name(staged.name + suffix)
        for left in (dst, dst.with_name(dst.name + ".tmp")):
            with contextlib.suppress(OSError):
                left.unlink()
        # ``os.path``: ``Path.is_file`` raises on a name past the limit.
        if os.path.isfile(src):
            os.link(src, dst)


# ── Incremental RPZ apply (#4191) ───────────────────────────────────────────
#
# A blocklist refresh used to re-render the whole RPZ zone and ``rndc reload``
# it, so named held the old and the new copy of a zone of hundreds of thousands
# of names at once: a ~1.5x memory peak (measured on BIND 9.20: 315 MB resident
# -> 484 MB peak for a 350k-name zone and a three-line change), and a pod
# limit that fits the steady state OOM-kills named on exactly that apply
# (#3552). Most refreshes change a handful of names. So when the zone is
# dynamic and the diff against what named already holds is small, the diff is
# sent to named as RFC 2136 updates instead (measured: 315 MB -> 321 MB peak),
# and the zone is not frozen, reloaded or thawed.
#
# What named holds is remembered as ``<state>/rpz-applied/<zone file>``: a
# hard link of the render it last took (sidecar-vouched like any RPZ file),
# kept apart from the rendered trees. Named dumps a dynamic zone over its file
# within ~15 minutes of an update, in its own text format; the snapshot is the
# only copy that is still in ours to diff against, and the render links it
# forward when a bundle has not changed (so a dump does not make the next
# structural apply reload a zone nothing changed in).
#
# The file in the new tree is ALWAYS the full render, so a restart, a fallback
# or a revert never depends on named's journal. Anything unusual falls back to
# the reload this replaces: no snapshot, a diff over the budget, a header that
# moved, a zone that is not dynamic (no usable key; a first apply after an
# upgrade), any update error or a sample that does not read back.
_RPZ_APPLIED_DIR = "rpz-applied"
_RPZ_HEADER_LINES = 3

#: A diff of more than this many added + removed lines is reloaded instead.
#: Each update message makes named re-scan the whole zone to refresh its
#: policy summary, so the cost of the incremental path is roughly
#: (changes / ``_RPZ_UPDATE_BYTES``-sized messages) full scans of the zone, plus
#: a journal entry per change; a reload is one parse of the file and the 1.5x
#: peak. 5000 lines is ~10 messages: a few seconds, ~0.5 MB of journal, and a
#: tiny fraction of a 350k-name list; past it the peak is the cheaper price.
_RPZ_INCR_MAX_CHANGES = 5000
#: ...and never more than this fraction of the zone's lines, so a small list
#: that is mostly replaced is reloaded (a reload of it is cheap)...
_RPZ_INCR_MAX_FRACTION = 0.10
#: ...except that a diff this small is always sent.
_RPZ_INCR_MIN_BUDGET = 50
#: One update message stays well below the 64 KiB a TCP DNS message can carry.
_RPZ_UPDATE_BYTES = 40000
#: How many added / removed names are read back after an update.
_RPZ_CONFIRM_SAMPLE = 4


class _RpzDiff(NamedTuple):
    ttl: int
    removes: list[str]
    adds: list[str]


class _RpzFile(NamedTuple):
    key: str
    digest: str


def _rpz_intact(path: Path) -> _RpzFile | None:
    """The sidecar's key and digest when ``path`` is a regular file that still
    hashes to what its sidecar recorded (the check ``_rpz_reusable`` makes,
    without insisting on a particular key), else None."""
    try:
        recorded = _rpz_sidecar(path).read_text(encoding="utf-8").split()
        if not path.is_file() or path.is_symlink() or len(recorded) != 3:
            return None
        if recorded[1] != str(path.stat().st_size):
            return None
        if _hash_file(path) != recorded[2]:
            return None
    except (OSError, UnicodeDecodeError):
        return None
    return _RpzFile(recorded[0], recorded[2])


def _rpz_lines(path: Path) -> Iterator[bytes]:
    """The lines of an RPZ zone file we rendered, newline stripped."""
    with open(path, "rb") as fh:
        for raw in fh:
            yield raw.rstrip(b"\n")


def _rpz_diff(old: Path, new: Path) -> _RpzDiff | None:
    """What turns the RPZ render ``old`` into ``new``, or None when it is not
    worth sending as updates (over the budget, or not comparable).

    Both are our renders: ``$TTL``, an SOA whose serial moves with the content,
    an NS, then one resource record per line. Only the record lines are
    compared, as a set of 128-bit hashes, so the working set is ~100 B a
    line rather than the lines themselves; the set shrinks as the new file is
    read, so what is left is exactly the removed lines, which a second pass
    over the old file turns back into text. Stops reading as soon as the budget
    is spent.
    """
    old_head = list(_head(old))
    new_head = list(_head(new))
    if len(old_head) < _RPZ_HEADER_LINES or len(new_head) < _RPZ_HEADER_LINES:
        return None
    # The SOA (line 2) differs by its serial and nothing else is allowed to.
    if old_head[0] != new_head[0] or old_head[2] != new_head[2]:
        return None
    m = re.fullmatch(rb"\$TTL (\d+)", new_head[0])
    if m is None:
        return None
    # A zone is a set of records: a line written twice means nothing, so both
    # sides are compared as sets and a repeat never counts as a change.
    keys: set[bytes] = set()
    for i, line in enumerate(_rpz_lines(old)):
        if i >= _RPZ_HEADER_LINES and line:
            keys.add(hashlib.blake2b(line, digest_size=16).digest())
    in_new: set[bytes] = set()
    budget = min(
        _RPZ_INCR_MAX_CHANGES,
        max(_RPZ_INCR_MIN_BUDGET, int(len(keys) * _RPZ_INCR_MAX_FRACTION)),
    )
    adds: list[str] = []
    for i, line in enumerate(_rpz_lines(new)):
        if i < _RPZ_HEADER_LINES or not line:
            continue
        digest = hashlib.blake2b(line, digest_size=16).digest()
        if digest in in_new:
            continue
        in_new.add(digest)
        if digest in keys:
            keys.discard(digest)
        elif len(adds) >= budget:
            return None
        else:
            adds.append(line.decode("utf-8"))
    if len(adds) + len(keys) > budget:
        return None
    removes: list[str] = []
    if keys:
        for i, line in enumerate(_rpz_lines(old)):
            if i < _RPZ_HEADER_LINES or not line:
                continue
            digest = hashlib.blake2b(line, digest_size=16).digest()
            if digest in keys:
                keys.discard(digest)  # once, however often the old file had it
                removes.append(line.decode("utf-8"))
    return _RpzDiff(int(m.group(1)), removes, adds)


def _head(path: Path) -> Iterator[bytes]:
    for i, line in enumerate(_rpz_lines(path)):
        if i >= _RPZ_HEADER_LINES:
            return
        yield line


def _rpz_split(line: str) -> tuple[str, str, str]:
    """``owner rdata`` of one rendered record, as (owner, type, rdata text)."""
    owner, rest = line.split(" ", 1)
    rtype, _, rdata = rest.partition(" ")
    return owner, rtype, rdata


def _rpz_update_messages(
    zone: str,
    keyring: Any,
    keyname: str,
    algorithm: str,
    diff: _RpzDiff,
) -> list[Any]:
    """The RFC 2136 messages for ``diff``: every removal first, then every
    addition, so a name that changes its rewrite (a CNAME that becomes an
    address) is never asked to hold both. A message carries as many as fit
    ``_RPZ_UPDATE_BYTES``."""
    messages: list[Any] = []
    upd: Any = None
    size = 0

    def fresh() -> Any:
        return dns.update.Update(
            zone,
            keyring=keyring,
            keyname=keyname,
            keyalgorithm=dns.name.from_text(algorithm),
        )

    for kind, lines in (("delete", diff.removes), ("add", diff.adds)):
        for line in lines:
            if upd is None or size >= _RPZ_UPDATE_BYTES:
                upd = fresh()
                messages.append(upd)
                size = 0
            owner, rtype, rdata = _rpz_split(line)
            if kind == "delete":
                upd.delete(owner, rtype, rdata)
            else:
                upd.add(owner, diff.ttl, rtype, rdata)
            size += len(line) + 24
    return messages


def _sample(items: list[str], n: int) -> list[str]:
    """``n`` items spread evenly over ``items`` (all of them when fewer)."""
    if len(items) <= n:
        return list(items)
    step = len(items) / n
    return [items[int(i * step)] for i in range(n)]


# ── Dynamic-update records survive a re-render (#2850) ──────────────────────
#
# A zone that takes RFC 2136 updates from a third party (an AD DC, a DHCP
# server) holds records only named knows about: in memory, in the zone's
# journal (``<file>.jnl``) and, once named dumps the zone, in its file. Every
# render writes the zone's file afresh from the bundle into ``rendered.new``,
# and the swap sets the old tree aside as ``rendered.prev`` — named's file and
# journal with it. A record the bundle did not carry (the ingest had not
# mirrored it yet, or the mirror was absent at that moment) was then gone:
# at every container start, since the agent starts named on the fresh tree,
# and at every structural re-render, since ``_freeze_before_swap`` makes
# named dump into the very file being set aside.
#
# So before the swap, each dynamic zone named may hold more of than the
# render is read back as named would load it (its file with its journal
# applied, ``named-compilezone -j``), and every RRset in it that the control
# plane does not account for is appended to the staged file. "Accounts for":
# the render has the RRset (the control plane's copy wins, as in the
# ingest's own rule), or the control plane ever shipped it to this server —
# rendered it, or sent it as a record op since — and has stopped. That second
# set is the ``.owned`` sidecar beside each dynamic zone's file: without it a
# record the control plane deleted would be carried back forever.
_OWNED_SUFFIX = ".owned"
# First line of a staged file that carries records forward, so the next
# render knows the live file holds more than a render of the bundle.
_CARRY_MARKER = "; spatium-dns-agent: RFC 2136 records carried over (#2850)"
# Between the render and the records carried after it, so the render's own
# lines can be told apart again (``_owned_from_render``).
_CARRY_BLOCK = "; carried:"
# What the daemon owns, never carried: the ingest skips the same set.
_CARRY_IGNORED_TYPES = frozenset(
    {
        "SOA",
        "RRSIG",
        "NSEC",
        "NSEC3",
        "NSEC3PARAM",
        "DNSKEY",
        "CDS",
        "CDNSKEY",
        "TYPE65534",
    }
)
_PLAIN_OWNER = re.compile(r"^[A-Za-z0-9_*.-]+$")


def _owned_sidecar(zone_file: Path) -> Path:
    return zone_file.with_name(zone_file.name + _OWNED_SUFFIX)


# A static zone's copy named may still hold records of beyond its render
# (#3632): updates were turned off while a client's names sat in it, unseen by
# the control plane. The render after the switch-off writes a file identical
# to the live one, so named is not reloaded and keeps serving those names from
# memory, but the journal goes aside with the old tree and the new file is a
# bare render: nothing on disk would say so any more. This marker says it, for
# as long as each render leaves the copy's file unchanged.
_UNRENDERED_SUFFIX = ".unrendered"


def _unrendered_marker(zone_file: Path) -> Path:
    return zone_file.with_name(zone_file.name + _UNRENDERED_SUFFIX)


def _canon_owner(owner: str, origin: str) -> str:
    """``owner`` (``@``, relative or absolute) as an absolute lowercase name,
    spelled as ``named-compilezone -s full`` spells it. ``origin`` ends in a
    dot and is lowercase."""
    if owner == "@":
        return origin
    low = owner.lower()
    typed = low if low.endswith(".") else f"{low}.{origin}"
    if _PLAIN_OWNER.match(owner) or dns is None:
        return typed
    try:
        return dns.name.from_text(owner, dns.name.from_text(origin)).to_text().lower()
    except Exception:  # noqa: BLE001 — a name dnspython cannot read keys as typed
        return typed


def _render_line_key(line: str, origin: str) -> str | None:
    """``"<owner> <TYPE>"`` of a record line ``_write_zone_file`` wrote,
    ``<owner> [<ttl>] IN <type> <rdata>``; None for any other line."""
    if not line or line[0] in "$;":
        return None
    tokens = line.split(None, 4)
    if len(tokens) >= 3 and tokens[1] == "IN":
        rtype = tokens[2]
    elif len(tokens) >= 4 and tokens[2] == "IN":
        rtype = tokens[3]
    else:
        return None
    return f"{_canon_owner(tokens[0], origin)} {rtype.upper()}"


def _rendered_rrset_keys(lines: Iterable[str], origin: str) -> set[str]:
    """``"<owner> <TYPE>"`` for every record line ``_write_zone_file`` wrote."""
    return {k for k in (_render_line_key(line, origin) for line in lines) if k}


# No control characters either: a file that lost power can hold NUL bytes.
_OWNED_LINE = re.compile(r"^[+-][^\x00-\x20\x7f]+ [A-Z0-9-]+$")
# Ends a half line before the next one is added (#6445). Its first byte alone
# makes that line invalid, so a short write of the mark itself does too.
_OWNED_TORN = b"!torn\n"


def _append_owned(sidecar: Path, lines: str) -> None:
    """Add ``lines`` to an ``.owned`` sidecar, durably.

    A power cut or a full disk can leave the file ending in half a line (or
    empty, or in NUL bytes). Written straight behind that, the next line would
    make one that reads as valid, or a list that reads as complete while it
    names only the latest records. It is marked first, so that the list stays
    recognisably damaged until a render replaces it (#6445)."""
    with sidecar.open("ab+") as fh:
        size = fh.seek(0, os.SEEK_END)
        if size:
            fh.seek(size - 1)
        whole = size > 0 and fh.read(1) == b"\n"
        fh.write((b"" if whole else _OWNED_TORN) + lines.encode())
        fh.flush()
        os.fsync(fh.fileno())


def _owned_key(line: str, origin: str | None, rendered: AbstractSet[str]) -> str | None:
    """The ``"<owner> <TYPE>"`` of a sidecar line the agent wrote, else None.

    With ``origin``, the owner must be in the zone. A half line glued to the
    next one before #6445 ends in the zone's name too, so it is also told by
    what no record name holds: a ``+``, a leading ``-``, or a label starting
    with ``-`` behind the zone's name. A key in ``rendered``, the lines of a
    render, is real however it is spelled."""
    if not _OWNED_LINE.match(line):
        return None
    key = line[1:]
    if origin is None or origin == "." or key in rendered:
        return key
    owner = key.rsplit(" ", 1)[0]
    if owner != origin and not owner.endswith("." + origin):
        return None
    if "+" in owner or owner.startswith("-") or f"{origin}-" in owner:
        return None
    return key


def _salvage_owned(
    sidecar: Path, origin: str, base: set[str], rendered: AbstractSet[str]
) -> set[str]:
    """``base`` with the whole lines of a damaged sidecar applied, so that the
    records added by op since the last render stay known (#6445).

    What the render and the earlier ops wrote was fsynced, so a tear costs
    only the line being added. Of a line glued from two, only an addition is
    recovered: the second one.

    A ``+`` line that only its spelling rejects is taken as owned as well. It
    may be a name an earlier render held (a mirrored or older row), not a
    glued line, and owning one name too many brings nothing back."""
    owned = set(base)
    known = rendered | base
    try:
        text = sidecar.read_text(errors="replace")
    except OSError:
        return owned
    # The last piece is what follows the final newline: nothing, or half a line.
    for line in text.split("\n")[:-1]:
        key = _owned_key(line, origin, known)
        if key is not None:
            if line[0] == "+":
                owned.add(key)
            else:
                owned.discard(key)
            continue
        if line.startswith("+") and _OWNED_LINE.match(line):
            owned.add(line[1:])
        at = line.rfind("+")
        if at > 0:
            key = _owned_key(line[at:], origin, known)
            if key is not None:
                owned.add(key)
    return owned


def _write_durable(path: Path, data: bytes) -> None:
    """``data`` at ``path``: a temp file, fsynced, renamed over it."""
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _read_owned(
    sidecar: Path, origin: str | None = None, rendered: AbstractSet[str] = frozenset()
) -> set[str] | None:
    """The RRsets an ``.owned`` sidecar says the control plane owns, or None
    when that is unknown.

    One ``+<key>`` or ``-<key>`` per line, applied in order: the render
    writes the ``+`` lines, a record op appends either. Unknown is a missing
    sidecar and equally an empty, torn or otherwise malformed one (a render
    always writes its SOA, so a real one is never empty): never an empty set,
    which would say the control plane owns nothing.

    The caller tells the two apart. No sidecar at all is the first start
    after the upgrade into #2850, and everything the render lacks is carried.
    A damaged one is read line by line instead, on top of the previous
    render's own lines (``_salvage_owned``, ``_owned_from_render``), so
    nothing the control plane deleted comes back. ``origin`` and ``rendered``
    are ``_owned_key``'s."""
    try:
        text = sidecar.read_text()
    except (OSError, UnicodeDecodeError):
        return None
    lines = text.splitlines()
    if not lines or not text.endswith("\n"):
        return None
    owned: set[str] = set()
    added = False
    for line in lines:
        key = _owned_key(line, origin, rendered)
        if key is None:
            return None
        if line[0] == "+":
            added = True
            owned.add(key)
        else:
            owned.discard(key)
    return owned if added else None


def _restage_owned(live_file: Path, staged_file: Path) -> None:
    """Stage the live zone's ``.owned`` beside ``staged_file``, or none: for a
    staged file that is the live copy, not a render."""
    if _owned_sidecar(live_file).is_file():
        _copy_new_inode(_owned_sidecar(live_file), _owned_sidecar(staged_file))
    else:
        _owned_sidecar(staged_file).unlink(missing_ok=True)


def _owned_from_render(zone_file: Path, origin: str) -> set[str] | None:
    """What a live file the agent wrote says the control plane owns: the
    RRsets of its render, the carried block left out. None for a file named
    rewrote (its dump no longer tells the render's records from the rest)."""
    try:
        text = zone_file.read_text(errors="replace")
    except OSError:
        return None
    lines = text.splitlines()
    if lines and lines[0] == _CARRY_MARKER:
        lines = lines[1:]
    if len(lines) < 2 or not (
        lines[0].startswith("$TTL ") and lines[1].startswith("@ IN SOA ")
    ):
        return None
    if _CARRY_BLOCK in lines:
        lines = lines[: lines.index(_CARRY_BLOCK)]
    return _rendered_rrset_keys(lines, origin)


def _is_pure_render(zone_file: Path) -> bool:
    """True when ``zone_file`` is still a render of a bundle and nothing
    else: our own two first lines, no carried records, not named's dump."""
    try:
        with zone_file.open("r", errors="replace") as fh:
            first = fh.readline()
            second = fh.readline()
    except OSError:
        return False
    return first.startswith("$TTL ") and second.startswith("@ IN SOA ")


def _may_hold_unrendered(zone_file: Path) -> bool:
    """Whether named may hold records in this live zone that no render put
    there: it took an update (a journal), dumped the zone over our file, the
    file already carries records forward, or an earlier render found one of
    these and the file has not changed since (``_unrendered_marker``)."""
    if not zone_file.is_file():
        return False
    if zone_file.with_name(zone_file.name + ".jnl").exists():
        return True
    if _unrendered_marker(zone_file).exists():
        return True
    return not _is_pure_render(zone_file)


class _NamedZoneState(NamedTuple):
    #: ``named-compilezone -s full`` output: what named would load.
    text: str
    #: ``(key, line)`` per record, key ``"<owner> <TYPE>"``.
    records: list[tuple[str, str]]
    serial: int | None


class _Unloadable(NamedTuple):
    """``named-compilezone``'s verdict that a zone file does not load, even
    without its journal: named cannot load it either."""

    reason: str


def _named_zone_state(
    zname: str, zone_file: Path, scratch: Path
) -> _NamedZoneState | _Unloadable | None:
    """Read a zone as named would load it from ``zone_file``: the file with
    its journal applied.

    None when it could not be read at all (an I/O error, a timeout): that
    says nothing about the zone. :class:`_Unloadable` when the checker read
    it and refused it, which is a verdict on the file.

    A journal that does not start at the file's serial is one named does not
    load the zone over ("journal out of sync"), so the file is then read
    alone."""
    try:
        with zone_file.open("rb") as fh:
            fh.read(1)
    except OSError as exc:
        log.error("bind9_dynamic_zone_unreadable", zone=zname, error=str(exc))
        return None
    fd, tmp_name = tempfile.mkstemp(prefix=".carry-", suffix=".tmp", dir=scratch)
    os.close(fd)
    out = Path(tmp_name)
    base = ["named-compilezone", "-q", "-i", "none", "-k", "ignore", "-s", "full"]
    try:
        res = None
        for journal in (["-j"], []):
            res = subprocess.run(
                [*base, *journal, "-o", str(out), zname, str(zone_file)],
                capture_output=True,
                text=True,
                check=False,
                timeout=_CHECK_TIMEOUT_S,
            )
            if res.returncode == 0:
                if (
                    not journal
                    and zone_file.with_name(zone_file.name + ".jnl").exists()
                ):
                    log.warning(
                        "bind9_zone_journal_unreadable",
                        zone=zname,
                        file=str(zone_file),
                        detail="the journal does not apply; read the zone file without it",
                    )
                break
        else:
            out_text, err_text = (res.stdout, res.stderr) if res else ("", "")
            return _Unloadable(_first_line(out_text, err_text)[:200])
        text = out.read_text(errors="replace")
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.error("bind9_dynamic_zone_unreadable", zone=zname, error=str(exc))
        return None
    finally:
        out.unlink(missing_ok=True)
    records: list[tuple[str, str]] = []
    serial: int | None = None
    for raw in text.splitlines():
        if not raw or raw[0] in "$;":
            continue
        parts = raw.split(None, 4)
        if len(parts) < 5 or parts[2].upper() != "IN":
            continue
        owner, ttl, _cls, rtype, rdata = parts
        rtype = rtype.upper()
        if rtype == "SOA" and serial is None:
            fields = rdata.split()
            if len(fields) >= 3 and fields[2].isdigit():
                serial = int(fields[2])
        records.append(
            (f"{owner.lower()} {rtype}", f"{owner} {ttl} IN {rtype} {rdata.strip()}")
        )
    return _NamedZoneState(text, records, serial)


def _signed_serial(zname: str, signed: Path, scratch: Path) -> int | None:
    """The serial of an inline-signed zone's signed copy (raw format), its
    journal applied, or None when it cannot be read."""
    fd, tmp_name = tempfile.mkstemp(prefix=".signed-", suffix=".tmp", dir=scratch)
    os.close(fd)
    out = Path(tmp_name)
    try:
        for journal in (["-j"], []):
            res = subprocess.run(
                [
                    "named-compilezone",
                    "-q",
                    "-i",
                    "none",
                    "-k",
                    "ignore",
                    "-f",
                    "raw",
                    "-s",
                    "full",
                    *journal,
                    "-o",
                    str(out),
                    zname,
                    str(signed),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=_CHECK_TIMEOUT_S,
            )
            if res.returncode == 0:
                return _soa_serial(out)
    except (OSError, subprocess.TimeoutExpired):
        return None
    finally:
        out.unlink(missing_ok=True)
    return None


def _journal_end(path: Path) -> tuple[int, int] | None:
    """The serial and file offset a BIND journal's header says it ends at.
    None for no journal, an empty one, or a file that is not one."""
    try:
        with path.open("rb") as fh:
            head = fh.read(32)
    except OSError:
        return None
    # magic[16], then begin and end, each (serial, offset), big-endian.
    if len(head) < 32 or not head.startswith(b";BIND LOG V9"):
        return None
    offset = int.from_bytes(head[28:32], "big")
    if not offset:
        return None
    return int.from_bytes(head[24:28], "big"), offset


def _journal_end_serial(path: Path) -> int | None:
    """The last serial named wrote to a journal, whether or not the zone file
    it extends is still beside it."""
    end = _journal_end(path)
    return end[0] if end else None


def _journal_cut_short(path: Path) -> bool:
    """A journal shorter than its own header says. BIND still loads one cut
    inside its last transaction, and applies the part that is there: the
    signatures that transaction removed stay removed, and those it added are
    missing."""
    end = _journal_end(path)
    return end is not None and _file_size(path) < end[1]


class _SignedCopy(NamedTuple):
    serial: int | None
    #: The key tags that sign the DNSKEY set in it.
    dnskey_signers: frozenset[int]
    #: The key tags of every signature in it.
    signers: frozenset[int]


def _read_signed_copy(zname: str, signed: Path, scratch: Path) -> _SignedCopy | None:
    """A signed copy with its journal applied, as named would load it, or None
    when named would not load the pair.

    ``named-compilezone -j`` gives named's own verdict: a journal that does not
    reach back to the copy's serial ("journal out of sync with zone"), a cut-off
    copy or a cut-off journal fail here, and named answers SERVFAIL for a zone
    started on any of them. A journal cut short is refused here: that one named
    does load."""
    if _journal_cut_short(signed.with_name(signed.name + _NAMED_JOURNAL_SUFFIX)):
        return None
    fd, tmp_name = tempfile.mkstemp(prefix=".signed-", suffix=".tmp", dir=scratch)
    os.close(fd)
    out = Path(tmp_name)
    cmd = ["named-compilezone", "-q", "-i", "none", "-k", "ignore", "-f", "raw"]
    cmd += ["-s", "full", "-j", "-o", str(out), zname, str(signed)]
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, check=False, timeout=_CHECK_TIMEOUT_S
        )
        if res.returncode != 0:
            return None
        dnskey_signers: set[int] = set()
        signers: set[int] = set()
        with out.open(errors="replace") as fh:
            for line in fh:
                if "RRSIG" not in line:
                    continue
                # owner ttl IN RRSIG covered alg labels ttl expire incept tag ...
                parts = line.split()
                if len(parts) <= 10 or parts[3] != "RRSIG" or not parts[10].isdigit():
                    continue
                signers.add(int(parts[10]))
                if parts[4] == "DNSKEY":
                    dnskey_signers.add(int(parts[10]))
        return _SignedCopy(
            _soa_serial(out), frozenset(dnskey_signers), frozenset(signers)
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    finally:
        out.unlink(missing_ok=True)


def _keys_the_parent_may_name(names: Iterable[str], key_dir: str) -> set[int]:
    """The tags of those of a zone's keys (``names``: its state files) that are
    in the DNSKEY set and whose DS the parent may hold. Each of them signs that
    set in a zone that validates."""
    out: set[int] = set()
    for name in names:
        tag = name.removesuffix(".state").rpartition("+")[2]
        for key in _key_states([name], key_dir):
            if (
                tag.isdigit()
                and key.get("KSK") == "yes"
                and key.get("DNSKEYState") == "omnipresent"
                and key.get("DSState") in ("rumoured", "omnipresent", "unretentive")
            ):
                out.add(int(tag))
    return out


def _keys_named_can_sign_with(names: Iterable[str], key_dir: str) -> set[int]:
    """The tags of those of a zone's keys whose private half is readable."""
    out: set[int] = set()
    for name in names:
        stem = name.removesuffix(".state")
        tag = stem.rpartition("+")[2]
        if tag.isdigit() and os.access(Path(key_dir) / (stem + ".private"), os.R_OK):
            out.add(int(tag))
    return out


def _later_serial(a: int | None, b: int | None) -> int | None:
    """The later of two serials (RFC 1982), either of which may be unknown."""
    if a is None or (b is not None and _serial_later(b, a)):
        return b
    return a


def _signed_rels(tree: Path) -> set[str]:
    """The zone files ``tree``'s ``named.conf`` has BIND sign, relative to the
    tree. The config names them by their live path, so this reads the same for
    a tree set aside."""
    try:
        text = (tree / "named.conf").read_text(errors="replace")
    except OSError:
        return set()
    out: set[str] = set()
    for line in text.splitlines():
        if "dnssec-policy " in line and (path := re.search(r'\bfile "([^"]+)";', line)):
            _, sep, rel = path.group(1).rpartition("/zones/")
            if sep:
                out.add("zones/" + rel)
    return out


def _record_set(state: _NamedZoneState) -> frozenset[str]:
    """A zone's records for comparison, the SOA serial aside."""
    out: set[str] = set()
    for key, line in state.records:
        if key.endswith(" SOA"):
            parts = line.split()
            if len(parts) >= 7:
                parts[6] = "0"  # owner ttl IN SOA mname rname SERIAL ...
            line = " ".join(parts)
        out.add(line)
    return frozenset(out)


def _carried_records(
    state: _NamedZoneState, origin: str, staged: set[str], owned: set[str] | None
) -> tuple[list[str], list[str]]:
    """The record lines of ``state`` to carry into a render whose RRsets are
    ``staged``, and the RRsets left out for colliding with it.

    Carried: every RRset the render does not have, that the control plane
    never shipped here (``owned``; None, only on the first start after the
    upgrade into #2850, filters nothing), and that is not the daemon's own (SOA,
    apex NS, DNSSEC). Left out: one that cannot sit beside the render, a
    CNAME at a name the render uses or anything at a name it has a CNAME
    for. The render wins those, as a managed name wins in the ingest."""
    staged_types: dict[str, set[str]] = {}
    for key in staged:
        owner, _, rtype = key.rpartition(" ")
        staged_types.setdefault(owner, set()).add(rtype)
    lines: list[str] = []
    conflicts: set[str] = set()
    for key, line in state.records:
        owner, _, rtype = key.rpartition(" ")
        if rtype in _CARRY_IGNORED_TYPES or (rtype == "NS" and owner == origin):
            continue
        if key in staged or (owned is not None and key in owned):
            continue
        at_owner = staged_types.get(owner)
        if at_owner and ("CNAME" in at_owner or rtype == "CNAME"):
            conflicts.add(key)
            continue
        lines.append(line)
    return lines, sorted(conflicts)


def _zones_differing(
    new_root: Path, old_root: Path
) -> set[tuple[str, str | None]] | None:
    """Zones under ``new_root`` whose file is new or differs from ``old_root``.

    ``None`` means "cannot tell, treat every zone as changed": no old tree,
    or a read error. The empty set is a real answer and must stay distinct.

    A file hard-linked from the old tree (#2157) is the same inode, so it is
    unchanged without reading it: that is an ~11 MB RPZ zone file compared
    twice per apply for nothing.
    """
    if not old_root.exists():
        return None
    changed: set[tuple[str, str | None]] = set()
    try:
        for zname, view in _zone_views_under(new_root):
            rel = _zone_rel(zname, view)
            old_p = old_root / rel
            new_p = new_root / rel
            if not old_p.exists():
                changed.add((zname, view))
            elif os.path.samefile(new_p, old_p):
                continue
            elif new_p.read_bytes() != old_p.read_bytes():
                changed.add((zname, view))
    except OSError:
        return None
    return changed


def _soa_serial(path: Path) -> int | None:
    """The SOA serial in a zone file, or None if there is none to read.

    Tolerates both shapes the file can take: ours
    (``@ IN SOA mname rname ( 42 3600 ... )``) and the one named writes
    back on ``freeze`` (owner and TTL spelled out, the serial on its own
    line with a ``; serial`` comment).
    """
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return None
    m = re.search(r"\bSOA\b(.*)", text, re.DOTALL)
    if not m:
        return None
    body = re.sub(r";[^\n]*", " ", m.group(1)[:600]).replace("(", " ").replace(")", " ")
    tokens = body.split()
    if len(tokens) < 3 or not tokens[2].isdigit():
        return None
    return int(tokens[2])


def _apex_address_names(origin: str, primary_ns: Any) -> set[str]:
    """The owners whose A/AAAA records change a zone's rendered apex: the
    placeholder name server and an in-zone ``primary_ns`` (lowercase)."""
    names = {f"{_PLACEHOLDER_NS_LABEL}.{origin}".lower()}
    pns = _absolute_name(primary_ns)
    if pns is not None:
        names.add(pns.lower())
    return names


def _apex_zone(state: dict[str, Any]) -> dict[str, Any]:
    """A zone payload carrying exactly what ``_zone_apex`` reads, from the
    inputs ``_remember_apex`` noted."""
    records = [{"name": "@", "type": "NS", "value": n} for n in state.get("ns") or []]
    records += [
        {"name": a, "type": "A", "value": "192.0.2.1"} for a in state.get("addressed") or []
    ]
    return {
        "name": state.get("name"),
        "primary_ns": state.get("primary_ns"),
        "admin_email": state.get("admin_email"),
        "records": records,
    }


def _same_zone_data(staged: Path, dumped: Path, origin: str) -> bool:
    """Whether two zone files hold the same records, SOA serial aside (#2835).

    ``staged``: the render; ``dumped``: the copy named wrote out on a freeze,
    in its own layout (owners and TTLs spelled out, ``$ORIGIN`` lines), so the
    files are compared as record sets, not bytes. The SOA serial is left out
    of the comparison: it is what the caller decides. Anything unreadable is
    "not the same", which keeps the serial move (#1407) as the safe default.
    """
    if dns is None:
        return False

    def records(path: Path) -> frozenset[tuple[Any, int, Any]] | None:
        try:
            zone = dns.zone.from_file(
                str(path), origin=origin, relativize=False, check_origin=False
            )
        except Exception:  # noqa: BLE001 — unreadable reads as different
            return None
        return frozenset(
            (name, ttl, rd.replace(serial=0) if rd.rdtype == dns.rdatatype.SOA else rd)
            for name, ttl, rd in zone.iterate_rdatas()
        )

    a = records(staged)
    return a is not None and a == records(dumped)


def _serial_at_least(got: int, want: int) -> bool:
    """RFC 1982 serial comparison: ``got`` is ``want`` or later."""
    return got == want or 0 < (got - want) % 2**32 < 2**31


def _op_size(op: dict[str, Any]) -> int:
    """A rough upper bound of the wire size of one RRset op's changes."""
    rec = op.get("record") or {}
    members = (rec.get("rrset") or {}).get("members") or []
    name = len(str(rec.get("name") or "@"))
    return 64 + sum(
        name + len(str(m.get("value") or "")) + 2 * len(str(m.get("name") or "")) + 32
        for m in members
    )


def _serial_later(new: int, old: int) -> bool:
    """RFC 1982 serial comparison: ``new`` is strictly later than ``old``."""
    return 0 < (new - old) % 2**32 < 2**31


_RENDERED_SOA_SERIAL = re.compile(r"^(@ IN SOA \S+ \S+ \( )(\d+)( )", re.MULTILINE)
_RENDERED_SOA_SERIAL_BYTES = re.compile(
    _RENDERED_SOA_SERIAL.pattern.encode(), re.MULTILINE
)
#: The same in ``named-compilezone -s full`` output.
_FULL_SOA_SERIAL = re.compile(
    r"^(\S+[ \t]+\d+[ \t]+IN[ \t]+SOA[ \t]+\S+[ \t]+\S+[ \t]+)(\d+)([ \t])",
    re.MULTILINE,
)


def _set_rendered_serial(path: Path, serial: int) -> bool:
    """Rewrite the SOA serial of a staged zone file: one ``_write_zone_file``
    wrote, or named's own copy written out by ``named-compilezone`` (a zone
    held back, #2850, #6147).

    Only a one-line SOA is touched (the shape named writes back on a freeze is
    never staged). False when the file does not carry one.
    """
    try:
        text = path.read_text()
    except OSError:
        return False
    new, count = _RENDERED_SOA_SERIAL.subn(rf"\g<1>{serial}\g<3>", text, count=1)
    if count != 1:
        new, count = _FULL_SOA_SERIAL.subn(rf"\g<1>{serial}\g<3>", text, count=1)
    if count != 1:
        return False
    _write_new_inode(path, new.encode("utf-8"))
    return True


def _zonestatus_serial(out: str) -> int | None:
    """The zone's serial from ``rndc zonestatus`` output.

    An inline-signed zone prints ``serial:`` (the raw zone, which is what we
    render) and then ``signed serial:``; take the first.
    """
    for line in out.splitlines():
        key, _, value = line.strip().partition(":")
        if key == "serial" and value.strip().isdigit():
            return int(value.strip())
    return None


def _zonestatus_signed_serial(out: str) -> int | None:
    """An inline-signed zone's ``signed serial:`` from ``rndc zonestatus``,
    or None for an unsigned zone (#2835)."""
    for line in out.splitlines():
        key, _, value = line.strip().partition(":")
        if key == "signed serial" and value.strip().isdigit():
            return int(value.strip())
    return None


def _zonestatus_time(out: str, key: str) -> str | None:
    """A timestamp line from ``rndc zonestatus`` as ISO-8601 UTC, or None.

    named prints ``next refresh:`` / ``expires:`` / ``last loaded:`` as an
    RFC 1123 date (``Thu, 12 Oct 2023 11:46:35 GMT``); a zone that has not
    transferred yet has no ``expires:`` line at all, which stays None rather
    than a made-up time (#4732).
    """
    from datetime import UTC  # noqa: PLC0415
    from email.utils import parsedate_to_datetime  # noqa: PLC0415

    for line in out.splitlines():
        k, _, value = line.strip().partition(":")
        if k != key or not value.strip():
            continue
        try:
            parsed = parsedate_to_datetime(value.strip())
        except (TypeError, ValueError):
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC).isoformat()
    return None


def _first_line(*texts: str | None, skip_warnings: bool = False) -> str:
    """The first non-blank line across ``texts``.

    ``skip_warnings`` passes over ``warning`` lines first: ``named-checkzone``
    prints warnings (a non-terminal wildcard, say) ahead of the error that
    actually refused the zone, and reporting the warning as the reason sends
    the operator after the wrong record. Falls back to the first line when
    every line is a warning.
    """
    lines = [
        line.strip()
        for text in texts
        for line in (text or "").splitlines()
        if line.strip()
    ]
    if skip_warnings:
        for line in lines:
            if "warning" not in line.lower():
                return line
    return lines[0] if lines else "no output"


def _rndc_run(base: list[str], *args: str) -> tuple[int, str, str]:
    """Run one ``rndc`` query with a bound on how long it may take.

    rndc's own default timeout is 60 s, and the verification loops check
    their deadlines only between calls, so an unbounded call against a
    wedged or still-loading named could hold an apply for a minute per zone.
    A call that times out reads as a non-answer (rc 1), which the loops
    already treat as "not yet".
    """
    try:
        res = subprocess.run(
            [*base, *args],
            capture_output=True,
            text=True,
            check=False,
            timeout=_RNDC_QUERY_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return 1, "", f"rndc {args[0]} timed out after {_RNDC_QUERY_TIMEOUT_S:g}s"
    except OSError as e:
        # Could not even start it (EAGAIN from fork under load, a binary gone):
        # also a non-answer. Raised instead, from a worker of the apply pool
        # (#2180), it would abort a freeze pass that has already frozen other
        # zones, and nothing would thaw them.
        return 1, "", f"rndc {args[0]} could not run: {e}"
    return res.returncode, res.stdout or "", res.stderr or ""


# One address-match-list element: ``[!]`` then an address / prefix / built-in /
# ACL name, or ``key <name>``. The API gate (#876/#1244) is authoritative; this
# only stops a value stored before that gate existed (or an ACL deleted since)
# from reaching named.conf, where one bad element makes named-checkconf refuse
# the whole bundle.
_AML_ELEMENT_RE = re.compile(r"^!?\s*(?:key\s+)?[A-Za-z0-9_.:/-]+$")
#: The stored default for ``allow_recursion`` (#1817): local + private
#: networks. ``localnets`` is the subnets of the interfaces named sees, which
#: is the LAN only on host networking (the plain appliance); on a pod / bridge
#: network (appliance DNS VIP, umbrella chart, k8s manifests, Compose) it is
#: that network, so the private ranges are what keep a LAN recursing. Mirrors
#: the control plane's ``app.models.dns.DEFAULT_ALLOW_RECURSION``.
DEFAULT_ALLOW_RECURSION = (
    "localhost",
    "localnets",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "fe80::/10",
)
_AML_BUILTINS = frozenset({"any", "none", "localhost", "localnets"})


def _aml_element_ok(entry: str, acl_names: Collection[str]) -> bool:
    """Whether ``entry`` is an element named-checkconf will accept here."""
    if not _AML_ELEMENT_RE.match(entry):
        return False
    body = entry.lstrip("!").strip()
    if "%" in body:
        return False
    if body.lower().startswith("key ") or body.lower() in _AML_BUILTINS:
        return True
    try:
        ipaddress.ip_network(body, strict=False)
        return True
    except ValueError:
        pass
    # A bare name is an ACL reference: it must be defined in this bundle, or
    # named-checkconf fails on the undefined symbol.
    return body in acl_names


def _render_allow_recursion(
    opts: dict[str, Any], acls: list[dict[str, Any]] | None = None
) -> str:
    """The ``allow-recursion`` line for ``options {}`` (#1786, #1817), or ``""``.

    Rendered literally. Recursion off renders no line (``recursion no;``).
    The stored default is local + private networks
    (``DEFAULT_ALLOW_RECURSION``), so a group nobody configured is not an open
    resolver; an explicit ``any`` renders ``any`` and really opens recursion.
    A key absent from the bundle (an older control plane) takes the default
    too. An empty list renders ``none``: the API saves a blank field as the
    default, so an empty list only reaches here from a row written around it,
    and omitting the line would fall back to ``allow-query`` (``any`` by
    default, ``bin/named/server.c``), i.e. open. Fail closed.

    Elements named-checkconf would refuse (a malformed value, an ACL not
    defined in this bundle) are dropped; if none survive the line is ``none``,
    never omitted.
    """
    if not opts.get("recursion_enabled", True):
        return ""
    stored = opts.get("allow_recursion")
    if stored is None:
        stored = list(DEFAULT_ALLOW_RECURSION)
    raw = [str(e).strip() for e in stored if str(e).strip()]
    acl_names = {str(a.get("name") or "").strip() for a in acls or []}
    kept: list[str] = []
    for entry in raw:
        if _aml_element_ok(entry, acl_names):
            kept.append(entry)
        else:
            log.warning("bind9_allow_recursion_entry_dropped", entry=entry)
    if not kept:
        # Fail closed, as the Technitium agent does (#1761).
        kept = ["none"]
    return f"    allow-recursion {{ {'; '.join(kept)}; }};\n"


def _render_allow_query_cache(
    opts: dict[str, Any], acls: list[dict[str, Any]] | None = None
) -> str:
    """The group-level ``allow-query-cache`` line (#2264), or ``""``.

    The control plane ships the key only when the operator set something other
    than the stored default; absent renders nothing, so BIND keeps its own
    default and an untouched group's named.conf is byte-identical. Elements
    named-checkconf would refuse are dropped; if none survive the line is
    ``none`` (fail closed: this setting exists to narrow cache access).
    """
    stored = opts.get("allow_query_cache")
    if stored is None:
        return ""
    acl_names = {str(a.get("name") or "").strip() for a in acls or []}
    kept: list[str] = []
    for entry in (str(e).strip() for e in stored if str(e).strip()):
        if _aml_element_ok(entry, acl_names):
            kept.append(entry)
        else:
            log.warning("bind9_allow_query_cache_entry_dropped", entry=entry)
    if not kept:
        kept = ["none"]
    return f"    allow-query-cache {{ {'; '.join(kept)}; }};\n"


_TRUST_ANCHOR_LABEL = r"[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
_TRUST_ANCHOR_NAME_RE = re.compile(
    rf"^(\.|{_TRUST_ANCHOR_LABEL}(\.{_TRUST_ANCHOR_LABEL})*\.?)$"
)
_TRUST_ANCHOR_KEY_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def _render_trust_anchors(anchors: Any) -> str:
    """Top-level ``trust-anchors { ... };`` statement (#2266), or ``""``.

    DNSKEY anchors only, which is all the control plane stores: ``static-key``
    for a fixed key, ``initial-key`` for one BIND then maintains by RFC 5011.
    Flags are always 257 (a KSK; the only kind an anchor is) and protocol 3.
    ``key_tag`` is not part of BIND's syntax. Without this the options API's
    anchors were stored and never reached named, so ``dnssec-validation yes``
    validated nothing.

    An entry that would not parse is skipped with a warning rather than
    rendered: one bad line makes ``named-checkconf`` reject the whole file and
    the group stops converging. Empty input renders nothing, so a group with
    no anchors keeps a byte-identical named.conf.
    """
    lines: list[str] = []
    for ta in anchors or []:
        if not isinstance(ta, dict):
            continue
        name = str(ta.get("zone_name") or "").strip()
        key = "".join(str(ta.get("public_key") or "").split())
        try:
            alg = int(ta.get("algorithm"))
        except (TypeError, ValueError):
            alg = 0
        if not (
            _TRUST_ANCHOR_NAME_RE.match(name)
            and _TRUST_ANCHOR_KEY_RE.match(key)
            and 1 <= alg <= 255
        ):
            log.warning("bind9_trust_anchor_skipped_invalid", zone=name)
            continue
        kind = "initial-key" if ta.get("is_initial_key", True) else "static-key"
        lines.append(f'    "{name}" {kind} 257 3 {alg} "{key}";\n')
    if not lines:
        return ""
    return "trust-anchors {\n" + "".join(lines) + "};\n"


def _ensure_health_key(path: Path, name: str) -> None:
    """Create the TSIG key file ``path`` unless a valid one for ``name`` is there.

    Stable across renders (the probe signs with it and named reads it), 0600,
    written atomically so it is never visible half-written or world-readable."""
    try:
        text = path.read_text()
        if f'key "{name}"' in text and _HEALTH_KEY_SECRET.search(text):
            return
    except OSError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    secret = base64.b64encode(os.urandom(32)).decode()
    payload = f'key "{name}" {{ algorithm hmac-sha256; secret "{secret}"; }};\n'
    tmp = path.with_name(path.name + ".new")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, payload.encode())
    finally:
        os.close(fd)
    tmp.replace(path)


class Bind9Driver(DriverBase):
    rendered_dir_name = "rendered"
    # #6011 — zone → CSK algorithm, for the zones the last render kept on a
    # transition policy. Replaced whole by each render.
    _csk_moves: dict[str, str] = {}
    # #6139 — the zone files the current render has BIND sign; and, at a
    # start, the last serial known to have been served signed, by zone file.
    # Both replaced whole.
    _signed_rels: set[str] | frozenset[str] = frozenset()
    _signed_floor: dict[str, int] = {}  # noqa: RUF012
    #: Records the current render left out because their rdata does not parse
    #: (#2510), one ``"<zone>: …"`` line each; surfaced via ``refused_zones``.
    _skipped_records: set[str] | None = None
    #: Per staged dynamic zone file, the RRsets of its render that are all
    #: ingest mirrors (``learned`` in the bundle, #2850): for these named's
    #: copy wins at the carry (``_carry_zone``).
    _learned_rrsets: dict[str, set[str]] | None = None
    #: Rendered paths (``zones/<view>/<zone>.db``) of the zones the last verify
    #: found named had not loaded (#4080). Kept across applies: the retry after
    #: a failed verify has to check them again though their bytes did not
    #: change, and must render an RPZ one afresh rather than reuse the file
    #: named could not load.
    _unloaded_zones: set[str] = set()
    #: Signed zone files this process has checked against their longest TTL
    #: and passed (#6541); one not here is checked though nothing changed.
    _ttl_checked: frozenset[str] = frozenset()
    #: Zones the last render left unsigned for their TTLs (#6541).
    _unsigned_zones: frozenset[str] = frozenset()

    # ── Render / validate / swap ────────────────────────────────────────────

    #: Zones the last render could not write a file for, because a file name
    #: the zone needs is longer than the file system allows (#3672). Held back
    #: like a zone named-checkzone refuses: not served, everything else applies.
    _unwritable_zones: tuple[HeldZone, ...] = ()
    #: ``{zone file (relative): check-names mode}`` for the zones that set one,
    #: re-filled by every render; ``named-checkzone`` is run with it (#3582).
    _zone_check_names: dict[str, str] | None = None
    #: ``{staged zone file: reason}`` for the zones whose render holds more
    #: records of one type at one name than the zone's ``max-records-per-type``
    #: allows; re-filled by every render and read by the zone check (#3582).
    _over_limit_zones: dict[str, str] | None = None
    #: ``{zone file (relative): max-records-per-type}`` for the zones that set
    #: one, re-filled by every render.
    _zone_max_records: dict[str, Any] | None = None

    def render(self, bundle: dict[str, Any]) -> None:
        bundle = _deny_zone_losses(_without_zone_indexes(bundle))
        self._skipped_records = set()
        self._unwritable_zones = ()
        self._zone_check_names = {}
        self._zone_max_records = {}
        self._over_limit_zones = {}
        self._learned_rrsets = {}
        # The RPZ zones this render makes dynamic, by file (#4191).
        self._rpz_update_keys = {}
        # A new render may grant the SOA where the last one did not (#2835).
        self._soa_refused_zones: set[str] = set()
        # What each zone's apex is computed from, re-filled by this render
        # (#2835, D5): lines collected here, kept as ONE bytes object below.
        self._apex_lines: list[str] = []
        self._apex_overlay: dict[str, dict[str, Any]] = {}
        # #4065 — the secondary / stub zones named holds transferred copies of:
        # what ``periodic_served_serials`` re-reads, since a transfer moves
        # their serial with no render and no change to the bundle.
        self._rendered_secondaries: list[str] = sorted(
            {
                str(z.get("name") or "").rstrip(".").lower()
                for z in (bundle.get("zones") or [])
                if z.get("type", "primary") in {"secondary", "slave", "stub"}
                and str(z.get("name") or "").rstrip(".")
            }
        )
        try:
            self._render(bundle)
            # #2223 — state that outlives the poll must not be a web of small
            # objects allocated in among the bundle's: one survivor pins its
            # whole allocator arena. A single bytes is allocated outside them.
            self._apex_blob = ("\n" + "\n".join(self._apex_lines) + "\n").encode()
        finally:
            self._apex_lines = []
            # Reported as a partial apply by the sync loop (#2510); sorted so
            # the report is the same whatever order views rendered in.
            self._refused_zones = tuple(sorted(self._skipped_records or ()))

    def _render(self, bundle: dict[str, Any]) -> None:
        new_dir = self.state_dir / "rendered.new"
        if new_dir.exists():
            shutil.rmtree(new_dir)
        (new_dir / "zones").mkdir(parents=True)
        _migrate_nested_zone_files(
            self.state_dir / self.rendered_dir_name,
            [str(z.get("name") or "") for z in (bundle.get("zones") or [])],
        )
        # The zone files this render wrote for primary zones (#2864): the
        # ones whose serial an agent start must keep from going backwards.
        self._primary_rels: set[str] = set()
        # ...and those of them it has BIND sign (#6139).
        self._signed_rels = set()

        opts = bundle.get("options", {})
        forwarders = _safe_conf_entries(opts.get("forwarders"), server=True)
        recursion = "yes" if opts.get("recursion_enabled", True) else "no"
        allow_query = "; ".join(_safe_match_list(opts.get("allow_query")) or ["any"])
        # The group's own setting, blocklists or not (#3563). This used to be
        # forced to ``no`` whenever a blocklist was attached, on the claim that
        # BIND SERVFAILs a DO=1 query for a blocked signed name even with
        # ``break-dnssec yes``. It does not: ``break-dnssec yes`` (rendered on
        # every response-policy below) applies the rewrite regardless of DO,
        # and the override only turned validation off for every UNblocked name
        # while Settings still showed it on. Proven against a live named by
        # tests/live_rpz_dnssec_check.py.
        dnssec = opts.get("dnssec_validation", "auto")
        # Encrypted transports (issue #50). ``has_cert`` gates the listeners
        # on cert material actually being present in the bundle, not just on
        # the operator's intent flag — see _render_tls_statements.
        tls_cert = bundle.get("tls_cert") or None
        has_cert = bool(
            isinstance(tls_cert, dict)
            and tls_cert.get("cert_pem")
            and tls_cert.get("key_pem")
        )
        if (opts.get("dot_enabled") or opts.get("doh_enabled")) and not has_cert:
            log.warning(
                "bind9_encrypted_listener_skipped_no_cert",
                dot_enabled=bool(opts.get("dot_enabled")),
                doh_enabled=bool(opts.get("doh_enabled")),
            )

        fwd_block = ""
        if forwarders:
            fwd_block = "    forwarders {{ {fs}; }};\n".format(
                fs="; ".join(_format_forwarder(str(f), opts) for f in forwarders)
            )
            # ``forward only`` means "never fall back to recursing yourself".
            # It was settable, persisted and shipped in the bundle, but no
            # ``forward`` statement was ever rendered — so BIND used its own
            # default (``first``) and an operator who chose ``only`` silently
            # got the opposite. That matters beyond tidiness: ``only`` is how
            # you force every query through a filtering upstream, and
            # ``first`` lets queries leak straight past it on any upstream
            # hiccup.
            #
            # Emitted only for ``only``, because ``first`` IS BIND's default
            # — rendering it explicitly would change named.conf on every
            # install that has forwarders and reload BIND for no behaviour
            # change. Found by the #899 audit for stored-but-never-rendered
            # fields, same class as allow-transfer (#734) and named ACLs.
            if str(opts.get("forward_policy", "first")).lower() == "only":
                fwd_block += "    forward only;\n"

        tsig_keys = _dedupe_key_names(_renderable_tsig_keys(bundle.get("tsig_keys") or []))
        tsig_key_name = tsig_keys[0]["name"] if tsig_keys else None
        # #3568 — a secondary's ``primaries`` entry may sign with any key of
        # the bundle; look it up the way BIND compares names.
        tsig_key_names = {
            str(k["name"]).rstrip(".").lower(): str(k["name"]) for k in tsig_keys
        }
        # #2835 — the control plane marks its own group key; only that one
        # may write the SOA under ``update-policy``.
        loopback_owned = bool(tsig_keys and tsig_keys[0].get("loopback"))
        # Derived from ``state_dir``, not hardcoded (#920). AGENT_STATE_DIR is
        # an honoured override and every other path the config points at —
        # zone files, rndc.key, the DoT/DoH cert — is already built from it.
        # This one was the exception, so a non-default state dir wrote the key
        # file to one place and told named to read another. If some file
        # happened to exist at the default path, ``named-checkconf`` passed
        # and the apply reported ok while named held a stale key set — a TSIG
        # transfer then fails BADKEY with nothing anywhere reporting a problem.
        tsig_include = (
            f'include "{self.state_dir / self.rendered_dir_name / "tsig" / "ddns.key"}";\n'
            if tsig_keys
            else ""
        )

        # Split-horizon (issue #24): when the group defines views, every
        # zone — and every RPZ/response-policy — lives INSIDE a
        # ``view { match-clients … }`` block. BIND9 forbids mixing
        # top-level zones with views, so the global response-policy below
        # is only emitted in the no-views path; with views it's rendered
        # per-view further down.
        views = bundle.get("views") or []
        has_views = bool(views)
        # #2835 — ``periodic_served_serials`` reads only a group without views.
        self._rendered_has_views = has_views
        # The keys that let the control plane's own transfers select a view
        # (#920). Their own file and include, beside ddns.key rather than in
        # it: ddns.key's FIRST key is the loopback identity the record-op path
        # and the ingest worker sign with, and nothing here may ever displace
        # it. Defined at global scope, above every view that names them.
        view_keys = (
            {
                vname: k
                for vname, k in _view_transfer_keys(views).items()
                if _renderable_tsig_keys([k])
            }
            if has_views
            else {}
        )
        if view_keys:
            tsig_include += f'include "{self.state_dir / self.rendered_dir_name / "tsig" / "view-transfer.key"}";\n'
        # #5596 — one health key per named view, defined at global scope above
        # the views that name them.
        health_keys: dict[str, str] = {}
        health_files: list[Path] = []
        if has_views:
            for n, view in enumerate(v for v in views if v.get("name")):
                kname = _HEALTH_KEY_NAME.format(n=n + 1)
                kfile = self.state_dir / HEALTH_KEYS_DIR_NAME / f"{n + 1}.key"
                _ensure_health_key(kfile, kname)
                health_keys[view["name"]] = kname
                health_files.append(kfile)
                tsig_include += f'include "{kfile}";\n'
        # Server-wide transfer policy (issue #734). Rendered once here so it
        # covers every zone type — primary, secondary, stub, RPZ — and so the
        # control plane can read any zone this server serves. A zone with its
        # own ``allow_transfer`` override emits its own clause below, which
        # BIND lets shadow this one entirely. The view keys are granted with
        # the rest: selecting a view is only half a transfer.
        key_grants = _transfer_key_grants([*tsig_keys, *view_keys.values()])
        # #3568 — XFR-over-TLS only while the DoT listener it rides on is
        # rendered; without a certificate the group falls back to plain
        # transfers rather than to none.
        xfer_tls_only = bool(opts.get("allow_transfer_tls_only")) and _dot_listener_active(
            opts, has_cert
        )
        allow_transfer_opt = _render_allow_transfer(
            opts.get("allow_transfer"), key_grants, xfer_tls_only
        )

        def _rpz_key(view: str | None) -> dict[str, Any] | None:
            """The key an RPZ zone of ``view`` takes RFC 2136 updates from
            (#4191): the view's transfer key, which selects exactly that view
            from loopback, or without views the group's loopback key. None
            leaves the zone static, as it always was: every change reloads."""
            if has_views:
                return view_keys.get(view or "")
            return tsig_keys[0] if tsig_keys else None

        def _rpz_policy_zone(bl: dict[str, Any], view: str | None) -> str:
            """One ``zone`` element of a ``response-policy`` clause. A dynamic
            zone also gets ``min-update-interval 0``: named applies an update
            to its policy summary at most once per interval, default 60 s
            (measured on 9.20: a name added by update was not blocked for ~50
            s), where a reload applies the whole zone at once."""
            name = bl["rpz_zone_name"].rstrip(".")
            return (
                f'zone "{name}"'
                + _rpz_zone_option_tokens(bl.get("rpz_options"))
                + (" min-update-interval 0" if _rpz_key(view) else "")
            )

        # Response-policy block needs to list every RPZ zone we're about to
        # declare, otherwise BIND9 won't consult them on lookups.
        blocklists = bundle.get("blocklists") or []
        response_policy_block = ""
        if blocklists and not has_views:
            zones_list = "; ".join(_rpz_policy_zone(bl, None) for bl in blocklists)
            # break-dnssec lets RPZ rewrite answers for DNSSEC-signed names to
            # clients that set DO=1 too; with ``no``, BIND serves those clients
            # the real signed answer, so the block would not apply to them.
            # Validation of every other name is unaffected (#3563).
            # qname-wait-recurse no (#2427): BIND's default (yes) resolves the
            # qname first and does not rewrite a failed lookup, so a blocked
            # name whose upstream is dead answered SERVFAIL after ~10 s instead
            # of the policy answer. A blocklist wants the opposite.
            # servfail-until-ready (#4064): named answers while a large policy
            # zone is still loading in the background, so for the first
            # seconds after every start a blocked name resolved normally.
            # With it, named SERVFAILs until the zones have loaded; a zone
            # that fails to load counts as settled, so a broken one cannot
            # keep named from serving.
            response_policy_block = (
                f"    response-policy {{ {zones_list}; }} "
                f"{_RPZ_POLICY_OPTIONS};\n"
            )

        logging_block = _render_logging_block(opts)
        conf = NAMED_CONF_SKELETON.format(
            recursion=recursion,
            allow_recursion=_render_allow_recursion(opts, bundle.get("acls")),
            allow_query=allow_query,
            allow_query_cache=_render_allow_query_cache(opts, bundle.get("acls")),
            allow_transfer=allow_transfer_opt.rstrip(),
            blackhole=_render_blackhole(opts),
            update_forwarding=_render_update_forwarding(opts),
            dnssec=dnssec,
            # #5976: BIND defaults to yes (RFC 8145 ``_ta-`` queries toward
            # the root). The key is shipped only when the group opts in.
            trust_anchor_telemetry="yes" if opts.get("trust_anchor_telemetry") else "no",
            forwarders=fwd_block,
            notify_block=_render_notify_block(opts),
            response_policy=response_policy_block,
            rate_limit=_render_rate_limit_block(opts),
            telemetry=_render_telemetry_options(bundle),
            max_cache_size=_render_max_cache_size(
                caches=_resolver_cache_count(bundle),
                group_value=opts.get("max_cache_size"),
            ),
            query_log=_render_query_log_option(opts),
            response_log=_render_response_log_option(opts),
            logging_block=logging_block,
            tsig_include=tsig_include,
            acl_statements=_render_acl_statements(bundle.get("acls")),
            tls_statements=(
                _render_tls_statements(opts, self.state_dir, has_cert)
                + _render_zone_tls_statements(bundle.get("zones"), bundle.get("views"), opts)
            ),
            encrypted_listeners=_render_encrypted_listeners(opts, has_cert),
        )

        # Explicit controls block keyed off the agent-generated rndc.key
        # (written by the entrypoint at first boot). Without this, BIND9
        # auto-generates an in-memory rndc key that doesn't match the
        # on-disk file, so `rndc reconfig` + the rndc-status pusher both
        # fail with "bad auth". The same key lives on disk under
        # state_dir/rndc.key with an `rndc.conf` wrapper the agent uses
        # for every CLI invocation.
        rndc_key_path = self.state_dir / "rndc.key"
        if rndc_key_path.exists():
            conf += (
                f'include "{rndc_key_path}";\n'
                "controls {\n"
                "    inet 127.0.0.1 port 953 allow { 127.0.0.1; } "
                'keys { "spatium-rndc"; };\n'
                "};\n"
            )

        # DNSSEC signing policies (issue #49). Custom policies referenced by
        # a signed zone render as top-level ``dnssec-policy { ... }`` blocks;
        # BIND's built-in "default" needs none. The key-directory above is
        # where BIND auto-generates + rotates the private keys.
        conf += _render_dnssec_policies(bundle.get("dnssec_policies") or [])
        conf += self._render_csk_moves(bundle)
        conf += _render_trust_anchors(opts.get("trust_anchors"))

        # ``(zone, kind, detail)`` from every zone file written below — logged
        # once, aggregated, after the loop (issue #1153).
        apex_notes: list[tuple[str, str, str]] = []

        def _zone_stanza(zone: dict[str, Any], file_prefix: str) -> str:
            """Build one ``zone "..." { ... };`` and write its zone file.

            ``file_prefix`` namespaces the on-disk file (e.g.
            ``"internal/"``) so the SAME zone name served from multiple
            views doesn't clobber files (issue #24). Returns "" for a
            zone that shouldn't be emitted (forward zone w/o upstreams).
            """
            zname = zone.get("name") or ""
            if not zname:
                return ""
            if not _zone_name_renderable(zname):
                # Never interpolated into named.conf or a file path: a name
                # with quotes, braces, ``;``, whitespace or a ``..`` segment
                # would otherwise rewrite the config or escape ``zones/``.
                log.warning("bind9_zone_skipped_invalid_name", zone=repr(zname))
                return ""
            zone_type = zone.get("type", "primary")
            # Forward zones: just a forwarders block, no file / allow-update.
            # The transport is the ZONE's own (#2121), not the group's: the
            # group's ``forward_transport`` applies to its resolver
            # forwarders only. Inheriting it sent DoT to plain-DNS upstreams
            # like Tailscale's 100.100.100.100, validated against the group
            # provider's certificate name, and the zone SERVFAILed.
            if zone_type == "forward":
                fwds, _tls_host, refusal = _bind_zone_forwarders(
                    _screened_forwarders(zone)
                )
                if refusal:
                    # Skipped rather than downgraded to plain DNS or to
                    # unverified TLS, neither of which the operator chose.
                    log.warning(
                        "bind9_forward_zone_skipped", zone=zname, reason=refusal
                    )
                    return ""
                if not fwds:
                    return ""
                policy = "only" if bool(zone.get("forward_only", True)) else "first"
                return (
                    f'zone "{zname}" {{ type forward; forward {policy}; '
                    f'forwarders {{ {"; ".join(fwds)}; }}; }};\n'
                )
            # Secondary / stub zones (issue #336): the daemon AXFRs the zone
            # from the configured masters, so we emit no zone file (BIND
            # writes it on first transfer) and a ``masters { <ip> [port
            # <n>] [key <k>] [tls <t>]; … };`` clause. Without masters, ``named-checkconf``
            # rejects the stanza, so a misconfigured zone (no masters) is
            # simply skipped rather than poisoning the whole config.
            if zone_type in {"secondary", "slave", "stub"}:
                masters = _safe_conf_entries(zone.get("masters"), server=True)
                if not masters:
                    log.warning("bind9_secondary_zone_no_masters_skipped", zone=zname)
                    return ""
                rel_zfile = f"zones/{file_prefix}{_zone_fname(zname.rstrip('.'))}.db"
                abs_zfile = self.state_dir / self.rendered_dir_name / rel_zfile
                bind_type = "stub" if zone_type == "stub" else "slave"
                master_opts = zone.get("master_options") or {}
                masters_clause = "; ".join(
                    _format_master(m, master_opts.get(m), tsig_key_names) for m in masters
                )
                return (
                    f'zone "{zname}" {{ type {bind_type}; file "{abs_zfile}"; '
                    f"masters {{ {masters_clause}; }}; "
                    f"{_zone_statistics_clause(zone)}"
                    f"{_zone_notify_clauses(zone)}"
                    f"{_zone_update_forwarding_clause(zone) if bind_type == 'slave' else ''}"
                    f"{_zone_limit_clauses(zone)}}};\n"
                )
            # Relative path inside the rendered tree; absolute path written
            # into named.conf so BIND9 doesn't resolve against its
            # `directory` (/var/cache/bind, not our rendered tree).
            rel_zfile = f"zones/{file_prefix}{_zone_fname(zname.rstrip('.'))}.db"
            abs_zfile = self.state_dir / self.rendered_dir_name / rel_zfile
            # The checker must judge the file as named will load it (#3582).
            mode = _zone_check_names_mode(zone)
            if mode is not None:
                if self._zone_check_names is None:
                    self._zone_check_names = {}
                self._zone_check_names[rel_zfile] = mode
            limit = zone.get("max_records_per_type")
            if limit is not None:
                if self._zone_max_records is None:
                    self._zone_max_records = {}
                self._zone_max_records[rel_zfile] = limit
            # Coarse allow-update (IP + TSIG) unless the ACL needs the
            # fine-grained update-policy path (name-scope / per-type / deny).
            if _zone_needs_update_policy(zone):
                update_clause = _render_update_policy(
                    zone, tsig_key_name, grant_soa=loopback_owned
                )
            else:
                update_clause = _render_allow_update(zone, tsig_key_name)
            # Transfer policy (issues #641 + #734). The key grant that makes
            # ingest-back and the drift report work now lives in the options
            # block above, so it covers every zone rather than only dynamic
            # ones — a static zone is still a zone the control plane has to be
            # able to read, and static zones are most of them.
            #
            # A per-zone clause is emitted only when the operator set
            # ``DNSZone.allow_transfer``, because BIND lets a zone-level
            # ``allow-transfer`` shadow the options one completely. The key
            # grants are re-added here so that override can widen or narrow
            # who else may transfer without ever locking out the control
            # plane — which would silently break drift, and look exactly like
            # the bug this replaced.
            zone_xfer_acl = zone.get("allow_transfer")
            allow_transfer = (
                _render_allow_transfer(zone_xfer_acl, key_grants, xfer_tls_only)
                if zone_xfer_acl is not None
                else ""
            )
            # DNSSEC inline-signing (issue #49): primary zones with signing on
            # reference a dnssec-policy + enable inline-signing; BIND
            # auto-generates keys in key-directory + signs on load.
            dnssec_clause = ""
            if zone.get("dnssec_enabled"):
                pol = zone.get("dnssec_policy_name") or "default"
                if _zone_key_name(zname) in self._csk_moves:
                    pol = _CSK_MOVE_PREFIX + pol
                dnssec_clause = f'dnssec-policy "{pol}"; inline-signing yes; '
            self._primary_rels.add(rel_zfile)
            signed = bool(zone.get("dnssec_enabled"))
            if signed:
                self._signed_rels.add(rel_zfile)
            if signed and not _key_files_fit(zname):
                # Checked first: it bites at a shorter name than the journal.
                self._hold_unwritable(
                    new_dir / rel_zfile, zname, file_prefix, _key_file_refusal(zname)
                )
            elif not _named_files_fit(new_dir / rel_zfile, signed):
                self._hold_unwritable(new_dir / rel_zfile, zname, file_prefix)
            else:
                try:
                    for kind, detail in self._write_zone_file(
                        new_dir / rel_zfile, zone
                    ):
                        apex_notes.append((zname.rstrip("."), kind, detail))
                except OSError as exc:
                    if not _name_too_long(exc):
                        raise
                    self._hold_unwritable(new_dir / rel_zfile, zname, file_prefix)
            return (
                f'zone "{zname}" {{ type master; file "{abs_zfile}"; '
                f"{_zone_statistics_clause(zone)}"
                f"{update_clause}{allow_transfer}{dnssec_clause}"
                f"{_zone_notify_clauses(zone)}{_zone_limit_clauses(zone)}}};\n"
            )

        def _rpz_stanza(bl: dict[str, Any], file_prefix: str) -> str:
            """Build an RPZ ``zone "..." { ... };`` and write its file.

            Entries render as RPZ policy records: nxdomain → CNAME .,
            sinkhole → A + AAAA local data (#2124), redirect → CNAME
            <target>. or A/AAAA, exceptions → CNAME rpz-passthru.
            """
            zname = bl["rpz_zone_name"]
            rel = f"zones/{file_prefix}{_zone_fname(zname.rstrip('.'))}.db"
            abs_zfile = self.state_dir / self.rendered_dir_name / rel
            # Dynamic for the agent's own key only (#4191), so a small list
            # change can go to named as RFC 2136 updates; nothing else may
            # write the zone.
            rpz_key = _rpz_key(file_prefix.rstrip("/") or None)
            update_clause = ""
            if rpz_key:
                update_clause = f'allow-update {{ key "{rpz_key["name"]}"; }}; '
                self._rpz_update_keys[rel] = (
                    rpz_key["name"],
                    rpz_key["secret"],
                    rpz_key.get("algorithm", "hmac-sha256"),
                )
            try:
                if _named_files_fit(new_dir / rel, False):
                    self._place_rpz_zone_file(new_dir / rel, bl, rel)
                else:
                    self._hold_unwritable(new_dir / rel, zname, file_prefix)
            except OSError as exc:
                if not _name_too_long(exc):
                    raise
                self._hold_unwritable(new_dir / rel, zname, file_prefix)
            return (
                f'zone "{zname}" {{ type master; file "{abs_zfile}"; '
                f"{update_clause}allow-query {{ localhost; }}; }};\n"
            )

        def _health_stanza(view_zone_names: Collection[str]) -> str:
            """The #5596 readiness zone, or nothing where an operator zone of
            the same name already sits in this scope (it is then theirs)."""
            if HEALTH_ZONE.rstrip(".") in {
                str(n).rstrip(".").lower() for n in view_zone_names
            }:
                log.warning("bind9_health_zone_name_taken", zone=HEALTH_ZONE)
                return ""
            hdir = new_dir / HEALTH_DIR_NAME
            hdir.mkdir(exist_ok=True)
            (hdir / HEALTH_FILE_NAME).write_text(_HEALTH_ZONE_TEXT)
            hfile = (
                self.state_dir / self.rendered_dir_name / HEALTH_DIR_NAME / HEALTH_FILE_NAME
            )
            return (
                f'zone "{HEALTH_ZONE}" {{ type master; file "{hfile}"; '
                "allow-query { localhost; }; allow-transfer { none; }; "
                "notify no; };\n"
            )

        def _indent(text: str, spaces: int = 4) -> str:
            pad = " " * spaces
            return "".join(
                (pad + ln if ln.strip() else ln)
                for ln in text.splitlines(keepends=True)
            )

        if has_views:
            # Split-horizon (issue #24): every zone + RPZ lives inside its
            # view block. Per-view blocklists land only in their own view;
            # a group-level one (view_name=None) only in a view that has no
            # zone of its own (#1706). Files are namespaced per view (zones/<view>/...) so
            # identical zone names across views don't collide. Views are
            # already ordered low→high by the control plane for first-match
            # precedence, and that order is never changed here: it is what
            # decides which view a client lands in.
            #
            # #3551 — a zone whose copy in this view would render exactly as
            # in an EARLIER view is loaded once, in that earlier view, and
            # referenced here with ``in-view``. BIND needs the defining view
            # above the referencing one, which picking the first view to hold
            # the copy guarantees without reordering anything. Only the
            # defining view gets a file, so everything that walks the rendered
            # tree (freeze/thaw, reload, serial reads, held zones) addresses
            # the one zone named actually holds. RPZ zones are NOT shared:
            # BIND refuses a response-policy zone defined by ``in-view``
            # ("is not a primary or secondary zone"), so each view using a
            # list still loads its own copy.
            global_bls = [bl for bl in blocklists if bl.get("view_name") is None]
            # zone name -> {share key: defining view}
            defined_in: dict[str, dict[str, str]] = {}
            # The tree this render replaces: what named serves now. A pair of
            # copies whose live data differs beyond the render does not start
            # sharing (``_share_would_merge``).
            live_tree = self._last_tree()
            live_in_view = _in_view_map(live_tree)
            for view in views:
                vname = view.get("name") or ""
                if not vname:
                    continue
                own_health = health_keys.get(vname)
                match_clients = _render_match_clients(
                    view,
                    view_keys,
                    (own_health, [k for v, k in health_keys.items() if v != vname])
                    if own_health
                    else None,
                )
                # Defence in depth: ``allow-recursion`` is rendered in
                # ``options {}`` only, and not at all when recursion is off, so
                # a view left on there would fall back to ``allow-query``
                # (open). A bundle from an older control plane may still carry
                # ``recursion: true`` per view; the options-level switch wins.
                recursion_v = (
                    "yes"
                    if view.get("recursion", True) and opts.get("recursion_enabled", True)
                    else "no"
                )
                own_bls = [bl for bl in blocklists if bl.get("view_name") == vname]
                # #1706 — a view's own zone already folds in the group's
                # lists, so the group zone behind it would load the same
                # entries a second time. Only a view with no zone of its own
                # falls back to the group zone.
                view_bls = own_bls if own_bls else list(global_bls)
                body = ""
                if view_bls:
                    zlist = "; ".join(_rpz_policy_zone(bl, vname) for bl in view_bls)
                    body += (
                        f"response-policy {{ {zlist}; }} "
                        f"{_RPZ_POLICY_OPTIONS};\n"
                    )
                for zone in bundle.get("zones", []):
                    if zone.get("view_name") != vname:
                        continue
                    share = _view_share_key(
                        zone, view, foreign_loopback=bool(tsig_keys) and not loopback_owned
                    )
                    zname = zone.get("name") or ""
                    if share is not None:
                        owner = defined_in.get(zname, {}).get(share)
                        if owner is not None and _share_would_merge(
                            live_tree,
                            live_in_view,
                            zname.rstrip("."),
                            vname,
                            owner,
                            new_dir / _zone_rel(zname.rstrip("."), owner),
                        ):
                            log.info(
                                "bind9_view_zone_not_shared",
                                zone=zname,
                                view=vname,
                                defining_view=owner,
                                reason="a live copy holds RFC 2136 records "
                                "the render does not; each view keeps its own",
                            )
                            owner = None
                        if owner is not None:
                            body += f'zone "{zname}" {{ in-view "{owner}"; }};\n'
                            continue
                    stanza = _zone_stanza(zone, f"{vname}/")
                    # A copy that rendered nothing (a secondary with no
                    # masters) defines nothing a later view could reference.
                    if share is not None and stanza:
                        defined_in.setdefault(zname, {}).setdefault(share, vname)
                        # A static copy kept as it was: whatever named held of
                        # it beyond a render, it still holds (#3632).
                        rel = _zone_rel(zname.rstrip("."), vname)
                        live_copy = live_tree / rel
                        if _may_hold_unrendered(live_copy) and _same_file_bytes(
                            new_dir / rel, live_copy
                        ):
                            _unrendered_marker(new_dir / rel).touch()
                    body += stanza
                body += _health_stanza(
                    [z.get("name") or "" for z in bundle.get("zones", []) if z.get("view_name") == vname]
                )
                for bl in view_bls:
                    body += _rpz_stanza(bl, f"{vname}/")
                md = _safe_match_list(view.get("match_destinations"))
                # A view must match on BOTH lists, and BIND checks this one
                # with the request's key too — so a view the operator pinned
                # to one listen address admits its own transfer key here as
                # well, or the control plane (which dials whichever address
                # the server row names) is refused by the destination half.
                if md and vname in view_keys:
                    md = [f'key "{view_keys[vname]["name"]}"', *md]
                if md and own_health:
                    md = [f'key "{own_health}"', *md]
                md_line = (
                    f"    match-destinations {{ {'; '.join(md)}; }};\n" if md else ""
                )
                # #430 — per-view query ACLs. When the control plane sets
                # allow_query / allow_query_cache on a view, enforce it here;
                # a null/empty value inherits the server-options allow-query.
                aq = _safe_match_list(view.get("allow_query"))
                aq_line = (
                    f"    allow-query {{ {'; '.join(str(c) for c in aq)}; }};\n"
                    if aq
                    else ""
                )
                aqc = _safe_match_list(view.get("allow_query_cache"))
                aqc_line = (
                    f"    allow-query-cache {{ {'; '.join(str(c) for c in aqc)}; }};\n"
                    if aqc
                    else ""
                )
                # #3523 — the view's own default forwarders; none inherits the
                # group's from ``options {}``.
                fwd_text, _fwd_host = _view_forwarders(view, opts)
                fwd_lines = _indent(fwd_text) if fwd_text else ""
                # #4728 — rebinding protection for this view's recursive answers.
                deny_text = _view_deny_answers(view)
                deny_lines = _indent(deny_text) if deny_text else ""
                conf += (
                    f'view "{vname}" {{\n'
                    f"    match-clients {{ {match_clients}; }};\n"
                    f"{md_line}"
                    f"    recursion {recursion_v};\n"
                    f"{aq_line}"
                    f"{aqc_line}"
                    f"{fwd_lines}"
                    f"{deny_lines}"
                    f"{_indent(body)}"
                    f"}};\n"
                )
        else:
            for zone in bundle.get("zones", []):
                conf += _zone_stanza(zone, "")
            conf += _health_stanza([z.get("name") or "" for z in bundle.get("zones", [])])

            # BIND9 catalog zone (RFC 9432) — flat path only, producer only.
            # Catalog + views is an unsupported combo (views render their own
            # per-view zones; BIND9 forbids top-level zones alongside views),
            # so a group with views gets no catalog; the control plane warns
            # on the group (#3578). The catalog is the group's whole zone
            # inventory, so it is NOT world-readable: it carries the same
            # grant as the member zones, the group's TSIG keys plus the
            # operator's ``allow_transfer``, for transfers and for queries
            # (a secondary's SOA refresh check is a query, so
            # ``allow-query { none; }`` would stall it). Its own clause
            # overrides the options one, so it takes the TLS-only flag too,
            # or a key holder could fetch the inventory over plain TCP (#3568).
            catalog = bundle.get("catalog") or None
            if catalog and catalog.get("mode") == "producer":
                cname = catalog["zone_name"]
                rel = f"zones/{_zone_fname(cname.rstrip('.'))}.db"
                abs_zfile = self.state_dir / self.rendered_dir_name / rel
                conf += (
                    f'zone "{cname}" {{ type master; file "{abs_zfile}"; '
                    f"{_render_allow_transfer(opts.get('allow_transfer'), key_grants, xfer_tls_only)}"
                    f"{_render_allow_transfer(opts.get('allow_transfer'), key_grants, clause='allow-query')}"
                    "notify yes; };\n"
                )
                self._write_catalog_zone_file(new_dir / rel, catalog)
            elif catalog and catalog.get("mode") == "consumer":
                # #3764 — catalog zones are producer-only inside a group.
                # This agent already receives every zone of its group in its
                # own bundle, so consuming the catalog would load each member
                # zone a second time, and named then refuses the next
                # ``rndc reconfig`` ("zone … already exists"). Only a control
                # plane older than #3764 still sends a consumer block; render
                # nothing for it rather than a config that breaks on the next
                # zone add.
                log.warning(
                    "bind9_catalog_consumer_ignored",
                    zone=catalog.get("zone_name"),
                    reason="agent group members get every zone in their bundle",
                )

            for bl in blocklists:
                conf += _rpz_stanza(bl, "")

        _log_apex_notes(apex_notes)
        # Which zones were served the placeholder glue, kept in the tree so it
        # swaps with the config it describes; the ingest worker reads it so
        # it does not mirror the glue back as external data (#2841).
        (new_dir / PLACEHOLDER_GLUE_FILE).write_text(
            json.dumps(sorted({z for z, k, _ in apex_notes if k == "placeholder"}))
        )
        (new_dir / "named.conf").write_text(conf)
        _telemetry.write(new_dir, bundle)
        if health_files:
            (new_dir / HEALTH_INDEX_NAME).write_text(
                "".join(f"{f}\n" for f in health_files)
            )

        # TSIG keys — written to tsig/ddns.key (stable path). ALL keys in
        # the bundle are rendered as ``key {}`` blocks, not just the group
        # loopback key: operator-managed keys (DNSTSIGKey rows) can be
        # referenced from a zone's dynamic-update ACL (issue #641), and BIND
        # rejects an ``allow-update { key "X"; }`` that names an undefined
        # key. tsig_keys[0] is the group loopback key (control plane appends
        # it first); the rest are operator keys.
        # Issue #249 — atomic write so a crash between write_text +
        # chmod doesn't leave a world-readable secret on disk.
        # #2648 — staged under ``rendered.new/tsig`` with the rest of the
        # render, never at the live path: a bundle named-checkconf then
        # rejects used to leave these files already rewritten (the wrong
        # signing key for record ops, or a missing include on the next named
        # start). They go live, and are reverted, with the tree swap.
        if tsig_keys:
            self._write_key_file("ddns.key", tsig_keys)
        # The per-view transfer keys (#920), same atomic 0600 write. Simply
        # not staged once the bundle stops carrying them (the group lost its
        # views), so no secret outlives the config that needed it.
        if view_keys:
            self._write_key_file("view-transfer.key", list(view_keys.values()))

        # DoT / DoH listener cert (issue #50) — written to the stable
        # tls/ paths the ``tls`` statement above points at. Same atomic
        # 0600 write as the TSIG key: the private key must never exist
        # world-readable, not even for the window between create + chmod.
        #
        # Only the key is really secret, but both go through the same path
        # so a partially-written pair can't be picked up by a reload racing
        # this write.
        self._write_listener_cert(tls_cert if has_cert else None)

    def _write_key_file(self, filename: str, keys: list[dict[str, Any]]) -> None:
        """Stage ``key {}`` blocks at ``rendered.new/tsig/<filename>``, 0600.

        Created 0600 through ``os.open`` and renamed into place, so the
        secret is never on disk world-readable, not even between create and
        chmod (#249), and a reload racing the write reads the old file or the
        new one, never half of one.
        """
        tsig_dir = self.state_dir / "rendered.new" / "tsig"
        tsig_dir.mkdir(parents=True, exist_ok=True)
        path = tsig_dir / filename
        tmp = path.with_name(path.name + ".new")
        # Re-checked here so no caller can write an unvalidated stanza: a key
        # that fails is left out of the file rather than written malformed.
        payload = "".join(
            f'key "{k["name"]}" {{ algorithm {k.get("algorithm", "hmac-sha256")}; '
            f'secret "{k["secret"]}"; }};\n'
            for k in _renderable_tsig_keys(keys)
        )
        fd = os.open(
            str(tmp),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
            0o600,
        )
        try:
            os.write(fd, payload.encode())
        finally:
            os.close(fd)
        tmp.replace(path)

    def _write_listener_cert(self, tls_cert: dict[str, Any] | None) -> None:
        """Write (or remove) the DoT/DoH listener cert pair.

        ``None`` means no usable cert in the bundle — the listener was
        disabled, or the certificate row was deleted (the FK is ON DELETE
        SET NULL). Remove the pair rather than leaving it: a private key
        that outlives the feature that put it there is exactly the kind of
        thing that ends up in a backup or a hostPath snapshot long after
        anyone remembers it exists.

        Mirrors ``PowerDNSDriver._write_listener_cert``.
        """
        tls_dir = self.state_dir / TLS_DIR_NAME
        if tls_cert is None:
            for filename in (TLS_CERT_FILENAME, TLS_KEY_FILENAME):
                stale = tls_dir / filename
                if stale.exists():
                    stale.unlink()
            return

        tls_dir.mkdir(parents=True, exist_ok=True)
        for filename, material in (
            (TLS_CERT_FILENAME, str(tls_cert.get("cert_pem") or "")),
            (TLS_KEY_FILENAME, str(tls_cert.get("key_pem") or "")),
        ):
            dest = tls_dir / filename
            tmp = dest.with_suffix(dest.suffix + ".new")
            fd = os.open(
                str(tmp),
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                0o600,
            )
            try:
                os.write(fd, material.encode())
            finally:
                os.close(fd)
            tmp.replace(dest)

    def _write_catalog_zone_file(self, path: Path, catalog: dict[str, Any]) -> None:
        """Render a BIND9 catalog zone file per RFC 9432.

        Each member zone shows up as a synthetic label
        ``<sha1-of-wire-name>.zones.<catalog>``. The PTR record at that
        label points back to the member zone name. The mandatory
        ``version`` TXT at the apex pins the schema to "2" (the only
        version BIND9 accepts).

        SOA serial uses ``int(time.time())`` because the long-poll only
        delivers a fresh bundle when membership actually changes (the
        catalog block is in the structural ETag); the agent only re-
        renders on bundle change, so each render really is a different
        membership state and consumers will always pull.
        """
        path.parent.mkdir(parents=True, exist_ok=True)
        cname = (catalog.get("zone_name") or "").strip()
        if not cname:
            return
        members = catalog.get("members") or []
        serial = int(time.time())
        lines = [
            "$TTL 86400",
            f"@ IN SOA invalid. invalid. ( {serial} 86400 3600 86400 86400 )",
            "@ IN NS invalid.",
            'version IN TXT "2"',
        ]
        for m in members:
            zname = (m.get("zone_name") or "").strip()
            if not zname:
                continue
            text = zname.lower().rstrip(".")
            # RFC 9432 §4.1: hash is SHA-1 of the *wire-format* zone
            # name (each label prefixed with its length byte, root null
            # byte at the end).
            wire = (
                b"".join(
                    bytes([len(label)]) + label.encode("ascii")
                    for label in text.split(".")
                    if label
                )
                + b"\x00"
            )
            digest = hashlib.sha1(wire).hexdigest()
            text_with_dot = text + "." if text else "."
            lines.append(f"{digest}.zones IN PTR {text_with_dot}")
        path.write_text("\n".join(lines) + "\n")

    def _hold_unwritable(
        self, path: Path, zname: str, file_prefix: str, reason: str | None = None
    ) -> None:
        """Hold back a zone whose file, or a sidecar of it, cannot be named (#3672).

        Only a name too long comes here (an ``ENAMETOOLONG`` from the write,
        or a journal named could not name, :func:`_named_files_fit`): it is a
        property of the zone's name, so it fails the same way on every render
        and holding the zone back is the whole answer. Any other write error (a full disk) still fails the
        apply, since it is no verdict on one zone. The stanza stays in
        named.conf, as for a new zone named-checkzone refuses: named cannot
        load the missing file and answers SERVFAIL for the zone, rather than
        handing its names to recursion.
        """
        zone = zname.rstrip(".")
        view = file_prefix.rstrip("/") or None
        label = _zone_label(zone, view)
        # Whatever the write got as far as: a zone file without its sidecar
        # would be read as a render it is not.
        for staged in (path, _rpz_sidecar(path), _owned_sidecar(path)):
            _discard(staged, label)
        reason = reason or _file_name_refusal(zone)
        log.warning("bind9_zone_file_name_too_long", zone=label, reason=reason)
        self._unwritable_zones = (
            *self._unwritable_zones,
            HeldZone(zone, view, reason, False, True),
        )

    def _write_zone_file(
        self, path: Path, zone: dict[str, Any]
    ) -> tuple[tuple[str, str], ...]:
        """Write one primary zone's file; returns its apex notes for the
        caller to log once per render (``_log_apex_notes``)."""
        path.parent.mkdir(parents=True, exist_ok=True)
        ttl = zone.get("ttl", 3600)
        serial = zone.get("serial") or 1
        # The apex comes from the zone's own primary_ns / admin_email / NS
        # records (issue #1153). The placeholder ``ns1.<zone>`` + ``ns1 A
        # 127.0.0.1`` is left only for a zone that names no name server —
        # BIND will not load a zone without one — and is logged when served.
        apex = _zone_apex(zone)
        self._remember_apex(zone)
        timers, timer_notes = _soa_timers(zone)
        lines = [
            f"$TTL {ttl}",
            f"@ IN SOA {apex.soa_mname} {apex.soa_rname} ( {serial} {timers} )",
            *(f"@ IN NS {ns}" for ns in apex.ns),
        ]
        if apex.placeholder_glue:
            lines.append(f"{_PLACEHOLDER_NS_LABEL} IN A {_PLACEHOLDER_NS_ADDRESS}")
        origin = (zone.get("name") or "").rstrip(".").lower() + "."
        # #2850 — RRset key -> whether every row of it is an ingest mirror.
        learned: dict[str, bool] = {}
        rrset_sizes: dict[str, int] = {}
        for rec in zone.get("records", []) or []:
            # A record's own TTL wins, 0 included (#1382): 0 is how an operator
            # says "do not cache this" through a cut-over, and ``or`` served it
            # with the zone's TTL. Only a record with no TTL of its own takes
            # the zone's, as on the RFC 2136 path (apply_record_op).
            rec_ttl = ttl if rec.get("ttl") is None else rec["ttl"]
            name_field = rec.get("name") or "@"
            rtype = rec["type"].upper()
            value = rec["value"]
            # A master-file line is ``<owner> <ttl> IN <type> <rdata>``. An
            # owner that is blank or carries whitespace starts the line with
            # whitespace (or splits it), and BIND then reads the record as
            # belonging to the PREVIOUS owner; a newline or other control
            # character in either field starts a second record of the value's
            # choosing. No legal owner or rdata carries one, so the row is
            # left out and reported, as an unparseable one is below.
            line_refusal = (
                _zone_line_refusal(name_field, value)
                or _address_value_refusal(rtype, value)
                or _wildcard_ns_refusal(name_field, rtype)
            )
            if line_refusal is not None:
                zname = (zone.get("name") or "").rstrip(".")
                log.warning(
                    "zone_record_unsafe_skipped",
                    zone=zname,
                    name=name_field,
                    type=rtype,
                    value=value,
                    reason=line_refusal,
                )
                if self._skipped_records is None:
                    self._skipped_records = set()
                self._skipped_records.add(
                    f"{zname}: record {name_field!r} {rtype} {value!r} skipped, "
                    f"{line_refusal}"
                )
                continue
            # #6749 — a target stored before the control plane normalised it.
            value = dns_form_target(rtype, value)
            # MX / SRV zone-file format requires inline priority (and
            # weight+port for SRV) before the target. The control plane
            # stores those in separate columns; compose the wire shape
            # here so ``named-checkzone`` parses the zone cleanly.
            if rtype == "TXT":
                # Quote TXT (issue #1514) — see _wire_value.
                value = _quote_txt(value)
            elif rtype == "CAA":
                value = caa_presentation(value)
            elif rtype == "MX" and rec.get("priority") is not None:
                if not value.lstrip().split(" ", 1)[0].isdigit():
                    value = f"{rec['priority']} {value}"
            elif (
                rtype == "SRV"
                and rec.get("priority") is not None
                and rec.get("weight") is not None
                and rec.get("port") is not None
                and len(value.split()) < 4
            ):
                value = f"{rec['priority']} {rec['weight']} {rec['port']} {value}"
            # One row dnspython cannot read makes named-checkzone refuse the
            # whole zone, and #882 then quarantines the whole bundle (#2510).
            # Leave that row out, name it in ``_skipped_records`` for the sync
            # loop to report, and render the rest. Deterministic: the verdict
            # depends only on the row, so the file (and ETag) cannot flap.
            if not _parses_as_rdata(rtype, value, zone.get("name") or None):
                owner = name_field
                zname = (zone.get("name") or "").rstrip(".")
                log.warning(
                    "zone_record_unparseable_skipped",
                    zone=zname,
                    name=owner,
                    type=rtype,
                    value=value,
                )
                if self._skipped_records is None:
                    self._skipped_records = set()
                self._skipped_records.add(
                    f"{zname}: record {owner} {rtype} {value!r} skipped, "
                    "its rdata does not parse"
                )
                continue
            lines.append(f"{name_field} {rec_ttl} IN {rtype} {value}")
            key = f"{_canon_owner(name_field, origin)} {rtype}"
            rrset_sizes[key] = rrset_sizes.get(key, 0) + 1
            learned[key] = learned.get(key, True) and bool(rec.get("learned"))
        path.write_text("\n".join(lines) + "\n")
        over = _rrset_over_limit(rrset_sizes, zone.get("max_records_per_type"))
        if over is not None:
            if self._over_limit_zones is None:
                self._over_limit_zones = {}
            self._over_limit_zones[str(path)] = over
        if zone.get("dynamic_update_enabled"):
            # What the control plane owns in this zone, for the next render to
            # tell its deletions from a third party's records (#2850).
            mirrors = {k for k, all_learned in learned.items() if all_learned}
            if mirrors:
                if self._learned_rrsets is None:
                    self._learned_rrsets = {}
                self._learned_rrsets[str(path)] = mirrors
            owned = sorted(_rendered_rrset_keys(lines, origin))
            _write_durable(
                _owned_sidecar(path), "".join(f"+{k}\n" for k in owned).encode()
            )
        return apex.notes + timer_notes

    def _place_rpz_zone_file(self, path: Path, bl: dict[str, Any], rel: str) -> None:
        """Put the RPZ zone ``bl`` at ``path``, rendering it only if it changed.

        Reused (#2157) when the bundle's content hash matches the sidecar of
        the live tree's file, or of the backup's — the backup matters on a
        #882 revert, which re-renders the previous bundle while the live tree
        holds the failed one — or of the snapshot of what named holds (#4191),
        which named's own dump of a dynamic zone cannot overwrite. A reused file is hard-linked, so it costs no
        write and no blocks; its bytes are by construction the bytes this
        render would have produced, so the zone stays out of the changed set,
        out of ``named-checkzone`` and out of every ``rndc reload``.
        """
        key = _rpz_render_key(bl)
        # A file named could not load is not reused again (#4080): its sidecar
        # vouches for the bytes, not for named being able to read them.
        if key is not None and rel not in self._unloaded_zones:
            # The snapshot (#4191) is the last source: named's own dump can
            # have overwritten the live file, and it still holds our render.
            for tree in (self.rendered_dir_name, "rendered.prev", _RPZ_APPLIED_DIR):
                src = self.state_dir / tree / rel
                digest = _rpz_reusable(src, key)
                if digest is None:
                    continue
                path.parent.mkdir(parents=True, exist_ok=True)
                how = _link_or_copy(src, path)
                if tree != self.rendered_dir_name:
                    # From the backup: a revert, putting back the zone named
                    # served before the failed one. named skips ``rndc
                    # reload`` of a primary zone whose file is OLDER than its
                    # last load ("master file older than last load"), and this
                    # file is older than the failed one it loaded — so it
                    # would keep serving the failed copy. A fresh mtime fixes
                    # that; it changes no byte, and the backup sharing the
                    # inode loses nothing.
                    os.utime(path)
                _write_rpz_sidecar(path, key, digest)
                log.info(
                    "bind9_rpz_reused",
                    zone=bl["rpz_zone_name"],
                    source=tree,
                    via=how,
                    entries=entry_count(bl),
                )
                return
        self._write_rpz_zone_file(path, bl)
        if key is not None:
            _write_rpz_sidecar(path, key)

    def _write_rpz_zone_file(self, path: Path, bl: dict[str, Any]) -> None:
        """Render an RPZ zone file, streaming it to disk.

        RPZ uses CNAME trigger records to tell BIND9 how to rewrite responses:
          - CNAME .            → synthesize NXDOMAIN
          - CNAME *.           → synthesize NODATA
          - CNAME rpz-drop.    → drop the query (no response)
          - CNAME rpz-passthru → explicit bypass (used for exceptions)
          - CNAME <target>.    → rewrite response to CNAME target
          - A / AAAA <ip>      → answer with a literal address

        ``block_mode`` maps onto those as: ``nxdomain`` → ``CNAME .``;
        ``sinkhole`` → an ``A`` and an ``AAAA`` (the list's
        ``sinkhole_ip``, else the unspecified address; #2124). Nothing
        renders ``rpz-drop``: a dropped query leaves the client waiting out
        its resolver timeout, the worst answer an ad blocker can give. A
        legacy ``refused`` (BIND's RPZ has no REFUSED action, and #2124
        retired the mode) renders as NXDOMAIN, as it always did here.

        Wildcard entries are emitted as `*.<domain>` *in addition to* the
        bare name, because an RPZ wildcard matches subdomains only — a
        `*.example.com`-only rule leaves the apex resolving normally.

        Every owner name is emitted at most once. Two CNAMEs at one owner
        is a "multiple RRs of singleton type" error, and BIND then refuses
        the ENTIRE zone — so one bad pair silently disables every other
        entry. Two ways that happens, both ordinary rather than exotic:

          - a domain that is both an entry and an exception (which is
            what an exception is *for*);
          - the same domain in two assigned lists whose ``block_mode``
            differs, e.g. overlapping NSFW feeds where one is set to
            sinkhole. The effective blocklist concatenates lists without
            deduping, so this reaches the renderer intact.

        Nothing upstream catches it: ``validate()`` runs named-checkconf,
        which does not read zone files.
        """
        # Streamed (#1109 Part 3): building a list of every line, joining
        # it and encoding the result kept three full copies of a ~1.2M
        # record zone alive beside a running named. Lines now go straight
        # through a buffered writer; the output is byte-identical to the
        # old ``"\n".join(lines) + "\n"``. The caller renders into a
        # staging directory that is swapped in whole, so writing in place
        # here gives up no atomicity.
        path.parent.mkdir(parents=True, exist_ok=True)
        zname = bl["rpz_zone_name"]
        # ``seen`` is the owner-name collision ledger (#878) and must stay.
        seen: dict[str, tuple[str, ...]] = {}
        collisions: list[str] = []
        bad_targets: list[str] = []
        bad_sinkholes: set[str] = set()
        unloadable: set[str] = set()
        # A temp file renamed into place, so the file is always a NEW inode
        # (#2157): ``path`` may be a name another tree hard-links.
        tmp = path.with_name(path.name + ".tmp")
        with tmp.open("w", encoding="utf-8", buffering=1 << 20) as fh:
            for line in self._rpz_zone_lines(
                bl, seen, collisions, bad_targets, unloadable, bad_sinkholes
            ):
                fh.write(line)
                fh.write("\n")
            # Durable before the caller's sidecar vouches for it (#2157).
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        if unloadable:
            log.warning(
                "bind9_rpz_rows_skipped",
                zone=zname,
                count=len(unloadable),
                sample=sorted(x[:80] for x in unloadable)[:5],
                detail=(
                    "These blocklist rows are not domain names named can load, "
                    "so they were left out of the zone; correct or remove them "
                    "in the list."
                ),
            )
        if bad_sinkholes:
            log.warning(
                "bind9_rpz_sinkhole_ip_unusable",
                zone=zname,
                sinkhole_ips=sorted(bad_sinkholes)[:5],
                detail=(
                    "A sinkhole list's sinkhole_ip is not an IP address, so "
                    "its entries answer with 0.0.0.0 / :: instead. Rendering "
                    "it would make BIND reject the whole zone. Correct the "
                    "list's sinkhole address."
                ),
            )
        if bad_targets:
            log.warning(
                "bind9_rpz_redirect_target_unusable",
                zone=zname,
                count=len(bad_targets),
                sample=sorted(set(bad_targets))[:5],
                detail=(
                    "A redirect entry's target cannot be a domain name "
                    "(whitespace, or an empty or over-long label). Those entries were "
                    "dropped; rendering them would make BIND reject the "
                    "whole zone."
                ),
            )
        if collisions:
            log.warning(
                "bind9_rpz_entry_collision",
                zone=zname,
                count=len(collisions),
                sample=sorted(set(collisions))[:5],
                detail=(
                    "The same domain appears in two assigned blocklists with "
                    "different block modes or sinkhole addresses. The first "
                    "was rendered and the rest ignored — emitting both would "
                    "put two CNAMEs, or a CNAME beside an address, on one "
                    "owner name, which makes BIND reject the whole zone."
                ),
            )
        log.info(
            "bind9_rpz_written",
            zone=zname,
            entries=entry_count(bl),
            owners=len(seen),
        )

    def _rpz_zone_lines(
        self,
        bl: dict[str, Any],
        seen: dict[str, tuple[str, ...]],
        collisions: list[str],
        bad_targets: list[str],
        unloadable: set[str],
        bad_sinkholes: set[str] | None = None,
    ) -> Iterator[str]:
        """Yield the RPZ zone file's lines; see ``_write_rpz_zone_file``."""
        yield "$TTL 60"
        yield f"@ IN SOA localhost. root.localhost. ( {_rpz_serial(bl)} 3600 600 86400 60 )"
        yield "@ IN NS localhost."
        # Every name goes through ``render_name`` first (#6418): named
        # refuses the whole zone for one line it cannot parse.
        max_len = max_rendered_length(str(bl.get("rpz_zone_name") or ""))
        exceptions: dict[str, str] = {}
        for x in bl.get("exceptions") or []:
            if not x:
                continue
            d = render_name(exception_name(str(x)), max_len)
            if d is None:
                unloadable.add(str(x))
            else:
                exceptions.setdefault(d.lower(), d)
        # Exceptions are emitted as passthru below, so an entry for the
        # same name must not also be emitted. Matches the control-plane
        # renderer, which already skips excluded domains.
        excluded = set(exceptions)
        # First writer of an owner name wins. The choice between two
        # disagreeing lists is arbitrary — what is NOT arbitrary is that
        # the zone must load, since the alternative is enforcing nothing
        # at all. Collisions are logged so the operator can reconcile the
        # lists rather than wonder which one is in effect.
        for e in iter_entries(bl):
            domain = render_name(e["domain"], max_len)
            if domain is None:
                unloadable.add(e["domain"])
                continue
            key = domain.lower()
            # An exception emits ``N`` and ``*.N`` as passthru, so a
            # subdomains-only entry ``*.N`` (adblock ``.N^``, #4037) would
            # put a second CNAME on that owner.
            if key in excluded or key.removeprefix("*.") in excluded:
                continue
            action = e.get("action") or "block"
            block_mode = e.get("block_mode") or "nxdomain"
            is_wildcard = bool(e.get("is_wildcard"))
            target = e.get("target")
            if action == "redirect" and target:
                # An unusable target means the rewrite cannot be expressed.
                # Dropping the entry is the honest outcome — a redirect is
                # a rewrite, so not rewriting is the same as no rule, while
                # substituting a block would invent policy the operator
                # never asked for.
                rewrite = _redirect_rdata(str(target))
                if rewrite is None:
                    bad_targets.append(domain)
                    continue
                rdatas: tuple[str, ...] = (rewrite,)
            elif block_mode == "sinkhole":
                # Local data, not ``rpz-drop`` (#2124): drop made named
                # send no response at all, so every blocked lookup hung
                # for the client's resolver timeout, and the list's
                # ``sinkhole_ip`` was never read.
                rdatas, usable = sinkhole_rdatas(e.get("sinkhole_ip"))
                if not usable and bad_sinkholes is not None:
                    bad_sinkholes.add(str(e.get("sinkhole_ip")))
            elif block_mode == "nodata":
                # A list's ``rpz_policy`` override (#3575): NOERROR, no answer.
                rdatas = ("CNAME *.",)
            elif block_mode == "drop":
                rdatas = ("CNAME rpz-drop.",)
            else:  # nxdomain, and a legacy ``refused`` (#2124)
                rdatas = ("CNAME .",)
            if key in seen:
                # An identical repeat is harmless duplication (BIND loads
                # it); only a differing one would have killed the zone —
                # and an A beside a CNAME at one owner is as fatal as two
                # CNAMEs, so the whole rdata set is compared.
                if seen[key] != rdatas:
                    collisions.append(domain)
                continue
            seen[key] = rdatas
            for rdata in rdatas:
                yield f"{domain} {rdata}"
            if is_wildcard:
                # The ``*.`` twin is an owner of its own: an explicit
                # ``*.N`` entry (adblock ``.N^``, #4037) beside a wildcard
                # ``N`` would otherwise write the same lines twice (#4191).
                wkey = f"*.{key}"
                if wkey in seen:
                    if seen[wkey] != rdatas:
                        collisions.append(f"*.{domain}")
                    continue
                seen[wkey] = rdatas
                for rdata in rdatas:
                    yield f"*.{domain} {rdata}"
        # Exceptions → passthrough (never blocked even if a broader rule
        # matches). Deduped on the same lowercased key so two spellings of
        # one name cannot land twice either.
        for d in exceptions.values():
            yield f"{d} CNAME rpz-passthru."
            yield f"*.{d} CNAME rpz-passthru."

    def validate(self) -> None:
        # What this apply holds back (#1403); refilled by _check_zone_files,
        # after the zones the render could not write a file for (#3672).
        self.held_back = tuple(self._unwritable_zones)
        new_dir = self.state_dir / "rendered.new"
        conf = new_dir / "named.conf"
        # Fail closed (#1224). Skipping validation because the checker is
        # missing used to report the apply as validated, and commit it as
        # last-known-good, on the strength of no check at all.
        if not shutil.which("named-checkconf"):
            raise RuntimeError(
                "named-checkconf is not installed, so the config cannot be "
                "validated; refusing to apply it unchecked"
            )
        # named-checkconf follows ``include``, and the config names the LIVE
        # key-file paths (#2648), which still hold the previous keys. Check a
        # copy whose includes point at the staged ones instead.
        live_tsig = str(self.state_dir / self.rendered_dir_name / "tsig")
        check_conf = new_dir / "named.check.conf"
        check_conf.write_text(
            conf.read_text().replace(live_tsig, str(new_dir / "tsig"))
        )
        res = subprocess.run(
            ["named-checkconf", str(check_conf)],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        check_conf.unlink(missing_ok=True)
        if res.returncode != 0:
            # #882 — read stdout FIRST. ``named-checkconf`` writes its
            # diagnostics ("named.conf:20: undefined ACL 'trusted'", with the
            # line number) to stdout and leaves stderr empty, so reading only
            # stderr produced the message "named-checkconf failed: " with
            # nothing after the colon. That was survivable while the text went
            # nowhere; now it is the operator-facing explanation of why their
            # config did not go live, and an empty one makes the whole revert
            # report useless. Mirrors the PowerDNS driver's
            # ``res.stderr or res.stdout``, inverted because these two tools
            # disagree about which stream diagnostics belong on.
            detail = (res.stdout or "").strip() or (res.stderr or "").strip()
            if not detail:
                # Nothing on either stream (#3153): say what ran and how it
                # ended, so the report is never just "no output". A negative
                # code is a signal.
                detail = (
                    f"no output (exit status {res.returncode}, "
                    f"command: named-checkconf {check_conf})"
                )
                # A refusal with no reason may be a dnssec-policy (#6050). A
                # killed run refused nothing, so it gets no second look.
                if res.returncode > 0:
                    detail = _explain_silent_refusal(conf.read_text(), new_dir, detail)
            raise RuntimeError(f"named-checkconf failed: {detail}")
        self._keep_live_serials(new_dir)
        self._check_zone_files(new_dir)

    def _last_tree(self) -> Path:
        """The newest rendered tree: the live one. An agent stopped between
        the two renames of a swap, or in a startup hold (#2019), left none, and
        it is then the one set aside (#6147)."""
        names = (self.rendered_dir_name, "rendered.held", "rendered.prev")
        trees = [self.state_dir / name for name in names]
        return next((tree for tree in trees if holds_render(tree)), trees[0])

    def _keep_live_serials(self, new_dir: Path) -> None:
        """Give a zone the live file's serial where that is all the two differ
        in (#6140).

        A start (or a freeze) can leave the live file at a later serial than
        the control plane's, the one named serves (#2864, #2835), and every
        render after it carries the control plane's again. By bytes the zone
        then counted as changed, so each apply froze, loaded and verified it,
        only to put the served serial back; in a group with views every record
        change did that to every such zone. With the live serial the file
        compares equal and is left alone. A zone whose records changed, or
        whose control plane serial is the later one, keeps the render's."""
        live = self.state_dir / self.rendered_dir_name
        primary: set[str] = getattr(self, "_primary_rels", set())
        for zv in _zone_views_under(new_dir):
            rel = _zone_rel(*zv)
            if rel not in primary or not (live / rel).is_file():
                continue
            served = _soa_serial(live / rel)
            rendered = _soa_serial(new_dir / rel)
            # Only the first lines are read for a zone whose serial is in step.
            if served is None or rendered is None:
                continue
            if not _serial_later(served, rendered):
                continue
            try:
                text = (new_dir / rel).read_bytes()
                new, count = _RENDERED_SOA_SERIAL_BYTES.subn(
                    rb"\g<1>%d\g<3>" % served, text, count=1
                )
                if count == 1 and new == (live / rel).read_bytes():
                    _write_new_inode(new_dir / rel, new)
            except OSError as exc:
                # The zone is loaded again, which costs time and nothing else.
                log.warning(
                    "bind9_live_serial_not_kept",
                    zone=zv[0],
                    view=zv[1],
                    error=str(exc),
                )

    def _check_zone_files(self, new_dir: Path) -> None:
        """``named-checkzone`` every zone file this render added or changed (#1224),
        and hold back each one it refuses instead of failing the apply (#1403).

        ``named-checkconf`` never reads zone files, so a zone named cannot
        load used to pass validation. named then kept serving the OLD copy of
        an existing zone and answered SERVFAIL for a new one, while the
        apply reported OK and was committed as last-known-good.

        A refused file then failed the WHOLE apply, and the sync loop
        quarantined the server's whole config bundle with it: one zone with
        data named will not load stopped every record change in every zone
        the server holds, until the bad data was removed (#1403). Each
        refused zone is held back instead, which is what named itself does
        with a zone file it cannot load, and the rest of the bundle applies:

        * a zone named already serves keeps that copy, journal included
          (:meth:`_stage_last_good`). On a running named the live file is
          copied over the staged one, so after the swap the zone is
          byte-identical, and is neither reloaded nor verified;
        * a zone with no live copy (a new zone) has its staged file removed.
          Its stanza stays in named.conf, so named does not load the zone and
          answers SERVFAIL for it; leaving the stanza out instead would hand
          its names to recursion.

        Every hold is recorded in ``held_back`` for the sync loop to report,
        and the next bundle is re-rendered, so the zone goes live as soon as
        its data loads. A checker that cannot run at all (missing, or timed
        out) still fails the apply: that is not a verdict on the zone.

        Not ``named-checkconf -z`` over the rendered conf: it names zone files
        by absolute path under the LIVE tree, so it would test the files
        already being served rather than these. (A scratch config naming the
        STAGED files is used as a batch screen in front of this check, #2180;
        see ``_screen_zone_batches``.) And not every zone: a views group
        re-renders on every record change, and loading a million-record RPZ
        each time is the load amplification ``_changed_zones`` exists to
        avoid. A zone whose bytes did not change is the one named already
        loaded, unless its named.conf entry changed or it is signed and this
        process has not checked it yet (#6541).

        A signed zone is also held to the longest TTL named allows it
        (``-l``); ``_hold_signing`` decides what to keep when it is over.

        The flags keep the checker from being stricter than named, which
        would refuse zones named loads. ``-k fail`` is named's default
        ``check-names`` for a primary zone. ``-i none`` matches the rendered
        ``check-integrity no``, and it matters for a second reason: the
        default ``full`` mode RESOLVES out-of-zone MX, SRV and NS targets
        over the network, an outbound query from a validation step (and a
        hang on an air-gapped box). What both still refuse, verified against
        BIND 9.20: an unparseable record, and an in-zone NS name with no
        address, which named will not load even with ``check-integrity no``.
        """
        live = self.state_dir / self.rendered_dir_name
        changed = _zones_differing(new_dir, live)
        last_tree = self._last_tree()
        stanzas = _zone_stanzas(new_dir)
        # The newest tree, not only the live one: after a swap that was cut
        # short (#6147) it still says which zones named served signed, and
        # without that ``_hold_signing`` would take the signing away.
        live_stanzas = _zone_stanzas(last_tree)
        every = _zone_views_under(new_dir)
        signed = {zv for zv in every if _stanza_signed(stanzas.get(zv))}
        self._unsigned_zones = frozenset()
        # #6541 — signing and other stanza changes leave the file as it is,
        # and a signed zone this process never checked may be one named has
        # refused all along (signed before the upgrade).
        targets = [
            zv
            for zv in every
            if changed is None
            or zv in changed
            or stanzas.get(zv) != live_stanzas.get(zv)
            or (zv in signed and _zone_rel(*zv) not in self._ttl_checked)
        ]
        if not targets:
            return
        if not shutil.which("named-checkzone"):
            raise RuntimeError(
                "named-checkzone is not installed, so the zone files cannot be "
                "validated; refusing to apply them unchecked"
            )
        # A batch screen first (#2180): it clears zones, it never refuses one.
        # The screen cannot hold a signed zone to its longest TTL (#6541).
        cleared = self._screen_zone_batches(
            new_dir, [zv for zv in targets if zv not in signed]
        )
        rest = [zv for zv in targets if zv not in cleared]
        # Large files one at a time, as before, so the pool never holds several
        # million-record RPZ loads in memory at once; the rest on the pool.
        large = [
            zv
            for zv in rest
            if _file_size(new_dir / _zone_rel(*zv)) > _CHECK_BATCH_MAX_FILE_BYTES
        ]
        small = [zv for zv in rest if zv not in set(large)]
        refused: dict[tuple[str, str | None], str] = {}
        # ``named-checkzone`` does not apply max-records-per-type (#3582), so
        # a zone over it passes every check and then fails to load in named.
        # Hold it like one the checker refused: the last good copy keeps
        # serving, and the reason reaches the control plane.
        for zv in targets:
            over = (self._over_limit_zones or {}).get(str(new_dir / _zone_rel(*zv)))
            if over is not None:
                refused[zv] = over
        verdicts = _parallel_map(
            lambda zv: self._checkzone(new_dir, zv, signed=zv in signed), small
        )
        for zv, reason in zip(small, verdicts):
            if reason is not None:
                refused.setdefault(zv, reason)
        for zv in large:
            reason = self._checkzone(new_dir, zv, signed=zv in signed)
            if reason is not None:
                refused.setdefault(zv, reason)
        unsigned = self._hold_signing(new_dir, last_tree, signed, live_stanzas, refused)
        self._ttl_checked = frozenset(
            _zone_rel(*zv)
            for zv in signed
            if zv not in refused and zv[0] not in self._unsigned_zones
        )
        held: list[HeldZone] = []
        for zname, view in targets:
            detail = refused.get((zname, view))
            if detail is None:
                continue
            rel = _zone_rel(zname, view)
            last_good = last_tree / rel
            served = last_good.is_file()
            staged_sidecar = _rpz_sidecar(new_dir / rel)
            label = _zone_label(zname, view)
            # One zone's files must never fail the apply (#3672): an error
            # here escaped the driver and rejected the whole config, which is
            # the #1403 failure this hold-back exists to prevent. A sidecar
            # name past the file system's limit was the case met live.
            rewritten = False
            if served:
                # Not inside the clean-up below: a staged file left as the
                # refused render goes live, and the next swap deletes the last
                # good copy. Where not even a link can be made (#6147), the
                # apply fails and nothing is swapped.
                try:
                    rewritten = self._stage_last_good(zname, last_good, new_dir, rel)
                except OSError as exc:
                    log.warning("bind9_last_good_copy_linked", zone=label, error=str(exc))
                    _link_last_good(last_good, new_dir / rel)
            try:
                if served:
                    # The staged sidecar described the refused render; the
                    # file is now the live one, so it gets the live one's (or
                    # none, as for a file written out anew).
                    if not rewritten and _rpz_sidecar(last_good).is_file():
                        _copy_new_inode(_rpz_sidecar(last_good), staged_sidecar)
                    else:
                        _discard(staged_sidecar, label)
                    # Same for a dynamic zone's ownership sidecar (#2850): the
                    # refused render's would say the control plane gave up
                    # names it never stopped serving, and the next render
                    # would carry them back as a third party's.
                    if _owned_sidecar(last_good).is_file():
                        _restage_owned(last_good, new_dir / rel)
                    else:
                        _discard(_owned_sidecar(new_dir / rel), label)
                else:
                    _discard(new_dir / rel, label)
                    _discard(staged_sidecar, label)
                    _discard(_owned_sidecar(new_dir / rel), label)
            except OSError as exc:
                log.warning(
                    "bind9_hold_back_cleanup_failed",
                    zone=label,
                    error=str(exc),
                    detail=(
                        "the zone is still held back; only its staged files "
                        "could not all be put back"
                    ),
                )
            held.append(HeldZone(zname, view, detail, served))
        if held:
            log.warning(
                "bind9_zones_held_back",
                count=len(held),
                sample=[f"{_zone_label(h.zone, h.view)}: {h.reason}" for h in held[:5]],
                detail=(
                    "named-checkzone refused these zones' new files. A zone named "
                    "already served keeps its last good copy; a new one is not "
                    "served. Every other change in the config applied."
                ),
            )
        held = self._keep_old_limits(new_dir, last_tree, held)
        # After any zone the render could not write at all (#3672).
        self.held_back = (*self.held_back, *unsigned, *held)

    def _keep_old_limits(
        self,
        new_dir: Path,
        old_tree: Path,
        held: list[HeldZone],
        sources: Mapping[tuple[str, str | None], tuple[str, str | None]] | None = None,
    ) -> list[HeldZone]:
        """Keep the old ``check-names`` / ``max-records-per-type`` of each held
        zone whose settings were tightened; returns ``held`` saying so (#3582).

        The copy it is held on loaded under the old settings and may not load
        under the new ones. named would then refuse to thaw the zone, leaving
        it frozen, and would not serve it after its next start. The stanza
        differs from the render's until the zone's records fit, so every later
        apply checks it again.
        """
        old = _zone_stanzas(old_tree)
        new = _zone_stanzas(new_dir)
        keep: dict[tuple[str, str | None], str] = {}
        for h in held:
            zv = (h.zone, h.view)
            was = old.get((sources or {}).get(zv, zv))
            if h.served and was and zv in new and _limits_tightened(was, new[zv]):
                clauses = _LIMIT_CLAUSES.search(was)
                keep[zv] = clauses.group(0) if clauses else ""
        if not keep:
            return held
        _edit_stanzas(
            new_dir,
            keep.keys(),
            lambda zv, line: _LIMIT_CLAUSES.sub(keep[zv], line, count=1),
        )
        return [
            (
                h._replace(
                    reason=h.reason
                    + " (its check-names / max-records-per-type setting was tightened; "
                    "the zone keeps the old setting until its records fit the new one)",
                )
                if (h.zone, h.view) in keep
                else h
            )
            for h in held
        ]

    def _stage_last_good(self, zname: str, last_good: Path, new_dir: Path, rel: str) -> bool:
        """Stage a refused zone's last good copy: the file AND the journal
        beside it (#6147). The newest records are in the journal until named
        writes the file, up to 15 minutes after an update.

        A running named answers from memory, so the file is copied as it is
        (unchanged, so not loaded again) and the journal is linked next to it,
        where named goes on appending. Set aside with the old tree, the next
        start did not find it.

        Otherwise named is about to load the zone, so the staged file is what
        it would have loaded, the journal applied, with no journal beside it.
        Its serial can then be moved like any staged file's (#2864). A
        journal that does not fit the file is left out: named (9.20) does not
        load a zone over one. Where nothing can be read at all the pair is
        staged as it is: a full disk reads the same as a refusal.

        True where the staged file was written out anew rather than copied."""
        staged = new_dir / rel
        journal = last_good.with_name(last_good.name + _NAMED_JOURNAL_SUFFIX)
        # ``os.path``: a long zone's journal name may not fit, and then named
        # has none, but ``Path.is_file`` raises (#3672).
        keep = os.path.isfile(journal)
        if keep and not self.daemon_running():
            state = _named_zone_state(zname, last_good, new_dir)
            if isinstance(state, _NamedZoneState):
                _write_durable(staged, state.text.encode())
                return True
        # A copy as a new inode, never a write through the staged name: that
        # name can be a hard link into ``rendered.prev`` (#2157), whose bytes
        # the #882 revert restores from.
        _copy_new_inode(last_good, staged)
        if keep:
            _link_or_copy(journal, staged.with_name(staged.name + _NAMED_JOURNAL_SUFFIX))
        return False

    def _hold_signing(
        self,
        new_dir: Path,
        live: Path,
        signed: set[tuple[str, str | None]],
        live_stanzas: dict[tuple[str, str | None], str],
        refused: dict[tuple[str, str | None], str],
    ) -> list[HeldZone]:
        """Leave unsigned each zone whose signing is what named would refuse
        (#6541); returns their holds and takes them out of ``refused``.

        Taking a zone's signing away breaks every validating resolver when a
        DS is published, so it is done only on the checker's TTL verdict, and
        only where named cannot be serving a signed copy. A refused signed
        zone that named serves signed from a file it can load keeps that copy,
        as any refused zone does (it stays in ``refused``). So does one
        refused for anything else (bad data, a checker that was killed). The
        signing goes where the live file carries a TTL over the limit too
        (named does not load it), or the zone is not being signed yet and the
        new file is refused for its TTL: the stanza loses the signing and the
        new file is served unsigned. A file refused for something else as
        well stays in ``refused`` too.
        """

        def over(reason: str | None) -> bool:
            return reason is not None and _TTL_OVER_VERDICT in reason

        def served_signed(zv: tuple[str, str | None]) -> bool:
            return (
                _stanza_signed(live_stanzas.get(zv))
                and (live / _zone_rel(*zv)).is_file()
            )

        def may_unsign(zv: tuple[str, str | None]) -> bool:
            if not served_signed(zv):
                return zv not in refused or over(refused[zv])
            return zv in refused and over(self._checkzone(live, zv, signed=True))

        unsignable = {zv: may_unsign(zv) for zv in signed}
        names = {zv[0] for zv in refused if unsignable.get(zv)}
        if not names:
            return []
        # Every copy of the name not already served signed: one zone, one
        # set of keys, so no view starts signing while another cannot.
        unsign = {zv for zv in signed if zv[0] in names and unsignable[zv]}
        _unsign_stanzas(new_dir, unsign)
        self._unsigned_zones = frozenset(names)
        held: list[HeldZone] = []
        for zv in sorted(unsign, key=lambda zv: (zv[0], zv[1] or "")):
            reason = refused.pop(zv, None)
            if reason is not None:
                line = _zone_file_line(new_dir / _zone_rel(*zv), reason)
                if line:
                    reason = f"{reason} (line: {line})"
            other = self._checkzone(new_dir, zv)
            if other is not None:
                refused[zv] = other
                continue
            held.append(
                HeldZone(
                    zv[0],
                    zv[1],
                    reason or "another view's copy of the zone cannot be signed",
                    True,
                    unsigned=True,
                )
            )
        if held:
            log.warning(
                "bind9_zones_left_unsigned",
                count=len(held),
                sample=[f"{_zone_label(h.zone, h.view)}: {h.reason}" for h in held[:5]],
                detail=(
                    "BIND9 does not load a signed zone holding a TTL over "
                    f"{_SIGNED_ZONE_MAX_TTL} seconds; these are served unsigned "
                    "until their TTLs are lowered."
                ),
            )
        return held

    def _checkzone(
        self, new_dir: Path, zv: tuple[str, str | None], *, signed: bool = False
    ) -> str | None:
        """``named-checkzone`` one staged zone file: None if it loads, else the
        reason, first line, with the staging path stripped. ``signed``: also
        hold it to a signed zone's longest TTL (#6541). A checker that cannot
        run (missing, timed out) raises: that is no verdict on the zone."""
        zname, view = zv
        rel = _zone_rel(zname, view)
        res = subprocess.run(
            [
                "named-checkzone",
                "-i",
                "none",
                "-k",
                (self._zone_check_names or {}).get(rel, "fail"),
                *(["-l", str(_SIGNED_ZONE_MAX_TTL)] if signed else []),
                zname,
                str(new_dir / rel),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=_CHECK_TIMEOUT_S,
        )
        if res.returncode == 0:
            return None
        return _first_line(res.stdout, res.stderr, skip_warnings=True).replace(
            f"{new_dir}/", ""
        )

    def _screen_zone_batches(
        self, new_dir: Path, targets: list[tuple[str, str | None]]
    ) -> set[tuple[str, str | None]]:
        """The zones a batched ``named-checkconf -z`` load passes (#2180).

        A fast path in front of the per-zone ``named-checkzone``, never a
        replacement for it. ``-z`` test-loads every primary zone in a config
        in one process, with the options the scratch config sets: the same
        ``check-integrity no`` and ``check-names master fail`` the per-zone
        flags (``-i none -k fail``) and the rendered config ask for. Verified
        against BIND 9.20 to refuse exactly what ``named-checkzone`` refuses
        (bad rdata, check-names, CNAME and other data, an in-zone NS with no
        address, an over-long TXT) and pass what it passes.

        A batch counts as passed only when the checker exits 0 AND reports a
        load for every zone in it. A batch the checker refused is split in two
        and each half screened again, so one bad zone in 500 costs a handful
        of cheap batch runs and a few per-zone checks rather than 500. Anything
        else clears nothing: a batch too small to split, or one the checker
        could not give a verdict on (a timeout, a missing binary, a name the
        scratch config cannot quote) is not retried, and its zones go through
        ``named-checkzone`` one by one, so which zone was refused and why is
        still decided there.
        """
        eligible = [
            zv
            for zv in targets
            if _file_size(new_dir / _zone_rel(*zv)) <= _CHECK_BATCH_MAX_FILE_BYTES
        ]
        if len(eligible) < _CHECK_BATCH_MIN_ZONES or not shutil.which(
            "named-checkconf"
        ):
            return set()
        chunks: list[list[tuple[str, str | None]]] = [[]]
        chunk_bytes = 0
        for zv in eligible:
            size = _file_size(new_dir / _zone_rel(*zv))
            if chunks[-1] and (
                len(chunks[-1]) >= _CHECK_BATCH_ZONES
                or chunk_bytes + size > _CHECK_BATCH_MAX_BYTES
            ):
                chunks.append([])
                chunk_bytes = 0
            chunks[-1].append(zv)
            chunk_bytes += size
        passed: set[tuple[str, str | None]] = set()
        pending = chunks
        runs = 0
        while pending:
            verdicts = _parallel_map(lambda c: self._screen_chunk(new_dir, c), pending)
            runs += len(pending)
            split: list[list[tuple[str, str | None]]] = []
            for chunk, verdict in zip(pending, verdicts):
                if verdict is True:
                    passed.update(chunk)
                elif verdict is False and len(chunk) > _CHECK_BATCH_MIN_ZONES:
                    mid = len(chunk) // 2
                    split += [chunk[:mid], chunk[mid:]]
            pending = split
        log.info(
            "bind9_zone_check_batched",
            zones=len(targets),
            batched=len(eligible),
            cleared=len(passed),
            batches=runs,
        )
        return passed

    def _screen_chunk(
        self, new_dir: Path, chunk: list[tuple[str, str | None]]
    ) -> bool | None:
        """One ``named-checkconf -z`` over ``chunk``.

        True: a clean pass, every zone loaded. False: the checker ran and
        refused something (a zone, or the scratch config). None: no verdict
        at all (the checker could not run, or timed out, or a name cannot be
        quoted), which is not worth splitting and retrying.

        Each real view becomes a scratch view of its own (a zone name can
        repeat across views, never within one), so every zone sits in a view
        and the config is valid whatever mix the group renders.
        """
        groups: dict[str | None, list[str]] = {}
        for zname, view in chunk:
            groups.setdefault(view, []).append(zname)
        lines = [
            (
                f'options {{ directory "{self.state_dir}"; check-integrity no; '
                "check-names master fail; };"
            )
        ]
        for n, (view, names) in enumerate(groups.items()):
            lines.append(f'view "c{n}" {{ match-clients {{ none; }};')
            for zname in names:
                path = str(new_dir / _zone_rel(zname, view))
                if not (_conf_safe(zname) and _conf_safe(path)):
                    return None
                mode = (self._zone_check_names or {}).get(_zone_rel(zname, view))
                names = f" check-names {mode};" if mode else ""
                lines.append(f'zone "{zname}" {{ type master; file "{path}";{names} }};')
            lines.append("};")
        if not _conf_safe(str(self.state_dir)):
            return None
        try:
            fd, conf = tempfile.mkstemp(
                prefix=".zone-check-", suffix=".conf", dir=self.state_dir
            )
        except OSError:
            return None  # no scratch config, no verdict: the per-zone check decides
        try:
            try:
                with os.fdopen(fd, "w") as fh:
                    fh.write("\n".join(lines) + "\n")
            except OSError:
                return None
            try:
                res = subprocess.run(
                    ["named-checkconf", "-z", conf],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=_CHECK_TIMEOUT_S,
                )
            except (OSError, subprocess.SubprocessError):
                return None
            return res.returncode == 0 and len(
                _LOADED_LINE.findall(res.stdout or "")
            ) == len(chunk)
        finally:
            try:
                os.unlink(conf)
            except OSError:
                pass  # already gone; nothing is left to clean up

    def swap_and_reload(self) -> None:
        """Put the staged tree live and confirm named is serving it.

        Every way this can fail raises, so the #882 revert puts the previous
        config back and the failure is reported, instead of the apply being
        recorded as OK and committed as last-known-good (#1224, #1239).

        The render has to land over whatever named holds that its zone file
        does not (#1407). named keeps an RFC 2136 update in memory and in the
        zone's journal, and writes it into the zone's file up to 15 minutes
        later. Swapped in first and frozen after, a zone in that state had
        named dump its own copy, asynchronously, over the new render, and the
        thaw loaded the dump: a zone-level change (its TTL, SOA timers, apex)
        was dropped while the apply reported it served, and the served serial
        could go backwards. So each changed zone named serves is frozen BEFORE
        the swap, and the swap waits until named has written it out to the
        file it is replacing (``_freeze_before_swap``). A frozen zone takes no
        update, so nothing can be dumped over the render afterwards.
        """
        new_dir = self.state_dir / "rendered.new"
        current = self.state_dir / self.rendered_dir_name
        backup = self.state_dir / "rendered.prev"
        rndc = shutil.which("rndc")
        base = self._rndc_base() if rndc else []
        # What moved, against the tree being replaced: the live one, or (no live
        # tree) the newest one set aside.
        prev_tree = self._last_tree()
        changed = self._changed_zones(new_dir, prev_tree)
        # #6541 — named is also asked about a zone whose stanza alone changed
        # (signing on or off): reconfig loads it anew, or fails to.
        before_stanzas = _zone_stanzas(prev_tree)
        restanzaed = {
            zv
            for zv, stanza in _zone_stanzas(new_dir).items()
            if stanza != before_stanzas.get(zv)
        } & set(_zone_views_under(new_dir))
        # Dynamic zones whose live copy may hold records no render put there
        # (#2850): frozen with the changed ones, so named writes them out
        # before they are read back, and reloaded with them once the render
        # carries them.
        carry = self._carry_candidates(new_dir, prev_tree)
        # #3551 — a copy a view takes back from a shared zone carries from
        # the defining view's live copy, which is what that view served.
        sources = _view_carry_sources(new_dir, prev_tree)
        if changed is not None:
            changed |= carry
            # Zones named failed to load last time are checked again, bytes
            # changed or not (#4080).
            changed |= {
                zv
                for zv in _zone_views_under(new_dir)
                if _zone_rel(*zv) in self._unloaded_zones
            }
        frozen: dict[tuple[str, str | None], int | None] = {}
        running = bool(rndc and current.exists() and self.daemon_running())
        # #6215 — zones that change file (other views) or stop or start being
        # signed. One that keeps its file is frozen, reloaded and verified like
        # any changed zone, since its serial may be raised below.
        moved = self._moved_zones(new_dir, prev_tree)
        if changed is not None:
            changed |= {zv for zv in moved if (prev_tree / _zone_rel(*zv)).is_file()}
        # RPZ zones whose small change named takes as RFC 2136 updates (#4191)
        # leave ``changed``: no freeze, no reload, no second copy in memory.
        rpz_updated: set[tuple[str, str | None]] = set()
        if running and changed is not None:
            rpz_updated = self._rpz_incremental(new_dir, changed)
        if running:
            try:
                frozen = self._freeze_before_swap(
                    base, new_dir, current, changed, carry=carry, sources=sources
                )
            except BaseException:
                self._rpz_incremental_undo(rpz_updated)
                raise
        # Until thawed, a zone frozen here refuses every update: whatever
        # fails below, nothing may leave it frozen.
        still_frozen = set(frozen)
        try:
            # Zones no running named froze (a start, or a freeze refused):
            # the frozen ones were carried inside the freeze (#2850).
            unfrozen = {
                zv for zv in carry - frozen.keys() if sources.get(zv) not in frozen
            }
            if unfrozen:
                # A running named that refused the freeze may still take an
                # update after the zone is read back, and the reload would
                # drop it: a zone it serves is held back on its own copy,
                # taking no render this apply. One it does not serve takes no
                # update, so it is carried.
                hold = (
                    {zv for zv in unfrozen if self._zone_served(base, zv)}
                    if running
                    else set()
                )
                self._carry_dynamic_updates(
                    new_dir, prev_tree, unfrozen, frozen, hold=hold, sources=sources
                )
            # #6139 / #6138 — named's signed copies go into the new tree
            # before the swap, so there is no moment at which named, or the
            # next start, finds a signed zone without one.
            serial_floors = self._carry_signed_copies(new_dir, prev_tree, running)
            # No running named decided these zones' serials (the freeze does
            # on a running one): every zone at a start, and the zones a
            # running named would not freeze (#2864).
            if not running:
                self._settle_unfrozen_serials(new_dir, prev_tree, None)
            elif unfrozen:
                self._settle_unfrozen_serials(new_dir, prev_tree, unfrozen - set(hold))
            # After every other decision on a serial: this one only raises.
            self._keep_moved_serials(base if running else None, new_dir, prev_tree, moved)
            # The serial each changed zone has to be served under: the
            # render's, read before the swap, so nothing written to the live
            # file afterwards can stand in for it.
            rendered = {
                zv: _soa_serial(new_dir / _zone_rel(*zv))
                for zv in _zone_views_under(new_dir)
                if changed is None or zv in changed
            }
            self._swap_in(new_dir, current, backup)
            # If start_daemon deferred at boot (no rendered config existed
            # yet), this is the moment we have one — start named now. Without
            # this, a fresh agent that joins a brand-new control plane (no
            # zones yet) never launches the daemon, port 53 stays unbound,
            # and the K8s readiness probe (tcpSocket: 53) never passes.
            if not self.daemon_running():
                still_frozen.clear()  # a new named holds no freeze
                self.start_daemon()
                if self._await_named_started():
                    self._verify_zones_loaded(self._rndc_base(), None)
                    self._raise_signed_serials(serial_floors)
                self._rpz_refresh_snapshots()
                return
            verified = self._signal_reload(
                base if rndc else None,
                changed,
                frozen,
                still_frozen,
                rendered,
                restanzaed,
            )
            if rndc:
                self._sync_set_aside_journals(base, backup, frozen)
            if verified:
                self._rpz_refresh_snapshots()
            else:
                # SIGHUP verified nothing and re-reads no dynamic zone: what
                # named holds of each RPZ zone is not known.
                self._rpz_incremental_undo(
                    {zv for zv in self.rendered_zone_views() if _zone_rel(*zv) in self._rpz_update_keys}
                )
        except BaseException:
            self._rpz_incremental_undo(rpz_updated)
            raise
        finally:
            if still_frozen:
                self._thaw(base, still_frozen)

    def _swap_in(self, new_dir: Path, current: Path, backup: Path) -> None:
        # An empty ``current`` is replaced by the rename, and the backup, which
        # may hold the only copy of a zone, is left alone (#6147).
        if holds_render(current):
            # A tree a startup hold set aside (#2019) is older than this one.
            # Left by a start that died during the hold, it was taken over the
            # newer backup when the two renames below were cut short (#6147).
            held = self.state_dir / "rendered.held"
            if held.exists():
                shutil.rmtree(held)
            if backup.exists():
                shutil.rmtree(backup)
            current.rename(backup)
        new_dir.rename(current)

    def _carry_signed_copies(
        self, new_dir: Path, prev: Path, running: bool
    ) -> dict[tuple[str, str | None], int]:
        """Carry the signed copy of each signed zone of the render, and its
        journal, from the tree it replaces (#6139, #6138).

        named keeps both beside the zone's file, so a swap set them aside with
        the old tree and the swap after that deleted them. named served on from
        memory, and the next start found none: it signed every such zone afresh
        from the raw one, under an earlier serial than it had served, which a
        secondary does not transfer (#6139), and answered without signatures
        until it was done, minutes for a large zone (#6138).

        Hard-linked, so nothing is copied, and what named appends to the
        journal while the swap is under way is in the one file both names
        show. A filesystem without links gets a copy.

        ``running``: named is up and holds these zones; its files follow it
        into the new tree as they are. At a start they are read first. A pair
        named would not load is left behind (it would answer SERVFAIL), and so
        is the copy of a zone the signature watch found unsigned (#6011): named
        then signs from the raw zone. A release before this one may have left
        the only copy in ``rendered.prev``, so that is looked at too.

        Returns, for a start, the zones whose carried copy is behind the last
        serial named is known to have served, with that serial. The last known
        serial of every signed zone is also left in ``_signed_floor`` for
        :meth:`_settle_serial`.
        """
        floors: dict[str, int] = {}
        behind: dict[tuple[str, str | None], int] = {}
        trees = [prev]
        unsigned: set[str] = set()
        if not running:
            unsigned = self._unsigned_rels()
            older = self.state_dir / "rendered.prev"
            if older != prev and older.is_dir():
                trees.append(older)
            # A boot hold sets the live tree aside: it is then the newest.
            held = self.state_dir / "rendered.held"
            if held.is_dir() and not (self.state_dir / self.rendered_dir_name).exists():
                trees.insert(0, held)
        newest = trees[0]
        signed_in = {tree: _signed_rels(tree) for tree in trees}
        key_states = {} if running else _key_state_files(DNSSEC_KEY_DIR)

        def carry(zv: tuple[str, str | None]) -> None:
            zname, view = zv
            rel = _zone_rel(zname, view)
            if rel not in self._signed_rels or not (new_dir / rel).is_file():
                return
            if running:
                if (prev / (rel + ".signed")).is_file():
                    self._link_signed_copy(prev, new_dir, rel, zname, view)
                return
            if rel not in signed_in[newest]:
                return  # new, or not signed until now: nothing to read
            source: Path | None = None
            carried: int | None = None
            known: int | None = None
            reason = "missing"
            for tree in trees:
                if rel not in signed_in[tree]:
                    continue
                known = _later_serial(
                    known,
                    _journal_end_serial(tree / (rel + _NAMED_SIGNED_JOURNAL_SUFFIX)),
                )
                signed = tree / (rel + ".signed")
                if source is not None or not signed.is_file():
                    continue
                reason = "served_unsigned"
                if rel not in unsigned:
                    copy = _read_signed_copy(zname, signed, new_dir)
                    keys = key_states.get(_zone_key_name(zname), [])
                    if copy is None:
                        reason = "unreadable"
                    elif copy.signers - _keys_named_can_sign_with(keys, DNSSEC_KEY_DIR):
                        # named cannot bring such a copy up to date: it serves
                        # the old records, and every later change is lost.
                        reason = "key_missing"
                    elif not copy.dnskey_signers or (
                        _keys_the_parent_may_name(keys, DNSSEC_KEY_DIR)
                        - copy.dnskey_signers
                    ):
                        # Not signed by any key, or not by one the parent's DS
                        # names (#6011): signing it again from the raw zone
                        # mends it.
                        reason = "dnskey_not_signed"
                    else:
                        source, carried = tree, copy.serial
                        known = _later_serial(known, carried)
                        continue
                known = _later_serial(known, _signed_serial(zname, signed, new_dir))
            if known is not None:
                floors[rel] = known
            if source is not None and self._link_signed_copy(
                source, new_dir, rel, zname, view
            ):
                if carried is not None and known is not None and _serial_later(known, carried):
                    behind[zv] = known
                return
            log.warning(
                "bind9_signed_zone_starts_without_signed_copy",
                zone=zname,
                view=view,
                reason="not_carried" if source is not None else reason,
                last_known_serial=known,
                detail="BIND signs it again from the unsigned zone and answers "
                "without signatures until then; "
                + (
                    "served past the last known serial"
                    if known is not None
                    else "the serial served before is not known, so it may go back"
                ),
            )

        def carry_or_leave(zv: tuple[str, str | None]) -> None:
            try:
                carry(zv)
            except OSError as exc:
                # A full disk costs the zone a fresh signing, never the apply.
                log.warning(
                    "bind9_signed_copy_not_carried",
                    zone=zv[0],
                    view=zv[1],
                    error=str(exc),
                )

        _parallel_map(carry_or_leave, _zone_views_under(new_dir))
        self._signed_floor = floors
        return behind

    def _link_signed_copy(
        self, tree: Path, new_dir: Path, rel: str, zname: str, view: str | None
    ) -> bool:
        """Put ``tree``'s signed copy of a zone, and its journal, into
        ``new_dir``: both or neither. A failure (a full disk) costs the zone a
        fresh signing at the next start, never the apply."""
        placed: list[Path] = []
        try:
            for suffix in _SIGNED_COPY_SUFFIXES:
                src = tree / (rel + suffix)
                if src.is_file():
                    placed.append(new_dir / (rel + suffix))
                    _link_or_copy(src, placed[-1])
        except OSError as exc:
            for path in placed:
                for leftover in (path, path.with_name(path.name + ".tmp")):
                    with contextlib.suppress(OSError):
                        leftover.unlink()
            log.warning(
                "bind9_signed_copy_not_carried",
                zone=zname,
                view=view,
                error=str(exc),
            )
            return False
        return True

    def _raise_signed_serials(
        self, floors: Mapping[tuple[str, str | None], int]
    ) -> None:
        """Move zones whose carried signed copy is older than what named last
        served past that serial (#6139)."""
        if not floors:
            return
        base = self._rndc_base()
        for (zname, view), served in floors.items():
            serial = (served + 1) % 2**32 or 1
            rc, out, err = _rndc_run(
                base,
                "signing",
                "-serial",
                str(serial),
                zname,
                *(["in", view] if view else []),
            )
            log.info(
                "bind9_signed_serial_raised",
                zone=zname,
                view=view,
                serial=serial,
                ok=rc == 0,
                detail=_first_line(err, out)[:200] if rc else "",
            )

    def _moved_zones(
        self, new_dir: Path, prev: Path
    ) -> dict[tuple[str, str | None], list[tuple[str, str | None]]]:
        """Each primary zone file of the render that named will not carry on
        under the serial it serves, mapped to the files in ``prev`` it has to
        stay ahead of (#6215).

        The files are matched by zone name, since views change their path. A
        file new to its view, or one kept while another view's copy goes, has
        to stay ahead of every old copy: a secondary may have transferred from
        any of them. A file that starts or stops being signed is loaded anew,
        from the unsigned zone's serial, and has to stay ahead of itself."""
        primary: set[str] = getattr(self, "_primary_rels", set())
        old: dict[str, list[tuple[str, str | None]]] = {}
        for zname, view in _zone_views_under(prev):
            old.setdefault(zname, []).append((zname, view))
        new: dict[str, list[tuple[str, str | None]]] = {}
        for zname, view in _zone_views_under(new_dir):
            if _zone_rel(zname, view) in primary:
                new.setdefault(zname, []).append((zname, view))
        was_signed = _signed_rels(prev)
        out: dict[tuple[str, str | None], list[tuple[str, str | None]]] = {}
        for zname, copies in new.items():
            before = old.get(zname, [])
            gone = set(before) - set(copies)
            for zv in copies:
                rel = _zone_rel(*zv)
                if zv not in before or gone:
                    # With no old copy, one noted earlier may still apply.
                    out[zv] = before
                elif (rel in was_signed) != (rel in self._signed_rels):
                    out[zv] = [zv]
        # A view that shared one copy (#3551) and now shares another one it
        # did not load from: no file changes place, but the view's serial
        # would be the other copy's.
        shared = _in_view_map(prev)
        for (zname, view), owner in _in_view_map(new_dir).items():
            zv = (zname, owner)
            if shared.get((zname, view), owner) != owner and zv in new.get(zname, []):
                out[zv] = old.get(zname, [])
        return out

    def _keep_moved_serials(
        self,
        base: list[str] | None,
        new_dir: Path,
        prev: Path,
        moved: Mapping[tuple[str, str | None], Sequence[tuple[str, str | None]]],
    ) -> None:
        """Raise the staged serial of each of ``moved`` past the one its zone
        is served at, so that it never goes back (#6215, RFC 1982).

        A signed zone's served serial runs ahead of the one rendered, by each
        re-signing. Loaded from another file, or unsigned, it starts from the
        rendered one, and a secondary holding the later serial transfers
        nothing until the primary passes it.

        ``base``: the rndc command of a running named, asked for what it
        serves; None at a start, when the files of ``prev`` are read instead,
        as they are for a zone it does not answer for. Must run before the
        swap, while named still has the old zones.

        A zone that left its views while its data was refused has no file to
        put the serial in: it is noted on disk until one is served."""
        path = self.state_dir / _SERIAL_FLOORS_FILE
        try:
            noted = json.loads(path.read_text())
            floors = {str(k): int(v) for k, v in noted.items()}
        except (OSError, ValueError, TypeError, AttributeError, ArithmeticError):
            floors = {}
        unserved = {h.zone.rstrip(".") for h in self.held_back if not h.served}
        was_signed = _signed_rels(prev)
        # The old copies to read: those of the moved zones, and those of a zone
        # about to have no file at all.
        sources = {src for copies in moved.values() for src in copies}
        sources |= {zv for zv in _zone_views_under(prev) if zv[0] in unserved}

        # A named that stopped answering costs one timeout, not one per zone:
        # adding the first view asks about every zone there is.
        silent = threading.Event()

        def served(zv: tuple[str, str | None]) -> int | None:
            zname, view = zv
            if base is not None and not silent.is_set():
                rc, out, err = _rndc_run(
                    base, "zonestatus", zname, *(["in", view] if view else [])
                )
                if rc != 0 and "timed out" in err:
                    silent.set()
                if rc == 0:
                    answer = _later_serial(
                        _zonestatus_serial(out), _zonestatus_signed_serial(out)
                    )
                    if answer is not None:
                        return answer
            rel = _zone_rel(zname, view)
            found = _later_serial(
                _soa_serial(prev / rel),
                _journal_end_serial(prev / (rel + _NAMED_JOURNAL_SUFFIX)),
            )
            if rel in was_signed:
                journal = prev / (rel + _NAMED_SIGNED_JOURNAL_SUFFIX)
                signed = _journal_end_serial(journal)
                if signed is None and (prev / (rel + ".signed")).is_file():
                    signed = _signed_serial(zname, prev / (rel + ".signed"), new_dir)
                found = _later_serial(found, signed)
            if found is None:
                log.warning(
                    "bind9_served_serial_unknown",
                    zone=zname,
                    view=view,
                    detail="the serial served before could not be read, so it "
                    "may go back",
                )
            return found

        ordered = sorted(sources, key=lambda zv: (zv[0], zv[1] or ""))
        serials = dict(zip(ordered, _parallel_map(served, ordered)))

        def latest(copies: Iterable[tuple[str, str | None]], name: str) -> int | None:
            found = floors.get(name)
            for zv in copies:
                found = _later_serial(found, serials.get(zv))
            return found

        held = {(h.zone, h.view) for h in self.held_back if h.served}
        for zv, copies in moved.items():
            zname, view = zv
            rel = _zone_rel(zname, view)
            staged = new_dir / rel
            if zv in held and (prev / rel).is_file():
                # A held zone's copy (#6147) was staged before named was
                # frozen, and the freeze set its journal aside: read the copy
                # again, file and journal in one.
                state = _named_zone_state(zname, prev / rel, new_dir)
                if isinstance(state, _NamedZoneState):
                    journal = staged.with_name(staged.name + _NAMED_JOURNAL_SUFFIX)
                    journal.unlink(missing_ok=True)
                    _write_new_inode(staged, state.text.encode())
            floor = latest(copies, zname)
            if floor is None:
                continue
            # The same file, signed as before and already the latest: named
            # carries it on under the serial it has.
            if serials.get(zv) == floor and (rel in was_signed) == (
                rel in self._signed_rels
            ):
                continue
            rendered = _soa_serial(staged)
            if rendered is None or _serial_later(rendered, floor):
                continue
            target = (floor + 1) % 2**32 or 1
            # A journal staged beside a file takes its serial from the journal.
            journal = staged.with_name(staged.name + _NAMED_JOURNAL_SUFFIX)
            if not journal.exists() and _set_rendered_serial(staged, target):
                log.info(
                    "bind9_moved_zone_serial_kept_from_going_back",
                    zone=zname,
                    view=view,
                    rendered=rendered,
                    served=floor,
                    serial=target,
                )
            else:
                log.warning(
                    "bind9_moved_zone_serial_not_kept",
                    zone=zname,
                    view=view,
                    served=floor,
                    detail="the staged zone file's serial could not be raised",
                )

        keep: dict[str, int] = {}
        for name in {zv[0] for zv in serials} | set(floors):
            floor = latest([zv for zv in serials if zv[0] == name], name)
            if name in unserved and floor is not None:
                keep[name] = floor
        try:
            if keep:
                _write_durable(path, json.dumps(keep, sort_keys=True).encode())
            else:
                path.unlink(missing_ok=True)
        except OSError as exc:
            log.warning("bind9_serial_floors_not_saved", error=str(exc))

    def _unsigned_rels(self) -> set[str]:
        try:
            data = json.loads((self.state_dir / _UNSIGNED_ZONES_FILE).read_text())
        except (OSError, ValueError):
            return set()
        return {str(rel) for rel in data} if isinstance(data, list) else set()

    def note_zone_signatures(self, zname: str, view: str | None, present: bool) -> None:
        """What the signature watch saw of a zone (#6011), kept across a start
        so that a copy without signatures is not carried into it (#6139)."""
        rel = _zone_rel(zname, view)
        rels = self._unsigned_rels()
        if present == (rel not in rels):
            return
        rels ^= {rel}
        try:
            _write_durable(
                self.state_dir / _UNSIGNED_ZONES_FILE,
                json.dumps(sorted(rels)).encode(),
            )
        except OSError as exc:
            log.warning("bind9_unsigned_zones_not_saved", error=str(exc))

    def _carry_candidates(
        self, new_dir: Path, prev: Path
    ) -> set[tuple[str, str | None]]:
        """The dynamic zones of the render whose copy in ``prev`` (the tree it
        replaces) may hold records no render put there (#2850).

        A zone is dynamic when the render wrote its ``.owned`` sidecar. One
        whose live file is still exactly a render, with no journal beside it,
        holds nothing else and is left alone: that keeps a group with views,
        which re-renders on every record change, from reading back every
        dynamic zone each time."""
        if not prev.exists():
            return set()
        sources = _view_carry_sources(new_dir, prev)
        return {
            zv
            for zv in _zone_views_under(new_dir)
            if _owned_sidecar(new_dir / _zone_rel(*zv)).is_file()
            and _may_hold_unrendered(prev / _zone_rel(*sources.get(zv, zv)))
        }

    def _carry_dynamic_updates(
        self,
        new_dir: Path,
        prev: Path,
        zones: Collection[tuple[str, str | None]],
        frozen: Collection[tuple[str, str | None]],
        hold: Collection[tuple[str, str | None]] = (),
        sources: Mapping[tuple[str, str | None], tuple[str, str | None]] | None = None,
    ) -> None:
        """Carry what named holds of each of ``zones`` and the render lacks
        into the staged file, before the swap sets named's copy aside (#2850).

        named's copy is its file in ``prev`` with the journal applied. On a
        running named the zone was frozen just before (``frozen``), so the
        file is fully written and no update can land until the reload. At a
        start nothing is running, and the file and journal are exactly what
        the last named left.

        Never fails the apply, and fails closed: a zone that could not be
        read back (an I/O error, a timeout), a merge ``named-checkzone``
        refuses, and a zone in ``hold`` (a running named refused its freeze)
        are held back (#1403) on named's own copy, so they cost the zone this
        render rather than its records. A file the checker reads and refuses
        is not held: named cannot load it either, and holding it would leave
        the zone unserved and fail every later apply. The render replaces it,
        and the records only named held are reported lost.

        ``sources``: a zone whose live copy is another view's (#3551), read
        from that copy instead of its own path."""
        # A zone only left unsigned (#6541) serves the new render.
        held = {
            (h.zone, h.view) for h in self.held_back if h.served and not h.unsigned
        }
        results = _parallel_map(
            lambda zv: self._carry_zone(
                new_dir,
                prev,
                zv,
                zv in held,
                zv in frozen,
                zv in hold,
                source=(sources or {}).get(zv),
            ),
            sorted(zones, key=lambda zv: (zv[0], zv[1] or "")),
        )
        newly_held = [h for h in results if h is not None]
        if newly_held:
            newly_held = self._keep_old_limits(new_dir, prev, newly_held, sources)
            self.held_back = (*self.held_back, *newly_held)

    def _carry_zone(
        self,
        new_dir: Path,
        prev: Path,
        zv: tuple[str, str | None],
        held: bool,
        frozen: bool,
        hold: bool = False,
        source: tuple[str, str | None] | None = None,
    ) -> HeldZone | None:
        zname, view = zv
        rel = _zone_rel(zname, view)
        staged = new_dir / rel
        live = prev / _zone_rel(*(source or zv))
        state = _named_zone_state(zname, live, new_dir)
        if isinstance(state, _Unloadable):
            # named cannot load this file either, so holding the zone on it
            # would leave it unserved and fail every apply after this one.
            # The render replaces it, as it always did; what named held of
            # it beyond the bundle is gone, and said so.
            log.error(
                "bind9_dynamic_records_lost",
                zone=zname,
                view=view,
                reason=state.reason,
                detail="named's copy of this zone does not load, so it is "
                "rendered from the bundle alone; any RFC 2136 record only "
                "named held is lost",
            )
            return None
        if state is None:
            # Fail closed: rendered from the bundle alone, the zone would drop
            # every record only named holds. Keep named's own file, and its
            # journal (named is stopped or the zone frozen, so the pair is
            # still), and hold the zone back.
            _copy_new_inode(live, staged)
            journal = live.with_name(live.name + ".jnl")
            if journal.is_file():
                _copy_new_inode(journal, staged.with_name(staged.name + ".jnl"))
            _restage_owned(live, staged)
            log.error(
                "bind9_dynamic_zone_held_back",
                zone=zname,
                view=view,
                reason="named's copy could not be read back",
                detail="kept named's own file and journal rather than render "
                "the zone without its RFC 2136 records",
            )
            return HeldZone(
                zname, view, "named's copy of the zone could not be read back", True
            )
        if hold:
            self._stage_named_copy(staged, live, state)
            log.error(
                "bind9_dynamic_zone_held_back",
                zone=zname,
                view=view,
                reason="named refused the freeze",
                detail="named may still take updates, so it keeps its own copy",
            )
            return HeldZone(zname, view, "named refused to freeze the zone", True)
        if held:
            # ``_check_zone_files`` refused the render and staged the live
            # file instead, which leaves the journal out: stage what named
            # holds, journal and all.
            self._stage_named_copy(staged, live, state)
            return None
        origin = zname.rstrip(".").lower() + "."
        staged_keys = _read_owned(_owned_sidecar(staged))
        if staged_keys is None:
            # Our own render: its record lines say what it holds.
            staged_keys = _rendered_rrset_keys(staged.read_text().splitlines(), origin)
        live_sidecar = _owned_sidecar(live)
        owned = _read_owned(live_sidecar, origin, staged_keys)
        if owned is None and live_sidecar.exists():
            # A damaged sidecar is not "no sidecar": carrying everything
            # would bring back what the control plane deleted. Its whole
            # lines still say what was shipped, on top of the previous
            # render's own lines where the file is still ours. Where named
            # rewrote the file and the sidecar lost the render's lines too
            # (no SOA), everything named holds is taken as owned, so nothing
            # is carried back that may have been deleted.
            previous = _owned_from_render(live, origin)
            owned = _salvage_owned(
                live_sidecar, origin, previous or set(), staged_keys
            )
            if previous is None and f"{origin} SOA" not in owned:
                owned = {key for key, _line in state.records}
            log.error(
                "bind9_owned_sidecar_damaged",
                zone=zname,
                view=view,
                detail="read what the control plane owns from its whole lines "
                "and the previous render instead",
            )
        withdrawn = self._withdrawn_mirrors(
            staged, zname, view, state, staged_keys, owned
        )
        staged_keys -= withdrawn
        lines, conflicts = _carried_records(state, origin, staged_keys, owned)
        if conflicts:
            log.warning(
                "bind9_dynamic_records_not_carried",
                zone=zname,
                view=view,
                rrsets=len(conflicts),
                sample=conflicts[:5],
                detail="a record the control plane manages owns this name",
            )
        if not lines and not withdrawn:
            return None
        rendered = staged.read_text()
        if withdrawn:
            rendered = "".join(
                line + "\n"
                for line in rendered.splitlines()
                if _render_line_key(line, origin) not in withdrawn
            )
            # Named's copy wins for these: not the control plane's to keep, so
            # a third party that adds one back is carried, not dropped.
            _append_owned(
                _owned_sidecar(staged), "".join(f"-{k}\n" for k in sorted(withdrawn))
            )
            log.info(
                "bind9_deleted_mirrors_withdrawn",
                zone=zname,
                view=view,
                rrsets=len(withdrawn),
                sample=sorted(withdrawn)[:5],
                detail="a record the ingest mirrored was deleted from named "
                "by RFC 2136 since; named's copy wins, so it is not served "
                "again from the mirror",
            )
        # The marker even with nothing carried: a file missing a withdrawn
        # mirror is not a bare render of the bundle, so the next start reads
        # it back again rather than rendering the mirror over it.
        _write_new_inode(
            staged,
            (
                _CARRY_MARKER
                + "\n"
                + rendered
                + (_CARRY_BLOCK + "\n" + "\n".join(lines) + "\n" if lines else "")
            ).encode(),
        )
        # Its serial is decided with every other zone's: by the freeze on a
        # running named, else by ``_settle_unfrozen_serials`` (#2864).
        # What is carried is in no RRset of the render, so it is counted alone;
        # the render's own were counted as it was written (#3582).
        sizes: dict[str, int] = {}
        for line in lines:
            owner, _ttl, _class, rtype = line.split(None, 4)[:4]
            sizes[f"{owner} {rtype}"] = sizes.get(f"{owner} {rtype}", 0) + 1
        reason = _rrset_over_limit(
            sizes, (self._zone_max_records or {}).get(rel)
        ) or self._checkzone(new_dir, zv)
        if reason is not None:
            self._stage_named_copy(staged, live, state)
            log.error(
                "bind9_dynamic_zone_held_back",
                zone=zname,
                view=view,
                reason=reason,
                detail="the render and named's RFC 2136 records do not load "
                "together; named keeps serving its own copy",
            )
            return HeldZone(zname, view, reason, True)
        log.info(
            "bind9_dynamic_records_carried",
            zone=zname,
            view=view,
            records=len(lines),
            owned_known=owned is not None,
        )
        return None

    def _withdrawn_mirrors(
        self,
        staged: Path,
        zname: str,
        view: str | None,
        state: _NamedZoneState,
        staged_keys: set[str],
        owned: set[str] | None,
    ) -> set[str]:
        """The ingest-mirror RRsets of the render to leave out: named held
        them and no longer does (#2850).

        A mirror row (``learned``) is the control plane's copy of a record a
        third party wrote; it is swept only once an ingest sweep reports the
        zone without it. A third party that deletes the record inside that
        window leaves the row in the bundle, and rendered over named's copy
        the record is served again, read back by the next sweep, and the row
        is never swept. So for a mirror named's copy wins, when named is
        known to have held it: this agent's last ingest sweep read it (only
        without views: the sweep reads one view), or the agent shipped it
        here (``.owned``). A mirror named never held is one a peer server
        learned, on its way here, and is rendered as before. Managed records
        are never withdrawn: for them the render wins.
        """
        mirrors = (self._learned_rrsets or {}).get(str(staged))
        if not mirrors:
            return set()
        held = {key for key, _line in state.records}
        evidence: set[str] = set(owned or ())
        if view is None:
            evidence |= _read_seen_keys(self.state_dir, zname) or set()
        return {
            key
            for key in mirrors
            if key in staged_keys and key not in held and key in evidence
        }

    def _settle_unfrozen_serials(
        self,
        new_dir: Path,
        prev: Path,
        only: Collection[tuple[str, str | None]] | None,
    ) -> None:
        """Keep each primary zone's served serial from going backwards where
        no running named decided it (#2864).

        A running named freezes a changed zone and ``_freeze_and_wait`` moves
        the render past the serial named serves. At a start nothing is
        running, and the render's serial is the control plane's
        ``last_serial``. named may have served a later one: an RFC 2136
        update moved it, or an earlier apply moved it past. Started on the
        render, the zone went backwards, and a secondary already holding the
        later serial does not transfer it again until the primary passes it.

        So the serial named last served is read from the previous live copy
        (its file, the journal applied, and the signed copy for an
        inline-signed zone), and the rule is the freeze's: a render not later
        than that is served at it when the data is what named served (a
        restart moves nothing), and one past it otherwise. A serial that
        cannot be read leaves the render's, logged: it says nothing about
        the zone's data, so it is no reason to hold the zone back.

        ``only``: the zones to settle; None, every primary zone of the render.
        """
        primary = getattr(self, "_primary_rels", set())
        zones = [
            zv
            for zv in _zone_views_under(new_dir)
            if _zone_rel(*zv) in primary
            and (only is None or zv in only)
            and (prev / _zone_rel(*zv)).is_file()
        ]
        _parallel_map(lambda zv: self._settle_serial(new_dir, prev, zv), zones)

    def _settle_serial(
        self, new_dir: Path, prev: Path, zv: tuple[str, str | None]
    ) -> None:
        zname, view = zv
        rel = _zone_rel(zname, view)
        staged = new_dir / rel
        live = prev / rel
        if staged.with_name(staged.name + _NAMED_JOURNAL_SUFFIX).exists():
            # A held zone's own file and journal (#6147): named takes the
            # serial from the journal, and would skip it for a file numbered
            # past its end.
            return
        rendered = _soa_serial(staged)
        state: _NamedZoneState | None = None
        if live.with_name(live.name + ".jnl").exists():
            read = _named_zone_state(zname, live, new_dir)
            state = read if isinstance(read, _NamedZoneState) else None
            served = state.serial if state is not None else None
        else:
            served = _soa_serial(live)
        signed = live.with_name(live.name + ".signed")
        # #6139 — at a start the signed copies have been read already.
        floor = self._signed_floor.get(rel)
        if floor is not None:
            served = _later_serial(served, floor)
        elif served is not None and signed.is_file():
            # An inline-signed zone serves the signed copy's serial, which
            # re-signing moves on its own; where that copy is not carried into
            # the new tree, named signs afresh from the raw serial.
            signed_serial = _signed_serial(zname, signed, new_dir)
            if signed_serial is None:
                log.warning(
                    "bind9_signed_serial_unknown",
                    zone=zname,
                    view=view,
                    detail="kept from going back below the raw serial only",
                )
            elif _serial_later(signed_serial, served):
                served = signed_serial
        if served is None:
            log.warning(
                "bind9_served_serial_unknown",
                zone=zname,
                view=view,
                detail="the serial named last served could not be read; the "
                "render's serial is used",
            )
            return
        if rendered is not None and _serial_later(rendered, served):
            return
        if rendered == served:
            # Not read back to compare: every zone of a start lands here
            # (record ops carry the serial, #2835), and a third party's
            # change to named's data moves named's serial past the render's.
            return
        # A carried signed copy is past the raw file's serial as a rule, so at
        # a start this is every signed zone: where the staged file is the live
        # one byte for byte (``_keep_live_serials``), there is nothing to read.
        same = not live.with_name(live.name + ".jnl").exists() and _same_file_bytes(
            staged, live
        )
        if not same:
            if state is None:
                read = _named_zone_state(zname, live, new_dir)
                state = read if isinstance(read, _NamedZoneState) else None
            merged = _named_zone_state(zname, staged, new_dir)
            same = (
                state is not None
                and isinstance(merged, _NamedZoneState)
                and _record_set(merged) == _record_set(state)
            )
        target = served if same else (served + 1) % 2**32 or 1
        if _set_rendered_serial(staged, target):
            log.info(
                "bind9_zone_serial_kept_from_going_back",
                zone=zname,
                view=view,
                rendered=rendered,
                served=served,
                serial=target,
                same_data=same,
            )

    def _zone_served(self, base: list[str], zv: tuple[str, str | None]) -> bool:
        zname, view = zv
        rc, _out, _err = _rndc_run(
            base, "zonestatus", zname, *(["in", view] if view else [])
        )
        return rc == 0

    def _sync_set_aside_journals(
        self,
        base: list[str],
        backup: Path,
        frozen: Collection[tuple[str, str | None]],
    ) -> None:
        """Have named write out each dynamic zone it was not reloaded for and
        whose journal the swap set aside (#2850).

        Such a zone's render did not change, so named kept serving it from
        memory, and an update it took just before the swap went into a
        journal that is now in ``backup``. Until named next writes the zone
        out, a restart would load the render alone. ``rndc sync`` writes it to
        the live file now."""
        live = self.state_dir / self.rendered_dir_name
        for zname, view in _zone_views_under(live):
            rel = _zone_rel(zname, view)
            if (zname, view) in frozen or not _owned_sidecar(live / rel).is_file():
                continue
            if not (backup / (rel + ".jnl")).exists():
                continue
            rc, out, err = _rndc_run(
                base, "sync", zname, *(["in", view] if view else [])
            )
            log.info(
                "bind9_set_aside_journal_synced",
                zone=zname,
                view=view,
                ok=rc == 0,
                detail=_first_line(err, out)[:200] if rc else "",
            )

    @staticmethod
    def _stage_named_copy(staged: Path, live: Path, state: _NamedZoneState) -> None:
        """Stage named's own copy of a zone, as a new inode, with the live
        ownership sidecar: the zone serves exactly what it served. The text
        holds the journal, so none stays beside it (#6147)."""
        staged.with_name(staged.name + _NAMED_JOURNAL_SUFFIX).unlink(missing_ok=True)
        _write_new_inode(staged, state.text.encode())
        _restage_owned(live, staged)

    def note_record_op_applied(self, op: dict[str, Any]) -> None:
        """Record in the live ``.owned`` sidecar what an applied record op
        gave the control plane, or took from it (#2850).

        An op lands between renders, so without this the next render could
        not tell a record the control plane added by op and later deleted
        from one a third party wrote. Only RRset ops, only on a dynamic zone
        (the sidecar exists), and only once the daemon took the op. A
        per-value delete leaves the RRset owned: it may keep other values.

        Never raises: the op is applied whatever happens to this note."""
        try:
            self._note_owned(op)
        except Exception as exc:  # noqa: BLE001 — bookkeeping, not the op
            log.warning("bind9_owned_sidecar_write_failed", error=str(exc))

    def _note_owned(self, op: dict[str, Any]) -> None:
        if op.get("op") not in RRSET_OP_KINDS:
            return
        rec = op.get("record")
        zname = str(op.get("zone_name") or "").rstrip(".")
        if not isinstance(rec, dict) or not zname or not rec.get("type"):
            return
        sidecar = self._live_owned_sidecar(zname)
        if sidecar is None:
            return
        rrset = rec.get("rrset") if isinstance(rec.get("rrset"), dict) else None
        members = rrset.get("members") if rrset is not None else None
        if members is not None:
            mark = "+" if members else "-"
        elif op["op"] in ("create", "update"):
            mark = "+"
        elif (rec.get("rrset_action") or "").lower() == "delete_value":
            return
        else:
            mark = "-"
        origin = zname.lower() + "."
        key = f"{_canon_owner(str(rec.get('name') or '@'), origin)} {str(rec['type']).upper()}"
        _append_owned(sidecar, f"{mark}{key}\n")

    def _live_owned_sidecar(self, zname: str) -> Path | None:
        """The live ``.owned`` of zone ``zname`` (no views), matched without
        regard to case: the file is named as the bundle spells the zone."""
        zones = self.state_dir / self.rendered_dir_name / "zones"
        zone_file = zones / f"{_zone_fname(zname)}.db"
        if not zone_file.is_file():
            want = f"{_zone_fname(zname).lower()}.db"
            try:
                zone_file = next(
                    p for p in zones.iterdir() if p.name.lower() == want and p.is_file()
                )
            except (OSError, StopIteration):
                return None
        sidecar = _owned_sidecar(zone_file)
        return sidecar if sidecar.is_file() else None

    def _thaw(self, base: list[str], zones: Collection[tuple[str, str | None]]) -> None:
        """Best-effort thaw of the zones ``_freeze_before_swap`` froze, on the way
        out of an apply that failed before its own thaw: a zone left frozen
        refuses every update until named restarts."""

        def thaw(zv: tuple[str, str | None]) -> None:
            zname, view = zv
            rc, _out, err = _rndc_run(
                base, "thaw", zname, *(["in", view] if view else [])
            )
            if rc != 0:
                log.warning(
                    "bind9_zone_thaw_failed", zone=zname, view=view, stderr=err[:200]
                )

        _parallel_map(thaw, list(zones))

    def _signal_reload(
        self,
        base: list[str] | None,
        changed: set[tuple[str, str | None]] | None,
        frozen: dict[tuple[str, str | None], int | None],
        still_frozen: set[tuple[str, str | None]],
        rendered: dict[tuple[str, str | None], int | None],
        restanzaed: Collection[tuple[str, str | None]] = (),
    ) -> bool:
        """Have the running named take the swapped-in tree, and confirm it did.

        ``restanzaed``: zones only asked about, their files unchanged (#6541).

        ``frozen`` maps each zone frozen before the swap to the serial named
        served it under; ``still_frozen`` is emptied once they are thawed.

        True when named took it through rndc and every changed zone was
        verified loaded; False on the SIGHUP fallback, which can verify
        nothing (and does not re-read a dynamic zone's file)."""
        # Signal daemon. Try rndc first; if the control channel cannot be
        # reached, fall back to SIGHUP, which named handles as a config +
        # zone reload.
        if base is not None:
            # ``reconfig`` picks up config changes and zones that were ADDED or
            # REMOVED — but by BIND's documented definition it "does not reload
            # existing zone files even if they have changed". That was fine
            # while a record edit rode the RFC 2136 path. Under split-horizon
            # (issue #24) it is not: the control plane deliberately stops
            # dispatching record ops for a group with views — an nsupdate to
            # loopback cannot target a view — and propagates record changes by
            # RE-RENDERING the zone file instead
            # (backend/app/services/dns/agent_config.py, has_views branch).
            # ``reconfig`` never reads that file back, so on any group with a
            # view every record created after the zone's first load was written
            # to disk and never served: the API returned 201 and the wire
            # answered NXDOMAIN forever. Proven live on a 3-node QA rig
            # 2026-08-06 — the record was present in
            # rendered/zones/<view>/<zone>.db while dig returned NXDOMAIN, and
            # the zone's own ``rndc zonestatus`` still showed the serial and
            # node count from the previous load.
            res = subprocess.run(
                [*base, "reconfig"], capture_output=True, text=True, check=False
            )
            if res.returncode == 0:
                # A frozen zone's serial was read once it was frozen; nothing
                # has moved it since.
                if changed is None:
                    rest = {
                        zv
                        for zv in _zone_views_under(
                            self.state_dir / self.rendered_dir_name
                        )
                        if zv not in frozen
                    }
                else:
                    rest = changed - frozen.keys()
                before = {**self._serving_serials(base, rest), **frozen}
                self._reload_rendered_zones(base, changed, already_frozen=frozen.keys())
                still_frozen.clear()
                self._sync_logging_runtime(base)
                self._verify_zones_loaded(
                    base,
                    None if changed is None else changed.union(restanzaed),
                    before,
                    rendered,
                )
                return True
            error = _first_line(res.stderr, res.stdout)
            # "rndc: 'reconfig' failed: TLS error" is named ANSWERING, and
            # refusing: a config ``named-checkconf`` passed but named cannot
            # run (an unreadable cert or key, a port already in use). named
            # keeps the old config. SIGHUP would be refused for the same
            # reason while this reported success (#1239), so it is the apply
            # failing. Only a channel that cannot be reached at all ("connect
            # failed", bad key) falls through to SIGHUP.
            if "'reconfig' failed:" in error:
                raise RuntimeError(f"named rejected the new config: {error}")
            log.warning("rndc_failed_falling_back_to_sighup", stderr=error)
            # Whatever was frozen before the swap must not stay frozen through
            # the fallback; the channel may well refuse this too.
            self._thaw(base, still_frozen)
            still_frozen.clear()
        self._sighup_reload()
        return False

    def _sighup_reload(self) -> None:
        """The no-rndc fallback. Degraded, and cannot be verified.

        SIGHUP is a config + zone reload, and like a plain reload it does NOT
        re-read a dynamic zone's file — and without rndc there is no
        freeze/thaw to force it. So on this path the split-horizon
        record-propagation fix does not apply and re-rendered record changes
        may not be served until named restarts. Nor is there a channel to
        ask named whether it took the config. What can be checked is that
        the signal was delivered and named survived it.
        """
        if not self.daemon_pid:
            raise RuntimeError("named is not running, so there is nothing to reload")
        try:
            os.kill(self.daemon_pid, signal.SIGHUP)
        except OSError as e:
            raise RuntimeError(
                f"could not signal named (pid {self.daemon_pid}): {e}"
            ) from e
        log.warning(
            "named_sighup_sent_record_propagation_degraded",
            pid=self.daemon_pid,
            note="SIGHUP does not re-read dynamic zone files; "
            "rendered record changes may not be served",
        )
        time.sleep(_SIGHUP_SETTLE_S)
        if not self.daemon_running():
            raise RuntimeError("named exited after being told to reload")

    def _await_named_started(self) -> bool:
        """Wait for a just-started named to answer, or to die (#1239).

        Raises if it exits: that is named refusing its config (or a port it
        cannot bind), and it used to be logged as ``named_started``. Returns
        True once ``rndc status`` answers, so the caller can go on to check
        the zones; False when it cannot tell (no rndc, or still silent at the
        timeout), which is logged and trusted.
        """
        rndc = shutil.which("rndc")
        base = self._rndc_base()
        started = time.monotonic()
        while True:
            if not self.daemon_running():
                raise RuntimeError(
                    "named exited during startup, so it refused this config; "
                    "its log has the reason"
                )
            if rndc:
                rc, _out, _err = _rndc_run(base, "status")
                if rc == 0:
                    return True
            elif time.monotonic() - started >= _SIGHUP_SETTLE_S:
                log.warning("named_start_unverified_no_rndc", pid=self.daemon_pid)
                return False
            if time.monotonic() - started >= _NAMED_START_TIMEOUT_S:
                log.warning(
                    "named_start_unconfirmed",
                    pid=self.daemon_pid,
                    timeout_s=_NAMED_START_TIMEOUT_S,
                )
                return False
            time.sleep(0.25)

    def _freeze_before_swap(
        self,
        base: list[str],
        new_dir: Path,
        live: Path,
        changed: set[tuple[str, str | None]] | None,
        carry: Collection[tuple[str, str | None]] = (),
        sources: Mapping[tuple[str, str | None], tuple[str, str | None]] | None = None,
    ) -> dict[tuple[str, str | None], int | None]:
        """Freeze each changed zone named serves, and wait until named has
        written it to its live file, before the new render goes in (#1407).

        ``rndc freeze`` makes named write its in-memory copy of a zone, the
        RFC 2136 updates it holds included, into the zone's file, and it
        answers once that write is queued, not done. Frozen after the swap, a
        zone holding updates had that write land on the new render (the file
        at the same path), where the thaw loaded it. Frozen before, the write
        lands on the file being replaced, and this waits for it: the file's
        serial equals the one named serves, frozen, from then on. A zone with
        nothing unwritten matches at once. A frozen zone takes no update, so
        none can start another write before ``_reload_rendered_zones`` reloads
        and thaws it.

        A zone the freeze refuses (named does not serve it yet, it is not
        dynamic, an operator froze it) keeps the freeze/reload/thaw after the
        swap. Its file, if any, is not touched here.

        The render must also be served under a serial later than named's
        (RFC 1982), or a secondary that holds named's serial never transfers
        the change, and a lower one is a serial going backwards. named runs
        ahead of the database's serial when something other than the control
        plane wrote the zone (a third party, #641) or the database went back
        (a revert, a restore). Such a render is staged under named's serial
        plus one.

        Returns each zone it froze, with the serial named serves it under.
        A write that has not landed by ``_ZONE_DUMP_TIMEOUT_S`` is logged and
        the swap goes on, as it did before: named can serve a serial its file
        does not carry with nothing left to write (the file edited outside the
        agent, or a zone the old order left with named's copy on disk after
        the render loaded), and an apply that waited on it forever would never
        land again. ``_verify_zones_loaded`` still fails the apply if named
        then serves anything but the render.
        """
        # A zone frozen here and then lost track of refuses every RFC 2136
        # update until named restarts. ``swap_and_reload`` thaws what this
        # returns; if it raises instead, after some zones froze (a worker of
        # the pool, #2180, or the wait below), it thaws them itself.
        froze: list[tuple[str, str | None]] = []
        try:
            return self._freeze_and_wait(
                base, new_dir, live, changed, froze, carry=carry, sources=sources
            )
        except BaseException:
            if froze:
                self._thaw(base, list(froze))
            raise

    def _freeze_and_wait(
        self,
        base: list[str],
        new_dir: Path,
        live: Path,
        changed: set[tuple[str, str | None]] | None,
        froze: list[tuple[str, str | None]],
        carry: Collection[tuple[str, str | None]] = (),
        sources: Mapping[tuple[str, str | None], tuple[str, str | None]] | None = None,
    ) -> dict[tuple[str, str | None], int | None]:
        """``_freeze_before_swap``'s body; appends each zone to ``froze`` the
        moment named confirms the freeze.

        ``carry``: dynamic zones whose RFC 2136 records are carried into the
        render (#2850). Done here, once named has written each frozen one
        out and before the serial is decided, so the serial is decided on
        the data that will be served, carried records included."""
        candidates = [
            (zname, view)
            for zname, view in _zone_views_under(new_dir)
            if (changed is None or (zname, view) in changed)
            # new to named, or moved between views: no file of it to replace
            and (live / _zone_rel(zname, view)).exists()
        ]

        def freeze(zv: tuple[str, str | None]) -> tuple[bool, int | None]:
            zname, view = zv
            scope = [zname, *(["in", view] if view else [])]
            rc, _out, _err = _rndc_run(base, "freeze", *scope)
            if rc != 0:
                return False, None
            froze.append(zv)  # list.append is atomic under the GIL
            rc, out, err = _rndc_run(base, "zonestatus", *scope)
            serving = _zonestatus_serial(out) if rc == 0 else None
            if serving is None:
                log.warning(
                    "bind9_frozen_zone_serial_unknown",
                    zone=zname,
                    view=view,
                    stderr=_first_line(err, out)[:200],
                )
            return True, serving

        # Each zone's freeze and zonestatus stay in order; zones run on the
        # bounded pool (#2180).
        frozen: dict[tuple[str, str | None], int | None] = {
            zv: serving
            for zv, (ok, serving) in zip(candidates, _parallel_map(freeze, candidates))
            if ok
        }
        pending = {zv: s for zv, s in frozen.items() if s is not None}
        deadline = time.monotonic() + _ZONE_DUMP_TIMEOUT_S
        while pending:
            for zv, dumped in list(pending.items()):
                if _soa_serial(live / _zone_rel(*zv)) == dumped:
                    del pending[zv]
            if not pending or time.monotonic() >= deadline:
                break
            time.sleep(_ZONE_DUMP_POLL_S)
        for (zname, view), dumped in pending.items():
            log.warning(
                "bind9_frozen_zone_not_written_out",
                zone=zname,
                view=view,
                serving=dumped,
                file_serial=_soa_serial(live / _zone_rel(zname, view)),
                waited_s=_ZONE_DUMP_TIMEOUT_S,
            )
        # Re-evaluated now, not only taken from ``carry``: a zone that was a
        # bare render when the candidates were chosen can have taken an
        # update since, which the freeze has just written out (#2850).
        carried = [
            zv
            for zv in frozen
            if zv in carry
            or (
                _owned_sidecar(new_dir / _zone_rel(*zv)).is_file()
                and _may_hold_unrendered(live / _zone_rel(*zv))
            )
        ]
        # #3551 — a copy a view takes back from a shared zone carries from the
        # defining view's copy, once that copy is frozen and written out.
        sources = sources or {}
        carried += [
            zv
            for zv, src in sources.items()
            if src in frozen
            and zv not in frozen
            and _owned_sidecar(new_dir / _zone_rel(*zv)).is_file()
            and _may_hold_unrendered(live / _zone_rel(*src))
        ]
        if carried:
            self._carry_dynamic_updates(new_dir, live, carried, frozen, sources=sources)
        for (zname, view), serving in frozen.items():
            staged = new_dir / _zone_rel(zname, view)
            # A journal staged beside a held zone's copy (#6147) must not meet
            # the serial moved below; named has just written the zone out.
            journal = staged.with_name(staged.name + _NAMED_JOURNAL_SUFFIX)
            journal.unlink(missing_ok=True)
            # An RPZ zone's serial is a hash of its content and nothing
            # transfers it (#2157): there is no secondary to keep ahead, and
            # comparing two 350k-name zones for it costs minutes (#4191).
            if _zone_rel(zname, view) in self._rpz_update_keys:
                continue
            serial = _soa_serial(staged)
            if serving is None or serial is None or _serial_later(serial, serving):
                continue
            same = (zname, view) not in pending and _same_zone_data(
                staged, live / _zone_rel(zname, view), zname
            )
            if same and serial == serving:
                # #2835 — named already serves this very data at this very
                # serial: in a group without views the record ops since the
                # last render carried both the records and the serial into
                # it, and the new render only writes them down. Moving it on
                # would serve a serial the control plane never assigned, and
                # its next op (one past this one) would then not be later.
                continue
            if same:
                # Named is AHEAD of the render with the same data: a move on
                # an earlier apply (or a third party's update, since undone)
                # took it there. Serve the render at named's own serial, not
                # one past it again. Without this every later structural
                # apply moved the zone once more, however long nothing in it
                # changed (#2835, D5: 03 to 12 in 36 minutes); the move past
                # named is for data a secondary has not seen, and this data it
                # has.
                if _set_rendered_serial(staged, serving):
                    log.info(
                        "bind9_zone_serial_kept_at_served",
                        zone=zname,
                        view=view,
                        rendered=serial,
                        serving=serving,
                    )
                continue
            # Past 2**32 - 1 the next serial is 0, which the render reads as
            # "no serial" (``_write_zone_file``); 1 is later too.
            later = (serving + 1) % 2**32 or 1
            if _set_rendered_serial(staged, later):
                log.info(
                    "bind9_zone_serial_moved_past_served",
                    zone=zname,
                    view=view,
                    rendered=serial,
                    serving=serving,
                    serial=later,
                )
        return frozen

    def _serving_serials(
        self, base: list[str], only: set[tuple[str, str | None]] | None
    ) -> dict[tuple[str, str | None], int | None]:
        """Each zone's serial as named serves it, BEFORE the reload.

        What ``_verify_zones_loaded`` needs to tell "named loaded a file
        whose serial was later still" from "named is still on the old zone,
        which happened to be ahead". A zone named does not serve yet (a new
        one) reads ``None``.
        """
        if not shutil.which("rndc"):
            return {}
        live = self.state_dir / self.rendered_dir_name
        zones = [zv for zv in _zone_views_under(live) if only is None or zv in only]

        def serial(zv: tuple[str, str | None]) -> int | None:
            zname, view = zv
            rc, stdout, _err = _rndc_run(
                base, "zonestatus", zname, *(["in", view] if view else [])
            )
            return _zonestatus_serial(stdout) if rc == 0 else None

        return dict(zip(zones, _parallel_map(serial, zones)))

    def _verify_zones_loaded(
        self,
        base: list[str],
        only: set[tuple[str, str | None]] | None,
        before: dict[tuple[str, str | None], int | None] | None = None,
        rendered: dict[tuple[str, str | None], int | None] | None = None,
    ) -> None:
        """Confirm named is serving what was just rendered (#1224, #1239).

        ``rndc reload <zone>`` queues the load and exits 0 whatever happens
        next; verified against BIND 9.20, a zone file named cannot parse
        still answers "zone reload queued". A failed load leaves the zone on
        its OLD serial, and a new zone that failed says "zone not loaded".
        So ask each zone for its serial until it matches the file, or give
        up at ``_ZONE_LOAD_TIMEOUT_S`` and raise.

        The expected serial is the render's, as staged before the swap
        (``rendered``), not the live file's read back after the reload. A
        freeze issued after the swap used to write named's own copy of a zone
        over the render, serial included, and reading the file back then
        passed named's copy as the render (#1407); the zones are now frozen
        before the swap (``_freeze_before_swap``), and this holds the apply
        to the render either way. A zone missing from ``rendered`` (or a call
        without it, as at first start) is checked against its live file. A
        serial later than the expected one is accepted too, since an RFC 2136
        update can land after the thaw, but only if it MOVED from what named
        served before the reload (``before``): a zone whose in-memory serial
        was already ahead of the render, and still reads that same serial,
        may never have loaded the render at all.

        An RPZ zone's serial is derived from its content (#2157), so a
        changed RPZ zone is verified here like any other; one rendered from a
        bundle with no content hash keeps the old constant serial 1, and its
        load is covered only by the pre-swap ``named-checkzone``.
        """
        if not shutil.which("rndc"):
            return
        live = self.state_dir / self.rendered_dir_name
        pending = {
            zv: (
                rendered[zv]
                if rendered is not None and zv in rendered
                else _soa_serial(live / _zone_rel(*zv))
            )
            for zv in _zone_views_under(live)
            if only is None or zv in only
        }
        total = len(pending)
        checked = {_zone_rel(*zv) for zv in pending}
        why: dict[tuple[str, str | None], str] = {}
        deadline = time.monotonic() + _ZONE_LOAD_TIMEOUT_S

        def check(item: tuple[tuple[str, str | None], int | None]) -> str | None:
            """None once the zone serves the render, else why not yet."""
            (zname, view), want = item
            rc, out, err = _rndc_run(
                base, "zonestatus", zname, *(["in", view] if view else [])
            )
            if rc != 0:
                return _first_line(err, out)
            got = _zonestatus_serial(out)
            prior = (before or {}).get((zname, view))
            loaded = (
                want is None
                or got == want
                or (
                    got is not None
                    and _serial_at_least(got, want)
                    and (prior is None or got != prior)
                )
            )
            return None if loaded else f"serving serial {got}, file has {want}"

        while pending:
            # Each pass asks every pending zone once, on the bounded pool (#2180).
            items = list(pending.items())
            for (zv, _want), reason in zip(items, _parallel_map(check, items)):
                if reason is None:
                    del pending[zv]
                else:
                    why[zv] = reason
            if not pending or time.monotonic() >= deadline:
                break
            time.sleep(_ZONE_LOAD_POLL_S)
        # Remember what named did not load, for the retry (#4080); a zone that
        # loaded is forgotten.
        self._unloaded_zones = (self._unloaded_zones - checked) | {
            _zone_rel(*zv) for zv in pending
        }
        if pending:
            listed = [
                f"{_zone_label(*zv)}: {why.get(zv, 'no answer')}" for zv in pending
            ]
            more = f" (and {len(listed) - 5} more)" if len(listed) > 5 else ""
            raise RuntimeError(
                "named did not load the new zone files: " + "; ".join(listed[:5]) + more
            )
        log.info("bind9_zones_verified", zones=total, selective=only is not None)

    def _sync_logging_runtime(self, base: list[str]) -> None:
        """Assert named's runtime query + response logging after a reconfig.

        ``rndc reconfig`` applies neither ``querylog`` nor ``responselog``.
        Both are live switches that reconfig deliberately leaves as the
        running server was last told, rather than stamping the file's value
        over an operator's ``rndc`` override. Verified against BIND 9.20:

        * ``responselog`` (issue #914, 9.20.26): the swapped-in config said
          ``responselog yes;``, the reconfig succeeded, and ``rndc status``
          still reported ``response logging is OFF``.
        * ``querylog`` (issue #2249, 9.20.29): the same, in both
          directions. A named started with query logging off stays off
          after a reconfig that adds the ``queries`` category, with or
          without ``querylog yes;``; one started with it on stays on after
          a reconfig that removes both. The #914 version of this method
          claimed query logging followed its category on reload. It does
          so only at startup, so enabling query logging on a running server
          logged nothing until named restarted, and with response logging
          on the control plane dropped every response line as an orphan.

        The desired state is read back off the config we just swapped in
        rather than threaded down from the bundle, so it cannot disagree
        with what named is actually running — the same reason #899 and
        #734 assert on the rendered config rather than the stored row.

        Best effort: a failure leaves the config-file value to take effect
        at the next restart, so it is logged rather than raised.
        """
        conf = self.state_dir / self.rendered_dir_name / "named.conf"
        try:
            text = conf.read_text()
        except OSError as exc:
            log.warning("rndc_logging_conf_unreadable", error=str(exc))
            return
        for switch in ("querylog", "responselog"):
            marker = re.search(rf"^\s*{switch}\s+yes\s*;", text, re.MULTILINE)
            desired = marker is not None
            res = subprocess.run(
                [*base, switch, "on" if desired else "off"],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                # An older named has no ``responselog`` command at all, which
                # is a legitimate reason to land here — hence warning, not
                # error, and no exception.
                log.warning(
                    f"rndc_{switch}_failed",
                    desired=desired,
                    stderr=res.stderr.strip(),
                )

    def rendered_zone_views(self) -> list[tuple[str, str | None]]:
        """``(zone_name, view_name)`` for every zone file we just rendered.

        Read back off the rendered tree rather than threaded down from
        ``render()`` so it cannot drift from what is actually on disk — the
        layout is ``rendered/zones/<view>/<zone>.db`` under split-horizon and
        ``rendered/zones/<zone>.db`` without views, which is exactly the
        ``file_prefix`` contract ``_zone_stanza`` writes.
        """
        return _zone_views_under(self.state_dir / self.rendered_dir_name)

    def _changed_zones(
        self, new_dir: Path, prev_dir: Path
    ) -> set[tuple[str, str | None]] | None:
        """Which zones of the render in ``new_dir`` differ from the previous one.

        ``None`` means "cannot tell — reload everything": no previous tree (first
        render after a cold start), or a read error. Returning the empty set is
        therefore meaningfully different from ``None`` and must stay that way.

        This is what keeps the reload proportional to the edit. A group with
        views re-renders on EVERY record change (records are folded into the
        structural etag there), so reloading the whole tree each time turns one
        record edit into an rndc freeze/reload/thaw storm across every zone —
        with the deep test tiers mutating records continuously, that is a real
        load amplification on an 8-12 GiB appliance, not a theoretical one.
        Comparing the rendered bytes costs one read per zone and collapses it to
        the zones that actually moved.
        """
        return _zones_differing(new_dir, prev_dir)

    def _reload_rendered_zones(
        self,
        base: list[str],
        only: set[tuple[str, str | None]] | None = None,
        already_frozen: Collection[tuple[str, str | None]] = (),
    ) -> None:
        """Make named re-read the zone files ``reconfig`` just ignored.

        Every primary zone we render carries an ``allow-update`` clause — the
        group's loopback TSIG grant is ALWAYS included so control-plane record
        ops can flow (see ``_render_allow_update``), which makes the zone
        DYNAMIC as far as named is concerned. named will not re-read a dynamic
        zone's file on a plain reload, because doing so would silently discard
        journal contents; it has to be frozen first. So: freeze → reload →
        thaw, per zone, per view. ``freeze``/``thaw`` fail harmlessly on a zone
        that is not dynamic, and the plain ``reload`` covers that case, so one
        sequence is correct for both.

        Best-effort by design: a zone that will not reload must not stop the
        rest from reloading. Whether each one actually loaded is decided
        afterwards by ``_verify_zones_loaded`` (#1224): ``rndc reload``
        exits 0 even for a file named cannot parse, so the return code here
        says nothing about the load.

        Two known subtleties, recorded so nobody chases them as bugs:

        * **Zones holding RFC 2136 updates.** ``freeze`` makes named write its
          in-memory zone into the zone's file, asynchronously. Issued here,
          after the swap, that write landed on the new render and the thaw
          loaded it, so the render never landed (#1407: a zone-level edit
          dropped, the served serial going backwards). ``swap_and_reload``
          therefore freezes every changed zone named serves before the swap
          and waits for that write (``_freeze_before_swap``); those zones
          arrive here in ``already_frozen`` and are only reloaded and thawed.
          The freeze here remains for the zones it could not freeze then: new
          to named, or not dynamic, where it fails harmlessly.
        * **DNSSEC inline-signed zones.** ``freeze``/``thaw`` semantics for
          inline-signed dynamic zones vary across BIND versions (older ones
          refuse, or do not re-read the raw zone on thaw). On BIND 9.20 it
          works: verified 2026-09-29, an edited inline-signed zone reloaded
          through freeze/reload/thaw and served the new record, with
          ``zonestatus`` reporting the raw serial first and the signed one
          after (which ``_zonestatus_serial`` relies on).
        """
        all_zones = self.rendered_zone_views()
        targets = all_zones if only is None else [z for z in all_zones if z in only]

        def reload(zv: tuple[str, str | None]) -> None:
            zname, view = zv
            scope = [zname] + (["in", view] if view else [])
            verbs = (
                ("reload", "thaw")
                if (zname, view) in already_frozen
                else ("freeze", "reload", "thaw")
            )
            froze_here = False
            try:
                for verb in verbs:
                    res = subprocess.run(
                        [*base, verb, *scope],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if verb == "freeze":
                        froze_here = res.returncode == 0
                    elif verb == "thaw":
                        froze_here = False
                    if res.returncode != 0 and verb == "reload":
                        log.warning(
                            "bind9_zone_reload_failed",
                            zone=zname,
                            view=view,
                            stderr=res.stderr.strip()[:200],
                        )
            except BaseException:
                # A zone this call froze must not stay frozen because a later
                # verb could not run; zones frozen before the swap are thawed
                # by ``swap_and_reload``'s own ``finally``.
                if froze_here:
                    _rndc_run(base, "thaw", *scope)
                raise

        # One zone's verbs stay in order; zones run on the bounded pool (#2180).
        _parallel_map(reload, targets)
        log.info(
            "bind9_rendered_zones_reloaded",
            zones=len(targets),
            of=len(all_zones),
            selective=only is not None,
        )

    #: ``zone file rel -> (key name, secret, algorithm)`` for every RPZ zone
    #: the last render made dynamic: the key named is told may update it, and
    #: the one this agent signs the updates with. Empty when the bundle has no
    #: usable key (no loopback key; a view without a transfer key).
    _rpz_update_keys: dict[str, tuple[str, str, str]] = {}  # noqa: RUF012

    def _rpz_applied_path(self, rel: str) -> Path:
        return self.state_dir / _RPZ_APPLIED_DIR / rel

    def _rpz_drop_snapshot(self, rel: str) -> None:
        for p in (self._rpz_applied_path(rel), _rpz_sidecar(self._rpz_applied_path(rel))):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass  # a snapshot that cannot be removed fails its hash check

    def _rpz_incremental(
        self,
        new_dir: Path,
        changed: set[tuple[str, str | None]],
    ) -> set[tuple[str, str | None]]:
        """Settle every changed RPZ zone that named can take as updates, and
        take it out of ``changed`` (#4191).

        Runs before the freeze that precedes the swap, against the running
        named and the config it already has. Returns the zones named now holds
        the new content of, by update; a zone whose update fails stays in
        ``changed`` and goes through the freeze / reload it always did.
        A zone whose render is exactly what the snapshot says named holds is
        not changed at all (named's own dump had overwritten its live file).
        """
        done: set[tuple[str, str | None]] = set()
        if not self._rpz_update_keys or dns is None:
            return done
        for zv in sorted(changed, key=lambda z: (z[0], z[1] or "")):
            rel = _zone_rel(*zv)
            key = self._rpz_update_keys.get(rel)
            if key is None or rel in self._unloaded_zones:
                continue
            snap = self._rpz_applied_path(rel)
            new = new_dir / rel
            if not new.is_file() or _rpz_intact(snap) is None:
                continue
            try:
                if os.path.samefile(snap, new) or _same_file_bytes(snap, new):
                    changed.discard(zv)
                    continue
                diff = _rpz_diff(snap, new)
                if diff is None:
                    log.info("bind9_rpz_incremental_skipped", zone=zv[0], view=zv[1])
                    continue
                self._rpz_send(zv, key, diff)
            except Exception as exc:  # noqa: BLE001 - any failure means: reload
                log.warning(
                    "bind9_rpz_incremental_failed",
                    zone=zv[0],
                    view=zv[1],
                    error=str(exc)[:200],
                    detail="falling back to a full render and reload",
                )
                # named may hold part of the change: the snapshot no longer
                # says what it holds.
                self._rpz_drop_snapshot(rel)
                continue
            changed.discard(zv)
            done.add(zv)
            log.info(
                "bind9_rpz_incremental_applied",
                zone=zv[0],
                view=zv[1],
                added=len(diff.adds),
                removed=len(diff.removes),
            )
        return done

    def _rpz_send(
        self,
        zv: tuple[str, str | None],
        key: tuple[str, str, str],
        diff: _RpzDiff,
    ) -> None:
        """Send ``diff`` to the zone ``zv`` over loopback and read a sample
        back; raises on any refusal or mismatch."""
        zname = zv[0].rstrip(".") + "."
        name, secret, algorithm = key
        keyring = dns.tsigkeyring.from_text({name: secret})
        for msg in _rpz_update_messages(zname, keyring, name, algorithm, diff):
            resp = dns.query.tcp(msg, "127.0.0.1", timeout=30)
            if resp.rcode() != 0:
                raise RuntimeError(f"update refused: rcode={resp.rcode()}")
        self._rpz_confirm(zname, keyring, name, algorithm, diff)

    def _rpz_confirm(
        self, zone: str, keyring: Any, keyname: str, algorithm: str, diff: _RpzDiff
    ) -> None:
        """An RFC 2136 update that names nothing it can apply still answers
        NOERROR, so read a spread of the added and removed records back."""
        origin = dns.name.from_text(zone)
        for lines, want in ((diff.adds, True), (diff.removes, False)):
            for line in _sample(lines, _RPZ_CONFIRM_SAMPLE):
                owner, rtype, rdata = _rpz_split(line)
                qname = dns.name.from_text(owner, origin)
                q = dns.message.make_query(
                    qname, rtype, flags=0, use_edns=False
                )
                q.use_tsig(
                    keyring, keyname=keyname, algorithm=dns.name.from_text(algorithm)
                )
                resp = dns.query.tcp(q, "127.0.0.1", timeout=10)
                have = any(
                    rr.to_text() == dns.rdata.from_text(
                        dns.rdataclass.IN, dns.rdatatype.from_text(rtype), rdata, origin
                    ).to_text()
                    for rrset in resp.answer
                    for rr in rrset
                )
                if have != want:
                    raise RuntimeError(
                        f"{owner} {rtype} is "
                        f"{'missing after' if want else 'still present after'} the update"
                    )

    def _rpz_incremental_undo(self, done: Collection[tuple[str, str | None]]) -> None:
        """An apply failed after named took updates for ``done``: it holds
        content the (reverted) tree does not, so the zones are checked again
        by the next apply instead of being trusted."""
        for zname, view in done:
            rel = _zone_rel(zname, view)
            self._rpz_drop_snapshot(rel)
            self._unloaded_zones = self._unloaded_zones | {rel}

    def _rpz_refresh_snapshots(self) -> None:
        """Record what named now holds of each dynamic RPZ zone: a link to the
        file the live tree has, when its sidecar vouches for it. Everything
        else is dropped, so a snapshot never outlives the zone or says more
        than was verified."""
        live = self.state_dir / self.rendered_dir_name
        for rel in self._rpz_update_keys:
            src = live / rel
            snap = self._rpz_applied_path(rel)
            try:
                if snap.is_file() and src.is_file() and os.path.samefile(snap, src):
                    continue
                info = _rpz_intact(src)
                if info is None:
                    self._rpz_drop_snapshot(rel)
                    continue
                old = _rpz_intact(snap)
                if old is not None and old.digest == info.digest:
                    continue
                snap.parent.mkdir(parents=True, exist_ok=True)
                _link_or_copy(src, snap)
                _write_rpz_sidecar(snap, info.key, info.digest)
            except OSError as exc:
                log.warning("bind9_rpz_snapshot_failed", zone=rel, error=str(exc)[:200])
                self._rpz_drop_snapshot(rel)
        root = self.state_dir / _RPZ_APPLIED_DIR
        if root.is_dir():
            for p in list(root.rglob("*")):
                if not p.is_file():
                    continue
                rel = p.relative_to(root).as_posix().removesuffix(_RPZ_HASH_SUFFIX)
                if rel not in self._rpz_update_keys:
                    p.unlink(missing_ok=True)

    # ── Record ops (RFC 2136 over loopback) ─────────────────────────────────

    def _ddns_keyring(self) -> Any:
        """The loopback TSIG keyring, parsed once and again only when the key
        file changes (#5025: it was read and parsed for every op)."""
        tsig_path = self.state_dir / self.rendered_dir_name / "tsig" / "ddns.key"
        if not tsig_path.exists():
            # Upgrade: the live named.conf still includes the pre-#2648 path
            # until the next apply swaps a new tree in.
            tsig_path = self.state_dir / "tsig" / "ddns.key"
        try:
            st = tsig_path.stat()
        except OSError:
            return None
        sig = (str(tsig_path), st.st_mtime_ns, st.st_size, st.st_ino)
        cached = getattr(self, "_ddns_keyring_cache", None)
        if cached is not None and cached[0] == sig:
            return cached[1]
        keyring = None
        # Very small parser — supports the one-line key we render above.
        m = re.search(
            r'key\s+"([^"]+)".*?secret\s+"([^"]+)"', tsig_path.read_text(), re.DOTALL
        )
        if m:
            keyring = dns.tsigkeyring.from_text({m.group(1): m.group(2)})
        self._ddns_keyring_cache = (sig, keyring)
        return keyring

    def _fill_op_update(self, upd: Any, op: dict[str, Any], zone: str) -> None:
        """Put the RR changes of record / RRset op ``op`` for zone ``zone`` into
        ``upd``, with the apex bookkeeping that goes with them. Neither a serial
        nor sending: the one-op path and the batch path (#5025) add their own."""
        rec = op["record"]
        name = rec.get("name") or "@"
        rtype = rec["type"]
        value = rec["value"]
        # rec.get returns None when the field exists with null value (which
        # is the common case from JSON), so fall back explicitly.
        ttl_value = rec.get("ttl")
        ttl = ttl_value if ttl_value is not None else 3600

        wire_value = _wire_value(rtype, value, rec)

        # #773 — the control plane ships the complete desired RRset for the
        # (name, type) this op touches, so the update is expressed as one
        # atomic whole-RRset write: dnspython's ``replace`` with N rdatas emits
        # a single delete-RRset followed by N adds in ONE message. That is what
        # makes a name with several values — round-robin A, a backup MX, SPF
        # beside a verification TXT — survive. Applying the same RRset twice is
        # a no-op, so ops are idempotent and replay-safe rather than
        # order-dependent.
        #
        # An empty member list means the RRset should not exist at all (the op
        # deleted its last value).
        rrset = rec.get("rrset") if isinstance(rec.get("rrset"), dict) else None
        members = rrset.get("members") if rrset is not None else None

        if rrset is not None and members is not None and op["op"] in RRSET_OP_KINDS:
            # ``or ttl`` would swallow a legitimate TTL of 0 (RFC 2181 allows
            # it and it is how "never cache this" is expressed), so test for
            # absence rather than falsiness.
            rrset_ttl = rrset.get("ttl")
            # Parse each member on its own before handing the list to
            # ``replace``, which parses internally and would fail the WHOLE op
            # on one bad value. That matters because the members are siblings
            # the op did not ask about: one legacy or imported row dnspython
            # cannot read would otherwise block every future write to the name,
            # not just its own. Skip it with a warning instead — an rdata that
            # will not parse cannot be served either way, and the value the
            # operator is actually changing still lands. The op's OWN value is
            # not skipped: a failure there is the operator's edit failing, and
            # must surface as one.
            own_wire = wire_value
            wire_members: list[str] = []
            for m in members:
                candidate = _wire_value(rtype, m.get("value") or "", m)
                if candidate == own_wire or _parses_as_rdata(rtype, candidate):
                    wire_members.append(candidate)
                else:
                    log.warning(
                        "rrset_member_unparseable_skipped",
                        zone=zone,
                        name=name,
                        type=rtype,
                        value=candidate,
                    )
            if wire_members:
                upd.replace(
                    name,
                    int(ttl if rrset_ttl is None else rrset_ttl),
                    rtype,
                    *wire_members,
                )
            else:
                upd.delete(name, rtype)
        else:
            # Fallback for an op enqueued by a control plane that predates the
            # ``rrset`` payload. ``rrset_action`` is the older, per-op override
            # for these semantics — DNS pools set it because N A records share
            # one name there and a bare ``replace`` clobbers siblings.
            rrset_action = (rec.get("rrset_action") or "").lower()
            if op["op"] in ("create", "update"):
                if rrset_action == "add":
                    upd.add(name, ttl, rtype, wire_value)
                else:
                    upd.replace(name, ttl, rtype, wire_value)
            elif op["op"] == "delete":
                if rrset_action == "delete_value":
                    # Remove the specific RR only; sibling RRs at the same
                    # (name, rtype) survive. Used by pool member removal so
                    # taking one member out doesn't drop the rest.
                    upd.delete(name, rtype, wire_value)
                else:
                    # Some BIND configurations reject the RR-specific delete
                    # form (value must exactly match a live RR) when the
                    # running daemon has drifted from the zone file. Delete
                    # by (name, rtype) so any matching RR gets cleared.
                    # Idempotent.
                    upd.delete(name, rtype)
            else:
                raise ValueError(f"unknown op: {op['op']}")
        if rrset is not None and members is not None and op["op"] in RRSET_OP_KINDS:
            self._reconcile_apex(upd, zone, name, rtype.upper(), wire_members)

    def apply_record_op(self, op: dict[str, Any]) -> dict[str, Any] | None:
        # DNSSEC ops (issue #49). BIND9 signs from the rendered config
        # (inline-signing), so sign/unsign need no per-op action here — the
        # zone's dnssec_enabled flip already reshaped the bundle + triggered a
        # reload. A manual rollover is the one thing that needs an rndc call.
        op_kind = op.get("op")
        # #2835 — forget what the last op left this zone at before anything
        # else, DNSSEC ops included: the sync loop asks ``reached_serial``
        # after every op, and a value left from an earlier one is stale.
        self._op_reached_map().pop(
            str(op.get("zone_name") or "").rstrip(".").lower(), None
        )
        if op_kind == "dnssec_rollover":
            return self._dnssec_rollover(op)
        if op_kind in ("dnssec_sign", "dnssec_unsign"):
            return None

        if dns is None:
            raise RuntimeError("dnspython not installed — cannot apply record ops")
        zone = op["zone_name"].rstrip(".") + "."
        rec = op["record"]
        name = rec.get("name") or "@"
        rtype = rec["type"]
        upd = dns.update.Update(zone, keyring=self._ddns_keyring())
        self._fill_op_update(upd, op, zone)
        self._send_update(
            upd,
            zone,
            op.get("target_serial"),
            f"op={op['op']} name={name} type={rtype}",
        )
        # Explicit None so the record-op path matches the dict|None return
        # type the DNSSEC branches use (no implicit fall-through).
        return None

    # #5025 — a run of ops for one zone shares one RFC 2136 message (one
    # connection, one pair of SOA reads, one zone transaction in named) up to
    # these bounds. #5251 — named numbers each message that does not carry a
    # later SOA itself, so a change (the ops of one zone with one
    # ``target_serial``) that reaches it in two messages is served one serial
    # past its target. The bounds therefore only ever close a message BETWEEN
    # two changes; a change larger than them goes in a message of its own, cut
    # only at ``_MESSAGE_MAX_BYTES``, which keeps the message under the 65,535
    # bytes a DNS message over TCP can carry (``_op_size`` is an upper bound of
    # each op's wire size, and the header, SOA and TSIG fit in the rest).
    _BATCH_MAX_OPS = 200
    _BATCH_MAX_BYTES = 40_000
    _MESSAGE_MAX_BYTES = 60_000

    def plan_op_batches(self, ops: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
        """Group the RRset ops of one zone into messages (#5025, #5251).

        Only an op whose whole effect is its own RRset batches. Anything else
        is a run of one, applied exactly as before: DNSSEC ops, the older
        per-value payloads, and an op that can change the zone's apex (the apex
        NS set, or an address the apex glue depends on), whose bookkeeping
        reads what named serves between ops. Such an op is a barrier for its
        zone: no run of that zone reaches across it.

        A zone's ops keep their order. Ops of DIFFERENT zones do not: an op is
        added to the open run of its zone even when ops of other zones came in
        between, and the run is applied where its first op stood. Zones are
        independent in named, and a lease's forward and reverse ops arrive
        interleaved (one A, one PTR, …) under one serial per zone; kept in
        page order each forward op would be a message of its own, and the zone
        would be served one serial past its target per op after the first."""
        entries: list[tuple[str | None, list[dict[str, Any]]]] = []
        open_runs: dict[str, list[dict[str, Any]]] = {}
        apex_cache: dict[str, tuple[str, set[str]] | None] = {}
        for op in ops:
            zone = self._batchable_zone(op, apex_cache)
            if zone is None:
                barrier = op.get("zone_name")
                if barrier:
                    open_runs.pop(str(barrier).rstrip(".").lower(), None)
                else:
                    open_runs.clear()
                entries.append((None, [op]))
                continue
            run = open_runs.get(zone)
            if run is None:
                run = open_runs[zone] = []
                entries.append((zone, run))
            run.append(op)
        batches: list[list[dict[str, Any]]] = []
        for zone, run in entries:
            batches.extend([run] if zone is None else self._pack_run(run))
        return batches

    def _pack_run(self, run: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
        """Cut one zone's run into messages, never inside a change (#5251)
        unless the change alone exceeds ``_MESSAGE_MAX_BYTES``."""
        changes: list[list[dict[str, Any]]] = []
        for op in run:
            if changes and changes[-1][-1].get("target_serial") == op.get("target_serial"):
                changes[-1].append(op)
            else:
                changes.append([op])
        messages: list[list[dict[str, Any]]] = []
        cur: list[dict[str, Any]] = []
        cur_bytes = 0
        for change in changes:
            size = sum(_op_size(op) for op in change)
            if cur and (
                len(cur) + len(change) > self._BATCH_MAX_OPS
                or cur_bytes + size > self._BATCH_MAX_BYTES
            ):
                messages.append(cur)
                cur, cur_bytes = [], 0
            if len(change) <= self._BATCH_MAX_OPS and size <= self._BATCH_MAX_BYTES:
                cur.extend(change)
                cur_bytes += size
                continue
            # A change over the bounds: a message (or more) of its own.
            part: list[dict[str, Any]] = []
            part_bytes = 0
            for op in change:
                op_bytes = _op_size(op)
                if part and part_bytes + op_bytes > self._MESSAGE_MAX_BYTES:
                    messages.append(part)
                    part, part_bytes = [], 0
                part.append(op)
                part_bytes += op_bytes
            messages.append(part)
        if cur:
            messages.append(cur)
        return messages

    def _batchable_zone(
        self, op: dict[str, Any], apex_cache: dict[str, tuple[str, set[str]] | None]
    ) -> str | None:
        """The zone key of ``op`` when it may share a message, else None."""
        rec = op.get("record")
        if op.get("op") not in RRSET_OP_KINDS or not isinstance(rec, dict):
            return None
        rrset = rec.get("rrset")
        if not isinstance(rrset, dict) or rrset.get("members") is None:
            return None
        if not op.get("zone_name") or not rec.get("type"):
            return None
        key = str(op["zone_name"]).rstrip(".").lower()
        if key not in apex_cache:
            state = self._apex_state(key)
            apex_cache[key] = (
                None
                if state is None
                else (key + ".", _apex_address_names(key + ".", state.get("primary_ns")))
            )
        apex = apex_cache[key]
        if apex is not None:
            origin, addresses = apex
            owner = _zone_file_name(str(rec.get("name") or "@"), origin).lower()
            rtype = str(rec["type"]).upper()
            if (rtype == "NS" and owner == origin) or (
                rtype in {"A", "AAAA"} and owner in addresses
            ):
                return None
        return key

    def apply_record_op_batch(self, ops: list[dict[str, Any]]) -> list[dict[str, Any] | None]:
        """Apply a run from ``plan_op_batches`` as one UPDATE message (#5025).

        RFC 2136 applies a message's changes in order and all or none, so the
        zone ends as it would after the ops one by one. The message carries one
        serial, the latest of the ops' targets. Raises on any failure and
        leaves the caller to apply the ops singly (they are idempotent)."""
        if dns is None:
            raise RuntimeError("dnspython not installed — cannot apply record ops")
        zone = ops[0]["zone_name"].rstrip(".") + "."
        key = zone.rstrip(".").lower()
        # #2835 — see apply_record_op: forget the last op's serial first.
        self._op_reached_map().pop(key, None)
        upd = dns.update.Update(zone, keyring=self._ddns_keyring())
        target: int | None = None
        for op in ops:
            if str(op["zone_name"]).rstrip(".").lower() != key:
                raise ValueError("a batch is one zone")
            self._fill_op_update(upd, op, zone)
            t = op.get("target_serial")
            if isinstance(t, int) and not isinstance(t, bool):
                if target is None or _serial_later(t, target):
                    target = t
        self._send_update(upd, zone, target, f"batch of {len(ops)} ops")
        return [None] * len(ops)

    def _send_update(self, upd: Any, zone: str, target: Any, what: str) -> None:
        """Number ``upd`` (when ``target`` is a later serial than the zone
        serves), send it, and record what named serves afterwards for
        ``reached_serial``. Raises when named refuses it. ``what`` names the
        change in the error."""
        # #2835 — named numbers an update with no SOA in it itself
        # (``serial-update-method increment``: 1, 2, 3, …), so a zone that took
        # its records over this path served a serial the control plane never
        # assigned, while the op's ``target_serial`` was reported as reached.
        # The serial goes in the SAME message as the records, so it lands with
        # them or not at all. Verified against BIND 9.20: an update carrying a
        # SOA whose serial is later than the served one is served at exactly
        # that serial, with no +1 on top; one that is not later is ignored and
        # named increments as usual — so it is only sent when it is later, and
        # never moves the served serial backwards.
        apex_after = None
        state = self._apex_state(zone.rstrip(".").lower())
        if state is not None:
            apex_after = _zone_apex(_apex_zone(state))
        has_target = isinstance(target, int) and not isinstance(target, bool)
        key = zone.rstrip(".").lower()
        refused = getattr(self, "_soa_refused_zones", None)
        if refused is None:
            refused = self._soa_refused_zones = set()
        soa_rrset = None
        signed = False
        raw_before: int | None = None
        serving: int | None = None
        soa = None
        soa_ttl = 3600
        if has_target:
            soa, soa_ttl, serving, signed = self._served_soa(zone)
            signed = signed or bool(state and state.get("signed"))
            if signed:
                raw_before = self._zonestatus_serials(zone)[0]
        if (
            has_target
            and key not in refused
            and soa is not None
            and serving is not None
            and _serial_later(target, serving)
        ):
            upd.add(
                "@",
                soa_ttl,
                "SOA",
                # MNAME / RNAME as the next render writes them (they follow
                # the apex NS set, D5), else as named serves them.
                f"{apex_after.soa_mname if apex_after else soa.mname.to_text()} "
                f"{apex_after.soa_rname if apex_after else soa.rname.to_text()} "
                f"{target} "
                f"{soa.refresh} {soa.retry} {soa.expire} {soa.minimum}",
            )
            soa_rrset = upd.update[-1]
        resp = dns.query.tcp(upd, "127.0.0.1", timeout=10)
        rcode = resp.rcode()
        if soa_rrset is not None and rcode == 5:  # REFUSED
            # A fine-grained zone (``update-policy``) whose loopback key may
            # not write the SOA: the live config predates the ``ANY`` grant,
            # or the key is an operator's (no group key, so no ``ANY``). The
            # records still land; named numbers them itself, as before #2835.
            # Not tried again for this zone until the next render.
            upd.update.remove(soa_rrset)
            resp = dns.query.tcp(upd, "127.0.0.1", timeout=10)
            rcode = resp.rcode()
            # #6387 — only when the message is taken without the SOA was the
            # SOA the reason. named also refuses a change for itself (an apex
            # NS left without an address), and remembering the zone then
            # would leave its serial behind the control plane's.
            if rcode == 0:
                log.info("bind9_record_op_soa_refused", zone=zone)
                refused.add(key)
        if rcode != 0:  # NOERROR
            raise RuntimeError(
                f"nsupdate returned rcode={rcode} "
                f"(zone={zone} {what})"
            )
        if has_target:
            # Read back, never assumed from what was sent: a third-party
            # update landing between the read above and this update makes
            # our SOA "not later" and named numbers it itself. What it
            # serves is what is reported; unread is reported as nothing.
            if signed:
                served = self._settled_signed_serial(zone, raw_before, serving)
            else:
                served = self._served_soa(zone)[2]
            self._op_reached_map()[key] = served if served is not None else SERIAL_UNREAD

    def _remember_apex(self, zone: dict[str, Any]) -> None:
        """Note what ``_zone_apex`` reads for this zone (#2835, D5).

        An RFC 2136 op that changes the apex NS set (or an address the
        placeholder glue or ``primary_ns`` depends on) has to leave named with
        the apex the NEXT render will write, or that render finds named
        serving the same serial with other data. The op carries one RRset;
        the rest of what the apex is derived from is noted here, from the
        render — only the few names that matter, not the zone's records.
        """
        name = str(zone.get("name") or "")
        key = name.rstrip(".").lower()
        lines = getattr(self, "_apex_lines", None)
        if not key or lines is None:
            return
        origin = name if name.endswith(".") else name + "."
        relevant = _apex_address_names(origin, zone.get("primary_ns"))
        ns: list[str] = []
        addressed: set[str] = set()
        address_types: dict[str, set[str]] = {}
        for r in zone.get("records") or []:
            rtype = str(r.get("type") or "").upper()
            owner = _zone_file_name(str(r.get("name") or ""), origin)
            if rtype == "NS" and owner.lower() == origin.lower():
                ns.append(_zone_file_name(str(r.get("value") or ""), origin))
            elif rtype in {"A", "AAAA"} and owner.lower() in relevant:
                addressed.add(owner.lower())
                address_types.setdefault(owner.lower(), set()).add(rtype)
        state = {
            "name": name,
            "primary_ns": zone.get("primary_ns"),
            "admin_email": zone.get("admin_email"),
            "ttl": zone.get("ttl", 3600),
            "ns": ns,
            "addressed": sorted(addressed),
            "address_types": {k: sorted(v) for k, v in address_types.items()},
            "signed": bool(zone.get("dnssec_enabled")),
        }
        lines.append(f"{key}\t{json.dumps(state, separators=(',', ':'))}")

    def periodic_served_serials(self, exclude: Collection[str] = ()) -> dict[str, int]:
        """Zone name (lowercase, no trailing dot) → the serial named serves,
        for every primary zone the last render wrote in a group without
        views (#2835) and every secondary / stub zone in any group (#4065);
        the sync loop posts the ones that changed.

        Named moves a zone's serial through updates the agent never sent: a
        third-party RFC 2136 client's, a DNSSEC key event on a signed zone, a
        transfer from the primary into a secondary. A zone that cannot be
        read (a secondary not transferred yet) is left out. A primary zone of
        a group with views reports as it always did, from its renders, and is
        not read here. The reads run on the bounded apply pool. ``exclude``
        names zones to leave out (#5025).
        """
        keys: list[str] = []
        if not getattr(self, "_rendered_has_views", True):
            blob: bytes = getattr(self, "_apex_blob", b"")
            keys = [
                line.split(b"\t", 1)[0].decode()
                for line in blob.split(b"\n")
                if b"\t" in line
            ]
        have = set(keys)
        keys += [k for k in getattr(self, "_rendered_secondaries", []) if k not in have]
        if exclude:
            # #5025 — zones a record op touched since the last sweep: the op
            # read the serial back and reported it, so reading it again is a
            # query per zone for nothing.
            skip = {str(z).rstrip(".").lower() for z in exclude}
            keys = [k for k in keys if k not in skip]
        served = _parallel_map(lambda k: self._served_soa(k + ".")[2], keys)
        return {k: v for k, v in zip(keys, served) if v is not None}

    def periodic_secondary_state(self) -> list[dict[str, Any]]:
        """One entry per secondary / stub zone named holds a copy of (#4732):
        the serial it serves, when its next refresh and its expiry are due
        (``rndc zonestatus``), and the SOA timers it is running on (read off
        the SOA it serves, since a secondary runs on the primary's, not the
        control plane's).

        ``expires`` is the last successful refresh plus the SOA expire, so the
        control plane derives the time of the last transfer that worked from
        it; a zone that never transferred has no ``expires`` and reports
        ``null`` for it, never a guess. rndc names no failure reason, so
        none is reported. A zone named has dropped (``zone not loaded``:
        expired, or never transferred) is reported ``loaded: false``; one
        ``rndc`` cannot answer for any other way is left out. The reads run
        on the bounded apply pool.
        """
        if not shutil.which("rndc"):
            return []
        keys = list(getattr(self, "_rendered_secondaries", []))

        def read(key: str) -> dict[str, Any] | None:
            scopes = self._zone_rndc_scopes(key + ".")
            rc, out, err = _rndc_run(self._rndc_base(), "zonestatus", *scopes[0])
            if rc != 0:
                # named drops a secondary copy that expired (and one that has
                # not transferred yet) and then answers ``zone not loaded``:
                # that is the state to report, not silence, or the control
                # plane keeps judging the last snapshot taken before it expired.
                if "not loaded" in f"{out}\n{err}":
                    return {"zone_name": key, "loaded": False}
                return None
            soa = self._served_soa(key + ".")[0]
            return {
                "zone_name": key,
                "serial": _zonestatus_serial(out),
                "expires_at": _zonestatus_time(out, "expires"),
                "next_refresh_at": _zonestatus_time(out, "next refresh"),
                "last_loaded_at": _zonestatus_time(out, "last loaded"),
                "soa_refresh": int(soa.refresh) if soa is not None else None,
                "soa_retry": int(soa.retry) if soa is not None else None,
                "soa_expire": int(soa.expire) if soa is not None else None,
            }

        return [r for r in _parallel_map(read, keys) if r is not None]

    def _apex_state(self, key: str) -> dict[str, Any] | None:
        """The apex inputs noted for zone ``key``: as the last op left them,
        else as the last render noted them, else None."""
        overlay = getattr(self, "_apex_overlay", None) or {}
        if key in overlay:
            return overlay[key]
        blob: bytes = getattr(self, "_apex_blob", b"")
        needle = ("\n" + key + "\t").encode()
        at = blob.find(needle)
        if at < 0:
            return None
        start = at + len(needle)
        end = blob.find(b"\n", start)
        try:
            state: dict[str, Any] = json.loads(blob[start:end])
        except ValueError:
            return None
        return state

    def _reconcile_apex(
        self,
        upd: Any,
        zone: str,
        name: str,
        rtype: str,
        members: list[str] | None,
    ) -> None:
        """Make an op leave named with the apex the next render writes (D5).

        BIND ignores a delete of the whole apex NS RRset (RFC 2136 §3.4.2.4),
        so ``replace`` only ADDS the op's NS beside the ones named had: the
        zone's first NS (``primary_ns``, or the placeholder and its glue)
        stayed, while the render writes the declared NS alone. Each served NS
        the render will not write is deleted by value AFTER the adds, so the
        set is never empty; an op that deletes the last declared NS adds the
        fallback the render will write (``primary_ns`` or the placeholder,
        with its glue). Glue the render stops or starts writing follows.
        """
        key = zone.rstrip(".").lower()
        state = self._apex_state(key)
        if state is None or members is None:
            return
        origin = zone if zone.endswith(".") else zone + "."
        owner = _zone_file_name(name, origin).lower()
        if rtype == "NS" and owner == origin.lower():
            new = {**state, "ns": [_zone_file_name(m, origin) for m in members]}
        elif rtype in {"A", "AAAA"} and owner in _apex_address_names(
            origin, state.get("primary_ns")
        ):
            # An op carries one type's RRset: the owner stays addressed while
            # the other type has members.
            address_types = dict(state.get("address_types") or {})
            held = set(address_types.get(owner) or ())
            if members:
                held.add(rtype)
            else:
                held.discard(rtype)
            address_types[owner] = sorted(held)
            addressed = set(state.get("addressed") or [])
            if held:
                addressed.add(owner)
            else:
                addressed.discard(owner)
            new = {**state, "addressed": sorted(addressed), "address_types": address_types}
        else:
            return
        overlay = getattr(self, "_apex_overlay", None)
        if overlay is None:
            overlay = self._apex_overlay = {}
        overlay[key] = new
        before = _zone_apex(_apex_zone(state))
        after = _zone_apex(_apex_zone(new))
        _state_ttl = state.get("ttl")
        ttl = int(_state_ttl) if _state_ttl is not None else 3600
        glue = f"{_PLACEHOLDER_NS_LABEL}.{origin}"
        if after.placeholder_glue and not before.placeholder_glue:
            upd.add(glue, ttl, "A", _PLACEHOLDER_NS_ADDRESS)
        if rtype != "NS":
            # An op on ``ns1``'s own A RRset replaced any glue already; an
            # AAAA op leaves the A glue for us to take out.
            if rtype == "AAAA" and before.placeholder_glue and not after.placeholder_glue:
                upd.delete(glue, "A", _PLACEHOLDER_NS_ADDRESS)
            return
        desired = list(new["ns"]) or list(after.ns)
        if not members:
            upd.add("@", ttl, "NS", *desired)
        served = self._served_apex_ns(zone)
        if served is not None:
            want = {d.lower() for d in desired}
            for ns in served:
                if ns.lower() not in want:
                    upd.delete("@", "NS", ns)
        if before.placeholder_glue and not after.placeholder_glue:
            upd.delete(glue, "A", _PLACEHOLDER_NS_ADDRESS)

    def _op_reached_map(self) -> dict[str, object]:
        reached = getattr(self, "_op_reached", None)
        if reached is None:
            reached = self._op_reached = {}
        return reached

    def reached_serial(self, zone_name: str) -> object:
        """The serial named serves ``zone_name`` at after the last op (#2835).

        The sync loop reports this instead of the op's ``target_serial``.
        Usually the two are the same number, since the op carries the serial
        into named (``apply_record_op``); when it did not (its serial was not
        later, or the SOA was refused), named numbered the change itself and
        this is that number. ``SERIAL_UNREAD`` when it could not be read
        back, so nothing is reported; None when the op carried no serial
        (a DNSSEC op), so nothing is reported either."""
        return self._op_reached_map().get(zone_name.rstrip(".").lower())

    def served_zone_serials(self, bundle: dict[str, Any]) -> dict[str, int]:
        """Zone name (no trailing dot, lowercased) → the serial to report for it.

        The sync loop's zone-state reporter uses this instead of the bundle's
        serials (#2835, as #1522 did for PowerDNS). In a group without views a
        primary zone's serial is read back from named (``_served_soa``): the
        render writes the bundle's serial, but a zone named was serving at
        that very serial with other data is served one past it
        (``_freeze_and_wait``), and reporting the bundle's would read in sync
        at a serial named does not serve. A zone that cannot be read is left
        out, so it is not reported. A secondary / stub zone is read back the
        same way in every group, views or not (#3940): the bundle's serial for
        it is 0, which says nothing about whether named holds a copy. Every
        other zone — any primary zone of a group with views, which re-renders
        on each change and is reported as it always was, and forward zones —
        reports the bundle's serial, unchanged.
        """
        out: dict[str, int] = {}
        has_views = any(v.get("name") for v in (bundle.get("views") or []))
        reads: list[str] = []
        for z in bundle.get("zones") or []:
            name = str(z.get("name") or "").rstrip(".")
            serial = z.get("serial")
            if not name or serial is None:
                continue
            ztype = z.get("type", "primary")
            if ztype in {"secondary", "slave", "stub"}:
                # What the server holds, not the bundle's serial (0 for a
                # secondary): a zone it never transferred must not read in
                # sync (#3940). Unreadable = left out = not reported.
                reads.append(name)
            elif has_views or ztype not in {"primary", "master"}:
                out[name.lower()] = int(serial)
            else:
                reads.append(name)
        served = _parallel_map(lambda n: self._served_soa(n + ".")[2], reads)
        for name, serial in zip(reads, served):
            if serial is not None:
                out[name.lower()] = serial
        return out

    def _served_soa(self, zone: str) -> tuple[Any | None, int, int | None, bool]:
        """``(soa_rdata, soa_ttl, serial, signed)`` for ``zone`` as named
        serves it.

        The serial is the one on the wire: an authoritative loopback answer's.
        For an inline-signed zone that is the SIGNED serial, which BIND keeps
        at or ahead of the raw zone's and moves on each re-signing (#2835,
        D4). It is what a client and a secondary see, so it is what is
        compared and reported; a raw serial at the target while the wire
        answers another is not "in sync". ``signed`` says the answer carried
        an RRSIG (the query sets DO). When the query is not answered
        authoritatively (a zone ``allow-query`` without loopback, a zone that
        did not load), the serial comes from ``rndc zonestatus`` — its
        ``signed serial:`` when it has one — and the SOA is ``None``, so the
        op goes out without one.
        """
        soa = None
        ttl = 3600
        signed = False
        try:
            q = dns.message.make_query(zone, "SOA", want_dnssec=True)
            # No recursion, and only an authoritative answer counts: a
            # resolver-enabled named whose zone failed to load would
            # otherwise answer with someone else's SOA.
            q.flags &= ~dns.flags.RD
            r = dns.query.tcp(q, "127.0.0.1", timeout=_SOA_READ_TIMEOUT_S)
            if r.rcode() == 0 and r.flags & dns.flags.AA:
                origin = dns.name.from_text(zone)
                for rrset in r.answer:
                    if rrset.name != origin:
                        continue
                    if rrset.rdtype == dns.rdatatype.SOA and len(rrset):
                        soa, ttl = rrset[0], int(rrset.ttl)
                    elif (
                        rrset.rdtype == dns.rdatatype.RRSIG
                        and rrset.covers == dns.rdatatype.SOA
                    ):
                        signed = True
        except Exception as e:  # noqa: BLE001 — a failed read means "unknown"
            log.info("bind9_soa_read_failed", zone=zone, error=str(e)[:200])
        if soa is not None:
            return soa, ttl, int(soa.serial), signed
        raw, signed_serial = self._zonestatus_serials(zone)
        return None, ttl, signed_serial if signed_serial is not None else raw, False

    def _zonestatus_serials(self, zone: str) -> tuple[int | None, int | None]:
        """``(raw, signed)`` serials from ``rndc zonestatus``; ``signed`` is
        None for an unsigned zone, both None when it cannot be read."""
        if not shutil.which("rndc"):
            return None, None
        scopes = self._zone_rndc_scopes(zone)
        rc, out, _err = _rndc_run(self._rndc_base(), "zonestatus", *scopes[0])
        if rc != 0:
            return None, None
        return _zonestatus_serial(out), _zonestatus_signed_serial(out)

    def _settled_signed_serial(
        self, zone: str, raw_before: int | None, signed_before: int | None
    ) -> int | None:
        """The signed serial an inline-signed zone serves once BIND's signer
        has taken the update just applied, or None if it did not in time.

        named re-signs asynchronously: read straight after the update, the
        wire still answers the OLD signed serial (seen live: target 01
        applied, the wire at 00, then 01 a moment later). An update that
        changed the raw zone always moves the signed serial (to the raw one
        if that is later, else one past its own), so this waits for it to
        move; one that changed nothing (a replay) moves neither.
        """
        if not shutil.which("rndc"):
            return self._served_soa(zone)[2]
        deadline = time.monotonic() + _SIGNED_SETTLE_TIMEOUT_S
        while True:
            raw, signed = self._zonestatus_serials(zone)
            if signed is not None and (
                signed_before is None or raw == raw_before or signed != signed_before
            ):
                return signed
            if time.monotonic() >= deadline:
                log.info(
                    "bind9_signed_serial_not_settled",
                    zone=zone,
                    raw=raw,
                    signed=signed,
                    signed_before=signed_before,
                )
                return None
            time.sleep(_SIGNED_SETTLE_POLL_S)

    def _served_apex_ns(self, zone: str) -> list[str] | None:
        """The apex NS targets named serves for ``zone`` (absolute, as text),
        or None when they could not be read authoritatively (#2835, D5)."""
        try:
            q = dns.message.make_query(zone, "NS")
            q.flags &= ~dns.flags.RD
            r = dns.query.tcp(q, "127.0.0.1", timeout=_SOA_READ_TIMEOUT_S)
        except Exception as e:  # noqa: BLE001 — a failed read means "unknown"
            log.info("bind9_ns_read_failed", zone=zone, error=str(e)[:200])
            return None
        if r.rcode() != 0 or not r.flags & dns.flags.AA:
            return None
        origin = dns.name.from_text(zone)
        return [
            rd.target.to_text()
            for rrset in r.answer
            if rrset.name == origin and rrset.rdtype == dns.rdatatype.NS
            for rd in rrset
        ]

    # ── DNSSEC (issue #49) ──────────────────────────────────────────────────

    def _zone_rndc_scopes(self, zone: str) -> list[list[str]]:
        """The rndc zone arguments that address ``zone``: ``[zone, "IN", view]``
        for each view the last render placed it in, or ``[zone]`` without views
        (#1946). Read off the rendered tree, like ``rendered_zone_views``."""
        want = zone.rstrip(".").lower()
        views: list[str] = []
        if getattr(self, "state_dir", None) is not None:
            views = [
                v
                for z, v in self.rendered_zone_views()
                if v and z.rstrip(".").lower() == want
            ]
        return [[zone, "IN", v] for v in views] or [[zone]]

    def _rndc_base(self) -> list[str]:
        cmd = ["rndc"]
        agent_conf = self.state_dir / "rndc.conf"
        if agent_conf.exists():
            cmd += ["-c", str(agent_conf)]
        return cmd

    def prune_dnssec_keys(
        self, bundle: dict[str, Any], now: float | None = None
    ) -> list[str]:
        """Delete key files of zones not signed here for the grace period (#2309).

        The key directory is persistent and BIND never removes a zone's keys
        itself, so a deleted / unsigned / moved zone left its private keys on
        disk forever, and a same-name zone created later inherited them (and
        the DS the operator would publish). ``key-directory`` is one global
        directory shared by every view, so a zone counts as signed while ANY
        zone entry in the bundle (any view) is ``dnssec_enabled``.

        Removal is deferred: a zone with key files that is not signed is
        recorded with the time it was first seen so, and its files go only
        once it has stayed that way for ``DNSSEC_KEY_PRUNE_GRACE_SECONDS``.
        Signed again inside the window, it is forgotten and BIND carries on
        with the keys whose DS the parent already has. Every failure to read
        or write that record restarts the clock rather than deleting early.

        Only call this with a bundle that has been applied successfully: a
        failed apply must never advance a still-signed zone towards removal.
        Returns the removed file names.
        """
        if now is None:
            now = time.time()
        signed = {
            _zone_key_name(z.get("name"))
            for z in bundle.get("zones") or []
            if z.get("dnssec_enabled")
        }
        key_dir = DNSSEC_KEY_DIR
        try:
            names = sorted(os.listdir(key_dir))
        except OSError:
            return []
        by_zone: dict[str, list[str]] = {}
        for fn in names:
            zone = _key_zone(fn)
            if zone is None or zone in signed:
                continue
            path = os.path.join(key_dir, fn)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            by_zone.setdefault(zone, []).append(fn)

        state_path = self.state_dir / DNSSEC_KEY_PRUNE_STATE
        try:
            loaded = json.loads(state_path.read_text())
            pending = {
                str(k): float(v)
                for k, v in (loaded if isinstance(loaded, dict) else {}).items()
            }
        except (OSError, ValueError, TypeError):
            pending = {}

        grace = DNSSEC_KEY_PRUNE_GRACE_SECONDS
        keep: dict[str, float] = {}
        removed: list[str] = []
        for zone, files in by_zone.items():
            since = pending.get(zone)
            # A clock that went backwards restarts the window, never shortens it.
            if since is None or since > now:
                since = now
                if grace > 0:
                    log.info(
                        "dnssec_key_prune_scheduled",
                        zone=zone,
                        files=len(files),
                        grace_seconds=grace,
                    )
            if now - since < grace:
                keep[zone] = since
                continue
            for fn in files:
                try:
                    os.unlink(os.path.join(key_dir, fn))
                except OSError as e:
                    log.warning("dnssec_key_remove_failed", file=fn, error=str(e))
                    keep[zone] = since
                    continue
                removed.append(fn)
                log.info("dnssec_key_removed", file=fn, zone=zone, reason="zone_not_signed")

        if keep != pending:
            try:
                tmp = state_path.with_suffix(".tmp")
                tmp.write_text(json.dumps(keep, sort_keys=True))
                os.replace(tmp, state_path)
            except OSError as e:
                log.warning("dnssec_key_prune_state_write_failed", error=str(e))
        return removed

    def collect_dnssec_state(self, bundle: dict[str, Any]) -> list[dict[str, Any]]:
        """For every signed primary zone, read its DS rrset + per-key state
        and return report entries for ``POST /dns/agents/dnssec-state``.

        BIND owns the private keys (inline-signing); this is a read-only
        mirror via ``rndc dnssec -status`` + a DS computed in-process from
        the KSK key files (#1854). Best effort — a zone still
        mid-key-generation, or whose DS BIND has not made submittable yet,
        reports empty DS, and the periodic refresh in the sync loop picks
        it up.
        """
        out: list[dict[str, Any]] = []
        seen: set[str] = set()
        # #1934 — set when some zone's keys could not be read yet (named not
        # answering, zone not keyed); the sync loop re-reads on a short timer
        # instead of the quiet-zone interval.
        self.dnssec_incomplete = False
        for z in bundle.get("zones", []):
            if not z.get("dnssec_enabled"):
                continue
            if (z.get("name") or "").rstrip(".") in self._unsigned_zones:
                continue  # #6541 — served unsigned: no keys to read
            ztype = z.get("type", "primary")
            if ztype not in {"primary", "master"}:
                continue
            zname = (z.get("name") or "").rstrip(".")
            if not zname or zname in seen:
                continue
            seen.add(zname)
            try:
                state = self._zone_dnssec_state(zname)
            except Exception as e:  # noqa: BLE001 — never let one zone block the rest
                log.warning("dnssec_state_collect_failed", zone=zname, error=str(e))
                self.dnssec_incomplete = True
                continue
            if not state["keys"]:
                self.dnssec_incomplete = True
            out.append(state)
        return out

    def _zone_dnssec_state(self, zone: str) -> dict[str, Any]:
        keys: list[dict[str, Any]] = []
        ds_records: list[str] = []
        if shutil.which("rndc"):
            res = subprocess.run(
                # #1946 — one view's copy under split-horizon (the key files
                # are shared); a bare zone name is ambiguous there.
                [
                    *self._rndc_base(),
                    "dnssec",
                    "-status",
                    *self._zone_rndc_scopes(zone)[0],
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                # Not "the zone has no keys": named is not answering for it
                # (still loading, zone not loaded). Reporting [] would wipe
                # the control plane's key rows on a guess (#1934).
                raise RuntimeError(
                    f"rndc dnssec -status failed: {res.stderr.strip()[:200]}"
                )
            keys = _parse_dnssec_status(res.stdout)
        # DS rrset(s) from the KSK public-key files BIND wrote into the
        # key-directory, computed in-process with dnspython (#1854). This
        # used to shell out to ``dnssec-dsfromkey`` behind a ``shutil.which``
        # guard, and the appliance image has no such binary (Alpine ships it
        # in a separate package), so every signed zone silently reported an
        # empty DS. No binary means nothing to be missing from an image.
        ds_records = _ds_from_key_dir(zone, DNSSEC_KEY_DIR)
        # Attach each DS to the key it was derived from, so the per-key UI
        # shows a key's own DS (and none for a key that is not submittable).
        by_tag: dict[int, list[str]] = {}
        for ds in ds_records:
            tag = _ds_key_tag(ds)
            if tag is not None:
                by_tag.setdefault(tag, []).append(ds)
        for k in keys:
            if k.get("key_type") in ("ksk", "csk"):
                k["ds_records"] = by_tag.get(k.get("key_tag"), [])
        return {"zone_name": zone + ".", "ds_records": ds_records, "keys": keys}

    def _dnssec_rollover(self, op: dict[str, Any]) -> dict[str, Any] | None:
        """Force a key rollover for the zone (``rndc dnssec -rollover``).

        The op record carries the ``key_tag`` to roll. After triggering, we
        re-read the zone's state so the control plane reflects the new key
        set on the next heartbeat.
        """
        zone = op["zone_name"].rstrip(".")
        rec = op.get("record") or {}
        key_tag = rec.get("key_tag")
        if not shutil.which("rndc"):
            raise RuntimeError("rndc not available — cannot roll DNSSEC key")
        # #1946 — under split-horizon a zone whose copies differ per view is
        # loaded once per view, and a bare ``rndc dnssec … <zone>`` then
        # fails with "zone was found in multiple views". Roll it in every view
        # that holds a copy (BIND 9.20: each view's copy rolls; the key files
        # are shared). A copy shared through ``in-view`` (#3551) is one zone,
        # addressed in its defining view only.
        failures: list[str] = []
        for scope in self._zone_rndc_scopes(zone):
            cmd = [
                *self._rndc_base(),
                "dnssec",
                "-rollover",
                "-key",
                str(key_tag),
                *scope,
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if res.returncode != 0:
                failures.append(f"{' '.join(scope)}: {res.stderr.strip()}")
        if failures:
            raise RuntimeError(f"rndc dnssec -rollover failed: {'; '.join(failures)}")
        log.info("dnssec_rollover_triggered", zone=zone, key_tag=key_tag)
        try:
            return {"dnssec_state": self._zone_dnssec_state(zone)}
        except Exception:  # noqa: BLE001
            return None

    # ── Lifecycle ───────────────────────────────────────────────────────────

    def start_daemon(self) -> None:
        conf_path = self.state_dir / self.rendered_dir_name / "named.conf"
        if not conf_path.exists():
            log.warning("named_conf_missing_startup_deferred")
            return
        # -f (not -g): keep named in the foreground so subprocess.Popen
        # can track the PID, but honour the user-defined ``logging {}``
        # block in named.conf. ``-g`` *also* runs in the foreground but
        # additionally forces every category to stderr regardless of
        # named.conf — that silently breaks the query-log file channel
        # we render when ``query_log_enabled=True``. We're already
        # running unprivileged as ``spatium`` (entrypoint dropped privs
        # via su-exec), so don't pass ``-u`` — named would try to
        # setgid() to a different user and fail.
        # Idempotent against the SYSTEM, not just this object's state.
        #
        # ``daemon_pid`` is per-instance state, and only
        # ``daemon_running()`` stands between the two ``start_daemon()``
        # call sites and a duplicate spawn. Observed on a real agent:
        # two ``named_started`` events 118 ms apart at boot (pids 14 and
        # 32, same parent, same config). The precise race is not fully
        # established — see ``_process`` — but consulting the system
        # rather than instance state fixes it either way.
        #
        # Two named processes do not fail loudly — BIND uses
        # SO_REUSEPORT, so both bind :53 and :953 and the kernel
        # load-balances between them. The visible symptom is that
        # ``rndc`` becomes unreliable: ``rndc querylog on`` flips the
        # flag on whichever instance answered, while queries and
        # ``rndc status`` land on either. Enabling query logging then
        # appears to do nothing, which silently breaks the Logs → DNS
        # Queries surface and anything built on it.
        # The system look-up alone does NOT close the race: it matches on
        # ``/proc/<pid>/comm``, and a child that has been forked but has not
        # yet ``execve``'d still carries the PARENT's name, so a concurrent
        # caller sees no daemon and spawns a second one. Hold an exclusive
        # lock across the check, the spawn, and the wait for the new process
        # to become visible under its own name — then the window has no
        # interior. (Observed live 2026-08-06: pids 14 and 24, same parent,
        # same config, both bound to :53 and :953.)
        with spawn_guard(self.state_dir, "named"):
            existing = find_running_daemon("named")
            if existing is not None:
                self.daemon_pid = existing
                log.info(
                    "named_already_running_adopted",
                    pid=existing,
                    note="did not spawn a second daemon",
                )
                return
            argv = ["named", "-f", "-c", str(conf_path)]
            workers = _named_worker_threads()
            if workers is not None:
                argv += ["-n", str(workers)]
            self.daemon_pid = subprocess.Popen(argv).pid
            alive = wait_for_daemon("named", self.daemon_pid)
        # ``wait_for_daemon`` also answers False on its visibility timeout (a
        # child still pre-``execve``, i.e. alive), so a False alone is not an
        # exit; ask whether the process is actually gone before saying so.
        if not alive and not self.daemon_running():
            # A zombie reads back as "named" too, so this used to log
            # ``named_started`` for a daemon that had already exited (#1239).
            # Logged, not raised: at boot the supervisor's liveness poll owns
            # the exit, and from ``swap_and_reload`` the caller checks.
            log.error("named_exited_during_startup", pid=self.daemon_pid)
            return
        # ``workers`` None: no CPU quota, named counts the CPUs itself.
        log.info("named_started", pid=self.daemon_pid, workers=workers)

    def _health_probes(self) -> list[tuple[str, str] | None]:
        """What to ask: one signed ``(key name, secret)`` per view named in the
        rendered index, or a single unsigned ``None`` without views."""
        index = self.state_dir / self.rendered_dir_name / HEALTH_INDEX_NAME
        try:
            paths = [ln.strip() for ln in index.read_text().splitlines() if ln.strip()]
        except OSError:
            return [None]
        out: list[tuple[str, str] | None] = []
        for path in paths:
            try:
                text = Path(path).read_text()
            except OSError:
                continue
            m_name = re.search(r'key\s+"([^"]+)"', text)
            m_secret = _HEALTH_KEY_SECRET.search(text)
            if m_name and m_secret:
                out.append((m_name.group(1), m_secret.group(1)))
        return out or [None]

    def _render_csk_moves(self, bundle: dict[str, Any]) -> str:
        """The transition policies the signed zones of ``bundle`` need (#6011),
        noting which zones take them."""
        custom = {
            str(p.get("name")): _render_dnssec_policies([p])
            for p in bundle.get("dnssec_policies") or []
            if p.get("name") and p.get("name") != "default"
        }
        self._csk_moves = {}
        blocks: dict[str, str] = {}
        states = _key_state_files(DNSSEC_KEY_DIR)
        for zone in bundle.get("zones") or []:
            if not zone.get("dnssec_enabled") or zone.get("type", "primary") not in {
                "primary",
                "master",
            }:
                continue
            pol = zone.get("dnssec_policy_name") or "default"
            block = _BUILTIN_DEFAULT_POLICY if pol == "default" else custom.get(pol, "")
            move = _csk_move_policy(block)
            name = str(zone.get("name") or "")
            keys = states.get(_zone_key_name(name), [])
            if move is None or not _csk_move_in_progress(keys, move[1], DNSSEC_KEY_DIR):
                continue
            blocks[pol], self._csk_moves[_zone_key_name(name)] = move
        if self._csk_moves:
            log.info(
                "dnssec_csk_move_in_progress",
                zones=len(self._csk_moves),
                sample=sorted(self._csk_moves)[:5],
            )
        return "".join(blocks[k] for k in sorted(blocks))

    def csk_moves_finished(self) -> frozenset[str]:
        """Zones rendered with a transition policy that have lost their old ZSK,
        so the next render gives them the CSK policy itself (#6011)."""
        if not self._csk_moves:
            return frozenset()
        states = _key_state_files(DNSSEC_KEY_DIR)
        return frozenset(
            zone
            for zone, algorithm in self._csk_moves.items()
            if not _csk_move_in_progress(states.get(zone, []), algorithm, DNSSEC_KEY_DIR)
        )

    def csk_move_zones(self) -> frozenset[str]:
        """The zones the last render put on a transition policy (#6011)."""
        return frozenset(self._csk_moves)

    def has_retired_key(self, zone: str) -> bool:
        """Whether one of ``zone``'s keys has been, or is being, taken out of
        use. A zone signed for the first time has none (#6011)."""
        names = _key_state_files(DNSSEC_KEY_DIR).get(_zone_key_name(zone), [])
        return any(k.get("GoalState") == "hidden" for k in _key_states(names, DNSSEC_KEY_DIR))

    def resign_from_raw(self, zones: list[tuple[str, str | None]]) -> None:
        """Sign ``zones`` again from their raw copies (#6011).

        Every view's signed copy of a name is signed again (the key files are
        shared). A copy the live config does not sign is left alone: it may have
        been unsigned since the watch looked, or be another view's own.

        named keeps a signed zone's signed copy in memory and on disk, and a
        reload keeps both. So each zone is taken out of the configuration,
        its signed copy removed, and put back: named then signs it afresh, with
        every key it has, the DNSKEY set included. Records taken by RFC 2136
        are written to the raw file first. Must not run beside an apply.
        """
        conf = self.state_dir / self.rendered_dir_name / "named.conf"
        base = self._rndc_base()
        names = {_zone_key_name(zone) for zone, _view in zones}
        original = conf.read_text()
        kept: list[str] = []
        files: set[str] = set()
        taken: dict[tuple[str, str | None], str] = {}
        view: str | None = None
        for line in original.splitlines(keepends=True):
            if block := re.match(r'view "([^"]+)" \{', line):
                view = block.group(1)
            m = re.match(r'\s*zone "([^"]+)" \{', line)
            if m is None or _zone_key_name(m.group(1)) not in names:
                kept.append(line)
                continue
            key = _zone_key_name(m.group(1))
            shared = re.search(r'\{ in-view "([^"]+)"; \};', line)
            if shared and (key, shared.group(1)) in taken:
                continue  # it goes with the copy it refers to
            path = re.search(r'\bfile "([^"]+)";', line)
            if path and "dnssec-policy " in line:
                files.add(path.group(1))
                taken[(key, view)] = m.group(1)
                continue
            kept.append(line)
        if not files:
            return
        serials: dict[tuple[str, str | None], int] = {}
        for (_key, view), zone in taken.items():
            scope = [zone, "in", view] if view else [zone]
            _rndc_run(base, "sync", *scope)
            rc, out, _err = _rndc_run(base, "zonestatus", *scope)
            serial = _zonestatus_signed_serial(out) if rc == 0 else None
            if serial is not None:
                serials[(zone, view)] = serial
        try:
            _write_new_inode(conf, "".join(kept).encode())
            rc, out, err = _rndc_run(base, "reconfig")
            if rc != 0:
                raise RuntimeError(f"rndc reconfig: {_first_line(err, out)}")
            for file in files:
                for suffix in (".signed", _NAMED_SIGNED_JOURNAL_SUFFIX, ".jbk"):
                    Path(file + suffix).unlink(missing_ok=True)
                # A tree set aside still links the copy just dropped, and a
                # start may read one (#6139).
                _, sep, rel = file.rpartition("/zones/")
                for tree in ("rendered.prev", "rendered.held"):
                    if sep:
                        for suffix in _SIGNED_COPY_SUFFIXES:
                            (self.state_dir / tree / "zones" / (rel + suffix)).unlink(
                                missing_ok=True
                            )
        finally:
            _write_new_inode(conf, original.encode())
            rc, out, err = _rndc_run(base, "reconfig")
            if rc != 0:
                log.error("dnssec_resign_reconfig_failed", error=_first_line(err, out))
        # The new signed copy starts from the raw serial; secondaries would
        # not take it until it passed the one served before.
        for (zone, view), serial in serials.items():
            scope = [zone, "in", view] if view else [zone]
            _rndc_run(base, "signing", "-serial", str((serial + 1) % 2**32 or 1), *scope)
        log.info("dnssec_zones_resigned_from_raw", zones=sorted(names)[:20], count=len(names))

    def view_probe(self, n: int) -> tuple[str, str] | None:
        """``(key name, secret)`` that selects the ``n``-th named view (from 0),
        as ``render`` numbered the health keys."""
        try:
            text = (self.state_dir / HEALTH_KEYS_DIR_NAME / f"{n + 1}.key").read_text()
        except OSError:
            return None
        m = _HEALTH_KEY_SECRET.search(text)
        return (_HEALTH_KEY_NAME.format(n=n + 1), m.group(1)) if m else None

    def wait_until_serving(self, timeout_s: float) -> bool:
        """Wait until every view answers the health zone to an RD=1 query (#5596).

        Ready means the answer a client would get: with ``servfail-until-ready``
        an RD=1 query SERVFAILs until every response-policy zone of that view
        has loaded, and the health zone is the one name that never depends on
        operator data. With views each is asked with its own health key, so
        match-clients that exclude loopback cannot hide a view. Bounded; logs
        how long it took, or that it gave up."""
        if dns is None:  # pragma: no cover - runtime-optional
            return True
        if not self.daemon_running():
            # Nothing launched (or it just died): nothing to wait for. The
            # next successful sync asks again.
            log.warning("named_not_serving_not_running")
            return False
        started = time.monotonic()
        deadline = started + timeout_s
        pending = self._health_probes()
        while True:
            still: list[tuple[str, str] | None] = []
            for probe in pending:
                q = dns.message.make_query(HEALTH_ZONE, "TXT")
                if probe is not None:
                    q.use_tsig(
                        dns.tsigkeyring.from_text({probe[0]: probe[1]}),
                        keyname=probe[0],
                        algorithm=dns.tsig.HMAC_SHA256,
                    )
                try:
                    r = dns.query.udp(q, "127.0.0.1", timeout=1.0)
                    # NOERROR, or NXDOMAIN when an operator RPZ entry
                    # (``*.invalid``) rewrites the probe: either proves the
                    # policy zones loaded. SERVFAIL (servfail-until-ready) and
                    # REFUSED are not serving.
                    if r.rcode() in (0, 3):
                        continue
                except Exception:  # noqa: BLE001 - not up yet / timeout: keep polling
                    pass
                still.append(probe)
            pending = still
            if not pending:
                log.info("named_serving", waited_s=round(time.monotonic() - started, 1))
                return True
            if time.monotonic() >= deadline:
                log.warning("named_not_serving_in_time", waited_s=round(timeout_s, 1))
                return False
            time.sleep(0.5)

    def stop_daemon(self, timeout_s: float = 30.0) -> bool:
        """``rndc halt`` (immediate exit), SIGTERM if rndc fails.

        ``halt``, not ``stop``, on purpose (#5596): ``stop`` also writes every
        dynamic zone back to its file and frees all memory, which with a large
        RPZ took 1.3-6 s on the rig, and that is a window where named no longer
        answers but the pod is not yet gone (MetalLB moves the address only
        once it is, and EndpointSlices keep a terminating pod serving until
        then), so clients lose queries. ``halt`` exits at once and loses
        nothing: journals are kept and replayed on the next start, so DDNS
        changes survive (the render path already copes with a journal that is
        newer than the zone file, as after a SIGKILL). Nothing else relies on
        the dump at shutdown: ``rndc sync`` is called explicitly where a file
        must be current, and rendered zone files are rewritten on every apply."""
        if not self.daemon_running():
            return True
        # One budget for the whole stop: the pod's grace period is fixed, and a
        # wedged named makes ``rndc halt`` itself take its own 10 s timeout.
        started = time.monotonic()
        base = self._rndc_base()
        key = self.state_dir / "rndc.key"
        if len(base) == 1 and key.exists():
            # No rndc.conf: name the key and control channel explicitly.
            base = [*base, "-k", str(key), "-s", "127.0.0.1", "-p", "953"]
        rc, _out, err = _rndc_run(base, "halt")
        if rc != 0:
            log.warning("rndc_halt_failed", stderr=err.strip())
            return super().stop_daemon(max(1.0, timeout_s - (time.monotonic() - started)))
        deadline = started + timeout_s
        while time.monotonic() < deadline:
            if not self.daemon_running():
                return True
            time.sleep(0.2)
        return super().stop_daemon(1.0)

    def daemon_running(self) -> bool:
        # Falls back to a system-wide look-up when this object has no
        # pid of its own: another driver instance may legitimately own
        # the running daemon, and answering "not running" would spawn a
        # duplicate (see start_daemon).
        if self.daemon_pid is None:
            found = find_running_daemon("named")
            if found is None:
                return False
            self.daemon_pid = found
            return True
        try:
            os.kill(self.daemon_pid, 0)
        except OSError:
            return False
        # A zombie still answers signal 0, so the state check is what
        # actually distinguishes "running" from "dead but unreaped".
        return not is_zombie(str(self.daemon_pid))

    def daemon_version(self) -> str | None:
        """Running ``named`` version, e.g. ``"9.20.26"``.

        ``named -v`` prints ``BIND 9.20.26 (Stable Release) <id:5a605f8>``.
        Reported so the control plane knows what every DNS node is actually
        running, the same way ``kea_version`` is reported for DHCP (#637).
        BIND has no equivalent of PowerDNS's one-way LMDB migration (#638) —
        zone data is text on disk — so this is inventory, not a hazard signal.
        """
        exe = shutil.which("named")
        if exe is None:
            return None
        try:
            proc = subprocess.run(
                [exe, "-v"],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError) as e:
            log.debug("named_version_probe_failed", error=str(e))
            return None
        m = re.search(r"BIND\s+([0-9]+(?:\.[0-9]+)*)", f"{proc.stdout}\n{proc.stderr}")
        return m.group(1) if m else None
