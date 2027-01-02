"""BIND9 DNS driver.

Renders ``named.conf``, zone files, and RPZ zone files from a neutral
``ConfigBundle``. Applies single-record changes via RFC 2136 ``nsupdate``
(using ``dnspython``) signed with TSIG keys — intended to be invoked by the
DNS agent running next to ``named`` over loopback.

No call to ``named``'s control channel (``rndc``) happens from the control
plane — per ``docs/deployment/DNS_AGENT.md`` §3 ``rndc`` is agent-local only.
The ``reload_config``/``reload_zone`` methods here are surface for the agent.
"""

from __future__ import annotations

import base64
import dataclasses
import ipaddress
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import structlog
from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from app.core.address_text import parse_address
from app.core.blocklist_names import exception_name, max_rendered_length, render_name
from app.core.dns_names import strip_control_chars
from app.drivers.dns._axfr import resolve_server_address, send_rfc2136_update
from app.drivers.dns._caa import caa_presentation
from app.drivers.dns._forwarders import (
    bind_zone_forwarder,
    bind_zone_forwarders,
    bind_zone_tls_statement,
    safe_tls_hostname,
    zone_tls_statement_name,
)
from app.drivers.dns._txt import quote_txt as _quote_txt
from app.drivers.dns.base import (
    ConfigBundle,
    DNSDriver,
    DynamicUpdateCaps,
    EffectiveBlocklistData,
    RecordChange,
    RecordData,
    ServerOptions,
    TsigKey,
    ZoneData,
)

logger = structlog.get_logger(__name__)

_TEMPLATE_DIR = Path(__file__).resolve().parent / "templates" / "bind9"


def _env() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(_TEMPLATE_DIR)),
        autoescape=select_autoescape(enabled_extensions=(), default=False),
        keep_trailing_newline=True,
        undefined=StrictUndefined,
        trim_blocks=False,
        lstrip_blocks=False,
    )


def _render_record(zone: ZoneData, r: RecordData) -> str:
    """Render a single RR line in RFC 1035 format."""
    name = "@" if r.name in ("@", "", zone.name.rstrip(".")) else r.name
    ttl = f"{r.ttl} " if r.ttl is not None else ""
    rtype = r.record_type.upper()
    # Render-boundary neutralizer (issue #597): strip control characters /
    # newlines from the owner + rdata so a value that slipped past the field
    # validators (importer, legacy row) can't inject a second record line.
    # Spaces / quotes survive, so structured rdata renders intact.
    name = strip_control_chars(name)
    value = strip_control_chars(r.value)

    if rtype == "TXT":
        rdata = _quote_txt(value)
    elif rtype == "CAA":
        rdata = caa_presentation(value)
    elif rtype == "MX":
        prio = r.priority if r.priority is not None else 10
        rdata = f"{prio} {value}"
    elif rtype == "SRV":
        prio = r.priority if r.priority is not None else 0
        weight = r.weight if r.weight is not None else 0
        port = r.port if r.port is not None else 0
        rdata = f"{prio} {weight} {port} {value}"
    else:
        rdata = value

    return f"{name} {ttl}IN {rtype} {rdata}"


def _allow_transfer_items(allow_transfer: Any, tsig_keys: Any) -> list[str]:
    """Address-match-list items for ``allow-transfer`` (issue #734).

    Every group TSIG key is granted, then the operator's own ACL entries.
    A literal ``none`` is dropped when anything else is present (as an
    address match it can never match, so it is noise), and an empty result
    renders the explicit ``none;`` that is BIND's default anyway.

    The key grants are unconditional, including when the ACL says ``none``:
    ``none`` is the default value of the column, so honouring it literally
    would lock the control plane out of every zone on a stock install and
    leave the drift report exactly as broken as before.

    Mirrors ``_render_allow_transfer`` in the agent's BIND9 renderer. The
    two live in separate packages, so — like ``_render_update_clause``
    above — the logic is duplicated on purpose; keep them in step.
    """
    items: list[str] = []
    seen: set[str] = set()
    for k in tsig_keys or ():
        name = (getattr(k, "name", "") or "").strip()
        if not name or name in seen:
            continue
        seen.add(name)
        items.append(f'key "{name}";')
    for entry in allow_transfer or ():
        token = str(entry).strip()
        if not token or token.lower() == "none":
            continue
        items.append(f"{token};")
    return items or ["none;"]


_UPDATE_POLICY_NAMED_SCOPES = frozenset({"subdomain", "name", "wildcard"})
#: The ``self`` family (``self`` / ``selfsub`` / ``selfwild``) matches on the signing identity alone. BIND ignores
#: the rule's name field and refuses one that is not the identity itself
#: ("identity and name fields are not the same"), so ``.`` is rendered (#3582).
#: ``tcp-self`` / ``6to4-self`` (they trust a TCP source address) and ``external``
#: (needs a daemon) are deliberately not offered.
_UPDATE_POLICY_IDENTITY_SCOPES = frozenset({"self", "selfsub", "selfwild"})


def _redirect_rdata(target: str) -> str | None:
    """RPZ local-data for a ``redirect`` entry, chosen by target kind.

    An IP target answers with a literal address; a hostname target
    answers with a CNAME. None means the target cannot be a domain name
    at all — whitespace splits the rdata into extra fields, an empty
    label is malformed — and either makes BIND refuse the whole zone, so
    the caller drops the entry.

    Mirrors ``_redirect_rdata`` in the DNS agent's BIND9 driver — the
    agent renders RPZ in production, this renderer backs the driver ABC,
    and a disagreement between them means the two would enforce
    different policy from the same rows.
    """
    text = str(target).strip()
    if "%" in text:
        # A zone index: neither an address nor a name a zone file can hold.
        return None
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        # The rendered form, not the text: the A-label of a non-ASCII target.
        name = render_name(strip_control_chars(text.rstrip(".")))
        if name is None:
            return None
        return f"CNAME {name}."
    return f"{'AAAA' if ip.version == 6 else 'A'} {ip}"


#: What a ``sinkhole`` list answers with when it names no address of a
#: family (#2124): the unspecified address, as every DNS sinkhole does.
DEFAULT_SINKHOLE_V4 = "0.0.0.0"
DEFAULT_SINKHOLE_V6 = "::"


def _sinkhole_rdatas(sinkhole_ip: str | None) -> tuple[str, ...]:
    """RPZ local data for a ``sinkhole`` entry: an A *and* an AAAA (#2124).

    The list's ``sinkhole_ip`` replaces the default of its own family and
    the other family keeps the unspecified address, so both lookups fail
    fast. A value that is not an IP address falls back to the defaults
    rather than reaching the rdata, where BIND would refuse the whole zone.

    Mirrors ``sinkhole_rdatas`` in the DNS agent's BIND9 driver — the two
    implement one contract and must not diverge (#878).
    """
    v4, v6 = DEFAULT_SINKHOLE_V4, DEFAULT_SINKHOLE_V6
    text = str(sinkhole_ip).strip() if sinkhole_ip is not None else ""
    if text:
        try:
            ip = parse_address(text)
        except ValueError:
            pass  # unusable: answer with the defaults, as the agent does
        else:
            if ip.version == 6:
                v6 = str(ip)
            else:
                v4 = str(ip)
    return (f"A {v4}", f"AAAA {v6}")


def _render_update_clause(zone: ZoneData) -> str:
    """Coarse ``allow-update`` or fine ``update-policy`` clause for the
    preview / agentless render path (issue #641). Operator entries only —
    the agent adds its own loopback grant. Returns "" when nothing to render.

    Mirrors the agent-side renderer (``agent/.../drivers/bind9.py``); the two
    live in separate packages so the logic is intentionally duplicated.
    """
    if not zone.dynamic_update_enabled or not zone.update_acl:
        return ""
    needs_policy = any(
        e.action == "deny" or e.name_scope or e.name_pattern or e.record_types
        for e in zone.update_acl
    )
    if needs_policy:
        lines: list[str] = []
        for e in zone.update_acl:
            if e.match_kind != "tsig_key" or not e.tsig_key_name:
                continue  # update-policy is TSIG-identity only
            action = "deny" if e.action == "deny" else "grant"
            scope = e.name_scope or "zonesub"
            types = " ".join(str(t) for t in (e.record_types or ()) if t)
            suffix = f" {types}" if types else ""
            if scope in _UPDATE_POLICY_NAMED_SCOPES:
                name = (e.name_pattern or "").strip()
                if not name:
                    continue
                lines.append(f"{action} {e.tsig_key_name} {scope} {name}{suffix};")
            elif scope in _UPDATE_POLICY_IDENTITY_SCOPES:
                lines.append(f"{action} {e.tsig_key_name} {scope} .{suffix};")
            else:
                lines.append(f"{action} {e.tsig_key_name} zonesub{suffix};")
        return f"update-policy {{ {' '.join(lines)} }};" if lines else ""
    # Coarse allow-update — grant-only IP + TSIG.
    items: list[str] = []
    for e in zone.update_acl:
        if e.action != "grant":
            continue
        if e.match_kind == "ip" and e.ip_cidr:
            items.append(f"{e.ip_cidr};")
        elif e.match_kind == "tsig_key" and e.tsig_key_name:
            items.append(f'key "{e.tsig_key_name}";')
    return f"allow-update {{ {' '.join(items)} }};" if items else ""


def _shared_zone_views(
    zones: Sequence[ZoneData], views: Sequence[Any]
) -> dict[tuple[str | None, str], str]:
    """``{(view, zone name): defining view}`` for every view copy of a zone
    that is identical to an earlier view's copy (#3551).

    The mirror of the agent renderer's ``in-view`` sharing: such a copy is
    loaded once, in the first view that holds it, and referenced from the
    later views, so memory scales with distinct zone data rather than with
    views × data. Views keep their order (it decides a client's view), and
    the defining view is always the earlier one, which ``in-view`` requires.
    Zones that accept client updates never share either. Forward zones
    never share: BIND refuses ``in-view`` of one. RPZ zones
    are not considered at all: BIND refuses a response-policy zone defined
    by ``in-view``.
    """
    shared: dict[tuple[str | None, str], str] = {}
    defined: dict[str, list[tuple[ZoneData, str]]] = {}
    for view in views:
        for z in zones:
            if z.view_name != view.name or z.zone_type == "forward":
                continue
            # A zone that accepts client updates keeps a copy per view, or an
            # update sent through one view would be answered in all of them.
            if z.dynamic_update_enabled:
                continue
            bare = dataclasses.replace(z, view_name=None)
            owner = next((v for d, v in defined.get(z.name, []) if d == bare), None)
            if owner is not None:
                shared[(view.name, z.name)] = owner
            else:
                defined.setdefault(z.name, []).append((bare, view.name))
    return shared


def _master_tokens(zone: ZoneData, tsig_keys: Sequence[Any] = ()) -> list[str]:
    """``primaries`` tokens of a secondary / stub zone (#3568).

    Mirrors ``_format_master`` in the agent's BIND9 renderer: ``ip [port n]
    [key k] [tls t]``, a key the bundle does not hold left off, an explicit
    port 53 never given ``tls``.
    """
    opts = {m: (key, host) for m, key, host in zone.master_options}
    known = {
        (getattr(k, "name", "") or "").rstrip(".").lower(): getattr(k, "name", "")
        for k in tsig_keys
    }
    out: list[str] = []
    for master in zone.masters:
        key, host = opts.get(master, (None, None))
        safe = safe_tls_hostname(host)
        token = bind_zone_forwarder(master, zone_tls_statement_name(safe) if safe else None)
        token, _sep, tls_part = token.partition(" tls ")
        name = known.get((key or "").rstrip(".").lower()) if key else None
        if name:
            token += f' key "{name}"'
        out.append(f"{token} tls {tls_part}" if tls_part else token)
    return out


def _zone_forward_view(zone: ZoneData) -> dict[str, Any]:
    """The bundle-shaped mapping ``_forwarders`` reads, from a ``ZoneData``."""
    return {
        "forwarders": list(zone.forwarders),
        "forward_transport": zone.forward_transport,
        "forward_tls_hostname": zone.forward_tls_hostname,
    }


class BIND9Driver(DNSDriver):
    name = "bind9"

    # ``pull_zone_records`` takes ``include_apex_ns`` (#1857): the AXFR read
    # can keep the apex NS set for the drift report, which compares it.
    pull_can_include_apex_ns = True

    # ── Rendering ─────────────────────────────────────────────────────────

    def render_server_config(
        self,
        server: Any,
        options: ServerOptions,
        *,
        bundle: ConfigBundle | None = None,
    ) -> str:
        env = _env()
        tmpl = env.get_template("named.conf.j2")
        if bundle is None:
            zones: tuple[ZoneData, ...] = ()
            views: tuple[Any, ...] = ()
            acls: tuple[Any, ...] = ()
            tsig_keys: tuple[Any, ...] = ()
            blocklists: tuple[EffectiveBlocklistData, ...] = ()
            dnssec_policies: tuple[Any, ...] = ()
            server_id = getattr(server, "id", "")
            server_name = getattr(server, "name", "")
            generated_at = ""
        else:
            zones = bundle.zones
            views = bundle.views
            acls = bundle.acls
            tsig_keys = bundle.tsig_keys
            blocklists = bundle.blocklists
            dnssec_policies = bundle.dnssec_policies
            server_id = bundle.server_id
            server_name = bundle.server_name
            generated_at = bundle.generated_at.isoformat() if bundle.generated_at else ""

        # Key by (view_name, name): under split-horizon (issue #24) the same
        # zone name appears once per view, so a name-only key would collapse
        # the copies and drop all but one view's stanza from the preview.
        zone_stanzas = {(z.view_name, z.name): self.render_zone_config(z, tsig_keys) for z in zones}
        zone_in_view = _shared_zone_views(zones, views)
        # One ``tls`` statement per upstream hostname a TLS forward zone uses
        # (#2121), rendered above ``options`` exactly as the agent does.
        zone_tls_hosts = {
            host
            for z in zones
            if z.zone_type == "forward"
            for host in [bind_zone_forwarders(_zone_forward_view(z))[1]]
            if host
        } | {
            safe
            for z in zones
            if z.zone_type in ("secondary", "slave", "stub")
            for _m, _key, host in z.master_options
            for safe in [safe_tls_hostname(host)]
            if safe
        }
        zone_tls_statements = "".join(bind_zone_tls_statement(h) for h in sorted(zone_tls_hosts))

        return tmpl.render(
            server_id=str(server_id),
            server_name=server_name,
            generated_at=generated_at,
            options=options,
            acls=acls,
            views=views,
            zones=zones,
            tsig_keys=tsig_keys,
            allow_transfer_items=_allow_transfer_items(
                getattr(options, "allow_transfer", None), tsig_keys
            ),
            allow_transfer_transport=(
                "transport tls "
                if getattr(options, "allow_transfer_tls_only", False)
                and getattr(options, "dot_enabled", False)
                else ""
            ),
            blocklists=blocklists,
            dnssec_policies=dnssec_policies,
            zone_stanzas=zone_stanzas,
            zone_in_view=zone_in_view,
            zone_tls_statements=zone_tls_statements,
            # Issue #50 — this preview renders from ``ServerOptions`` alone,
            # which carries the operator's intent but not the cert material
            # (that only exists in the agent-facing bundle). Assume the cert
            # is present so the preview shows what a correctly-configured
            # group WILL render; the API refuses to enable a listener
            # without a usable cert, so the two only diverge in the window
            # after someone deletes the cert row out from under a live
            # listener — where the agent degrades to Do53 and logs.
            tls_cert_present=True,
        )

    def render_zone_config(self, zone: ZoneData, tsig_keys: Sequence[Any] = ()) -> str:
        env = _env()
        tmpl = env.get_template("zone.stanza.j2")
        forwarder_tokens: list[str] = []
        if zone.zone_type == "forward":
            # Same helper as the agent (#2121), so a forward zone renders the
            # ZONE's transport, and ``ip@port`` renders as ``ip port n``
            # rather than the unloadable ``ip@port`` the template emitted
            # verbatim. A zone the agent would skip (no usable forwarder, or a
            # transport BIND cannot speak) renders nothing here either.
            forwarder_tokens, _host, refusal = bind_zone_forwarders(_zone_forward_view(zone))
            if refusal or not forwarder_tokens:
                return ""
        return tmpl.render(
            zone=zone,
            update_clause=_render_update_clause(zone),
            forwarder_tokens=forwarder_tokens,
            master_tokens=_master_tokens(zone, tsig_keys),
        )

    def render_zone_file(self, zone: ZoneData, records: list[RecordData]) -> str:
        env = _env()
        tmpl = env.get_template("zone.file.j2")
        # Neutralize control chars in the SOA fields (issue #597 review): the
        # template interpolates ``primary_ns`` + ``admin_email`` raw into the
        # SOA line, so a newline in either would inject a record the same way
        # an unescaped owner/rdata would. ``_render_record`` already guards the
        # record lines; this closes the SOA line one altitude up.
        zone = dataclasses.replace(
            zone,
            primary_ns=strip_control_chars(zone.primary_ns),
            admin_email=strip_control_chars(zone.admin_email),
        )
        return tmpl.render(
            zone=zone,
            records=records,
            render_record=_render_record,
        )

    def render_rpz_zone(self, blocklist: EffectiveBlocklistData) -> str:
        env = _env()
        tmpl = env.get_template("rpz.zone.j2")

        rendered: list[str] = []
        max_len = max_rendered_length(blocklist.rpz_zone_name)
        excluded = {
            name
            for d in blocklist.exceptions
            if (name := render_name(exception_name(d.lower()), max_len)) is not None
        }
        # One record per owner name, first writer wins. Two CNAMEs at one
        # owner is "multiple RRs of singleton type" and BIND then refuses
        # the ENTIRE zone, so a single collision disables every other
        # entry. The effective blocklist concatenates assigned lists
        # without deduping, so overlapping feeds with different block
        # modes reach here intact. Mirrors the agent renderer.
        seen: set[str] = set()
        for e in blocklist.entries:
            # Feed-sourced domains are untrusted; neutralize control chars
            # so a malformed feed entry can't inject a zone-file line (#597).
            raw = strip_control_chars(e.domain.lower().rstrip("."))
            # #6418 — one owner named cannot parse refuses the whole zone.
            dom = render_name(raw, max_len)
            if dom is None:
                continue
            # An exception emits ``N`` and ``*.N`` as passthru, so a subdomains-
            # only entry ``*.N`` (adblock ``.N^``, #4037) is the same owner.
            if dom in excluded or dom in seen or dom.removeprefix("*.") in excluded:
                continue
            if e.action == "redirect" and e.target:
                # An IP target is an A/AAAA; a hostname target is a CNAME.
                # Assuming A unconditionally emitted invalid rdata for the
                # hostname case (SafeSearch rewrites, #878) — BIND rejects
                # the zone, which takes the whole blocklist down with it,
                # not just the one entry. Kept identical to the agent-side
                # renderer in ``agent/dns/.../drivers/bind9.py``; the two
                # implement the same contract and must not diverge.
                #
                # A target that cannot be a name at all means the rewrite
                # is not expressible; drop the entry rather than render
                # rdata BIND rejects. A redirect IS a rewrite, so not
                # rewriting is the same as no rule — substituting a block
                # would invent policy the operator never asked for. The
                # owner name is left unclaimed so a later entry for the
                # same domain can still render.
                rewrite = _redirect_rdata(e.target)
                if rewrite is None:
                    continue
                rdatas: tuple[str, ...] = (rewrite,)
            elif e.block_mode == "sinkhole":
                # A + AAAA local data, whether or not the list names an
                # address (#2124). This used to need ``sinkhole_ip`` set and
                # otherwise fell through to NXDOMAIN, while the agent
                # rendered ``rpz-drop`` — two renderers, two policies.
                rdatas = _sinkhole_rdatas(e.sinkhole_ip)
            elif e.block_mode == "nodata":  # a list's rpz_policy override (#3575)
                rdatas = ("CNAME *.",)
            elif e.block_mode == "drop":
                rdatas = ("CNAME rpz-drop.",)
            else:  # nxdomain, and a legacy ``refused`` (#2124)
                # BIND's RPZ has no REFUSED action. ``refused`` used to
                # render ``rpz-drop`` here and NXDOMAIN on the agent; the
                # API no longer accepts it and migration rewrote stored
                # rows to ``nxdomain``, which is what the agent served.
                rdatas = ("CNAME .",)
            # A wildcard entry emits `*.<domain>` *in addition to* the bare
            # name: an RPZ wildcard matches subdomains ONLY, so a
            # `*.example.com`-only rule leaves the apex resolving. Same two
            # lines the agent renderer emits — since #878 every feed-sourced
            # row is wildcard, so emitting only the star would stop blocking
            # the very domain the feed names.
            seen.add(dom)
            rendered.extend(f"{dom} IN {rdata}" for rdata in rdatas)
            if e.is_wildcard:
                rendered.extend(f"*.{dom} IN {rdata}" for rdata in rdatas)

        # Fixed SOA serial derived from blocklist size keeps this deterministic.
        serial = max(1, len(blocklist.entries))
        return tmpl.render(
            blocklist=blocklist,
            rendered_entries=rendered,
            serial=serial,
        )

    # ── Record application (RFC 2136) ─────────────────────────────────────

    async def apply_record_change(self, server: Any, change: RecordChange) -> None:
        """Build and send a TSIG-signed RFC 2136 update.

        This is invoked *inside the agent container* against loopback
        ``named``. The control-plane code path only formulates
        ``RecordChange`` objects; calling this method from the control plane
        requires explicit network-path configuration that the design defers
        to the agent. If the caller has no TSIG key configured, the method
        raises ``RuntimeError`` — it never sends an unsigned update.
        """
        import dns.inet
        import dns.message
        import dns.name
        import dns.rdatatype
        import dns.tsig
        import dns.tsigkeyring
        import dns.update

        # TSIG is not modelled on DNSServer (no tsig_key_* columns — the getattr
        # shims here were always None; #483). Only change.tsig_key_name is
        # carried on the ChangeSet today; a secret/algorithm source for this
        # agentless RFC2136 path was never wired, so it raises below. Agent-
        # rendered BIND9 uses group-level TSIG on DNSServerGroup via agent_config.
        tsig_name = change.tsig_key_name
        tsig_secret: str | None = None
        tsig_algorithm = "hmac-sha256"
        if not tsig_name or not tsig_secret:
            raise RuntimeError("BIND9Driver.apply_record_change requires a TSIG key on the server")

        keyring = dns.tsigkeyring.from_text({tsig_name: tsig_secret})
        algo = dns.name.from_text(tsig_algorithm)
        update = dns.update.Update(change.zone_name, keyring=keyring, keyalgorithm=algo)

        rr = change.record
        rel_name = "@" if rr.name in ("", "@") else rr.name
        rdtype = dns.rdatatype.from_text(rr.record_type)

        if change.op == "delete":
            update.delete(rel_name, rdtype)
        else:  # create | update
            if change.op == "update":
                update.delete(rel_name, rdtype)
            rdata = rr.value
            if rr.record_type.upper() == "MX":
                prio = rr.priority if rr.priority is not None else 10
                rdata = f"{prio} {rr.value}"
            elif rr.record_type.upper() == "SRV":
                rdata = f"{rr.priority or 0} {rr.weight or 0} {rr.port or 0} {rr.value}"
            elif rr.record_type.upper() == "TXT":
                rdata = _quote_txt(rr.value)
            elif rr.record_type.upper() == "CAA":
                rdata = caa_presentation(rr.value)
            update.add(rel_name, rr.ttl if rr.ttl is not None else 3600, rr.record_type, rdata)

        # Atomic SOA bump within the same update.
        update.delete("@", dns.rdatatype.SOA)

        host = getattr(server, "host", "127.0.0.1")
        port = getattr(server, "api_port", None) or 53
        logger.info(
            "bind9.apply_record_change",
            server=str(getattr(server, "id", "")),
            zone=change.zone_name,
            op=change.op,
            name=rr.name,
            type=rr.record_type,
        )
        # dnspython.query.tcp is blocking; callers in the agent run this in a
        # thread executor. The control plane never reaches this code path.
        import asyncio

        # See the Windows driver's matching call: dns.query.tcp takes an IP
        # literal, and a write must not be retried across addresses.
        addr = resolve_server_address(host, port, what=f"RFC 2136 update of {change.zone_name}")[0]
        await asyncio.to_thread(
            send_rfc2136_update,
            update,
            addr,
            port,
            what=f"RFC 2136 update of {change.zone_name}",
        )

    async def reload_config(self, server: Any) -> None:
        """Surface for the agent's ``rndc reconfig``. Control plane no-op."""
        logger.info("bind9.reload_config", server=str(getattr(server, "id", "")))

    async def reload_zone(self, server: Any, zone_name: str) -> None:
        logger.info("bind9.reload_zone", server=str(getattr(server, "id", "")), zone=zone_name)

    async def pull_zone_records(
        self,
        server: Any,
        zone_name: str,
        *,
        tsig: TsigKey | None = None,
        include_apex_ns: bool = False,
        fallback_hosts: Sequence[str] = (),
        unresolved_fallback_hosts: Sequence[str] = (),
    ) -> list[RecordData]:
        """AXFR the zone from the BIND9 host.

        On an **agent-managed** server the agent renders
        ``allow-transfer { key "<group-key>"; };`` on every primary zone
        (#734) — key-gated, not address-gated, because the control plane's
        source address isn't knowable on the appliance. So ``tsig`` must
        carry the group key or the transfer is REFUSED; the caller resolves
        it with ``resolve_group_transfer_key``.

        On an operator-run BIND9 that SpatiumDDI does not configure, the
        server must instead have an ``allow-transfer`` permitting the
        control plane by address. Either way, a denied transfer raises and
        the caller surfaces the error.
        """
        from app.drivers.dns._axfr import axfr_zone_records  # noqa: PLC0415

        host = getattr(server, "host", None)
        if not host:
            raise RuntimeError("BIND9Driver.pull_zone_records: server.host is required")
        port = getattr(server, "port", None) or 53
        return await axfr_zone_records(
            host=host,
            port=port,
            zone_name=zone_name,
            log_driver="bind9",
            server_id=str(getattr(server, "id", "")),
            tsig=tsig,
            include_apex_ns=include_apex_ns,
            fallback_hosts=fallback_hosts,
            unresolved_fallback_hosts=unresolved_fallback_hosts,
        )

    # ── Validation / capabilities ─────────────────────────────────────────

    def validate_config(self, bundle: ConfigBundle) -> tuple[bool, list[str]]:
        errors: list[str] = []
        seen: set[tuple[str | None, str]] = set()
        for z in bundle.zones:
            if not z.name.endswith("."):
                errors.append(f"zone {z.name!r}: name must end with '.'")
            key = (z.view_name, z.name)
            if key in seen:
                errors.append(f"duplicate zone {z.name!r} in view {z.view_name!r}")
            seen.add(key)
            if z.zone_type not in ("primary", "secondary", "stub", "forward"):
                errors.append(f"zone {z.name!r}: invalid zone_type {z.zone_type!r}")
        for k in bundle.tsig_keys:
            try:
                base64.b64decode(k.secret, validate=True)
            except Exception:
                errors.append(f"tsig key {k.name!r}: secret is not valid base64")
        return (not errors, errors)

    def capabilities(self) -> dict[str, Any]:
        return {
            "name": "bind9",
            "views": True,
            "rpz": True,
            # Renders the group's blocklists (RPZ) — see blocklist_capable().
            "blocklist": True,
            # Per-query RCODE via BIND 9.20's ``responselog`` (#914).
            # Advertised as a capability rather than checked by driver
            # name so the query-log ingest never has to know which
            # daemon wrote a line (non-negotiable #10).
            "response_log": True,
            # ``xfer-out`` / ``security`` zone-transfer log lines, shipped
            # on the query-log stream and stored per zone (#4495).
            "xfer_log": True,
            "dnssec_inline_signing": True,
            "incremental_updates": "rfc2136",
            "zone_types": ["primary", "secondary", "stub", "forward"],
            "record_types": [
                "A",
                "AAAA",
                "CNAME",
                "MX",
                "TXT",
                "NS",
                "PTR",
                "SRV",
                "CAA",
                "TLSA",
                "SSHFP",
                "NAPTR",
                "LOC",
                "SVCB",
                "HTTPS",
                "DNAME",
            ],
        }

    @property
    def dynamic_update_caps(self) -> DynamicUpdateCaps:
        # BIND9 expresses the full RFC 2136 ACL surface (issue #641):
        #   * coarse ``allow-update`` mixing IP + TSIG (P1), and
        #   * fine-grained ``update-policy`` — per-name / subdomain grants +
        #     per-type restriction + ``deny`` (P2, TSIG-identity only).
        # The renderer picks the clause per zone by what the ACL needs.
        return DynamicUpdateCaps(
            supports_ip_acl=True,
            supports_tsig_acl=True,
            supports_name_scoping=True,
            supports_per_type=True,
        )


__all__ = ["BIND9Driver"]
