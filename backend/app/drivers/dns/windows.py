"""Windows DNS driver (RFC 2136 + optional WinRM / PowerShell).

Two coexisting capability tiers, on the same driver class. Which one
applies at runtime depends on whether the server has credentials set:

**Path A — agentless, RFC 2136 (no credentials).**
Record CRUD via ``dnspython``; AXFR for record pulls. The Windows DNS admin
is expected to create zones in DNS Manager, enable "Nonsecure and secure"
dynamic updates (or front with a TSIG-aware forwarder), and allow zone
transfers to the SpatiumDDI host.

**Path B — agentless, WinRM + PowerShell (credentials required).**
Everything goes through the ``DnsServer`` PowerShell module over
``pypsrp``/``pywinrm``: record writes (``Add-`` / ``Remove-`` /
``Set-DnsServerResourceRecord``, batched per zone), record pulls, zone
listing and primary zone create / delete. Secure-only zones take these
writes, since they are not dynamic updates. Enabled per server by setting
``credentials_encrypted`` (the same Fernet-encoded dict shape used by
Windows DHCP).

Not yet (follow-up work):
  * GSS-TSIG (Kerberos-signed updates), which Path A would need for a
    "Secure only" zone.
  * SIG(0) authentication.
"""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import ipaddress
import json
from collections.abc import Sequence
from typing import Any

import structlog

import dns.exception
import dns.rdata
import dns.rdataclass
import dns.rdatatype
from app.core.crypto import decrypt_dict
from app.drivers._winrm import (
    ps_single_quote,
    ps_single_quote_escape,
)
from app.drivers._winrm import (
    run_ps as _winrm_run_ps,
)
from app.drivers.dns._axfr import resolve_server_address, send_rfc2136_update
from app.drivers.dns._damaged import DamagedRefusal, holds_replacement, reconcile, suspect
from app.drivers.dns._windows_rrset import (
    ENCODED_TYPES,
    add_statement,
    apex_ns_block,
    blocks_script,
    naptr_from_windows,
    rrset_block,
    txt_from_windows,
)
from app.drivers.dns.base import (
    ConfigBundle,
    DNSDriver,
    DynamicUpdateCaps,
    EffectiveBlocklistData,
    RecordChange,
    RecordChangeRefused,
    RecordChangeResult,
    RecordData,
    RRsetMember,
    ServerOptions,
    TsigKey,
    ZoneData,
    first_ttl,
)

logger = structlog.get_logger(__name__)

# Windows DNS ``-DynamicUpdate`` enum values.
_WINDOWS_DYNAMIC_UPDATE_MODES = frozenset({"None", "Secure", "NonsecureAndSecure"})


def windows_dynamic_update_mode(enabled: bool, has_ip_entry: bool) -> str:
    """Map an operator's dynamic-update ACL onto the Windows zone-level enum.

    Windows DNS can't express a per-client ACL (issue #641) — it only has a
    three-way zone enum. So we degrade coarsely:

    * disabled                → ``None`` (reject all dynamic updates; only
      written when the operator asks for that in so many words, #7389)
    * enabled, TSIG/secure    → ``Secure`` (AD GSS-TSIG only)
    * enabled, any IP entry   → ``NonsecureAndSecure`` — Windows accepts
      *any* nonsecure client, NOT just the operator's CIDR, so the caller
      surfaces a loud warning that the source restriction is lost.
    """
    if not enabled:
        return "None"
    return "NonsecureAndSecure" if has_ip_entry else "Secure"


# Record types this driver writes, over RFC 2136 and over WinRM.
_SUPPORTED_RECORD_TYPES = (
    "A",
    "AAAA",
    "CNAME",
    "MX",
    "TXT",
    "PTR",
    "SRV",
    "NS",
    "TLSA",
    "CAA",
    "SSHFP",
    "NAPTR",
)

# Types whose value names a host: see ``_qualified``.
_TARGET_TYPES = frozenset({"CNAME", "NS", "PTR", "MX", "SRV"})


# Ops per WinRM round-trip in the batch dispatcher (``apply_record_changes``).
# A script over the CMD.EXE command-line budget (#426) is sent on stdin, so
# this bounds how much one round trip carries, not its encoded size.
_WINRM_MAX_BATCH_OPS = 25


# One record write at a time on a server. A write removes a name's records and
# adds the new set, so two scripts running together each saw the other's
# half-done set and could leave the name with a few values or none. The API and
# the worker are separate processes, so the lock lives on the Windows server;
# it is released when the script's process ends.
_PS_WRITE_LOCK = (
    "$m=New-Object Threading.Mutex($false,'Global\\SpatiumDDI-DNS-write')\n"
    "try{$g=$m.WaitOne(110000)}catch [Threading.AbandonedMutexException]{$g=$true}\n"
    "if(-not $g){throw 'Another record write is still running on this server.'}\n"
)


def _strip_txt_quotes(value: str) -> str:
    """Strip one layer of surrounding double-quotes from a TXT value.

    A TXT value may arrive zone-file-style (``"v=spf1 …"``). Both the
    RFC-2136 path and the Windows ``-DescriptiveText`` cmdlet want the
    literal text (the wire quoting is added by the renderer / by Windows),
    so strip consistently in every write path (#426 — previously the
    RFC-2136 path stripped but the WinRM paths shipped the value raw, so
    the same record published differently depending on whether creds were
    set)."""
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        return value[1:-1]
    return value


def _format_rdata(r: RecordData) -> str:
    """Render ``RecordData`` into the wire-format string dnspython expects."""
    rtype = r.record_type.upper()
    if rtype == "MX":
        # 0 is a priority, not a missing one (#6748).
        prio = r.priority if r.priority is not None else 10
        return f"{prio} {r.value}"
    if rtype == "SRV":
        return f"{r.priority or 0} {r.weight or 0} {r.port or 0} {r.value}"
    if rtype == "TXT":
        s = _strip_txt_quotes(r.value)
        s = s.replace("\\", "\\\\").replace('"', '\\"')
        chunks = [s[i : i + 255] for i in range(0, len(s), 255)] or [""]
        return " ".join(f'"{c}"' for c in chunks)
    return r.value


def _rrset_members_or_self(change: RecordChange) -> list[RecordData] | None:
    """The records this change should leave at its ``(name, type)`` (#783).

    ``None`` means "no RRset was resolved" — the caller keeps its previous
    per-value behaviour. An empty list means the RRset should not exist.
    """
    if change.rrset is None:
        return None
    return change.rrset.as_records(change.record)


def _qualify_target(rtype: str, value: str, zone: str) -> str:
    """A single-label (or ``@``) target made absolute against ``zone`` (#6162).

    ``-HostNameAlias 'host1'`` publishes ``host1.``, a name at the root, so a
    single label is qualified here, which is how drift and sync already read
    it. A name holding a dot is taken as given (``targets_are_relative``).
    """
    text = (value or "").strip()
    if rtype not in _TARGET_TYPES:
        return value
    if text == "@":
        return f"{zone}."
    if not text or "." in text or " " in text:
        return value
    return f"{text}.{zone}."


def _qualified(change: RecordChange) -> RecordChange:
    """``change`` with every name target written the way Windows must get it."""
    rtype = change.record.record_type.upper()
    if rtype not in _TARGET_TYPES:
        return change
    zone = (change.zone_name or "").rstrip(".")
    rrset = change.rrset
    if rrset is not None:
        # ``host1`` and ``host1.<zone>.`` are one record once qualified, and
        # Windows refuses the second add, which failed every write at the name.
        members: dict[tuple[str, Any, Any, Any], RRsetMember] = {}
        for m in rrset.members:
            value = _qualify_target(rtype, m.value, zone)
            key = (value.lower().rstrip("."), m.priority, m.weight, m.port)
            members.setdefault(key, dataclasses.replace(m, value=value))
        rrset = dataclasses.replace(rrset, members=tuple(members.values()))
    record = dataclasses.replace(
        change.record, value=_qualify_target(rtype, change.record.value, zone)
    )
    return dataclasses.replace(change, record=record, rrset=rrset)


def _rel_name(change: RecordChange) -> str:
    return change.record.name if change.record.name not in ("", "@") else "@"


def _is_apex_ns_change(change: RecordChange) -> bool:
    return change.record.record_type.upper() == "NS" and _rel_name(change) == "@"


def _needs_blocks(change: RecordChange) -> bool:
    """Written by ``_windows_rrset`` statements rather than the cmdlet scripts."""
    return change.record.record_type.upper() in ENCODED_TYPES or _is_apex_ns_change(change)


def _change_ttl(change: RecordChange) -> int:
    return first_ttl(
        change.rrset.ttl if change.rrset else None, change.record.ttl, default=3600
    )  # type: ignore[return-value]


def _desired_after(change: RecordChange, current: list[RecordData]) -> list[RecordData]:
    """The records ``change`` should leave at its ``(name, type)``.

    The resolved RRset when there is one; without it, the per-value reading of
    the op applied to what the server holds now.
    """
    members = _rrset_members_or_self(change)
    if members is not None:
        return members
    record = change.record
    if change.op == "update":
        return [record]
    zone, name = (change.zone_name or "").rstrip("."), _rel_name(change)
    if change.op == "delete" and not record.value:
        return []
    mine = add_statement(zone, name, record, 0)
    others = [r for r in current if add_statement(zone, name, r, 0) != mine]
    return others if change.op == "delete" else [*others, record]


def _pack_blocks(blocks: list[str]) -> list[list[int]]:
    """Indexes of ``blocks``, ``_WINRM_MAX_BATCH_OPS`` to a script."""
    size = _WINRM_MAX_BATCH_OPS
    return [list(range(len(blocks)))[i : i + size] for i in range(0, len(blocks), size)]


def _pack_record_chunks(
    eligible: list[tuple[int, RecordChange]],
) -> list[list[tuple[int, RecordChange]]]:
    """``(orig_idx, change)`` pairs, ``_WINRM_MAX_BATCH_OPS`` to a script.

    A script over the command-line budget goes over stdin (``_run_ps``), so
    the chunks are no longer cut to fit it: with the restore-on-failure code
    in the wrapper, only one to six records fitted a command line, and a bulk
    edit of a few hundred took minutes of round trips."""
    size = _WINRM_MAX_BATCH_OPS
    return [eligible[i : i + size] for i in range(0, len(eligible), size)]


class WindowsDNSDriver(DNSDriver):
    """Agentless driver for Windows Server DNS (RFC 2136 or WinRM).

    The rendering methods return empty strings: SpatiumDDI does not write
    ``named.conf``-style config for Windows DNS. Only ``apply_record_change``
    does real work. ``reload_*`` are no-ops — AD replication handles zone
    propagation across DCs.
    """

    name: str = "windows_dns"

    def provider_identity(self, server: Any) -> str | None:
        """The AD domain this DC replicates zones in (#3888).

        Zones the driver creates are AD-integrated (``-ReplicationScope
        Domain``): replicated to every DC of the domain, so two rows for two
        DCs of one domain share every zone, while host + port told them apart
        and let one group's delete remove the zone for the other. The domain
        is the DNS suffix of the host's FQDN, else (an IP or short host name)
        the UPN realm of the service account. ``None`` (an IP address with a
        NetBIOS-style login, no credentials) means unknown, which callers
        treat as "might be shared".
        """
        host = (getattr(server, "host", "") or "").strip().lower().rstrip(".")
        if not host:
            return None
        try:
            creds = _load_credentials(server)
        except Exception:  # noqa: BLE001 — unknown identity, caller fails safe
            return None
        # The host's own DNS suffix first: a DC's FQDN is its AD DNS domain,
        # while a UPN suffix can be any alternate (user@contoso.com on a
        # corp.contoso.com domain) and would split two DCs of one domain.
        realm = ""
        try:
            ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            labels = host.split(".")
            if len(labels) >= 2 and labels[1]:
                realm = ".".join(labels[1:])
        if not realm:
            username = str(creds.get("username") or "")
            if "@" in username:
                realm = username.rsplit("@", 1)[1].strip().lower().rstrip(".")
        return f"windows_dns:ad:{realm}" if realm else None

    # ── Rendering (all no-ops; Windows manages its own zones) ─────────────

    def render_server_config(
        self, server: Any, options: ServerOptions, *, bundle: ConfigBundle | None = None
    ) -> str:
        return ""

    def render_zone_config(self, zone: ZoneData) -> str:
        return ""

    def render_zone_file(self, zone: ZoneData, records: list[RecordData]) -> str:
        return ""

    def render_rpz_zone(self, blocklist: EffectiveBlocklistData) -> str:
        return ""

    # ── Runtime — this is the only method that talks over the wire ──────

    async def apply_record_change(self, server: Any, change: RecordChange) -> None:
        """Push a record change to the Windows DC.

        Dispatches by credential state — same rule as ``pull_zone_records``:

        * **Credentials set (Path B)** — ``Add-DnsServerResourceRecord`` /
          ``Remove-DnsServerResourceRecord`` over WinRM. Works for
          Secure-only AD-integrated zones (which silently drop RFC 2136
          traffic) and sidesteps the "Nonsecure and secure" toggle
          entirely — the service account's DnsAdmins membership covers
          writes on any zone in the forest.
        * **No credentials (Path A)** — RFC 2136 dynamic update with
          optional TSIG signing. Requires the zone to accept nonsecure
          DDNS (or sign via a TSIG key shared with the server).
        """
        rtype = change.record.record_type.upper()
        if rtype not in _SUPPORTED_RECORD_TYPES:
            raise ValueError(
                f"WindowsDNSDriver does not support record type {rtype!r}; "
                f"supported: {_SUPPORTED_RECORD_TYPES}"
            )

        # Dispatch: WinRM (Path B) when credentials are configured, otherwise
        # RFC 2136 (Path A).
        if getattr(server, "credentials_encrypted", None):
            await self._apply_record_change_winrm(server, change)
            return

        await self._apply_record_change_rfc2136(server, change)

    async def _apply_record_change_rfc2136(self, server: Any, change: RecordChange) -> None:
        import dns.message  # noqa: PLC0415
        import dns.name  # noqa: PLC0415
        import dns.rdatatype  # noqa: PLC0415
        import dns.tsigkeyring  # noqa: PLC0415
        import dns.update  # noqa: PLC0415

        host = getattr(server, "host", None)
        if not host:
            raise RuntimeError("WindowsDNSDriver: server.host is required")
        port = getattr(server, "port", None) or 53
        rtype = change.record.record_type.upper()

        # TSIG is not modelled on DNSServer (the getattr shims were always None;
        # #483). Only change.tsig_key_name is carried today; with no secret the
        # signed branch is skipped and the update goes out unsigned (Windows AD
        # zones set to "Nonsecure and secure" accept it).
        tsig_name = change.tsig_key_name
        tsig_secret: str | None = None
        tsig_algorithm = "hmac-sha256"
        if tsig_name and tsig_secret:
            keyring = dns.tsigkeyring.from_text({tsig_name: tsig_secret})
            update = dns.update.Update(
                change.zone_name,
                keyring=keyring,
                keyalgorithm=dns.name.from_text(tsig_algorithm),
            )
        else:
            keyring = None
            update = dns.update.Update(change.zone_name)

        rr = change.record
        rel_name = "@" if rr.name in ("", "@") else rr.name
        rdtype = dns.rdatatype.from_text(rtype)

        if change.rrset is not None:
            # #783 — one whole-RRset write of the complete desired set.
            # ``replace`` is RFC 2136's "delete the RRset, then add these",
            # which is exactly the semantics, and an empty member list
            # degenerates to a bare delete. Without this, every op below
            # named a single value while the wire operation addressed the
            # whole RRset, so the siblings the op never mentioned were lost.
            members = change.rrset.members
            # #2942 — a stored 0 is sent as 0 here and over WinRM. Whether
            # Windows then serves 0 or substitutes the zone's minimum TTL has
            # not been verified against a live server; drift cannot flag it
            # either way, since it never compares TTLs.
            ttl = first_ttl(change.rrset.ttl, rr.ttl, default=3600)
            if not members:
                update.delete(rel_name, rdtype)
            else:
                update.replace(
                    rel_name,
                    ttl,
                    rtype,
                    *[_format_rdata(r) for r in change.rrset.as_records(rr)],
                )
        elif change.op == "delete":
            # #1980 — a delete with no resolved RRset (a DNS pool member's
            # removal) names ONE value; RFC 2136 can address exactly that RR,
            # so the siblings at the name survive. Same type set as the WinRM
            # path, so the two paths agree on what a delete touches.
            if _delete_match_value(change, rtype) is not None:
                update.delete(rel_name, rdtype, _format_rdata(rr))
            else:
                update.delete(rel_name, rdtype)
        else:  # create | update
            if change.op == "update":
                update.delete(rel_name, rdtype)
            update.add(rel_name, first_ttl(rr.ttl, default=3600), rtype, _format_rdata(rr))

        logger.info(
            "windows_dns.apply_record_change",
            path="rfc2136",
            server=str(getattr(server, "id", "")),
            host=host,
            port=port,
            zone=change.zone_name,
            op=change.op,
            name=rr.name,
            type=rtype,
            signed=keyring is not None,
        )
        # Resolve first — dns.query.tcp needs an IP literal and dies on a
        # hostname with a bare ValueError (see resolve_server_address). Unlike
        # the AXFR path we take only the first address: this is a WRITE, and
        # retrying it against a second address risks applying it twice.
        addr = resolve_server_address(host, port, what=f"RFC 2136 update of {change.zone_name}")[0]
        await asyncio.to_thread(
            send_rfc2136_update,
            update,
            addr,
            port,
            what=f"RFC 2136 update of {change.zone_name}",
        )

    async def _apply_record_change_winrm(self, server: Any, change: RecordChange) -> None:
        """Record create/update/delete via ``*-DnsServerResourceRecord``."""
        creds = _load_credentials(server)
        sent = _qualified(change)
        if not _needs_blocks(sent) and suspect(sent):
            try:
                checked = await self._reconcile_with_server(server, creds, sent)
            except DamagedRefusal as exc:
                raise RecordChangeRefused(f"windows_dns: {exc}") from exc
            if checked is None:
                return
            sent = checked
        if _needs_blocks(sent):
            (result,) = await self._apply_blocks_winrm(server, creds, [sent])
            if not result.ok:
                error = RecordChangeRefused if result.refused else RuntimeError
                raise error(f"windows_dns: {result.error}")
        else:
            await asyncio.to_thread(_run_ps, server, creds, _PS_WRITE_LOCK + _ps_apply_record(sent))
        logger.info(
            "windows_dns.apply_record_change",
            path="winrm",
            server=str(getattr(server, "id", "")),
            zone=change.zone_name,
            op=change.op,
            name=change.record.name,
            type=change.record.record_type,
        )

    async def _reconcile_with_server(
        self, server: Any, creds: dict[str, Any], change: RecordChange
    ) -> RecordChange | None:
        """``change`` checked against what the server holds (:mod:`._damaged`).

        Used for the types the cmdlets write, when the change holds text that
        may be damaged; the encoded types are checked against the read their
        write already makes.
        """
        zone = (change.zone_name or "").rstrip(".")
        name, rtype = _rel_name(change), change.record.record_type.upper()
        raw = await asyncio.to_thread(_run_ps, server, creds, _ps_list_records(zone, [name]))
        current = [
            r
            for r in _parse_records(raw)
            if r.name.lower() == name.lower() and r.record_type == rtype
        ]
        return reconcile(change, current)

    async def _apply_blocks_winrm(
        self, server: Any, creds: dict[str, Any], changes: list[RecordChange]
    ) -> list[RecordChangeResult]:
        """Write the changes ``_needs_blocks`` picks, one result per change.

        An encoded type is read from the server first: the values removed are
        the values put back if an add is refused, and a value that could not be
        read in full is never removed. Changes to one ``(name, type)`` are
        written once, as the set they add up to.
        """
        errors: dict[int, str] = {}
        refused: set[int] = set()
        groups: dict[tuple[str, str, str], list[int]] = {}
        apex: list[int] = []
        for i, change in enumerate(changes):
            if _is_apex_ns_change(change):
                apex.append(i)
                continue
            zone = (change.zone_name or "").rstrip(".")
            key = (zone, _rel_name(change).lower(), change.record.record_type.upper())
            groups.setdefault(key, []).append(i)

        current: dict[tuple[str, str, str], list[RecordData]] = {key: [] for key in groups}
        unread: set[tuple[str, str]] = set()
        for zone in sorted({key[0] for key in groups}):
            names = sorted(
                {_rel_name(changes[ids[0]]) for k, ids in groups.items() if k[0] == zone}
            )
            for start in range(0, len(names), _WINRM_MAX_BATCH_OPS):
                script = _ps_list_records(zone, names[start : start + _WINRM_MAX_BATCH_OPS])
                raw = await asyncio.to_thread(_run_ps, server, creds, script)
                unread |= {(zone, n) for n in _partial_txt_names(raw)}
                for record in _parse_records(raw):
                    key = (zone, record.name.lower(), record.record_type)
                    if key in current:
                        current[key].append(record)

        blocks: list[str] = []
        covers: list[list[int]] = []
        for key, ids in groups.items():
            zone, lname, rtype = key
            name = _rel_name(changes[ids[0]])
            old = current[key]
            try:
                if rtype == "TXT" and (zone, lname) in unread:
                    raise ValueError(
                        f"the TXT records at {name!r} could not be read in full from the "
                        "server, so nothing was changed"
                    )
                new = old
                for i in ids:
                    safe = reconcile(changes[i], old)
                    if safe is not None:
                        new = _desired_after(safe, new)
                ttl = _change_ttl(changes[ids[-1]])
                before = sorted(
                    add_statement(zone, name, r, r.ttl if r.ttl is not None else ttl) for r in old
                )
                if before == sorted(add_statement(zone, name, r, ttl) for r in new):
                    continue  # the server already holds exactly this
                blocks.append(rrset_block(len(blocks), zone, name, rtype, old, new, ttl))
                covers.append(ids)
            except (ValueError, dns.exception.DNSException) as exc:
                errors.update(dict.fromkeys(ids, str(exc)))
                if isinstance(exc, DamagedRefusal):
                    refused.update(ids)
        for i in apex:
            change = changes[i]
            members = _rrset_members_or_self(change)
            keep = [m.value for m in members] if members is not None else []
            add = keep if members is not None or change.op == "delete" else [change.record.value]
            add = [v for v in add if not holds_replacement(v)]
            drop = change.record.value if change.op == "delete" else None
            zone = (change.zone_name or "").rstrip(".")
            blocks.append(apex_ns_block(len(blocks), zone, keep, add, drop, _change_ttl(change)))
            covers.append([i])

        for chunk in _pack_blocks(blocks):
            script = _PS_WRITE_LOCK + blocks_script([blocks[j] for j in chunk])
            stand_ins = [changes[covers[j][0]] for j in chunk]
            # ``change_index`` inside each block is its position in ``blocks``.
            raw = await asyncio.to_thread(_run_ps, server, creds, script)
            outcomes = _parse_record_batch_results(raw, stand_ins, indexes=chunk)
            for j, outcome in zip(chunk, outcomes, strict=True):
                if not outcome.ok:
                    errors.update(dict.fromkeys(covers[j], outcome.error or "write failed"))
        return [
            RecordChangeResult(
                ok=i not in errors, change=c, error=errors.get(i), refused=i in refused
            )
            for i, c in enumerate(changes)
        ]

    async def apply_record_changes(
        self, server: Any, changes: Sequence[RecordChange]
    ) -> list[RecordChangeResult]:
        """Batched WinRM dispatch for many record changes against one server.

        The singular ``apply_record_change`` path opens a fresh WinRM
        session, ships one PowerShell cmdlet, and tears the session down
        — roughly 1.5s of overhead per op. An 81-record "Sync with
        servers" reconcile racks up to ~3 minutes that way. Batched
        dispatch packs ops into one PowerShell script per chunk with
        ``$ErrorActionPreference = 'Continue'`` plus per-op ``try /
        catch``, sends it in a single round trip, and parses per-op
        ``{ok, error}`` back out. Same 81 ops → a handful of round trips.

        Routing matches the singular path:

        * On a server with credentials, A / AAAA / CNAME / PTR / MX / SRV /
          delegation NS are packed by ``_pack_record_chunks``, one script per
          chunk; TXT, NAPTR,
          CAA, SSHFP, TLSA and the apex NS go through ``_apply_blocks_winrm``.
        * Everything else (an unsupported type, or any record on a
          credentials-less server) falls through to the RFC 2136 path.
          RFC 2136 ops are small and independent — we run them
          concurrently with ``asyncio.gather`` instead of trying to
          batch the wire protocol.

        Per-op failures surface as ``RecordChangeResult(ok=False)`` —
        the caller decides whether to treat that as a hard error. Only
        whole-batch failures (WinRM auth, connection refused,
        PowerShell parse error in our generated script) raise.
        """
        if not changes:
            return []

        winrm_eligible: list[tuple[int, RecordChange]] = []
        winrm_blocks: list[tuple[int, RecordChange]] = []
        rfc2136_ops: list[tuple[int, RecordChange]] = []

        has_creds = bool(getattr(server, "credentials_encrypted", None))
        for idx, change in enumerate(changes):
            rtype = change.record.record_type.upper()
            if rtype not in _SUPPORTED_RECORD_TYPES:
                # Preserve the singular-path error semantics for the
                # unsupported case: a hard failure on the whole op, not a
                # silent skip. Surface it as a per-op failed result so the
                # rest of the batch still runs.
                rfc2136_ops.append((idx, change))
                continue
            if not has_creds:
                rfc2136_ops.append((idx, change))
                continue
            sent = _qualified(change)
            (winrm_blocks if _needs_blocks(sent) else winrm_eligible).append((idx, sent))

        # Pre-size the result list so we can splat batch results back by
        # original index without caring about dispatch order.
        results: list[RecordChangeResult | None] = [None] * len(changes)

        # RFC 2136 dispatch — run in parallel. Each op is its own socket
        # to port 53 and a small, independent nsupdate; there's nothing
        # to batch at the wire level.
        async def _one_rfc2136(idx: int, change: RecordChange) -> None:
            try:
                await self._apply_record_change_rfc2136(server, change)
                results[idx] = RecordChangeResult(ok=True, change=change)
            except Exception as exc:  # noqa: BLE001 — per-op isolation
                error = str(exc) or type(exc).__name__  # #7179
                results[idx] = RecordChangeResult(ok=False, change=change, error=error)

        if rfc2136_ops:
            await asyncio.gather(*(_one_rfc2136(i, c) for i, c in rfc2136_ops))

        # WinRM dispatch — chunked into single-script round trips.
        if winrm_eligible:
            creds = _load_credentials(server)
            checked: list[tuple[int, RecordChange]] = []
            for idx, change in winrm_eligible:
                if suspect(change):
                    try:
                        safe = await self._reconcile_with_server(server, creds, change)
                    except DamagedRefusal as exc:
                        results[idx] = RecordChangeResult(
                            ok=False, change=change, error=str(exc), refused=True
                        )
                        continue
                    if safe is None:
                        results[idx] = RecordChangeResult(ok=True, change=change)
                        continue
                    change = safe
                checked.append((idx, change))
            winrm_eligible = checked
            chunks = _pack_record_chunks(winrm_eligible)
            total_chunks = len(chunks)
            for chunk_index, chunk in enumerate(chunks):
                batch_changes = [c for _, c in chunk]
                script = _PS_WRITE_LOCK + _ps_apply_record_batch(batch_changes)
                raw = await asyncio.to_thread(_run_ps, server, creds, script)
                batch_results = _parse_record_batch_results(raw, batch_changes)
                ok_count = sum(1 for r in batch_results if r.ok)
                failed_count = len(batch_results) - ok_count
                logger.info(
                    "dns_apply_record_changes_batch",
                    server=str(getattr(server, "id", "")),
                    count=len(batch_results),
                    ok_count=ok_count,
                    failed_count=failed_count,
                    chunk_index=chunk_index,
                    chunks=total_chunks,
                )
                for (orig_idx, _), res in zip(chunk, batch_results, strict=True):
                    results[orig_idx] = res

        if winrm_blocks:
            outcomes = await self._apply_blocks_winrm(
                server, _load_credentials(server), [c for _, c in winrm_blocks]
            )
            for (orig_idx, _), res in zip(winrm_blocks, outcomes, strict=True):
                results[orig_idx] = res

        # Results carry the caller's own change, not the qualified copy.
        results = [
            None if r is None else dataclasses.replace(r, change=changes[i])
            for i, r in enumerate(results)
        ]

        # Any ``None`` at this point is a bug — defensively coerce to a
        # failure result so we never return a list with holes.
        final: list[RecordChangeResult] = []
        for idx, entry in enumerate(results):
            if entry is None:
                final.append(
                    RecordChangeResult(
                        ok=False,
                        change=changes[idx],
                        error="internal: result slot not populated",
                    )
                )
            else:
                final.append(entry)
        return final

    async def apply_zone_change(self, server: Any, zone: Any, op: str) -> bool | ZoneLeft:
        """Create / delete a zone on the Windows DC over WinRM.

        Only meaningful when the server has stored credentials — without
        them there's no admin channel to Windows. Called by the zone CRUD
        service helper on servers with ``windows_dns`` + creds.

        ``op`` is one of ``create`` / ``delete``. Name / type changes are
        not supported as a single op (Windows doesn't have a rename) —
        the caller sends delete+create instead.
        """
        if op not in {"create", "delete"}:
            raise ValueError(f"windows_dns.apply_zone_change: unsupported op {op!r}")
        if not getattr(server, "credentials_encrypted", None):
            raise RuntimeError(
                "windows_dns.apply_zone_change requires WinRM credentials on the server"
            )
        creds = _load_credentials(server)
        script = _ps_apply_zone(zone, op)
        out = await asyncio.to_thread(_run_ps, server, creds, script)
        left = next((ln for ln in (out or "").splitlines() if "was left on server" in ln), None)
        # #1537 — the script says when the server was already in the
        # requested state. Report that as "no change" so the caller's
        # partial-failure compensation never deletes a zone this request
        # found already there (or re-creates one it found already gone).
        changed = not any(marker in (out or "") for marker in _ZONE_NOOP_MARKERS)
        logger.info(
            "windows_dns.apply_zone_change",
            server=str(getattr(server, "id", "")),
            zone=getattr(zone, "name", ""),
            op=op,
            kind=getattr(zone, "kind", None),
            changed=changed,
        )
        return ZoneLeft(left.strip()) if left else changed

    async def reload_config(self, server: Any) -> None:
        # Windows handles its own config lifecycle; nothing to do remotely.
        return

    async def reload_zone(self, server: Any, zone_name: str) -> None:
        return

    async def pull_zone_records(
        self, server: Any, zone_name: str, *, tsig: TsigKey | None = None
    ) -> list[RecordData]:
        """Return the records for ``zone_name`` from the Windows DC.

        Dispatches by credential state:

        * **Credentials set (Path B)** — reads records via WinRM +
          ``Get-DnsServerResourceRecord``. Works for AD-integrated zones
          without having to open AXFR on the server — the default
          ``Name Servers tab only`` zone-transfer policy rejects AXFR
          from the control plane, so Path A fails with REFUSED on a
          stock DC. The PowerShell path only needs the account to have
          read rights on the zone (DnsAdmins or a custom role).
        * **No credentials (Path A)** — falls back to standard RFC 2136
          AXFR. Requires the zone to allow transfers to the SpatiumDDI
          host. ``tsig`` signs the transfer when the group has a key
          (#734); Windows DNS authorises transfers by address rather than
          by key, so this normally arrives as ``None`` and the transfer
          goes unsigned, exactly as before.
        """
        if getattr(server, "credentials_encrypted", None):
            return await self._pull_zone_records_winrm(server, zone_name)

        from app.drivers.dns._axfr import axfr_zone_records  # noqa: PLC0415

        host = getattr(server, "host", None)
        if not host:
            raise RuntimeError("WindowsDNSDriver.pull_zone_records: server.host is required")
        port = getattr(server, "port", None) or 53
        return await axfr_zone_records(
            host=host,
            port=port,
            zone_name=zone_name,
            connect_timeout=5,
            log_driver="windows_dns",
            server_id=str(getattr(server, "id", "")),
            tsig=tsig,
        )

    async def _pull_zone_records_winrm(self, server: Any, zone_name: str) -> list[RecordData]:
        """Pull records via ``Get-DnsServerResourceRecord`` over WinRM."""
        creds = _load_credentials(server)
        script = _ps_list_records(zone_name)
        raw = await asyncio.to_thread(_run_ps, server, creds, script)
        records = _parse_records(raw)
        logger.info(
            "windows_dns.pull_zone_records_winrm",
            server=str(getattr(server, "id", "")),
            zone=zone_name,
            count=len(records),
        )
        return records

    # ── Validation / capabilities ────────────────────────────────────────

    def validate_config(self, bundle: ConfigBundle) -> tuple[bool, list[str]]:
        # We don't render config for Windows; the bundle is informational
        # only. Accept anything so upstream validators don't block.
        return (True, [])

    def capabilities(self) -> dict[str, Any]:
        return {
            "name": "windows_dns",
            "agentless": True,
            "manages_zones": False,
            "views": False,
            "rpz": False,
            "dnssec_inline_signing": False,
            # Path A; with credentials records are written over WinRM.
            "incremental_updates": "rfc2136",
            "tsig": "optional",
            "zone_types": ["primary (external)", "secondary (external)"],
            # #6159 — with credentials SpatiumDDI creates zones on the server,
            # and only these types (#6170). Empty-handed groups (Path A) only
            # record zones that already exist there.
            "creatable_zone_types": ["primary"],
            "record_types": list(_SUPPORTED_RECORD_TYPES),
            "notes": (
                "Agentless Windows DNS driver. Path A (no credentials): record "
                "CRUD via RFC 2136. Path B (credentials): records, zone create / "
                "delete and pulls via WinRM + PowerShell."
            ),
        }

    @property
    def dynamic_update_caps(self) -> DynamicUpdateCaps:
        # Windows DNS has no per-client ACL — only a zone-level enum
        # (None/Secure/NonsecureAndSecure), so this is the coarse-enum path
        # (issue #641). TSIG maps to "Secure" (AD GSS); an IP entry is
        # accepted but degraded to "NonsecureAndSecure" with a warning
        # (validate_update_acl surfaces it). Name-scope / per-type / deny are
        # rejected — Windows can't express them.
        return DynamicUpdateCaps(
            supports_ip_acl=False,
            supports_tsig_acl=True,
            supports_name_scoping=False,
            supports_per_type=False,
            coarse_enum_only=True,
        )

    async def read_dynamic_update_mode(self, server: Any, zone_name: str) -> Any:
        """The zone's ``DynamicUpdate`` value as the server has it (#7389):
        a name or a number, depending on the PowerShell build."""
        if not getattr(server, "credentials_encrypted", None):
            raise RuntimeError("windows_dns.read_dynamic_update_mode requires WinRM credentials")
        creds = _load_credentials(server)
        name = _ps_escape_single_quoted((zone_name or "").rstrip("."))
        script = (
            f"Get-DnsServerZone -Name '{name}' -ErrorAction Stop "
            "| Select-Object DynamicUpdate | ConvertTo-Json -Compress"
        )
        out = await asyncio.to_thread(_run_ps, server, creds, script)
        return json.loads(out)["DynamicUpdate"]

    async def apply_dynamic_update_mode(self, server: Any, zone_name: str, mode: str) -> None:
        """Set a zone's Windows ``-DynamicUpdate`` mode over WinRM (issue #641).

        Agentless: the control plane pushes the mapped enum
        (None/Secure/NonsecureAndSecure) via ``Set-DnsServerPrimaryZone``.
        Requires stored WinRM credentials on the server.
        """
        if mode not in _WINDOWS_DYNAMIC_UPDATE_MODES:
            raise ValueError(f"windows_dns: bad DynamicUpdate mode {mode!r}")
        if not getattr(server, "credentials_encrypted", None):
            raise RuntimeError("windows_dns.apply_dynamic_update_mode requires WinRM credentials")
        creds = _load_credentials(server)
        name = _ps_escape_single_quoted((zone_name or "").rstrip("."))
        script = (
            f"Set-DnsServerPrimaryZone -Name '{name}' -DynamicUpdate {mode} -ErrorAction Stop; "
            f"Write-Output 'zone ''{name}'' DynamicUpdate set to {mode}'"
        )
        await asyncio.to_thread(_run_ps, server, creds, script)
        logger.info(
            "windows_dns.apply_dynamic_update_mode",
            server=str(getattr(server, "id", "")),
            zone=zone_name,
            mode=mode,
        )

    # ── Path B — WinRM / PowerShell (credentials required) ──────────────

    async def pull_zones_from_server(self, server: Any) -> list[dict[str, Any]]:
        """List the zones hosted on the Windows DNS server over WinRM.

        Returns a list of neutral dicts::

            [
              {"name": "example.com", "zone_type": "Primary",
               "is_ad_integrated": True, "is_reverse_lookup": False,
               "dynamic_update": "Secure"},
              …
            ]

        Caller reconciles these against ``DNSZone`` rows in the DB —
        today that reconciliation is manual (import / pick), the Celery
        auto-sync for zones is future work.

        Requires ``server.credentials_encrypted`` to be set. Raises
        ``ValueError`` with a helpful message otherwise.
        """
        creds = _load_credentials(server)
        raw = await asyncio.to_thread(_run_ps, server, creds, _PS_LIST_ZONES)
        return _parse_zones(raw)

    # ── Logs — Windows Event Log reads ────────────────────────────────

    def available_log_names(self) -> list[tuple[str, str]]:
        """Event logs this driver surfaces in the Logs UI.

        ``DNS Server`` is the classic log — always present on a Windows
        DNS role and captures zone loads, transfer successes/failures,
        SOA updates. ``Microsoft-Windows-DNSServer/Audit`` is the
        modern audit log (config changes like Add-DnsServerZone). The
        Analytical log is deliberately omitted — it's per-query and
        noisy, and the operator usually wants Windows DNS Manager for
        that view rather than a slow WinRM pull.
        """
        return [
            ("DNS Server", "DNS Server — Classic Log"),
            ("Microsoft-Windows-DNSServer/Audit", "DNS Server — Audit"),
        ]

    async def get_events(
        self,
        server: Any,
        *,
        log_name: str,
        max_events: int = 100,
        level: int | None = None,
        since: Any = None,
        event_id: int | None = None,
    ) -> list[dict[str, Any]]:
        """Query a Windows Event Log over WinRM. Requires credentials."""
        from app.drivers.windows_events import fetch_events  # noqa: PLC0415

        creds = _load_credentials(server)
        return await fetch_events(
            server,
            creds,
            run_ps=_run_ps,
            log_name=log_name,
            max_events=max_events,
            level=level,
            since=since,
            event_id=event_id,
        )


# ── WinRM helpers (Path B) ────────────────────────────────────────────


_PS_LIST_ZONES = (
    "Get-DnsServerZone "
    "| Where-Object { -not $_.IsAutoCreated } "
    "| Select-Object ZoneName, ZoneType, IsDsIntegrated, IsReverseLookupZone, "
    "DynamicUpdate, IsSigned, @{n='MasterServers';e={@($_.MasterServers | ForEach-Object { \"$_\" }) -join ' '}} "
    "| ConvertTo-Json -Compress"
)


def _ps_escape_single_quoted(value: str) -> str:
    """Escape ``value`` for use inside a PowerShell single-quoted literal.

    Single-quoted strings have one escape rule — double the quote — but
    PowerShell recognises several quote characters; see
    :func:`app.drivers._winrm.ps_single_quote_escape`. Operator values are
    only ever placed in single-quoted literals, never in double-quoted
    (expandable) strings.
    """
    return ps_single_quote_escape(value)


def _ps_list_records(zone_name: str, names: Sequence[str] | None = None) -> str:
    """PowerShell script to list records in ``zone_name`` as compact JSON.

    ``names`` limits it to those owner names (the read before a write).

    Skips SOA (Windows owns it) and apex NS (zone-level control surface).
    Every record emits ``{HostName, Type, TTL, Value, Priority?, Weight?,
    Port?}`` so the Python-side parser can round-trip into ``RecordData``
    without caring about the source format. A type Windows exposes only as raw
    data carries ``Code`` / ``Hex`` instead of ``Value``.

    TXT is read with ``Resolve-DnsName`` against the server itself, which
    returns every string (``Strings``): the cmdlet shows only the first
    (#6166). If the answer does not match the zone, the first strings are
    emitted with ``Partial``, and nothing at that name is overwritten.
    """
    zone = _ps_escape_single_quoted(zone_name.rstrip("."))
    # Inline a small walker. Use ForEach-Object so each RecordData variant
    # is unpacked into a flat object — ConvertTo-Json otherwise descends
    # into nested RecordData and blows up the output with noise.
    if names is None:
        # In a ``try`` because ``-ErrorAction Stop`` alone does not end the
        # script for this cmdlet: a refused read came back as an empty zone.
        fetch = f"""try{{$records = Get-DnsServerResourceRecord -ZoneName '{zone}' -ErrorAction Stop}}
catch{{if($_.FullyQualifiedErrorId -notmatch 'WIN32 9601'){{throw}};$records=@()}}"""
    else:
        wanted = ",".join(ps_single_quote(n) for n in names)
        # 9714 / 9601: the name, or the zone, is not there. Anything else
        # (access denied) must not read as "nothing to lose".
        fetch = f"""$records = @(foreach($n in {wanted}){{
try{{Get-DnsServerResourceRecord -ZoneName '{zone}' -Name $n -Node -ErrorAction Stop}}
catch{{if($_.FullyQualifiedErrorId -notmatch 'WIN32 (9714|9601)'){{throw}}}}}})"""
    return f"""
{fetch}
$out = @()
foreach ($r in $records) {{
    $t = $r.RecordType
    if ($t -eq 'SOA') {{ continue }}
    if ($t -eq 'NS' -and $r.HostName -eq '@') {{ continue }}
    if ($t -eq 'TXT') {{ continue }}
    $ttl = [int]$r.TimeToLive.TotalSeconds
    $data = $r.RecordData
    $o = [ordered]@{{
        HostName = $r.HostName
        Type     = "$t"
        TTL      = $ttl
        Dynamic  = [bool]($null -ne $r.Timestamp)
    }}
    switch ("$t") {{
        'A'     {{ $o.Value = $data.IPv4Address.IPAddressToString }}
        'AAAA'  {{ $o.Value = $data.IPv6Address.IPAddressToString }}
        'CNAME' {{ $o.Value = "$($data.HostNameAlias)" }}
        'NS'    {{ $o.Value = "$($data.NameServer)" }}
        'PTR'   {{ $o.Value = "$($data.PtrDomainName)" }}
        'MX'    {{
            $o.Value = "$($data.MailExchange)"
            $o.Priority = [int]$data.Preference
        }}
        'SRV'   {{
            $o.Value = "$($data.DomainName)"
            $o.Priority = [int]$data.Priority
            $o.Weight = [int]$data.Weight
            $o.Port = [int]$data.Port
        }}
        'TLSA'  {{
            $o.Value = "$($data.CertificateUsage) $($data.Selector) $($data.MatchingType) $($data.CertificateAssociationData)"
        }}
        default {{
            if ($data.PSObject.Properties['Data']) {{ $o.Code = [int]$r.Type; $o.Hex = $data.Data }}
            else {{ $o.Value = "$($data)" }}
        }}
    }}
    $out += (New-Object PSObject -Property $o)
}}
foreach ($g in ($records | Where-Object {{ $_.RecordType -eq 'TXT' }} | Group-Object HostName)) {{
    $h = $g.Name
    $q = if ($h -eq '@') {{ '{zone}' }} else {{ "$h." + '{zone}' }}
    try {{ $a = @(Resolve-DnsName -Name $q -Type TXT -Server $env:COMPUTERNAME -DnsOnly -NoHostsFile -ErrorAction Stop |
        Where-Object {{ $_.Section -eq 'Answer' -and $_.Type -eq 'TXT' }}) }} catch {{ $a = @() }}
    $f = $g.Group[0]
    $m = @{{ HostName = $f.HostName; Type = 'TXT'; TTL = [int]$f.TimeToLive.TotalSeconds; Dynamic = [bool]($null -ne $f.Timestamp) }}
    if ($a.Count -eq $g.Count) {{
        foreach ($x in $a) {{ $out += New-Object PSObject -Property ($m + @{{ Strings = @($x.Strings) }}) }}
    }} else {{
        foreach ($x in $g.Group) {{ $out += New-Object PSObject -Property ($m + @{{ Value = $x.RecordData.DescriptiveText; Partial = $true }}) }}
    }}
}}
$out | ConvertTo-Json -Compress -Depth 4
""".strip()


# Record types Path B can map into ``RecordData``. Anything outside this
# set is skipped rather than guessed at, so the pull importer doesn't
# generate garbage rows for exotic types (WINS, WINS-R, AFSDB, …).
_PULL_RECORD_TYPES: frozenset[str] = frozenset(
    {"A", "AAAA", "CNAME", "NS", "PTR", "MX", "SRV", "TXT", "CAA", "SSHFP", "NAPTR", "TLSA"}
)

# ``RecordData`` shows TLSA's three numbers as names.
_TLSA_NAMES = {
    "CAConstraint": "0",
    "ServiceCertificateConstraint": "1",
    "TrustAnchorAssertion": "2",
    "DomainIssuedCertificate": "3",
    "FullCertificate": "0",
    "SubjectPublicKeyInfo": "1",
    "ExactMatch": "0",
    "Sha256Hash": "1",
    "Sha512Hash": "2",
}


def _item_type_and_value(item: dict[str, Any]) -> tuple[str, str | None]:
    """``(type, presentation value)`` of one listed record; value None when
    the item carries nothing readable."""
    code = item.get("Code")
    if code is not None:
        rtype = dns.rdatatype.to_text(dns.rdatatype.RdataType(int(code)))
        data = bytes.fromhex(str(item.get("Hex") or ""))
        try:
            if rtype == "NAPTR":
                return rtype, naptr_from_windows(data)
            rdata = dns.rdata.from_wire(
                dns.rdataclass.IN, dns.rdatatype.RdataType(int(code)), data, 0, len(data)
            )
            return rtype, rdata.to_text()
        except (ValueError, dns.exception.DNSException) as exc:
            logger.warning("windows_dns_rdata_unreadable", type=rtype, error=str(exc))
            return rtype, None
    rtype = str(item.get("Type") or "").upper()
    strings = item.get("Strings")
    if strings is not None:
        return rtype, txt_from_windows([strings] if isinstance(strings, str) else list(strings))
    value = item.get("Value")
    if value is None:
        return rtype, None
    if rtype == "TLSA":
        return rtype, " ".join(_TLSA_NAMES.get(part, part) for part in str(value).split())
    return rtype, str(value)


def _listed_items(raw: str) -> list[dict[str, Any]]:
    """``_ps_list_records`` output as a list of dicts (none for no output or
    output that is not JSON)."""
    text = (raw or "").strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        logger.warning("windows_dns_record_parse_failed", raw=text[:400], error=str(exc))
        return []
    return parsed if isinstance(parsed, list) else [parsed]


def _partial_txt_names(raw: str) -> set[str]:
    """Owner names (lower-cased) whose TXT was not read in full."""
    return {str(i.get("HostName") or "@").lower() for i in _listed_items(raw) if i.get("Partial")}


class PulledRecords(list[RecordData]):
    """The records read from a zone, and what the read had to leave out.

    ``unread`` is ``(owner name, type)`` for each record the server holds
    that is not among them (LOC, HTTPS, SVCB, WINS, …). Anything that
    destroys or replaces the server's zone must look at it (#6171, #6160).
    """

    def __init__(self) -> None:
        super().__init__()
        self.unread: list[tuple[str, str]] = []


# Signing artefacts: the signer makes them again, so none is a lost record.
_SIGNING_TYPES = frozenset({"SOA", "RRSIG", "DNSKEY", "NSEC", "NSEC3", "NSEC3PARAM"})


def _parse_records(raw: str) -> PulledRecords:
    """Parse ``_ps_list_records`` JSON output into neutral ``RecordData``.

    Normalises the same three Windows JSON shapes as ``_parse_zones`` —
    empty string for zero records, single object for one, array for 2+.
    """
    out = PulledRecords()
    for item in _listed_items(raw):
        rtype, value = _item_type_and_value(item)
        if rtype not in _PULL_RECORD_TYPES or value is None:
            if rtype not in _SIGNING_TYPES:
                out.unread.append((str(item.get("HostName") or "@"), rtype or "unknown"))
            continue
        name = str(item.get("HostName") or "@")
        if not name:
            name = "@"
        ttl_raw = item.get("TTL")
        try:
            ttl = int(ttl_raw) if ttl_raw is not None else None
        except (TypeError, ValueError):
            ttl = None
        priority = item.get("Priority")
        weight = item.get("Weight")
        port = item.get("Port")
        dyn = item.get("Dynamic")
        out.append(
            RecordData(
                name=name,
                record_type=rtype,
                value=value,
                ttl=ttl,
                priority=int(priority) if priority is not None else None,
                weight=int(weight) if weight is not None else None,
                port=int(port) if port is not None else None,
                dynamic=dyn if isinstance(dyn, bool) else None,
            )
        )
    return out


def _load_credentials(server: Any) -> dict[str, Any]:
    """Decrypt and return the WinRM cred dict from ``server.credentials_encrypted``.

    Raises ``ValueError`` if the server has no credentials set — the caller
    surfaces that to the UI so the operator can distinguish "Path A only"
    from "WinRM misconfigured".
    """
    blob = getattr(server, "credentials_encrypted", None)
    if not blob:
        raise ValueError(
            f"DNS server {getattr(server, 'name', '<unknown>')!r} has no Windows "
            "credentials set; configure username/password on the server to enable "
            "WinRM-based zone management."
        )
    return decrypt_dict(blob)


def _run_ps(server: Any, creds: dict[str, Any], script: str) -> str:
    """Run a PowerShell script on the Windows DNS server over WinRM.

    Thin wrapper over the shared :func:`app.drivers._winrm.run_ps`
    chokepoint (transport/TLS/timeout/size-budget). Blocking — call via
    ``asyncio.to_thread``.

    A script too long for a command line goes over stdin: one RRset, or the
    read of one long-named zone, cannot be split, and putting the old records
    back doubles the size of a write.
    """
    return _winrm_run_ps(
        getattr(server, "host", ""), creds, script, op_label="dns", stdin_if_too_long=True
    )


def _parse_zones(raw: str) -> list[dict[str, Any]]:
    """Parse ``ConvertTo-Json -Compress`` output from ``_PS_LIST_ZONES``.

    Windows emits an empty string for zero zones, a single object for one
    zone, and an array for 2+. Normalise all three to a list and shape
    into neutral dicts so callers don't depend on PowerShell key casing.
    """
    text = (raw or "").strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        logger.warning("windows_dns_zone_parse_failed", raw=text[:400], error=str(exc))
        return []
    items: list[dict[str, Any]] = parsed if isinstance(parsed, list) else [parsed]
    out: list[dict[str, Any]] = []
    for item in items:
        name = item.get("ZoneName")
        if not name:
            continue
        out.append(
            {
                "name": str(name).rstrip("."),
                "zone_type": item.get("ZoneType"),
                "is_ad_integrated": bool(item.get("IsDsIntegrated")),
                "is_reverse_lookup": bool(item.get("IsReverseLookupZone")),
                "dynamic_update": item.get("DynamicUpdate"),
                "is_signed": bool(item.get("IsSigned")),
                # Space-joined: PowerShell 5 serialises an array property as
                # ``{value, Count}``.
                "masters": str(item.get("MasterServers") or "").split(),
                # #6164 — a secondary, stub or forwarder zone is not this
                # server's to own: Sync must not adopt it as a primary.
                "manageable": str(item.get("ZoneType") or "Primary") == "Primary",
            }
        )
    return out


# Output lines ``_ps_apply_zone`` writes when the server was already in
# the requested state (#1537). ``apply_zone_change`` keys "no change" off
# these, so the script and the parser must agree — pinned by a test.
_ZONE_NOOP_MARKERS = (
    "already exists on server",
    "was not present on server",
    "was left on server",
)


class ZoneLeft(str):
    """``apply_zone_change`` found the zone and left it on the server (#6164,
    #7388). Says why, for the answer and the audit row of the delete. Nothing
    changed there, so a caller counts it as ``False``."""


def zone_type_refusal(zone_type: str | None) -> str | None:
    """Why this driver cannot create a zone of ``zone_type`` (#6170).

    It only creates primary zones. Anything else used to be created as an
    empty primary, which answers "no such name" for the names it was meant to
    forward or transfer.
    """
    if zone_type in (None, "", "primary"):
        return None
    return (
        f"a {zone_type} zone cannot be created on a Windows DNS server through "
        "SpatiumDDI, which only creates primary zones there. Create it in DNS "
        "Manager on the server, or use a BIND9 group."
    )


def _ps_apply_zone(zone: Any, op: str) -> str:
    """PowerShell script for ``apply_zone_change(op=create|delete)``.

    Create makes a primary zone, the only type this driver creates
    (``zone_type_refusal``): AD-integrated on a domain controller, file-backed
    on a server that is not one.

    Delete uses ``Remove-DnsServerZone -Force`` so we don't stall on the
    interactive confirmation prompt. It leaves a zone that is not primary on
    the server (#6164), and, when SpatiumDDI's own zone is a forward, stub or
    secondary one, a primary zone that holds records (#7388): that zone is not
    the one the row stands for. An empty one, made before #6170, still goes.
    """
    name = _ps_escape_single_quoted((getattr(zone, "name", "") or "").rstrip("."))
    if not name:
        raise ValueError("windows_dns._ps_apply_zone: zone name is required")

    # #1537 — probe for the zone with ``-ErrorAction Stop`` and treat ONLY
    # DNS_ERROR_ZONE_DOES_NOT_EXIST (Win32 9601) as "absent". The old
    # ``SilentlyContinue`` probe also swallowed access-denied (Win32 5), a
    # dead DNS service and a bad WinRM session, so a delete "succeeded" on a
    # server the account could not even read. Anything else rethrows and
    # fails the script, which ``_run_ps`` surfaces.
    probe = f"""$zone = $null
try {{
    $zone = Get-DnsServerZone -Name '{name}' -ErrorAction Stop
}} catch {{
    if ($_.FullyQualifiedErrorId -notmatch 'WIN32 9601') {{
        throw
    }}
}}"""
    if op == "create":
        refusal = zone_type_refusal(getattr(zone, "zone_type", None))
        if refusal:
            raise ValueError(refusal)
        bare = (getattr(zone, "name", "") or "").rstrip(".")
        zone_file = _ps_escape_single_quoted(bare.replace("/", "_") + ".dns")
        # Existing zone → no-op with a reassuring log line rather than a
        # hard error. The common case is: operator seeded the zone in
        # DNS Manager, imported it via sync, then edited it in SpatiumDDI
        # — we don't want to "re-create" it. A concurrent create that
        # loses the race reports DNS_ERROR_ZONE_ALREADY_EXISTS (Win32
        # 9609), which is the same converged state.
        return f"""
{probe}
if ($zone) {{
    Write-Output 'zone ''{name}'' already exists on server'
}} else {{
    try {{
        try {{
            Add-DnsServerPrimaryZone -Name '{name}' -ReplicationScope Domain -DynamicUpdate Secure -ErrorAction Stop
        }} catch {{
            # 9901: no Active Directory partition, so not a domain controller.
            if ($_.FullyQualifiedErrorId -notmatch 'WIN32 9901') {{ throw }}
            Add-DnsServerPrimaryZone -Name '{name}' -ZoneFile '{zone_file}' -ErrorAction Stop
        }}
        Write-Output 'zone ''{name}'' created'
    }} catch {{
        if ($_.FullyQualifiedErrorId -match 'WIN32 9609') {{
            Write-Output 'zone ''{name}'' already exists on server'
        }} else {{
            throw
        }}
    }}
}}
""".strip()
    if op == "delete":
        # ``-Force`` skips the prompt. A zone that is gone (probe, or
        # Win32 9601 from the remove itself when it vanishes between the
        # two) is a clean success — idempotent delete matches the
        # DHCP-side semantics.
        kind = getattr(zone, "zone_type", None) or "primary"
        own = ""
        if kind != "primary":
            kind = _ps_escape_single_quoted(kind)
            # In a ``try``: ``-ErrorAction Stop`` alone does not end the script
            # for this cmdlet, and a refused read must not pass for no records.
            own = f"""
$own = @()
if ($zone -and $zone.ZoneType -eq 'Primary') {{
    try {{
        $own = @(Get-DnsServerResourceRecord -ZoneName '{name}' -ErrorAction Stop |
            Where-Object {{ -not ($_.HostName -eq '@' -and @('SOA', 'NS') -contains $_.RecordType) }})
    }} catch {{
        if ($_.FullyQualifiedErrorId -notmatch 'WIN32 9601') {{ throw }}
    }}
}}"""
        keep = (
            f"""
}} elseif ($own.Count -gt 0) {{
    Write-Output ('zone ''{name}'' was left on server: it is a primary zone there with ' + $own.Count + ' record(s) of its own, and SpatiumDDI''s zone is a {kind} zone')"""
            if own
            else ""
        )
        return f"""
{probe}{own}
if ($zone -and $zone.ZoneType -ne 'Primary') {{
    # #6164 — SpatiumDDI only creates primary zones, so this one is not its own.
    Write-Output 'zone ''{name}'' was left on server: it is not a primary zone there'{keep}
}} elseif ($zone) {{
    try {{
        Remove-DnsServerZone -Name '{name}' -Force -ErrorAction Stop
        Write-Output 'zone ''{name}'' deleted'
    }} catch {{
        if ($_.FullyQualifiedErrorId -match 'WIN32 9601') {{
            Write-Output 'zone ''{name}'' was not present on server'
        }} else {{
            throw
        }}
    }}
}} else {{
    Write-Output 'zone ''{name}'' was not present on server'
}}
""".strip()

    raise ValueError(f"windows_dns._ps_apply_zone: bad op {op!r}")


def _ps_add_record(zone: str, name: str, record: RecordData, ttl: int) -> str:
    """The ``Add-DnsServerResourceRecord*`` call for ONE value.

    ``zone`` and ``name`` arrive already escaped; the value + structured
    fields are escaped here. Split out of ``_ps_apply_record`` so a
    whole-RRset write can emit one of these per member without a second
    copy of the per-type dispatch drifting from this one (#783).
    """
    rtype = record.record_type.upper()
    value = _ps_escape_single_quoted(record.value)
    priority = int(record.priority or 0)
    weight = int(record.weight or 0)
    port = int(record.port or 0)

    # ``-AllowUpdateAny`` isn't a real switch — we use ``-ErrorAction Stop``
    # so any duplicate surfaces a clean failure rather than silently lying.
    if rtype == "A":
        create = (
            f"Add-DnsServerResourceRecordA -ZoneName '{zone}' -Name '{name}' "
            f"-IPv4Address '{value}' -TimeToLive ([TimeSpan]::FromSeconds({ttl})) "
            "-ErrorAction Stop"
        )
    elif rtype == "AAAA":
        create = (
            f"Add-DnsServerResourceRecordAAAA -ZoneName '{zone}' -Name '{name}' "
            f"-IPv6Address '{value}' -TimeToLive ([TimeSpan]::FromSeconds({ttl})) "
            "-ErrorAction Stop"
        )
    elif rtype == "CNAME":
        create = (
            f"Add-DnsServerResourceRecordCName -ZoneName '{zone}' -Name '{name}' "
            f"-HostNameAlias '{value}' -TimeToLive ([TimeSpan]::FromSeconds({ttl})) "
            "-ErrorAction Stop"
        )
    elif rtype == "PTR":
        create = (
            f"Add-DnsServerResourceRecordPtr -ZoneName '{zone}' -Name '{name}' "
            f"-PtrDomainName '{value}' -TimeToLive ([TimeSpan]::FromSeconds({ttl})) "
            "-ErrorAction Stop"
        )
    elif rtype == "MX":
        create = (
            f"Add-DnsServerResourceRecordMX -ZoneName '{zone}' -Name '{name}' "
            f"-MailExchange '{value}' -Preference {priority} "
            f"-TimeToLive ([TimeSpan]::FromSeconds({ttl})) -ErrorAction Stop"
        )
    elif rtype == "SRV":
        create = (
            f"Add-DnsServerResourceRecord -ZoneName '{zone}' -Name '{name}' -Srv "
            f"-DomainName '{value}' -Priority {priority} -Weight {weight} -Port {port} "
            f"-TimeToLive ([TimeSpan]::FromSeconds({ttl})) -ErrorAction Stop"
        )
    elif rtype == "NS":
        create = (
            f"Add-DnsServerResourceRecord -ZoneName '{zone}' -Name '{name}' -NS "
            f"-NameServer '{value}' -TimeToLive ([TimeSpan]::FromSeconds({ttl})) "
            "-ErrorAction Stop"
        )
    else:
        # TXT, NAPTR, CAA, SSHFP and TLSA are written by ``_windows_rrset``;
        # anything that lands here is a bug in dispatch.
        raise ValueError(f"windows_dns._ps_apply_record: unsupported type {rtype!r}")
    return create


# Types whose rdata ``Get-DnsServerResourceRecord`` exposes as ONE comparable
# value, so a per-value delete can target just the matching record (#1980).
# Anything else (CNAME is single-valued; SRV has no single property) keeps the
# delete-the-whole-RRset behaviour. TXT per-value deletes are resolved against
# a read of the server (``_desired_after``).
_PS_VALUE_PROP = {
    "A": "IPv4Address",
    "AAAA": "IPv6Address",
    "NS": "NameServer",
    "PTR": "PtrDomainName",
    "MX": "MailExchange",
}
_PS_HOSTNAME_TYPES = frozenset({"NS", "PTR", "MX"})


def _delete_match_value(change: RecordChange, rtype: str) -> str | None:
    """The value a per-value delete must match, or ``None`` to delete all.

    Only a delete with no resolved RRset (``rrset_action`` callers: DNS pool
    member removal, #1980) is value-targeted. A resolved RRset already says
    exactly what survives, so those keep the whole-RRset write.
    """
    if change.op != "delete" or change.rrset is not None:
        return None
    if rtype not in _PS_VALUE_PROP:
        return None
    raw = (change.record.value or "").strip()
    if not raw:
        return None
    if rtype in ("A", "AAAA"):
        try:
            return str(ipaddress.ip_address(raw))
        except ValueError:
            return None
    if rtype in _PS_HOSTNAME_TYPES:
        return raw.rstrip(".")
    return raw


def _ps_value_predicate(rtype: str, rd: str, value: str) -> str:
    """PowerShell boolean: does record data ``rd`` hold ``value`` (#1980)?

    ``rd`` is an expression for a record's ``RecordData``; ``value`` one for
    the string ``_delete_match_value`` produced. Shared by the singular and
    batched scripts so the two cannot match differently.

    * A / AAAA compare as ``[ipaddress]`` (``IPAddress.Equals`` is a byte
      compare), not as text: ``RecordData.IPv4Address`` / ``IPv6Address`` are
      ``IPAddress`` objects, and .NET's IPv6 text form need not agree with
      Python's canonical one.
    * NS / PTR / MX: Windows returns the FQDN with its trailing dot; the
      value has it stripped. PowerShell ``-eq`` on strings is
      case-insensitive, which is right for a DNS name.
    """
    prop = _PS_VALUE_PROP[rtype]
    if rtype in ("A", "AAAA"):
        return f'([ipaddress]"$({rd}.{prop})").Equals([ipaddress]{value})'
    return f"(\"$({rd}.{prop})\".TrimEnd('.') -eq {value})"


def _ps_apply_record(change: RecordChange) -> str:
    """PowerShell script for ``apply_record_change`` create/update/delete.

    Zone + record names, rdata, and TTL all flow through
    ``_ps_escape_single_quoted`` so any PS metacharacter is neutered.

    #783 — when the change carries a resolved RRset, this renders ONE
    whole-RRset write: remove every RR at the ``(name, type)``, then add
    back each desired member. That is what the cmdlets can actually
    express. The previous shape asked them for something narrower than
    they do — ``Get-DnsServerResourceRecord … | Remove-…`` takes out the
    whole RRset no matter which value the op named, and only the op's own
    value was added back — so a second A record, a backup MX or an SPF
    beside a verification TXT was silently retired by any write to the
    name. Every op becomes idempotent as a side effect: replaying one
    converges the server to the database.

    Without an RRset (a caller that opted out via ``rrset_action``) the
    previous per-value behaviour is kept: update maps to delete+create on
    the target ``{name, type}``, since Windows' PS cmdlets don't offer an
    atomic ``Set-…`` for all types, and that matches
    ``_apply_record_change_rfc2136``.
    """
    zone = _ps_escape_single_quoted((change.zone_name or "").rstrip("."))
    rtype = change.record.record_type.upper()
    rel_name = change.record.name if change.record.name not in ("", "@") else "@"
    name = _ps_escape_single_quoted(rel_name)
    members = _rrset_members_or_self(change)
    ttl = first_ttl(change.rrset.ttl if change.rrset else None, change.record.ttl, default=3600)
    create = (
        "\n".join(_ps_add_record(zone, name, m, ttl) for m in members)
        if members
        else _ps_add_record(zone, name, change.record, ttl)
    )

    # Delete is idempotent: no-op if the zone or the record is already
    # absent. Without these guards, Get-DnsServerResourceRecord's
    # zone-not-found error leaks out through the WinRM exit code and
    # surfaces as a "failed" record op — confusing for the operator,
    # since the desired end state (record gone) is already met.
    #
    # Reverse-zone drift is the common trigger: IPAM creates the PTR
    # zone in SpatiumDDI but the operator never ran Sync with Servers,
    # so deleting an IP tries to delete a PTR from a zone Windows
    # doesn't know about.
    # #1980 — a per-value delete (no resolved RRset) removes only the record
    # whose rdata matches the op's value; ``Get-… | Remove-…`` over the whole
    # (name, type) took every healthy sibling with it.
    value_filter = ""
    match_value = _delete_match_value(change, rtype)
    if match_value is not None:
        mv = ps_single_quote(match_value)
        pred = _ps_value_predicate(rtype, "$_.RecordData", mv)
        value_filter = f" | Where-Object {{ {pred} }}"
    # #6211 — without -Node the read also returns records below the name, and
    # removing those deletes other names, so anything else that came back stops
    # the write. These comments stay out of the script: it counts against the
    # WinRM command-line budget.
    delete = f"""
if (-not (Get-DnsServerZone -Name '{zone}' -ErrorAction SilentlyContinue)) {{
    Write-Output 'zone ''{zone}'' not present on server; delete is a no-op'
}} else {{
    $rrs = @(Get-DnsServerResourceRecord -ZoneName '{zone}' -Name '{name}' -RRType {rtype} -Node -ErrorAction SilentlyContinue)
    if ($rrs | ?{{ $_.HostName -ne '{name}' }}) {{
        throw 'Reading ''{name}'' in ''{zone}'' returned records at other names; nothing was removed.'
    }}
    $rrs = @($rrs{value_filter})
    if ($rrs) {{
        $rrs | Remove-DnsServerResourceRecord -ZoneName '{zone}' -Force -ErrorAction Stop
        Write-Output 'record ''{name}'' {rtype} deleted from ''{zone}'''
    }} else {{
        Write-Output 'record ''{name}'' {rtype} not present in ''{zone}''; delete is a no-op'
    }}
}}
""".strip()

    # For create/update, fail loudly with a clear message when the zone
    # doesn't exist on the server — the caller already has write-through
    # at zone create time, so this only fires on pre-existing drift; the
    # fix is one click on Sync with Servers.
    create_with_zone_guard = f"""
if (-not (Get-DnsServerZone -Name '{zone}' -ErrorAction SilentlyContinue)) {{
    throw 'Zone ''{zone}'' not found on Windows server. Click ''Sync with Servers'' on the server group to push SpatiumDDI zones first.'
}}
{create}
""".strip()

    if change.op not in ("create", "update", "delete"):
        raise ValueError(f"windows_dns._ps_apply_record: bad op {change.op!r}")

    # #6163 — the removed records are kept and put back if an add is refused,
    # so a failed write never leaves the name with less than it had.
    current = (
        f"Get-DnsServerResourceRecord -ZoneName '{zone}' -Name '{name}' -RRType {rtype} "
        "-Node -ErrorAction SilentlyContinue"
    )
    remove = f"Remove-DnsServerResourceRecord -ZoneName '{zone}' -Force -ErrorAction Stop"
    replace = f"""
if (-not (Get-DnsServerZone -Name '{zone}' -ErrorAction SilentlyContinue)) {{
    throw 'Zone ''{zone}'' not found on Windows server. Click ''Sync with Servers'' on the server group to push SpatiumDDI zones first.'
}}
$old = @({current})
if ($old | ?{{ $_.HostName -ne '{name}' }}) {{
    throw 'Reading ''{name}'' in ''{zone}'' returned records at other names; nothing was removed.'
}}
if ($old) {{ $old | {remove} }}
try {{
{create}
}} catch {{
    $f = $_
    try {{
        $new = @({current})
        if ($new) {{ $new | {remove} }}
        foreach ($o in $old) {{ Add-DnsServerResourceRecord -ZoneName '{zone}' -InputObject $o -ErrorAction Stop }}
    }} catch {{
        throw "$($f.Exception.Message) (restoring the previous records also failed: $($_.Exception.Message))"
    }}
    throw $f
}}
""".strip()

    if members is not None:
        # #783 — whole-RRset write. The op verb stops mattering: what the
        # server should end up with is the resolved set, and every verb
        # reaches it the same way. An empty set is a plain delete, which is
        # what a delete op that removed the last value resolves to.
        return replace if members else delete

    # No resolved set — previous per-value behaviour.
    if change.op == "create":
        return create_with_zone_guard
    if change.op == "delete":
        return delete
    # Replace: the existing RR(s) at (name, type), then the new rdata, as the
    # RFC 2136 path's update.delete(...) + update.add(...) does.
    return replace


def _ps_apply_record_batch(changes: Sequence[RecordChange]) -> str:
    """Render one PowerShell script that applies every change in ``changes``.

    The earlier version of this function embedded a full per-op PS
    snippet inside the JSON payload. That bloated each op to ~700 chars
    and, once JSON-escaped + base64'd + UTF-16-LE-encoded + base64'd
    again for ``powershell.exe -EncodedCommand``, a 30-op batch blew
    through the Windows command-line length cap ("The filename or
    extension is too long" / ``wsmanfault_code: 2147942606``).

    This version keeps the payload to data only (~120 chars per op):
    short-key JSON with ``{i, op, z, n, t, v, ttl, pr, w, p}``. The
    wrapper holds **one** copy of the per-type cmdlet dispatch and calls
    it in a loop. That brings a 30-op batch to ~4KB raw / ~12KB encoded
    — well under any Windows cmdline limit — and makes 100+ op batches
    feasible on a stock host.

    ``$ErrorActionPreference = 'Continue'`` at the top ensures a per-op
    throw from one cmdlet doesn't abort the enclosing script: the
    try/catch records the error into the result array and the loop
    moves on. Chunk-wide script errors (syntax, base64 decode) still
    raise from ``_run_ps`` and propagate.
    """
    ops: list[dict[str, Any]] = []
    for i, change in enumerate(changes):
        rtype = change.record.record_type.upper()
        name = change.record.name if change.record.name not in ("", "@") else "@"

        def _member(rec: RecordData) -> dict[str, Any]:
            return {
                "v": rec.value or "",
                "pr": int(rec.priority or 0),
                "w": int(rec.weight or 0),
                "p": int(rec.port or 0),
            }

        # #783 — the wrapper is now one uniform "maybe clear the RRset, then
        # add these values" body, and the two flags below say what each op
        # means in those terms. That keeps a single copy of the per-type
        # cmdlet dispatch while still expressing both semantics:
        #
        # * With a resolved RRset, ``m`` is the COMPLETE desired set, so the
        #   clear-then-add IS the whole-RRset write. An empty ``m`` means the
        #   RRset should not exist — which is what a delete of the last value
        #   resolves to.
        # * Without one (a caller that opted out via ``rrset_action``), the
        #   previous per-value semantics are preserved exactly: create ADDS to
        #   whatever is there (``rm=0``), update replaces, delete clears and
        #   adds nothing. Getting this wrong turns a legacy delete into a
        #   remove-then-re-add, i.e. a silent no-op.
        members = _rrset_members_or_self(change)
        dv: str | None = None
        if members is not None:
            to_add, remove_first = members, True
        elif change.op == "delete":
            to_add, remove_first = [], True
            dv = _delete_match_value(change, rtype)
        else:
            to_add, remove_first = [change.record], change.op == "update"
        ops.append(
            {
                "i": i,
                "op": change.op,
                "z": (change.zone_name or "").rstrip("."),
                "n": name,
                "t": rtype,
                "m": [_member(r) for r in to_add],
                "rm": 1 if remove_first else 0,
                "ttl": first_ttl(
                    change.rrset.ttl if change.rrset else None, change.record.ttl, default=3600
                ),
            }
        )
        if dv is not None:
            # #1980 — per-value delete: only the record with this rdata goes.
            ops[-1]["dv"] = dv
    blob = json.dumps(ops, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.b64encode(blob).decode("ascii")

    # Script aggressively minified: ``pywinrm.run_ps`` sends it base64 of
    # UTF-16-LE on one CMD.EXE command line, so a small batch that stays short
    # goes that way and only a larger one over stdin (``_run_ps``).
    # #1980 — only ships when some op is a per-value delete, so every other
    # batch stays as short as it was. The
    # record data is captured as ``$rd`` before the ``switch``, because a
    # switch rebinds ``$_`` to its own subject inside each branch. ``dv`` is
    # only ever set for a type with a branch here; ``default`` keeps the
    # record (never delete-all on a value the script can't compare).
    value_filter = ""
    if any("dv" in o for o in ops):
        branches = "".join(
            f"'{t}'{{{_ps_value_predicate(t, '$rd', '$d')}}}" for t in _PS_VALUE_PROP
        )
        value_filter = (
            "$d=$_.dv;if($null -ne $d -and $x){"
            f"$x=@($x|?{{$rd=$_.RecordData;switch($t){{{branches}default{{$false}}}}}})}};"
        )
    return (
        # #426: was "$E='Continue'" — a no-op (PS vars are case-insensitive,
        # so it aliased the loop's $e and was immediately overwritten). The
        # intent is the error-action preference; per-op isolation is anyway
        # guaranteed by -EA Stop + the per-op try/catch below.
        "$ErrorActionPreference='Continue'\n"
        "$p=[Text.Encoding]::UTF8.GetString("
        f"[Convert]::FromBase64String('{payload_b64}'))\n"
        "$r=@()\n"
        "($p|ConvertFrom-Json)|%{\n"
        ' $e=[ordered]@{change_index=[int]$_.i;name="$($_.n)";'
        'type="$($_.t)";op="$($_.op)";ok=$false;error=$null}\n'
        " try{\n"
        "  $z=$_.z;$n=$_.n;$t=$_.t;$m=$_.m;$x=$null;"
        "$tl=[TimeSpan]::FromSeconds([int]$_.ttl)\n"
        "  $ze=[bool](Get-DnsServerZone -Name $z -EA SilentlyContinue)\n"
        '  if($_.op -notin @("create","update","delete")){throw "Unsupported op"}\n'
        # #783 — one body for every op: clear the RRset if asked, then add
        # each value in ``m``. The caller encodes the op's meaning into those
        # two fields (see _ps_apply_record_batch), so this holds exactly one
        # copy of the per-type cmdlet dispatch.
        #
        # The zone guard stays keyed to "is there anything to add": a delete
        # against a zone the server doesn't have is a no-op (reverse-zone
        # drift is the common trigger), while a create/update there is a real
        # error the operator fixes with Sync with Servers.
        '  if($m.Count -gt 0 -and !$ze){throw "Zone $z not found"}\n'
        # -Node: only the records at the name itself, never those below it.
        "  if($ze -and [int]$_.rm -eq 1){$x=@(Get-DnsServerResourceRecord -ZoneName $z -Name $n"
        " -RRType $t -Node -EA SilentlyContinue);"
        'if($x|?{$_.HostName -ne $n}){throw "Read other names than $n; nothing removed"};'
        + value_filter
        + "if($x){$x|Remove-DnsServerResourceRecord -ZoneName $z -Force -EA Stop}}\n"
        "  try{foreach($mm in $m){\n"
        "   $v=$mm.v\n"
        "   switch($t){\n"
        "    'A'{Add-DnsServerResourceRecordA -ZoneName $z -Name $n"
        " -IPv4Address $v -TimeToLive $tl -EA Stop}\n"
        "    'AAAA'{Add-DnsServerResourceRecordAAAA -ZoneName $z -Name $n"
        " -IPv6Address $v -TimeToLive $tl -EA Stop}\n"
        "    'CNAME'{Add-DnsServerResourceRecordCName -ZoneName $z -Name $n"
        " -HostNameAlias $v -TimeToLive $tl -EA Stop}\n"
        "    'PTR'{Add-DnsServerResourceRecordPtr -ZoneName $z -Name $n"
        " -PtrDomainName $v -TimeToLive $tl -EA Stop}\n"
        "    'MX'{Add-DnsServerResourceRecordMX -ZoneName $z -Name $n"
        " -MailExchange $v -Preference([int]$mm.pr) -TimeToLive $tl -EA Stop}\n"
        "    'SRV'{Add-DnsServerResourceRecord -ZoneName $z -Name $n -Srv"
        " -DomainName $v -Priority([int]$mm.pr) -Weight([int]$mm.w)"
        " -Port([int]$mm.p) -TimeToLive $tl -EA Stop}\n"
        "    'NS'{Add-DnsServerResourceRecord -ZoneName $z -Name $n -NS"
        " -NameServer $v -TimeToLive $tl -EA Stop}\n"
        '    default{throw "Unsupported type $t"}\n'
        "   }\n"
        # #6163 — a refused add puts back what was removed above.
        "  }}catch{$f=$_;if($x){try{"
        "$y=Get-DnsServerResourceRecord -ZoneName $z -Name $n -RRType $t -Node -EA SilentlyContinue;"
        "if($y){$y|Remove-DnsServerResourceRecord -ZoneName $z -Force -EA Stop};"
        "$x|%{Add-DnsServerResourceRecord -ZoneName $z -InputObject $_ -EA Stop}}"
        'catch{throw "$($f.Exception.Message) (restoring the previous records also failed: '
        '$($_.Exception.Message))"}};throw $f}\n'
        "  $e.ok=$true\n"
        ' }catch{$e.error="$($_.Exception.Message)"}\n'
        " $r+=(New-Object PSObject -Property $e)\n"
        "}\n"
        "$r|ConvertTo-Json -Compress -Depth 3"
    )


def _parse_record_batch_results(
    raw: str, batch_changes: Sequence[RecordChange], *, indexes: Sequence[int] | None = None
) -> list[RecordChangeResult]:
    """Zip PS per-op output back onto ``batch_changes`` by ``change_index``.

    Windows' ``ConvertTo-Json -Compress`` emits:

    * empty string when the results array is empty (no ops ran),
    * a single JSON object when exactly one op ran,
    * a JSON array otherwise.

    Normalise to a list keyed by ``change_index`` so duplicates in the
    input batch (same name/type/op appearing twice — possible if the
    upstream dispatcher doesn't dedup) match by position and not by
    ambiguous identity. Missing indices become failed results with a
    synthetic error so the output is always the same length as the
    input batch.
    """
    text = (raw or "").strip()
    if not text:
        return [
            RecordChangeResult(ok=False, change=c, error="batch returned no output")
            for c in batch_changes
        ]

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        logger.warning("windows_dns_record_batch_parse_failed", raw=text[:400], error=str(exc))
        return [
            RecordChangeResult(ok=False, change=c, error=f"batch result parse failed: {exc}")
            for c in batch_changes
        ]

    items: list[dict[str, Any]] = parsed if isinstance(parsed, list) else [parsed]

    by_index: dict[int, RecordChangeResult] = {}
    for item in items:
        raw_idx = item.get("change_index")
        if raw_idx is None:
            continue
        try:
            idx = int(raw_idx)
        except (TypeError, ValueError):
            continue
        if indexes is not None:
            idx = indexes.index(idx) if idx in indexes else -1
        if not (0 <= idx < len(batch_changes)):
            continue
        ok = bool(item.get("ok"))
        error_raw = item.get("error")
        by_index[idx] = RecordChangeResult(
            ok=ok,
            change=batch_changes[idx],
            error=None if ok or error_raw in (None, "") else str(error_raw),
        )

    return [
        by_index.get(
            i,
            RecordChangeResult(
                ok=False,
                change=change,
                error="internal: no result returned for op",
            ),
        )
        for i, change in enumerate(batch_changes)
    ]


async def test_winrm_credentials(host: str, credentials: dict[str, Any]) -> tuple[bool, str]:
    """Dry-run probe: can we reach ``host`` over WinRM with ``credentials``
    and run ``Get-DnsServerSetting``? Used by the create/edit modal's
    "Test Connection" button so credential issues surface before save.

    Returns ``(ok, message)`` — message is either the DNS server version
    string on success, or the WinRM/PowerShell error on failure.
    """
    from types import SimpleNamespace  # noqa: PLC0415

    fake = SimpleNamespace(name="<test>", host=host)
    try:
        raw = await asyncio.to_thread(
            _run_ps,
            fake,
            credentials,
            # Lightest possible probe: return the computer name + DNS
            # version. ``Get-DnsServerSetting`` requires the ``DnsServer``
            # module which is what we actually need anyway — confirms both
            # reachability and that the host is a DNS server.
            "(Get-DnsServerSetting -All | Select-Object -ExpandProperty BuildNumber).ToString()",
        )
        return True, f"windows_dns reachable (DNS build {raw.strip()})"
    except Exception as exc:  # noqa: BLE001 — surface any transport/PS error verbatim
        return False, str(exc)


__all__ = ["WindowsDNSDriver", "test_winrm_credentials"]
