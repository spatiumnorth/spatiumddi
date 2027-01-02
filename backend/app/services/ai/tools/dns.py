"""Read-only DNS tools for the Operator Copilot (issue #90 Wave 2)."""

from __future__ import annotations

import asyncio
import ipaddress
import uuid
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import dns.exception
import dns.resolver
import dns.reversename
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.safe_fetch import mask_url_credentials
from app.models.auth import User
from app.models.dns import (
    DNSBlockList,
    DNSPool,
    DNSPoolMember,
    DNSRecord,
    DNSServer,
    DNSServerGroup,
    DNSServerOptions,
    DNSTSIGKey,
    DNSView,
    DNSZone,
    DNSZoneUpdateAcl,
)
from app.services.agents.memory_status import fresh_memory_status
from app.services.agents.version_skew import VersionSkew, dns_server_skew
from app.services.ai.address_args import ResolverList
from app.services.ai.operations_writes import (
    AddDnsTrustAnchorArgs,
    DeleteDnsTrustAnchorArgs,
    SetZoneUpdateAclArgs,
    UpdateDnsGroupOptionsArgs,
)
from app.services.ai.tools.base import register_tool, tool_permission_allows
from app.services.ai.tools.scope import token_allows_zone, token_zone_ids
from app.services.ai.uuid_args import OptionalUuidArg
from app.services.dns.agent_instance import duplicate_active as duplicate_agent_active
from app.services.dns.blocklist_feed_health import feed_sync_state
from app.services.dns.name_scope import classify_zone_name
from app.services.dns.pool_publish import (
    group_drivers,
    member_publish_errors,
    pool_ttl_warning,
)
from app.services.dns.tld_registry import effective_registry
from app.services.dns.zone_apex import served_apex_for_zones
from app.services.dns.zone_statistics import zone_statistics_series
from app.services.dns_blocklist_match import match_domain
from app.services.icons import attach_record_icons, refresh_overrides

_ZONE_NAME_SCOPES = frozenset({"public", "reserved", "undelegated", "reverse"})


class ListZonesArgs(BaseModel):
    group_id: OptionalUuidArg = Field(default=None, description="Filter by DNS server group UUID.")
    kind: str | None = Field(
        default=None,
        description="Filter by zone kind: 'forward' or 'reverse'.",
    )
    search: str | None = Field(
        default=None,
        description="Substring match on the zone name (FQDN).",
    )
    name_scope: str | None = Field(
        default=None,
        description=(
            "Filter by TLD scope of the zone name: 'public' (a delegated "
            "IANA TLD), 'reserved' (a special-use namespace such as .local "
            "or .internal), 'undelegated' (a TLD nobody has delegated, e.g. "
            ".lan), or 'reverse' (in-addr.arpa / ip6.arpa)."
        ),
    )
    limit: int = Field(default=100, ge=1, le=500)

    @field_validator("name_scope")
    @classmethod
    def _v_name_scope(cls, v: str | None) -> str | None:
        """Reject an unknown scope rather than quietly matching nothing.

        A silent empty list here would read to the copilot — and to the
        operator reading its answer — as "there are no such zones", which
        is a confident wrong answer to a question that was never asked.
        """
        if v is None:
            return None
        norm = v.strip().lower()
        if not norm:
            return None
        if norm not in _ZONE_NAME_SCOPES:
            raise ValueError(f"name_scope must be one of {sorted(_ZONE_NAME_SCOPES)}")
        return norm


# Ceiling on the pre-filter scan when ``name_scope`` is set. The scope is
# derived from the name at read time rather than stored, so it cannot be a
# WHERE clause — the rows have to be classified in Python and the SQL LIMIT
# applied afterwards, or a "show me the undelegated zones" question would
# only ever search the alphabetically-first ``limit`` zones and confidently
# answer "none". This caps the cost of that scan; the tool says so in its
# reply when it bites, rather than silently under-reporting.
_ZONE_SCOPE_SCAN_CAP = 20_000


def _missing_read(user: User, *types: str) -> dict[str, Any] | None:
    """An error payload unless ``user`` may read EVERY one of ``types``.

    A tool's ``permission`` declaration is any-of, so a tool whose REST twin
    needs several DNS types (#3073: the zone export needs ``dns_zone`` and
    ``dns_record``, drift also ``dns_group`` for its per-server rows, the
    update ACL and the secondaries' health ``dns_zone`` and ``dns_group``)
    declares one and checks the rest here, with the same function the REST gate uses.
    """
    # Lazy: ``app.core.permissions`` must not load on the tool-registry
    # import path (see ``tool_permission_allows``).
    from app.core.permissions import type_level_allows  # noqa: PLC0415

    if all(type_level_allows(user, "read", t) for t in types):
        return None
    return {"error": f"permission denied: need 'read' on each of {list(types)}"}


@register_tool(
    name="list_dns_zones",
    honours_token_binding=True,
    permission=("read", "dns_zone"),
    description=(
        "List DNS zones (authoritative / secondary / stub / forward). "
        "Each summary includes name, type, kind (forward / reverse), "
        "TTL, server group, view binding, and name_scope — whether the "
        "zone name sits on a delegated public TLD, a reserved special-use "
        "namespace, an undelegated TLD, or is a reverse zone. A forward "
        "zone also carries its forwarders and its OWN upstream transport "
        "(forward_transport do53 / tls / https / quic + "
        "forward_tls_hostname), which does not inherit the group's. A "
        "secondary / stub zone carries its masters and master_options "
        "(per primary: the TSIG key name and TLS hostname it is reached with)."
    ),
    args_model=ListZonesArgs,
    category="dns",
    module="core.dns",
)
async def list_dns_zones(db: AsyncSession, user: User, args: ListZonesArgs) -> list[dict[str, Any]]:
    stmt = select(DNSZone).where(DNSZone.deleted_at.is_(None))
    if args.group_id:
        stmt = stmt.where(DNSZone.group_id == args.group_id)
    if args.kind:
        stmt = stmt.where(DNSZone.kind == args.kind)
    if args.search:
        like = f"%{args.search.lower()}%"
        stmt = stmt.where(func.lower(DNSZone.name).like(like))
    # A zone-bound API token sees only its zone(s), as on the REST list.
    zone_ids = token_zone_ids(user)
    if zone_ids is not None:
        stmt = stmt.where(DNSZone.id.in_(zone_ids))
    stmt = stmt.order_by(DNSZone.name.asc(), DNSZone.view_id.asc(), DNSZone.id.asc())

    wanted = args.name_scope  # already normalised + validated
    stmt = stmt.limit(_ZONE_SCOPE_SCAN_CAP if wanted else args.limit)
    rows = list((await db.execute(stmt)).scalars().all())

    tlds = (await effective_registry(db)).tlds
    apexes = await served_apex_for_zones(db, rows)
    out: list[dict[str, Any]] = []
    for z in rows:
        scope = classify_zone_name(z.name, tlds=tlds)
        if wanted and scope.scope != wanted:
            continue
        row: dict[str, Any] = {
            "id": str(z.id),
            "name": z.name,
            "zone_type": z.zone_type,
            "kind": z.kind,
            "statistics_enabled": z.statistics_enabled,
            "group_id": str(z.group_id),
            "view_id": str(z.view_id) if z.view_id else None,
            "ttl": z.ttl,
            "name_scope": scope.scope,
            "name_scope_reason": scope.reason,
        }
        if (view := apexes.get(z.id)) is not None:
            # #3518 — the SOA and apex NS the zone serves from its settings,
            # which no stored record holds. Not a record, not counted as one.
            row["served_apex"] = {
                "driver_applies": view.driver_applies,
                "soa_mname": view.apex.soa_mname,
                "soa_rname": view.apex.soa_rname,
                "ns": list(view.apex.ns),
                "source": view.apex.source,
                "placeholder_glue_loopback": view.apex.placeholder_glue,
                "placeholder_reason": view.apex.placeholder_reason,
                "unaddressed_primary_ns": view.apex.unaddressed_primary_ns,
                "unaddressed_ns": list(view.apex.unaddressed_ns),
                # Split-horizon views that serve different apexes; empty when
                # they agree. The fields above are then the worst view's.
                "by_view": [
                    {
                        "view": name,
                        "soa_mname": a.soa_mname,
                        "soa_rname": a.soa_rname,
                        "ns": list(a.ns),
                        "source": a.source,
                        "placeholder_glue_loopback": a.placeholder_glue,
                    }
                    for name, a in view.by_view
                ],
            }
        if z.zone_type == "forward":
            # #2121 — the zone's OWN upstream transport, independent of the
            # group's forward_transport (which covers the group's resolver
            # forwarders only).
            row["forwarders"] = list(z.forwarders or [])
            row["forward_only"] = bool(z.forward_only)
            row["forward_transport"] = z.forward_transport or "do53"
            row["forward_tls_hostname"] = z.forward_tls_hostname
        if z.zone_type in ("secondary", "slave", "stub"):
            # #3568 — the primaries a secondary pulls from, and the TSIG key
            # name / TLS hostname each is reached with (names only: the key's
            # secret is never part of a zone row).
            row["masters"] = list(z.masters or [])
            row["master_options"] = dict(z.master_options or {})
        out.append(row)
        if len(out) >= args.limit:
            break
    if wanted and len(rows) >= _ZONE_SCOPE_SCAN_CAP and len(out) < args.limit:
        out.append(
            {
                "note": (
                    f"scanned the first {_ZONE_SCOPE_SCAN_CAP} zones by name; "
                    "there may be further matches beyond that. Narrow with "
                    "group_id or search."
                )
            }
        )
    return out


class QueryRecordsArgs(BaseModel):
    zone_id: OptionalUuidArg = Field(default=None, description="Filter by zone UUID.")
    record_type: str | None = Field(
        default=None,
        description=(
            "Filter by record type — A, AAAA, CNAME, MX, TXT, NS, PTR, "
            "SRV, CAA, TLSA, SSHFP, NAPTR, LOC."
        ),
    )
    name: str | None = Field(
        default=None,
        description=(
            "Substring match on relative name OR full FQDN. Use this "
            "for questions like 'find all records for host1' or 'show "
            "me records under foo.example.com'."
        ),
    )
    limit: int = Field(default=100, ge=1, le=500)


@register_tool(
    name="query_dns_records",
    honours_token_binding=True,
    permission=("read", "dns_record"),
    description=(
        "Search DNS records across zones. Filters: zone, record type, "
        "and name / FQDN substring. Returns each record's relative "
        "name, FQDN, type, value, TTL, and zone."
    ),
    args_model=QueryRecordsArgs,
    category="dns",
    module="core.dns",
)
async def query_dns_records(
    db: AsyncSession, user: User, args: QueryRecordsArgs
) -> list[dict[str, Any]]:
    stmt = select(DNSRecord).where(DNSRecord.deleted_at.is_(None))
    if args.zone_id:
        stmt = stmt.where(DNSRecord.zone_id == args.zone_id)
    # A zone-bound API token reads only its zone(s)' records.
    zone_ids = token_zone_ids(user)
    if zone_ids is not None:
        stmt = stmt.where(DNSRecord.zone_id.in_(zone_ids))
    if args.record_type:
        stmt = stmt.where(DNSRecord.record_type == args.record_type.upper())
    if args.name:
        like = f"%{args.name.lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(DNSRecord.name).like(like),
                func.lower(DNSRecord.fqdn).like(like),
            )
        )
    stmt = stmt.order_by(DNSRecord.fqdn.asc()).limit(args.limit)
    rows = (await db.execute(stmt)).scalars().all()
    await refresh_overrides(db)
    await attach_record_icons(db, rows)
    return [
        {
            "id": str(r.id),
            "zone_id": str(r.zone_id),
            "name": r.name,
            "fqdn": r.fqdn,
            "record_type": r.record_type,
            "value": r.value,
            "ttl": r.ttl,
            "priority": r.priority,
            "weight": r.weight,
            "port": r.port,
            # #5022 — what the UI draws, and the explicit choice behind it.
            "icon": r.icon,
            "effective_icon": r.effective_icon,
        }
        for r in rows
    ]


class ListServerGroupsArgs(BaseModel):
    pass


@register_tool(
    name="list_dns_server_groups",
    permission=("read", "dns_group"),
    description=(
        "List DNS server groups (logical groupings of authoritative "
        "DNS servers). Each summary includes name, group type, "
        "default view, recursive flag, and whether subnet reverse zones "
        "are auto-created in it when it runs a cloud DNS driver. "
        "max_cache_size is the BIND9 resolver cache ceiling per recursive view "
        "(null = the agent's default)."
    ),
    args_model=ListServerGroupsArgs,
    category="dns",
    module="core.dns",
)
async def list_dns_server_groups(
    db: AsyncSession, user: User, args: ListServerGroupsArgs
) -> list[dict[str, Any]]:
    rows = (
        (await db.execute(select(DNSServerGroup).order_by(DNSServerGroup.name.asc())))
        .scalars()
        .all()
    )
    return [
        {
            "id": str(g.id),
            "name": g.name,
            "group_type": g.group_type,
            "default_view": g.default_view,
            "is_recursive": g.is_recursive,
            "auto_reverse_zones_at_provider": g.auto_reverse_zones_at_provider,
            "max_cache_size": g.max_cache_size,
        }
        for g in rows
    ]


class FindDnsServersArgs(BaseModel):
    group_id: str | None = Field(
        default=None,
        description="Restrict to one server group (UUID). Omit for the whole fleet.",
    )
    search: str | None = Field(
        default=None,
        description="Case-insensitive substring match on server name or host.",
    )
    primary_only: bool = Field(
        default=False,
        description=(
            "Only the server each group applies DDNS / record writes at. "
            "Use when asked which server is primary, or to find a group "
            "that has none."
        ),
    )
    version_skew: list[VersionSkew] | None = Field(
        default=None,
        description=(
            "Only servers whose agent has one of these verdicts against the "
            "control plane's release. ['behind', 'ahead'] is every agent on "
            "another release."
        ),
    )
    limit: int = Field(default=200, ge=1, le=1000)


class FindDnsZoneStatisticsArgs(BaseModel):
    server_id: uuid.UUID | None = Field(
        default=None, description="Only this DNS server; all servers when omitted."
    )
    hours: int = Field(default=24, ge=1, le=168, description="How far back to total.")
    limit: int = Field(default=20, ge=1, le=100)


@register_tool(
    name="find_dns_zone_statistics",
    honours_token_binding=True,
    permission=("read", "dns_group"),
    description=(
        "Query counts per DNS zone (queries, NOERROR, NXDOMAIN, SERVFAIL), "
        "busiest first. Only zones with per-zone statistics switched on "
        "(``statistics_enabled``, BIND9) are counted; an empty answer means "
        "none is, or no sample has arrived yet (agents report once a minute)."
    ),
    args_model=FindDnsZoneStatisticsArgs,
    category="dns",
    module="core.dns",
)
async def find_dns_zone_statistics(
    db: AsyncSession, user: User, args: FindDnsZoneStatisticsArgs
) -> dict[str, Any]:
    data = await zone_statistics_series(
        db,
        since=datetime.now(UTC) - timedelta(hours=args.hours),
        bucket_seconds=3600,
        server_id=args.server_id,
        zone_ids=token_zone_ids(user),
        limit=args.limit,
    )
    return {
        "zone_total": data["zone_total"],
        "hours": args.hours,
        "zones": [
            {**{k: v for k, v in z.items() if k != "points"}, "zone_id": str(z["zone_id"])}
            for z in data["zones"]
        ],
    }


@register_tool(
    name="find_dns_servers",
    permission=("read", "dns_group"),
    description=(
        "List individual DNS servers with the group each belongs to, its "
        "driver, the version its agent runs and how that stands to the control "
        "plane's release (``version_skew``: same / behind / ahead / unknown, or "
        "not_applicable without an agent), whether it is the group's "
        "primary, its enabled / maintenance / config-apply state, and "
        "whether two agent processes are polling as it at once "
        "(``duplicate_agent``, a cloned VM or copied agent state dir). "
        "Answers 'which group is this server in?', 'which server is "
        "primary for that group?' and "
        "'which groups have no primary?' (one is re-elected automatically "
        "within a minute; until then writes go to the server it will "
        "pick). Each row's ``memory`` is the agent's reported container used / "
        "peak / limit and daemon / agent RSS in bytes (null = not reported). "
        "Read-only: "
        "moving a server between groups is done over the REST API or the "
        "DNS → Server Groups UI, not from here."
    ),
    args_model=FindDnsServersArgs,
    category="dns",
    module="core.dns",
)
async def find_dns_servers(
    db: AsyncSession, user: User, args: FindDnsServersArgs
) -> list[dict[str, Any]]:
    stmt = (
        select(DNSServer, DNSServerGroup.name)
        .join(DNSServerGroup, DNSServer.group_id == DNSServerGroup.id)
        .order_by(DNSServerGroup.name.asc(), DNSServer.name.asc())
    )
    # The verdict is derived in Python, so the limit is applied after it.
    if not args.version_skew:
        stmt = stmt.limit(args.limit)
    if args.group_id:
        try:
            stmt = stmt.where(DNSServer.group_id == uuid.UUID(args.group_id))
        except ValueError:
            return []
    if args.search:
        term = f"%{args.search.strip()}%"
        stmt = stmt.where(or_(DNSServer.name.ilike(term), DNSServer.host.ilike(term)))
    if args.primary_only:
        stmt = stmt.where(DNSServer.is_primary.is_(True))

    rows = list((await db.execute(stmt)).all())
    if args.version_skew:
        rows = [
            row
            for row in rows
            if dns_server_skew(row[0].driver, row[0].agent_version) in args.version_skew
        ][: args.limit]
    return [
        {
            "id": str(s.id),
            "name": s.name,
            "group_id": str(s.group_id),
            "group_name": group_name,
            "driver": s.driver,
            "host": s.host,
            "port": s.port,
            "is_primary": s.is_primary,
            "is_enabled": s.is_enabled,
            "maintenance_mode": s.maintenance_mode,
            "status": s.status,
            # #2078 — the agent's own release; NULL = never reported (an
            # older agent, or an agentless driver). UNKNOWN, never "old".
            "agent_version": s.agent_version,
            "version_skew": dns_server_skew(s.driver, s.agent_version),
            # NULL means the agent has never reported a verdict (a pre-#882
            # agent, or an agentless driver with no apply loop). UNKNOWN,
            # never "ok" — a silently reverted config is exactly what would
            # hide behind that assumption.
            "config_apply_status": s.config_apply_status,
            # #2044 — a second live agent process polls as this server and is
            # being refused (the one the row's alert and chip read).
            "duplicate_agent": duplicate_agent_active(s),
            "duplicate_agent_ip": s.duplicate_agent_ip if duplicate_agent_active(s) else None,
            "last_seen_at": s.last_seen_at.isoformat() if s.last_seen_at else None,
            # #3551 — the agent container's memory limit; NULL = never
            # reported (an older agent, an agentless driver) or no limit.
            "memory_limit_bytes": s.memory_limit_bytes,
            # #4193 — what the agent actually reports using (container used /
            # peak / limit, daemon and agent RSS, reported_at); NULL = never
            # reported, which is unknown, not zero.
            "memory": fresh_memory_status(s.memory_status),
        }
        for s, group_name in rows
    ]


class FindDnsSecondaryHealthArgs(BaseModel):
    zone_id: str | None = Field(default=None, description="Only this zone (UUID).")
    server_id: str | None = Field(default=None, description="Only this DNS server (UUID).")
    state: str | None = Field(
        default=None,
        description=(
            "Only copies in this state: in_sync, lagging, stale, failing, "
            "expiring, expired or never_transferred."
        ),
    )
    limit: int = Field(default=200, ge=1, le=1000)


@register_tool(
    name="find_dns_secondary_health",
    honours_token_binding=True,
    permission=("read", "dns_zone"),
    description=(
        "Per-secondary health of zones a DNS server receives by transfer: for "
        "each secondary server and zone, the serial it holds, when it last "
        "refreshed, when it is next due and when its copy expires, and a state "
        "(in_sync / lagging / stale / failing / expiring / expired / "
        "never_transferred). Answers 'is my secondary receiving this zone?' "
        "and 'which secondary is about to stop answering?'. From what each "
        "secondary's agent reports (BIND9 only); no row means the server has "
        "not reported that zone. Read-only."
    ),
    args_model=FindDnsSecondaryHealthArgs,
    category="dns",
    module="core.dns",
)
async def find_dns_secondary_health(
    db: AsyncSession, user: User, args: FindDnsSecondaryHealthArgs
) -> list[dict[str, Any]]:
    from app.services.dns.secondary_health import load_health  # noqa: PLC0415

    # As both REST routes: a row names the zone and one of the group's servers.
    if (denied := _missing_read(user, "dns_zone", "dns_group")) is not None:
        return [denied]
    try:
        zone_id = uuid.UUID(args.zone_id) if args.zone_id else None
        server_id = uuid.UUID(args.server_id) if args.server_id else None
    except ValueError:
        return []
    rows = await load_health(db, zone_id=zone_id, server_id=server_id)
    out: list[dict[str, Any]] = []
    for h in rows:
        if args.state and h.state != args.state:
            continue
        if not token_allows_zone(user, h.zone_id):
            continue
        out.append(
            {
                "server_id": str(h.server_id),
                "server_name": h.server_name,
                "zone_id": str(h.zone_id),
                "zone_name": h.zone_name,
                "state": h.state,
                "detail": h.detail,
                "serial": h.serial,
                "lag_serials": h.lag_serials,
                "last_refresh_at": h.last_refresh_at.isoformat() if h.last_refresh_at else None,
                "next_refresh_at": h.next_refresh_at.isoformat() if h.next_refresh_at else None,
                "expires_at": h.expires_at.isoformat() if h.expires_at else None,
                "expires_in_seconds": h.expires_in_seconds,
                "failed_attempts": h.failed_attempts,
                "reported_at": h.reported_at.isoformat(),
            }
        )
        if len(out) >= args.limit:
            break
    return out


class FindZoneTransfersArgs(BaseModel):
    zone_id: str | None = Field(default=None, description="Only this zone (UUID).")
    result: str | None = Field(
        default=None,
        description="Only this outcome: started, completed, refused or failed.",
    )
    client_ip: str | None = Field(default=None, description="Only this client address.")
    hours: int = Field(default=168, ge=1, le=24 * 30, description="Trailing window, in hours.")
    limit: int = Field(default=100, ge=1, le=500)


@register_tool(
    name="find_zone_transfers",
    honours_token_binding=True,
    permission=("read", "dns_zone"),
    description=(
        "Zone-transfer requests (AXFR / IXFR) that DNS servers served or "
        "refused, newest first (#4495): when, the zone, the client address, "
        "the server that answered, the TSIG key the client signed with, and "
        "the outcome (started / completed / refused / failed). Answers 'who "
        "transferred this zone?' and 'who asked for it and was refused?'. "
        "From each BIND9 server's own xfer-out / security log, kept 30 days; "
        "no row means nothing was logged, which on a server that has not "
        "restarted onto the current agent is not proof nothing happened. "
        "Read-only."
    ),
    args_model=FindZoneTransfersArgs,
    category="dns",
    module="core.dns",
    default_enabled=True,
)
async def find_zone_transfers(
    db: AsyncSession, user: User, args: FindZoneTransfersArgs
) -> list[dict[str, Any]] | dict[str, Any]:
    from datetime import UTC, datetime, timedelta  # noqa: PLC0415

    from app.models.dns_zone_transfer import DNSZoneTransferEvent as Ev  # noqa: PLC0415

    # The REST twin needs the server group too: its rows name the server.
    if (denied := _missing_read(user, "dns_zone", "dns_group")) is not None:
        return denied

    conds = [Ev.ts >= datetime.now(UTC) - timedelta(hours=args.hours)]
    try:
        if args.zone_id:
            conds.append(Ev.zone_id == uuid.UUID(args.zone_id))
        if args.client_ip:
            conds.append(Ev.client_ip == str(ipaddress.ip_address(args.client_ip.strip())))
    except ValueError:
        return []
    if args.result:
        conds.append(Ev.result == args.result)
    out: list[dict[str, Any]] = []
    # A token bound to zones sees only those, so filter before the limit.
    stmt = select(Ev).where(*conds).order_by(Ev.ts.desc(), Ev.id.desc())
    for row in (await db.execute(stmt.limit(args.limit * 5 + 100))).scalars():
        if not token_allows_zone(user, row.zone_id):
            continue
        out.append(
            {
                "ts": row.ts.isoformat(),
                "zone_id": str(row.zone_id) if row.zone_id else None,
                "zone_name": row.zone_name,
                "view": row.view,
                "server_name": row.server_name,
                "client_ip": str(row.client_ip) if row.client_ip is not None else None,
                "transfer_type": row.transfer_type,
                "result": row.result,
                "tsig_key": row.tsig_key,
                "serial": row.serial,
                "bytes_sent": row.bytes_sent,
            }
        )
        if len(out) >= args.limit:
            break
    return out


class FindDnsDelegationHealthArgs(BaseModel):
    zone_id: str | None = Field(default=None, description="Only this zone (UUID).")
    status: str | None = Field(
        default=None,
        description="Only results with this status: healthy, warning, unhealthy, skipped or error.",
    )
    limit: int = Field(default=200, ge=1, le=1000)


@register_tool(
    name="find_dns_delegation_health",
    honours_token_binding=True,
    permission=("read", "dns_zone"),
    description=(
        "Stored result of the scheduled delegation health check, per zone: "
        "whether what the zone's parent publishes (NS set, glue, DS) matches "
        "what the zone serves, with each finding (lame nameserver, NS mismatch, "
        "missing or stale glue, DS mismatch, single-NS delegation). Answers "
        "'is this zone reachable through its parent?'. Reads the last stored "
        "result; it sends no query. Read-only."
    ),
    args_model=FindDnsDelegationHealthArgs,
    category="dns",
    module="core.dns",
)
async def find_dns_delegation_health(
    db: AsyncSession, user: User, args: FindDnsDelegationHealthArgs
) -> list[dict[str, Any]]:
    from app.models.dns import DNSDelegationCheck, DNSZone  # noqa: PLC0415

    stmt = select(DNSDelegationCheck, DNSZone).join(
        DNSZone, DNSZone.id == DNSDelegationCheck.zone_id
    )
    if args.zone_id:
        try:
            stmt = stmt.where(DNSZone.id == uuid.UUID(args.zone_id))
        except ValueError:
            return []
    if args.status:
        stmt = stmt.where(DNSDelegationCheck.status == args.status)
    out: list[dict[str, Any]] = []
    for chk, zone in (await db.execute(stmt.order_by(DNSZone.name))).all():
        if not token_allows_zone(user, zone.id):
            continue
        out.append(
            {
                "zone_id": str(zone.id),
                "zone_name": zone.name,
                "status": chk.status,
                "summary": chk.summary,
                "source": chk.source,
                "parent_name": chk.parent_name,
                "parent_ns": chk.parent_ns,
                "zone_ns": chk.child_ns,
                "findings": chk.findings,
                "checked_at": chk.checked_at.isoformat(),
            }
        )
        if len(out) >= args.limit:
            break
    return out


class GetDnsGroupMemoryEstimateArgs(BaseModel):
    group_id: str = Field(..., description="UUID of the DNS server group.")


@register_tool(
    name="get_dns_group_memory_estimate",
    permission=("read", "dns_group"),
    description=(
        "Estimate a BIND9 server group's named memory and compare it with the "
        "memory limit its agents report (#3551). Under split-horizon each DNS "
        "view that applies a blocklist loads its own copy of it (BIND cannot "
        "share a response-policy zone between views); identical zones load "
        "once. Returns the estimate, the limit and where it came from "
        "(``agent`` or the 2 GiB ``default``), the percentage, whether it "
        "warns (80 % and over), each blocklist zone with the views that "
        "load it and its entry count, and each server's ACTUAL reported "
        "memory (named's RSS, container used / peak / limit). Answers 'will adding a view OOM this "
        "group?' and 'why are the DNS agents being OOM-killed?'. Null for a "
        "group with no BIND9 server. Read-only."
    ),
    args_model=GetDnsGroupMemoryEstimateArgs,
    category="dns",
    module="core.dns",
)
async def get_dns_group_memory_estimate(
    db: AsyncSession, user: User, args: GetDnsGroupMemoryEstimateArgs
) -> dict[str, Any] | None:
    from app.services.dns.memory_estimate import group_memory_estimate  # noqa: PLC0415

    try:
        gid = uuid.UUID(args.group_id)
    except ValueError:
        return {"error": "group_id is not a UUID"}
    est = await group_memory_estimate(db, gid)
    if est is None:
        return None
    a = est.assessment
    return {
        "group_id": str(gid),
        "estimated_bytes": a.estimated_bytes,
        "limit_bytes": a.limit_bytes,
        "limit_source": a.limit_source,
        "limit_server": est.limit_server,
        "unknown_limit_servers": list(est.unknown_limit_servers),
        "percent": a.percent,
        "warn": a.warn,
        "message": est.message,
        "zone_records_loaded": est.zone_records_loaded,
        "rpz": [
            {"zone": r.zone, "views": list(r.views), "entries": r.entries, "bytes": r.bytes}
            for r in est.rpz
        ],
        # #4193 — what each BIND9 server actually reports using, to set beside
        # the estimate. Null figures are unreported, not zero.
        "servers": [asdict(s) for s in est.servers],
    }


class PreviewZoneMoveArgs(BaseModel):
    zone_id: str = Field(..., description="UUID of the zone to move.")
    target_group_id: str = Field(..., description="UUID of the destination server group.")


@register_tool(
    name="preview_dns_zone_move",
    # Matches the REST preview (POST …/zones/{id}/move/preview), which is
    # superadmin-only: the answer describes the TARGET group too (its views,
    # drivers, zone names, ACL and key names), not just the caller's zone.
    permission="superadmin",
    description=(
        "Report what moving a DNS zone to another server group would do, "
        "WITHOUT doing it. Answers 'can this zone move to that group, and "
        "what breaks?' — view scoping that would be lost or widened, "
        "dynamic-update grants whose TSIG keys don't exist in the target, "
        "whether the zone is DNSSEC-signed (a move re-signs it with new "
        "keys, so the DS at the registrar goes stale), name collisions, "
        "and ACME delegations whose NS records would still point at the "
        "old group. Read-only. The move itself is deliberately not "
        "available here — run it from the DNS UI or the REST API, where "
        "the operator confirms the zone name and acknowledges each "
        "consequence."
    ),
    args_model=PreviewZoneMoveArgs,
    category="dns",
    module="core.dns",
)
async def preview_dns_zone_move(
    db: AsyncSession, user: User, args: PreviewZoneMoveArgs
) -> dict[str, Any]:
    from app.services.dns.zone_move import ZoneMoveError, preview_move

    try:
        zone_uuid = uuid.UUID(args.zone_id)
        group_uuid = uuid.UUID(args.target_group_id)
    except ValueError as exc:
        return {"error": f"Invalid UUID: {exc}"}

    zone = await db.get(DNSZone, zone_uuid)
    if zone is None or not token_allows_zone(user, zone.id):
        return {"error": "Zone not found"}
    target = await db.get(DNSServerGroup, group_uuid)
    if target is None:
        return {"error": "Target server group not found"}

    try:
        plan = await preview_move(db, zone, target)
    except ZoneMoveError as exc:
        return {"error": exc.detail, "status": exc.status_code}

    return {
        "zone_name": plan.zone_name,
        "source_group": plan.source_group_name,
        "target_group": plan.target_group_name,
        "zone_view_action": plan.zone_view_action,
        "zone_view_from": plan.zone_view_from,
        "records_total": plan.records_total,
        "records_remapped": plan.records_remapped,
        # The dangerous one: an unscoped record answers in EVERY view, so
        # dropping a view reference widens exposure rather than removing it.
        "records_widened": plan.records_widened,
        "records_widened_by_view": plan.records_widened_by_view,
        "acl_rows_remapped": plan.acl_rows_remapped,
        "acl_keys_lost": plan.acl_keys_lost,
        "acl_list_keys_lost": plan.acl_list_keys_lost,
        "pools_repointed": plan.pools_repointed,
        "dnssec_signed": plan.dnssec_signed,
        "acme_accounts": plan.acme_accounts,
        "source_drivers": plan.source_drivers,
        "target_drivers": plan.target_drivers,
        "name_collision": plan.name_collision,
        # Hard refusals: none is waivable by acknowledgement, because none
        # leaves a state the operator could inspect and fix after.
        "dnssec_unsupported_drivers": plan.dnssec_unsupported_drivers,
        "acl_names_lost": plan.acl_names_lost,
        "key_names_lost": plan.key_names_lost,
        # #7392 — names only. ``keys_differ`` need an acknowledgement;
        # ``keys_copyable`` can travel with the move (``copy_tsig_keys``).
        "keys_differ": plan.keys_differ,
        "keys_copyable": plan.keys_copyable,
        "technitium_api_refusal": plan.technitium_api_refusal,
        "tsig_algorithm_refusal": plan.tsig_algorithm_refusal,
        "forward_transport_refusal": plan.forward_transport_refusal,
        "technitium_acl_refusal": plan.technitium_acl_refusal,
        "classless_refusal": plan.classless_refusal,
        "dnssec_policy_refusal": plan.dnssec_policy_refusal,
        "powerdns_refusal": plan.powerdns_refusal,
        "views_refusal": plan.views_refusal,
        "warnings": plan.warnings,
        "required_acknowledgements": plan.required_acknowledgements,
    }


# ── Live DNS lookup tools ───────────────────────────────────────────
#
# ``forward_dns`` and ``reverse_dns`` wrap dnspython so the operator
# can ask "what does the resolver actually return for hostname X?"
# without leaving the chat. Configurable resolver lets operators
# point at a SpatiumDDI-managed BIND9 view they can't easily query
# from their workstation.
#
# Both send live queries to the resolver (or the nameservers the caller
# names), so they spend the same per-user ``default`` network-tool budget
# as the Tools page's ``/tools/dig`` route.


_DEFAULT_RESOLVE_TIMEOUT = 5.0


def _build_resolver(servers: list[str] | None) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver(configure=not servers)
    if servers:
        resolver.nameservers = servers
    resolver.lifetime = _DEFAULT_RESOLVE_TIMEOUT
    return resolver


class ForwardDnsArgs(BaseModel):
    name: str = Field(
        ...,
        description="Hostname / FQDN to resolve. Trailing dots are tolerated.",
    )
    rdtype: str = Field(
        default="A",
        description=(
            "Record type — A, AAAA, CNAME, MX, NS, TXT, SOA, SRV, CAA. "
            "Pick A for v4 forward, AAAA for v6, ANY only when the "
            "operator explicitly wants every record at the name."
        ),
    )
    servers: ResolverList | None = Field(
        default=None,
        description=(
            "Optional resolver IPs (e.g. ['10.0.0.53']). Defaults to "
            "the host's /etc/resolv.conf — useful when querying the "
            "platform's own BIND9 view from outside it."
        ),
    )

    @field_validator("rdtype")
    @classmethod
    def upper_rdtype(cls, v: str) -> str:
        v = v.strip().upper()
        if not v:
            raise ValueError("rdtype is required")
        return v


@register_tool(
    name="forward_dns",
    outbound=True,
    rate_limit="default",
    permission=("read", "use_network_tools"),
    description=(
        "Live forward DNS lookup ('dig <name> <rdtype>'). Resolves "
        "against the host's resolver by default, or against operator-"
        "supplied nameserver IPs. Returns every answer record verbatim. "
        "Use this when the operator wants ground truth from the "
        "resolver — DB lookups via list_dns_records show the configured "
        "intent; this shows what the world actually sees."
    ),
    args_model=ForwardDnsArgs,
    category="dns",
    default_enabled=False,
    module="core.dns",
)
async def forward_dns(
    db: AsyncSession,  # noqa: ARG001
    user: User,  # noqa: ARG001
    args: ForwardDnsArgs,
) -> dict[str, Any]:
    target = args.name.strip().rstrip(".")
    resolver = _build_resolver(args.servers)
    try:
        answers = await asyncio.to_thread(resolver.resolve, target, args.rdtype)
    except dns.resolver.NXDOMAIN:
        return {
            "name": target,
            "rdtype": args.rdtype,
            "rcode": "NXDOMAIN",
            "answers": [],
        }
    except dns.resolver.NoAnswer:
        return {
            "name": target,
            "rdtype": args.rdtype,
            "rcode": "NOERROR",
            "answers": [],
        }
    except dns.resolver.NoNameservers as exc:
        return {
            "name": target,
            "rdtype": args.rdtype,
            "error": f"no nameservers: {exc}",
        }
    except dns.exception.Timeout:
        return {"name": target, "rdtype": args.rdtype, "error": "resolver timeout"}
    except dns.exception.DNSException as exc:
        return {
            "name": target,
            "rdtype": args.rdtype,
            "error": f"{type(exc).__name__}: {exc}",
        }
    return {
        "name": target,
        "rdtype": args.rdtype,
        "rcode": "NOERROR",
        "ttl": int(answers.rrset.ttl) if answers.rrset is not None else None,
        "answers": [str(a) for a in answers],
    }


class ReverseDnsArgs(BaseModel):
    address: str = Field(
        ...,
        description="IPv4 or IPv6 address. Built into the appropriate ``in-addr.arpa`` / ``ip6.arpa`` query.",
    )
    servers: ResolverList | None = Field(
        default=None,
        description="Optional resolver IPs (see ``forward_dns``).",
    )

    @field_validator("address")
    @classmethod
    def valid_addr(cls, v: str) -> str:
        # A ``%zone`` has no reverse name.
        address = v.strip().split("%", 1)[0]
        try:
            ipaddress.ip_address(address)
        except ValueError as exc:
            raise ValueError("Invalid IP address") from exc
        return address


@register_tool(
    name="reverse_dns",
    outbound=True,
    rate_limit="default",
    permission=("read", "use_network_tools"),
    description=(
        "Live reverse-DNS lookup. Resolves the appropriate "
        "``<addr>.in-addr.arpa`` / ``<addr>.ip6.arpa`` PTR record. "
        "Returns every PTR answer; an empty list means no PTR exists. "
        "Useful when the operator wants to confirm reverse delegation "
        "is wired up correctly."
    ),
    args_model=ReverseDnsArgs,
    category="dns",
    default_enabled=False,
    module="core.dns",
)
async def reverse_dns(
    db: AsyncSession,  # noqa: ARG001
    user: User,  # noqa: ARG001
    args: ReverseDnsArgs,
) -> dict[str, Any]:
    arpa = dns.reversename.from_address(args.address).to_text(omit_final_dot=True)
    resolver = _build_resolver(args.servers)
    try:
        answers = await asyncio.to_thread(resolver.resolve, arpa, "PTR")
    except dns.resolver.NXDOMAIN:
        return {
            "address": args.address,
            "arpa": arpa,
            "rcode": "NXDOMAIN",
            "answers": [],
        }
    except dns.resolver.NoAnswer:
        return {
            "address": args.address,
            "arpa": arpa,
            "rcode": "NOERROR",
            "answers": [],
        }
    except dns.exception.Timeout:
        return {"address": args.address, "arpa": arpa, "error": "resolver timeout"}
    except dns.exception.DNSException as exc:
        return {
            "address": args.address,
            "arpa": arpa,
            "error": f"{type(exc).__name__}: {exc}",
        }
    return {
        "address": args.address,
        "arpa": arpa,
        "rcode": "NOERROR",
        "answers": [str(a).rstrip(".") for a in answers],
    }


# ── Tier 3 DNS sub-resource depth (issue #101) ────────────────────────


# ── list_dns_records (cross-zone) ─────────────────────────────────────


class ListDNSRecordsArgs(BaseModel):
    name_contains: str | None = Field(
        default=None,
        description="Substring match on the relative record name (e.g. 'api' to find 'api.*').",
    )
    fqdn_contains: str | None = Field(
        default=None,
        description="Substring match on the full FQDN (e.g. 'foo.example.com').",
    )
    record_type: str | None = Field(
        default=None,
        description="Filter by type (A / AAAA / CNAME / MX / TXT / …). Case-insensitive.",
    )
    value_contains: str | None = Field(
        default=None,
        description="Substring match on the right-hand-side value (target IP / FQDN / TXT).",
    )
    zone_id: OptionalUuidArg = Field(default=None, description="Restrict to one zone by UUID.")
    group_id: OptionalUuidArg = Field(
        default=None,
        description="Restrict to zones under one DNS server group by UUID.",
    )
    limit: int = Field(default=100, ge=1, le=500)


@register_tool(
    name="list_dns_records",
    honours_token_binding=True,
    permission=("read", "dns_record"),
    description=(
        "Cross-zone DNS record search. Filterable by relative name "
        "substring, FQDN substring, type, value substring, zone, or "
        "server group. Each row carries id, zone_id + zone name, "
        "name (relative), fqdn, record_type, value, ttl, priority, "
        "and the auto_generated flag (rows mirrored from IPAM / "
        "Kubernetes / Tailscale carry True). Use for 'where does "
        "*.api point?', 'find every CNAME pointing at "
        "old-host.example.com', or 'show me TXT records mentioning "
        "verification'. Distinct from query_dns_records, which is "
        "single-zone."
    ),
    args_model=ListDNSRecordsArgs,
    category="dns",
    module="core.dns",
)
async def list_dns_records(
    db: AsyncSession, user: User, args: ListDNSRecordsArgs
) -> list[dict[str, Any]]:
    stmt = (
        select(DNSRecord, DNSZone.name.label("zone_name"))
        .join(DNSZone, DNSZone.id == DNSRecord.zone_id)
        .where(DNSRecord.deleted_at.is_(None))
        .where(DNSZone.deleted_at.is_(None))
    )
    if args.name_contains:
        stmt = stmt.where(func.lower(DNSRecord.name).like(f"%{args.name_contains.lower()}%"))
    if args.fqdn_contains:
        stmt = stmt.where(func.lower(DNSRecord.fqdn).like(f"%{args.fqdn_contains.lower()}%"))
    if args.record_type:
        stmt = stmt.where(DNSRecord.record_type == args.record_type.upper())
    if args.value_contains:
        stmt = stmt.where(func.lower(DNSRecord.value).like(f"%{args.value_contains.lower()}%"))
    if args.zone_id:
        stmt = stmt.where(DNSRecord.zone_id == args.zone_id)
    if args.group_id:
        stmt = stmt.where(DNSZone.group_id == args.group_id)
    zone_ids = token_zone_ids(user)
    if zone_ids is not None:
        stmt = stmt.where(DNSRecord.zone_id.in_(zone_ids))
    stmt = stmt.order_by(DNSRecord.fqdn.asc(), DNSRecord.record_type.asc()).limit(args.limit)
    rows = (await db.execute(stmt)).all()
    return [
        {
            "id": str(r.DNSRecord.id),
            "zone_id": str(r.DNSRecord.zone_id),
            "zone_name": r.zone_name,
            "name": r.DNSRecord.name,
            "fqdn": r.DNSRecord.fqdn,
            "record_type": r.DNSRecord.record_type,
            "value": r.DNSRecord.value,
            "ttl": r.DNSRecord.ttl,
            "priority": r.DNSRecord.priority,
            "auto_generated": r.DNSRecord.auto_generated,
        }
        for r in rows
    ]


# ── find_dangling_dns_records (#4723) ─────────────────────────────────


class FindDanglingDNSRecordsArgs(BaseModel):
    reason: Literal["no_subnet", "unallocated", "decommissioned", "dead"] | None = Field(
        default=None,
        description=(
            "Only this reason: no_subnet (IP in no subnet), unallocated (no IPAM row "
            "or 'available'), decommissioned (deprecated / decom_date reached), "
            "dead (allocated but not seen for stale_days). Default: all."
        ),
    )
    stale_days: int = Field(
        default=90, ge=1, le=3650, description="Days unseen before an allocated IP is 'dead'."
    )
    include_never_seen: bool = Field(
        default=False,
        description="Also count allocated IPs discovery never saw as 'dead'. Off by default.",
    )
    zone_id: str | None = Field(default=None, description="Restrict to one zone by UUID.")
    group_id: str | None = Field(default=None, description="Restrict to one server group UUID.")
    limit: int = Field(default=100, ge=1, le=500)


@register_tool(
    name="find_dangling_dns_records",
    honours_token_binding=True,
    permission=("read", "dns_record"),
    description=(
        "DNS hygiene (#4723): A / AAAA records whose IP address IPAM says "
        "nobody holds — in no subnet, unallocated, decommissioned "
        "(deprecated or decom_date reached) or dead (allocated but not "
        "seen by discovery for stale_days). Returns per-reason counts and "
        "a page of records with zone, view and the IPAM evidence. Use for "
        "'which DNS records point at IPs we freed?' or 'what is left "
        "after we decommissioned X?'. Read-only, and it is the cleanup "
        "preview: records are deleted from the zone's Records tab or the "
        "bulk-delete route (soft delete, restorable from Trash). "
        "Integration-mirrored and pool-managed records are not listed."
    ),
    args_model=FindDanglingDNSRecordsArgs,
    category="dns",
    module="core.dns",
)
async def find_dangling_dns_records(
    db: AsyncSession, user: User, args: FindDanglingDNSRecordsArgs
) -> dict[str, Any]:
    # The REST twin lists zone names too, so it needs ``dns_zone`` as well.
    if (denied := _missing_read(user, "dns_zone", "dns_record")) is not None:
        return denied
    from app.services.dns.dangling_records import build_dangling_record_report  # noqa: PLC0415

    try:
        zone_uuid = uuid.UUID(args.zone_id) if args.zone_id else None
        group_uuid = uuid.UUID(args.group_id) if args.group_id else None
    except (ValueError, TypeError):
        return {"error": "zone_id and group_id must be UUIDs"}
    return await build_dangling_record_report(
        db,
        stale_days=args.stale_days,
        include_never_seen=args.include_never_seen,
        group_id=group_uuid,
        zone_id=zone_uuid,
        reason=args.reason,
        zone_ids=token_zone_ids(user),
        include_ipam_detail=_missing_read(user, "ip_address", "subnet") is None,
        page=1,
        page_size=args.limit,
    )


# ── export_dns_zone_records (#2139) ───────────────────────────────────


class ExportDNSZoneRecordsArgs(BaseModel):
    zone_id: str = Field(description="The zone's UUID.")
    limit: int = Field(default=500, ge=1, le=2000)


@register_tool(
    name="export_dns_zone_records",
    permission=("read", "dns_record"),
    description=(
        "One zone's records as the rows of its CSV / XLSX export (Data → "
        "Export CSV in the zone view): id, name, type, ttl (null = the "
        "zone's $TTL), value, priority, weight, port, view (split-horizon "
        "view name, null = every view), comment, and managed (why a row is "
        "read-only: ipam / pool / tailscale / netbird / kubernetes, null for "
        "an operator-owned record). Read-only. Use to answer 'what is in "
        "zone X' in the shape an operator would edit, or to draft a "
        "spreadsheet for the zone's Import CSV/XLSX — which the operator "
        "runs themselves; there is no copilot tool that imports."
    ),
    args_model=ExportDNSZoneRecordsArgs,
    category="dns",
    module="core.dns",
    tells_when_cut=True,  # ``truncated``
)
async def export_dns_zone_records(
    db: AsyncSession, user: User, args: ExportDNSZoneRecordsArgs
) -> dict[str, Any]:
    from app.services.dns_io.spreadsheet import zone_record_rows

    # The REST export needs both types (#3073).
    if (denied := _missing_read(user, "dns_zone", "dns_record")) is not None:
        return denied
    try:
        zone_uuid = uuid.UUID(args.zone_id)
    except ValueError:
        return {"error": f"zone_id {args.zone_id!r} is not a UUID"}
    zone = await db.get(DNSZone, zone_uuid)
    if zone is None or not token_allows_zone(user, zone.id):
        return {"error": "zone not found"}
    rows = await zone_record_rows(db, zone)
    return {
        "zone_id": str(zone.id),
        "zone_name": zone.name,
        "total": len(rows),
        "truncated": len(rows) > args.limit,
        "rows": rows[: args.limit],
    }


# ── list_dns_blocklists ───────────────────────────────────────────────


class ListDNSBlockListsArgs(BaseModel):
    search: str | None = Field(
        default=None,
        description="Substring match on blocklist name or description.",
    )
    category: str | None = Field(
        default=None,
        description="Filter by category: ads / malware / tracking / adult / custom / …",
    )
    enabled: bool | None = Field(
        default=None, description="Filter by ``enabled`` flag. None = both."
    )
    limit: int = Field(default=50, ge=1, le=500)


@register_tool(
    name="list_dns_blocklists",
    permission=("read", "dns_blocklist"),
    description=(
        "List DNS blocklists (RPZ rows). Each carries id, name, "
        "description, category, source_type (manual / url / "
        "file_upload), feed_url + feed_format when remote, "
        "block_mode (nxdomain / sinkhole — sinkhole answers with "
        "sinkhole_ip, else 0.0.0.0 and ::), "
        "BIND9 RPZ options, null = not set: rpz_policy (nxdomain / "
        "nodata / drop, overrides block_mode), rpz_ede, rpz_log, "
        "rpz_max_policy_ttl, rpz_recursive_only (the last four apply "
        "per RPZ zone; the first enabled list by name that sets one wins), "
        "feed_wildcard_mode (by_syntax = each feed entry follows its "
        "source syntax: adblock ||name^ blocks subdomains too, a hosts "
        "line or bare domain blocks only that name; always = every "
        "entry blocks subdomains too; never = apex only, so a list "
        "naming tracker.example leaves cdn.tracker.example resolving), "
        "enabled, "
        "entry_count, feed_parse_skipped (how many "
        "rules the last refresh could not enforce, by category regex / "
        "modifier / badfilter / malformed, with malformed split by "
        "reason into star_in_name / no_anchor / trailing_dot / "
        "start_anchor / bare_star / dotless / other; hosts / domains "
        "feeds report invalid_name = tokens that are not DNS names; "
        "null = not recorded), "
        "last_synced_at + last_sync_status / error. "
        "Use for 'which blocklists are active?', 'is the malware "
        "feed up to date?', or 'when did the ads blocklist last "
        "sync?'."
    ),
    args_model=ListDNSBlockListsArgs,
    category="dns",
    module="core.dns",
)
async def list_dns_blocklists(
    db: AsyncSession, user: User, args: ListDNSBlockListsArgs
) -> list[dict[str, Any]]:
    stmt = select(DNSBlockList)
    if args.search:
        like = f"%{args.search.lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(DNSBlockList.name).like(like),
                func.lower(DNSBlockList.description).like(like),
            )
        )
    if args.category:
        stmt = stmt.where(DNSBlockList.category == args.category.lower())
    if args.enabled is not None:
        stmt = stmt.where(DNSBlockList.enabled.is_(args.enabled))
    stmt = stmt.order_by(DNSBlockList.name.asc()).limit(args.limit)
    rows = (await db.execute(stmt)).scalars().all()
    return [
        {
            "id": str(r.id),
            "name": r.name,
            "description": r.description,
            "category": r.category,
            "source_type": r.source_type,
            # Credentials in the URL are masked, as in the REST response.
            "feed_url": mask_url_credentials(r.feed_url) if r.feed_url else r.feed_url,
            "feed_format": r.feed_format,
            "update_interval_hours": r.update_interval_hours,
            "block_mode": r.block_mode,
            "feed_wildcard_mode": r.feed_wildcard_mode,
            "sinkhole_ip": r.sinkhole_ip,
            "rpz_policy": r.rpz_policy,
            "rpz_ede": r.rpz_ede,
            "rpz_log": r.rpz_log,
            "rpz_max_policy_ttl": r.rpz_max_policy_ttl,
            "rpz_recursive_only": r.rpz_recursive_only,
            "enabled": r.enabled,
            "entry_count": r.entry_count,
            "feed_parse_skipped": r.feed_parse_skipped,
            "last_synced_at": (r.last_synced_at.isoformat() if r.last_synced_at else None),
            "last_sync_status": r.last_sync_status,
            "last_success_at": (r.last_success_at.isoformat() if r.last_success_at else None),
            "feed_sync_state": feed_sync_state(r),
            "last_sync_error": r.last_sync_error,
        }
        for r in rows
    ]


# ── find_blocklist_matches ────────────────────────────────────────────


class FindBlocklistMatchesArgs(BaseModel):
    domain: str = Field(description="The name to look up, e.g. ads.tracker.example.com.")
    group_id: str | None = Field(
        default=None,
        description="DNS server group UUID the query was served by. Lists assigned to it apply.",
    )
    view_id: str | None = Field(
        default=None,
        description="DNS view UUID, when the query was served from a view. Lists assigned to it apply.",
    )

    @field_validator("group_id", "view_id")
    @classmethod
    def _uuid(cls, v: str | None) -> str | None:
        if v is not None:
            uuid.UUID(v)
        return v


@register_tool(
    name="find_blocklist_matches",
    permission=("read", "dns_blocklist"),
    description=(
        "Which DNS blocking lists cover one domain name, and is it blocked? "
        "Looks at the name and each parent suffix: an exact entry covers only "
        "itself, a wildcard entry covers its subdomains too, a *.name entry the "
        "subdomains and not the name, and an exception "
        "carves a name out when it is at least as specific as the entry. "
        "Returns effective (blocked / allowed / none, over the lists applied to "
        "group_id / view_id), the matching entries (list, entry domain, wildcard, "
        "feed or manual, applies_here, excepted) and the matching exceptions. "
        "Use for 'why is this site blocked?', 'which list blocks "
        "ads.example.com?' or 'would this name be blocked for the guest view?'."
    ),
    args_model=FindBlocklistMatchesArgs,
    category="dns",
    module="core.dns",
)
async def find_blocklist_matches(
    db: AsyncSession, user: User, args: FindBlocklistMatchesArgs
) -> dict[str, Any]:
    try:
        res = await match_domain(
            db,
            args.domain,
            group_id=uuid.UUID(args.group_id) if args.group_id else None,
            view_id=uuid.UUID(args.view_id) if args.view_id else None,
        )
    except ValueError:
        return {"error": "not a blocklist-able name (needs at least two labels)"}
    return {
        "domain": res.domain,
        "effective": res.effective,
        "matches": [
            {**vars(m), "list_id": str(m.list_id), "entry_id": str(m.entry_id)} for m in res.matches
        ],
        "exceptions": [
            {**vars(e), "list_id": str(e.list_id), "exception_id": str(e.exception_id)}
            for e in res.exceptions
        ],
    }


# ── list_dns_pools ────────────────────────────────────────────────────


class ListDNSPoolsArgs(BaseModel):
    search: str | None = Field(
        default=None,
        description="Substring match on pool name or record_name.",
    )
    zone_id: OptionalUuidArg = Field(default=None, description="Restrict to one zone by UUID.")
    group_id: OptionalUuidArg = Field(
        default=None, description="Restrict to one DNS server group by UUID."
    )
    enabled: bool | None = Field(default=None, description="Filter by ``enabled`` flag.")
    limit: int = Field(default=50, ge=1, le=500)


@register_tool(
    name="list_dns_pools",
    permission=("read", "manage_dns_pools"),
    description=(
        "List GSLB pools (health-checked A/AAAA target sets sharing "
        "one DNS name). Each row carries id, name, description, "
        "zone_id, record_name + record_type, ttl, enabled, "
        "hc_type / interval / threshold settings, last_checked_at, "
        "and the per-member breakdown (address / weight / enabled / "
        "last_check_state / last_check_error, plus the geo-steering "
        "serving scope: serving_cidrs + site_id — empty/null means the "
        "member is a default target served to everyone). publish_error "
        "is set when the DNS provider refused the address, so it is not "
        "served even if healthy. Use for 'is "
        "the www pool healthy?', 'which member of the api pool is "
        "down?', 'what's the TTL on the gslb pool?', or 'which datacenter "
        "does the eu client get for www?'."
    ),
    args_model=ListDNSPoolsArgs,
    category="dns",
    module="core.dns",
)
async def list_dns_pools(
    db: AsyncSession, user: User, args: ListDNSPoolsArgs
) -> list[dict[str, Any]]:
    # Eager-load members so each pool returns its full breakdown in
    # one trip — pools rarely exceed a handful of members.
    from sqlalchemy.orm import selectinload  # local import keeps the top imports lean

    stmt = select(DNSPool).options(selectinload(DNSPool.members))
    if args.search:
        like = f"%{args.search.lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(DNSPool.name).like(like),
                func.lower(DNSPool.record_name).like(like),
            )
        )
    if args.zone_id:
        stmt = stmt.where(DNSPool.zone_id == args.zone_id)
    if args.group_id:
        stmt = stmt.where(DNSPool.group_id == args.group_id)
    if args.enabled is not None:
        stmt = stmt.where(DNSPool.enabled.is_(args.enabled))
    stmt = stmt.order_by(DNSPool.name.asc()).limit(args.limit)
    rows = (await db.execute(stmt)).scalars().unique().all()
    # #7074 — a member a provider refused is not served, whatever its check says.
    errors = await member_publish_errors(db, list(rows))
    drivers = {gid: await group_drivers(db, gid) for gid in {p.group_id for p in rows}}
    return [
        {
            "id": str(p.id),
            "name": p.name,
            "description": p.description,
            "zone_id": str(p.zone_id),
            "group_id": str(p.group_id),
            "record_name": p.record_name,
            "record_type": p.record_type,
            "ttl": p.ttl,
            "ttl_warning": pool_ttl_warning(drivers[p.group_id], p.ttl),
            "enabled": p.enabled,
            "hc_type": p.hc_type,
            "hc_target_port": p.hc_target_port,
            "hc_interval_seconds": p.hc_interval_seconds,
            "hc_unhealthy_threshold": p.hc_unhealthy_threshold,
            "hc_healthy_threshold": p.hc_healthy_threshold,
            "last_checked_at": (p.last_checked_at.isoformat() if p.last_checked_at else None),
            "members": [
                {
                    "address": m.address,
                    "weight": m.weight,
                    "enabled": m.enabled,
                    "last_check_state": m.last_check_state,
                    "last_check_at": (m.last_check_at.isoformat() if m.last_check_at else None),
                    "last_check_error": m.last_check_error,
                    "publish_error": errors.get(m.id),
                    # Geo / topology-aware steering scope (issue #530).
                    "serving_cidrs": list(m.serving_cidrs or []),
                    "site_id": str(m.site_id) if m.site_id else None,
                }
                for m in p.members
            ],
        }
        for p in rows
    ]


# ── list_dns_views ────────────────────────────────────────────────────


class ListDNSViewsArgs(BaseModel):
    search: str | None = Field(default=None, description="Substring match on view name.")
    group_id: OptionalUuidArg = Field(
        default=None, description="Restrict to one DNS server group by UUID."
    )
    limit: int = Field(default=50, ge=1, le=500)


@register_tool(
    name="list_dns_views",
    permission=("read", "dns_group"),
    description=(
        "List split-horizon DNS views — different clients see "
        "different zone data. Each row carries id, name, "
        "description, group_id, match_clients (CIDR/ACL list), "
        "match_destinations, recursion flag, evaluation order, and "
        "any per-view allow_query / allow_query_cache overrides, and the "
        "view's own default forwarders (forwarders / forward_policy / "
        "forward_transport / forward_tls_hostname; null forwarders inherit "
        "the group's), and rebinding protection (deny_answer_private, "
        "deny_answer_ranges, deny_answer_except_from; null ranges = the built-in "
        "private-address preset). "
        "Use for 'which views does the corp group have?' or 'what "
        "clients does the internal view match?'."
    ),
    args_model=ListDNSViewsArgs,
    category="dns",
    module="core.dns",
)
async def list_dns_views(
    db: AsyncSession, user: User, args: ListDNSViewsArgs
) -> list[dict[str, Any]]:
    stmt = select(DNSView)
    if args.search:
        stmt = stmt.where(func.lower(DNSView.name).like(f"%{args.search.lower()}%"))
    if args.group_id:
        stmt = stmt.where(DNSView.group_id == args.group_id)
    stmt = stmt.order_by(DNSView.order.asc(), DNSView.name.asc()).limit(args.limit)
    rows = (await db.execute(stmt)).scalars().all()
    return [
        {
            "id": str(v.id),
            "name": v.name,
            "description": v.description,
            "group_id": str(v.group_id),
            "match_clients": v.match_clients,
            "match_destinations": v.match_destinations,
            "recursion": v.recursion,
            "order": v.order,
            "allow_query": v.allow_query,
            "allow_query_cache": v.allow_query_cache,
            "forwarders": v.forwarders,
            "forward_policy": v.forward_policy,
            "forward_transport": v.forward_transport,
            "forward_tls_hostname": v.forward_tls_hostname,
            "deny_answer_private": v.deny_answer_private,
            "deny_answer_ranges": v.deny_answer_ranges,
            "deny_answer_except_from": v.deny_answer_except_from,
        }
        for v in rows
    ]


class FindZoneDNSSECInfoArgs(BaseModel):
    zone_id: uuid.UUID = Field(
        description="UUID of the dns_zone row to inspect.",
    )


@register_tool(
    name="find_zone_dnssec_info",
    honours_token_binding=True,
    permission=("read", "dns_zone"),
    description=(
        "Return the DNSSEC posture of one DNS zone: ``dnssec_enabled`` "
        "flag, the list of DS records (key tag, algorithm, digest "
        "type, digest — formatted for parent-registrar paste), and "
        "the ``dnssec_synced_at`` timestamp the agent last reported. "
        "When enabled but ``dnssec_synced_at`` is null the zone is "
        "mid-signing or the agent hasn't reported back yet. Use this "
        "to answer 'is example.com signed?' or 'give me the DS "
        "records to paste into the registrar'. Read-only — the "
        "matching ``propose_sign_zone_dnssec`` write is deferred."
    ),
    args_model=FindZoneDNSSECInfoArgs,
    category="dns",
    module="core.dns",
)
async def find_zone_dnssec_info(
    db: AsyncSession, user: User, args: FindZoneDNSSECInfoArgs
) -> dict[str, Any]:
    from app.models.dns import DNSKey, dnssec_algorithm_name  # noqa: PLC0415

    zone = await db.get(DNSZone, args.zone_id)
    if zone is None or not token_allows_zone(user, zone.id):
        return {"error": "DNS zone not found", "zone_id": str(args.zone_id)}
    from app.services.dns.dnssec_signers import (  # noqa: PLC0415
        signing_server_count,
        unmanaged_signing_group_ids,
    )

    keys = (await db.execute(select(DNSKey).where(DNSKey.zone_id == zone.id))).scalars().all()
    signers = await signing_server_count(db, zone.group_id)
    unmanaged = bool(await unmanaged_signing_group_ids(db, {zone.group_id}))
    return {
        "zone_id": str(zone.id),
        "name": zone.name,
        "dnssec_enabled": zone.dnssec_enabled,
        # #1762 — signed on a group whose servers each sign with their own
        # keys: the DS shown is one server's, and the others' do not match it.
        "dnssec_multi_signer": bool(zone.dnssec_enabled) and signers > 1,
        "signing_servers": signers,
        # The group runs the agentless Technitium API driver: SpatiumDDI will
        # not sign or re-sign here, so do not propose it. With dnssec_enabled,
        # the zone was signed before that and is not kept signed.
        "signing_unmanaged": unmanaged,
        "dnssec_unmanaged_warning": bool(zone.dnssec_enabled) and unmanaged,
        "dnssec_policy_id": (str(zone.dnssec_policy_id) if zone.dnssec_policy_id else None),
        "dnssec_ds_records": zone.dnssec_ds_records,
        "dnssec_synced_at": (zone.dnssec_synced_at.isoformat() if zone.dnssec_synced_at else None),
        "last_serial": zone.last_serial,
        "keys": [
            {
                "key_tag": k.key_tag,
                "key_type": k.key_type,
                "algorithm": k.algorithm,
                "algorithm_name": dnssec_algorithm_name(k.algorithm),
                "state": k.state,
                "ds_records": k.ds_records or [],
            }
            for k in keys
        ],
    }


class FindDNSRateLimitSettingsArgs(BaseModel):
    group_id: uuid.UUID | None = Field(
        default=None,
        description="UUID of a dns_server_group to inspect. Omit for all groups.",
    )


@register_tool(
    name="find_dns_rate_limit_settings",
    permission=("read", "dns_group"),
    description=(
        "Return the BIND9 Response Rate Limiting (RRL) + amplification "
        "defense posture for one DNS server group (or all groups when "
        "group_id is omitted): whether RRL is enabled, responses-per-second "
        "/ window / slip / qps-scale, the exempt-clients list, log-only "
        "(dry-run) mode, and the amplification knobs (minimal-responses, "
        "tcp-clients, clients-per-query, max-clients-per-query). Use this to "
        "answer 'is rate limiting on for the prod DNS group?' or 'what's the "
        "RRL responses-per-second?'. Read-only."
    ),
    args_model=FindDNSRateLimitSettingsArgs,
    category="dns",
    module="core.dns",
)
async def find_dns_rate_limit_settings(
    db: AsyncSession, user: User, args: FindDNSRateLimitSettingsArgs
) -> dict[str, Any]:
    # LEFT JOIN from the group: a DNSServerOptions row is created lazily (on
    # first GET/PUT of options), so an inner join would silently omit any
    # group that hasn't materialised one yet. Those groups report the model
    # defaults (RRL off) — which is their effective posture.
    stmt = select(DNSServerGroup, DNSServerOptions).outerjoin(
        DNSServerOptions, DNSServerOptions.group_id == DNSServerGroup.id
    )
    if args.group_id is not None:
        stmt = stmt.where(DNSServerGroup.id == args.group_id)
    rows = (await db.execute(stmt)).all()

    def _defaulted(g: DNSServerGroup, o: DNSServerOptions | None) -> dict[str, Any]:
        if o is None:
            return {
                "group_id": str(g.id),
                "group_name": g.name,
                "options_row_exists": False,
                "rrl_enabled": False,
                "rrl_responses_per_second": 15,
                "rrl_window": 15,
                "rrl_slip": 2,
                "dnstap": None,
                "rrl_qps_scale": None,
                "rrl_exempt_clients": [],
                "rrl_log_only": False,
                "minimal_responses": False,
                "tcp_clients": None,
                "clients_per_query": None,
                "max_clients_per_query": None,
                "recursive_clients": None,
                "serve_stale_enabled": False,
                "stale_answer_ttl": None,
                "max_stale_ttl": None,
                "ixfr_from_differences": None,
                "max_journal_size": None,
                "notify_defer": None,
                "stale_refresh_time": None,
                "max_recursion_queries": None,
                "max_query_count": None,
                "allow_update_forwarding": [],
                "dnsdist_enabled": False,
                "dnsdist_max_qps_per_client": None,
                "dnsdist_action": "truncate",
                "dnsdist_dynblock_qps": None,
                "dnsdist_dynblock_seconds": 60,
            }
        return {
            "group_id": str(g.id),
            "group_name": g.name,
            "options_row_exists": True,
            "dnstap": o.dnstap,
            "rrl_enabled": o.rrl_enabled,
            "rrl_responses_per_second": o.rrl_responses_per_second,
            "rrl_window": o.rrl_window,
            "rrl_slip": o.rrl_slip,
            "rrl_qps_scale": o.rrl_qps_scale,
            "rrl_exempt_clients": o.rrl_exempt_clients or [],
            "rrl_log_only": o.rrl_log_only,
            "minimal_responses": o.minimal_responses,
            "tcp_clients": o.tcp_clients,
            "clients_per_query": o.clients_per_query,
            "max_clients_per_query": o.max_clients_per_query,
            "recursive_clients": o.recursive_clients,
            "serve_stale_enabled": o.serve_stale_enabled,
            "stale_answer_ttl": o.stale_answer_ttl,
            "max_stale_ttl": o.max_stale_ttl,
            "ixfr_from_differences": o.ixfr_from_differences,
            "max_journal_size": o.max_journal_size,
            "notify_defer": o.notify_defer,
            "stale_refresh_time": o.stale_refresh_time,
            "max_recursion_queries": o.max_recursion_queries,
            "max_query_count": o.max_query_count,
            "allow_update_forwarding": list(o.allow_update_forwarding or []),
            "dnsdist_enabled": o.dnsdist_enabled,
            "dnsdist_max_qps_per_client": o.dnsdist_max_qps_per_client,
            "dnsdist_action": o.dnsdist_action,
            "dnsdist_dynblock_qps": o.dnsdist_dynblock_qps,
            "dnsdist_dynblock_seconds": o.dnsdist_dynblock_seconds,
        }

    groups = [_defaulted(g, o) for g, o in rows]
    return {"count": len(groups), "groups": groups}


class FindZoneDriftArgs(BaseModel):
    zone_id: uuid.UUID = Field(
        description="UUID of the dns_zone to check for per-server config drift.",
    )


@register_tool(
    name="find_dns_zone_drift",
    outbound=True,
    outbound_scope="dns:write",
    honours_token_binding=True,
    permission=("read", "dns_record"),
    description=(
        "Per-server config-drift report for one DNS zone (#61): AXFRs / "
        "pulls the live zone from every server in the zone's group and "
        "diffs it against the SpatiumDDI DB source of truth. Returns, per "
        "server, how many records are 'extra on the server' (a manual "
        "change made directly on the host), 'missing on the server' (DB "
        "rows the server isn't serving), and in-sync — plus a sample of the "
        "drifting records. A value change shows as a missing+extra pair. "
        "Each server's `status` is 'ok' only when the zone transferred, "
        "nothing is missing or extra and it is not below the zone's serial; "
        "'syncing' = the zone changed under two minutes ago and the server "
        "has not caught up yet; 'behind' = transferred but saved records are "
        "missing or the server is below the zone's serial; 'drift' = not "
        "behind, but carries records SpatiumDDI does not hold (or differs in "
        "a way DNS views can explain); 'error' / 'unsupported' = the transfer "
        "failed or cannot be done (no diff). `reason` says why. "
        "Use to answer 'is example.com drifting?' or 'did someone edit "
        "records directly on the BIND9 host?'. Read-only."
    ),
    args_model=FindZoneDriftArgs,
    category="dns",
    module="core.dns",
)
async def find_dns_zone_drift(
    db: AsyncSession, user: User, args: FindZoneDriftArgs
) -> dict[str, Any]:
    from app.services.dns.drift import compute_zone_drift  # noqa: PLC0415

    # As the REST drift route (#3073): the zone, its records, and the group's
    # servers the report is broken down by.
    if (denied := _missing_read(user, "dns_zone", "dns_record", "dns_group")) is not None:
        return denied
    zone = await db.get(DNSZone, args.zone_id)
    if zone is None or not token_allows_zone(user, zone.id):
        return {"error": "DNS zone not found", "zone_id": str(args.zone_id)}
    report = await compute_zone_drift(db, group_id=zone.group_id, zone=zone)
    return {
        "zone_id": report.zone_id,
        "name": report.zone_name,
        "db_record_count": report.db_record_count,
        "servers": [
            {
                "server_name": s.server_name,
                "driver": s.driver,
                "status": s.status,
                "error": s.error,
                "reason": s.reason,
                "current_serial": s.current_serial,
                "target_serial": s.target_serial,
                "in_sync": s.in_sync,
                "drift_count": s.drift_count,
                "extra_on_server": [
                    f"{r.name} {r.record_type} {r.value}" for r in s.extra_on_server[:20]
                ],
                "missing_on_server": [
                    f"{r.name} {r.record_type} {r.value}" for r in s.missing_on_server[:20]
                ],
            }
            for s in report.servers
        ],
    }


class ListDNSSECPoliciesArgs(BaseModel):
    pass


@register_tool(
    name="list_dnssec_policies",
    permission=("read", "dns_group"),
    description=(
        "List the DNSSEC signing policies operators can attach to BIND9 "
        "zones (issue #49): name, algorithm, NSEC3 settings, and KSK/ZSK "
        "lifetimes. The built-in 'default' policy always exists. Use this "
        "to answer 'what DNSSEC policies are available?' or 'what algorithm "
        "does policy X use?'. Read-only."
    ),
    args_model=ListDNSSECPoliciesArgs,
    category="dns",
    module="core.dns",
)
async def list_dnssec_policies(
    db: AsyncSession, user: User, args: ListDNSSECPoliciesArgs
) -> dict[str, Any]:
    from app.models.dns import DNSSECPolicy  # noqa: PLC0415

    rows = (await db.execute(select(DNSSECPolicy).order_by(DNSSECPolicy.name))).scalars().all()
    return {
        "policies": [
            {
                "id": str(p.id),
                "name": p.name,
                "is_builtin": p.is_builtin,
                "algorithm": p.algorithm,
                "ksk_lifetime_days": p.ksk_lifetime_days,
                "zsk_lifetime_days": p.zsk_lifetime_days,
                "nsec3": p.nsec3,
                "nsec3_iterations": p.nsec3_iterations,
                "nsec3_salt_length": p.nsec3_salt_length,
                "nsec3_optout": p.nsec3_optout,
            }
            for p in rows
        ]
    }


class FindDNSQueryStatsArgs(BaseModel):
    server_id: OptionalUuidArg = Field(
        default=None,
        description="Filter to one DNS server UUID. Omit for every server.",
    )
    window_minutes: int = Field(
        default=15,
        ge=1,
        le=1440,
        description="Trailing window to summarise (default 15 min, max 24 h).",
    )


@register_tool(
    name="find_dns_query_stats",
    permission=("read", "dns_group"),
    description=(
        "Per-server DNS query stats over a trailing window from "
        "dns_metric_sample (the same rcode counters the NXDOMAIN-spike / "
        "query-rate-spike alerts use): total queries, NOERROR / NXDOMAIN / "
        "SERVFAIL counts, and the NXDOMAIN ratio %. Use to answer 'is any "
        "DNS server spiking?', 'what's the NXDOMAIN rate right now?', or to "
        "triage a query-anomaly alert. Read-only; empty for servers with no "
        "metric samples (non-agent / no traffic)."
    ),
    args_model=FindDNSQueryStatsArgs,
    category="dns",
    module="core.dns",
)
async def find_dns_query_stats(
    db: AsyncSession, user: User, args: FindDNSQueryStatsArgs
) -> list[dict[str, Any]]:
    from datetime import UTC, datetime, timedelta  # noqa: PLC0415

    from app.models.dns import DNSServer  # noqa: PLC0415
    from app.models.metrics import DNSMetricSample  # noqa: PLC0415

    since = datetime.now(UTC) - timedelta(minutes=args.window_minutes)
    stmt = (
        select(
            DNSMetricSample.server_id,
            func.sum(DNSMetricSample.queries_total).label("q"),
            func.sum(DNSMetricSample.noerror).label("ne"),
            func.sum(DNSMetricSample.nxdomain).label("nx"),
            func.sum(DNSMetricSample.servfail).label("sf"),
        )
        .where(DNSMetricSample.bucket_at >= since)
        .group_by(DNSMetricSample.server_id)
    )
    if args.server_id:
        stmt = stmt.where(DNSMetricSample.server_id == args.server_id)
    rows = (await db.execute(stmt)).all()
    if not rows:
        return []
    names = {
        sid: name
        for sid, name in (
            await db.execute(
                select(DNSServer.id, DNSServer.name).where(
                    DNSServer.id.in_([r.server_id for r in rows])
                )
            )
        ).all()
    }
    out: list[dict[str, Any]] = []
    for r in rows:
        q = int(r.q or 0)
        nx = int(r.nx or 0)
        out.append(
            {
                "server_id": str(r.server_id),
                "server_name": names.get(r.server_id),
                "window_minutes": args.window_minutes,
                "queries_total": q,
                "noerror": int(r.ne or 0),
                "nxdomain": nx,
                "servfail": int(r.sf or 0),
                "nxdomain_ratio_pct": round(nx / q * 100, 1) if q > 0 else 0.0,
            }
        )
    out.sort(key=lambda d: d["nxdomain_ratio_pct"], reverse=True)
    return out


# ── find_dns_queries (issue #914) ─────────────────────────────────────


class FindDNSQueriesArgs(BaseModel):
    client_ip: str | None = Field(
        default=None,
        description="Client IP: a whole address, a CIDR, or a leading part (e.g. 10.1.).",
    )
    qname_contains: str | None = Field(
        default=None, max_length=255, description="Substring match on the queried name."
    )
    qtype: str | None = Field(default=None, max_length=16, description="e.g. A, AAAA, MX, PTR.")
    rcode: str | None = Field(
        default=None,
        max_length=16,
        description=(
            "Exact outcome: NOERROR, NXDOMAIN, REFUSED, SERVFAIL. Pass "
            "UNKNOWN for queries whose outcome was never recorded."
        ),
    )
    view: str | None = Field(
        default=None,
        max_length=255,
        description="Exact DNS view name (split-horizon), as listed on the server group.",
    )
    server_id: str | None = Field(default=None, description="Filter to one DNS server UUID.")
    group_id: str | None = Field(
        default=None,
        description=(
            "Filter to every server in one DNS server group (UUID). Omit both "
            "server_id and group_id to search every server you can read."
        ),
    )
    minutes: int = Field(
        default=60, ge=1, le=1440, description="Trailing window (the log is pruned at 24 h)."
    )
    limit: int = Field(default=50, ge=1, le=500)


@register_tool(
    name="find_dns_queries",
    permission=("read", "server"),
    description=(
        "Individual DNS queries a client made, newest first, WITH what it "
        "was told back (issue #914): rcode plus the answer count, so "
        "NXDOMAIN, REFUSED, SERVFAIL and an empty NOERROR (NODATA) are "
        "distinguishable. Use for 'this machine cannot reach X' — no row "
        "at all means the query never arrived (look at the resolver "
        "config, DHCP option 6 or a firewall), NOERROR means it is not "
        "DNS. rcode is null when the server group has response logging "
        "off; null means UNRECORDED, never success. Requires query "
        "logging on an agent-managed BIND9 / PowerDNS group; the log "
        "holds 24 h. Scope with server_id or group_id (every server in "
        "that group); omit both to search every server, which is what "
        "you want when a load balancer spreads a client's queries "
        "across a group. Each row names the server that logged it."
    ),
    args_model=FindDNSQueriesArgs,
    category="dns",
    module="core.dns",
)
async def find_dns_queries(
    db: AsyncSession, user: User, args: FindDNSQueriesArgs
) -> list[dict[str, Any]]:
    from datetime import UTC, datetime, timedelta  # noqa: PLC0415

    from app.services.logs.agent_logs import (  # noqa: PLC0415
        InvalidLogFilter,
        LogScopeError,
        include_orphaned_logs,
        log_row_server_name,
        resolve_dns_log_servers,
        search_dns_queries,
    )

    client_ip = args.client_ip
    # A UUID column comparison raises a DBAPIError on anything that is not
    # one, and the likeliest wrong value here is a server or group NAME the
    # model read off another tool's output — so answer the question instead
    # of 500ing, exactly as the client_ip guard above does.
    scope: dict[str, uuid.UUID | None] = {"server_id": None, "group_id": None}
    for key in ("server_id", "group_id"):
        raw = getattr(args, key)
        if raw:
            try:
                scope[key] = uuid.UUID(raw.strip())
            except ValueError:
                return [{"result": f"{raw!r} is not a {key.removesuffix('_id')} UUID"}]
    # The same server resolution the REST route uses (#2120): the filter is
    # intersected with the servers the caller may read.
    try:
        servers = await resolve_dns_log_servers(db, user, **scope)
    except LogScopeError as exc:
        return [{"result": exc.detail}]
    names = {s.id: s.name for s in servers}
    try:
        rows = await search_dns_queries(
            db,
            list(names),
            since=datetime.now(UTC) - timedelta(minutes=args.minutes),
            client_ip=client_ip,
            qname_contains=args.qname_contains,
            qtype=args.qtype,
            rcode=args.rcode,
            view=args.view,
            limit=args.limit,
            include_orphans=include_orphaned_logs(user, **scope),
        )
    except InvalidLogFilter as exc:
        return [{"result": exc.detail}]
    return [
        {
            "ts": r.ts.isoformat(),
            "server_id": str(r.server_id) if r.server_id else None,
            "server_name": log_row_server_name(r.server_id, r.server_name, names),
            "client_ip": str(r.client_ip) if r.client_ip is not None else None,
            "qname": r.qname,
            "qtype": r.qtype,
            "view": r.view,
            # Spelled out rather than left null so a consumer cannot read
            # "no key" as "fine" — the one mistake this field exists to
            # stop (issue #914).
            "rcode": r.rcode or "UNKNOWN (response logging off for this group)",
            "answer_count": r.answer_count,
            # #4730 — how many queries this row stands for (the log may be a
            # 1-in-N sample); sum it, don't count rows.
            "sample_weight": r.sample_weight,
        }
        for r in rows
    ]


# Silence false-positive on lifted imports — Python pulls them in at
# module load, but the linters want at-least-one referent in module
# scope.
_ = (DNSPoolMember, DNSServerGroup)


class FindZoneUpdateAclsArgs(BaseModel):
    zone_id: uuid.UUID = Field(description="UUID of the DNS zone to inspect.")


@register_tool(
    name="find_zone_update_acls",
    honours_token_binding=True,
    permission=("read", "dns_zone"),
    description=(
        "Return a DNS zone's dynamic-update (RFC 2136) ACL (issue #641): "
        "whether ``dynamic_update_enabled`` is on, the ordered list of "
        "authorized writers (each identified by a TSIG key NAME or a "
        "source IP/CIDR — secrets are never returned), and what the "
        "zone's DNS backend can express (``caps``). Use this to answer "
        "'who can send dynamic updates to example.com?' or 'is the DC "
        "allowed to register records in this zone?'. Read-only — the "
        "matching ``propose_set_zone_update_acl`` write sets the ACL."
    ),
    args_model=FindZoneUpdateAclsArgs,
    category="dns",
    module="dns.dynamic_update_acl",
)
async def find_zone_update_acls(
    db: AsyncSession, user: User, args: FindZoneUpdateAclsArgs
) -> dict[str, Any]:
    from app.api.v1.dns.router import (  # noqa: PLC0415
        _effective_dynamic_update_caps,
        _group_driver_names,
    )

    # As the REST route (#3073): the ACL names the group's TSIG keys.
    if (denied := _missing_read(user, "dns_zone", "dns_group")) is not None:
        return denied
    zone = await db.get(DNSZone, args.zone_id)
    if zone is None or not token_allows_zone(user, zone.id):
        return {"error": "DNS zone not found", "zone_id": str(args.zone_id)}
    driver_names = await _group_driver_names(db, zone.group_id)
    caps = _effective_dynamic_update_caps(driver_names)
    rows = (
        await db.execute(
            select(DNSZoneUpdateAcl, DNSTSIGKey.name)
            .outerjoin(DNSTSIGKey, DNSZoneUpdateAcl.tsig_key_id == DNSTSIGKey.id)
            .where(DNSZoneUpdateAcl.zone_id == zone.id)
            .order_by(DNSZoneUpdateAcl.seq)
        )
    ).all()
    return {
        "zone_id": str(zone.id),
        "name": zone.name,
        "dynamic_update_enabled": zone.dynamic_update_enabled,
        **(
            {
                "windows_note": (
                    "dynamic_update_enabled is what SpatiumDDI was asked, not what the "
                    "Windows DNS server does: with it false the server may still accept "
                    "updates from its domain. The zone's Dynamic Updates dialog shows "
                    "the server's own setting."
                )
            }
            if "windows_dns" in driver_names
            else {}
        ),
        "driver_names": driver_names,
        "caps": {
            "supports_ip_acl": caps.supports_ip_acl,
            "supports_tsig_acl": caps.supports_tsig_acl,
            "supports_name_scoping": caps.supports_name_scoping,
            "supports_per_type": caps.supports_per_type,
            "coarse_enum_only": caps.coarse_enum_only,
        },
        "entries": [
            {
                "seq": acl.seq,
                "action": acl.action,
                "match_kind": acl.match_kind,
                "ip_cidr": acl.ip_cidr,
                "tsig_key_name": key_name,
                "name_scope": acl.name_scope,
                "name_pattern": acl.name_pattern,
                "record_types": acl.record_types,
            }
            for acl, key_name in rows
        ],
    }


@register_tool(
    name="propose_set_zone_update_acl",
    permission=("write", "dns_zone"),
    description=(
        "Propose setting a DNS zone's dynamic-update (RFC 2136) ACL "
        "(issue #641) — a full ordered replace of who may send DDNS "
        "updates (by TSIG key id or source IP/CIDR), optionally flipping "
        "``dynamic_update_enabled``. Preview/apply: the model proposes, "
        "the operator clicks Approve. Security-sensitive (authorizes "
        "third-party writers to a zone), so this is disabled by default."
    ),
    args_model=SetZoneUpdateAclArgs,
    category="dns",
    writes=False,  # The propose tool itself is read-only; apply is the write.
    default_enabled=False,
    module="dns.dynamic_update_acl",
)
async def propose_set_zone_update_acl(
    db: AsyncSession, user: User, args: SetZoneUpdateAclArgs
) -> dict[str, Any]:
    from app.services.ai.tools.proposals import _propose_via  # noqa: PLC0415

    return await _propose_via(db=db, user=user, operation_name="set_zone_update_acl", args=args)


class FindDnsGroupOptionsArgs(BaseModel):
    group_id: uuid.UUID = Field(description="UUID of the DNS server group.")


@register_tool(
    name="find_dns_group_options",
    permission=("read", "dns_group"),
    description=(
        "Return a DNS server group's options (#4429), the same answer as the "
        "REST ``GET /dns/groups/{id}/options``: forwarders and forward policy, "
        "recursion, DNSSEC validation mode, trust-anchor telemetry, the query / "
        "transfer / notify ACLs "
        "(allow-query, allow-query-cache, allow-transfer, allow-notify, "
        "also-notify, blackhole, allow-update-forwarding), query logging, RRL, encrypted transports, "
        "and its trust anchors, plus warnings for stored values a server in "
        "the group will not apply. A group with no stored options row answers "
        "with the defaults. Read-only — ``propose_update_dns_group_options`` "
        "is the matching write."
    ),
    args_model=FindDnsGroupOptionsArgs,
    category="dns",
    module="core.dns",
)
async def find_dns_group_options(
    db: AsyncSession, user: User, args: FindDnsGroupOptionsArgs
) -> dict[str, Any]:
    from app.api.v1.dns import router as dns_router  # noqa: PLC0415

    if await db.get(DNSServerGroup, args.group_id) is None:
        return {"error": "DNS server group not found", "group_id": str(args.group_id)}
    opts = await dns_router._load_options(args.group_id, db)  # noqa: SLF001
    stored = opts is not None
    if opts is None:
        opts = dns_router._default_options(args.group_id)  # noqa: SLF001
    out = await dns_router._options_response(db, args.group_id, opts)  # noqa: SLF001
    if not stored:
        out.id = None
    return out.model_dump(mode="json")


class FindDnsTrustAnchorsArgs(BaseModel):
    group_id: uuid.UUID | None = Field(
        default=None, description="Filter to one DNS server group UUID. Omit for every group."
    )


@register_tool(
    name="find_dns_trust_anchors",
    permission=("read", "dns_group"),
    description=(
        "List DNSSEC trust anchors (#4429) per DNS server group: zone, "
        "algorithm, key tag, public key, whether it is an initial-key (RFC "
        "5011) or static anchor, and when it was added. Only BIND9 groups "
        "apply them. Use this to answer 'does the corp group trust the "
        "internal zone's key?'. Read-only — ``propose_add_dns_trust_anchor`` "
        "and ``propose_delete_dns_trust_anchor`` are the matching writes."
    ),
    args_model=FindDnsTrustAnchorsArgs,
    category="dns",
    module="core.dns",
)
async def find_dns_trust_anchors(
    db: AsyncSession, user: User, args: FindDnsTrustAnchorsArgs
) -> list[dict[str, Any]]:
    from app.models.dns import DNSTrustAnchor  # noqa: PLC0415

    stmt = (
        select(DNSTrustAnchor, DNSServerOptions.group_id)
        .join(DNSServerOptions, DNSTrustAnchor.server_options_id == DNSServerOptions.id)
        .order_by(DNSServerOptions.group_id, DNSTrustAnchor.zone_name, DNSTrustAnchor.key_tag)
    )
    if args.group_id is not None:
        stmt = stmt.where(DNSServerOptions.group_id == args.group_id)
    return [
        {
            "id": str(a.id),
            "group_id": str(group_id),
            "zone_name": a.zone_name,
            "algorithm": a.algorithm,
            "key_tag": a.key_tag,
            "public_key": a.public_key,
            "is_initial_key": a.is_initial_key,
            "added_at": a.added_at.isoformat() if a.added_at else None,
        }
        for a, group_id in (await db.execute(stmt)).all()
    ]


@register_tool(
    name="propose_update_dns_group_options",
    permission=("write", "dns_group"),
    description=(
        "Propose changing a DNS server group's options (#4429): ACLs, "
        "forwarders, recursion, DNSSEC validation, logging, RRL, encrypted "
        "transports. Only the fields you set change; list a nullable field in "
        "``clear`` to return it to its default. It goes through the same "
        "per-driver refusals as the REST PUT. Preview/apply: the model "
        "proposes, the operator clicks Approve. Group-wide and superadmin-only, "
        "so this is disabled by default."
    ),
    args_model=UpdateDnsGroupOptionsArgs,
    category="dns",
    writes=False,  # The propose tool itself is read-only; apply is the write.
    default_enabled=False,
    module="core.dns",
)
async def propose_update_dns_group_options(
    db: AsyncSession, user: User, args: UpdateDnsGroupOptionsArgs
) -> dict[str, Any]:
    from app.services.ai.tools.proposals import _propose_via  # noqa: PLC0415

    return await _propose_via(
        db=db, user=user, operation_name="update_dns_group_options", args=args
    )


@register_tool(
    name="propose_add_dns_trust_anchor",
    permission=("write", "dns_group"),
    description=(
        "Propose adding a DNSSEC trust anchor to a BIND9 DNS server group "
        "(#4429). The root zone must be an initial-key anchor. Preview/apply: "
        "the model proposes, the operator clicks Approve. A trust anchor decides "
        "what the group's resolvers validate against and is superadmin-only, "
        "so this is disabled by default."
    ),
    args_model=AddDnsTrustAnchorArgs,
    category="dns",
    writes=False,  # The propose tool itself is read-only; apply is the write.
    default_enabled=False,
    module="core.dns",
)
async def propose_add_dns_trust_anchor(
    db: AsyncSession, user: User, args: AddDnsTrustAnchorArgs
) -> dict[str, Any]:
    from app.services.ai.tools.proposals import _propose_via  # noqa: PLC0415

    return await _propose_via(db=db, user=user, operation_name="add_dns_trust_anchor", args=args)


@register_tool(
    name="propose_delete_dns_trust_anchor",
    permission=("write", "dns_group"),
    description=(
        "Propose deleting a DNSSEC trust anchor from a DNS server group "
        "(#4429), by the anchor id ``find_dns_trust_anchors`` returns. Refused "
        "for the last anchor of a group validating with ``yes``. Preview/apply: "
        "the model proposes, the operator clicks Approve. Superadmin-only, so "
        "this is disabled by default."
    ),
    args_model=DeleteDnsTrustAnchorArgs,
    category="dns",
    writes=False,  # The propose tool itself is read-only; apply is the write.
    default_enabled=False,
    module="core.dns",
)
async def propose_delete_dns_trust_anchor(
    db: AsyncSession, user: User, args: DeleteDnsTrustAnchorArgs
) -> dict[str, Any]:
    from app.services.ai.tools.proposals import _propose_via  # noqa: PLC0415

    return await _propose_via(db=db, user=user, operation_name="delete_dns_trust_anchor", args=args)


class FindDNSEncryptedTransportsArgs(BaseModel):
    group_id: str | None = Field(
        default=None,
        description="Filter to one DNS server group UUID. Omit for every group.",
    )


@register_tool(
    name="find_dns_encrypted_transports",
    permission=("read", "dns_group"),
    description=(
        "Report which DNS server groups serve DNS-over-TLS (DoT) or "
        "DNS-over-HTTPS (DoH) to clients (and DNS-over-QUIC, DoQ, on "
        "Technitium groups), and which forward to their "
        "upstream resolvers over TLS instead of plaintext port 53 "
        "(issue #50). Returns per group: the listener toggles + ports + "
        "DoH URL path, whether a usable TLS certificate is actually linked "
        "(a listener without one silently degrades to Do53), and the "
        "upstream transport with its verification hostname. That transport "
        "covers the group's own resolver forwarders only: a conditional "
        "forward zone carries its own (see list_dns_zones, #2121). Use this to "
        "answer 'is encrypted DNS on?', 'what port is DoH on?', 'are we "
        "still forwarding in cleartext?', or 'why isn't DoT working?'. "
        "Read-only; never returns certificate or key material. The "
        "certificate's name needs read on the certificate store, else "
        "``withheld``."
    ),
    args_model=FindDNSEncryptedTransportsArgs,
    category="dns",
    module="core.dns",
)
async def find_dns_encrypted_transports(
    db: AsyncSession, user: User, args: FindDNSEncryptedTransportsArgs
) -> dict[str, Any]:
    from app.models.appliance import ApplianceCertificate  # noqa: PLC0415

    # Resolve the cert in the SAME query — one round-trip regardless of how
    # many groups exist, on the LLM's synchronous request path. Only the
    # name + a usability flag are selected: the row also carries an
    # encrypted private key, and an LLM surface has no business paging it.
    # The gate is read on DNS groups; a certificate's name needs the read the
    # certificate store's own routes take.
    names_certs = tool_permission_allows(user, ("read", ("certificate_store", "appliance")))

    stmt = (
        select(
            DNSServerOptions,
            DNSServerGroup,
            ApplianceCertificate.name,
            ApplianceCertificate.cert_pem.isnot(None),
        )
        .join(DNSServerGroup, DNSServerGroup.id == DNSServerOptions.group_id)
        .outerjoin(
            ApplianceCertificate,
            ApplianceCertificate.id == DNSServerOptions.tls_certificate_id,
        )
    )
    if args.group_id:
        try:
            stmt = stmt.where(DNSServerOptions.group_id == uuid.UUID(args.group_id))
        except ValueError:
            return {"error": f"group_id is not a valid UUID: {args.group_id}"}

    rows = (await db.execute(stmt.order_by(DNSServerGroup.name))).all()

    # DoQ is served by the Technitium driver only (#741). The API refuses
    # doq_enabled on a group with any other driver, but a row stored before
    # that gate (or a server moved in later) can still carry it, so a
    # stored flag counts only when every server in the group can serve it.
    drivers_by_group: dict[uuid.UUID, set[str]] = {}
    if rows:
        for gid, driver in (
            await db.execute(
                select(DNSServer.group_id, DNSServer.driver).where(
                    DNSServer.group_id.in_([r[0].group_id for r in rows])
                )
            )
        ).all():
            drivers_by_group.setdefault(gid, set()).add(driver)

    groups: list[dict[str, Any]] = []
    for opts, group, cert_name, has_pem in rows:
        cert_usable = bool(has_pem)
        group_drivers = drivers_by_group.get(group.id, set())
        doq_capable = bool(group_drivers) and group_drivers <= {"technitium"}
        doq_wanted = bool(opts.doq_enabled) and doq_capable
        listeners_effective = cert_usable and (opts.dot_enabled or opts.doh_enabled or doq_wanted)
        groups.append(
            {
                "group_id": str(group.id),
                "group_name": group.name,
                "dot_enabled": opts.dot_enabled,
                "dot_port": opts.dot_port,
                # #3568 — zone transfers offered over the DoT listener only.
                "allow_transfer_tls_only": bool(opts.allow_transfer_tls_only),
                "doh_enabled": opts.doh_enabled,
                "doh_port": opts.doh_port,
                "doh_path": opts.doh_path,
                "doq_enabled": opts.doq_enabled,
                "doq_port": opts.doq_port,
                # Stored flag AND a driver that can serve it; False on a
                # BIND9 / PowerDNS group carrying a stale doq_enabled.
                "doq_wanted": doq_wanted,
                "tls_certificate_name": cert_name if names_certs else None,
                "tls_certificate_usable": cert_usable,
                # The honest answer to "is it actually serving?" — the agent
                # renderers skip a listener whose cert is missing rather than
                # emit a config the daemon would refuse to load.
                "listeners_effective": listeners_effective,
                "forward_transport": opts.forward_transport,
                "forward_tls_hostname": opts.forward_tls_hostname,
                "forward_tls_verify": opts.forward_tls_verify,
                "upstream_encrypted": opts.forward_transport == "tls",
            }
        )

    return {
        "groups": groups,
        "count": len(groups),
        **({} if names_certs else {"withheld": ["certificate_store"]}),
        "summary": {
            "groups_serving_encrypted": sum(1 for g in groups if g["listeners_effective"]),
            "groups_forwarding_encrypted": sum(1 for g in groups if g["upstream_encrypted"]),
            "groups_with_broken_listener": sum(
                1
                for g in groups
                if (g["dot_enabled"] or g["doh_enabled"] or g["doq_wanted"])
                and not g["tls_certificate_usable"]
            ),
        },
    }


class ListResolverPresetsArgs(BaseModel):
    """No arguments — the catalogue is small enough to return whole."""

    pass


@register_tool(
    name="list_resolver_presets",
    permission=("read", "dns_group"),
    description=(
        "List the curated public upstream DNS resolvers SpatiumDDI ships "
        "presets for — Cloudflare, Google, Quad9 and friends — with each "
        "one's IPv4/IPv6 addresses, the DoT/DoH hostname its certificate "
        "presents, and what it filters by default. Use to answer 'what is "
        "Quad9's DoT hostname?', 'which upstream blocks malware?' or "
        "'what should I put in forward_tls_hostname for 1.1.1.1?'. The "
        "hostname matters: with DoT verification on, a wrong one fails "
        "closed and the group returns SERVFAIL for every query."
    ),
    args_model=ListResolverPresetsArgs,
    category="dns",
    # Read-only, and the contents are a static table of public addresses
    # shipped with the release — nothing install-specific, nothing secret.
    default_enabled=True,
    module="core.dns",
)
async def list_resolver_presets(
    db: AsyncSession, user: User, args: ListResolverPresetsArgs
) -> dict[str, Any]:
    from app.services.dns.resolver_presets import (  # noqa: PLC0415
        all_presets,
        catalog_version,
    )

    return {
        "version": catalog_version(),
        "presets": [
            {
                "id": p.id,
                "name": p.name,
                "provider": p.provider,
                "description": p.description,
                "ipv4": list(p.ipv4),
                "ipv6": list(p.ipv6),
                "tls_hostname": p.tls_hostname,
                "filtering": p.filtering,
                "homepage": p.homepage,
            }
            for p in all_presets()
        ],
        "note": (
            "One TLS hostname applies to a whole server group, so every "
            "forwarder in a group must present the same certificate name. "
            "A brand's filtering variants do NOT share one (1.1.1.1 is "
            "cloudflare-dns.com but 1.1.1.3 is family.cloudflare-dns.com), "
            "so mixing them needs one group per variant."
        ),
    }


# ── list_blocklist_templates ──────────────────────────────────────────


class ListBlocklistTemplatesArgs(BaseModel):
    """No arguments — the built-in set is small enough to return whole."""


@register_tool(
    name="list_blocklist_templates",
    permission=("read", "dns_blocklist"),
    description=(
        "List the built-in DNS blocklist templates and one-click "
        "profiles that ship with this release — the content-filtering "
        "presets (SafeSearch enforcement, Family filter). Templates "
        "carry per-provider groups showing which search engine each "
        "rewrites and to what; profiles name the feeds and templates "
        "they apply together. Use for 'how do I force SafeSearch?', "
        "'what does the family filter turn on?' or 'which engines "
        "does SafeSearch cover?'. Applying one is a separate action "
        "in the DNS > Blocklists screen."
    ),
    args_model=ListBlocklistTemplatesArgs,
    category="dns",
    # Read-only, and the payload is a static table shipped with the
    # release: rewrite targets published by each search provider, plus
    # the ids of catalog feeds. Nothing install-specific, nothing secret.
    default_enabled=True,
    module="core.dns",
)
async def list_blocklist_templates(
    db: AsyncSession, user: User, args: ListBlocklistTemplatesArgs
) -> dict[str, Any]:
    from app.services.dns.blocklist_templates import (  # noqa: PLC0415
        all_profiles,
        all_templates,
    )

    return {
        "templates": [
            {
                "id": t.id,
                "name": t.name,
                "description": t.description,
                "category": t.category,
                "groups": [
                    {
                        "id": g.id,
                        "name": g.name,
                        "target": g.target,
                        "domain_count": len(g.domains),
                        "enabled_by_default": g.default,
                        "note": g.note,
                    }
                    for g in t.groups
                ],
            }
            for t in all_templates()
        ],
        "profiles": [
            {
                "id": p.id,
                "name": p.name,
                "description": p.description,
                "source_ids": list(p.source_ids),
                "template_ids": list(p.template_ids),
                "note": p.note,
            }
            for p in all_profiles()
        ],
        "note": (
            "Applying a profile creates the blocklists but assigns them "
            "to nothing. Scope them to the views or server groups that "
            "serve the networks you want filtered — a list left "
            "unassigned filters nobody, and one assigned everywhere "
            "filters your servers too. RPZ rewrites are a BIND9 "
            "capability: Windows, PowerDNS and the cloud DNS drivers do "
            "not enforce them."
        ),
    }


# ── find_scheduled_dns_changes (#4830) ────────────────────────────────


class FindScheduledDnsChangesArgs(BaseModel):
    zone_id: OptionalUuidArg = Field(default=None, description="Restrict to one zone (UUID).")
    group_id: OptionalUuidArg = Field(
        default=None, description="Restrict to one server group (UUID)."
    )
    record_id: OptionalUuidArg = Field(
        default=None, description="Only changes aimed at this record (UUID)."
    )
    state: str | None = Field(
        default=None,
        description="pending, running, executed, failed or cancelled. Omit for every state.",
    )
    limit: int = Field(default=100, ge=1, le=500)

    @field_validator("state")
    @classmethod
    def _v_state(cls, v: str | None) -> str | None:
        if v is None:
            return None
        from app.models.dns import SCHEDULED_CHANGE_STATES  # noqa: PLC0415

        norm = v.strip().lower()
        if norm not in SCHEDULED_CHANGE_STATES:
            raise ValueError(f"state must be one of {list(SCHEDULED_CHANGE_STATES)}")
        return norm


@register_tool(
    name="find_scheduled_dns_changes",
    honours_token_binding=True,
    permission=("read", "dns_record"),
    description=(
        "DNS record changes held until a set time: a record to be created "
        "(activated), updated, or deleted (deactivated) at scheduled_at (UTC). "
        "Each row carries the zone, the action, the record it targets, the "
        "fields it will set, its state (pending / running / executed / failed / "
        "cancelled), the outcome message, and who scheduled it. Use for 'what "
        "DNS changes are queued for tonight?', 'did the scheduled cutover run?', "
        "or 'why did that scheduled change fail?'. Changes whose zone or record "
        "is in the Trash are cancelled and listed as such. Read-only; scheduling "
        "and cancelling are done in the DNS zone view or the REST API."
    ),
    args_model=FindScheduledDnsChangesArgs,
    category="dns",
    module="core.dns",
)
async def find_scheduled_dns_changes(
    db: AsyncSession, user: User, args: FindScheduledDnsChangesArgs
) -> list[dict[str, Any]]:
    from app.models.dns import DNSScheduledChange  # noqa: PLC0415

    # Joined to the zone, which the soft-delete filter hides while it is in the
    # Trash, so a trashed zone's changes never list.
    stmt = select(DNSScheduledChange, DNSZone.name.label("zone_name")).join(
        DNSZone, DNSZone.id == DNSScheduledChange.zone_id
    )
    if args.zone_id:
        stmt = stmt.where(DNSScheduledChange.zone_id == args.zone_id)
    if args.group_id:
        stmt = stmt.where(DNSZone.group_id == args.group_id)
    if args.record_id:
        stmt = stmt.where(DNSScheduledChange.record_id == args.record_id)
    if args.state:
        stmt = stmt.where(DNSScheduledChange.state == args.state)
    zone_ids = token_zone_ids(user)
    if zone_ids is not None:
        stmt = stmt.where(DNSScheduledChange.zone_id.in_(zone_ids))
    stmt = stmt.order_by(DNSScheduledChange.scheduled_at.asc()).limit(args.limit)
    rows = (await db.execute(stmt)).all()
    return [
        {
            "id": str(r.DNSScheduledChange.id),
            "zone_id": str(r.DNSScheduledChange.zone_id),
            "zone_name": r.zone_name,
            "record_id": (
                str(r.DNSScheduledChange.record_id) if r.DNSScheduledChange.record_id else None
            ),
            "action": r.DNSScheduledChange.action,
            "record": r.DNSScheduledChange.record_label,
            "fields": r.DNSScheduledChange.payload,
            "scheduled_at": r.DNSScheduledChange.scheduled_at.isoformat(),
            "state": r.DNSScheduledChange.state,
            "result_message": r.DNSScheduledChange.result_message,
            "created_by": r.DNSScheduledChange.created_by_display,
            "finished_at": (
                r.DNSScheduledChange.finished_at.isoformat()
                if r.DNSScheduledChange.finished_at
                else None
            ),
        }
        for r in rows
    ]


# ── find_zone_templates / preview_zone_template (#2183) ───────────────


class FindZoneTemplatesArgs(BaseModel):
    search: str | None = Field(
        default=None, description="Substring match on the template id, name or category."
    )


@register_tool(
    name="find_zone_templates",
    permission=("read", "dns_zone"),
    description=(
        "List the DNS record templates an operator can apply to a zone (mail "
        "hardening, Active Directory, CAA, web ...): id, name, category, "
        "description, the parameters each takes, how many records it writes, "
        "and its version and source (the RFC the records come from). Use to "
        "answer 'which templates exist?' before preview_zone_template."
    ),
    args_model=FindZoneTemplatesArgs,
    category="dns",
    module="core.dns",
)
async def find_zone_templates(
    db: AsyncSession, user: User, args: FindZoneTemplatesArgs
) -> list[dict[str, Any]]:
    from app.services.dns.zone_templates import list_templates  # noqa: PLC0415

    needle = (args.search or "").strip().lower()
    return [
        {
            "id": t.id,
            "name": t.name,
            "category": t.category,
            "description": t.description,
            "record_count": t.max_record_count,
            "version": t.version,
            "source": t.source,
            "parameters": [
                {"key": p.key, "label": p.label, "required": p.required, "default": p.default}
                for p in t.parameters
            ],
        }
        for t in list_templates()
        if not needle or needle in f"{t.id} {t.name} {t.category}".lower()
    ]


class PreviewZoneTemplateArgs(BaseModel):
    zone_id: uuid.UUID = Field(description="UUID of the existing zone.")
    template_id: str = Field(description="A template id from find_zone_templates.")
    params: dict[str, str] = Field(default_factory=dict, description="Template parameters, by key.")


@register_tool(
    name="preview_zone_template",
    honours_token_binding=True,
    permission=("read", "dns_record"),
    description=(
        "Preview applying a record template to an existing zone. Read-only: "
        "nothing is written. Each record the template would write is "
        "classified add / present (an identical record exists) / conflict "
        "(a CNAME clash, or a second SPF / DMARC / MTA-STS / TLS-RPT record "
        "at a name that has one) / unsupported (a DNS server in the zone's "
        "group cannot carry it). Applying it is an operator action in the "
        "zone's Apply template dialog; this tool cannot apply."
    ),
    args_model=PreviewZoneTemplateArgs,
    category="dns",
    module="core.dns",
)
async def preview_zone_template(
    db: AsyncSession, user: User, args: PreviewZoneTemplateArgs
) -> dict[str, Any]:
    from fastapi import HTTPException  # noqa: PLC0415

    from app.api.v1.dns.router import (  # noqa: PLC0415
        ApplyTemplateRequest,
        _classify_template_for_zone,
        _template_preview,
    )

    zone = await db.get(DNSZone, args.zone_id)
    if zone is None or not token_allows_zone(user, args.zone_id):
        return {"error": "zone not found"}
    try:
        template, classified = await _classify_template_for_zone(
            db,
            zone,
            ApplyTemplateRequest(template_id=args.template_id, params=args.params),
            user,
        )
    except HTTPException as exc:
        return {"error": str(exc.detail)}
    return _template_preview(zone, template, classified).model_dump(mode="json")


# ── find_content_filter_services (#3298) ──────────────────────────────


class FindContentFilterServicesArgs(BaseModel):
    query: str | None = Field(
        default=None, description="Case-insensitive substring of a service id or name."
    )
    group: str | None = Field(
        default=None, description="Only services in this group (social_network, gaming, ...)."
    )
    selected_in: uuid.UUID | None = Field(
        default=None, description="A blocklist id: report which services it has selected."
    )
    limit: int = Field(default=100, ge=1, le=500)


@register_tool(
    name="find_content_filter_services",
    permission=("read", "dns_blocklist"),
    description=(
        "List the per-service content-filter catalog (YouTube, TikTok, Roblox, "
        "Discord, ...) with each service's group and domain count, and whether "
        "the optional services feed is on and when it last refreshed. Pass "
        "selected_in with a blocklist id to see which of them that list blocks. "
        "Use for 'can I block TikTok?' or 'which services does the guest list "
        "block?'. Selecting services is done in DNS > Blocklists."
    ),
    args_model=FindContentFilterServicesArgs,
    category="dns",
    # Read-only; names and counts, never the domain lists themselves.
    default_enabled=True,
    module="dns.content_filtering",
)
async def find_content_filter_services(
    db: AsyncSession, user: User, args: FindContentFilterServicesArgs
) -> dict[str, Any]:
    from app.models.dns import DNSContentFilterSelection  # noqa: PLC0415
    from app.services.dns.content_filter import get_catalog_row  # noqa: PLC0415

    row = await get_catalog_row(db)
    selected: set[str] = set()
    if args.selected_in is not None:
        selected = set(
            (
                await db.execute(
                    select(DNSContentFilterSelection.service_id).where(
                        DNSContentFilterSelection.list_id == args.selected_in
                    )
                )
            )
            .scalars()
            .all()
        )
    q = (args.query or "").strip().lower()
    items = []
    for s in sorted(row.services or [], key=lambda x: (x["group"], x["name"].lower())):
        if args.group and s["group"] != args.group:
            continue
        if q and q not in s["id"].lower() and q not in s["name"].lower():
            continue
        item = {
            "id": s["id"],
            "name": s["name"],
            "group": s["group"],
            "domain_count": len(s["domains"]) + len(s["literals"]),
        }
        if args.selected_in is not None:
            item["selected"] = s["id"] in selected
        items.append(item)
    return {
        "feed_enabled": row.enabled,
        "fetched_at": row.fetched_at.isoformat() if row.fetched_at else None,
        "last_status": row.last_status,
        "last_error": row.last_error,
        "total": len(items),
        "services": items[: args.limit],
    }
