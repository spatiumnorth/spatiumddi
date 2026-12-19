"""One chronological timeline per IP address (#4733).

A read-only union over data that is already collected, with no table of its
own: the audit rows of the address and of the DNS records published for it,
the DHCP leases (active and historic) on it, and the discovery sightings
(``ip_mac_history`` plus the address's own ``last_seen_at``).

Memory is bounded by construction. Every source runs its own query, ordered
newest-first with the shared ``(timestamp, id)`` sort key, and fetches at most
``limit + 1`` rows; the handful of per-source lists are merge-sorted in Python
and cut to ``limit``. History is therefore never loaded whole, and a page's
``next_cursor`` is the sort key of its last event, applied again as a keyset
bound by each source's query (so two events with the same timestamp are neither
repeated nor skipped).

Each source is gated by the permission that guards its own table elsewhere: a
caller only gets a source they could read on its home screen. ``allowed_sources``
decides that once, and both the REST route and the MCP tool call it.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import String, and_, cast, collate, func, literal, or_, select
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import type_level_allows, user_has_permission
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dhcp import DHCPLease, DHCPLeaseHistory, DHCPScope
from app.models.dns import DNSRecord
from app.models.ipam import IPAddress, IpMacHistory
from app.services.audit_redact import redact_audit_value

SOURCES: tuple[str, ...] = ("ipam", "dns", "dhcp", "discovery")
DEFAULT_LIMIT = 50
MAX_LIMIT = 200
# The CSV / JSON export reads further down the same keyset in one response.
MAX_EXPORT_LIMIT = 1000
# DNS records published for one address are a handful; the cap only guards a
# pathological row.
_MAX_LINKED_RECORDS = 500


@dataclass(frozen=True)
class TimelineEvent:
    id: str
    ts: datetime
    source: str
    kind: str
    title: str
    actor: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)
    # ``{"type": ..., "id": ...}`` of the row this entry came from, for the UI
    # to link to. ``None`` when there is no detail page to open.
    link: dict[str, str] | None = None

    @property
    def sort_key(self) -> tuple[datetime, str]:
        return (self.ts, self.id)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.ts.isoformat(),
            "source": self.source,
            "kind": self.kind,
            "title": self.title,
            "actor": self.actor,
            "detail": self.detail,
            "link": self.link,
        }


@dataclass
class TimelineAccess:
    """What ``user`` may read of ``ip``'s timeline."""

    sources: set[str]
    # Zones of the DNS records the caller may read; ``None`` = every zone.
    dns_zone_ids: set[uuid.UUID] | None
    # Audit readers also get the before / after values of an IPAM change.
    audit_detail: bool


def encode_cursor(event: TimelineEvent) -> str:
    return f"{event.ts.isoformat()}|{event.id}"


def decode_cursor(raw: str) -> tuple[datetime, str]:
    """Parse a cursor; ``ValueError`` on anything this module did not emit."""
    ts_raw, sep, key = raw.partition("|")
    if not sep or not key:
        raise ValueError("malformed cursor")
    ts = datetime.fromisoformat(ts_raw)
    if ts.tzinfo is None:
        raise ValueError("malformed cursor")
    return ts, key


async def allowed_sources(db: AsyncSession, user: User, ip: IPAddress) -> TimelineAccess:
    """Resolve which sources ``user`` may read for ``ip``.

    - ``ipam`` (the address's own change history) and ``discovery`` follow the
      read on the address, which the caller has already cleared.
    - ``dhcp`` needs ``read:dhcp_server``, the grant the lease screens ask for.
    - ``dns`` needs ``read:dns_record``; a caller whose DNS grant is scoped to
      zones sees only the records in those zones.
    """
    sources = {"ipam", "discovery"}
    if type_level_allows(user, "read", "dhcp_server"):
        sources.add("dhcp")
    zone_ids: set[uuid.UUID] | None = None
    if type_level_allows(user, "read", "dns_record"):
        sources.add("dns")
    else:
        zones = (
            await db.execute(
                select(DNSRecord.zone_id)
                .where(DNSRecord.ip_address_id == ip.id)
                .distinct()
                .limit(_MAX_LINKED_RECORDS)
                .execution_options(include_deleted=True)
            )
        ).scalars()
        zone_ids = {z for z in zones if user_has_permission(user, "read", "dns_zone", z)}
        if zone_ids:
            sources.add("dns")
    return TimelineAccess(
        sources=sources,
        dns_zone_ids=zone_ids,
        audit_detail=type_level_allows(user, "read", "audit_log"),
    )


def _key(prefix: str, id_col: Any) -> Any:
    """SQL expression of an event's id: ``<prefix>:<row uuid>``.

    Compared under the byte-order collation so the database and the Python
    merge agree on what "before" means for two events with the same timestamp.
    """
    return collate(func.concat(prefix + ":", cast(id_col, String)), "C")


def _bounds(
    ts_col: Any,
    key_expr: Any,
    since: datetime | None,
    until: datetime | None,
    cursor: tuple[datetime, str] | None,
) -> list[Any]:
    conds: list[Any] = []
    if since is not None:
        conds.append(ts_col >= since)
    if until is not None:
        conds.append(ts_col <= until)
    if cursor is not None:
        c_ts, c_key = cursor
        conds.append(or_(ts_col < c_ts, and_(ts_col == c_ts, key_expr < c_key)))
    return conds


def _audit_title(row: AuditLog, subject: str) -> str:
    fields = [f for f in (row.changed_fields or []) if isinstance(f, str)]
    if row.action == "update" and fields:
        return f"{subject} updated: {', '.join(fields[:6])}"
    return f"{subject} {row.action}"


def _as_obj(value: Any) -> Any:
    return value if value is None or isinstance(value, dict) else {"value": value}


def _audit_detail(row: AuditLog, with_values: bool) -> dict[str, Any]:
    out: dict[str, Any] = {
        "action": row.action,
        "result": row.result,
        "changed_fields": row.changed_fields or [],
        "resource": row.resource_display,
    }
    if with_values:
        # Same read-side redaction as the audit viewer (#2009): a stored payload
        # may carry a credential-shaped key or value.
        out["old_value"] = redact_audit_value(_as_obj(row.old_value))
        out["new_value"] = redact_audit_value(_as_obj(row.new_value))
    return out


async def _audit_events(
    db: AsyncSession,
    *,
    source: str,
    subject: str,
    resource_type: str,
    resource_ids: list[str],
    with_values: bool,
    since: datetime | None,
    until: datetime | None,
    cursor: tuple[datetime, str] | None,
    take: int,
    link_type: str | None,
) -> list[TimelineEvent]:
    if not resource_ids:
        return []
    key = _key("audit", AuditLog.id)
    stmt = (
        select(AuditLog)
        .where(
            AuditLog.resource_type == resource_type,
            AuditLog.resource_id.in_(resource_ids),
            *_bounds(AuditLog.timestamp, key, since, until, cursor),
        )
        .order_by(AuditLog.timestamp.desc(), key.desc())
        .limit(take)
    )
    out: list[TimelineEvent] = []
    for row in (await db.execute(stmt)).scalars():
        out.append(
            TimelineEvent(
                id=f"audit:{row.id}",
                ts=row.timestamp,
                source=source,
                kind=row.action,
                title=_audit_title(row, subject),
                actor=row.user_display_name,
                detail=_audit_detail(row, with_values),
                link={"type": link_type, "id": row.resource_id} if link_type else None,
            )
        )
    return out


def _lease_scope_clause(ip: IPAddress, scope_col: Any) -> Any:
    """A lease belongs to this address when its scope is on this subnet.

    The same literal address can live in several IP spaces (#2577), so a lease
    whose scope sits on another subnet is somebody else's. A lease with no
    scope cannot be placed and is kept: dropping it would hide a real grant.
    """
    return or_(
        scope_col.is_(None),
        scope_col.in_(select(DHCPScope.id).where(DHCPScope.subnet_id == ip.subnet_id)),
    )


def _lease_detail(row: Any) -> dict[str, Any]:
    return {
        "mac_address": str(row.mac_address) if row.mac_address else None,
        "duid": row.duid,
        "hostname": row.hostname,
        "server_id": str(row.server_id),
    }


async def _dhcp_events(
    db: AsyncSession,
    ip: IPAddress,
    since: datetime | None,
    until: datetime | None,
    cursor: tuple[datetime, str] | None,
    take: int,
) -> list[TimelineEvent]:
    # Plain equality (a host address is stored without a prefix), so the
    # ``ix_dhcp_lease_history_ip_address`` btree is usable; ``host(col)`` would
    # force a scan of the whole, ever-growing history table.
    host = cast(literal(str(ip.address).split("/", 1)[0]), INET)
    out: list[TimelineEvent] = []

    # A lease currently on the address: its grant time.
    grant_ts = func.coalesce(DHCPLease.starts_at, DHCPLease.last_seen_at)
    key = _key("lease", DHCPLease.id)
    stmt = (
        select(DHCPLease)
        .where(
            DHCPLease.ip_address == host,
            _lease_scope_clause(ip, DHCPLease.scope_id),
            *_bounds(grant_ts, key, since, until, cursor),
        )
        .order_by(grant_ts.desc(), key.desc())
        .limit(take)
    )
    for row in (await db.execute(stmt)).scalars():
        out.append(
            TimelineEvent(
                id=f"lease:{row.id}",
                ts=row.starts_at or row.last_seen_at,
                source="dhcp",
                kind="lease_granted",
                title="Lease granted" + (f" to {row.mac_address}" if row.mac_address else ""),
                detail={**_lease_detail(row), "state": row.state},
                link={"type": "dhcp_lease", "id": str(row.id)},
            )
        )

    # Leases that left the active set: when they started, and how they ended.
    for label, ts_col, kind in (
        ("lease_start", DHCPLeaseHistory.started_at, "lease_granted"),
        ("lease_end", DHCPLeaseHistory.expired_at, "lease_ended"),
    ):
        key = _key(label, DHCPLeaseHistory.id)
        stmt = (
            select(DHCPLeaseHistory)
            .where(
                DHCPLeaseHistory.ip_address == host,
                _lease_scope_clause(ip, DHCPLeaseHistory.scope_id),
                ts_col.is_not(None),
                *_bounds(ts_col, key, since, until, cursor),
            )
            .order_by(ts_col.desc(), key.desc())
            .limit(take)
        )
        for row in (await db.execute(stmt)).scalars():
            who = f" to {row.mac_address}" if row.mac_address else ""
            if kind == "lease_granted":
                title = f"Lease granted{who}"
                ts = row.started_at
            else:
                title = f"Lease {row.lease_state}" + (
                    f" ({row.mac_address})" if row.mac_address else ""
                )
                ts = row.expired_at
            out.append(
                TimelineEvent(
                    id=f"{label}:{row.id}",
                    ts=ts,
                    source="dhcp",
                    kind=kind,
                    title=title,
                    detail={**_lease_detail(row), "state": row.lease_state},
                )
            )
    return out


async def _discovery_events(
    db: AsyncSession,
    ip: IPAddress,
    since: datetime | None,
    until: datetime | None,
    cursor: tuple[datetime, str] | None,
    take: int,
) -> list[TimelineEvent]:
    out: list[TimelineEvent] = []
    for label, ts_col, kind, verb in (
        ("mac_first", IpMacHistory.first_seen, "mac_first_seen", "first seen"),
        ("mac_last", IpMacHistory.last_seen, "mac_seen", "seen again"),
    ):
        key = _key(label, IpMacHistory.id)
        conds = [IpMacHistory.ip_address_id == ip.id]
        if label == "mac_last":
            # An observation seen once has only its first-seen entry.
            conds.append(IpMacHistory.last_seen > IpMacHistory.first_seen)
        stmt = (
            select(IpMacHistory)
            .where(*conds, *_bounds(ts_col, key, since, until, cursor))
            .order_by(ts_col.desc(), key.desc())
            .limit(take)
        )
        for row in (await db.execute(stmt)).scalars():
            out.append(
                TimelineEvent(
                    id=f"{label}:{row.id}",
                    ts=row.first_seen if label == "mac_first" else row.last_seen,
                    source="discovery",
                    kind=kind,
                    title=f"MAC {row.mac_address} {verb}",
                    detail={
                        "mac_address": str(row.mac_address),
                        "via": row.source,
                        "classification": row.classification,
                    },
                )
            )
    # The address's own latest sighting (ping / ARP / SNMP / lease).
    if ip.last_seen_at is not None:
        ev = TimelineEvent(
            id=f"sighting:{ip.id}",
            ts=ip.last_seen_at,
            source="discovery",
            kind="sighting",
            title="Last seen" + (f" via {ip.last_seen_method}" if ip.last_seen_method else ""),
            detail={"method": ip.last_seen_method},
        )
        in_range = (since is None or ev.ts >= since) and (until is None or ev.ts <= until)
        after_cursor = cursor is None or ev.sort_key < cursor
        if in_range and after_cursor:
            out.append(ev)
    return out


async def build_timeline(
    db: AsyncSession,
    ip: IPAddress,
    access: TimelineAccess,
    *,
    sources: set[str] | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    cursor: str | None = None,
    limit: int = DEFAULT_LIMIT,
) -> tuple[list[TimelineEvent], str | None]:
    """Newest-first events for ``ip`` and the cursor of the next page (or None).

    ``sources`` narrows to a subset; sources the caller may not read are always
    dropped. ``cursor`` is a previous page's ``next_cursor``; a malformed one is
    a ``ValueError``.
    """
    limit = max(1, min(limit, MAX_EXPORT_LIMIT))
    wanted = access.sources if sources is None else access.sources & sources
    bound = decode_cursor(cursor) if cursor else None
    take = limit + 1
    events: list[TimelineEvent] = []

    if "ipam" in wanted:
        events += await _audit_events(
            db,
            source="ipam",
            subject="IP address",
            resource_type="ip_address",
            resource_ids=[str(ip.id)],
            with_values=access.audit_detail,
            since=since,
            until=until,
            cursor=bound,
            take=take,
            link_type=None,
        )
    if "dns" in wanted:
        rec_stmt = select(DNSRecord.id).where(DNSRecord.ip_address_id == ip.id)
        if access.dns_zone_ids is not None:
            rec_stmt = rec_stmt.where(DNSRecord.zone_id.in_(access.dns_zone_ids))
        # A trashed record's history is still this address's history.
        rec_stmt = rec_stmt.limit(_MAX_LINKED_RECORDS).execution_options(include_deleted=True)
        record_ids = [str(r) for r in (await db.execute(rec_stmt)).scalars()]
        events += await _audit_events(
            db,
            source="dns",
            subject="DNS record",
            resource_type="dns_record",
            resource_ids=record_ids,
            with_values=access.audit_detail,
            since=since,
            until=until,
            cursor=bound,
            take=take,
            link_type="dns_record",
        )
    if "dhcp" in wanted:
        events += await _dhcp_events(db, ip, since, until, bound, take)
    if "discovery" in wanted:
        events += await _discovery_events(db, ip, since, until, bound, take)

    events.sort(key=lambda e: e.sort_key, reverse=True)
    more = len(events) > limit
    page = events[:limit]
    return page, (encode_cursor(page[-1]) if more and page else None)
