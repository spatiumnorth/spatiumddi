"""Zone-transfer events: what the alert rules and the copilot read (#4495).

Rows come from the BIND9 agents' ``xfer-out`` / ``security`` log lines (see
``api/v1/dns/agents.py`` and ``models/dns_zone_transfer.py``). This module
holds the one definition of an *expected* transfer peer, so the
``dns_transfer_unexpected_client`` alert and any reader agree on it.

A peer is expected when its address is

* one of the group's own servers (its host, or the address its agent was last
  seen from), or loopback;
* an address or network listed in the zone's ``allow_transfer`` (or, where the
  zone leaves it unset, the group's), or in its ``also_notify`` list: the
  operator named it a secondary. A named ACL is expanded; ``any``, ``none``
  and ``localhost`` are keywords, not peers, and a ``key`` clause is not an
  address;

or the transfer was signed with a key SpatiumDDI generated: a group's own TSIG
key, or a per-view transfer key derived from one (#920). That is how the control
plane's own AXFRs (drift report, sync with servers) identify themselves from an
address no server entry carries. A key the operator created is not one of these.

The rows are up to a day old, so a generated key is recognised by what it is and
not by what exists now (#6064): a view key by its prefix, which no operator key
name can carry, and a group key whichever group holds the server today.

A transfer of a zone that has since been deleted for good is not judged either:
the lists that allowed it went with the zone.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.dns import DNSAcl, DNSServer, DNSServerGroup, DNSServerOptions, DNSZone
from app.models.dns_zone_transfer import DNSZoneTransferEvent
from app.services.dns.tsig import VIEW_TRANSFER_KEY_PREFIX, normalize_tsig_name

IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network

#: Trailing window the two rules read. A refusal burst is a now-problem; a
#: completed transfer to a stranger stays visible for a day, so the operator
#: who looks the next morning still finds the alert.
REFUSED_WINDOW = timedelta(hours=1)
UNEXPECTED_WINDOW = timedelta(hours=24)
DEFAULT_REFUSED_THRESHOLD = 3

_LOOPBACKS = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))
_KEYWORDS = {"any", "none", "localhost", "localnets"}


@dataclass
class _GroupPeers:
    """Everything one group contributes to its zones' expected-peer sets."""

    #: Normalised names of the zones the group holds now, plus its catalog zone.
    zone_names: set[str] = field(default_factory=set)
    servers: list[IPNet] = field(default_factory=list)
    group_allow: list[str] = field(default_factory=list)
    group_notify: list[str] = field(default_factory=list)
    acls: dict[str, list[str]] = field(default_factory=dict)


def _name(zone_name: str) -> str:
    return zone_name.lower().rstrip(".")


async def _group_key_names(db: AsyncSession) -> set[str]:
    """Every group's generated key, not only the server's current group's: a
    server moved between groups keeps the rows it logged under the old one."""
    names = (await db.execute(select(DNSServerGroup.tsig_key_name))).scalars()
    return {normalize_tsig_name(n) for n in names if n}


def _zone_gone(ev: DNSZoneTransferEvent, gp: _GroupPeers) -> bool:
    """A served transfer with no zone id and a name the group no longer holds:
    the zone was deleted for good (the row's ``zone_id`` is SET NULL). The one
    other zone a server serves without a zone row, besides the catalog zone, is
    a blocklist's RPZ zone."""
    if ev.zone_id is not None:
        return False
    name = _name(ev.zone_name)
    if name.startswith("spatium-blocklist") and name.endswith(".rpz"):
        return False
    return name not in gp.zone_names


def _parse_net(token: str) -> IPNet | None:
    try:
        return ipaddress.ip_network(token.strip().rstrip(";"), strict=False)
    except ValueError:
        return None


def _entry_nets(
    entries: list[str] | None, acls: dict[str, list[str]], depth: int = 0
) -> list[IPNet]:
    """The address / network members of an allow-transfer style list."""
    out: list[IPNet] = []
    for raw in entries or []:
        token = str(raw).strip()
        if not token or token.startswith("!") or token.lower().startswith("key "):
            continue
        if token.lower() in _KEYWORDS:
            continue
        net = _parse_net(token)
        if net is not None:
            out.append(net)
        elif depth < 4 and token in acls:
            out.extend(_entry_nets(acls[token], acls, depth + 1))
    return out


async def _load_peers(db: AsyncSession, group_ids: set[uuid.UUID]) -> dict[uuid.UUID, _GroupPeers]:
    peers: dict[uuid.UUID, _GroupPeers] = {}
    if not group_ids:
        return peers
    for g in (
        await db.execute(select(DNSServerGroup).where(DNSServerGroup.id.in_(group_ids)))
    ).scalars():
        gp = peers[g.id] = _GroupPeers()
        if g.catalog_zone_name:
            gp.zone_names.add(_name(g.catalog_zone_name))
    zones = select(DNSZone.group_id, DNSZone.name).where(
        DNSZone.group_id.in_(group_ids), DNSZone.deleted_at.is_(None)
    )
    for gid, zone_name in (await db.execute(zones)).all():
        if gid in peers:
            peers[gid].zone_names.add(_name(zone_name))
    for opts in (
        await db.execute(select(DNSServerOptions).where(DNSServerOptions.group_id.in_(group_ids)))
    ).scalars():
        gp = peers.get(opts.group_id)
        if gp is not None:
            gp.group_allow = list(opts.allow_transfer or [])
            gp.group_notify = list(opts.also_notify or [])
    for srv in (
        await db.execute(select(DNSServer).where(DNSServer.group_id.in_(group_ids)))
    ).scalars():
        gp = peers.get(srv.group_id)
        if gp is None:
            continue
        for addr in (srv.host, srv.last_seen_ip):
            net = _parse_net(addr) if addr else None
            if net is not None:
                gp.servers.append(net)
    acls = select(DNSAcl).where(DNSAcl.group_id.in_(group_ids))
    for acl in (await db.execute(acls.options(selectinload(DNSAcl.entries)))).scalars():
        gp = peers.get(acl.group_id) if acl.group_id else None
        if gp is not None:
            gp.acls[acl.name] = [
                e.value for e in sorted(acl.entries, key=lambda e: e.order) if not e.negate
            ]
    return peers


def _in_trash(ev: DNSZoneTransferEvent, zone: DNSZone | None) -> bool:
    """A row attached to a zone now in the Trash. The session's soft-delete
    filter hides such a zone from the join, so it reads as ``None`` while the
    row still carries its id."""
    if ev.zone_id is not None and zone is None:
        return True
    return zone is not None and zone.deleted_at is not None


def _contained(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, nets: list[IPNet]) -> bool:
    return any(ip.version == n.version and ip in n for n in nets)


@dataclass(frozen=True)
class UnexpectedTransfer:
    zone_key: str
    zone_name: str
    client_ip: str
    count: int
    last_ts: datetime
    server_names: tuple[str, ...]


async def load_unexpected_transfers(
    db: AsyncSession, *, now: datetime | None = None, window: timedelta = UNEXPECTED_WINDOW
) -> list[UnexpectedTransfer]:
    """Completed transfers in ``window`` to a peer that is not expected.

    One entry per zone and client address. Zones in the Trash or deleted for
    good, and rows whose server was deleted (no group to judge against), are not
    read.
    """
    now = now or datetime.now(UTC)
    rows = (
        await db.execute(
            select(DNSZoneTransferEvent, DNSServer.group_id, DNSZone)
            .join(DNSServer, DNSServer.id == DNSZoneTransferEvent.server_id)
            .outerjoin(DNSZone, DNSZone.id == DNSZoneTransferEvent.zone_id)
            .where(DNSZoneTransferEvent.result == "completed")
            .where(DNSZoneTransferEvent.ts >= now - window)
            .where(DNSZoneTransferEvent.client_ip.is_not(None))
            .order_by(DNSZoneTransferEvent.ts)
        )
    ).all()
    peers = await _load_peers(db, {gid for _, gid, _ in rows})
    group_keys = await _group_key_names(db)
    seen: dict[tuple[str, str], list[DNSZoneTransferEvent]] = defaultdict(list)
    for ev, gid, zone in rows:
        if _in_trash(ev, zone):
            continue
        gp = peers.get(gid)
        if gp is None or _zone_gone(ev, gp):
            continue
        try:
            ip = ipaddress.ip_address(str(ev.client_ip))
        except ValueError:
            continue
        # BIND writes a key name without its root dot, the group stores either.
        key = normalize_tsig_name(ev.tsig_key)
        if key in group_keys or key.startswith(VIEW_TRANSFER_KEY_PREFIX):
            continue
        # A dual-stack listener reports an IPv4 peer as ::ffff:a.b.c.d, which
        # no IPv4 entry would otherwise contain.
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if _contained(ip, list(_LOOPBACKS) + gp.servers):
            continue
        if zone is not None:
            listed = zone.allow_transfer if zone.allow_transfer is not None else gp.group_allow
            notify = zone.also_notify if zone.also_notify is not None else gp.group_notify
        else:
            listed, notify = gp.group_allow, gp.group_notify
        if _contained(ip, _entry_nets(listed, gp.acls) + _entry_nets(notify, gp.acls)):
            continue
        zone_key = str(ev.zone_id) if ev.zone_id else f"name:{ev.zone_name}"
        seen[(zone_key, str(ip))].append(ev)
    return [
        UnexpectedTransfer(
            zone_key=zone_key,
            zone_name=evs[0].zone_name,
            client_ip=ip,
            count=len(evs),
            last_ts=evs[-1].ts,
            server_names=tuple(sorted({e.server_name or "?" for e in evs})),
        )
        for (zone_key, ip), evs in seen.items()
    ]


@dataclass(frozen=True)
class RefusedTransfers:
    zone_key: str
    zone_name: str
    client_ip: str
    count: int
    last_ts: datetime
    server_names: tuple[str, ...]


async def load_refused_transfers(
    db: AsyncSession,
    *,
    threshold: int = DEFAULT_REFUSED_THRESHOLD,
    now: datetime | None = None,
    window: timedelta = REFUSED_WINDOW,
) -> list[RefusedTransfers]:
    """Clients with at least ``threshold`` refused requests for one zone in
    ``window``. A zone in the Trash is not read."""
    now = now or datetime.now(UTC)
    rows = (
        await db.execute(
            select(DNSZoneTransferEvent, DNSZone)
            .outerjoin(DNSZone, DNSZone.id == DNSZoneTransferEvent.zone_id)
            .where(DNSZoneTransferEvent.result == "refused")
            .where(DNSZoneTransferEvent.ts >= now - window)
            .where(DNSZoneTransferEvent.client_ip.is_not(None))
            .order_by(DNSZoneTransferEvent.ts)
        )
    ).all()
    seen: dict[tuple[str, str], list[DNSZoneTransferEvent]] = defaultdict(list)
    for ev, zone in rows:
        if _in_trash(ev, zone):
            continue
        zone_key = str(ev.zone_id) if ev.zone_id else f"name:{ev.zone_name}"
        seen[(zone_key, str(ev.client_ip))].append(ev)
    return [
        RefusedTransfers(
            zone_key=zone_key,
            zone_name=evs[0].zone_name,
            client_ip=ip,
            count=len(evs),
            last_ts=evs[-1].ts,
            server_names=tuple(sorted({e.server_name or "?" for e in evs})),
        )
        for (zone_key, ip), evs in seen.items()
        if len(evs) >= max(threshold, 1)
    ]
