"""Subnets answered by two independent DHCP systems (#4724).

A client on a subnet that two uncoordinated DHCP systems both answer for gets
two offers, with different options, and the fault looks intermittent. The
overlap guard inside SpatiumDDI (#844 / ``pools.py``) only sees its own scope
model; the Windows failover classifier (#1110) only sees the members of ONE
group. This module compares, per subnet, every *system* known to serve it:

* **A SpatiumDDI DHCP server group** with a live, active ``DHCPScope`` on the
  subnet (Kea, a Windows group, or a mixed one). Its dynamic pools are the
  ranges.
* **A Windows group reporting the scope without a ``DHCPScope``** — the scope
  exists on the server (``DHCPServerScopeState``) but was never adopted into
  IPAM for that group. Its range is the one Windows reports, minus exclusions.
* **A firewall that mirrors DHCP leases onto the subnet** (OPNsense, FortiGate,
  PAN-OS). The mirrors record leases, not pool ranges, so this side's range is
  *inferred*: the span of the leased addresses. A lease that falls inside
  another side's pool is a range overlap; one that falls outside is a prefix
  overlap.

Nothing here probes the network: it reads what the scope reconcilers, the
topology poll and the integration mirrors already stored (the active rogue
probe is #370, and honours ``do_not_probe`` on its own).

**One system is not two.** A failover pair is a single serving unit, so it is
never reported against itself:

* Kea HA — both peers are members of one group, so they are one side.
* Windows failover — members of one group are one side; two Windows servers in
  *different* groups are merged into one side when a failover relationship
  covering the scope names them as partners.

**Severity.** ``range_overlap`` means both sides can hand out the same address
(worse); ``prefix_overlap`` means the sides hold disjoint ranges of one subnet
(a split scope across two systems) or at least one range is unknown. The
second still warns: disjoint pools do not stop both systems answering a
DISCOVER, with different options, so the client gets two offers either way.
Relay separation (one system serving the subnet behind a relay) is the only
real mitigation and is not something SpatiumDDI knows, hence a warning and not
a failure.

Two members of ONE group — a Kea member and a Windows member sharing a scope —
are #1110's ``uncoordinated`` verdict, reported by the group failover view; this
module covers the gap between groups and systems.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import (
    DHCPFailoverRelationship,
    DHCPPool,
    DHCPScope,
    DHCPServer,
    DHCPServerGroup,
    DHCPServerScopeState,
)
from app.models.fortinet import FortinetFirewall
from app.models.ipam import IPAddress, Subnet
from app.models.opnsense import OPNsenseRouter
from app.models.panos import PANOSFirewall
from app.services.dhcp.windows_failover import (
    WINDOWS_DRIVER,
    Member,
    _partner_matches,
    canonical_cidr,
    effective_ranges,
    is_fresh,
    ranges_overlap,
    scope_id_of,
)

KIND_RANGE_OVERLAP = "range_overlap"
KIND_PREFIX_OVERLAP = "prefix_overlap"

SIDE_GROUP = "group_scope"
SIDE_WINDOWS = "windows_scope"
SIDE_FIREWALL = "firewall_leases"

Interval = tuple[int, int]


@dataclass
class Side:
    """One system serving a subnet."""

    kind: str  # SIDE_*
    #: ``kea`` / ``windows_dhcp`` / ``mixed`` for a group, the firewall type
    #: (``opnsense`` / ``fortinet`` / ``panos``) for a firewall side.
    system: str
    name: str
    ref_id: uuid.UUID
    group_id: uuid.UUID | None = None
    server_ids: list[uuid.UUID] = field(default_factory=list)
    #: Address intervals this side can hand out; None when not known.
    ranges: list[Interval] | None = None
    #: True when ``ranges`` was inferred from leases rather than configured.
    inferred: bool = False
    v6: bool = False
    #: Group names merged into this side as a declared Windows failover pair.
    paired_with: list[str] = field(default_factory=list)

    def public(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "system": self.system,
            "name": self.name,
            "id": str(self.ref_id),
            "group_id": str(self.group_id) if self.group_id else None,
            "ranges": _fmt_ranges(self.ranges, self.v6),
            "ranges_inferred": self.inferred,
            "failover_pair_with": sorted(self.paired_with),
        }


@dataclass
class Conflict:
    """Two sides that both serve one subnet, and are not a declared pair."""

    kind: str  # KIND_*
    a: Side
    b: Side

    def public(self) -> dict[str, Any]:
        return {"kind": self.kind, "a": self.a.name, "b": self.b.name}


@dataclass
class SubnetFinding:
    subnet_id: uuid.UUID
    network: str
    sides: list[Side]
    conflicts: list[Conflict]

    @property
    def severity(self) -> str:
        return (
            KIND_RANGE_OVERLAP
            if any(c.kind == KIND_RANGE_OVERLAP for c in self.conflicts)
            else KIND_PREFIX_OVERLAP
        )

    def public(self) -> dict[str, Any]:
        return {
            "subnet_id": str(self.subnet_id),
            "network": self.network,
            "severity": self.severity,
            "sides": [s.public() for s in self.sides],
            "conflicts": [c.public() for c in self.conflicts],
        }


# ── pure helpers ────────────────────────────────────────────────────────


def _fmt_ranges(ranges: Sequence[Interval] | None, v6: bool) -> list[dict[str, str]] | None:
    if ranges is None:
        return None
    fam = ipaddress.IPv6Address if v6 else ipaddress.IPv4Address
    return [{"start": str(fam(lo)), "end": str(fam(hi))} for lo, hi in ranges]


def _interval(start: Any, end: Any) -> Interval | None:
    try:
        lo = int(ipaddress.ip_address(str(start)))
        hi = int(ipaddress.ip_address(str(end)))
    except ValueError:
        return None
    return (lo, hi) if lo <= hi else None


def _runs(addrs: Iterable[int]) -> list[Interval]:
    """Leased addresses as contiguous runs — not their min/max span, which would
    claim every address between two leases and invent an overlap."""
    out: list[Interval] = []
    for n in sorted(addrs):
        if out and n == out[-1][1] + 1:
            out[-1] = (out[-1][0], n)
        else:
            out.append((n, n))
    return out


def classify_pair(a: Side, b: Side) -> str:
    """``range_overlap`` when the sides can hand out the same address."""
    if a.ranges is None or b.ranges is None:
        return KIND_PREFIX_OVERLAP
    return KIND_RANGE_OVERLAP if ranges_overlap(a.ranges, b.ranges) else KIND_PREFIX_OVERLAP


def find_conflicts(sides: Sequence[Side]) -> list[Conflict]:
    out: list[Conflict] = []
    for i, a in enumerate(sides):
        for b in sides[i + 1 :]:
            out.append(Conflict(classify_pair(a, b), a, b))
    return out


def _merge_sides(into: Side, other: Side) -> None:
    into.server_ids.extend(other.server_ids)
    into.paired_with.append(other.name)
    into.paired_with.extend(other.paired_with)
    if into.ranges is None or other.ranges is None:
        into.ranges = into.ranges if other.ranges is None else other.ranges
    else:
        into.ranges = sorted(set(into.ranges) | set(other.ranges))


# ── collection ──────────────────────────────────────────────────────────


async def dual_served_findings(
    db: AsyncSession,
    *,
    subnet_ids: Iterable[uuid.UUID] | None = None,
    now: datetime | None = None,
) -> list[SubnetFinding]:
    """Every subnet served by two or more uncoordinated systems.

    ``subnet_ids`` narrows the scan (the conformity check and the per-subnet
    route pass one id); ``None`` scans every live subnet.
    """
    now = now or datetime.now(UTC)
    wanted = None if subnet_ids is None else set(subnet_ids)
    if wanted is not None and not wanted:
        return []

    sides_by_subnet = await _collect_sides(db, wanted, now)
    findings: list[SubnetFinding] = []
    networks = await _networks(db, set(sides_by_subnet))
    for sid, sides in sides_by_subnet.items():
        if len(sides) < 2:
            continue
        conflicts = find_conflicts(sides)
        v6 = ":" in networks.get(sid, "")
        for side in sides:
            side.v6 = v6
        if conflicts:
            findings.append(SubnetFinding(sid, networks.get(sid, ""), sides, conflicts))
    findings.sort(key=lambda f: (f.severity != KIND_RANGE_OVERLAP, f.network, str(f.subnet_id)))
    return findings


async def _networks(db: AsyncSession, ids: set[uuid.UUID]) -> dict[uuid.UUID, str]:
    if not ids:
        return {}
    rows = await db.execute(select(Subnet.id, Subnet.network).where(Subnet.id.in_(ids)))
    return {r[0]: str(r[1]) for r in rows.all()}


async def _collect_sides(
    db: AsyncSession, wanted: set[uuid.UUID] | None, now: datetime
) -> dict[uuid.UUID, list[Side]]:
    sides: dict[uuid.UUID, list[Side]] = {}

    # Servers per group, for the system label and the Windows partner match.
    servers = list((await db.execute(select(DHCPServer))).scalars().all())
    by_group: dict[uuid.UUID, list[DHCPServer]] = {}
    for s in servers:
        if s.server_group_id is not None:
            by_group.setdefault(s.server_group_id, []).append(s)
    groups = {g.id: g for g in (await db.execute(select(DHCPServerGroup))).scalars().all()}

    # 1. Live active scopes, one side per (subnet, group).
    stmt = (
        select(DHCPScope, Subnet.network)
        .join(Subnet, Subnet.id == DHCPScope.subnet_id)
        .where(
            DHCPScope.deleted_at.is_(None),
            Subnet.deleted_at.is_(None),
            DHCPScope.is_active.is_(True),
        )
    )
    if wanted is not None:
        stmt = stmt.where(DHCPScope.subnet_id.in_(wanted))
    scope_rows = (await db.execute(stmt)).all()
    scope_ids = [r[0].id for r in scope_rows]
    pools: dict[uuid.UUID, list[Interval]] = {}
    if scope_ids:
        for p in (
            (
                await db.execute(
                    select(DHCPPool).where(
                        DHCPPool.scope_id.in_(scope_ids),
                        DHCPPool.deleted_at.is_(None),
                        DHCPPool.pool_type == "dynamic",
                    )
                )
            )
            .scalars()
            .all()
        ):
            iv = _interval(p.start_ip, p.end_ip)
            if iv is not None:
                pools.setdefault(p.scope_id, []).append(iv)
    # (cidr -> subnet ids) for attaching Windows scope states, and the groups
    # already represented per subnet by a DHCPScope.
    cidr_subnets: dict[str, list[uuid.UUID]] = {}
    represented: dict[uuid.UUID, set[uuid.UUID]] = {}
    for scope, network in scope_rows:
        grp = groups.get(scope.group_id)
        members = by_group.get(scope.group_id, [])
        drivers = {m.driver for m in members}
        system = (
            next(iter(drivers))
            if len(drivers) == 1
            else ("mixed" if drivers else "kea")  # an empty group has no servers yet
        )
        sides.setdefault(scope.subnet_id, []).append(
            Side(
                kind=SIDE_GROUP,
                system=system,
                name=grp.name if grp else str(scope.group_id),
                ref_id=scope.group_id,
                group_id=scope.group_id,
                server_ids=[m.id for m in members],
                ranges=sorted(pools.get(scope.id, [])) or None,
            )
        )
        represented.setdefault(scope.subnet_id, set()).add(scope.group_id)
        cidr_subnets.setdefault(str(network), []).append(scope.subnet_id)

    # 2. Windows scopes a group reports but holds no DHCPScope for.
    win_servers = {s.id: s for s in servers if s.driver == WINDOWS_DRIVER and s.server_group_id}
    if win_servers:
        state_rows = (
            (
                await db.execute(
                    select(DHCPServerScopeState).where(
                        DHCPServerScopeState.server_id.in_(win_servers),
                        DHCPServerScopeState.is_active.is_(True),
                    )
                )
            )
            .scalars()
            .all()
        )
        by_cidr: dict[str, list[DHCPServerScopeState]] = {}
        for st in state_rows:
            if is_fresh(win_servers[st.server_id].scopes_observed_at, now):
                cidr = canonical_cidr(st.scope_cidr)
                if cidr:
                    by_cidr.setdefault(cidr, []).append(st)
        # Subnet lookup by CIDR. A CIDR carried by several live subnets (the
        # same prefix in two spaces) cannot be attributed — skipped.
        sub_stmt = select(Subnet.id, Subnet.network).where(Subnet.deleted_at.is_(None))
        if wanted is not None:
            sub_stmt = sub_stmt.where(Subnet.id.in_(wanted))
        subs_by_cidr: dict[str, list[uuid.UUID]] = {}
        for sid, net in (await db.execute(sub_stmt)).all():
            c = canonical_cidr(net)
            if c in by_cidr:
                subs_by_cidr.setdefault(c, []).append(sid)
        for cidr, states in by_cidr.items():
            targets = subs_by_cidr.get(cidr, [])
            if len(targets) != 1:
                continue
            sid = targets[0]
            per_group: dict[uuid.UUID, list[DHCPServerScopeState]] = {}
            for st in states:
                gid = win_servers[st.server_id].server_group_id
                assert gid is not None
                if gid not in represented.get(sid, set()):
                    per_group.setdefault(gid, []).append(st)
            for gid, sts in per_group.items():
                ivs: list[Interval] = []
                known = True
                for st in sts:
                    eff = effective_ranges(st.start_ip, st.end_ip, st.exclusions or [])
                    if eff is None:
                        known = False
                    else:
                        ivs.extend(eff)
                grp = groups.get(gid)
                sides.setdefault(sid, []).append(
                    Side(
                        kind=SIDE_WINDOWS,
                        system=WINDOWS_DRIVER,
                        name=grp.name if grp else str(gid),
                        ref_id=gid,
                        group_id=gid,
                        server_ids=[st.server_id for st in sts],
                        ranges=sorted(set(ivs)) if known and ivs else None,
                    )
                )

    # 3. Windows failover pairs across groups are one system.
    await _merge_declared_pairs(db, sides, servers)

    # 4. Firewalls mirroring DHCP leases onto a subnet SpatiumDDI also serves.
    await _add_firewall_sides(db, sides, wanted, now)
    return sides


async def _merge_declared_pairs(
    db: AsyncSession,
    sides: dict[uuid.UUID, list[Side]],
    servers: Sequence[DHCPServer],
) -> None:
    candidates = {sid: ss for sid, ss in sides.items() if len(ss) > 1}
    if not candidates:
        return
    by_id = {s.id: s for s in servers}
    rels: dict[uuid.UUID, list[DHCPFailoverRelationship]] = {}
    for r in (await db.execute(select(DHCPFailoverRelationship))).scalars().all():
        rels.setdefault(r.server_id, []).append(r)
    if not rels:
        return

    nets = await _networks(db, set(candidates))

    def covering(server_id: uuid.UUID, sid_text: str) -> list[DHCPFailoverRelationship]:
        return [r for r in rels.get(server_id, []) if sid_text in (r.scope_ids or [])]

    for subnet_id, ss in candidates.items():
        cidr = canonical_cidr(nets.get(subnet_id, ""))
        if not cidr:
            continue
        sid_text = scope_id_of(cidr)
        merged = True
        while merged:
            merged = False
            for i, a in enumerate(ss):
                for b in ss[i + 1 :]:
                    if _is_pair(a, b, by_id, covering, sid_text):
                        _merge_sides(a, b)
                        ss.remove(b)
                        merged = True
                        break
                if merged:
                    break


def _is_pair(
    a: Side,
    b: Side,
    by_id: dict[uuid.UUID, DHCPServer],
    covering: Any,
    sid_text: str,
) -> bool:
    """A failover relationship covering the scope links a Windows server of
    ``a`` to one of ``b``: the same relationship name on both sides, or one
    side's ``PartnerServer`` naming the other's server."""
    for ia in a.server_ids:
        sa = by_id.get(ia)
        if sa is None or sa.driver != WINDOWS_DRIVER:
            continue
        for ib in b.server_ids:
            sb = by_id.get(ib)
            if sb is None or sb.driver != WINDOWS_DRIVER or sb.id == sa.id:
                continue
            ra_list, rb_list = covering(sa.id, sid_text), covering(sb.id, sid_text)
            if {r.name for r in ra_list} & {r.name for r in rb_list}:
                return True
            mb = Member(sb.id, sb.name, sb.host or "")
            ma = Member(sa.id, sa.name, sa.host or "")
            if any(_partner_matches(r.partner_server, mb) for r in ra_list):
                return True
            if any(_partner_matches(r.partner_server, ma) for r in rb_list):
                return True
    return False


#: A mirror that has not synced within this many of its own intervals (and at
#: least ``_MIN_FRESH``) is treated as gone: its lease rows linger in IPAM until
#: the target is deleted, and a decommissioned firewall must not warn forever.
_FRESH_INTERVALS = 5
_MIN_FRESH = timedelta(hours=1)
#: Lease states (the reconciler writes ``(<state>)`` into the row description)
#: that no longer hand an address to a client.
_DEAD_LEASE_STATES = ("expired", "declined", "free", "abandoned")


def _mirror_counts(fw: Any, now: datetime) -> bool:
    """Whether a firewall target's lease mirror is current evidence of DHCP."""
    if not fw.enabled or not fw.mirror_dhcp_leases or fw.last_synced_at is None:
        return False
    window = max(_MIN_FRESH, timedelta(seconds=_FRESH_INTERVALS * (fw.sync_interval_seconds or 60)))
    return now - fw.last_synced_at <= window


async def _add_firewall_sides(
    db: AsyncSession,
    sides: dict[uuid.UUID, list[Side]],
    wanted: set[uuid.UUID] | None,
    now: datetime,
) -> None:
    """A firewall that hands out DHCP leases on a subnet we also serve.

    Only subnets that already have a SpatiumDDI side are looked at: a firewall
    on its own is just one system. Cheap by construction — the lease scan is
    restricted to those subnets. Only an enabled target with ``mirror_dhcp_leases``
    on and a recent sync counts, and expired / declined leases are ignored, so a
    decommissioned or paused firewall does not warn from rows it left behind.
    The firewall's range is inferred from the contiguous runs of its leased
    addresses, never from its configured pool (the mirrors do not read one).
    """
    target_ids = {sid for sid, ss in sides.items() if ss}
    if not target_ids:
        return
    cols = {
        "opnsense": (IPAddress.opnsense_router_id, OPNsenseRouter),
        "fortinet": (IPAddress.fortinet_firewall_id, FortinetFirewall),
        "panos": (IPAddress.panos_firewall_id, PANOSFirewall),
    }
    for system, (col, model) in cols.items():
        rows = (
            await db.execute(
                select(IPAddress.subnet_id, col, IPAddress.address)
                .where(
                    IPAddress.subnet_id.in_(target_ids),
                    IPAddress.status == "dhcp",
                    col.is_not(None),
                    *[~IPAddress.description.ilike(f"%({st})%") for st in _DEAD_LEASE_STATES],
                )
                .order_by(IPAddress.subnet_id, col)
            )
        ).all()
        if not rows:
            continue
        fws = {
            fw.id: fw
            for fw in (await db.execute(select(model).where(model.id.in_({r[1] for r in rows}))))
            .scalars()
            .all()
            if _mirror_counts(fw, now)
        }
        names = {fid: fw.name for fid, fw in fws.items()}
        leased: dict[tuple[uuid.UUID, uuid.UUID], set[int]] = {}
        for subnet_id, fw_id, addr in rows:
            if fw_id not in fws:
                continue
            try:
                n = int(ipaddress.ip_address(str(addr).split("/")[0]))
            except ValueError:
                continue
            leased.setdefault((subnet_id, fw_id), set()).add(n)
        for (subnet_id, fw_id), addrs in leased.items():
            sides[subnet_id].append(
                Side(
                    kind=SIDE_FIREWALL,
                    system=system,
                    name=names.get(fw_id) or str(fw_id),
                    ref_id=fw_id,
                    ranges=_runs(addrs),
                    inferred=True,
                )
            )
