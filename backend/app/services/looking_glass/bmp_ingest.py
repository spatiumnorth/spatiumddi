"""Apply what a collector reports from its BMP routers (#4625).

The collector holds the authoritative copy of each monitored table and sends
two things:

* a **status** report: which routers are connected and which BGP neighbours
  (and Loc-RIB instances) each one announced with Peer Up / Peer Down
  (RFC 7854 sections 4.9 and 4.10, RFC 9069 section 5);
* **route changes** per neighbour and view: upserts, explicit withdraws, and,
  once a dump is complete, ``sweep_before`` to withdraw whatever was not sent
  again since the neighbour came up.

Unlike the peering-mode ingest (``routes_ingest``) this never loads a
neighbour's whole table: a BMP feed is hundreds of thousands of paths, so
everything is a bounded batch and a set-based statement.

A BMP withdraw names a prefix (and add-path id), not a next hop, so a path is
identified by ``(neighbour, view, prefix, distinguisher, path_id)``.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import delete, func, select, text, tuple_, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asn import ASN
from app.models.bgp_looking_glass import (
    PEER_SOURCE_BMP,
    RIB_VIEW_BGP,
    RIB_VIEW_LOC_RIB,
    RIB_VIEW_POST_POLICY,
    RIB_VIEW_PRE_POLICY,
    BGPLGBMPRouter,
    BGPLGPeer,
    BGPLGRoute,
    LookingGlassCollector,
)
from app.services.bgp.hijack_monitor import derive_rpki_status_batch
from app.services.looking_glass.ipam_link import get_resolution_cache, resolve_route_links
from app.services.looking_glass.vrf_match import build_vrf_rt_index, match_vrf_for_route

logger = structlog.get_logger(__name__)

# How long a disconnected router's routes are kept, so a router restart does
# not empty the table and fill it again.
BMP_STALE_HOLD = timedelta(minutes=5)
# Withdrawn BMP paths older than this are deleted.
BMP_WITHDRAWN_RETENTION = timedelta(days=7)
# Peer type of a Loc-RIB instance (RFC 9069 section 4.1).
PEER_TYPE_LOC_RIB = 3
# Rows per statement: asyncpg allows 32767 parameters.
_CHUNK = 1000

_STATE_ESTABLISHED = "established"
_STATE_DOWN = "idle"
_STATE_UNKNOWN = "unknown"


def _chunks(items: list, size: int = _CHUNK) -> list[list]:
    return [items[i : i + size] for i in range(0, len(items), size)]


def _canonical_address(value: str) -> str | None:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


async def withdraw_peer_routes(
    db: AsyncSession,
    peer_ids: list[uuid.UUID],
    *,
    views: list[str] | None = None,
    now: datetime | None = None,
) -> int:
    """Withdraw every active path of ``peer_ids`` (optionally only ``views``).

    Used when a neighbour or router goes away, which is not a route flapping,
    so ``flap_count`` is left alone.
    """
    if not peer_ids:
        return 0
    stmt = update(BGPLGRoute).where(
        BGPLGRoute.peer_id.in_(peer_ids), BGPLGRoute.withdrawn_at.is_(None)
    )
    if views is not None:
        stmt = stmt.where(BGPLGRoute.rib_view.in_(views))
    res = await db.execute(
        stmt.values(withdrawn_at=now or datetime.now(UTC)).execution_options(
            synchronize_session=False
        )
    )
    return res.rowcount or 0  # type: ignore[attr-defined]


async def lock_router(
    db: AsyncSession, router_id: uuid.UUID, *, share: bool = False
) -> BGPLGBMPRouter | None:
    """Take the router's row lock before touching its neighbours or routes.

    A batch of routes holds it shared and a delete or disable exclusively.
    Without that order, deleting a router whose batch is mid-flight deadlocks:
    the cascade holds the neighbour row while the batch holds a route row and
    needs the neighbour to insert the next one.
    """
    return await db.get(
        BGPLGBMPRouter,
        router_id,
        with_for_update={"read": True} if share else True,
        populate_existing=True,
    )


async def router_peer_ids(db: AsyncSession, router_id: uuid.UUID) -> list[uuid.UUID]:
    return list(
        (await db.execute(select(BGPLGPeer.id).where(BGPLGPeer.bmp_router_id == router_id)))
        .scalars()
        .all()
    )


def mark_neighbour_state(peer: BGPLGPeer, state: str, now: datetime) -> None:
    if peer.session_state == state:
        return
    peer.session_state = state
    peer.last_state_change = now
    if state == _STATE_ESTABLISHED:
        peer.uptime_started_at = now
    else:
        peer.uptime_started_at = None
    if state == _STATE_DOWN:
        peer.last_flap_at = now


async def mark_router_disconnected(
    db: AsyncSession, router: BGPLGBMPRouter, now: datetime, *, error: str | None = None
) -> None:
    """The BMP session is gone: what its neighbours are doing is not known.

    Neighbours already reported down stay down. Routes are kept until
    ``BMP_STALE_HOLD`` has passed (:func:`expire_stale_bmp`).
    """
    if router.state == "connected":
        router.state = "disconnected"
        router.disconnected_at = now
    if error:
        router.last_error = error
    peers = (
        (await db.execute(select(BGPLGPeer).where(BGPLGPeer.bmp_router_id == router.id)))
        .scalars()
        .all()
    )
    for peer in peers:
        if peer.session_state == _STATE_ESTABLISHED:
            mark_neighbour_state(peer, _STATE_UNKNOWN, now)


async def shut_router(db: AsyncSession, router: BGPLGBMPRouter, now: datetime) -> None:
    """Stop monitoring ``router`` (it or its collector was disabled): withdraw
    everything now, with no hold, and forget what its neighbours were doing."""
    await mark_router_disconnected(db, router, now)
    ids = await router_peer_ids(db, router.id)
    await withdraw_peer_routes(db, ids, now=now)
    for peer in (await db.execute(select(BGPLGPeer).where(BGPLGPeer.id.in_(ids)))).scalars():
        # "down" too: nothing watches it, so it is not an alert either.
        mark_neighbour_state(peer, _STATE_UNKNOWN, now)
        peer.prefixes_received = peer.prefixes_accepted = 0
    router.route_count = 0
    router.disconnected_at = None


@dataclass
class NeighbourKey:
    peer_type: int
    distinguisher: str
    address: str


@dataclass
class StatusResult:
    neighbours: list[dict[str, Any]] = field(default_factory=list)


def _neighbour_name(router: BGPLGBMPRouter, nb: dict[str, Any], address: str) -> str:
    table = nb.get("vrf_name") or nb.get("distinguisher") or ""
    if nb["peer_type"] == PEER_TYPE_LOC_RIB:
        label = f"Loc-RIB {table}".strip() if table else "Loc-RIB"
    else:
        label = f"{address} {table}".strip() if table else address
    return f"{router.name}: {label}"[:255]


async def apply_router_status(
    db: AsyncSession,
    collector: LookingGlassCollector,
    router: BGPLGBMPRouter,
    report: dict[str, Any],
) -> StatusResult:
    """Fold one router's status report into the router and neighbour rows."""
    now = datetime.now(UTC)
    result = StatusResult()
    router.stats = report.get("stats") or None
    connected = report.get("state") == "connected"
    if not connected:
        await mark_router_disconnected(db, router, now, error=report.get("error"))
        return result

    if router.state != "connected":
        router.state = "connected"
        router.connected_at = now
        router.disconnected_at = None
        router.last_error = None
    router.sys_name = report.get("sys_name") or router.sys_name
    router.sys_descr = report.get("sys_descr") or router.sys_descr
    router.route_count = int(report.get("route_count") or 0)
    if report.get("error"):
        router.last_error = report["error"]

    existing = (
        (await db.execute(select(BGPLGPeer).where(BGPLGPeer.bmp_router_id == router.id)))
        .scalars()
        .all()
    )
    by_key = {(p.bmp_peer_type, p.peer_distinguisher, str(p.peer_address)): p for p in existing}
    asn_by_number = {
        int(number): asn_id
        for number, asn_id in (await db.execute(select(ASN.number, ASN.id))).all()
    }
    seen: set[uuid.UUID] = set()
    for nb in report.get("neighbours") or []:
        address = _canonical_address(nb["address"])
        if address is None:
            continue
        key = (nb["peer_type"], nb.get("distinguisher") or "", address)
        peer = by_key.get(key)
        # Peer Down reason 5 (RFC 7854 section 4.9) is not an outage: the
        # router stopped monitoring this peer, so drop it.
        if nb.get("deconfigured"):
            if peer is not None:
                await db.delete(peer)
                by_key.pop(key)
            continue
        created = peer is None
        if peer is None:
            peer = BGPLGPeer(
                id=uuid.uuid4(),
                name=_neighbour_name(router, nb, address),
                collector_id=collector.id,
                source=PEER_SOURCE_BMP,
                bmp_router_id=router.id,
                bmp_peer_type=key[0],
                peer_distinguisher=key[1],
                peer_address=address,
                local_asn=0,
                peer_asn=0,
                session_state=_STATE_UNKNOWN,
            )
            db.add(peer)
            by_key[key] = peer
        peer.name = _neighbour_name(router, nb, address)
        peer.peer_asn = nb.get("peer_asn") or peer.peer_asn or 0
        peer.local_asn = nb.get("local_asn") or peer.local_asn or 0
        peer.peer_bgp_id = nb.get("bgp_id")
        peer.matched_asn_id = asn_by_number.get(peer.peer_asn)
        peer.max_prefixes = router.max_routes
        if nb.get("address_families"):
            peer.address_families = list(nb["address_families"])
        counts = nb.get("view_counts") or {}
        if nb["peer_type"] == PEER_TYPE_LOC_RIB:
            accepted = received = int(counts.get(RIB_VIEW_LOC_RIB) or 0)
        else:
            accepted = int(counts.get(RIB_VIEW_POST_POLICY) or 0)
            received = int(counts.get(RIB_VIEW_PRE_POLICY) or 0) or accepted
        peer.prefixes_received = received
        peer.prefixes_accepted = accepted
        seen.add(peer.id)
        if nb.get("up"):
            mark_neighbour_state(peer, _STATE_ESTABLISHED, now)
            peer.last_down_reason = None
        else:
            mark_neighbour_state(peer, _STATE_DOWN, now)
            peer.last_down_reason = nb.get("down_reason")
            await db.flush()
            await withdraw_peer_routes(db, [peer.id], now=now)
        await db.flush()
        result.neighbours.append(
            {
                "router_id": str(router.id),
                "peer_type": key[0],
                "distinguisher": key[1],
                "address": nb["address"],
                "peer_id": str(peer.id),
                "created": created,
            }
        )

    if report.get("neighbours_complete"):
        missing = [p for p in by_key.values() if p.id not in seen]
        for peer in missing:
            if peer.session_state != _STATE_DOWN:
                mark_neighbour_state(peer, _STATE_DOWN, now)
                peer.last_down_reason = "not reported since the router's BMP session restarted"
                peer.prefixes_received = peer.prefixes_accepted = 0
        await db.flush()
        await withdraw_peer_routes(db, [p.id for p in missing], now=now)
    return result


@dataclass
class BMPRoutesResult:
    upserted: int = 0
    withdrawn: int = 0
    swept: int = 0
    active_count: int = 0
    errors: list[str] = field(default_factory=list)


def _parse_prefix(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_network(str(value), strict=True))
    except ValueError:
        return None


async def ingest_bmp_routes(
    db: AsyncSession,
    peer: BGPLGPeer,
    rib_view: str,
    routes: list[dict[str, Any]],
    withdrawn: list[dict[str, Any]],
    *,
    sweep_before: datetime | None = None,
) -> BMPRoutesResult:
    """Apply one batch of changes to ``peer``'s ``rib_view`` table. Idempotent."""
    assert rib_view != RIB_VIEW_BGP
    now = datetime.now(UTC)
    result = BMPRoutesResult()
    rd = peer.peer_distinguisher

    valid: dict[tuple[str, int], dict[str, Any]] = {}
    for r in routes:
        prefix = _parse_prefix(r.get("prefix"))
        next_hop = _canonical_address(str(r.get("next_hop")))
        if prefix is None or next_hop is None:
            if len(result.errors) < 20:
                result.errors.append(f"skipped malformed route {r.get('prefix')!r}")
            continue
        valid[(prefix, int(r.get("path_id") or 0))] = {**r, "prefix": prefix, "next_hop": next_hop}

    if valid:
        rpki = await derive_rpki_status_batch(
            db,
            {
                (prefix, int(r["origin_asn"]))
                for (prefix, _), r in valid.items()
                if r.get("origin_asn") is not None
            },
        )
        links_cache = await get_resolution_cache(db)
        vrf_index = await build_vrf_rt_index(db)
        rows: list[dict[str, Any]] = []
        for (prefix, path_id), r in valid.items():
            origin = r.get("origin_asn")
            links = resolve_route_links(links_cache, prefix, origin)
            ext = list(r.get("ext_communities") or [])
            vpn_vrf = match_vrf_for_route(ext, vrf_index)
            rows.append(
                {
                    "id": uuid.uuid4(),
                    "peer_id": peer.id,
                    "rib_view": rib_view,
                    "prefix": prefix,
                    "path_id": path_id,
                    "route_distinguisher": rd,
                    "next_hop": r["next_hop"],
                    "origin_asn": origin,
                    "as_path": list(r.get("as_path") or []),
                    "local_pref": r.get("local_pref"),
                    "med": r.get("med"),
                    "communities": list(r.get("communities") or []),
                    "large_communities": list(r.get("large_communities") or []),
                    "ext_communities": ext,
                    "rpki_status": (
                        rpki.get((prefix, int(origin)), "unknown")
                        if origin is not None
                        else "unknown"
                    ),
                    # Loc-RIB holds the router's selected paths (RFC 9069).
                    "is_best": rib_view == RIB_VIEW_LOC_RIB,
                    "matched_block_id": links.block_id,
                    "matched_subnet_id": links.subnet_id,
                    "matched_space_id": links.space_id,
                    "matched_asn_id": links.asn_id,
                    "matched_vrf_id": vpn_vrf if vpn_vrf is not None else links.vrf_id,
                    "first_seen_at": now,
                    "last_seen_at": now,
                }
            )
        conflict_keys = ["peer_id", "rib_view", "prefix", "route_distinguisher", "path_id"]
        # Rows go as parameters, not as one VALUES clause: compiling a
        # thousand-row clause per batch was the slowest part of the ingest.
        stmt = insert(BGPLGRoute.__table__)  # type: ignore[arg-type]
        refreshed: dict[str, Any] = {
            name: stmt.excluded[name]
            for name in rows[0]
            if name not in conflict_keys and name not in ("id", "first_seen_at")
        }
        refreshed["withdrawn_at"] = None
        refreshed["modified_at"] = func.now()
        upsert = stmt.on_conflict_do_update(
            index_elements=conflict_keys,
            index_where=text("rib_view <> 'bgp'"),
            set_=refreshed,
        )
        for chunk in _chunks(rows):
            await db.execute(upsert, chunk)
        result.upserted = len(rows)

    gone: list[tuple[str, int]] = []
    for w in withdrawn:
        prefix = _parse_prefix(w.get("prefix"))
        if prefix is not None:
            gone.append((prefix, int(w.get("path_id") or 0)))
    base = (
        BGPLGRoute.peer_id == peer.id,
        BGPLGRoute.rib_view == rib_view,
        BGPLGRoute.withdrawn_at.is_(None),
    )
    for chunk in _chunks(gone):
        res = await db.execute(
            update(BGPLGRoute)
            .where(*base, tuple_(BGPLGRoute.prefix, BGPLGRoute.path_id).in_(chunk))
            .values(withdrawn_at=now, last_flap_at=now, flap_count=BGPLGRoute.flap_count + 1)
            .execution_options(synchronize_session=False)
        )
        result.withdrawn += res.rowcount or 0  # type: ignore[attr-defined]

    if sweep_before is not None:
        res = await db.execute(
            update(BGPLGRoute)
            .where(*base, BGPLGRoute.last_seen_at < sweep_before)
            .values(withdrawn_at=now)
            .execution_options(synchronize_session=False)
        )
        result.swept = res.rowcount or 0  # type: ignore[attr-defined]
        result.active_count = (
            await db.execute(select(func.count()).select_from(BGPLGRoute).where(*base))
        ).scalar_one()
    return result


async def expire_stale_bmp(db: AsyncSession) -> dict[str, int]:
    """Beat-side cleanup: the stale hold, dead collectors, and old withdrawals."""
    now = datetime.now(UTC)
    # A collector that stopped heartbeating can't report its routers as gone.
    dead = (
        (
            await db.execute(
                select(BGPLGBMPRouter)
                .join(LookingGlassCollector)
                .where(
                    BGPLGBMPRouter.state == "connected",
                    LookingGlassCollector.status == "unreachable",
                )
            )
        )
        .scalars()
        .all()
    )
    for router in dead:
        await mark_router_disconnected(db, router, now, error="collector unreachable")

    expired = (
        (
            await db.execute(
                select(BGPLGBMPRouter).where(
                    BGPLGBMPRouter.disconnected_at.is_not(None),
                    BGPLGBMPRouter.disconnected_at < now - BMP_STALE_HOLD,
                )
            )
        )
        .scalars()
        .all()
    )
    withdrawn = 0
    for router in expired:
        ids = await router_peer_ids(db, router.id)
        withdrawn += await withdraw_peer_routes(db, ids, now=now)
        if ids:
            await db.execute(
                update(BGPLGPeer)
                .where(BGPLGPeer.id.in_(ids))
                .values(prefixes_received=0, prefixes_accepted=0)
            )
        router.route_count = 0
        router.disconnected_at = None

    res = await db.execute(
        delete(BGPLGRoute)
        .where(
            BGPLGRoute.rib_view != RIB_VIEW_BGP,
            BGPLGRoute.withdrawn_at < now - BMP_WITHDRAWN_RETENTION,
        )
        .execution_options(synchronize_session=False)
    )
    return {
        "routers_expired": len(expired),
        "routes_withdrawn": withdrawn,
        "routes_deleted": res.rowcount or 0,  # type: ignore[attr-defined]
    }


__all__ = [
    "BMP_STALE_HOLD",
    "BMP_WITHDRAWN_RETENTION",
    "PEER_TYPE_LOC_RIB",
    "apply_router_status",
    "expire_stale_bmp",
    "ingest_bmp_routes",
    "lock_router",
    "mark_neighbour_state",
    "mark_router_disconnected",
    "router_peer_ids",
    "shut_router",
    "withdraw_peer_routes",
]
