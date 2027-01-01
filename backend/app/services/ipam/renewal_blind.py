"""Leases whose renewals cannot be seen (#6155).

An agentless DHCP server (Windows, FortiGate) is polled: a renewal shows only as
a new lease expiry. A lease with no expiry (a Windows reservation) or an
unlimited one never gets a new one, so nothing its server says tells a client
that is there from one that left. Unless another source (ping, ARP, SNMP, L2
sniffing, a scan) has seen the address, its presence is **unknown**: neither
seen nor gone. Kea agents report each renewal, so their leases never qualify.

Read from the stored lease, so there is nothing to migrate: the pull keeps the
expiry exactly as the server reports it.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, exists, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased
from sqlalchemy.sql.elements import ColumnElement

from app.drivers.dhcp.registry import AGENTLESS_DRIVERS, is_agentless
from app.models.dhcp import DHCPLease, DHCPScope, DHCPServer
from app.models.ipam import IPAddress, Subnet

# An unlimited lease expires at the end of time (``infinity`` in the database).
_UNLIMITED_FROM = datetime(9999, 1, 1, tzinfo=UTC)
# How long another source's sighting keeps answering for such an address on the
# address pages: the age at which the Seen dot would otherwise turn "cold".
ADDRESS_SIGHTING_WINDOW = timedelta(days=7)
# PostgreSQL takes 32,767 arguments in one statement, and each id is one.
_IDS_PER_QUERY = 10_000
# ``last_seen_method`` values that are not another source's sighting.
_NOT_A_SIGHTING = ("dhcp", "manual")


def lease_unknown_reason(driver: str, expires_at: datetime | None) -> str | None:
    """Why this lease's renewals cannot be seen, or None when they can."""
    if not is_agentless(driver) or (expires_at is not None and expires_at.year < 9999):
        return None
    if expires_at is not None:
        return "An unlimited lease shows no renewals"
    if driver == "windows_dhcp":
        return "Windows does not report renewals for reservations"
    return "The DHCP server reports no expiry for this lease, so renewals cannot be seen"


def _blind_lease_select(*columns: Any) -> Any:
    """Active blind leases held on an ``IPAddress`` row (correlated).

    A lease the pull could place has a scope, and holds the row in that scope's
    subnet. One it could not place has none, and only says something about the
    row while no other live subnet contains the number: with the same network in
    two IP spaces nothing tells whose address it is.
    """
    other = aliased(Subnet)
    elsewhere = exists(
        select(other.id).where(
            other.id != IPAddress.subnet_id,
            other.deleted_at.is_(None),
            other.network.op(">>=")(DHCPLease.ip_address),
        )
    ).correlate(IPAddress, DHCPLease)
    return (
        select(*columns)
        .select_from(DHCPLease)
        .join(DHCPServer, DHCPServer.id == DHCPLease.server_id)
        .outerjoin(DHCPScope, DHCPScope.id == DHCPLease.scope_id)
        .where(
            DHCPServer.driver.in_(AGENTLESS_DRIVERS),
            DHCPLease.state == "active",
            or_(DHCPLease.expires_at.is_(None), DHCPLease.expires_at >= _UNLIMITED_FROM),
            DHCPLease.ip_address == IPAddress.address,
            or_(
                DHCPScope.subnet_id == IPAddress.subnet_id,
                and_(DHCPLease.scope_id.is_(None), ~elsewhere),
            ),
            or_(IPAddress.mac_address.is_(None), DHCPLease.mac_address == IPAddress.mac_address),
        )
    )


def holds_blind_lease() -> ColumnElement[bool]:
    """WHERE clause on ``IPAddress``: a lease with unseeable renewals holds it.

    For rules that call a row gone when nothing saw it lately: such a row is
    only unseen, so they leave it out. A row another source saw lately does not
    match "gone" anyway.
    """
    return exists(_blind_lease_select(DHCPLease.id).correlate(IPAddress))


def seen_only_by_blind_lease() -> ColumnElement[bool]:
    """WHERE clause on ``IPAddress``: the row's stamp is just such a lease being
    listed, so rules that need a sighting must not count it."""
    return and_(IPAddress.last_seen_method == "dhcp", holds_blind_lease())


async def blind_address_ids(db: AsyncSession, ids: Sequence[Any]) -> set[Any]:
    """Which of these ``IPAddress`` ids :func:`holds_blind_lease` matches."""
    found: set[Any] = set()
    # In parts: a whole subnet can be more ids than one statement may carry.
    for start in range(0, len(ids), _IDS_PER_QUERY):
        part = ids[start : start + _IDS_PER_QUERY]
        stmt = select(IPAddress.id).where(IPAddress.id.in_(part), holds_blind_lease())
        found.update((await db.execute(stmt)).scalars().all())
    return found


async def mark_unknown_presence(db: AsyncSession, rows: Sequence[IPAddress]) -> None:
    """Set ``seen_unknown_reason`` on each row whose presence is unknown."""
    cutoff = datetime.now(UTC) - ADDRESS_SIGHTING_WINDOW
    open_rows = {}
    for row in rows:
        row.seen_unknown_reason = None  # type: ignore[attr-defined]
        other = row.last_seen_method not in (None, *_NOT_A_SIGHTING)
        if not (other and row.last_seen_at is not None and row.last_seen_at >= cutoff):
            open_rows[row.id] = row
    if not open_rows:
        return
    stmt = (
        _blind_lease_select(IPAddress.id, DHCPServer.driver, DHCPLease.expires_at)
        .join(IPAddress, IPAddress.address == DHCPLease.ip_address)
        .where(IPAddress.id.in_(open_rows))
    )
    for row_id, driver, expires_at in (await db.execute(stmt)).all():
        open_rows[row_id].seen_unknown_reason = lease_unknown_reason(  # type: ignore[attr-defined]
            driver, expires_at
        )
