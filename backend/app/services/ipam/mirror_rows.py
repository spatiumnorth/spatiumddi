"""What a DHCP mirror does with a row something is registered on (#6952)."""

from __future__ import annotations

import uuid
from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPAddress
from app.services.e911.address_bindings import deactivate_ip_bindings, keep_row_if_registered
from app.services.ipam.hung_records import registered_clause

_CHUNK = 5000  # asyncpg's bind-parameter limit is 32767


async def _registered_ids(db: AsyncSession, ids: Sequence[uuid.UUID]) -> set[uuid.UUID]:
    found: set[uuid.UUID] = set()
    for start in range(0, len(ids), _CHUNK):
        found.update(
            await db.scalars(
                select(IPAddress.id).where(
                    IPAddress.id.in_(ids[start : start + _CHUNK]), registered_clause()
                )
            )
        )
    return found


async def without_freed_rows(db: AsyncSession, rows: Sequence[IPAddress]) -> list[IPAddress]:
    """``rows`` without those an earlier sync already freed for their registry
    entry. They stay as they are: a DNS alias given to one since is not the
    sync's to retract."""
    free = [r.id for r in rows if r.status == "available" and not r.auto_from_lease]
    held = await _registered_ids(db, free)
    return [r for r in rows if r.id not in held]


async def free_registered_rows(
    db: AsyncSession, rows: Sequence[IPAddress], warnings: list[str]
) -> list[IPAddress]:
    """The rows of ``rows`` (their source no longer reports them, and
    :func:`without_freed_rows` has been applied) to delete.

    A row a registry entry names is kept as a free address instead, still the
    mirror's, and named in ``warnings`` once, when it is freed."""
    if not rows:
        return []
    ids = sorted(row.id for row in rows)
    registered = await _registered_ids(db, ids)
    if registered:
        # A freed row is written on its own, in the order the sync read the
        # rows. A subnet delete locks them by id, so take the whole set that
        # way first, or a sync and a delete meeting here deadlock.
        for start in range(0, len(ids), _CHUNK):
            await db.execute(
                select(IPAddress.id)
                .where(IPAddress.id.in_(ids[start : start + _CHUNK]))
                .order_by(IPAddress.id)
                .with_for_update()
            )
    for row in rows:
        if row.id not in registered:
            continue
        await keep_row_if_registered(db, row)
        warnings.append(
            f"address {row.address} is no longer reported; kept as a free address because "
            "an E911 binding, a device, a multicast membership or a DICOM title is on it"
        )
    return [row for row in rows if row.id not in registered]


def takes_another_mac(row: IPAddress, mac: str | None) -> bool:
    """Whether a lease mirror is about to name another device."""

    def _hex(value: object) -> str:
        return "".join(c for c in str(value or "").lower() if c.isalnum())

    return bool(
        row.auto_from_lease and mac and row.mac_address and _hex(row.mac_address) != _hex(mac)
    )


async def release_bindings_of_replaced(db: AsyncSession, rows: Sequence[IPAddress]) -> None:
    """An E911 pin says where one device is: the next one to be leased the
    address must not be answered with that room."""
    ids = [row.id for row in rows]
    for start in range(0, len(ids), _CHUNK):
        await deactivate_ip_bindings(
            db, ids[start : start + _CHUNK], "its address was leased to another device"
        )
