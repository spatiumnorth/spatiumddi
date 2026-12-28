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


async def free_registered_rows(
    db: AsyncSession, rows: Sequence[IPAddress], warnings: list[str]
) -> list[IPAddress]:
    """The rows of ``rows`` (their source no longer reports them) to delete.

    A row a registry entry names is kept as a free address instead, still the
    mirror's, and named in ``warnings`` once, when it is freed."""
    if not rows:
        return []
    ids = [row.id for row in rows]
    registered: set[uuid.UUID] = set()
    for start in range(0, len(ids), _CHUNK):
        registered.update(
            await db.scalars(
                select(IPAddress.id).where(
                    IPAddress.id.in_(ids[start : start + _CHUNK]), registered_clause()
                )
            )
        )
    for row in rows:
        if row.id not in registered or (row.status == "available" and not row.auto_from_lease):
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
