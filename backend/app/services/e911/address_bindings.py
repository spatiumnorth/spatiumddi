"""Keep an E911 binding when an automatic path would delete its address row (#3899).

``erl_binding.ip_address_id`` is ``ON DELETE CASCADE``, so every automatic path
that deletes an address row - a DHCP lease mirror going with its lease, a
reservation's mirror going with its reservation, its scope or its subnet - took
the ``ip`` binding on that row with it, and the phone's dispatchable location
fell back to a coarser one (or none) without a word. #3891 refuses the
operator-driven permanent deletes; these paths are not a request to delete that
address, so refusing would block a lease expiring. They keep the row instead,
as a free address that still carries the binding (what deleting a reservation
alone has always left), and a reservation that moves takes the binding along.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection

from sqlalchemy import String, case, cast, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPStaticAssignment
from app.models.e911 import ERLBinding
from app.models.ipam import IPAddress
from app.services.ipam.hung_records import registered_clause


async def bound_ip_ids(db: AsyncSession, ids: Collection[uuid.UUID]) -> set[uuid.UUID]:
    """The subset of these address rows an ``ip`` binding is keyed to."""
    if not ids:
        return set()
    res = await db.execute(
        select(ERLBinding.ip_address_id).where(ERLBinding.ip_address_id.in_(ids))
    )
    return {i for (i,) in res.all()}


async def keep_row_if_bound(db: AsyncSession, row: IPAddress) -> bool:
    """Instead of deleting ``row``: free it up and keep it when a binding names it.

    Returns True when the row was kept (the caller must not delete it, count it
    as removed or forget it); False when nothing is bound and the caller deletes
    as before. A kept row is a plain ``available`` address: whatever the lease or
    reservation put on it (client, name, MAC, links back to them) is cleared, the
    binding is the only thing it still carries.
    """
    if not await bound_ip_ids(db, [row.id]):
        return False
    await _free_row(db, row)
    return True


async def keep_row_if_registered(db: AsyncSession, row: IPAddress) -> bool:
    """:func:`keep_row_if_bound` for a LEASE's row, which any registry entry keeps:
    an E911 binding, an OT or BACnet device, a multicast membership or a DICOM AE
    title (#6952). Not for a reservation's row, whose delete takes them."""
    if not await db.scalar(
        select(IPAddress.id)
        .where(IPAddress.id == row.id, registered_clause())
        .execution_options(include_deleted=True)
    ):
        return False
    await _free_row(db, row)
    return True


async def _free_row(db: AsyncSession, row: IPAddress) -> None:
    row.status = "available"
    row.hostname = ""
    row.mac_address = None
    row.auto_from_lease = False
    row.dhcp_lease_id = None
    row.static_assignment_id = None
    # The binding says "the device on THIS address is in that room"; with the
    # device gone, the next one to be given the address would be handed the old
    # room - a precise answer about the wrong phone, which is worse than the
    # coarser live one (E911.md). Kept for the operator, but inactive until they
    # re-activate it (the resolver only walks active bindings).
    await deactivate_ip_bindings(db, [row.id], "its address was released")


async def deactivate_ip_bindings(db: AsyncSession, ids: Collection[uuid.UUID], why: str) -> None:
    """Switch the ``ip`` bindings of these addresses off, saying ``why`` in their notes."""
    if not ids:
        return
    await db.execute(
        update(ERLBinding)
        .where(ERLBinding.ip_address_id.in_(ids), ERLBinding.is_active.is_(True))
        .values(
            is_active=False,
            notes=func.concat(
                ERLBinding.notes,
                case((ERLBinding.notes == "", ""), else_=" "),
                f"[Deactivated: {why}; re-activate when the new device is known.]",
            ),
        )
        .execution_options(synchronize_session=False)
    )


async def carry_ip_bindings(db: AsyncSession, old_id: uuid.UUID, new_id: uuid.UUID) -> bool:
    """Re-point the ``ip`` binding on ``old_id`` at ``new_id`` (a reservation that moved).

    Not when ``new_id`` already carries its own binding (one per address): the
    old row is then kept by :func:`keep_row_if_bound` rather than losing it.
    Returns True when a binding moved.
    """
    if not await bound_ip_ids(db, [old_id]) or await bound_ip_ids(db, [new_id]):
        return False
    await db.execute(
        update(ERLBinding)
        .where(ERLBinding.ip_address_id == old_id)
        .values(ip_address_id=new_id)
        .execution_options(synchronize_session=False)
    )
    return True


async def bound_static_mirror_ids(
    db: AsyncSession, scope_ids: Collection[uuid.UUID]
) -> list[uuid.UUID]:
    """The address rows of these scopes' reservations that an ``ip`` binding names (#4286).

    Trashed reservations count: a scope's mirror rows are found by the
    reservation's back-link, whatever the reservation's own stamp.
    """
    if not scope_ids:
        return []
    reservations = select(cast(DHCPStaticAssignment.id, String)).where(
        DHCPStaticAssignment.scope_id.in_(list(scope_ids))
    )
    res = await db.execute(
        select(IPAddress.id)
        .join(ERLBinding, ERLBinding.ip_address_id == IPAddress.id)
        .where(IPAddress.static_assignment_id.in_(reservations))
        .execution_options(include_deleted=True)
    )
    return list(res.scalars().all())
