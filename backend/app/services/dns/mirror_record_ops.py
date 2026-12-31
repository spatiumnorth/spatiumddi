"""Send an integration mirror's DNS record changes to the servers (#7141).

The Kubernetes, Tailscale and NetBird mirrors write ``DNSRecord`` rows. In a
group without views a record reaches a daemon only as a queued record op, so
every row they add, change or remove is queued here, as an import's are.

Callable from a request or a Celery task: the ops are rows in the caller's
transaction, and the agents are woken after its commit.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns import is_agentless
from app.models.dns import DNSRecord, DNSZone
from app.services.dns.record_ops import (
    defer_dns_group_wake,
    enqueue_record_ops_batch,
    record_op_payload,
    resolve_primary_server,
    sweep_zone_ops,
)
from app.services.dns.serial import bump_zone_serial
from app.services.lock_order import lock_zone_rows


@dataclass
class MirrorRecordChanges:
    """What one run did to a mirror's records."""

    #: ``(zone_id, payload)``, the payload taken before the row went or moved.
    deletes: list[tuple[uuid.UUID, dict[str, Any]]] = field(default_factory=list)
    updates: list[DNSRecord] = field(default_factory=list)
    creates: list[DNSRecord] = field(default_factory=list)

    def delete(self, row: DNSRecord) -> None:
        """Note ``row``'s removal. Call BEFORE ``db.delete(row)``."""
        self.deletes.append((row.zone_id, record_op_payload(row)))


async def queue_mirror_record_changes(db: AsyncSession, changes: MirrorRecordChanges) -> None:
    """Queue ``changes``: per zone one serial bump and one batch, deletes first.

    A zone that is in the Trash, or that SpatiumDDI does not author (secondary,
    stub, forward), is left alone. No changes queue nothing and leave every
    serial as it is."""
    if not (changes.deletes or changes.updates or changes.creates):
        return
    await db.flush()
    zone_ids = {
        *(zone_id for zone_id, _ in changes.deletes),
        *(r.zone_id for r in (*changes.updates, *changes.creates)),
    }
    zones = (
        (
            await db.execute(
                select(DNSZone).where(DNSZone.id.in_(zone_ids), DNSZone.zone_type == "primary")
            )
        )
        .scalars()
        .all()
    )
    # Every zone's row in id order before the first bump (``lock_order``).
    await lock_zone_rows(db, [z.id for z in zones])
    for zone in sorted(zones, key=lambda z: z.id):
        ops = [
            *({"op": "delete", "record": p} for zid, p in changes.deletes if zid == zone.id),
            *(
                {"op": op, "record": record_op_payload(r)}
                for op, rows in (("update", changes.updates), ("create", changes.creates))
                for r in rows
                if r.zone_id == zone.id
            ),
        ]
        target_serial = bump_zone_serial(zone)
        await enqueue_record_ops_batch(
            db, zone, [{**o, "target_serial": target_serial} for o in ops]
        )
    defer_dns_group_wake(db, {z.group_id for z in zones})


async def queue_target_record_deletes(
    db: AsyncSession, *, own_fk: str, target_id: uuid.UUID
) -> None:
    """Queue the deletes an integration target's removal owes the servers.

    Call BEFORE ``db.delete(target)``, while the rows its cascade takes are
    still there. A record in a zone that stays is queued like any other delete.
    A zone the target owns goes with it: agents drop it with their next bundle,
    so its waiting ops are discarded, and only a server without an agent, which
    keeps the zone, is told to take the names out of it.
    """
    changes = MirrorRecordChanges()
    owned: dict[uuid.UUID, list[DNSRecord]] = {}
    zone_col = getattr(DNSZone, own_fk, None)
    if zone_col is not None:
        for zone_id in await db.scalars(select(DNSZone.id).where(zone_col == target_id)):
            owned[zone_id] = []
    for row in await db.scalars(select(DNSRecord).where(getattr(DNSRecord, own_fk) == target_id)):
        if row.zone_id in owned:
            owned[row.zone_id].append(row)
        else:
            changes.delete(row)
            await db.delete(row)
    await queue_mirror_record_changes(db, changes)

    await lock_zone_rows(db, owned)
    for zone_id, rows in sorted(owned.items()):
        zone = await db.get(DNSZone, zone_id)
        if zone is None:
            continue
        await sweep_zone_ops(db, zone, zone.group_id)
        primary = await resolve_primary_server(db, zone)
        if rows and primary is not None and is_agentless(primary.driver):
            # The rows are left to the cascade; the ops outlive the zone row
            # (``zone_id`` is SET NULL) and are sent by zone name.
            await enqueue_record_ops_batch(
                db, zone, [{"op": "delete", "record": record_op_payload(r)} for r in rows]
            )
