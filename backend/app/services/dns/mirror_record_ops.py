"""Send an integration mirror's DNS record changes to the servers (#7141).

The Kubernetes, Tailscale and NetBird mirrors write ``DNSRecord`` rows. In a
group without views a record reaches a daemon only as a queued record op, so
every row they add, change or remove is queued here, as an import's are.

Callable from a request or a Celery task: the ops are rows in the caller's
transaction, and the agents are woken after its commit.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns import is_agentless
from app.models.audit import AuditLog
from app.models.dns import DNSRecord, DNSZone
from app.services.dns.record_ops import (
    defer_dns_group_wake,
    enqueue_record_ops_batch,
    record_op_payload,
    resolve_primary_server,
    sweep_zone_ops,
)
from app.services.dns.serial import bump_zone_serial
from app.services.integration_ownership import INTEGRATION_OWNERSHIP, defer_audit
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


async def release_unbound_mirror_zones(
    db: AsyncSession,
    *,
    own_fk: str,
    target_id: uuid.UUID,
    bound_group_id: uuid.UUID | None,
    domain: str = "",
    host_names: Collection[str] | None = None,
    user: Any = None,
) -> int:
    """Hand a Tailscale / NetBird zone the target no longer feeds to the operator
    (#7395). Returns how many were released.

    A zone is released when it is outside the DNS group the target is bound to
    (unbound, or bound to another one). With ``host_names`` (the source's
    machine names) one in the bound group is released too when it is not the
    zone of ``domain``, the one the sync writes to, and no machine is under it
    but for those under ``domain``, which may lie inside it. The zone and its records keep
    their content and lose their owner, so a person can edit and delete them; a
    later sync leaves the zone alone, as it does any zone of a person's.
    """
    zones = (
        (
            await db.execute(
                select(DNSZone)
                .where(getattr(DNSZone, own_fk) == target_id)
                .execution_options(include_deleted=True)
            )
        )
        .scalars()
        .all()
    )
    hosts = None if host_names is None else {h.strip().rstrip(".").lower() for h in host_names}

    fed = "." + domain.strip().rstrip(".").lower()

    def abandoned(zone: DNSZone) -> bool:
        if zone.group_id != bound_group_id:
            return True
        suffix = "." + zone.name.rstrip(".").lower()
        if hosts is None or suffix == fed:
            return False
        inside = fed.endswith(suffix)
        return not any(h.endswith(suffix) and not (inside and h.endswith(fed)) for h in hosts)

    released = [z for z in zones if abandoned(z)]
    if not released:
        return 0
    await lock_zone_rows(db, [z.id for z in released])
    for zone in released:
        records = await db.scalars(
            select(DNSRecord)
            .where(DNSRecord.zone_id == zone.id, getattr(DNSRecord, own_fk) == target_id)
            .execution_options(include_deleted=True)
        )
        for record in records:
            setattr(record, own_fk, None)
            # Not IPAM's either: an ownerless auto record reads as its leftover.
            record.auto_generated = False
        setattr(zone, own_fk, None)
        defer_audit(
            db,
            AuditLog(
                user_id=user.id if user else None,
                user_display_name=user.display_name if user else "system",
                auth_source=user.auth_source if user else "system",
                action="update",
                resource_type="dns_zone",
                resource_id=str(zone.id),
                resource_display=zone.name,
                changed_fields=[own_fk],
                old_value={own_fk: str(target_id)},
                new_value={
                    own_fk: None,
                    "integration": INTEGRATION_OWNERSHIP[own_fk],
                    "outcome": "released",
                },
                result="success",
            ),
        )
    await db.flush()
    return len(released)


async def remove_mirror_names(
    db: AsyncSession, *, own_fk: str, target_id: uuid.UUID, group_id: uuid.UUID
) -> int:
    """Take the target's records out of its zones in ``group_id``: no machine of
    the source has a name any more (#7395). Returns how many."""
    changes = MirrorRecordChanges()
    rows = await db.scalars(
        select(DNSRecord)
        .join(DNSZone, DNSZone.id == DNSRecord.zone_id)
        .where(
            getattr(DNSRecord, own_fk) == target_id,
            getattr(DNSZone, own_fk) == target_id,
            DNSZone.group_id == group_id,
        )
    )
    for row in rows:
        changes.delete(row)
        await db.delete(row)
    await queue_mirror_record_changes(db, changes)
    return len(changes.deletes)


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
