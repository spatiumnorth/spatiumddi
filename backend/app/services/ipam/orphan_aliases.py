"""Which trashed DNS records are an orphan's withdrawn aliases (#2604, #3189).

DNS Zone "None" keeps an address's aliases the same way, under a batch of its
own (:func:`zone_none_alias_batch_id`); they come back when the address is
published again (#6880).

Mark as Orphan withdraws an address's aliases (soft-deletes them under the
address's orphan batch, :func:`orphan_alias_batch_id`) so the address's own
Restore can bring them back, and an orphan has no time limit. While the
address is still an orphan those rows belong to it: the Trash does not offer
them alone, the retention sweep leaves them, and deleting the address for good
deletes them with it.

The batch id is what makes a row one of these, not "its address is an orphan
now": an alias the operator trashed by hand before the address was orphaned
keeps its own batch, is not brought back by the address's Restore, and so
stays an ordinary Trash row. Mark as Orphan leaves such a row in the Trash
(#3189), so the Trash refuses to restore it while the address is an orphan
(:func:`orphan_record_owners`): it would publish a name for a host that no
longer publishes one. It can still be deleted for good, and it ages out with
the retention sweep.
"""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

from sqlalchemy import false, func, select
from sqlalchemy.orm import aliased

from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPAddress

# The namespace of the deletion batch an orphaned address's aliases are
# withdrawn under. One batch id per address, derived rather than stored, so
# the restore finds exactly the aliases the orphan withdrew (and not one the
# operator trashed by hand) with no column to carry it.
_ORPHAN_ALIAS_BATCH_NS = uuid.UUID("5b0f3c2e-8a41-4d6e-9f27-2604a11a5e00")


def orphan_alias_batch_id(ip_id: uuid.UUID) -> uuid.UUID:
    """The ``deletion_batch_id`` Mark as Orphan stamps on the address's aliases."""
    return uuid.uuid5(_ORPHAN_ALIAS_BATCH_NS, str(ip_id))


# The namespace of the batch the aliases of an address at DNS Zone "None" wait
# under (#6880), apart from an orphan's so an orphan Restore leaves them there.
_ZONE_NONE_ALIAS_BATCH_NS = uuid.UUID("e2a9c6d4-51b7-4f0e-9c3a-6880c0de7a11")


def zone_none_alias_batch_id(ip_id: uuid.UUID) -> uuid.UUID:
    """The ``deletion_batch_id`` of the aliases waiting for the address to have a
    DNS zone again."""
    return uuid.uuid5(_ZONE_NONE_ALIAS_BATCH_NS, str(ip_id))


def waiting_alias_batch_ids(ip_id: uuid.UUID) -> tuple[uuid.UUID, uuid.UUID]:
    """Both batches that hold an address's withdrawn aliases while it keeps them."""
    return orphan_alias_batch_id(ip_id), zone_none_alias_batch_id(ip_id)


# The namespace of the batch a deleted DHCP reservation's aliases go to the
# Trash under (#6135).
_FREED_ALIAS_BATCH_NS = uuid.UUID("9d1f7a52-3c0e-4b8a-a6d4-6135c2f0e9b7")


def freed_alias_batch_id(subnet_id: uuid.UUID, address: object, hostname: str | None) -> uuid.UUID:
    """The ``deletion_batch_id`` of the aliases a deleted reservation sent to the Trash.

    Derived from the subnet, the address and the name it had, not from the
    address row's id, and the trashed records carry no ``ip_address_id``: a
    later lease expiry or purge of the row then leaves them in the Trash, and a
    reservation or allocation made again under the same name finds them.
    """
    name = (hostname or "").strip().lower()
    key = f"{subnet_id}|{address}|{name}".encode()
    digest = bytearray(hashlib.sha256(_FREED_ALIAS_BATCH_NS.bytes + key).digest()[:16])
    # A version 8 (RFC 9562, custom) UUID: see ``was_withdrawn_alias``.
    digest[6] = (digest[6] & 0x0F) | 0x80
    digest[8] = (digest[8] & 0x3F) | 0x80
    return uuid.UUID(bytes=bytes(digest))


def was_withdrawn_alias(rec: DNSRecord) -> bool:
    """An alias a deleted reservation sent to the Trash.

    Told apart by the batch id's version. Random batches are version 4, and an
    orphan's (:func:`orphan_alias_batch_id`) is version 5: one of those whose
    address row is gone has no ``ip_address_id`` either, and restores as before.
    """
    return (
        rec.ip_alias
        and rec.ip_address_id is None
        and rec.deletion_batch_id is not None
        and rec.deletion_batch_id.version == 8
    )


async def freed_alias_owner(db: Any, batch_id: uuid.UUID | None) -> uuid.UUID | None:
    """The address row the aliases of ``batch_id`` may be restored to, or None.

    One in the same subnet, at the same address, under the same name, and in
    use: not an orphan, and not ``available`` with no name. None while the
    address is free, after another host took it, and once it is gone.
    """
    rows = await db.execute(
        select(IPAddress.id, IPAddress.subnet_id, IPAddress.address, IPAddress.hostname).where(
            IPAddress.status != "orphan",
            (IPAddress.status != "available")
            | (func.trim(func.coalesce(IPAddress.hostname, "")) != ""),
        )
    )
    for ip_id, subnet_id, address, hostname in rows.all():
        if freed_alias_batch_id(subnet_id, address, hostname) == batch_id:
            return ip_id
    return None


def freed_alias_reason(value: str) -> str:
    return (
        f"it is a DNS alias ({value}) that went to the Trash with a DHCP reservation, and "
        "its address is free, under another name, or gone. Reserve or allocate the address "
        "under its former name again and restore this, or add the alias anew"
    )


async def withdrawn_alias_owners(
    db: Any, record_ids: list[uuid.UUID] | None = None, *, retention: bool = False
) -> dict[uuid.UUID, str]:
    """``{record id: address}`` for the trashed aliases an address is keeping:
    an orphan's, and those of an address at DNS Zone "None" (#6880).

    The batch id is a uuid5 of the address id, which Postgres cannot compute
    without an extension, so the candidates (trashed aliases that still have
    their address, a small set) are read and matched here. ``record_ids``
    narrows the read to those rows.

    One left waiting after its address got a zone back (its name was taken
    meanwhile) is an ordinary Trash row again, so it can be seen and dealt
    with; ``retention`` includes it, so the sweep still leaves it alone.
    """
    stmt: Any = (
        select(
            DNSRecord.id,
            DNSRecord.ip_address_id,
            DNSRecord.deletion_batch_id,
            IPAddress.address,
            IPAddress.status,
            IPAddress.forward_zone_id,
            IPAddress.extra_zone_ids,
        )
        .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
        .where(DNSRecord.ip_alias.is_(True), DNSRecord.deleted_at.is_not(None))
        .execution_options(include_deleted=True)
    )
    if record_ids is not None:
        stmt = stmt.where(DNSRecord.id.in_(record_ids))
    out: dict[uuid.UUID, str] = {}
    for rid, ip_id, batch_id, address, status, zone_id, extras in (await db.execute(stmt)).all():
        orphan = status == "orphan" and batch_id == orphan_alias_batch_id(ip_id)
        at_none = batch_id == zone_none_alias_batch_id(ip_id) and (
            retention or status == "orphan" or (zone_id is None and not extras)
        )
        if orphan or at_none:
            out[rid] = str(address)
    return out


async def orphan_record_owners(
    db: Any,
    *,
    record_ids: list[uuid.UUID] | None = None,
    batch_id: uuid.UUID | None = None,
) -> dict[uuid.UUID, tuple[str, str, str]]:
    """``{record id: (fqdn, record type, address)}`` for trashed IPAM records of an orphan
    that a restore of their own batch would bring back (#3189).

    Any batch but the zone's own: a record riding its zone's batch is purged
    when the address is orphaned (#3186), so one found there predates that
    and is left to the zone's restore as before. ``record_ids`` or
    ``batch_id`` narrows the read.
    """
    zone = aliased(DNSZone)
    stmt: Any = (
        select(DNSRecord.id, DNSRecord.fqdn, DNSRecord.record_type, IPAddress.address)
        .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
        .join(zone, zone.id == DNSRecord.zone_id)
        .where(
            DNSRecord.auto_generated.is_(True),
            DNSRecord.deleted_at.is_not(None),
            IPAddress.status == "orphan",
            zone.deletion_batch_id.is_distinct_from(DNSRecord.deletion_batch_id),
        )
        .execution_options(include_deleted=True)
    )
    if record_ids is not None:
        stmt = stmt.where(DNSRecord.id.in_(record_ids))
    if batch_id is not None:
        stmt = stmt.where(DNSRecord.deletion_batch_id == batch_id)
    return {
        rid: (fqdn, rtype, str(address))
        for rid, fqdn, rtype, address in (await db.execute(stmt)).all()
    }


async def unnamed_alias_address(db: Any, batch_id: uuid.UUID) -> tuple[str, str] | None:
    """``(fqdn, address)`` of a trashed CNAME alias in ``batch_id`` whose address
    has no name (#6028), else None.

    A CNAME names its host. Restored while the address is unnamed it would carry
    the name the address gave up, and answer for whatever takes that name next.
    """
    stmt: Any = (
        select(DNSRecord.fqdn, IPAddress.address)
        .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
        .where(
            DNSRecord.deletion_batch_id == batch_id,
            DNSRecord.ip_alias.is_(True),
            DNSRecord.record_type == "CNAME",
            DNSRecord.deleted_at.is_not(None),
            func.trim(func.coalesce(IPAddress.hostname, "")) == "",
        )
        .limit(1)
        .execution_options(include_deleted=True)
    )
    row = (await db.execute(stmt)).first()
    return (row[0], str(row[1])) if row else None


def orphan_record_reason(address: str) -> str:
    return (
        f"its IP address {address} is an orphan, so it would name a host that no "
        "longer publishes one. Restore the address first, then this record"
    )


def is_withdrawn_alias(ids: set[uuid.UUID] | dict[uuid.UUID, str]) -> Any:
    """SQL predicate over ``DNSRecord``: the row is one of ``ids``."""
    return DNSRecord.id.in_(list(ids)) if ids else false()


def refusal_reason(address: str) -> str:
    return (
        f"it is an alias withdrawn while IP address {address} is out of DNS (orphan, or "
        "DNS Zone None). Restore the address or give it a DNS zone (or delete it "
        "permanently) and the alias follows it"
    )


async def superseded_record_owners(
    db: Any,
    *,
    record_ids: list[uuid.UUID] | None = None,
    batch_id: uuid.UUID | None = None,
) -> dict[uuid.UUID, tuple[str, str, str]]:
    """``{record id: (fqdn, record type, address)}`` for trashed IPAM host / PTR
    records whose address has moved on since they were trashed (#4361).

    The record API's delete trashes an IPAM-generated record on its own. While
    it sits there a rename publishes a fresh record under the new name and
    never sees the trashed copy (only a retract purges one, #3186), so a
    restore would bring back a name IPAM gave up, beside the new one. A record
    is superseded when its address (live, not an orphan; those are
    :func:`orphan_record_owners`) now holds a record of the same type and none
    of them is this one (name, value and zone), or when the address has no name
    any more. A record whose address moved to another DNS zone is superseded
    too (#4755), as the live record is in the new zone. Aliases are
    operator-authored and follow no rename; a record riding its zone's own
    batch is reconciled by the zone's restore (#3924). ``record_ids`` or
    ``batch_id`` narrows the read.
    """
    zone = aliased(DNSZone)
    stmt: Any = (
        select(
            DNSRecord.id,
            DNSRecord.fqdn,
            DNSRecord.record_type,
            DNSRecord.name,
            DNSRecord.value,
            DNSRecord.ip_address_id,
            IPAddress.address,
            IPAddress.hostname,
            DNSRecord.zone_id,
            IPAddress.extra_zone_ids,
        )
        .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
        .join(zone, zone.id == DNSRecord.zone_id)
        .where(
            DNSRecord.auto_generated.is_(True),
            DNSRecord.ip_alias.is_(False),
            DNSRecord.record_type.in_(("A", "AAAA", "PTR")),
            DNSRecord.deleted_at.is_not(None),
            IPAddress.status != "orphan",
            zone.deletion_batch_id.is_distinct_from(DNSRecord.deletion_batch_id),
        )
        .execution_options(include_deleted=True)
    )
    if record_ids is not None:
        stmt = stmt.where(DNSRecord.id.in_(record_ids))
    if batch_id is not None:
        stmt = stmt.where(DNSRecord.deletion_batch_id == batch_id)
    candidates = (await db.execute(stmt)).all()
    if not candidates:
        return {}
    # One read of every live record of these addresses, however many there are.
    # The soft-delete filter hides trashed rows, so these are the live ones.
    live: dict[tuple[uuid.UUID, str], set[tuple[str, str, uuid.UUID]]] = {}
    for ip_id, rtype, name, value, zid in (
        await db.execute(
            select(
                DNSRecord.ip_address_id,
                DNSRecord.record_type,
                DNSRecord.name,
                DNSRecord.value,
                DNSRecord.zone_id,
            ).where(
                DNSRecord.ip_address_id.in_({c[5] for c in candidates}),
                DNSRecord.auto_generated.is_(True),
                DNSRecord.ip_alias.is_(False),
            )
        )
    ).all():
        live.setdefault((ip_id, rtype), set()).add((name.lower(), value.lower(), zid))
    out: dict[uuid.UUID, tuple[str, str, str]] = {}
    for rid, fqdn, rtype, name, value, ip_id, address, hostname, zone_id, extras in candidates:
        held = live.get((ip_id, rtype), set())
        key = (name.lower(), value.lower())
        if held:
            if (*key, zone_id) in held:
                continue
            # Same name and value, but only in another zone: the address moved
            # zones (#4755), unless this zone is one of its extra zones whose
            # record the operator deleted.
            if any(h[:2] == key for h in held) and str(zone_id) in {str(z) for z in extras or []}:
                continue
        elif (hostname or "").strip():
            continue
        out[rid] = (fqdn, rtype, str(address))
    return out


def superseded_record_reason(address: str) -> str:
    return (
        f"its IP address {address} no longer holds this name, so it would publish a "
        "name IPAM gave up. Delete it from the Trash; IPAM publishes the address "
        "under its current name"
    )
