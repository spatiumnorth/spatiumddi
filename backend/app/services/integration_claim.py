"""How a mirror takes over an address row, and how it lets one go (#6908).

Every integration mirror that adopts existing rows asks :func:`claim_address`
for each row at an address its source reports, and every mirror asks
:func:`release_vanished` for the rows whose address its source no longer
reports. The two decide together: a row claimed without the lock is written by
the sync and goes with its host, so what a person put on it has to be saved
when it does.

**At the claim.** ``user_modified_at`` locks the row's host name, status,
description and MAC against the sync.

* A row that is not ``available`` is locked, as before.
* An ``available`` row that holds nothing the sync would overwrite (no host
  name, description, MAC, DUID, DHCP reservation or lease) is **not** locked: the sync writes the host onto it.
  A deleted reservation leaves such a row, and locked it read as free for good.
* An ``available`` row a person did write is locked, keeps those values, and
  takes the source's status, so it is not offered while a host is on it.
* Another integration's row is not claimed. One makes way, and is **not** locked:
  the cloud mirror's row of an address that it cannot say who has (#7008).

A row an earlier build locked as ``available`` is mended at the next sync,
unless the audit log shows a person set it to ``available`` while it was mirrored. The name
and MAC an earlier build left on the row of a deleted reservation are nobody's
and make way for the host (:func:`_drop_released_identity`).

**When the address leaves the source.** Tags, custom fields, a role, an owner,
a manager, a decommission date, an icon, and an OT / BACnet / DICOM / multicast
/ E911 record on the address lock nothing, and would be lost with the row. A
row that already carried one when it was claimed unlocked is kept, freed, and
left to no integration; the claim's audit row is how it is known later. DNS
records are not on that list: a hand-made one outlives its address, and an
alias goes with the host name it points at.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import String, Text, and_, cast, exists, func, not_, or_, select
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, array
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app.models.audit import AuditLog
from app.models.ipam import IPAddress
from app.services.dhcp.normalize import norm_mac
from app.services.integration_ownership import (
    ID_CHUNK,
    INTEGRATION_OWNERSHIP,
    MIRROR_STATUSES,
    address_registry_ref,
    defer_audit,
)
from app.services.ipam.hung_records import registered_clause
from app.services.ipam.operator_edit import FREED_WHILE_MIRRORED

# Custom-field keys a mirror writes itself (``row.custom_fields``), so they are
# not a person's. The first key of each is on every row the mirror wrote.
# By integration name, as ``INTEGRATION_OWNERSHIP`` gives it.
MIRROR_CUSTOM_FIELDS: dict[str, tuple[str, ...]] = {
    "tailscale": (
        "tailscale_id",
        "tailscale_node_id",
        "fqdn",
        "os",
        "client_version",
        "user",
        "tags",
        "authorized",
        "last_seen",
        "expires",
        "key_expiry_disabled",
        "update_available",
        "advertised_routes",
        "enabled_routes",
    ),
    "netbird": (
        "netbird_id",
        "os",
        "version",
        "hostname",
        "dns_label",
        "groups",
        "connected",
        "last_seen",
        "login_expired",
        "ssh_enabled",
        "approval_required",
        "user_id",
    ),
}

# Tailscale and NetBird want one status for every row, so their wanted rows
# carry none.
_ONE_STATUS = {"tailscale": "tailscale-node", "netbird": "netbird-peer"}

# In the audit row of a status the claim changed: the row read ``available``.
WAS_FREE = "claimed_while_available"
# In the audit row of an unlocked claim of a row that already carried something.
_ADOPTED = "claimed_with_content"


def _persons_custom_fields(row: IPAddress, own_fk: str) -> dict[str, Any]:
    mirrored = MIRROR_CUSTOM_FIELDS.get(INTEGRATION_OWNERSHIP[own_fk], ())
    return {k: v for k, v in (row.custom_fields or {}).items() if k not in mirrored}


def merged_custom_fields(
    row: IPAddress, mirrored: Mapping[str, Any], own_fk: str
) -> dict[str, Any]:
    """The mirror's metadata beside the custom fields a person gave the row."""
    return {**_persons_custom_fields(row, own_fk), **mirrored}


def _holds_values(row: IPAddress, own_fk: str) -> bool:
    """Is there anything on ``row`` that writing the host onto it would replace?"""
    mirrored = MIRROR_CUSTOM_FIELDS.get(INTEGRATION_OWNERSHIP[own_fk], ())
    held = row.custom_fields or {}
    return bool(
        row.hostname
        or row.description
        or row.mac_address
        or row.duid
        or row.static_assignment_id
        or row.auto_from_lease
        # A person's custom field under one of the mirror's own names.
        or (mirrored and mirrored[0] not in held and set(mirrored) & set(held))
    )


def _status_from_source(desired: Mapping[str, Any], row: IPAddress, own_fk: str) -> str | None:
    wanted = desired.get(str(row.address))
    if wanted is None:
        # The source may write an IPv6 address another way than Postgres does.
        address = ipaddress.ip_address(str(row.address).split("/")[0])
        for key, value in desired.items():
            if ipaddress.ip_address(key) == address:
                wanted = value
                break
    if wanted is None:
        return None
    return getattr(wanted, "status", None) or _ONE_STATUS.get(INTEGRATION_OWNERSHIP[own_fk])


def _audit_of(row: IPAddress) -> list[Any]:
    return [AuditLog.resource_type == "ip_address", AuditLog.resource_id == str(row.id)]


async def _person_set_available(db: AsyncSession, row: IPAddress) -> bool:
    """Did a person make this row ``available`` while a mirror had a host on it?

    Freeing an address before its host came is not that choice, nor is releasing
    a DHCP reservation, which writes ``static_dhcp`` → ``available`` under the
    user who did it. An edit says so itself (``freed_while_mirrored``). One from
    an earlier build does not; there the row counts as mirrored when that edit
    or an earlier one replaced a status only a mirror writes. A row the mirror
    itself had written as ``reserved`` cannot be told that way.
    """
    earlier = aliased(AuditLog)
    mirrored = exists().where(
        earlier.resource_type == AuditLog.resource_type,
        earlier.resource_id == AuditLog.resource_id,
        earlier.seq <= AuditLog.seq,
        earlier.old_value["status"].astext.in_(MIRROR_STATUSES),
    )
    choice = exists().where(
        *_audit_of(row),
        AuditLog.user_id.is_not(None),
        or_(
            AuditLog.new_value.has_key(FREED_WHILE_MIRRORED),
            and_(
                AuditLog.new_value["status"].astext == "available",
                AuditLog.old_value["status"].astext.not_in(("available", "static_dhcp")),
                mirrored,
            ),
        ),
    )
    return bool(await db.scalar(select(choice)))


async def _locked_by_an_earlier_claim(db: AsyncSession, row: IPAddress) -> bool:
    """Did an earlier build lock this reservation's row when it claimed it?

    That claim left no trace, so releasing the reservation would leave the row
    locked and nameless for good. A person's edit has its audit entry, stamped
    with the start of the transaction that set the lock; the entries that made
    the reservation (``static_dhcp``) locked nothing.
    """
    locked_at = row.user_modified_at
    if row.status != "static_dhcp" or not row.static_assignment_id or locked_at is None:
        return False
    from app.services.dhcp.static_ipam import takeover_record  # noqa: PLC0415

    if await takeover_record(db, row) is not None:
        return False
    edited = exists().where(
        *_audit_of(row),
        AuditLog.user_id.is_not(None),
        AuditLog.timestamp.between(
            locked_at - timedelta(minutes=2), locked_at + timedelta(seconds=5)
        ),
        func.coalesce(AuditLog.new_value["status"].astext, "") != "static_dhcp",
    )
    return not await db.scalar(select(edited))


def _identity(hostname: Any, mac: Any, duid: Any) -> tuple[str, str, str]:
    return str(hostname or "").strip(), norm_mac(str(mac or "")), str(duid or "").lower()


async def _drop_released_identity(db: AsyncSession, row: IPAddress) -> None:
    """Take off an ``available`` row the name, MAC and DUID of a reservation
    that was deleted before #6134, which left them there.

    They are the reservation's while the last audit row that says anything about
    them is its release (``static_dhcp`` to ``available``) and names the same
    ones. Any later write of a person's makes them that person's.
    """
    held = _identity(row.hostname, row.mac_address, row.duid)
    if not any(held) or row.static_assignment_id or row.auto_from_lease:
        return
    keys = ("status", "hostname", "mac_address", "duid")
    last = (
        await db.execute(
            select(AuditLog.old_value, AuditLog.new_value)
            .where(*_audit_of(row), or_(*(AuditLog.new_value.has_key(k) for k in keys)))
            .order_by(AuditLog.seq.desc())
            .limit(1)
        )
    ).one_or_none()
    if last is None:
        return
    old, new = last.old_value or {}, last.new_value or {}
    if (old.get("status"), new.get("status")) != ("static_dhcp", "available"):
        return
    released = _identity(new.get("hostname"), new.get("mac_address"), new.get("duid"))
    # An earlier build's entry does not name the DUID.
    if held != released if "duid" in new else held[:2] != released[:2]:
        return
    from app.services.dns.record_ops import retract_address_dns  # noqa: PLC0415

    # A Sync DNS of an earlier build may have published the name again.
    await retract_address_dns(db, [row.id])
    row.hostname, row.fqdn, row.mac_address, row.duid = "", None, None, None
    row.dns_record_id = row.reverse_zone_id = None


async def claim_address(
    db: AsyncSession,
    row: IPAddress,
    own_fk: str,
    target_id: uuid.UUID,
    desired: Mapping[str, Any],
    warnings: list[str],
) -> set[uuid.UUID]:
    """Take ``row``, at an address the source reports, for ``target_id``.

    Called for a row no integration owns, and again for the target's own rows
    on every sync, which is what mends one an earlier build locked while it
    read ``available``. The caller has already refused another owner's row, but
    not the cloud mirror's ``unnamed_cloud_secondary`` that no person has edited.
    ``desired`` is the sync's address → wanted row map. Returns the subnets
    whose used count this changed.
    """
    ours = getattr(row, own_fk) == target_id
    if not ours and row.unnamed_cloud_secondary:
        # This source knows whose address it is, and the cloud mirror does not
        # (#7008). The sync writes the host onto the row, without the lock.
        # Asked first, so that the row is written once: there can be thousands.
        await _note_content(db, row, own_fk)
        row.cloud_endpoint_id = row.mac_address = None
        setattr(row, own_fk, target_id)
        return set()
    if not ours:
        setattr(row, own_fk, target_id)
    elif await _locked_by_an_earlier_claim(db, row):
        row.user_modified_at = None
        ours = False  # claimed again, on the record this time
    if row.status != "available":
        if not ours and row.status == "static_dhcp" and row.static_assignment_id:
            from app.services.dhcp.static_ipam import (  # noqa: PLC0415
                hold_claimed_reservation,
            )

            await hold_claimed_reservation(db, row, _status_from_source(desired, row, own_fk))
            # Its tags and the like lock nothing once the reservation is gone.
            await _note_content(db, row, own_fk)
        if not ours:
            if row.user_modified_at is None:
                row.user_modified_at = datetime.now(UTC)
        return set()

    if ours:
        if row.user_modified_at is None or await _person_set_available(db, row):
            return set()
    await _drop_released_identity(db, row)
    if not _holds_values(row, own_fk):
        # A lock on nothing goes too: an earlier build's claim left it.
        row.user_modified_at = None
        await _note_content(db, row, own_fk)
        return set()
    if row.user_modified_at is None:
        row.user_modified_at = datetime.now(UTC)

    status = _status_from_source(desired, row, own_fk)
    if status is None or status == "available":
        return set()
    row.status = status
    integration = INTEGRATION_OWNERSHIP[own_fk]
    warnings.append(
        f"address {row.address} was marked available but {integration} reports a host there; "
        f"its status is now {status}, its other values are unchanged (#6908)"
    )
    _audit_claim(
        db,
        row,
        old={"status": "available"},
        new={"status": status, WAS_FREE: integration},
    )
    return {row.subnet_id}


def _audit_claim(
    db: AsyncSession, row: IPAddress, *, old: dict[str, Any] | None, new: dict[str, Any]
) -> None:
    defer_audit(
        db,
        AuditLog(
            user_display_name="system",
            auth_source="system",
            action="update",
            resource_type="ip_address",
            resource_id=str(row.id),
            resource_display=str(row.address),
            changed_fields=["status"] if old else None,
            old_value=old,
            new_value={**new, "subnet_id": str(row.subnet_id), "address": str(row.address)},
            result="success",
        ),
    )


async def _note_content(db: AsyncSession, row: IPAddress, own_fk: str) -> None:
    """Record an unlocked claim of a row that carries something of a person's,
    so ``release_vanished`` keeps it when its host goes."""
    content = select(IPAddress.id).where(IPAddress.id == row.id, _content(own_fk))
    if await db.scalar(content):
        _audit_claim(db, row, old=None, new={_ADOPTED: INTEGRATION_OWNERSHIP[own_fk]})


async def _free_again(db: AsyncSession, row: IPAddress) -> None:
    """Give a locked row the ``available`` it had before the claim changed it,
    unless a person has set its status since. A DHCP reservation that came and
    went is not that: it wrote ``static_dhcp`` and then the claim's status again."""
    mark = (
        await db.execute(
            select(AuditLog)
            .where(*_audit_of(row), AuditLog.new_value.has_key(WAS_FREE))
            .order_by(AuditLog.seq.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if mark is None or (mark.new_value or {}).get("status") != row.status:
        return
    old, new = AuditLog.old_value["status"].astext, AuditLog.new_value["status"].astext
    since = exists().where(
        *_audit_of(row),
        AuditLog.seq > mark.seq,
        AuditLog.user_id.is_not(None),
        new != old,
        new != "static_dhcp",
        not_(and_(old == "static_dhcp", new == row.status)),
    )
    if not await db.scalar(select(since)):
        row.status = "available"


def _content(own_fk: str) -> Any:
    """SQL: this ``ip_address`` row carries something of a person's that locks
    nothing, and would be lost if the row were deleted."""
    from app.models.dicom import DICOMApplicationEntity  # noqa: PLC0415

    mirrored = MIRROR_CUSTOM_FIELDS.get(INTEGRATION_OWNERSHIP[own_fk], ())
    custom: Any = IPAddress.custom_fields
    if mirrored:
        custom = custom.op("-", return_type=JSONB)(cast(array(mirrored), ARRAY(Text)))
    return or_(
        cast(IPAddress.tags, Text).not_in(("{}", "[]", "null")),
        cast(custom, Text).not_in(("{}", "[]", "null")),
        IPAddress.role.is_not(None),
        IPAddress.owner_user_id.is_not(None),
        IPAddress.owner_group_id.is_not(None),
        IPAddress.managed_by.is_not(None),
        IPAddress.decom_date.is_not(None),
        IPAddress.icon.is_not(None),
        address_registry_ref(IPAddress.id),
        exists().where(DICOMApplicationEntity.ip_address_id == IPAddress.id),
    )


def kept_content(own_fk: str, *, lease_mirror: bool = False) -> Any:
    """SQL: a row claimed with content on it (:func:`_note_content`) that still
    carries some. It outlives its source.

    So does a row with content and no audit row at all. No mirror writes such
    content, and a person's edit is audited, so its history is lost (a restore
    without the audit log) and nothing says any more whose row it was.

    A ``lease_mirror`` audits no row of its own, so there one that a registry
    entry names is the mirror's unless it was claimed. It is not kept here but
    by ``mirror_rows.free_registered_rows``, which leaves it to the mirror (#6952).
    """
    history = (
        AuditLog.resource_type == "ip_address",
        AuditLog.resource_id == cast(IPAddress.id, String),
    )
    adopted = exists().where(*history, AuditLog.new_value.has_key(_ADOPTED))
    unknown = ~exists().where(*history)
    if lease_mirror:
        unknown = and_(unknown, ~registered_clause())
    return and_(_content(own_fk), or_(adopted, unknown))


async def release_vanished(
    db: AsyncSession,
    rows: Sequence[IPAddress],
    own_fk: str,
    summary: Any,
    *,
    lease_mirror: bool = False,
) -> list[IPAddress]:
    """Settle the target's rows whose address its source no longer reports.

    A locked row is released as it stands. An unlocked one that was claimed
    with content on it is released and freed; both count as updated on ``summary``.
    The rest are returned for the caller to retract, delete and count.
    """
    from app.services.dns.record_ops import retract_address_dns  # noqa: PLC0415
    from app.services.e911.address_bindings import keep_row_if_bound  # noqa: PLC0415

    unlocked = [r.id for r in rows if r.user_modified_at is None]
    kept: set[uuid.UUID] = set()
    for start in range(0, len(unlocked), ID_CHUNK):
        kept.update(
            await db.scalars(
                select(IPAddress.id).where(
                    IPAddress.id.in_(unlocked[start : start + ID_CHUNK]),
                    kept_content(own_fk, lease_mirror=lease_mirror),
                )
            )
        )
    gone: list[IPAddress] = []
    freed: list[IPAddress] = []
    for row in rows:
        if row.user_modified_at is not None:
            setattr(row, own_fk, None)
            await _free_again(db, row)
            summary.addresses_updated += 1
        elif row.id in kept:
            freed.append(row)
            summary.addresses_updated += 1
        else:
            gone.append(row)
    # The host's own records go, as they would with the row.
    await retract_address_dns(db, [r.id for r in freed])
    for row in freed:
        # An E911 binding is switched off: it described the host that left.
        await keep_row_if_bound(db, row)
        row.custom_fields = _persons_custom_fields(row, own_fk)
        setattr(row, own_fk, None)
        row.status = "available"
        row.hostname = ""
        row.fqdn = None
        row.description = ""
        row.mac_address = None
        row.duid = None
        row.auto_from_lease = False
        row.dns_record_id = None
        row.reverse_zone_id = None
    return gone
