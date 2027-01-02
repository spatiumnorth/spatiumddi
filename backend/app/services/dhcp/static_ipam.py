"""IPAM mirror lifecycle for DHCP static reservations (#618).

A reservation owns an ``ip_address`` row: ``status="static_dhcp"``, back-linked
via ``IPAddress.static_assignment_id``, so the subnet view shows the
reservation alongside regular addresses and a dynamic pool can't hand the
address out from under it.

These helpers used to live inside ``api/v1/dhcp/statics.py`` and were therefore
only reachable from the per-reservation CRUD handlers. The paths that destroy
reservations *wholesale* skipped them, because those paths delete through FK
CASCADE (or a Core ``DELETE``) and run no per-row Python. The result was an
``ip_address`` row stranded at ``status="static_dhcp"`` pointing at a
reservation Postgres had already removed: not allocated, not free, not
reclaimable by any sweeper.

They live here so those paths can reuse them without importing an HTTP router.
Wired in as of #618:

* scope permanent-delete (``ai.operations_risky._apply_delete_scope``)
* trash permanent-delete (``api.v1.admin.trash.permanent_delete_from_trash``)
* the nightly purge sweep (``tasks.trash_purge``)
* DHCP server-group delete (``ai.operations_risky._apply_delete_group``)
* DHCP-import ``overwrite`` (``services.dhcp_import.commit``), which keeps
  what Delete Scope keeps (``plan_scope_overwrite``, #6000)
* the Windows reconciler, for a reservation that vanished from the server
  (``remove_ipam_for_gone_statics``, #6025), which keeps the same

Two server groups' scopes on one subnet may reserve the same address, and IPAM
has one row for it, linked to the reservation written last. None of the paths
above (nor deleting one reservation, moving one to another address, or the
orphan sweep) takes that row away while another live reservation holds the
address: the row goes to that reservation (``live_reservations_at``, #6079).

The DHCP import also calls ``upsert_ipam_for_static`` for each reservation it
stores (#6078), which is how an overwritten row a new reservation takes over is
written.

``services.dhcp.pull_leases._upsert_scope`` — the Windows scope reconciler —
used to be the one path that destroyed reservations without coming through
here: it Core-DELETEd every reservation under a scope and re-inserted them from
the wire, stranding the mirror of any reservation an operator had created in
the UI. #620 fixed it by making that reconciler diff-merge instead of replace,
so a reservation keeps its id across polls and its mirror's back-link stays
valid. It calls ``upsert_ipam_for_static`` only for reservations that actually
changed (a schedule-driven detach/re-attach would have torn down and recreated
the forward A record on every pass), and ``remove_ipam_for_static`` for the ones
that genuinely vanished from the server.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime
from typing import Any, cast

import structlog
from fastapi import HTTPException
from sqlalchemy import String, func, or_, select, text
from sqlalchemy import cast as sql_cast
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db_transient import BROKEN_TRANSACTION_ERRORS
from app.core.dns_names import host_in_zone_error_for_user, same_dns_name
from app.core.mac import canonicalize_mac
from app.core.permissions import user_has_permission
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dhcp import DHCPLease, DHCPScope, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPAddress, IpMacHistory, Subnet
from app.services.dhcp.ipam_mirror import (
    insert_ipam_mirror_row,
    lease_hostname_suppressed_subnets,
)
from app.services.dhcp.lease_cleanup import _load_subnet_cache, _resolve_lease_subnet_id
from app.services.dhcp.normalize import canonical_duid, norm_ip, norm_mac
from app.services.dhcp.static_conflicts import resolve_static_identity, same_host
from app.services.dhcp.sync_notes import (
    AddressState,
    address_overwritten,
    address_state,
    requested_fields,
    reservation_changed,
    reservation_linked,
    reservation_removed,
)
from app.services.dns.record_ops import purge_trashed_address_records
from app.services.e911.address_bindings import bound_ip_ids, carry_ip_bindings, keep_row_if_bound
from app.services.integration_claim import MIRROR_CUSTOM_FIELDS, WAS_FREE
from app.services.integration_ownership import MIRROR_STATUSES, owning_integration
from app.services.ipam.address_create_rules import boundary_address_refusal
from app.services.ipam.mac_history import record_mac_history
from app.services.ipam.name_collisions import name_holders, same_family
from app.services.ipam.operator_edit import edit_snapshot, stamp_operator_edit
from app.services.ipam.orphan_aliases import freed_alias_batch_id
from app.services.ipam.subnet_placeholders import (
    GATEWAY_DESCRIPTION,
    GATEWAY_HOSTNAME,
    GATEWAY_STATUS,
)
from app.services.ipam.utilization import recount_subnets_and_blocks
from app.services.lock_order import lock_zones_for_addresses
from app.services.time_bound_grants import load_user_with_grants

logger = structlog.get_logger(__name__)

__all__ = [
    "IPAMStaticSync",
    "LeaseHandover",
    "candidate_scopes_for_ipam_row",
    "detach_ipam_for_static",
    "exchange_mirror_rows",
    "live_reservations_at",
    "hold_scope_for_reservation",
    "lock_reservation_rows",
    "lock_static_rows",
    "plan_scope_overwrite",
    "publish_handover_ddns",
    "remirror_available_rows_with_live_leases",
    "remirror_scope_statics",
    "remove_ipam_for_gone_statics",
    "remove_ipam_for_scope_statics",
    "remove_ipam_for_static",
    "row_given_back",
    "scope_alias_count",
    "settle_planned_rows",
    "static_aliases",
    "sweep_orphaned_static_mirrors",
    "sync_static_for_ipam_row",
    "upsert_ipam_for_static",
]


# Operator-authored columns on the ``ip_address`` mirror that a wholesale
# reservation delete would otherwise lose (the DHCP-derived columns —
# status / hostname / mac / back-links — are re-derived from the static on
# restore, so they're excluded). ``uuid`` / ``datetime`` / ``date`` values are
# JSON-encoded to ISO strings on snapshot and parsed back on restore.
_OPERATOR_MIRROR_FIELDS: tuple[str, ...] = (
    "description",
    "tags",
    "custom_fields",
    "owner_user_id",
    "owner_group_id",
    "managed_by",
    "role",
    "reserved_until",
    "decom_date",
    # The zones the address publishes into (#4754): the restore re-checks them
    # against the subnet's DNS group before re-applying, see
    # ``_restore_zone_binding``.
    "forward_zone_id",
    "extra_zone_ids",
)

# Snapshot key holding the address's ``ip_mac_history`` rows (#4913); not an
# ``ip_address`` column, so ``_restore_operator_fields`` ignores it.
_MAC_HISTORY_KEY = "mac_history"

# Snapshot key holding the name of an address that was kept out of DNS (#6421),
# so the row a Trash restore re-creates stays out of it.
_KEPT_OUT_KEY = "kept_out_of_dns"

# Snapshot key holding the row a reservation took over, as it was before (#6488,
# #6489): what releasing the reservation gives back. Lives as long as the
# reservation, unlike the Trash round trip's operator columns beside it.
_TAKEN_OVER_KEY = "taken_over"
# In a takeover record: the ``user_modified_at`` the takeover itself set (#6870).
_LOCKED_AT_KEY = "locked_at"
# In a takeover record: the description the mirror had written on the row, which
# goes with the reservation if the source has gone by then (#6908).
_MIRROR_DESCRIPTION_KEY = "mirror_description"
# Within it: the status the source gives a row that was claimed while the
# reservation already held it (#6908).
_CLAIMED_STATUS_KEY = "claimed_status"
# A takeover record that says nothing about what was there: the reservation was
# made before the takeover locked the row, and only holds it now (#6908).
_NOT_RECORDED_KEY = "not_recorded"
# The description a sync had written on a row taken back for its reservation
# (#6934): it stays the sync's, so no later save copies it to the reservation.
_SYNC_DESCRIPTION_KEY = "synced_description"

# Snapshot keys ``_restore_operator_fields`` leaves to ``_restore_zone_binding``.
_ZONE_SNAPSHOT_FIELDS: frozenset[str] = frozenset({"forward_zone_id", "extra_zone_ids"})


def _snapshot_operator_fields(row: IPAddress) -> dict[str, Any] | None:
    """Capture the operator-authored columns of ``row`` as a JSON-safe dict.

    Returns ``None`` when every field is at its empty/default value, so we
    don't persist a snapshot that carries nothing.
    """
    snap: dict[str, Any] = {}
    for field in _OPERATOR_MIRROR_FIELDS:
        val = getattr(row, field, None)
        if val in (None, "", {}, []):
            continue
        if isinstance(val, uuid.UUID):
            snap[field] = str(val)
        elif field == "extra_zone_ids":
            snap[field] = [str(z) for z in val]
        elif isinstance(val, (datetime, date)):
            snap[field] = val.isoformat()
        else:
            snap[field] = val
    return snap or None


def _restore_operator_fields(row: IPAddress, snapshot: dict[str, Any]) -> None:
    """Re-apply a :func:`_snapshot_operator_fields` dict onto a fresh mirror row."""
    for field, val in snapshot.items():
        if field not in _OPERATOR_MIRROR_FIELDS or field in _ZONE_SNAPSHOT_FIELDS:
            continue
        try:
            if field in ("owner_user_id", "owner_group_id") and isinstance(val, str):
                setattr(row, field, uuid.UUID(val))
            elif field == "reserved_until" and isinstance(val, str):
                setattr(row, field, datetime.fromisoformat(val))
            elif field == "decom_date" and isinstance(val, str):
                setattr(row, field, date.fromisoformat(val))
            else:
                setattr(row, field, val)
        except (ValueError, TypeError):
            # A malformed snapshot value must never break restore.
            continue


async def _snapshot_mac_history(db: AsyncSession, row: IPAddress) -> list[dict[str, Any]]:
    """The address's ``ip_mac_history`` rows as JSON-safe dicts (#4913).

    The table cascades off the address row, and a restore re-creates the row, so
    without this the history of every MAC the reservation's address was given
    (its first-seen, last-seen and classification) goes with the Trash round trip.
    """
    res = await db.execute(
        select(IpMacHistory)
        .where(IpMacHistory.ip_address_id == row.id)
        .order_by(IpMacHistory.first_seen, IpMacHistory.id)
    )
    return [
        {
            "mac_address": str(h.mac_address),
            "first_seen": h.first_seen.isoformat(),
            "last_seen": h.last_seen.isoformat(),
            "classification": h.classification,
            "source": h.source,
            "is_randomized": h.is_randomized,
            "acknowledged_at": h.acknowledged_at.isoformat() if h.acknowledged_at else None,
            "acknowledged_by_user_id": (
                str(h.acknowledged_by_user_id) if h.acknowledged_by_user_id else None
            ),
        }
        for h in res.scalars().all()
    ]


async def _restore_mac_history(
    db: AsyncSession, ip_id: uuid.UUID, entries: list[dict[str, Any]]
) -> None:
    """Put a :func:`_snapshot_mac_history` list back on the re-created address.

    Upserts, because the restore has just recorded the reservation's current MAC
    with fresh timestamps: the snapshot's ``first_seen`` / ``last_seen`` win.
    A malformed entry is skipped; it must never break the restore.
    """
    for e in entries:
        try:
            params = {
                "ip_id": str(ip_id),
                "mac": str(e["mac_address"]),
                "first_seen": datetime.fromisoformat(e["first_seen"]),
                "last_seen": datetime.fromisoformat(e["last_seen"]),
                "classification": e.get("classification") or "new",
                "source": e.get("source") or "sweep",
                "is_randomized": bool(e.get("is_randomized")),
                "ack_at": (
                    datetime.fromisoformat(e["acknowledged_at"])
                    if e.get("acknowledged_at")
                    else None
                ),
                "ack_by": e.get("acknowledged_by_user_id"),
            }
            async with db.begin_nested():
                await db.execute(
                    text("""
                        INSERT INTO ip_mac_history (id, ip_address_id, mac_address, first_seen,
                            last_seen, classification, source, is_randomized, acknowledged_at,
                            acknowledged_by_user_id)
                        VALUES (gen_random_uuid(), :ip_id, CAST(:mac AS macaddr), :first_seen,
                            :last_seen, :classification, :source, :is_randomized, :ack_at,
                            (SELECT id FROM "user" WHERE id = CAST(:ack_by AS uuid)))
                        ON CONFLICT (ip_address_id, mac_address) DO UPDATE SET
                            first_seen = EXCLUDED.first_seen, last_seen = EXCLUDED.last_seen,
                            classification = EXCLUDED.classification, source = EXCLUDED.source,
                            is_randomized = EXCLUDED.is_randomized,
                            acknowledged_at = EXCLUDED.acknowledged_at,
                            acknowledged_by_user_id = EXCLUDED.acknowledged_by_user_id
                        """),
                    params,
                )
        except (KeyError, ValueError, TypeError, DBAPIError):
            continue


async def _restore_zone_binding(
    db: AsyncSession,
    row: IPAddress,
    subnet: Subnet | None,
    snapshot: dict[str, Any],
    warnings: list[str] | None,
) -> None:
    """Put a re-created mirror row back in the zones it was published into (#4754).

    A zone applies only while it still exists (not deleted, not in the Trash)
    and is in one of the subnet's effective DNS groups, as the zone select
    offers only those. One that is not is dropped, with a warning: the row then
    publishes where an address with no zone of its own does, the subnet's zone.
    """
    from app.api.v1.ipam.router import _resolve_effective_dns  # noqa: PLC0415

    raw_ids: list[str] = []
    fwd = snapshot.get("forward_zone_id")
    if fwd:
        raw_ids.append(str(fwd))
    raw_ids.extend(str(z) for z in snapshot.get("extra_zone_ids") or [])
    if not raw_ids:
        return
    group_ids: set[str] = set()
    if subnet is not None:
        group_ids = {str(g) for g in (await _resolve_effective_dns(db, subnet))[0]}
    ok: dict[str, bool] = {}
    for raw in raw_ids:
        if raw in ok:
            continue
        try:
            zone_id = uuid.UUID(raw)
        except (ValueError, TypeError):
            zone_id = None
        # A trashed zone is read too, so the warning can name it (#5215): the
        # Restore dialog shows it to an operator who knows the zone by name.
        zone = (
            (
                await db.execute(
                    select(DNSZone)
                    .where(DNSZone.id == zone_id)
                    .execution_options(include_deleted=True)
                )
            ).scalar_one_or_none()
            if zone_id is not None
            else None
        )
        ok[raw] = zone is not None and zone.deleted_at is None and str(zone.group_id) in group_ids
        if not ok[raw] and warnings is not None:
            if zone is None:
                why = f"its DNS zone {raw} no longer exists"
            elif zone.deleted_at is not None:
                why = f"its DNS zone {zone.name} is in the Trash"
            else:
                why = f"its DNS zone {zone.name} is no longer in the subnet's DNS group"
            warnings.append(
                f"{row.address}: {why}, so the address is published in the subnet's zone instead"
            )
    if fwd and ok[str(fwd)]:
        row.forward_zone_id = uuid.UUID(str(fwd))
    row.extra_zone_ids = [
        str(z)
        for z in snapshot.get("extra_zone_ids") or []
        if ok.get(str(z)) and str(z) != str(fwd)
    ]


def _mirror_audit_view(row: IPAddress) -> dict[str, Any]:
    """The columns a reservation's mirror writes, as an audit ``old_value`` /
    ``new_value`` (``subnet_id`` rides along so a delete row can still be
    mapped back to its subnet by the compliance evaluator)."""
    view = {
        "subnet_id": str(row.subnet_id),
        "address": str(row.address),
        "hostname": row.hostname or "",
        "mac_address": str(row.mac_address) if row.mac_address else None,
        "status": row.status,
    }
    if row.duid:
        view["duid"] = row.duid
    return view


def _audit_mirror(
    user: User | None,
    action: str,
    row: IPAddress,
    *,
    old: dict[str, Any] | None = None,
    new: dict[str, Any] | None = None,
) -> AuditLog:
    """Build the ``ip_address`` audit row the IPAM REST API writes for the same
    change (#4240). The mirror used to change IPAM silently, so a compliance
    rule on a PCI subnet never heard of a reservation's address and no
    ``ip.*`` event fired for it. Same transaction as the change; ``user`` is
    the actor (None for a machine sync, audited as ``system``).

    Returned, not added: the caller adds it AFTER every zone lock its DNS work
    takes, because adding it takes the audit-chain lock and ``lock_order``
    wants that last."""
    changed = (
        sorted(k for k in {*old, *new} if old.get(k) != new.get(k))
        if old is not None and new
        else None
    )
    return AuditLog(
        user_id=user.id if user else None,
        user_display_name=user.display_name if user else "system",
        auth_source=user.auth_source if user else "system",
        action=action,
        resource_type="ip_address",
        resource_id=str(row.id),
        resource_display=str(row.address),
        changed_fields=changed,
        old_value=old,
        new_value=new,
        result="success",
    )


async def static_hostname_zone_error(
    db: AsyncSession, scope: DHCPScope, hostname: str | None, ip_address: str, *, user: User
) -> str | None:
    """Why a reservation's hostname cannot be published in its zone, or None (#5258).

    The rule Allocate IP applies (``host_in_zone_error``): ``<hostname>.<zone>``
    past 253 characters, or a zone label BIND's check-names refuses. The
    mirror's DNS publish is best-effort and skips such a name with no word, so
    every door that creates or renames a reservation (REST, the Copilot and the
    request portal) refuses it up front. The zone is the one the publish will
    use: that of the IPAM row at ``ip_address`` in the scope's subnet (the row
    ``upsert_ipam_for_static`` takes over, which keeps its zone, #2104), else
    the subnet's. No zone, no name: nothing to check.

    The refusal names the zone only to a *user* who can read it; anyone else
    gets the same reason worded for "its DNS zone".
    """
    if not (hostname or "").strip():
        return None
    from app.api.v1.ipam.router import _resolve_effective_zone  # noqa: PLC0415
    from app.services.dns.sync_check import address_own_forward_zone_id  # noqa: PLC0415

    zone_id = None
    row = await db.scalar(
        select(IPAddress).where(
            IPAddress.subnet_id == scope.subnet_id, IPAddress.address == str(ip_address)
        )
    )
    if row is not None:
        zone_id = await address_own_forward_zone_id(db, row)
    subnet = await db.get(Subnet, scope.subnet_id)
    if zone_id is None and subnet is not None:
        zone_id = await _resolve_effective_zone(db, subnet)
    if zone_id is None:
        return None
    zone = await db.get(DNSZone, zone_id)
    if zone is None or zone.deleted_at is not None:
        return None
    return host_in_zone_error_for_user(
        (hostname or "").strip(),
        zone.name.rstrip("."),
        name_zone=user_has_permission(user, "read", "dns_zone", str(zone.id)),
    )


async def static_hostname_cname_error(
    db: AsyncSession, scope: DHCPScope, hostname: str | None, ip_address: str, *, user: User
) -> str | None:
    """Why a reservation may not name its address ``hostname``, or None (#6028,
    #6090).

    The name holds a CNAME (one of the address's own aliases, or anyone's):
    Edit IP refuses that, and the mirror's best-effort sync cannot, so every
    door that creates, renames or moves a reservation asks here before writing
    anything.
    """
    if not (hostname or "").strip():
        return None
    from app.api.v1.ipam.router import hostname_cname_refusal  # noqa: PLC0415

    row = await db.scalar(
        select(IPAddress).where(
            IPAddress.subnet_id == scope.subnet_id, IPAddress.address == str(ip_address)
        )
    )
    subnet = await db.get(Subnet, scope.subnet_id)
    if subnet is None:
        return None
    return await hostname_cname_refusal(
        db, subnet, (hostname or "").strip(), user=user, address=str(ip_address), ip=row
    )


async def _kept_out_of_dns(db: AsyncSession, row: IPAddress) -> bool:
    """Is ``row`` an address with nothing in DNS: no forward zone, no additional
    zone and no record of its own? That is what DNS Zone "None" leaves (#2466,
    #6421). Nothing stores the choice itself, so a row that never had a zone to
    publish into reads the same.
    """
    from app.api.v1.ipam.router import _has_host_records  # noqa: PLC0415

    return (
        row.forward_zone_id is None
        and not row.extra_zone_ids
        and not await _has_host_records(db, row)
    )


async def _kept_out_of_a_zone(db: AsyncSession, row: IPAddress) -> bool:
    """:func:`_kept_out_of_dns`, in a subnet that has a zone to publish into."""
    from app.api.v1.ipam.router import _resolve_effective_zone  # noqa: PLC0415

    if not await _kept_out_of_dns(db, row):
        return False
    subnet = await db.get(Subnet, row.subnet_id)
    return subnet is not None and await _resolve_effective_zone(db, subnet) is not None


async def static_hostname_taken_warnings(
    db: AsyncSession,
    scope: DHCPScope,
    hostname: str | None,
    ip_address: str,
    *,
    user: User,
    static_id: uuid.UUID | None = None,
) -> list[dict[str, Any]]:
    """The name-collision warnings a reservation is refused with unless forced
    (#6229), in the shape the address create's 409 carries.

    Two addresses with one name can be on purpose, so this is never more than a
    confirmation. A name the reservation or the address it pins already carries
    in that zone is not asked about again: nothing new is shared (#2467).

    An address *user* may not see is not named or counted, nor is a zone it
    cannot read named.
    """
    host = (hostname or "").strip().lower()
    # The default gateway placeholder publishes no forward record.
    if not host or host == "gateway":
        return []
    from app.api.v1.ipam.router import (  # noqa: PLC0415
        _may_be_told_address,
        _resolve_effective_zone,
    )
    from app.services.dns.sync_check import address_own_forward_zone_id  # noqa: PLC0415

    row = await db.scalar(
        select(IPAddress).where(
            IPAddress.subnet_id == scope.subnet_id, IPAddress.address == str(ip_address)
        )
    )
    zone_id = await address_own_forward_zone_id(db, row) if row is not None else None
    subnet = await db.get(Subnet, scope.subnet_id)
    if zone_id is None and subnet is not None:
        zone_id = await _resolve_effective_zone(db, subnet)
    if zone_id is None:
        return []

    mine = [row] if row is not None else []
    if static_id is not None:
        mine.extend(
            (
                await db.execute(
                    select(IPAddress).where(IPAddress.static_assignment_id == str(static_id))
                )
            )
            .scalars()
            .all()
        )
    if any((r.hostname or "").lower() == host and r.forward_zone_id == zone_id for r in mine):
        return []

    holders = await name_holders(db, [(zone_id, host)], exclude_ip_ids={r.id for r in mine})
    readable = user_has_permission(user, "read", "dns_zone", str(zone_id))
    warnings: list[dict[str, Any]] = []
    hidden: dict[str, Any] | None = None
    for holder in holders.get((zone_id, host), []):
        # A dual-stack host's two reservations share their name on purpose.
        if not same_family(holder.ip.address, ip_address):
            continue
        fqdn = f"{holder.hostname}.{holder.zone_name.rstrip('.')}" if readable else holder.hostname
        warning: dict[str, Any] = {"kind": "fqdn_collision", "fqdn": fqdn}
        if not await _may_be_told_address(db, user, holder.ip):
            # One line for all of them: their number is not the caller's to know.
            hidden = warning
            continue
        warning.update(
            existing_ip=str(holder.ip.address),
            existing_subnet=holder.subnet_network,
            existing_ip_id=str(holder.ip.id),
        )
        warnings.append(warning)
    if hidden is not None and not warnings:
        warnings.append(hidden)
    return warnings


# (subnet id, address): what two scopes' reservations share an IPAM row by.
AddressKey = tuple[uuid.UUID, str]


def _address_key(row: IPAddress) -> AddressKey:
    return (row.subnet_id, str(row.address))


async def live_reservations_at(
    db: AsyncSession,
    keys: Collection[AddressKey],
    *,
    removing_statics: Collection[uuid.UUID] = (),
    removing_scopes: Collection[uuid.UUID] = (),
) -> dict[AddressKey, list[tuple[DHCPScope, DHCPStaticAssignment]]]:
    """The reservations that still hold each address of ``keys``.

    Live ones only: neither the reservation nor its scope is in the Trash.
    ``removing_statics`` and ``removing_scopes`` are what the caller is taking
    away (a delete of a subnet takes every scope on it, and asks before any of
    them is stamped). A key nothing else holds is absent.
    """
    if not keys:
        return {}
    wanted = set(keys)
    res = await db.execute(
        select(DHCPScope, DHCPStaticAssignment)
        .join(DHCPStaticAssignment, DHCPStaticAssignment.scope_id == DHCPScope.id)
        .where(
            DHCPScope.subnet_id.in_({subnet_id for subnet_id, _ in wanted}),
            DHCPStaticAssignment.ip_address.in_({address for _, address in wanted}),
            DHCPScope.deleted_at.is_(None),
            DHCPStaticAssignment.deleted_at.is_(None),
            DHCPScope.id.not_in(list(removing_scopes)),
            DHCPStaticAssignment.id.not_in(list(removing_statics)),
        )
        .order_by(DHCPStaticAssignment.id)
    )
    found: dict[AddressKey, list[tuple[DHCPScope, DHCPStaticAssignment]]] = {}
    for scope, st in res.all():
        key = (scope.subnet_id, str(st.ip_address))
        if key in wanted:
            found.setdefault(key, []).append((scope, st))
    return found


async def _lock_shared_addresses(
    db: AsyncSession,
    statics: Collection[DHCPStaticAssignment],
    *,
    removing_scopes: Collection[uuid.UUID] = (),
) -> None:
    """Lock the IPAM rows at the addresses of ``statics``, which are going, that
    another live reservation also holds. Call it before reading which rows are
    theirs and who takes them over.

    Without it two deletes of the two reservations, side by side, each read the
    other as live: the address was handed to a reservation the other delete
    removed, and stayed ``static_dhcp`` with its records (#6079). Locked by
    address, not by back-link: the reservation without the row has to wait too.
    An address nothing else reserves is not locked here.
    """
    from app.services.lock_order import lock_address_rows  # noqa: PLC0415

    if not statics:
        return
    res = await db.execute(
        select(DHCPScope.id, DHCPScope.subnet_id)
        .where(DHCPScope.id.in_({st.scope_id for st in statics}))
        .execution_options(include_deleted=True)
    )
    subnets = dict(res.tuples().all())
    shared = await live_reservations_at(
        db,
        {(subnets[st.scope_id], str(st.ip_address)) for st in statics if st.scope_id in subnets},
        removing_statics={st.id for st in statics},
        removing_scopes=removing_scopes,
    )
    if not shared:
        return
    found = await db.execute(
        select(IPAddress.id, IPAddress.subnet_id, IPAddress.address).where(
            IPAddress.subnet_id.in_({subnet_id for subnet_id, _ in shared}),
            IPAddress.address.in_({address for _, address in shared}),
        )
    )
    await lock_address_rows(
        db, [row.id for row in found if (row.subnet_id, str(row.address)) in shared]
    )


def row_given_back(row: IPAddress, state: dict[str, Any]) -> IPAddress:
    """``row`` as :func:`_give_back` will publish it, to find the zones that
    writes. Never added to the session: built only to be read."""
    return IPAddress(
        subnet_id=row.subnet_id,
        address=str(row.address),
        hostname=state["hostname"],
        forward_zone_id=(
            _parse_uuid(state["forward_zone_id"])
            if "forward_zone_id" in state
            else row.forward_zone_id
        ),
        extra_zone_ids=list(row.extra_zone_ids or []),
    )


async def _lock_hand_overs(
    db: AsyncSession,
    rows: list[IPAddress],
    others: dict[AddressKey, list[tuple[DHCPScope, DHCPStaticAssignment]]],
    *,
    also: Collection[IPAddress] = (),
    gone: Collection[DHCPStaticAssignment] = (),
    give_back: bool = True,
    moving: bool = False,
) -> None:
    """Before handing any of ``rows`` to the reservation in ``others``, or
    giving one back to what it was before the reservation in ``gone`` took it
    over: lock the rows, then every zone their removal, the other
    reservations' names, the names given back (and ``also``) may write, each
    in id order (``app.services.lock_order``). A give-back withdraws the PTR
    before the forward record (#1800), which without this took the two zones
    in that order (#3617). ``give_back`` and ``moving`` as for the caller."""
    from app.services.lock_order import (  # noqa: PLC0415
        lock_address_rows,
        lock_zones_for_addresses,
    )

    statics = {str(st.id): st for st in gone}
    back: dict[uuid.UUID, dict[str, Any]] = {}
    for row in rows:
        if not give_back or _address_key(row) in others:
            continue
        state = _state_to_give_back(
            statics.get(row.static_assignment_id or ""),
            row,
            await db.get(Subnet, row.subnet_id),
            moving=moving,
        )
        if state is not None:
            back[row.id] = state
    if not back and not any(_address_key(row) in others for row in rows):
        return
    await lock_address_rows(db, [row.id for row in rows])
    publishing: list[tuple[Subnet, IPAddress]] = []
    for row in [*rows, *also]:
        subnet = await db.get(Subnet, row.subnet_id)
        if subnet is None:
            continue
        publishing.append((subnet, row))
        if row.id in back:
            publishing.append((subnet, row_given_back(row, back[row.id])))
        for _scope, st in others.get(_address_key(row), [])[:1]:
            # Never added to the session: built only to be read.
            coming = IPAddress(
                subnet_id=row.subnet_id,
                address=str(row.address),
                hostname=st.hostname or "",
                extra_zone_ids=[],
            )
            publishing.append((subnet, coming))
    await lock_zones_for_addresses(db, publishing=publishing, retracting=rows)


async def _hand_over_row(
    db: AsyncSession,
    row: IPAddress,
    gone: DHCPStaticAssignment | None,
    other: tuple[DHCPScope, DHCPStaticAssignment],
    *,
    user: User | None,
    audits: list[AuditLog] | None,
) -> None:
    """Give ``row`` to ``other``, a live reservation of its address, because the
    reservation ``gone`` it mirrored is going (#6079). The row takes that
    reservation's MAC and host name, and its DNS records follow."""
    if gone is not None and gone.ip_address_id == row.id:
        gone.ip_address_id = None
    await upsert_ipam_for_static(db, *other, action="update", user=user, audits=audits)


async def _rows_held_elsewhere(
    db: AsyncSession,
    rows: list[IPAddress],
    *,
    removing_statics: Collection[uuid.UUID] = (),
    removing_scopes: Collection[uuid.UUID] = (),
) -> set[uuid.UUID]:
    """The ids of ``rows`` another live reservation would take over."""
    others = await live_reservations_at(
        db,
        {_address_key(row) for row in rows},
        removing_statics=removing_statics,
        removing_scopes=removing_scopes,
    )
    return {row.id for row in rows if _address_key(row) in others}


async def upsert_ipam_for_static(
    db: AsyncSession,
    scope: DHCPScope,
    st: DHCPStaticAssignment,
    *,
    action: str = "create",
    user: User | None = None,
    warnings: list[str] | None = None,
    asked: frozenset[str] = frozenset(),
    kept: list[str] | None = None,
    audits: list[AuditLog] | None = None,
    guard: Callable[[IPAddress], str | None] | None = None,
    dns_settled: bool = False,
) -> str | None:
    """Create or update the IPAM row mirroring a static DHCP assignment.

    Audited as ``ip_address`` (create when the address row is new, update when
    a field changed), attributed to ``user`` (#4240).

    An address that is out of DNS stays out of it (#6421): a later change of
    its reservation that keeps the DNS name publishes nothing, also when the
    reservation moves or comes back from the Trash. A new reservation and a
    new name publish. ``dns_settled`` is for IPAM's own save, which has already
    decided what the address has in DNS.

    A reservation that moved takes the DNS aliases and device records of its
    old address with it (#6025). When one cannot move, because the new address
    already holds its own, the old row is kept and its address is added to
    ``kept``.

    The static is the source of truth for hostname/MAC; IPAM reflects it with
    ``status='static_dhcp'`` and a back-link via ``static_assignment_id`` so the
    subnet view shows the reservation alongside regular addresses.

    An address value this overwrites that the caller did not ask to change is
    named on ``warnings`` (#6120); ``asked`` holds the labels of the fields the
    caller set (``status`` / ``MAC`` / ``DUID`` / ``host name``).

    ``audits``, when given, collects the audit rows for the caller to add
    later: adding one takes the platform-wide audit-chain lock until commit,
    which a caller looping over many reservations must not hold meanwhile.

    ``guard``, when given, is asked about a row that is already at the address,
    on a fresh read: a reason from it leaves the row untouched and is returned
    (#6078). Otherwise the return value is ``None``.
    """
    ip_str = str(st.ip_address)
    # Release any previous IPAM row this static was pointing at (its address
    # changed). Freeing the row it left behind — rather than downgrading it to
    # ``allocated``, which is what this did before #620 — because an
    # ``allocated`` row with no owner is reclaimed by NOTHING: the orphan sweep
    # only looks at ``static_dhcp`` rows, and the lease-mirror path skips rows it
    # doesn't own. Every reservation re-address leaked its old address into a
    # permanently-allocated ghost, and the Windows reconciler now re-addresses
    # reservations on its own, so a renumber on the server would leak one address
    # per reservation. Deleting the row also snapshots the operator's columns
    # onto the reservation, which the restore below re-applies at the new
    # address — so a move carries them across instead of stranding them.
    # When a live lease still holds the address left behind, the address
    # becomes that lease's row instead of free (#1302, ``_release_moved_row``).
    handovers: list[LeaseHandover] = []
    new_audits: list[AuditLog] = []
    prior = _taken_over(st)
    # Find or create the IPAM row for this IP within the scope's subnet. First,
    # so a binding on a row left behind can be carried onto it (#3964).
    # #6208 — held before anything is read or written: read unlocked, a row a
    # delete was removing was then written to, and answered 500.
    await lock_reservation_rows(db, [st.id], scope.subnet_id, [ip_str])
    stmt = select(IPAddress).where(
        IPAddress.subnet_id == scope.subnet_id, IPAddress.address == ip_str
    )
    if guard is not None:
        # The guard judges what the row says now, not what this session read earlier.
        stmt = stmt.execution_options(populate_existing=True)
    res = await db.execute(stmt)
    row = res.scalar_one_or_none()
    if row is None:
        # #564 — a concurrent Kea agent lease-event / Sync-DHCP writer
        # may have already mirrored a dynamic lease at this IP. Insert
        # inside a savepoint so the unique-violation self-heals into the
        # incumbent row (which we then overwrite to static_dhcp — the
        # static is the source of truth) instead of 500-ing on
        # uq_ip_address_subnet_address.
        candidate = IPAddress(subnet_id=scope.subnet_id, address=ip_str, status="static_dhcp")
        row, created = await insert_ipam_mirror_row(db, candidate)
    else:
        created = False
    if guard is not None and not created:
        refusal = guard(row)
        if refusal is not None:
            return refusal
    audit_before = None if created else _mirror_audit_view(row)
    # #6421 — read before anything below rewrites the row: was this already
    # the reservation's address (or an existing one it is being written onto),
    # and under the same DNS name?
    edits_named_row = (
        not created
        and not row.auto_from_lease
        and (action != "create" or row.static_assignment_id == str(st.id))
        and same_dns_name(row.hostname, st.hostname)
    )
    # For a move, what the address left behind says instead.
    moved_kept_out: bool | None = None
    description_before = row.description
    # What releasing the reservation has to give back (#6488, #6489).
    taken: dict[str, Any] | None = None
    subnet_row = await db.get(Subnet, scope.subnet_id)
    if not created and row.static_assignment_id not in (None, str(st.id)):
        # The row comes from another reservation (two server groups, #6079):
        # what that one took over is now this one's to give back as well.
        prior = await takeover_record(db, row) or prior
    mine = prior if prior is not None and prior.get("address") == norm_ip(ip_str) else None
    if created:
        if mine is not None:
            taken = mine  # re-created after a Trash round trip
        elif subnet_row is not None and (
            _is_gateway(subnet_row, ip_str)
            or boundary_address_refusal(subnet_row, ip_str) is not None
        ):
            taken = {"address": norm_ip(ip_str), "created": True}
    elif row.static_assignment_id == str(st.id):
        taken = mine
        if taken is None and _mirror_may_overwrite(row):
            taken = _record_late(row, st)
        if taken is not None and taken.get("same_device"):
            # A later edit of the same device's reservation is that device's.
            new_values = {
                "hostname": (st.hostname or "").strip(),
                "mac_address": str(st.mac_address) if st.mac_address else None,
                "duid": st.duid,
            }
            old_values = {
                "hostname": row.hostname or "",
                "mac_address": str(row.mac_address) if row.mac_address else None,
                "duid": row.duid,
            }
            taken = {
                **taken,
                **{k: v for k, v in new_values.items() if v != old_values[k]},
            }
    elif (
        row.status not in ("available", "orphan", "static_dhcp", "network", "broadcast")
        and not row.auto_from_lease
    ):
        taken = _row_before(row, st)
    elif mine is not None:
        taken = mine
    # What this save is about to overwrite, for the notes (#6120). A free or
    # deleted row's values are nobody's, and a lease's mirror is the lease's.
    overwritten: list[AddressState] = []
    if (
        not created
        and not row.auto_from_lease
        and (row.static_assignment_id == str(st.id) or row.status not in ("available", "orphan"))
    ):
        overwritten.append(address_state(row))

    # Locked: a row released here asks the lease table whether a live lease
    # holds its address, and that answer is only good while the lease ingest
    # cannot decide about the same row (#2580, ``lock_static_rows``).
    left = [old for old in await lock_static_rows(db, st) if str(old.address) != ip_str]
    # #6079 — another scope's reservation may hold an address left behind.
    # This scope's own are the caller's to write (a swap on a Windows server).
    others = await live_reservations_at(
        db,
        {_address_key(old) for old in left if old.status == "static_dhcp"},
        removing_statics={st.id},
        removing_scopes={scope.id},
    )
    await _lock_hand_overs(db, left, others, also=[row], gone=[st], moving=True)
    for old in left:
        if old.status == "static_dhcp":
            # #6421 — asked first: a taken-over row is given back below, and the
            # reservation's move from it is a move all the same.
            moved_kept_out = same_dns_name(old.hostname, st.hostname) and await _kept_out_of_dns(
                db, old
            )
            # A row taken over from another host, or the gateway's, goes back
            # to what it was, with everything that hangs off it.
            state = _state_to_give_back(st, old, subnet_row, moving=True)
            if state is not None and subnet_row is not None:
                if holders := others.get(_address_key(old)):
                    # Another group still reserves it: theirs, not given back.
                    await _hand_over_row(db, old, st, holders[0], user=user, audits=new_audits)
                    continue
                await _give_back(db, old, subnet_row, state, user=user, audits=new_audits)
                continue
            # The same device moved: what releasing owes it moves too. Not a
            # mirrored row's (#6909): no integration owns the new address, so
            # given back there the host would stay for good. The sync writes it
            # at the old address again.
            record = (
                prior
                if prior is not None and prior.get("address") == norm_ip(str(old.address))
                else None
            )
            if (
                taken is None
                and record is not None
                and record.get("same_device")
                and not _was_mirrored(record)
                and (created or row.status in ("available", "orphan"))
            ):
                taken = {**record, "address": norm_ip(ip_str)}
            # A move: the values left behind are replaced by the reservation's.
            overwritten.append(address_state(old))
            # The reservation's E911 location binding moves to its new
            # address (#3964); left on the old row it would be lost with it.
            await carry_ip_bindings(db, old.id, row.id)
            # So do its DNS aliases and device records (#6025): deleting the
            # old row would delete them with it.
            if await _rows_with_dependants(db, [old.id]):
                await _lock_move_zones(db, scope, old, row)
            moved = await _carry_dependants(db, old, row, user=user, audits=new_audits)
            if not moved and kept is not None:
                kept.append(str(old.address))
            if holders := others.get(_address_key(old)):
                await _hand_over_row(db, old, st, holders[0], user=user, audits=new_audits)
                continue
            if not moved:
                await _keep_vacated_row(db, old, user=user, audits=new_audits)
                continue
            handover = await _release_moved_row(db, old, st, user=user, audits=new_audits)
            _leave_mirror_values(st, record)
            if handover is not None:
                handovers.append(handover)
        else:
            # Not ours to delete — an operator re-purposed the row's status. Just
            # drop the back-link so it can't dangle.
            old.static_assignment_id = None
    # Assigned outright, not ``st.hostname or row.hostname``: the reservation is
    # the source of truth for the hostname (as it already is for the MAC, right
    # below), and the ``or`` made an empty one unrepresentable — clearing a
    # reservation's name left the mirror on the old name and re-published the
    # stale A record off it, with no number of polls able to converge them.
    # Stripped: a whitespace-only name (a row stored before the request
    # validator folded it to "", or one written by an importer) is no name,
    # and the DNS sync below retracts what an earlier name published.
    row.hostname = (st.hostname or "").strip()
    row.mac_address = str(st.mac_address) if st.mac_address else None
    # A DUID-keyed DHCPv6 reservation (#3900) mirrors its DUID, so the IPAM
    # row stays a complete description of the reservation (and a later IPAM
    # save re-syncs the same identifier instead of clearing it).
    row.duid = st.duid
    # The MAC history dialog promises every MAC the address was given, and a
    # reservation gives one (#4848).
    await record_mac_history(db, row.id, row.mac_address, source="dhcp_static")
    row.status = "static_dhcp"
    row.static_assignment_id = str(st.id)
    # A row taken over here may be a lease's mirror: the address a client
    # leases, pinned to that client, or one #1274 / #1302 handed to the live
    # lease. Its lease flags go with it (#1404). The lease-event ingest takes
    # ``auto_from_lease`` as "this row is mine", so a reservation's row that
    # kept it was turned back into a ``dhcp`` row by the client's next lease
    # event, and deleted by the lease's release or expiry, while the
    # reservation stood.
    row.auto_from_lease = False
    row.dhcp_lease_id = None
    # Restore any operator-authored columns captured when this reservation's
    # mirror was deleted (lossless Trash restore, #630), then clear the
    # snapshot so it can't go stale or re-apply on a later ordinary edit.
    restored_kept_out = False
    if st.ipam_metadata_snapshot:
        was_kept_out = st.ipam_metadata_snapshot.get(_KEPT_OUT_KEY)
        restored_kept_out = was_kept_out is not None and same_dns_name(was_kept_out, st.hostname)
        _restore_operator_fields(row, st.ipam_metadata_snapshot)
        await _restore_mac_history(
            db, row.id, st.ipam_metadata_snapshot.get(_MAC_HISTORY_KEY) or []
        )
        await _restore_zone_binding(db, row, subnet_row, st.ipam_metadata_snapshot, warnings)
        st.ipam_metadata_snapshot = None
    # #6870 — a mirrored row the reservation takes over is locked, or the next
    # sync writes the source's name and status over it. Releasing the
    # reservation gives the row back to the mirror (``_give_back``).
    if (
        taken is not None
        and not taken.get("created")
        and owning_integration(row) is not None
        and row.user_modified_at is None
    ):
        row.user_modified_at = datetime.now(UTC)
        taken = {
            **taken,
            _LOCKED_AT_KEY: row.user_modified_at.isoformat(),
            # Unlocked until now, so the description is the mirror's (#6908).
            _MIRROR_DESCRIPTION_KEY: description_before,
        }
    if taken is not None:
        st.ipam_metadata_snapshot = {_TAKEN_OVER_KEY: taken}
    await db.flush()
    st.ip_address_id = row.id
    if warnings is not None:
        for was in overwritten:
            note = address_overwritten(user, was, row, asked=asked)
            if note is not None:
                warnings.append(note)
    audit_after = _mirror_audit_view(row)
    if created:
        new_audits.append(_audit_mirror(user, "create", row, new=audit_after))
    elif audit_before != audit_after:
        new_audits.append(_audit_mirror(user, "update", row, old=audit_before, new=audit_after))
    # Fire DNS sync so forward/reverse records follow the static.
    from app.api.v1.ipam.router import _sync_dns_record  # noqa: PLC0415
    from app.services.dns.sync_check import address_own_forward_zone_id  # noqa: PLC0415

    # Run even when the reservation carries no name: the sync then retracts
    # the A / PTR an earlier name published, rather than leaving them served
    # for a name the row no longer carries.
    # #6421 — but not to publish an address that is out of DNS: with no zone
    # the sync reads "the subnet's".
    stay_out = dns_settled or (
        moved_kept_out if moved_kept_out is not None else edits_named_row or restored_kept_out
    )
    if subnet_row is not None and not (stay_out and await _kept_out_of_dns(db, row)):
        try:
            # #2104 — keep the row in the zone it was put in (#493): with no
            # zone the sync resolves the subnet's and re-homes the host.
            await _sync_dns_record(
                db,
                row,
                subnet_row,
                zone_id=await address_own_forward_zone_id(db, row),
                action=action,
            )
        except BROKEN_TRANSACTION_ERRORS:
            raise
        except Exception:  # noqa: BLE001 — DNS sync is best-effort
            pass
        held = getattr(row, "_dns_cname_hold", None)
        if held and warnings is not None:
            warnings.append(f"{ip_str}: {held}")
    # Last, with the reservation already at its new address: DDNS lets a
    # reservation's hostname win, and none sits at the address handed over.
    await publish_handover_ddns(db, handovers)
    if audits is None:
        db.add_all(new_audits)
    else:
        audits.extend(new_audits)
    return None


# ── What a reservation took over (#6488, #6489) ────────────────────────────────


def _taken_over(st: DHCPStaticAssignment | None) -> dict[str, Any] | None:
    return (st.ipam_metadata_snapshot or {}).get(_TAKEN_OVER_KEY) if st is not None else None


async def takeover_record(db: AsyncSession, row: IPAddress) -> dict[str, Any] | None:
    """What the reservation ``row`` is linked to took over at this address, for
    a caller about to pass the address to another reservation."""
    record = _taken_over(await _load_reservation_any(db, row.static_assignment_id))
    if record is None or record.get("address") != norm_ip(str(row.address)):
        return None
    return record


def keep_takeover_record(st: DHCPStaticAssignment, record: dict[str, Any] | None) -> None:
    """Have ``st`` give ``record`` back in its turn."""
    if record is not None:
        st.ipam_metadata_snapshot = {**(st.ipam_metadata_snapshot or {}), _TAKEN_OVER_KEY: record}


def _row_before(row: IPAddress, st: DHCPStaticAssignment) -> dict[str, Any]:
    """``row`` as it stands before ``st`` takes it over."""
    return {
        "address": norm_ip(str(row.address)),
        "status": row.status,
        "hostname": row.hostname or "",
        "fqdn": row.fqdn,
        "mac_address": str(row.mac_address) if row.mac_address else None,
        "duid": row.duid,
        "forward_zone_id": str(row.forward_zone_id) if row.forward_zone_id else None,
        "published": bool(row.forward_zone_id or row.reverse_zone_id or row.dns_record_id),
        "same_device": same_host(
            row,
            str(st.mac_address) if st.mac_address else None,
            st.duid,
            st.hostname,
        ),
    }


def _mirror_may_overwrite(row: IPAddress) -> bool:
    """Would the next sync of the integration that owns ``row`` rewrite it?"""
    return owning_integration(row) is not None and row.user_modified_at is None


def _still_the_reservations_values(row: IPAddress, st: DHCPStaticAssignment) -> list[str]:
    """The columns of a row its mirror has rewritten that still hold ``st``'s
    value, and go with it (#6908). Most mirrors write no ``fqdn``, and some no
    MAC; one that does writes it again at its next sync."""
    held: list[str] = []
    if (row.fqdn or "").split(".")[0].lower() != (row.hostname or "").split(".")[0].lower():
        held.append("fqdn")
    if norm_mac(str(row.mac_address or "")) == norm_mac(str(st.mac_address or "")):
        held.append("mac_address")
    if (row.duid or "").lower() == (st.duid or "").lower():
        held.append("duid")
    return held


def _record_late(row: IPAddress, st: DHCPStaticAssignment) -> dict[str, Any]:
    """The takeover record for a reservation that already holds a mirrored row
    nothing locks: one made before the takeover locked it (#6908).

    A row the sync has since rewritten holds the source's values, which are what
    releasing gives back. One still reading ``static_dhcp`` holds the
    reservation's, so there is nothing to record.
    """
    if row.status == "static_dhcp":
        return {"address": norm_ip(str(row.address)), _NOT_RECORDED_KEY: True}
    # The mirror publishes no records of its own on the row. ``same_device`` off:
    # these are the source's values, which a later save of the reservation must
    # not replace with its own, however much the two hosts look alike (#6934).
    record = {
        **_row_before(row, st),
        "published": False,
        "forward_zone_id": None,
        "same_device": False,
    }
    return {**record, **dict.fromkeys(_still_the_reservations_values(row, st))}


def _hold_reserved_mirror(st: DHCPStaticAssignment, row: IPAddress) -> None:
    """Lock a reservation's mirrored row that the next sync would rewrite, on a
    save that leaves the reservation's own values alone (#6908)."""
    if not _mirror_may_overwrite(row) or _taken_over(st) is not None:
        return
    record = _record_late(row, st)
    row.user_modified_at = datetime.now(UTC)
    keep_takeover_record(
        st,
        {
            **record,
            _LOCKED_AT_KEY: row.user_modified_at.isoformat(),
            _MIRROR_DESCRIPTION_KEY: row.description,
        },
    )


async def hold_claimed_reservation(
    db: AsyncSession, row: IPAddress, source_status: str | None
) -> None:
    """Lock a reservation's row an integration has just claimed, and record that
    the lock is nobody's edit (#6908).

    The reservation came first here, and its host after it. With a bare lock,
    releasing the reservation would leave the row locked and nameless for good
    instead of the integration's. The mirror has written nothing on the row yet,
    so a description there is the reservation's or a person's; a person's
    outlives the reservation (``detach_ipam_for_static``), under the source's
    status.
    """
    st = await _load_reservation_any(db, row.static_assignment_id)
    if st is None or _taken_over(st) is not None:
        return
    record: dict[str, Any] = {
        "address": norm_ip(str(row.address)),
        _NOT_RECORDED_KEY: True,
        _CLAIMED_STATUS_KEY: source_status,
        _MIRROR_DESCRIPTION_KEY: (
            row.description if row.description == (st.description or "") else None
        ),
    }
    if row.user_modified_at is None:
        row.user_modified_at = datetime.now(UTC)
        record[_LOCKED_AT_KEY] = row.user_modified_at.isoformat()
    keep_takeover_record(st, record)


def _is_gateway(subnet: Subnet, address: str) -> bool:
    return subnet.gateway is not None and norm_ip(str(subnet.gateway)) == norm_ip(address)


def _was_mirrored(record: dict[str, Any]) -> bool:
    """Was ``record`` taken from a row a sync wrote? The takeover locks only a
    mirrored row nothing had locked; one a person had locked before has a
    mirror's status."""
    return bool(record.get(_LOCKED_AT_KEY)) or record.get("status") in MIRROR_STATUSES


def _leave_mirror_values(st: DHCPStaticAssignment, record: dict[str, Any] | None) -> None:
    """Keep what a sync wrote on the address a reservation left out of what moves
    with it (#6909): the mirrored description, unless a person has changed it,
    and the mirror's own custom fields."""
    snapshot = dict(st.ipam_metadata_snapshot or {})
    if (
        record is not None
        and _was_mirrored(record)
        and not record.get(_NOT_RECORDED_KEY)
        and snapshot.get("description") == record.get(_MIRROR_DESCRIPTION_KEY)
    ):
        snapshot.pop("description", None)
    held = snapshot.get("custom_fields") or {}
    mirrored = {k for keys in MIRROR_CUSTOM_FIELDS.values() if keys[0] in held for k in keys}
    if mirrored:
        snapshot["custom_fields"] = {k: v for k, v in held.items() if k not in mirrored}
    st.ipam_metadata_snapshot = snapshot or None


def _state_to_give_back(
    st: DHCPStaticAssignment | None,
    row: IPAddress,
    subnet: Subnet | None,
    *,
    moving: bool = False,
) -> dict[str, Any] | None:
    """The state a ``static_dhcp`` row goes back to when its reservation leaves
    it, or ``None`` when the address was the reservation's alone and is freed.

    What was there before, as recorded at the takeover. ``moving`` (the
    reservation goes to another address): a same-device record is not given back,
    the device has left, except on the gateway. With no record (a reservation
    made before #6489, or one set from the IPAM side) the gateway, network and
    broadcast addresses still get their own rows back.
    """
    if row.status != "static_dhcp" or subnet is None:
        return None
    address = norm_ip(str(row.address))
    gateway = _is_gateway(subnet, address)
    before = _taken_over(st)
    # #6870 — a mirrored row whose source went while it was reserved has nothing
    # to go back to: the sync would have deleted it. Text somebody typed on it
    # meanwhile stays, the host that is gone does not come back with it (#6908).
    if before is not None and owning_integration(row) is None and _was_mirrored(before):
        before = None
    if before is not None and before.get(_NOT_RECORDED_KEY):
        before = None
    if before is not None and before.get("address") == address:
        if before.get("created") or (moving and before.get("same_device") and not gateway):
            return None
        return before
    if gateway:
        return {
            "status": GATEWAY_STATUS,
            "hostname": GATEWAY_HOSTNAME,
            "description": GATEWAY_DESCRIPTION,
            "published": True,
        }
    if boundary_address_refusal(subnet, address) is not None:
        network = ipaddress.ip_network(str(subnet.network), strict=False)
        first = ipaddress.ip_address(address) == network.network_address
        return {
            "status": "network" if first else "broadcast",
            "hostname": "",
            "description": "Network address" if first else "Broadcast address",
        }
    return None


def _only_the_takeover_locked(row: IPAddress, record: dict[str, Any] | None) -> bool:
    """Is the lock on ``row`` the one the takeover set, with no edit since (#6870)?"""
    locked_at = (record or {}).get(_LOCKED_AT_KEY)
    return bool(locked_at) and row.user_modified_at == datetime.fromisoformat(str(locked_at))


def address_is_given_back(
    st: DHCPStaticAssignment | None, row: IPAddress, subnet: Subnet | None
) -> bool:
    """Would releasing ``st`` give ``row`` back rather than free it?"""
    return _state_to_give_back(st, row, subnet) is not None


def _aliases_stay(st: DHCPStaticAssignment, state: dict[str, Any] | None) -> bool:
    """Deleting ``st`` alone leaves the row's aliases on it: the row is given
    back (``state``, from ``_state_to_give_back``) and was taken over, so they
    are the earlier host's."""
    return state is not None and _taken_over(st) is not None


async def _give_back(
    db: AsyncSession,
    row: IPAddress,
    subnet: Subnet,
    state: dict[str, Any],
    *,
    user: User | None,
    audits: list[AuditLog] | None,
) -> None:
    """Return a taken-over row to ``state``, and its DNS with it. Its aliases,
    device records and operator's columns never left it."""
    from app.api.v1.ipam.router import _retract_host_records, _sync_dns_record  # noqa: PLC0415

    before = _mirror_audit_view(row)
    await _retract_host_records(db, row)
    row.status = state["status"]
    row.hostname = state["hostname"]
    row.fqdn = state.get("fqdn")
    row.mac_address = state.get("mac_address")
    row.duid = state.get("duid")
    if "forward_zone_id" in state:
        row.forward_zone_id = _parse_uuid(state["forward_zone_id"])
    if not row.description:
        row.description = state.get("description") or ""
    row.static_assignment_id = None
    # The takeover's own lock goes; a later edit of the row has its own stamp.
    if _only_the_takeover_locked(row, state):
        row.user_modified_at = None
    if state.get("published"):
        try:
            await _sync_dns_record(db, row, subnet, zone_id=row.forward_zone_id, action="create")
        except BROKEN_TRANSACTION_ERRORS:
            raise
        except Exception:  # noqa: BLE001 — DNS sync is best-effort
            pass
    audit = _audit_mirror(user, "update", row, old=before, new=_mirror_audit_view(row))
    if audits is None:
        db.add(audit)
    else:
        audits.append(audit)


async def lock_static_rows(db: AsyncSession, st: DHCPStaticAssignment) -> list[IPAddress]:
    """The IPAM rows mirroring ``st``, row-locked (``SELECT ... FOR UPDATE``).

    A reservation's release decides the row's new status from the lease
    table: ``dhcp`` when a live lease holds the address, ``available`` when
    none does (#1274, #1302). The lease-event ingest decides the other half
    from the row: it takes over an ``available`` row and leaves a
    ``static_dhcp`` one alone. Decided on plain reads, the two could miss each
    other (#2580): the ingest read the row while the release was still
    uncommitted (``static_dhcp``, left alone), the release read the lease
    table while the ingest was still uncommitted (no lease, so
    ``available``), both committed, and the address read ``available`` beside
    a live lease until the agent next re-sent it.

    Both sides now decide while holding this row's lock, so whichever takes
    it second sees the other's committed work: the ingest inserts its lease
    BEFORE it locks the row, so a release that locks second finds the lease;
    an ingest that locks second finds the row already ``available``.

    Ordered by id, the order every other locker of ``ip_address`` rows in
    these paths uses, so two of them never wait on each other in a cycle.
    ``populate_existing`` so a row the session already holds is refreshed from
    the locked read instead of answered from the identity map.
    """
    res = await db.execute(
        select(IPAddress)
        .where(IPAddress.static_assignment_id == str(st.id))
        .order_by(IPAddress.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return list(res.scalars().all())


async def _release_moved_row(
    db: AsyncSession,
    row: IPAddress,
    st: DHCPStaticAssignment,
    *,
    user: User | None = None,
    audits: list[AuditLog],
) -> LeaseHandover | None:
    """Release a reservation's row at the address it has just moved away from.

    The row is deleted, as it always was: the operator's columns move with the
    reservation. But the reserved client keeps its lease on the old address
    until it next talks to the server, and its grant arrived while the row was
    ``static_dhcp``, which the lease mirror leaves alone, so after the delete
    nothing re-derived the address until the agent sent that lease again — the
    client's renewal, the lease's expiry, an agent restart. Until then IPAM
    showed a live device's address as free, for the next-free allocation to
    hand to a second device (#1302, the re-address sibling of #1274).

    So when the product's lease table holds an active lease on the address in
    this row's subnet, the address gets that lease's mirror: a new row, as the
    lease-event ingest would create it had the lease arrived after the move,
    and nothing of the reservation's (its name, its DNS records, the
    operator's columns) carried onto it. Returns the hand-over, whose DDNS the
    caller publishes once the reservation is at its new address.
    """
    lease = await _live_lease_at(db, row)
    subnet_id, address = row.subnet_id, row.address
    await _delete_mirror_row(db, row, st, user=user, audits=audits, give_back=False)
    if lease is None:
        return None
    # The delete has to reach the database before the insert:
    # (subnet_id, address) is unique (uq_ip_address_subnet_address).
    await db.flush()
    # #2269 — a scope not set to ``on_lease`` keeps the lease hostname out.
    write_hostname = subnet_id not in await lease_hostname_suppressed_subnets(
        db, subnet_ids=[subnet_id]
    )
    candidate = IPAddress(subnet_id=subnet_id, address=str(address))
    _mirror_lease_onto(candidate, lease, write_hostname=write_hostname)
    mirror, created = await insert_ipam_mirror_row(db, candidate)
    if not created:
        # A concurrent writer's row won the insert. Take it over only when
        # the ingest would: a free row, or one a lease already owns.
        if not (mirror.status == "available" or mirror.auto_from_lease):
            return None
        _mirror_lease_onto(mirror, lease, write_hostname=write_hostname)
    subnet_row = await db.get(Subnet, subnet_id)
    if subnet_row is None:
        return None
    return LeaseHandover(subnet_row, mirror, lease)


async def _carry_dependants(
    db: AsyncSession,
    old: IPAddress,
    new: IPAddress,
    *,
    user: User | None,
    audits: list[AuditLog],
) -> bool:
    """Move what hangs off ``old`` (``_rows_with_dependants``) onto ``new``, the
    address its reservation moved to. False when something stayed behind: an OT
    descriptor or a multicast membership the new address already has its own of.

    A CNAME alias names the host and needs no change; an A / AAAA alias of the
    old address is published again at the new one.
    """
    if old.id == new.id or not await _rows_with_dependants(db, [old.id]):
        return True
    from app.models.bacnet import BACnetDevice  # noqa: PLC0415
    from app.models.dicom import DICOMApplicationEntity  # noqa: PLC0415
    from app.models.multicast import MulticastMembership  # noqa: PLC0415
    from app.models.ot import OTDevice  # noqa: PLC0415

    carried: list[str] = []
    aliases = (
        (
            await db.execute(
                select(DNSRecord).where(
                    DNSRecord.ip_address_id == old.id, DNSRecord.ip_alias.is_(True)
                )
            )
        )
        .scalars()
        .all()
    )
    for rec in aliases:
        rec.ip_address_id = new.id
        carried.append(f"{rec.record_type} {rec.fqdn}")
        await _readdress_alias(db, rec, str(old.address), str(new.address))
    complete = True
    for model, label in (
        (BACnetDevice, "BACnet/IP device"),
        (DICOMApplicationEntity, "DICOM AE"),
        (OTDevice, "OT device"),
        (MulticastMembership, "multicast membership"),
    ):
        items = (
            (await db.execute(select(model).where(model.ip_address_id == old.id))).scalars().all()
        )
        if not items:
            continue
        taken: set[Any] = set()
        if model is OTDevice:
            res = await db.execute(select(OTDevice.id).where(OTDevice.ip_address_id == new.id))
            taken = {None} if res.first() is not None else set()
        elif model is MulticastMembership:
            res = await db.execute(
                select(MulticastMembership.group_id, MulticastMembership.role).where(
                    MulticastMembership.ip_address_id == new.id
                )
            )
            taken = {(g, r) for g, r in res.all()}
        for item in items:
            if (model is OTDevice and taken) or (
                model is MulticastMembership and (item.group_id, item.role) in taken
            ):
                complete = False
                continue
            item.ip_address_id = new.id
            carried.append(label)
    await db.flush()
    if carried:
        audits.append(
            _audit_mirror(
                user,
                "update",
                new,
                new={"moved_from": str(old.address), "carried": carried},
            )
        )
    return complete


async def _readdress_alias(db: AsyncSession, rec: DNSRecord, was: str, now: str) -> None:
    """Publish an A / AAAA alias of the address ``was`` again at ``now``. A CNAME
    alias names the host and needs no change."""
    from app.api.v1.ipam.router import _enqueue_dns_op  # noqa: PLC0415
    from app.services.dns.sync_check import ipam_authors_zone  # noqa: PLC0415

    if rec.record_type not in ("A", "AAAA") or rec.value != was:
        return
    zone = await db.get(DNSZone, rec.zone_id)
    rec.value = now
    if zone is not None and ipam_authors_zone(zone):
        for op, value in (("delete", was), ("create", now)):
            await _enqueue_dns_op(
                db, zone, op, rec.name, rec.record_type, value, rec.ttl, record_id=rec.id
            )


async def exchange_mirror_rows(
    db: AsyncSession,
    scope: DHCPScope,
    movers: list[DHCPStaticAssignment],
    sources: dict[int, str],
    *,
    audits: list[AuditLog],
) -> None:
    """Let reservations that exchanged addresses (a swap, or a longer rotation)
    keep their own IPAM rows, at their new addresses (#6025).

    Moved one at a time, the first takes over the row the second is leaving, and
    the aliases, device records and operator's columns of the two end up on one
    host. So the rows change address instead. ``movers`` are already at their
    new addresses; ``sources`` maps ``id(st)`` to the address each left. A ring
    whose members do not each have exactly one mirror row at that address is
    left as it was. ``upsert_ipam_for_static`` publishes the host records after.
    """
    from app.api.v1.ipam.router import _retract_host_records  # noqa: PLC0415
    from app.services.lock_order import lock_zones_for_addresses  # noqa: PLC0415

    leaving = {sources[id(st)]: st for st in movers}
    rings: list[list[DHCPStaticAssignment]] = []
    seen: set[int] = set()
    for first in movers:
        path: list[DHCPStaticAssignment] = []
        st: DHCPStaticAssignment | None = first
        while st is not None and id(st) not in seen:
            seen.add(id(st))
            path.append(st)
            st = leaving.get(norm_ip(str(st.ip_address)))
        if st in path:
            rings.append(path[path.index(st) :])
    subnet = await db.get(Subnet, scope.subnet_id)
    if not rings or subnet is None:
        return

    pairs: list[tuple[IPAddress, DHCPStaticAssignment]] = []
    for ring in rings:
        members: list[tuple[IPAddress, DHCPStaticAssignment]] = []
        for st in ring:
            rows = await lock_static_rows(db, st)
            if len(rows) == 1 and (rows[0].subnet_id, rows[0].status) == (subnet.id, "static_dhcp"):
                if norm_ip(str(rows[0].address)) == sources[id(st)]:
                    members.append((rows[0], st))
        if len(members) == len(ring):
            pairs.extend(members)
    if not pairs:
        return

    await lock_zones_for_addresses(
        db,
        publishing=[(subnet, row) for row, _ in pairs],
        retracting=[row for row, _ in pairs],
    )
    was = {row.id: str(row.address) for row, _ in pairs}
    for index, (row, _) in enumerate(pairs):
        await _retract_host_records(db, row)
        # Out of the way of (subnet, address), which is unique: no row is ever
        # at the top of either address family.
        top = ipaddress.ip_address(was[row.id]).max_prefixlen
        address_type = ipaddress.IPv4Address if top == 32 else ipaddress.IPv6Address
        row.address = str(address_type(2**top - 1 - index))
    await db.flush()
    for row, st in pairs:
        row.address = str(st.ip_address)
    await db.flush()
    for row, st in pairs:
        aliases = await db.execute(
            select(DNSRecord).where(DNSRecord.ip_address_id == row.id, DNSRecord.ip_alias.is_(True))
        )
        for rec in aliases.scalars().all():
            await _readdress_alias(db, rec, was[row.id], str(row.address))
        audits.append(
            _audit_mirror(
                None,
                "update",
                row,
                old={"address": was[row.id]},
                new={"address": str(row.address)},
            )
        )


async def _lock_move_zones(
    db: AsyncSession, scope: DHCPScope, old: IPAddress, new: IPAddress
) -> None:
    """Lock the zones carrying or keeping ``old``'s records writes, and the sync
    of ``new``, in one id-ordered pass (``lock_order``)."""
    from app.services.lock_order import lock_zones_for_addresses  # noqa: PLC0415

    subnet = await db.get(Subnet, scope.subnet_id)
    if subnet is not None:
        await lock_zones_for_addresses(db, publishing=[(subnet, new)], retracting=[old])


async def _keep_vacated_row(
    db: AsyncSession, row: IPAddress, *, user: User | None, audits: list[AuditLog]
) -> None:
    """Keep the address a reservation moved away from, for what could not move.

    Its name went with the reservation, so its host records are withdrawn and
    it is left a nameless allocated address with no reservation.
    """
    from app.api.v1.ipam.router import _retract_host_records  # noqa: PLC0415

    before = _mirror_audit_view(row)
    await _retract_host_records(db, row)
    row.hostname = ""
    row.mac_address = None
    row.status = "allocated"
    row.static_assignment_id = None
    audits.append(_audit_mirror(user, "update", row, old=before, new=_mirror_audit_view(row)))


async def detach_ipam_for_static(
    db: AsyncSession,
    st: DHCPStaticAssignment,
    *,
    to_status: str = "available",
    user: User | None = None,
    audits: list[AuditLog] | None = None,
) -> list[LeaseHandover]:
    """Release the IPAM row back to ``available`` when the static is removed.

    Not while another live reservation holds the address: the row goes to that
    one, aliases and all (#6079).

    Also tears down the forward A (DNS sync with action=delete).

    The address's DNS aliases go to the Trash (#6135, ``freed_alias_batch_id``).

    A freed row (no live lease takes it over) keeps the operator's columns and loses what the reservation put
    on it: the name, MAC and DUID (#6134). Left on it, the name was reported as
    a missing record and Sync DNS published the deleted host again.

    The row is freed to ``available`` (not ``allocated``): the IP no longer
    holds a reservation, and — crucially — a leftover ``allocated`` /
    ``auto_from_lease=False`` row is skipped by the agent's lease-mirror refresh
    (it only re-mirrors ``available`` or ``auto_from_lease`` rows), so it would
    shadow a future dynamic lease at that IP AND never be reaped. ``available``
    lets a new lease reclaim the row (#478).

    Unless a lease already holds the address (#1274). The reserved client's
    grant usually arrives while the row is still ``static_dhcp``, which the
    lease mirror leaves alone, and the agent sends a lease again only on its
    own start, a control-plane recovery or the client's renewal — hours at the
    default lifetime. Freeing the row showed a live device's address as free
    until then, for the next-free allocation to hand to a second device. When
    the product's lease table holds an active lease on the address in this
    row's subnet, the row becomes that lease's mirror instead: the row the
    lease-event ingest would have produced had the lease arrived after the
    delete.

    ``to_status="reserved"`` is the opt-in "hold the address in IPAM after the
    DHCP config is gone" variant — the caller must be an explicitly destructive
    path that asked for it. A held row stays held whatever holds the address;
    the lease mirror leaves a reserved row alone as well.

    ``audits``, when given, collects the ``ip_address`` audit rows (#4240) for
    the caller to add after its own DDNS publish: that publish row-locks zones,
    and ``lock_order`` wants the audit-chain lock taken last.

    Returns the rows handed to a live lease. Their DDNS records are the
    caller's to publish with ``publish_handover_ddns``, and only once the
    reservation itself is deleted: DDNS lets a reservation's hostname win, so
    publishing while it still exists would put its name back on the row.
    """
    from app.api.v1.ipam.router import _sync_dns_record, _withdraw_aliases  # noqa: PLC0415

    handovers: list[LeaseHandover] = []

    await _lock_shared_addresses(db, [st])
    # #2580 — row-locked before the lease table is asked; see lock_static_rows.
    rows = await lock_static_rows(db, st)
    # #2269 — one scope lookup for every row, not one per row.
    suppressed = await lease_hostname_suppressed_subnets(db, subnet_ids={r.subnet_id for r in rows})
    # #3617 — every zone these rows' records are in, in id order, before the
    # first write: the aliases are withdrawn one by one, in any zone order.
    others = await live_reservations_at(
        db,
        {_address_key(row) for row in rows if row.status == "static_dhcp"},
        removing_statics={st.id},
    )
    await _lock_hand_overs(db, rows, others, gone=[st], give_back=to_status == "available")
    await lock_zones_for_addresses(db, retracting=rows)
    for row in rows:
        if holders := others.get(_address_key(row)):
            await _hand_over_row(db, row, st, holders[0], user=user, audits=audits)
            continue
        subnet_row = await db.get(Subnet, row.subnet_id)
        state = _state_to_give_back(st, row, subnet_row) if to_status == "available" else None
        # A row the reservation took over keeps its aliases: they are its own.
        if state is not None and subnet_row is not None:
            if not _aliases_stay(st, state):
                await _withdraw_aliases(
                    db,
                    user,
                    row,
                    batch_id=freed_alias_batch_id(row.subnet_id, row.address, row.hostname),
                    detach=True,
                )
            await _give_back(db, row, subnet_row, state, user=user, audits=audits)
            continue
        # #6135 — before the sync below, which deletes aliases for good.
        await _withdraw_aliases(
            db,
            user,
            row,
            batch_id=freed_alias_batch_id(row.subnet_id, row.address, row.hostname),
            detach=True,
        )
        if subnet_row is not None:
            try:
                await _sync_dns_record(db, row, subnet_row, action="delete")
            except BROKEN_TRANSACTION_ERRORS:
                raise
            except Exception:  # noqa: BLE001 — DNS sync is best-effort
                pass
        audit_before = _mirror_audit_view(row)
        row.static_assignment_id = None
        if row.status != "static_dhcp" and _mirror_may_overwrite(row):
            # #6908 — a sync has the row back, but does not write every value.
            for key in _still_the_reservations_values(row, st):
                setattr(row, key, None)
            after = _mirror_audit_view(row)
            if audits is not None and after != audit_before:
                audits.append(_audit_mirror(user, "update", row, old=audit_before, new=after))
        if row.status == "static_dhcp":
            lease = await _live_lease_at(db, row) if to_status == "available" else None
            if to_status == "available" and lease is None:
                # #6134 — the reserved host goes with its reservation. A lease
                # taking the row over keeps its own rules for the name (#2269).
                row.hostname = ""
                row.fqdn = None
                row.mac_address = None
                row.duid = None
            if lease is not None:
                _mirror_lease_onto(
                    row,
                    lease,
                    write_hostname=row.subnet_id not in suppressed,
                )
                if subnet_row is not None:
                    handovers.append(LeaseHandover(subnet_row, row, lease))
            else:
                # #6870 — the source went while the row was reserved.
                record = _taken_over(st)
                unlocked_here = _only_the_takeover_locked(row, record)
                if unlocked_here:
                    row.user_modified_at = None
                # #6908 — and with it what the mirror had written, unless a
                # person has changed it. Kept, it would read as theirs when the
                # host comes back, and that host would get no name.
                if (
                    to_status == "available"
                    and owning_integration(row) is None
                    and record is not None
                    and record.get("address") == norm_ip(str(row.address))
                    and row.description == record.get(_MIRROR_DESCRIPTION_KEY)
                ):
                    row.description = ""
                # #6908 — text a person had on the row before its host came.
                kept_text = (
                    to_status == "available"
                    and owning_integration(row) is not None
                    and record is not None
                    and record.get("address") == norm_ip(str(row.address))
                    and bool(record.get(_CLAIMED_STATUS_KEY))
                    and bool(row.description)
                    and row.description != record.get(_MIRROR_DESCRIPTION_KEY)
                )
                before_edit = edit_snapshot(row)
                row.status = to_status
                # #6870 — a locked row an integration still mirrors never reads
                # as free: no sync would take it back, and next-free would hand
                # out an address the source holds.
                if (
                    to_status == "available"
                    and (row.user_modified_at is not None or unlocked_here)
                    and owning_integration(row) is not None
                ):
                    row.status = "allocated"
                if kept_text and record is not None:
                    # As a written free address is claimed: the text stays, and
                    # the row is freed when its host goes.
                    row.status = str(record[_CLAIMED_STATUS_KEY])
                    row.user_modified_at = row.user_modified_at or datetime.now(UTC)
                if to_status == "reserved":  # asked for by the operator (#6870)
                    stamp_operator_edit(row, before_edit)
            if audits is not None:
                after = _mirror_audit_view(row)
                if lease is None and kept_text:
                    after[WAS_FREE] = owning_integration(row)
                audits.append(_audit_mirror(user, "update", row, old=audit_before, new=after))
    return handovers


@dataclass(frozen=True)
class LeaseHandover:
    """A row handed to the lease that holds its address: a reservation's row
    when the reservation is deleted (``detach_ipam_for_static``, #1274), or a
    new row at the address a reservation moved away from
    (``upsert_ipam_for_static``, #1302)."""

    subnet: Subnet
    row: IPAddress
    lease: DHCPLease


async def publish_handover_ddns(db: AsyncSession, handovers: list[LeaseHandover]) -> None:
    """Publish the lease's DDNS records for rows that just became its mirror.

    The reservation's own A / PTR were torn down at the detach, and the
    ingest runs ``apply_ddns_for_lease`` whenever it takes a row over, so
    without this the mirror would sit in IPAM with no DNS until the client's
    next renewal (the same wait #1274 removes for IPAM). A no-op when the
    subnet's DDNS is off. Call it only once no reservation sits at the address
    any more — deleted and flushed (``detach_ipam_for_static``) or moved
    elsewhere (``upsert_ipam_for_static``). Best-effort, like the ingest's
    call: a DNS failure never undoes the IPAM hand-over, and the next lease
    event or sweep reconciles it.
    """
    from app.services.dns.ddns import apply_ddns_for_lease  # noqa: PLC0415

    for h in handovers:
        try:
            await apply_ddns_for_lease(
                db, subnet=h.subnet, ipam_row=h.row, client_hostname=h.lease.hostname
            )
        except BROKEN_TRANSACTION_ERRORS:
            raise
        except Exception as exc:  # noqa: BLE001 — see the docstring
            logger.warning(
                "dhcp_static_delete_lease_ddns_failed",
                address=str(h.row.address),
                error=str(exc),
            )


async def _live_lease_at(
    db: AsyncSession,
    row: IPAddress,
    *,
    now: datetime | None = None,
    subnet_cache: list[Any] | None = None,
) -> DHCPLease | None:
    """The active lease the product holds on ``row``'s address in ``row``'s subnet.

    Active means what the rest of the lease code means by it
    (``lease_cleanup.peer_holds_active_lease``): state ``active`` and not past
    its expiry, so a lease the expiry sweep has not reached yet claims nothing.
    The subnet is resolved the way the lease teardown resolves it — the lease's
    scope first, the longest prefix for a legacy lease with no scope — because
    the same address in another IP space is another network. Under HA each
    server reports its own copy of a lease; the most recently seen one wins.
    """
    if now is None:
        now = datetime.now(UTC)
    leases = (
        (
            await db.execute(
                select(DHCPLease)
                .where(
                    DHCPLease.ip_address == row.address,
                    DHCPLease.state == "active",
                    or_(DHCPLease.expires_at.is_(None), DHCPLease.expires_at > now),
                )
                .order_by(DHCPLease.last_seen_at.desc())
            )
        )
        .scalars()
        .all()
    )
    for lease in leases:
        if await _resolve_lease_subnet_id(db, lease, subnet_cache) == row.subnet_id:
            return lease
    return None


def _mirror_lease_onto(row: IPAddress, lease: DHCPLease, *, write_hostname: bool = True) -> None:
    """Make ``row`` the IPAM mirror of ``lease``.

    The fields the lease-event ingest stamps on a row it takes over
    (``_apply_lease_fields`` in ``api/v1/dhcp/agents.py``), taken from the
    stored lease rather than an event. The sighting is the lease's own report;
    a later sighting already on the row (a discovery sweep) is kept.
    """
    if write_hostname:
        row.hostname = (lease.hostname or row.hostname or "")[:253]
    row.mac_address = lease.mac_address or row.mac_address
    row.status = "dhcp"
    row.auto_from_lease = True
    row.dhcp_lease_id = str(lease.id)
    if row.last_seen_at is None or lease.last_seen_at > row.last_seen_at:
        row.last_seen_at = lease.last_seen_at
        row.last_seen_method = "dhcp"


async def remirror_available_rows_with_live_leases(
    db: AsyncSession, *, limit: int = 500, now: datetime | None = None
) -> list[LeaseHandover]:
    """Hand every ``available`` row that a live lease holds to that lease (#2580).

    The backstop under the lease mirror. An ``available`` row whose address an
    active, unexpired lease holds in the row's own subnet is a live device's
    address offered to next-free allocation, and nothing re-derived it until
    the agent sent that lease again — its own start or a recovery walk, which
    on a healthy appliance can be days. Two routes led there: a reservation
    DELETE racing the lease ingest (closed at the source by the row locks, see
    ``lock_static_rows``), and a lease batch the agent dropped after a
    non-retry 4xx, which no lock can close. This heals both: the row becomes
    the lease's ``dhcp`` mirror, exactly what the ingest makes of an
    ``available`` row when the lease arrives.

    Idempotent: a row it mirrors is no longer ``available``, so the next run
    does not see it, and a healthy install finds nothing and writes nothing.

    Operator edits (``user_modified_at``) are respected the way the
    integration mirrors respect them. A row an operator edited AFTER the lease
    was last seen (its grant or renewal, #6144, #6155) is their later word, and
    the backstop leaves it alone
    (the lease's own next report still takes it, as it always has). A row
    edited before that is mirrored, but its hostname stays the operator's.

    Each row is re-read under its lock and re-checked before it is written, so
    a reservation created or deleted meanwhile is never overwritten. Locked in
    id order, like the ingest and the reservation release. Returns the rows
    handed over; their DDNS is the caller's to publish
    (``publish_handover_ddns``).
    """
    if now is None:
        now = datetime.now(UTC)
    # Candidates by address. A lease that names a scope is narrowed to that
    # scope's subnet here, so the same address in another IP space cannot keep
    # a row in the candidate set (and the cap) forever; a legacy scope-less
    # lease is resolved per row below, by longest prefix.
    candidate_ids = (
        (
            await db.execute(
                select(IPAddress.id)
                .join(DHCPLease, DHCPLease.ip_address == IPAddress.address)
                .where(
                    IPAddress.status == "available",
                    IPAddress.static_assignment_id.is_(None),
                    DHCPLease.state == "active",
                    or_(DHCPLease.expires_at.is_(None), DHCPLease.expires_at > now),
                    or_(
                        DHCPLease.scope_id.is_(None),
                        DHCPLease.scope_id.in_(
                            select(DHCPScope.id).where(DHCPScope.subnet_id == IPAddress.subnet_id)
                        ),
                    ),
                )
                .distinct()
                .order_by(IPAddress.id)
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    if not candidate_ids:
        return []

    rows = (
        (
            await db.execute(
                select(IPAddress)
                .where(IPAddress.id.in_(candidate_ids))
                .order_by(IPAddress.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    suppressed = await lease_hostname_suppressed_subnets(db, subnet_ids={r.subnet_id for r in rows})
    subnet_cache = await _load_subnet_cache(db)
    handovers: list[LeaseHandover] = []
    for row in rows:
        # Re-checked under the lock: the candidate query read without one.
        if row.status != "available" or row.static_assignment_id is not None:
            continue
        lease = await _live_lease_at(db, row, now=now, subnet_cache=subnet_cache)
        if lease is None:
            continue
        if (
            row.user_modified_at is not None
            and lease.last_seen_at is not None
            and row.user_modified_at > lease.last_seen_at
        ):
            continue
        _mirror_lease_onto(
            row,
            lease,
            write_hostname=row.subnet_id not in suppressed and row.user_modified_at is None,
        )
        subnet_row = await db.get(Subnet, row.subnet_id)
        if subnet_row is not None:
            handovers.append(LeaseHandover(subnet_row, row, lease))
    return handovers


async def remove_ipam_for_static(
    db: AsyncSession,
    st: DHCPStaticAssignment,
    *,
    touched_subnets: set[uuid.UUID] | None = None,
    user: User | None = None,
    keep_bound: bool = False,
    audits: list[AuditLog] | None = None,
    removing_scopes: Collection[uuid.UUID] = (),
    keep_rows: Collection[uuid.UUID] = (),
    hand_over: bool = True,
    give_back: bool = True,
) -> int:
    """DELETE the IPAM mirror row(s) for a reservation (not just free them).

    ``detach_ipam_for_static`` sets ``status="available"`` and keeps the row.
    But a persisted ``available`` row still renders as an explicit line in the
    IPAM subnet table (the frontend paints one row per address; "free" is the
    *absence* of a row), so a former reservation kept lingering visibly after
    its scope was deleted — and kept counting toward the subnet's utilization.
    This deletes the ``ip_address`` mirror so the IP folds back into a
    "N free · click to allocate" gap and drops out of the allocated count.

    Tears down the forward/reverse DNS first (same as the detach path). Used by
    the wholesale reservation-removal paths (scope / group / import / purge).

    Does not recount: a caller freeing many mirrors passes ``touched_subnets``,
    collects every removed row's subnet, and recounts them once with
    ``recount_subnets_and_blocks`` (#3354). Returns the number of rows removed.

    ``keep_bound`` leaves a row that something hangs off exactly as it is (see
    ``_row_kept_through_trash``): an E911 ``ip`` binding (#4286), a DNS alias, an OT
    descriptor (#4870), a BACnet/IP device, multicast membership or DICOM AE (#5129). A scope going to the Trash is not an end for the address, and
    the restore finds the row where it was. Without it an E911-bound row is kept as a
    free address with the binding deactivated (#3964).

    A row another live reservation holds the address of goes to that one
    instead, whatever hangs off it (#6079). ``removing_scopes`` names the
    other scopes going in the same delete, whose reservations do not count.
    The rows in ``keep_rows`` are left alone, for a caller that settles them
    itself. Neither is counted as removed. ``hand_over=False`` hands nothing
    over, for a caller that has decided every row's fate (an import's
    Overwrite, whose own reservation of an address comes before another
    scope's).
    """
    if hand_over:
        await _lock_shared_addresses(db, [st], removing_scopes={st.scope_id, *removing_scopes})
    res = await db.execute(select(IPAddress).where(IPAddress.static_assignment_id == str(st.id)))
    rows = [row for row in res.scalars().all() if row.id not in keep_rows]
    others = await live_reservations_at(
        db,
        {_address_key(row) for row in rows} if hand_over else (),
        removing_statics={st.id},
        removing_scopes={st.scope_id, *removing_scopes},
    )
    await _lock_hand_overs(db, rows, others, gone=[st], give_back=give_back)
    removed = 0
    new_audits: list[AuditLog] = []
    for row in rows:
        if holders := others.get(_address_key(row)):
            await _hand_over_row(db, row, st, holders[0], user=user, audits=new_audits)
            continue
        if keep_bound and await _row_kept_through_trash(db, row.id):
            continue
        if touched_subnets is not None:
            touched_subnets.add(row.subnet_id)
        await _delete_mirror_row(db, row, st, user=user, audits=new_audits, give_back=give_back)
        removed += 1
    if audits is None:
        db.add_all(new_audits)
    else:
        audits.extend(new_audits)
    return removed


async def static_aliases(db: AsyncSession, st: DHCPStaticAssignment) -> list[DNSRecord]:
    """The DNS aliases deleting ``st`` sends to the Trash (#6135): none for an
    address another live reservation takes over (#6079), or one the delete
    gives back to its earlier host (#6712)."""
    rows = list(
        await db.scalars(select(IPAddress).where(IPAddress.static_assignment_id == str(st.id)))
    )
    stay = await _rows_held_elsewhere(db, rows, removing_statics={st.id})
    for row in rows:
        subnet = await db.get(Subnet, row.subnet_id)
        if _aliases_stay(st, _state_to_give_back(st, row, subnet)):
            stay.add(row.id)
    res = await db.execute(
        select(DNSRecord)
        .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
        .where(
            IPAddress.static_assignment_id == str(st.id),
            IPAddress.id.not_in(list(stay)),
            DNSRecord.auto_generated.is_(True),
            DNSRecord.ip_alias.is_(True),
        )
        .order_by(DNSRecord.fqdn, DNSRecord.record_type)
    )
    return list(res.scalars().all())


async def scope_alias_count(db: AsyncSession, scope_ids: list[uuid.UUID]) -> int:
    """How many DNS aliases sit on the addresses that go with these scopes'
    reservations (not those another live reservation takes over, #6079, or
    those given back to their earlier host, #6712)."""
    if not scope_ids:
        return 0
    reservations = select(sql_cast(DHCPStaticAssignment.id, String)).where(
        DHCPStaticAssignment.scope_id.in_(scope_ids)
    )
    rows = list(
        await db.scalars(
            select(IPAddress)
            .where(IPAddress.static_assignment_id.in_(reservations))
            .execution_options(include_deleted=True)
        )
    )
    stay = await _rows_held_elsewhere(db, rows, removing_scopes=scope_ids)
    statics = {
        str(st.id): st
        for st in await db.scalars(
            select(DHCPStaticAssignment)
            .where(DHCPStaticAssignment.scope_id.in_(scope_ids))
            .execution_options(include_deleted=True)
        )
    }
    for row in rows:
        subnet = await db.get(Subnet, row.subnet_id, execution_options={"include_deleted": True})
        # A scope's delete withdraws no alias from a row it gives back.
        if address_is_given_back(statics.get(str(row.static_assignment_id)), row, subnet):
            stay.add(row.id)
    res = await db.execute(
        select(func.count())
        .select_from(DNSRecord)
        .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
        .where(
            IPAddress.static_assignment_id.in_(reservations),
            IPAddress.id.not_in(list(stay)),
            DNSRecord.auto_generated.is_(True),
            DNSRecord.ip_alias.is_(True),
            DNSRecord.deleted_at.is_(None),
        )
        .execution_options(include_deleted=True)
    )
    return int(res.scalar_one())


async def _row_kept_through_trash(db: AsyncSession, ip_id: uuid.UUID) -> bool:
    """Does anything hang off this address that a delete-and-recreate would lose?

    An E911 ``ip`` binding (#4286), or a record of ``_row_has_dependants``. The
    one rule for a scope going to the Trash and for an import overwriting it
    (#6000).
    """
    return bool(await bound_ip_ids(db, [ip_id])) or await _row_has_dependants(db, ip_id)


async def _row_has_dependants(db: AsyncSession, ip_id: uuid.UUID) -> bool:
    """Whether ``ip_id`` is one of ``_rows_with_dependants``."""
    return bool(await _rows_with_dependants(db, [ip_id]))


async def _rows_with_dependants(db: AsyncSession, ip_ids: list[uuid.UUID]) -> set[uuid.UUID]:
    """The addresses among ``ip_ids`` that carry a DNS alias (``ip_alias`` records
    are deleted outright with the row) or an OT descriptor (``ON DELETE CASCADE``)
    (#4870), a BACnet/IP device or multicast membership (``CASCADE``) or a DICOM AE
    (``SET NULL``, which unlinks it) (#5129). One query per kind, not per address:
    an import preview asks this of every reservation of a scope (#6000)."""
    from app.models.bacnet import BACnetDevice  # noqa: PLC0415
    from app.models.dicom import DICOMApplicationEntity  # noqa: PLC0415
    from app.models.lorawan import LoRaWANGateway  # noqa: PLC0415
    from app.models.multicast import MulticastMembership  # noqa: PLC0415
    from app.models.ot import OTDevice  # noqa: PLC0415

    alias = await db.execute(
        select(DNSRecord.ip_address_id).where(
            DNSRecord.ip_address_id.in_(ip_ids), DNSRecord.ip_alias.is_(True)
        )
    )
    found = set(alias.scalars().all())
    for child in (
        OTDevice,
        BACnetDevice,
        MulticastMembership,
        DICOMApplicationEntity,
        LoRaWANGateway,
    ):
        hit = await db.execute(select(child.ip_address_id).where(child.ip_address_id.in_(ip_ids)))
        found.update(hit.scalars().all())
    found.discard(None)  # the columns are nullable; an IN match never is
    return cast("set[uuid.UUID]", found)


async def _delete_mirror_row(
    db: AsyncSession,
    row: IPAddress,
    st: DHCPStaticAssignment | None,
    *,
    user: User | None = None,
    audits: list[AuditLog] | None = None,
    give_back: bool = True,
) -> None:
    """Tear down a mirror row's DNS and delete it.

    A row the reservation had taken over, or the gateway / network / broadcast
    row, is given back instead (``_state_to_give_back``), unless ``give_back``
    is off (the caller has decided the address is being left).

    The delete's audit row goes onto ``audits`` for the caller to add once its
    own zone locks are taken (it is added here when none is passed).

    ``st`` is the reservation the row mirrors, when we still have it — the
    orphan sweep calls this for rows whose reservation is *gone*, so it passes
    ``None`` and simply skips the parts that need one.
    """
    from app.api.v1.ipam.router import _sync_dns_record  # noqa: PLC0415

    subnet_row = await db.get(Subnet, row.subnet_id)
    state = _state_to_give_back(st, row, subnet_row) if give_back else None
    if state is not None and subnet_row is not None:
        if st is not None and st.ip_address_id == row.id:
            st.ip_address_id = None
        await _give_back(db, row, subnet_row, state, user=user, audits=audits)
        return

    if st is not None:
        # Snapshot operator-authored columns onto the (soft-deleted, retained)
        # reservation before we hard-delete the mirror, so a Trash restore is
        # lossless (#630). The last mirror row wins — there is realistically one.
        snapshot = _snapshot_operator_fields(row)
        # ...that it was out of DNS (#6421), asked before the retraction below
        # and only of a subnet that has a zone to be kept out of...
        if (row.hostname or "").strip() and await _kept_out_of_a_zone(db, row):
            snapshot = {**(snapshot or {}), _KEPT_OUT_KEY: row.hostname}
        # ...and the MAC history, which cascades off the row (#4913).
        history = await _snapshot_mac_history(db, row)
        if history:
            snapshot = {**(snapshot or {}), _MAC_HISTORY_KEY: history}
        before = _taken_over(st)
        if before is not None:
            snapshot = {**(snapshot or {}), _TAKEN_OVER_KEY: before}
        if snapshot is not None:
            st.ipam_metadata_snapshot = snapshot
        # Clear the forward FK before the delete so the ORM's in-memory ``st``
        # doesn't hang onto a stale id (the DB FK is ON DELETE SET NULL).
        if st.ip_address_id == row.id:
            st.ip_address_id = None

    if subnet_row is not None:
        try:
            await _sync_dns_record(db, row, subnet_row, action="delete")
        except BROKEN_TRANSACTION_ERRORS:
            raise
        except Exception:  # noqa: BLE001 — DNS sync is best-effort
            pass
    await purge_trashed_address_records(db, [row.id])  # #3186
    # An address an E911 binding names stays, as a free row (#3964): the
    # reservation's scope or subnet going to the Trash must not take the
    # phone's location with it.
    if not await keep_row_if_bound(db, row):
        audit = _audit_mirror(user, "delete", row, old=_mirror_audit_view(row))
        if audits is None:
            db.add(audit)
        else:
            audits.append(audit)
        await db.delete(row)


async def sweep_orphaned_static_mirrors(db: AsyncSession, *, limit: int = 500) -> int:
    """Free ``ip_address`` rows stuck at ``static_dhcp`` with no live reservation.

    The safety net under every path that destroys a reservation. Those paths are
    all supposed to release the mirror first (#618 wired the ones that didn't,
    #620 fixed the Windows reconciler that re-created reservations under new ids
    and orphaned theirs). But the failure mode is nasty and silent — the address
    is left neither allocated nor free nor reclaimable by any sweeper, and no
    amount of clicking in the UI frees it, because every release path looks the
    mirror up by the *current* reservation id and matches nothing — so it is
    worth being able to recover from without an operator noticing first, and
    without another one-shot repair migration (``d7b3f2a9c15e`` was the last
    one). This is that migration's step 1, made recurring.

    Deliberately narrow. Only rows carrying a **non-NULL** back-link that
    resolves to no live reservation are touched: that state is unreachable by
    any legitimate flow, so it is provably residue. A ``static_dhcp`` row with a
    NULL back-link is left alone — an operator can set that status by hand, and
    a sweeper that deletes hand-made rows is worse than the bug it fixes.

    "Live" excludes soft-deleted reservations, matching ``d7b3f2a9c15e``: a
    scope in the Trash has already had its mirrors removed (#618) and gets them
    re-created on restore, so a mirror still pointing at a soft-deleted
    reservation is residue too — and when that reservation is still around to
    hold it, the operator's columns are snapshotted onto it first, so the
    restore stays lossless.

    A row whose address a live reservation holds goes to it instead of being
    freed, and is not counted (#6079).

    Ends by recounting the freed rows' subnets and their blocks (#3354), which
    holds the audit-chain lock and those rows until commit: the caller commits
    before taking any other subnet or block lock.

    Returns the number of mirror rows freed.
    """
    # Two indexed queries rather than one correlated NOT EXISTS. The obvious
    # anti-join has to compare a uuid column against a varchar one, and the
    # ``cast(reservation.id AS text)`` that makes that typecheck also makes the
    # reservation table's primary-key index unusable — so Postgres re-scans it
    # for every candidate row, on a task that runs hourly forever and finds
    # nothing on a healthy install. Resolving the back-links in a second query
    # keyed on the uuid column keeps the PK index in play.
    candidates = (
        (
            await db.execute(
                select(IPAddress)
                .where(
                    IPAddress.status == "static_dhcp",
                    IPAddress.static_assignment_id.is_not(None),
                )
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    if not candidates:
        return 0

    # A back-link that doesn't parse as a uuid can name no reservation at all, so
    # it is residue by definition — keep it in the candidate set (mapped to None)
    # rather than letting it slip through the liveness check unexamined.
    parsed: list[tuple[IPAddress, uuid.UUID | None]] = [
        (row, _parse_uuid(row.static_assignment_id)) for row in candidates
    ]
    wanted = {static_id for _row, static_id in parsed if static_id is not None}

    # Core ``__table__`` so the ORM's soft-delete filter doesn't silently inject a
    # second ``deleted_at IS NULL`` — the liveness predicate is explicit here and
    # needs to stay that way.
    sa_tbl = DHCPStaticAssignment.__table__
    live: set[uuid.UUID] = set()
    if wanted:
        live = {
            row_id
            for (row_id,) in (
                await db.execute(
                    select(sa_tbl.c.id).where(
                        sa_tbl.c.id.in_(wanted),
                        sa_tbl.c.deleted_at.is_(None),
                    )
                )
            ).all()
        }

    freed = 0
    touched: list[uuid.UUID] = []
    audits: list[AuditLog] = []
    orphans = [(row, sid) for row, sid in parsed if sid is None or sid not in live]
    others = await live_reservations_at(db, {_address_key(row) for row, _sid in orphans})
    gone = [await _load_reservation_any(db, row.static_assignment_id) for row, _sid in orphans]
    await _lock_hand_overs(
        db, [row for row, _sid in orphans], others, gone=[st for st in gone if st is not None]
    )
    for row, static_id in orphans:
        if holders := others.get(_address_key(row)):
            was = await _load_reservation_any(db, row.static_assignment_id)
            await _hand_over_row(db, row, was, holders[0], user=None, audits=audits)
            continue
        # A scope in the Trash keeps its bound reservation's row (#4286); the
        # reservation is in the Trash, not gone, and its restore re-adopts the row.
        if (
            static_id is not None
            and await _row_kept_through_trash(db, row.id)
            and await _load_reservation_any(db, row.static_assignment_id) is not None
        ):
            continue
        touched.append(row.subnet_id)
        await _delete_mirror_row(
            db, row, await _load_reservation_any(db, row.static_assignment_id), audits=audits
        )
        freed += 1
    db.add_all(audits)
    # Freed rows leave the subnet's and its blocks' cached counters stale until
    # the hourly recount; settle them once for the whole run (#3354).
    await recount_subnets_and_blocks(db, touched)
    return freed


def _parse_uuid(raw: str | None) -> uuid.UUID | None:
    if not raw:
        return None
    try:
        return uuid.UUID(raw)
    except (ValueError, TypeError):
        return None


async def _load_reservation_any(
    db: AsyncSession, raw_id: str | None
) -> DHCPStaticAssignment | None:
    """Load a reservation by its back-link string, soft-deleted ones included.

    Returns ``None`` when the id doesn't parse or names no row at all — which is
    the common case for the sweep, whose whole subject is back-links pointing at
    reservations that no longer exist.
    """
    static_id = _parse_uuid(raw_id)
    if static_id is None:
        return None
    return (
        await db.execute(
            select(DHCPStaticAssignment)
            .where(DHCPStaticAssignment.id == static_id)
            .execution_options(include_deleted=True)
        )
    ).scalar_one_or_none()


async def remove_ipam_for_scope_statics(
    db: AsyncSession,
    scope_id: uuid.UUID,
    *,
    touched_subnets: set[uuid.UUID] | None = None,
    keep_bound: bool = False,
    user: User | None = None,
    audits: list[AuditLog] | None = None,
    keep: Collection[uuid.UUID] = (),
    removing_scopes: Collection[uuid.UUID] = (),
    keep_rows: Collection[uuid.UUID] = (),
    hand_over: bool = True,
    give_back: bool = True,
    only: Collection[uuid.UUID] | None = None,
) -> int:
    """DELETE the IPAM mirror of every reservation under ``scope_id``.

    The delete-the-row, scope-wide counterpart to ``remove_ipam_for_static``
    (see it for why deleting, not freeing, is required). Uses
    ``include_deleted`` because the reservations may already be soft-deleted as
    part of their scope's batch by the time this runs. Returns the number of
    mirror rows removed.

    The freed rows move their subnet's and its blocks' cached counters (#3354).
    A caller looping over several scopes passes ``touched_subnets`` and recounts
    once itself with ``recount_subnets_and_blocks``, so the subnets and blocks
    are locked in one id-ordered pass rather than scope by scope; with none,
    this recounts what it freed before returning. ``keep_bound`` is passed through
    (see ``remove_ipam_for_static``): the soft delete keeps a bound address row.
    ``user`` attributes the ``ip_address`` delete audit rows (#4447); ``None`` is
    ``system``. ``audits`` collects them for the caller (see
    ``upsert_ipam_for_static``). The rows of the reservations in ``keep`` are
    left alone, for a caller that hands them to another reservation, and so are
    the rows in ``keep_rows``. ``removing_scopes`` and ``hand_over`` are passed
    through (see ``remove_ipam_for_static``). ``give_back`` is off when the
    subnet itself is going, so nothing is published again inside it (see
    ``_delete_mirror_row``). ``only``, when given, limits it to those
    reservations, for a caller that read the scope's before and leaves one
    added since alone (#6829).
    """
    res = await db.execute(
        select(DHCPStaticAssignment)
        .where(DHCPStaticAssignment.scope_id == scope_id)
        .execution_options(include_deleted=True)
    )
    statics = [
        st for st in res.scalars().all() if st.id not in keep and (only is None or st.id in only)
    ]
    going = {scope_id, *removing_scopes}
    if hand_over:
        await _lock_shared_addresses(db, statics, removing_scopes=going)
    # Locked for the whole scope at once: one reservation at a time would take
    # the hand-overs' rows and zones out of order.
    rows = [
        row
        for row in await db.scalars(
            select(IPAddress).where(
                IPAddress.static_assignment_id.in_([str(st.id) for st in statics])
            )
        )
        if row.id not in keep_rows
    ]
    others = await live_reservations_at(
        db, {_address_key(row) for row in rows} if hand_over else (), removing_scopes=going
    )
    await _lock_hand_overs(db, rows, others, gone=statics, give_back=give_back)
    touched: set[uuid.UUID] = set() if touched_subnets is None else touched_subnets
    removed = 0
    for st in statics:
        removed += await remove_ipam_for_static(
            db,
            st,
            touched_subnets=touched,
            keep_bound=keep_bound,
            user=user,
            audits=audits,
            removing_scopes=going,
            keep_rows=keep_rows,
            hand_over=hand_over,
            give_back=give_back,
        )
    if touched_subnets is None:
        await recount_subnets_and_blocks(db, touched)
    return removed


# ── Import overwrite (#6000) ──────────────────────────────────────────────────


@dataclass(frozen=True)
class PlannedRow:
    """What removing reservations does with one of their mirror rows: an
    import's Overwrite of a scope, or a reservation gone from a Windows server.

    ``fate``: ``remove`` (nothing hangs off it and nothing else reserves it,
    so it is deleted), ``reserve``
    (kept, and the file's reservation for the same address takes it; the
    import writes it),
    ``hand_over`` (kept, and another scope's live reservation for the same
    address takes it, whether or not anything hangs off it, #6079), ``keep`` (kept, as an allocated address with no
    reservation) or ``free`` (only an E911 binding names it and nothing
    reserves it any more: kept as a free address, binding deactivated, #3964).

    ``back``: the state the row goes back to when its reservation goes
    (``_state_to_give_back``), whatever the fate short of another reservation
    taking it: a removed, kept or freed row is then given back instead
    (#6786). ``record``: what its reservation had taken over at the address,
    for one that takes the address from it. Both are read here, while the
    reservation that holds them is still there.
    """

    row: IPAddress
    fate: str
    other: tuple[DHCPScope, DHCPStaticAssignment] | None = None
    back: dict[str, Any] | None = None
    record: dict[str, Any] | None = None


async def hold_scope_for_reservation(db: AsyncSession, scope_id: uuid.UUID) -> bool:
    """For a request that writes a reservation of ``scope_id``, before its first
    row lock: the scope's gate, shared, and whether the scope is still live.

    Such a write locks address rows and only then, by its foreign key, the scope
    row. A delete of the scope, its subnet or block takes them the other way
    round, so the two wait on each other at the gate, holding nothing."""
    from app.services.lock_order import lock_scope_gates  # noqa: PLC0415

    await lock_scope_gates(db, [scope_id], exclusive=False)
    return await db.scalar(select(DHCPScope.id).where(DHCPScope.id == scope_id)) is not None


async def lock_reservation_rows(
    db: AsyncSession,
    static_ids: Collection[uuid.UUID],
    subnet_id: uuid.UUID,
    addresses: Collection[str],
) -> None:
    """Row-lock, in id order, the IPAM rows of the reservations ``static_ids``
    and those of ``subnet_id`` at ``addresses``.

    For a caller that reads what it will do with them and then does it: taken
    first, a reservation deleted by hand either has committed, and is read, or
    waits (#6787).

    Called before the reservation row is written (#6208). ``no_autoflush``
    keeps a change the caller has not flushed unflushed until the rows are
    held, as an address delete takes them first."""
    from app.services.lock_order import lock_address_rows  # noqa: PLC0415

    with db.no_autoflush:
        linked = await db.scalars(
            select(IPAddress.id).where(
                IPAddress.static_assignment_id.in_([str(i) for i in static_ids])
            )
        )
        at = await db.scalars(
            select(IPAddress.id).where(
                IPAddress.subnet_id == subnet_id, IPAddress.address.in_(list(addresses))
            )
        )
        await lock_address_rows(db, [*linked, *at])


async def plan_scope_overwrite(
    db: AsyncSession,
    scope_id: uuid.UUID,
    reserved_ips: set[str],
    *,
    static_ids: Collection[uuid.UUID] | None = None,
) -> list[PlannedRow]:
    """What overwriting scope ``scope_id`` with reservations on ``reserved_ips``
    would do to each of its reservations' mirror rows. Read-only: the import's
    preview shows it and its commit acts on it, each on the state it finds.
    ``static_ids``, when given, are the reservations to plan for, not all the
    scope has now."""
    if static_ids is None:
        sts = await db.execute(
            select(DHCPStaticAssignment.id)
            .where(DHCPStaticAssignment.scope_id == scope_id)
            .execution_options(include_deleted=True)
        )
        static_ids = sts.scalars().all()
    return await _plan_mirror_rows(db, scope_id, list(static_ids), reserved_ips)


async def _plan_mirror_rows(
    db: AsyncSession,
    scope_id: uuid.UUID,
    static_ids: list[uuid.UUID],
    reserved_ips: set[str],
) -> list[PlannedRow]:
    """The fate of each mirror row of the reservations ``static_ids`` of scope
    ``scope_id``. A fixed number of queries, however many reservations."""
    ids = [str(i) for i in static_ids]
    if not ids:
        return []
    rows = (
        (
            await db.execute(
                select(IPAddress)
                .where(IPAddress.static_assignment_id.in_(ids))
                .order_by(IPAddress.address)
            )
        )
        .scalars()
        .all()
    )
    # Asked of all the rows at once: per row this took seconds on a large scope.
    ip_ids = [row.id for row in rows]
    dependants = await _rows_with_dependants(db, ip_ids)
    kept = dependants | await bound_ip_ids(db, ip_ids)
    others = await live_reservations_at(
        db,
        {_address_key(r) for r in rows if str(r.address) not in reserved_ips},
        removing_scopes={scope_id},
    )
    statics = {
        str(st.id): st
        for st in await db.scalars(
            select(DHCPStaticAssignment)
            .where(DHCPStaticAssignment.id.in_(static_ids))
            .execution_options(include_deleted=True, populate_existing=True)
        )
    }
    plan: list[PlannedRow] = []
    for row in rows:
        address = str(row.address)
        st = statics.get(row.static_assignment_id or "")
        record = _taken_over(st)
        if record is not None and record.get("address") != norm_ip(address):
            record = None
        if holders := others.get(_address_key(row)):
            plan.append(PlannedRow(row, "hand_over", holders[0], record=record))
            continue
        if row.id not in kept:
            fate = "remove"
        elif address in reserved_ips:
            fate = "reserve"
        elif row.id in dependants:
            fate = "keep"
        else:
            fate = "free"
        back = _state_to_give_back(st, row, await db.get(Subnet, row.subnet_id))
        plan.append(PlannedRow(row, fate, back=back, record=record))
    return plan


async def settle_planned_rows(
    db: AsyncSession,
    plan: list[PlannedRow],
    scope: DHCPScope,
    *,
    touched_subnets: set[uuid.UUID],
    user: User | None = None,
    audits: list[AuditLog] | None = None,
) -> tuple[list[str], list[str]]:
    """Give every row ``plan`` kept a state that names no deleted reservation.

    A row its reservation had taken over (or the gateway, network or broadcast
    address) goes back to what it was, as deleting the reservation by hand
    does, with everything that hangs off it (#6786). It counts as kept.

    ``scope`` is the one the rows' reservations are going from, or the one an
    import gives its new reservations. Rows that scope's new reservations take over are
    the import's to write and are not in ``plan``. Call once the old
    reservations are deleted and flushed (their not-kept rows already
    removed). A row left pointing at a deleted reservation would
    be taken by ``sweep_orphaned_static_mirrors`` within the hour. Returns the
    addresses ``(kept, freed)``. ``audits``, when given, collects the audit rows
    for the caller to add once it has taken its last zone lock.
    """
    kept: list[str] = []
    freed: list[str] = []
    rows_audit: list[AuditLog] = [] if audits is None else audits
    for item in plan:
        row = item.row
        if item.fate == "remove":
            continue
        address = str(row.address)
        subnet = await db.get(Subnet, row.subnet_id) if item.back is not None else None
        if item.fate == "hand_over" and item.other is not None:
            # What the reservation that is gone had taken over is now this
            # one's to give back.
            keep_takeover_record(item.other[1], item.record)
            await upsert_ipam_for_static(
                db, *item.other, action="update", user=user, audits=rows_audit
            )
        elif item.back is not None and subnet is not None:
            touched_subnets.add(row.subnet_id)
            await _give_back(db, row, subnet, item.back, user=user, audits=rows_audit)
        elif item.fate == "free":
            touched_subnets.add(row.subnet_id)
            # Frees the bound row and deactivates its binding (keep_row_if_bound).
            await _delete_mirror_row(db, row, None, user=user, audits=rows_audit)
            freed.append(address)
            continue
        else:
            before = _mirror_audit_view(row)
            row.static_assignment_id = None
            if row.status == "static_dhcp":
                # Not ``available``: next-free would offer an address a DNS
                # alias or a device record still names.
                row.status = "allocated"
            rows_audit.append(
                _audit_mirror(user, "update", row, old=before, new=_mirror_audit_view(row))
            )
        kept.append(address)
    if audits is None:
        db.add_all(rows_audit)
    return kept, freed


async def remove_ipam_for_gone_statics(
    db: AsyncSession,
    scope: DHCPScope,
    statics: list[DHCPStaticAssignment],
    *,
    touched_subnets: set[uuid.UUID],
    audits: list[AuditLog],
) -> tuple[list[str], int]:
    """Delete reservations that are gone, keeping the addresses something hangs
    off (#6025).

    For a machine reconcile (the Windows pull), by the rule Delete Scope and the
    import's Overwrite use: a row another scope's live reservation holds the
    address of goes to it (#6079); else a row with nothing on it is deleted, an E911-bound
    one is freed with its binding deactivated (#3964), and one carrying a DNS
    alias or a device record stays, as an allocated address with no
    reservation.
    A kept row is unlinked, or the orphan sweep would take it within the hour.
    A row its reservation had taken over goes back to what it was instead
    (#6786).
    Deletes and flushes the reservations too. Does not recount. The audit rows
    go into ``audits``, for the caller to add after its last DNS sync. Returns
    the addresses kept and the number freed.
    """
    # Locked before the plan reads them, so a delete by hand cannot come
    # between what is read and what is done (#6787).
    await lock_reservation_rows(
        db, [st.id for st in statics], scope.subnet_id, [str(st.ip_address) for st in statics]
    )
    await _lock_shared_addresses(db, statics, removing_scopes={scope.id})
    plan = await _plan_mirror_rows(db, scope.id, [st.id for st in statics], set())
    by_id = {str(st.id): st for st in statics}
    # Every zone the give-backs below publish into, in one pass.
    back = [(item.row, item.back) for item in plan if item.back is not None]
    if back:
        subnet = await db.get(Subnet, scope.subnet_id)
        if subnet is not None:
            await lock_zones_for_addresses(
                db,
                publishing=[(subnet, row_given_back(row, state)) for row, state in back],
                retracting=[item.row for item in plan],
            )
    for item in plan:
        if item.fate == "remove":
            row = item.row
            touched_subnets.add(row.subnet_id)
            await _delete_mirror_row(
                db, row, by_id.get(row.static_assignment_id or ""), audits=audits
            )
    for st in statics:
        await db.delete(st)
    await db.flush()
    kept, freed = await settle_planned_rows(
        db, plan, scope, touched_subnets=touched_subnets, audits=audits
    )
    return kept, len(freed)


async def remirror_scope_statics(
    db: AsyncSession,
    scope: DHCPScope,
    warnings: list[str] | None = None,
    *,
    restoring: Collection[uuid.UUID] = (),
) -> int:
    """Re-create the IPAM mirror for each of a restored scope's reservations.

    Counterpart to ``remove_ipam_for_scope_statics``: soft-deleting a scope now
    deletes its ``static_dhcp`` mirror rows, so a Trash restore has to put them
    back. ``upsert_ipam_for_static`` re-creates the row (status + back-link) and
    re-syncs DNS; its #564 savepoint self-heal reclaims the IP if it was taken
    during the Trash window (the static is the source of truth). The exception
    is an address the delete kept and that no longer matches its reservation:
    an edit that did not reach it (no ``dhcp_static`` permission, a MAC clash)
    stays on the address, and the reservation is reported as out of step on
    ``warnings`` (#5925). A reservation
    gets back the zones its address was published into; one that no longer
    applies is reported on ``warnings`` (#4754). An address another scope's
    live reservation took over meanwhile stays with it (#6079,
    ``_left_with_holder``); ``restoring`` names the scopes of this restore.
    Call AFTER the
    batch has been un-stamped so the statics are visible. Returns the count.
    """
    res = await db.execute(
        select(DHCPStaticAssignment).where(DHCPStaticAssignment.scope_id == scope.id)
    )
    statics = list(res.scalars().all())
    for st in statics:
        if await _left_with_holder(db, scope, st, warnings, restoring):
            continue
        if await _keep_edited_row(db, scope, st, warnings):
            continue
        await upsert_ipam_for_static(db, scope, st, action="create", warnings=warnings)
    return len(statics)


async def _left_with_holder(
    db: AsyncSession,
    scope: DHCPScope,
    st: DHCPStaticAssignment,
    warnings: list[str] | None,
    restoring: Collection[uuid.UUID],
) -> bool:
    """Does ``st``'s address stay with another scope's live reservation (#6079)?

    A restore does not take an address back from the reservation that holds it
    now. One exception: a scope delete or subnet delete restores several scopes
    at once, one after another, and the reservation whose snapshot says it had
    the address takes it from one that came back with it. Otherwise ``st``
    stands without an IPAM row, as the older of two reservations of one address
    does, and what its snapshot holds fills only what the row leaves empty.
    """
    row = (
        await db.execute(
            select(IPAddress).where(
                IPAddress.subnet_id == scope.subnet_id,
                IPAddress.address == str(st.ip_address),
            )
        )
    ).scalar_one_or_none()
    if row is None or row.static_assignment_id in (None, str(st.id)):
        return False
    others = await live_reservations_at(db, {_address_key(row)}, removing_scopes={scope.id})
    holder = next(
        (
            other_scope
            for other_scope, other in others.get(_address_key(row), [])
            if str(other.id) == row.static_assignment_id
        ),
        None,
    )
    if holder is None:
        return False
    snapshot = st.ipam_metadata_snapshot
    if snapshot:
        if holder.id in restoring:
            return False
        _restore_operator_fields(
            row,
            {
                name: value
                for name, value in snapshot.items()
                if name not in _ZONE_SNAPSHOT_FIELDS and not getattr(row, name, None)
            },
        )
        await _restore_mac_history(db, row.id, snapshot.get(_MAC_HISTORY_KEY) or [])
        # What it had taken over stays with it (#6488): the holder may go
        # before it can pass that on.
        record = _taken_over(st)
        st.ipam_metadata_snapshot = {_TAKEN_OVER_KEY: record} if record else None
    st.ip_address_id = None
    if warnings is not None:
        warnings.append(
            f"{row.address}: another DHCP reservation holds this address, so IPAM keeps "
            "that reservation's MAC and host name."
        )
    return True


async def _keep_edited_row(
    db: AsyncSession,
    scope: DHCPScope,
    st: DHCPStaticAssignment,
    warnings: list[str] | None,
) -> bool:
    """Is ``st``'s address one kept through the Trash that has since moved on (#5925)?

    A kept address (``_row_kept_through_trash``) is still linked to ``st``. Every
    write of a reservation is copied onto its address, so one that now differs
    was changed on the address alone, and its values are the newer ones: link
    the two, leave the address as it is and say so, rather than copy the older
    reservation over it. A lease's mirror (``auto_from_lease``) is no edit; the
    reservation takes it over as usual (#1404).
    """
    row = (
        await db.execute(
            select(IPAddress).where(
                IPAddress.subnet_id == scope.subnet_id,
                IPAddress.address == str(st.ip_address),
                IPAddress.static_assignment_id == str(st.id),
            )
        )
    ).scalar_one_or_none()
    if row is None or row.auto_from_lease:
        return False
    differs: list[str] = []
    if row.status != "static_dhcp":
        differs.append("status")
    if _comparable_identity(row.mac_address, row.duid) != _comparable_identity(
        st.mac_address, st.duid
    ):
        differs.append("MAC / DUID")
    if (row.hostname or "").strip() != (st.hostname or "").strip():
        differs.append("host name")
    if not differs:
        return False
    st.ip_address_id = row.id
    if warnings is not None:
        identity = _identity_name(str(st.mac_address) if st.mac_address else None, st.duid)
        name = f", host name {st.hostname}" if st.hostname else ""
        warnings.append(
            f"{row.address}: the address was changed without its DHCP reservation, so it "
            f"keeps its own {', '.join(differs)}. The restored reservation still holds "
            f"{identity}{name} and is out of step; edit the reservation or the address to "
            "match them."
        )
    return True


def _comparable_identity(mac: Any, duid: str | None) -> tuple[str | None, str | None]:
    """``(mac, duid)`` in canonical form where they parse, as stored where not."""
    mac_c = str(mac) if mac else None
    try:
        mac_c = canonicalize_mac(mac_c) if mac_c else None
    except ValueError:
        pass  # a stored value that predates validation is compared as it is
    duid_c = duid or None
    try:
        duid_c = canonical_duid(duid_c) if duid_c else None
    except ValueError:
        pass  # likewise
    return mac_c, duid_c


# ── IPAM → DHCP direction (#1628) ─────────────────────────────────────────────
#
# Everything above flows reservation → IPAM. The paths that *start* in IPAM —
# address create / update, and the IPAM address importer — used to create only
# the ``ip_address`` row: a row at ``status="static_dhcp"`` with a MAC but no
# ``DHCPStaticAssignment`` behind it, so the address never reached the rendered
# Kea bundle until an operator opened the row in the UI and saved it again
# (the frontend's second, chained ``createStatic`` call was the only thing
# that ever created the reservation, and the importer never made it at all).
# ``sync_static_for_ipam_row`` is the reverse direction: it keeps a
# reservation in step with an IPAM row, reusing the statics create path's
# internals — ``push_static_change`` for the driver write-through,
# ``upsert_ipam_for_static`` for the back-link, and ``collect_wake`` so the
# serving group re-renders.


@dataclass(frozen=True)
class IPAMStaticSync:
    """Outcome of :func:`sync_static_for_ipam_row`.

    ``action`` is ``"create"`` / ``"update"`` / ``"delete"`` when a
    reservation was changed, else ``None``. ``warning`` is a human-readable
    reason no reservation was created/updated (ambiguous scope, conflict) —
    the row itself is *not* an error, so callers surface it as a warning
    rather than failing the IPAM write. ``notice`` says what was changed on the
    reservation (or, through it, on the address) beyond what the caller asked
    for (#6120). ``conflict`` marks a refusal because another reservation
    already holds the address or the device (#6482).
    """

    static: DHCPStaticAssignment | None = None
    scope: DHCPScope | None = None
    action: str | None = None
    warning: str | None = None
    notice: str | None = None
    conflict: bool = False


async def candidate_scopes_for_ipam_row(db: AsyncSession, row: IPAddress) -> list[DHCPScope]:
    """The DHCP scopes that could serve a reservation for ``row``.

    Scopes on the row's subnet whose address family matches the row's
    address. Zero or one is unambiguous; more than one means the subnet is
    served by several groups and there is no way to know which one the
    operator meant — callers must not guess.
    """
    try:
        family = "ipv6" if ipaddress.ip_address(str(row.address)).version == 6 else "ipv4"
    except ValueError:
        return []
    res = await db.execute(
        select(DHCPScope).where(
            DHCPScope.subnet_id == row.subnet_id,
            DHCPScope.address_family == family,
        )
    )
    return list(res.scalars().all())


async def _linked_static_for_row(
    db: AsyncSession, row: IPAddress, *, include_deleted: bool = False
) -> DHCPStaticAssignment | None:
    """The reservation linked to ``row``, by either back-link direction.

    Live only, unless ``include_deleted``: a scope's delete keeps an address
    something hangs off (#4870), so the address can outlive its reservation's
    stay in the Trash and be edited while the reservation sits there (#5651).
    """
    conds = [DHCPStaticAssignment.ip_address_id == row.id]
    linked_id = _parse_uuid(row.static_assignment_id)
    if linked_id is not None:
        conds.append(DHCPStaticAssignment.id == linked_id)
    stmt = select(DHCPStaticAssignment).where(or_(*conds))
    if include_deleted:
        stmt = stmt.execution_options(include_deleted=True)
    res = await db.execute(stmt)
    # A live reservation wins over a trashed one.
    found = res.scalars().all()
    return next((st for st in found if st.deleted_at is None), found[0] if found else None)


def _identity_label(st: DHCPStaticAssignment) -> str:
    """The identifier an audit row / message names a reservation by: its MAC,
    or the DUID of a DUID-only DHCPv6 reservation (#3900)."""
    return str(st.mac_address) if st.mac_address else (st.duid or "")


def _row_identity(row: IPAddress) -> tuple[str | None, str | None]:
    """A ``static_dhcp`` row's canonical ``(mac, duid)``. Raises ``ValueError``
    naming the malformed one (a stored value that predates validation)."""
    mac = canonicalize_mac(str(row.mac_address)) if row.mac_address else None
    duid = canonical_duid(row.duid) if row.duid else None
    return mac, duid


def _identity_match(mac: str | None, duid: str | None) -> list[Any]:
    """Conditions matching a reservation by the same MAC or the same DUID."""
    conds: list[Any] = []
    if mac:
        conds.append(DHCPStaticAssignment.mac_address == mac)
    if duid:
        conds.append(DHCPStaticAssignment.duid == duid)
    return conds


def _same_identity(st: DHCPStaticAssignment, mac: str | None, duid: str | None) -> bool:
    """True when ``st`` carries exactly this MAC and DUID."""
    return (str(st.mac_address) if st.mac_address else None) == mac and (st.duid or None) == duid


def _identity_name(mac: str | None, duid: str | None) -> str:
    return f"MAC {mac}" if mac else f"DUID {duid}"


def _audit_static_change(
    db: AsyncSession,
    user: User | None,
    action: str,
    *,
    static_id: uuid.UUID,
    mac: str,
    ip: str,
    changed_fields: list[str] | None = None,
    old_value: dict[str, Any] | None = None,
    new_value: dict[str, Any] | None = None,
) -> None:
    """Write the same audit row the statics endpoints write (#1629 review).

    ``sync_static_for_ipam_row`` creates / updates / deletes reservations
    on behalf of an IPAM save or an import; without a row of their own
    those reservation changes left no trail as a reservation
    (non-negotiable #4). Mirrors ``api/v1/dhcp/statics.py``: resource
    type ``dhcp_static_assignment``, display ``<mac>-><ip>``, attributed
    to the acting user (``system`` when there is none).
    """
    from app.api.v1.dhcp._audit import write_audit  # noqa: PLC0415

    write_audit(
        db,
        user=user,
        action=action,
        resource_type="dhcp_static_assignment",
        resource_id=str(static_id),
        resource_display=f"{mac}->{ip}",
        changed_fields=changed_fields,
        old_value=old_value,
        new_value=new_value,
    )


def _static_audit_value(
    st: DHCPStaticAssignment, scope_id: uuid.UUID, row: IPAddress
) -> dict[str, Any]:
    """The reservation snapshot an audit row carries, statics-shaped."""
    return {
        "scope_id": str(scope_id),
        "ip_address": str(st.ip_address),
        "mac_address": str(st.mac_address) if st.mac_address else None,
        "duid": st.duid,
        "hostname": st.hostname or "",
        "description": st.description or "",
        "ip_address_id": str(row.id),
    }


def removed_static_value(st: DHCPStaticAssignment) -> dict[str, Any]:
    """The ``old_value`` of a removed reservation's audit row."""
    return {
        "scope_id": str(st.scope_id),
        "ip_address": str(st.ip_address),
        "mac_address": str(st.mac_address) if st.mac_address else None,
        "duid": st.duid,
        "hostname": st.hostname or "",
    }


def audit_static_removed(db: AsyncSession, user: User | None, st: DHCPStaticAssignment) -> None:
    """Audit a reservation removed as a side effect of an IPAM delete
    (GHSA-hxpx-gjqf-6p4f): the same ``dhcp_static_assignment`` row the
    statics endpoints write, so the removal leaves a trail as a reservation."""
    _audit_static_change(
        db,
        user,
        "delete",
        static_id=st.id,
        mac=_identity_label(st),
        ip=str(st.ip_address),
        old_value=removed_static_value(st),
    )


def _dhcp_permission_warning(
    acting_user: User | None, action: str, row: IPAddress, *, verb: str
) -> str | None:
    """The warning when the acting user may not touch reservations (#1629).

    The statics endpoints gate on ``dhcp_static`` (router-level
    ``require_resource_permission("dhcp_static")``: ``write`` for
    create/update, ``delete`` for remove). The IPAM-side sync performs
    the same reservation writes, so it applies the same gate
    (GHSA-44ph-jfwp-2888): without the grant, warn and change nothing —
    an IPAM write alone must not create, re-point or delete a Kea
    reservation. ``acting_user is None`` means a system/internal caller
    with no user to gate (the in-repo callers all pass the acting
    user). Callers must pass the *request's* user object (``user=``),
    not only an id: a fresh load loses the API-token narrowing
    (``_api_token_resource_grants``) the permission check intersects.
    """
    if acting_user is None:
        return None
    from app.core.permissions import user_has_permission  # noqa: PLC0415

    if user_has_permission(acting_user, action, "dhcp_static"):
        return None
    return (
        f"No '{action}' permission on DHCP reservations (dhcp_static) — "
        f"the reservation for {row.address} was not {verb}. "
        "Ask a DHCP administrator to make the change, or have the grant added."
    )


async def new_reservation_refusal(
    db: AsyncSession, row: IPAddress, *, user: User | None = None
) -> str | None:
    """Why :func:`sync_static_for_ipam_row` would make no reservation for a NEW
    ``static_dhcp`` row, else ``None`` (#3250).

    The sync's create path, run read-only before the row is written, so a
    caller that must not end with an address and no reservation (the request
    portal's submit and approval) can refuse up front instead of keeping a
    warning nobody reads. ``user`` is the acting user; ``None`` skips the
    ``dhcp_static`` permission gate (the requester at submit is by definition
    not the one who provisions). The words name no other address or scope:
    the requester may not be able to read them.
    """
    if row.status != "static_dhcp" or not (row.mac_address or row.duid):
        return None
    try:
        mac, duid = _row_identity(row)
    except ValueError:
        return f"Invalid MAC address {row.mac_address!r} or DUID {row.duid!r}"
    if _dhcp_permission_warning(user, "write", row, verb="created") is not None:
        return (
            "The approver has no 'write' permission on DHCP reservations (dhcp_static), "
            f"so no reservation can be made for {row.address}."
        )
    scopes = await candidate_scopes_for_ipam_row(db, row)
    if not scopes:
        return (
            f"No DHCP scope serves {row.address}, so no DHCP reservation can be made for "
            "a static_dhcp address. Create a scope for the subnet, or request the address "
            "with another status."
        )
    if len(scopes) > 1:
        return (
            f"{len(scopes)} DHCP scopes serve this subnet, so the reservation for a "
            f"static_dhcp address at {row.address} cannot be placed. Ask an operator to "
            "make this allocation by hand."
        )
    scope = scopes[0]
    try:
        mac, duid = resolve_static_identity(scope, mac, duid)
    except HTTPException as exc:
        return str(exc.detail)
    existing = (
        (
            await db.execute(
                select(DHCPStaticAssignment).where(
                    DHCPStaticAssignment.scope_id == scope.id,
                    or_(
                        DHCPStaticAssignment.ip_address == str(row.address),
                        *_identity_match(mac, duid),
                    ),
                )
            )
        )
        .scalars()
        .first()
    )
    if existing is not None:
        if str(existing.ip_address) == str(row.address) and _same_identity(existing, mac, duid):
            return None  # adopted by the sync, not a conflict
        return (
            f"A DHCP reservation for {row.address} or {_identity_name(mac, duid)} already "
            "exists on the scope that serves this subnet, so no reservation can be made."
        )
    if mac and await _static_mac_clash(db, scope, mac, exclude_id=None) is not None:
        return (
            f"MAC {mac} is already reserved in the DHCP server group that serves this "
            "subnet, so no reservation can be made."
        )
    return None


async def _trashed_sibling_holding(
    db: AsyncSession,
    scope: DHCPScope,
    linked: DHCPStaticAssignment,
    mac: str | None,
    duid: str | None,
) -> DHCPStaticAssignment | None:
    """Another reservation in the Trash, restored together with ``linked``, that
    holds this MAC or DUID (#6029).

    The uniqueness indexes and :func:`_static_mac_clash` count live rows only.
    """
    identity = _identity_match(mac, duid)
    if not identity:
        return None
    together: Any = DHCPStaticAssignment.scope_id == linked.scope_id
    if linked.deletion_batch_id is not None:
        together = or_(together, DHCPStaticAssignment.deletion_batch_id == linked.deletion_batch_id)
    res = await db.execute(
        select(DHCPStaticAssignment)
        .join(DHCPScope, DHCPStaticAssignment.scope_id == DHCPScope.id)
        .where(
            DHCPStaticAssignment.deleted_at.is_not(None),
            DHCPStaticAssignment.id != linked.id,
            together,
            DHCPScope.group_id == scope.group_id,
            DHCPScope.address_family == scope.address_family,
            or_(*identity),
        )
        .execution_options(include_deleted=True)
    )
    return res.scalars().first()


async def _sync_trashed_static(
    db: AsyncSession,
    row: IPAddress,
    linked: DHCPStaticAssignment,
    is_reservation: bool,
    acting_user: User | None,
    was: AddressState | None,
) -> IPAMStaticSync:
    """Carry an IPAM edit to the reservation of ``row`` that sits in the Trash (#5651).

    A scope's delete keeps an address something hangs off, so the row stays live
    and linked to a reservation that went to the Trash with the scope. The scope's
    Restore copies the reservation back over the row, so an edit has to reach it
    here; one that cannot (permission, clash) stays on the address and the Restore
    says so (``_keep_edited_row``, #5925). Nothing is rendered or pushed for a
    trashed reservation: only its stored values (or its existence) change.
    """
    scope = (
        await db.execute(
            select(DHCPScope)
            .where(DHCPScope.id == linked.scope_id)
            .execution_options(include_deleted=True)
        )
    ).scalar_one_or_none()
    if not is_reservation:
        perm_warning = _dhcp_permission_warning(acting_user, "delete", row, verb="removed")
        if perm_warning is not None:
            return IPAMStaticSync(static=linked, scope=scope, warning=perm_warning)
        row.static_assignment_id = None
        notice = reservation_removed(acting_user, linked, address_state(row), in_trash=True)
        audit_static_removed(db, acting_user, linked)
        await db.delete(linked)
        await db.flush()
        return IPAMStaticSync(static=None, scope=scope, action="delete", notice=notice)
    try:
        mac, duid = _row_identity(row)
    except ValueError:
        return IPAMStaticSync(
            warning=f"Invalid MAC address {row.mac_address!r} or DUID {row.duid!r}"
        )
    if scope is not None:
        try:
            mac, duid = resolve_static_identity(scope, mac, duid)
        except HTTPException as exc:
            return IPAMStaticSync(static=linked, scope=scope, warning=str(exc.detail))
        # The scope's Restore refuses a MAC a live reservation of the group now
        # holds (#617); say so here, as the live path does, rather than there.
        clash = await _static_mac_clash(db, scope, mac, exclude_id=linked.id) if mac else None
        # And the reservations in the Trash that come back with this one: a
        # value doubled among them breaks their Restore (#6029).
        sibling = await _trashed_sibling_holding(db, scope, linked, mac, duid)
        if clash is None and sibling is not None:
            shared = mac if mac and str(sibling.mac_address) == mac else None
            return IPAMStaticSync(
                static=linked,
                scope=scope,
                warning=(
                    f"{_identity_name(shared, duid)} is already reserved for "
                    f"{sibling.ip_address} in "
                    f"{'this' if sibling.scope_id == linked.scope_id else 'another'} "
                    "deleted scope"
                ),
            )
        if clash is not None:
            return IPAMStaticSync(
                static=linked,
                scope=scope,
                warning=await _mac_clash_warning(db, mac, clash, acting_user),
            )
    hostname = (row.hostname or "").strip()
    description = row.description or linked.description or ""
    old = (linked.mac_address, linked.duid, linked.hostname or "", linked.description or "")
    if old == (mac, duid, hostname, description):
        return IPAMStaticSync(static=linked, scope=scope)
    perm_warning = _dhcp_permission_warning(acting_user, "write", row, verb="updated")
    if perm_warning is not None:
        return IPAMStaticSync(static=linked, scope=scope, warning=perm_warning)
    prev_mac = str(linked.mac_address) if linked.mac_address else None
    prev_hostname = linked.hostname or ""
    prev_duid, prev_description = linked.duid, linked.description or ""
    notice = reservation_changed(
        acting_user,
        str(linked.ip_address),
        [
            ("MAC", prev_mac, mac),
            ("DUID", prev_duid, duid),
            ("host name", prev_hostname, hostname),
            ("description", prev_description, description),
        ],
        asked=requested_fields(was, row),
        in_trash=True,
    )
    linked.mac_address = mac
    linked.duid = duid
    linked.hostname = hostname
    linked.description = description
    await db.flush()
    _audit_static_change(
        db,
        acting_user,
        "update",
        static_id=linked.id,
        mac=_identity_label(linked),
        ip=str(linked.ip_address),
        changed_fields=["mac_address", "duid", "hostname", "description"],
        old_value={
            "mac_address": prev_mac,
            "duid": prev_duid,
            "hostname": prev_hostname,
            "description": prev_description,
            "in_trash": True,
        },
        new_value={
            "mac_address": mac,
            "duid": duid,
            "hostname": hostname,
            "description": description,
            "in_trash": True,
        },
    )
    return IPAMStaticSync(static=linked, scope=scope, action="update", notice=notice)


def _still_the_reservations(st: DHCPStaticAssignment, row: IPAddress, was: AddressState) -> bool:
    """Is ``row`` an integration's row that its sync rewrote under reservation
    ``st``, saved by a caller who did not end the reservation (#6934)?

    The caller ends it by setting another status, or by clearing the MAC / DUID.
    A row out of step for any other reason is settled by the save, as before
    (#6120).
    """
    if was.is_reservation or norm_ip(str(st.ip_address)) != norm_ip(str(row.address)):
        return False
    if row.status not in (was.status, "static_dhcp"):
        return False
    if (was.mac or was.duid) and not (row.mac_address or row.duid):
        return False
    return was.status in MIRROR_STATUSES or owning_integration(row) is not None


async def _carry_refusal(
    db: AsyncSession,
    scope: DHCPScope,
    st: DHCPStaticAssignment,
    row: IPAddress,
    asked: frozenset[str],
    user: User | None,
) -> str | None:
    """Why reservation ``st`` cannot take what this edit put on ``row``, or
    ``None``. The checks of the usual update, in its order."""
    refusal = _dhcp_permission_warning(user, "write", row, verb="updated")
    if refusal is not None:
        return refusal
    mac = row.mac_address if "MAC" in asked else st.mac_address
    duid = row.duid if "DUID" in asked else st.duid
    try:
        canonical, _ = resolve_static_identity(
            scope, str(mac) if mac else None, str(duid) if duid else None
        )
    except HTTPException as exc:
        return str(exc.detail)
    if "MAC" in asked and canonical:
        clash = await _static_mac_clash(db, scope, canonical, exclude_id=st.id)
        if clash is not None:
            return await _mac_clash_warning(db, canonical, clash, user)
    return None


async def _take_row_back(
    db: AsyncSession,
    row: IPAddress,
    st: DHCPStaticAssignment,
    was: AddressState,
    user: User | None,
    *,
    dns_settled: bool,
) -> tuple[IPAMStaticSync | None, str | None]:
    """Give a rewritten mirrored row back to its reservation (#6934): one made
    before the takeover locked its row (#6870).

    Answers ``(result, note)``. With no value of the caller's to carry to the
    reservation the work is done and ``result`` says so; likewise when the
    reservation cannot take them (permission, clash), and then the row stays as
    the caller saved it. Otherwise ``result`` is ``None``: the row holds the
    caller's values beside the reservation's, for the usual update to copy over,
    and ``note`` goes into its answer.
    """
    asked = requested_fields(was, row)
    differs = {
        "host name": (row.hostname or "").strip() != (st.hostname or ""),
        "MAC": norm_mac(str(row.mac_address or "")) != norm_mac(str(st.mac_address or "")),
        "DUID": (row.duid or "") != (st.duid or ""),
        "description": bool(row.description) and row.description != (st.description or ""),
    }
    carried = any(differs.get(label) for label in asked)
    scope = await db.get(DHCPScope, st.scope_id)
    if carried and scope is not None:
        # Before anything moves: a row taken back for an update that is then
        # refused would read static_dhcp with values no reservation holds.
        refusal = await _carry_refusal(db, scope, st, row, asked, user)
        if refusal is not None:
            return IPAMStaticSync(static=st, scope=scope, warning=refusal), None
    # What the sync left, also when the edit set static_dhcp.
    row.status = was.status
    # What releasing the reservation hands back to the integration: the
    # source's values, not the ones this edit put on the row.
    if _taken_over(st) is None and owning_integration(row) is not None:
        record = {
            **_record_late(row, st),
            "hostname": was.hostname,
            # Some mirrors write no MAC, and none a DUID: one that is still the
            # reservation's is not the source's.
            "mac_address": (
                None
                if norm_mac(str(was.mac or "")) == norm_mac(str(st.mac_address or ""))
                else was.mac
            ),
            "duid": None if (was.duid or "") == (st.duid or "") else was.duid,
            _SYNC_DESCRIPTION_KEY: was.description,
        }
        # A name the reservation, or this edit, published is not the source's.
        fqdn = str(record.get("fqdn") or "").split(".")[0].lower()
        if fqdn != was.hostname.split(".")[0].lower():
            record["fqdn"] = None
        keep_takeover_record(st, record)
    note = None
    if "status" not in asked:
        note = f"{row.address} has a DHCP reservation, so it is stored as static_dhcp again."
    if not carried:
        if scope is None:
            warning = "Linked DHCP reservation's scope no longer exists"
            return IPAMStaticSync(warning=warning), None
        notes: list[str] = []
        # Writes the row, its DNS and audit row, and locks it against the sync.
        await upsert_ipam_for_static(
            db,
            scope,
            st,
            action="update",
            user=user,
            warnings=notes,
            asked=asked,
            dns_settled=dns_settled,
        )
        # The notes name what changed; else say that the row went back.
        notice = " ".join(notes) or note
        return IPAMStaticSync(static=st, scope=scope, notice=notice), None
    # The caller's own values stay.
    if "host name" not in asked:
        row.hostname = st.hostname or ""
    if "MAC" not in asked:
        row.mac_address = str(st.mac_address) if st.mac_address else None
    if "DUID" not in asked:
        row.duid = st.duid
    row.status = "static_dhcp"
    return None, note


async def sync_static_for_ipam_row(
    db: AsyncSession,
    row: IPAddress,
    *,
    created_by_user_id: uuid.UUID | None = None,
    user: User | None = None,
    was: AddressState | None = None,
    publish: bool = False,
) -> IPAMStaticSync:
    """Keep the DHCP reservation for an IPAM row in step with the row (#1628).

    A row that *is* a reservation — ``status="static_dhcp"`` with a MAC —
    gets exactly one ``DHCPStaticAssignment``: created on the subnet's sole
    matching-family scope, updated in place (MAC / hostname / description)
    when one is already linked, and adopted when an identical unlinked one
    already sits on that scope. A row that stops being a reservation has its
    linked reservation pushed out and deleted, except a mirrored row the sync
    had rewritten, which goes back to the reservation unless the caller's edit
    ended it (#6934). More than one candidate
    scope, or a conflicting reservation (same MAC elsewhere in the group,
    same IP pinned to another MAC), creates nothing and returns a warning.

    Every reservation write is gated on the acting user's ``dhcp_static``
    permission (``write`` to create/update, ``delete`` to remove), the
    same gate the statics endpoints enforce; without it the sync warns
    and changes nothing (#1629, GHSA-44ph-jfwp-2888). A reservation's
    description is only overwritten by a description the IPAM row
    actually carries — a tags-only save of a DHCP-side reservation's
    mirror row must not clear it (#1629 walk).

    ``was`` is the row as it stood before the caller's edit (``None`` for a new
    address). It tells a change the caller asked for from one this sync makes
    on its own, which the result's ``notice`` names (#6120). A removed
    reservation is named there either way (#7396).

    ``publish``: the caller has not published ``row`` itself, so its DNS records
    come from here (Re-provision). Otherwise an address that is out of DNS stays
    out of it (#6421).

    Driver push + agent wake mirror ``api/v1/dhcp/statics.py``; a Windows /
    cloud push failure propagates so the caller's transaction rolls back,
    exactly as it does on the statics endpoints.
    """
    from app.core.agent_wake import collect_wake, dhcp_group_channel  # noqa: PLC0415
    from app.services.dhcp.windows_writethrough import push_static_change  # noqa: PLC0415

    # The acting user for the audit rows: an explicit ``user`` wins;
    # callers that only pass ``created_by_user_id`` (the IPAM router and
    # the importer) still get their reservation changes attributed by
    # loading that user.
    acting_user = user
    if acting_user is None and created_by_user_id is not None:
        acting_user = await load_user_with_grants(db, created_by_user_id)
    elif acting_user is not None and created_by_user_id is None:
        created_by_user_id = acting_user.id

    linked = await _linked_static_for_row(db, row, include_deleted=True)
    is_reservation = row.status == "static_dhcp" and bool(row.mac_address or row.duid)
    taken_back = False
    back_note: str | None = None

    if linked is not None and was is not None and _still_the_reservations(linked, row, was):
        if linked.deleted_at is None:
            done, back_note = await _take_row_back(
                db, row, linked, was, acting_user, dns_settled=not publish
            )
            if done is not None:
                return done
            taken_back = True
            is_reservation = True
        elif row.status == was.status:
            # Nothing to go back to while it is in the Trash: both stay as they
            # are. A status set to static_dhcp goes to the trashed one below.
            return IPAMStaticSync(static=linked)

    if linked is not None and linked.deleted_at is not None:
        return await _sync_trashed_static(db, row, linked, is_reservation, acting_user, was)

    if not is_reservation:
        if linked is None:
            return IPAMStaticSync()
        scope = await db.get(DHCPScope, linked.scope_id)
        perm_warning = _dhcp_permission_warning(acting_user, "delete", row, verb="removed")
        if perm_warning is not None:
            return IPAMStaticSync(static=linked, scope=scope, warning=perm_warning)
        await push_static_change(db, linked, action="delete")
        if scope is not None:
            collect_wake(dhcp_group_channel(scope.group_id))
        # The row is the caller's to keep (it merely changed status) — do NOT
        # detach_ipam_for_static here, which would free the row itself.
        row.static_assignment_id = None
        notice = reservation_removed(acting_user, linked, address_state(row))
        audit_static_removed(db, acting_user, linked)
        await db.delete(linked)
        await db.flush()
        return IPAMStaticSync(static=None, scope=scope, action="delete", notice=notice)

    try:
        mac, duid = _row_identity(row)
    except ValueError:
        return IPAMStaticSync(
            warning=f"Invalid MAC address {row.mac_address!r} or DUID {row.duid!r}"
        )

    if linked is not None:
        scope = await db.get(DHCPScope, linked.scope_id)
        if scope is None:
            return IPAMStaticSync(warning="Linked DHCP reservation's scope no longer exists")
        try:
            mac, duid = resolve_static_identity(scope, mac, duid)
        except HTTPException as exc:
            return IPAMStaticSync(static=linked, scope=scope, warning=str(exc.detail))
        # A MAC the group already reserves under another row would collide
        # in the rendered bundle; leave the reservation untouched and warn.
        clash = await _static_mac_clash(db, scope, mac, exclude_id=linked.id) if mac else None
        if clash is not None:
            return IPAMStaticSync(
                static=linked,
                scope=scope,
                warning=await _mac_clash_warning(db, mac, clash, acting_user),
            )
        prev_mac = str(linked.mac_address) if linked.mac_address else None
        prev_duid, prev_ip = linked.duid, str(linked.ip_address)
        prev_hostname, prev_description = linked.hostname or "", linked.description or ""
        # #1629 walk — copy only a description the row actually carries.
        # A reservation made on the DHCP side carries a description its
        # IPAM mirror row never had; a tags-only IPAM save copied the
        # row's empty description over it and cleared it in Kea.
        effective_description = row.description or prev_description
        # #6934 — nor a description the sync wrote on a row that was taken over
        # or taken back, on this save or a later one.
        record = _taken_over(linked) or {}
        synced = {record.get(_SYNC_DESCRIPTION_KEY), record.get(_MIRROR_DESCRIPTION_KEY)}
        if (taken_back or (row.description and row.description in synced)) and (
            "description" not in requested_fields(was, row)
        ):
            effective_description = prev_description
        changed = (
            prev_mac != mac
            or prev_duid != duid
            or prev_ip != str(row.address)
            or prev_hostname != (row.hostname or "").strip()
            or prev_description != effective_description
        )
        if not changed and row.static_assignment_id == str(linked.id):
            _hold_reserved_mirror(linked, row)
            return IPAMStaticSync(static=linked, scope=scope)
        perm_warning = _dhcp_permission_warning(acting_user, "write", row, verb="updated")
        if perm_warning is not None:
            return IPAMStaticSync(static=linked, scope=scope, warning=perm_warning)
        changed_fields: list[str] = []
        if prev_ip != str(row.address):
            changed_fields.append("ip_address")
        if prev_mac != mac:
            changed_fields.append("mac_address")
        if prev_duid != duid:
            changed_fields.append("duid")
        if prev_hostname != (row.hostname or "").strip():
            changed_fields.append("hostname")
        if prev_description != effective_description:
            changed_fields.append("description")
        if not changed_fields:
            # Only the back-link was missing; upsert below restores it.
            changed_fields = ["ip_address_id"]
        old_value = {
            "scope_id": str(scope.id),
            "ip_address": prev_ip,
            "mac_address": prev_mac,
            "duid": prev_duid,
            "hostname": prev_hostname,
            "description": prev_description,
            "ip_address_id": str(row.id),
        }
        notice = reservation_changed(
            acting_user,
            str(row.address),
            [
                ("IP address", prev_ip, str(row.address)),
                ("MAC", prev_mac, mac),
                ("DUID", prev_duid, duid),
                ("host name", prev_hostname, (row.hostname or "").strip()),
                ("description", prev_description, effective_description),
            ],
            asked=requested_fields(was, row),
        )
        if not changed and (was is None or was.is_reservation):
            notice = reservation_linked(str(row.address))
        linked.ip_address = str(row.address)
        linked.mac_address = mac
        linked.duid = duid
        linked.hostname = (row.hostname or "").strip()
        linked.description = effective_description
        await db.flush()
        removed: list[str] = []
        if changed:
            removed = await push_static_change(
                db,
                linked,
                action="update",
                prev_mac=prev_mac,
                prev_ip=prev_ip,
                hostname_changed="hostname" in changed_fields,
            )
            collect_wake(dhcp_group_channel(scope.group_id))
        await upsert_ipam_for_static(
            db, scope, linked, action="update", user=acting_user, dns_settled=not publish
        )
        moved = await settle_moved_reservation(db, scope, linked, removed, user=acting_user)
        notice = " ".join(filter(None, [back_note, notice, *moved])) or None
        _audit_static_change(
            db,
            acting_user,
            "update",
            static_id=linked.id,
            mac=_identity_label(linked),
            ip=str(linked.ip_address),
            changed_fields=changed_fields,
            old_value=old_value,
            new_value=_static_audit_value(linked, scope.id, row),
        )
        return IPAMStaticSync(static=linked, scope=scope, action="update", notice=notice)

    # Create / adopt path — gate before any scope or conflict work so a
    # caller without the grant learns nothing and changes nothing.
    perm_warning = _dhcp_permission_warning(acting_user, "write", row, verb="created or updated")
    if perm_warning is not None:
        return IPAMStaticSync(warning=perm_warning)

    scopes = await candidate_scopes_for_ipam_row(db, row)
    if not scopes:
        return IPAMStaticSync(
            warning=(
                f"No DHCP scope serves {row.address} — no reservation was created. "
                "Create a scope for this subnet to pin the reservation."
            )
        )
    if len(scopes) > 1:
        return IPAMStaticSync(
            warning=(
                f"{len(scopes)} DHCP scopes serve this subnet — not guessing which one "
                f"should hold the reservation for {row.address}; no reservation was created."
            )
        )
    scope = scopes[0]
    try:
        mac, duid = resolve_static_identity(scope, mac, duid)
    except HTTPException as exc:
        return IPAMStaticSync(scope=scope, warning=str(exc.detail))
    # #6489: the status can be set on a subnet's Network or Broadcast row, which
    # no reservation may hold.
    subnet = await db.get(Subnet, row.subnet_id)
    if subnet is not None:
        boundary = boundary_address_refusal(subnet, str(row.address))
        if boundary is not None:
            return IPAMStaticSync(scope=scope, warning=f"{boundary}; no reservation was created.")

    # An identical reservation already on the scope (created from the DHCP
    # side but never back-linked, e.g. a pre-#1628 row) is adopted, not
    # duplicated — the (scope, ip) / (scope, mac) unique indexes would
    # reject a second one anyway.
    existing = (
        (
            await db.execute(
                select(DHCPStaticAssignment).where(
                    DHCPStaticAssignment.scope_id == scope.id,
                    or_(
                        DHCPStaticAssignment.ip_address == str(row.address),
                        *_identity_match(mac, duid),
                    ),
                )
            )
        )
        .scalars()
        .first()
    )
    if existing is not None:
        if str(existing.ip_address) == str(row.address) and _same_identity(existing, mac, duid):
            # The reservation's values win here, over an address the caller
            # may just have typed.
            notes: list[str] = []
            await upsert_ipam_for_static(
                db,
                scope,
                existing,
                action="update",
                user=acting_user,
                warnings=notes,
                dns_settled=not publish,
            )
            if was is not None and was.is_reservation:
                notes.insert(0, reservation_linked(str(row.address)))
            _audit_static_change(
                db,
                acting_user,
                "update",
                static_id=existing.id,
                mac=_identity_label(existing),
                ip=str(existing.ip_address),
                changed_fields=["ip_address_id"],
                new_value=_static_audit_value(existing, scope.id, row),
            )
            return IPAMStaticSync(
                static=existing,
                scope=scope,
                action="update",
                notice=" ".join(notes) or None,
            )
        return IPAMStaticSync(
            scope=scope,
            conflict=True,
            warning=(
                f"A conflicting DHCP reservation already exists on this scope for "
                f"{row.address} / {mac or duid}; no reservation was created."
            ),
        )
    clash = await _static_mac_clash(db, scope, mac, exclude_id=None) if mac else None
    if clash is not None:
        return IPAMStaticSync(
            scope=scope,
            conflict=True,
            warning=await _mac_clash_warning(db, mac, clash, acting_user),
        )

    st = DHCPStaticAssignment(
        scope_id=scope.id,
        ip_address=str(row.address),
        mac_address=mac,
        duid=duid,
        hostname=(row.hostname or "").strip(),
        description=row.description or "",
        ip_address_id=row.id,
        created_by_user_id=created_by_user_id,
    )
    db.add(st)
    await db.flush()
    removed = await push_static_change(db, st, action="create")
    collect_wake(dhcp_group_channel(scope.group_id))
    await upsert_ipam_for_static(
        db, scope, st, action="create", user=acting_user, dns_settled=not publish
    )
    moved = await settle_moved_reservation(db, scope, st, removed, user=acting_user)
    _audit_static_change(
        db,
        acting_user,
        "create",
        static_id=st.id,
        mac=_identity_label(st),
        ip=str(st.ip_address),
        new_value=_static_audit_value(st, scope.id, row),
    )
    return IPAMStaticSync(static=st, scope=scope, action="create", notice=" ".join(moved) or None)


async def settle_moved_reservation(
    db: AsyncSession,
    scope: DHCPScope,
    st: DHCPStaticAssignment,
    removed: Sequence[str],
    *,
    user: User | None,
) -> list[str]:
    """Say which reservations a Windows write removed, and free their rows (#6481).

    ``removed`` is what ``push_static_change`` returned. An address in IPAM that
    still reads ``static_dhcp`` for this device, with no reservation behind it
    any more, becomes ``allocated``. Returns one warning per address.
    """
    mac = str(st.mac_address or "").lower()
    warnings: list[str] = []
    for address in removed:
        warning = (
            f"Windows DHCP held a reservation for this device at {address}; it was removed, "
            "because Windows keeps one reservation per device in a scope."
        )
        row = (
            await db.execute(
                select(IPAddress).where(
                    IPAddress.subnet_id == scope.subnet_id, IPAddress.address == address
                )
            )
        ).scalar_one_or_none()
        if (
            row is not None
            and row.status == "static_dhcp"
            and str(row.mac_address or "").lower() == mac
            and not await address_has_reservation(db, row)
        ):
            before = _mirror_audit_view(row)
            row.status = "allocated"
            row.static_assignment_id = None
            db.add(_audit_mirror(user, "update", row, old=before, new=_mirror_audit_view(row)))
            warning += " The address is now stored as allocated."
        warnings.append(warning)
    if warnings:
        await db.flush()
    return warnings


async def address_has_reservation(db: AsyncSession, row: IPAddress) -> bool:
    """Whether a live reservation of the row's subnet holds its address."""
    found = await db.execute(
        select(DHCPStaticAssignment.id)
        .join(DHCPScope, DHCPStaticAssignment.scope_id == DHCPScope.id)
        .where(
            DHCPScope.subnet_id == row.subnet_id,
            DHCPStaticAssignment.ip_address == str(row.address),
        )
        .limit(1)
    )
    return found.first() is not None


async def settle_refused_reservation(
    db: AsyncSession,
    row: IPAddress,
    sync: IPAMStaticSync,
    *,
    was: AddressState | None = None,
    reserved_until: datetime | None = None,
) -> IPAMStaticSync:
    """Do not leave a saved address ``static_dhcp`` when its reservation was refused (#6482).

    ``sync`` is what :func:`sync_static_for_ipam_row` answered for ``row``. After
    a conflict no reservation stands behind the row, so it goes back to the
    status it had before the save (``was``; ``None`` for a new address), else
    ``allocated``. What the caller typed stays. A row that already read
    ``static_dhcp`` changes unasked, so that is said as a ``notice`` (#6120).
    """
    if not sync.conflict or row.status != "static_dhcp" or await address_has_reservation(db, row):
        return sync
    kept = "allocated"
    if was is not None and was.status not in ("static_dhcp", "available", "orphan"):
        kept = was.status
    row.status = kept
    if kept == "reserved":
        row.reserved_until = reserved_until
    await db.flush()
    warning = f"{sync.warning} The address is stored as {kept}."
    if was is not None and was.status == "static_dhcp":
        return replace(sync, warning=None, notice=warning)
    return replace(sync, warning=warning)


async def _mac_clash_warning(
    db: AsyncSession, mac: str | None, clash: DHCPStaticAssignment, user: User | None
) -> str:
    """The duplicate-MAC warning of an IPAM save, naming the scope that holds it.

    By name (or its subnet's CIDR) only to a caller who may read that scope;
    anyone else gets its id, as before (#5925).
    """
    label = str(clash.scope_id)
    if user is None or user_has_permission(user, "read", "dhcp_scope", str(clash.scope_id)):
        found = (
            await db.execute(
                select(DHCPScope.name, Subnet.network)
                .join(Subnet, Subnet.id == DHCPScope.subnet_id)
                .where(DHCPScope.id == clash.scope_id)
            )
        ).first()
        if found is not None:
            label = found.name or str(found.network)
    return f"MAC {mac} is already reserved in this DHCP group (scope {label})"


async def _static_mac_clash(
    db: AsyncSession, scope: DHCPScope, mac: str, *, exclude_id: uuid.UUID | None
) -> DHCPStaticAssignment | None:
    """Another live reservation in ``scope``'s group already holding ``mac``.

    Mirrors the MAC half of ``statics._conflict_check`` (uniqueness is
    group-wide there because Kea renders one config per group).
    """
    res = await db.execute(
        select(DHCPStaticAssignment)
        .join(DHCPScope, DHCPStaticAssignment.scope_id == DHCPScope.id)
        .where(
            DHCPScope.group_id == scope.group_id,
            # Same address family only: a dual-stack host keeps one MAC on its
            # v4 and its v6 reservation (#3900).
            DHCPScope.address_family == scope.address_family,
            DHCPStaticAssignment.mac_address == mac,
        )
    )
    for other in res.scalars().all():
        if exclude_id is not None and other.id == exclude_id:
            continue
        return other
    return None
