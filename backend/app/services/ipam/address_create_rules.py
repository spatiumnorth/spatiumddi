"""The refusals the REST address create makes before it writes a row.

One home so the REST ``create_address`` handler and the request portal's
submit-time check (#2903, #2905) apply the same rules, statuses and wording
instead of two copies. Each function raises a 4xx ``HTTPException``.
"""

from __future__ import annotations

import ipaddress
import uuid
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import ColumnElement, Select, func, or_, select
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPStaticAssignment
from app.models.ipam import IPAddress, Subnet
from app.services.dhcp.normalize import norm_duid, norm_mac
from app.services.ipam.subnet_boundary import boundary_addresses


def assert_subnet_takes_addresses(subnet: Subnet) -> None:
    """Multicast subnets hold stream identities, not endpoint rows (422)."""
    if subnet.kind == "multicast":
        raise HTTPException(
            status_code=422,
            detail=(
                "This is a multicast subnet — addresses are stream identities. "
                "Create a multicast group under /multicast/groups instead of an "
                "IPAM address row."
            ),
        )


def assert_static_dhcp_has_mac(
    addr_status: str | None,
    mac_address: str | None,
    duid: str | None = None,
    address: str | None = None,
) -> None:
    """``static_dhcp`` needs an identifier to reserve against (422).

    A MAC on IPv4. On IPv6 a DUID serves instead (#3900): a DHCPv6 client is
    identified by its DUID, and a reservation keyed on it needs no MAC. A DUID
    on an IPv4 address is refused: nothing would ever match it.
    """
    is_v6 = address is not None and ":" in str(address)
    if duid and not is_v6:
        raise HTTPException(
            status_code=422,
            detail="duid only identifies a DHCPv6 client; it is only valid on an IPv6 address",
        )
    if addr_status == "static_dhcp" and not mac_address and not duid:
        raise HTTPException(
            status_code=422,
            detail=(
                "mac_address or duid is required when status is 'static_dhcp'"
                if is_v6
                else "mac_address is required when status is 'static_dhcp'"
            ),
        )


def holds_address() -> ColumnElement[bool]:
    """A row that holds its address. An ``available`` row is a free slot the
    counters already call free (#2980), unless a DHCP reservation still
    points at it. Shared by the picker and Specific IP so both agree."""
    return or_(IPAddress.status != "available", IPAddress.static_assignment_id.is_not(None))


def boundary_address_refusal(subnet: Subnet, address: str) -> str | None:
    """Why a host cannot sit on ``address``, or ``None`` when it can.

    ``total_ips`` leaves an IPv4 subnet's network and broadcast addresses out
    whether or not the subnet holds rows for them (#2411). A subnet made with
    ``skip_auto_addresses`` holds none, so without this a host there counts
    toward Allocated but not toward the total (8 of 6, #3321). IPv6 is exempt:
    its network address is usable and counts in the total. So are /31 and /32
    (RFC 3021: every address is a host) and multicast subnets, which have no
    boundary addresses. Only a hand-made host is refused: observed data (a DHCP
    lease mirror, discovery, an integration) records what is on the wire.
    """
    try:
        net = ipaddress.ip_network(str(subnet.network), strict=False)
        canonical = str(ipaddress.ip_address(address))
    except ValueError:
        return None  # the caller's own address / subnet checks answer this
    if isinstance(net, ipaddress.IPv4Network) and canonical in boundary_addresses(net, subnet.kind):
        return (
            f"Address {canonical} is the network or broadcast address of "
            f"{subnet.network} and cannot hold a host"
        )
    return None


def assert_not_boundary_address(subnet: Subnet, address: str) -> None:
    """``boundary_address_refusal`` as a 409."""
    reason = boundary_address_refusal(subnet, address)
    if reason is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=reason)


def reserved_addresses(subnet_id: uuid.UUID) -> Select[Any]:
    """The addresses that live DHCP reservations hold on the subnet's scopes.

    A reservation holds its address whether or not IPAM has a row for it
    (#6078: the DHCP import used to store reservations with none). A scope or
    reservation in the Trash holds nothing (the global soft-delete filter).
    """
    return (
        select(DHCPStaticAssignment.ip_address)
        .join(DHCPScope, DHCPScope.id == DHCPStaticAssignment.scope_id)
        .where(DHCPScope.subnet_id == subnet_id)
    )


async def reservation_hold_refusal(
    db: AsyncSession,
    subnet_id: uuid.UUID,
    address: str,
    mac_address: str | None = None,
    duid: str | None = None,
) -> str | None:
    """Why a live DHCP reservation keeps a new row off ``address``, or ``None``.

    A row carrying the reservation's own MAC (or DUID) is that reservation's
    row, so it may be made by hand. The words name no MAC or host name: a
    portal requester may not be able to read the reservation.
    """
    res = await db.execute(
        select(DHCPStaticAssignment.mac_address, DHCPStaticAssignment.duid)
        .join(DHCPScope, DHCPScope.id == DHCPStaticAssignment.scope_id)
        .where(DHCPScope.subnet_id == subnet_id, DHCPStaticAssignment.ip_address == address)
    )
    held = res.all()
    if not held:
        return None
    for res_mac, res_duid in held:
        if mac_address and res_mac and norm_mac(str(res_mac)) == norm_mac(mac_address):
            return None
        if duid and res_duid and norm_duid(res_duid) == norm_duid(duid):
            return None
    return (
        f"Address {address} is held by a DHCP reservation in this subnet. To record it in "
        "IPAM, create it with the reservation's MAC address (or DUID), or edit the reservation."
    )


async def assert_address_unallocated(
    db: AsyncSession,
    subnet_id: uuid.UUID,
    address: str,
    *,
    mac_address: str | None = None,
    duid: str | None = None,
) -> None:
    """The address must not already be held in the subnet (409).

    A row with status ``available`` is a free slot the counters already call
    free (#2980), so it does not hold the address; the create reclaims it with
    ``reclaim_available_row``. A live DHCP reservation holds the address with
    or without a row, except for a create that carries its MAC or DUID
    (``reservation_hold_refusal``).
    """
    existing = await db.scalar(
        select(func.count())
        .select_from(IPAddress)
        .where(IPAddress.subnet_id == subnet_id)
        .where(IPAddress.address == address)
        .where(holds_address())
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Address {address} is already allocated in this subnet",
        )
    held = await reservation_hold_refusal(db, subnet_id, address, mac_address, duid)
    if held is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=held)


# Columns a reclaimed row keeps: its identity. Everything else is reset to the
# value a brand-new row starts with, then the create writes its own fields.
# ``modified_at`` moves by its own ``onupdate``.
_RECLAIM_KEEPS = frozenset({"id", "subnet_id", "address", "created_at", "modified_at"})


def _fresh_value(column: Any) -> Any:
    """The value a new row gets for ``column`` before the create sets it."""
    default = column.default
    if default is None:
        return None
    if default.is_callable:
        # SQLAlchemy wraps a zero-argument callable (``dict``, ``list``) to
        # take the execution context, which it ignores.
        return default.arg(None)
    if default.is_scalar:
        return default.arg
    return None


async def reclaim_available_row(
    db: AsyncSession, subnet: Subnet, address: str, user: Any, *, defer_audits: bool = False
) -> IPAddress | None:
    """Take over the ``available`` row at ``address`` for a create (#2980).

    An ``available`` row is a free slot: the counters call it free, so the
    picker and Specific IP hand its address out. The row is NOT deleted and
    replaced. It can still carry what an earlier tenant left on it: the
    reservation sweep flips an expired ``reserved`` row to ``available`` with
    its hostname and its published A / PTR / alias records intact, and the rows
    hanging off ``ip_address.id`` include CASCADE children (OT / BACnet / E911 /
    multicast registrations, MAC history) that a delete would destroy and
    ``SET NULL`` ones (DNS records) that a delete would leave served with no
    row behind them. So the row keeps its id, its DNS records are retracted
    the way a permanent delete retracts them, every other column is reset to a
    new row's value, and the reclaim is audited with what it replaced. The
    caller then writes the new allocation's fields onto the returned row.

    ``defer_audits`` holds the audit row to the commit, for a caller taking
    many rows that must not hold the audit-chain lock meanwhile (#6334).

    A row still linked to a DHCP reservation is not a free slot whatever its
    status says (409). Returns ``None`` when the address has no
    ``available`` row. ``user`` may be ``None`` for a system caller (an
    integration mirror's gateway), which the audit row records as ``system``
    (display name and auth source), as the other system-actor rows do.
    """
    from app.api.v1.ipam.router import (  # noqa: PLC0415 — avoid a cycle
        _purge_withdrawn_aliases,
        _sync_dns_record,
    )
    from app.models.audit import AuditLog  # noqa: PLC0415
    from app.services.integration_ownership import defer_audit  # noqa: PLC0415

    row = (
        await db.execute(
            select(IPAddress)
            .where(IPAddress.subnet_id == subnet.id)
            .where(IPAddress.address == address)
            .where(IPAddress.status == "available")
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if row is None:
        return None

    linked_static = row.static_assignment_id is not None or bool(
        await db.scalar(
            select(func.count())
            .select_from(DHCPStaticAssignment)
            .where(DHCPStaticAssignment.ip_address_id == row.id)
        )
    )
    if linked_static:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Address {address} is marked available but is still linked to a "
                "DHCP reservation; remove the reservation first."
            ),
        )

    old_value = {
        "status": row.status,
        "hostname": row.hostname,
        "fqdn": row.fqdn,
        "mac_address": str(row.mac_address) if row.mac_address else None,
        "description": row.description,
        "reason": "reclaimed_available_row",
    }
    # Retract what the previous tenant published before its name is cleared.
    await _sync_dns_record(db, row, subnet, action="delete")
    await _purge_withdrawn_aliases(db, [row.id])

    for attr in sa_inspect(IPAddress).column_attrs:
        column = attr.columns[0]
        if attr.key in _RECLAIM_KEEPS or (not column.nullable and column.default is None):
            # Identity, or a server-side default only: nothing to reset to.
            continue
        setattr(row, attr.key, _fresh_value(column))

    audit = AuditLog(
        user_id=getattr(user, "id", None),
        user_display_name=getattr(user, "display_name", None) or "system",
        auth_source=getattr(user, "auth_source", None) or "system",
        action="update",
        resource_type="ip_address",
        resource_id=str(row.id),
        resource_display=str(address),
        old_value=old_value,
        new_value={"status": "reclaimed", "reason": "reclaimed_available_row"},
        result="success",
    )
    if defer_audits:
        defer_audit(db, audit)
    else:
        db.add(audit)
    await db.flush()
    return row


async def take_address_row(
    db: AsyncSession,
    subnet: Subnet,
    address: str,
    user: Any,
    *,
    defer_audits: bool = False,
    **fields: Any,
) -> IPAddress:
    """The row a create writes ``address`` into: the reclaimed ``available``
    row (``reclaim_available_row``) with ``fields`` set on it, or a new row.
    Flushes. ``defer_audits`` is ``reclaim_available_row``'s."""
    row = await reclaim_available_row(db, subnet, address, user, defer_audits=defer_audits)
    if row is None:
        row = IPAddress(subnet_id=subnet.id, address=address, **fields)
        db.add(row)
    else:
        for key, value in fields.items():
            setattr(row, key, value)
    await db.flush()
    return row
