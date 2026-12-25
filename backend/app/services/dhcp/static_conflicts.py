"""Collision checks for a new or edited DHCP static reservation.

One home for the rules the REST ``statics`` router enforces, so the
operation apply path (request portal + copilot, #2901 / #2902) and a
submit-time pre-check (#2903) call the same code instead of copies.
``check_static_conflicts`` raises a 4xx ``HTTPException`` (409 for a
duplicate MAC in the group, a duplicate IP in the scope or a network /
broadcast address, 422 for a bad or out-of-subnet IP).

``static_takeover_warnings`` is the other half: what a reservation may do but
only on purpose (the subnet's gateway, an address IPAM holds for another host).
"""

from __future__ import annotations

import ipaddress
import uuid
from typing import Any

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPStaticAssignment
from app.models.ipam import IPAddress, Subnet
from app.services.dhcp.normalize import canonical_duid, canonicalize_mac, norm_duid, norm_mac
from app.services.ipam.address_create_rules import boundary_address_refusal
from app.services.refusal import HTTPRefusal


def resolve_static_identity(
    scope: DHCPScope, mac: str | None, duid: str | None
) -> tuple[str | None, str | None]:
    """The canonical ``(mac, duid)`` a reservation on ``scope`` is keyed on (#3900).

    A DHCPv6 reservation is identified by a DUID, or by a MAC (Kea matches it
    through ``hw-address``); it needs one of the two. A DHCPv4 reservation is
    keyed on the MAC and needs one: a DUID is meaningless there, and Kea would
    ignore it, leaving a reservation that matches nothing. Raises 422.
    """
    try:
        mac_c = canonicalize_mac(mac) if mac else None
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    try:
        duid_c = canonical_duid(duid) if duid else None
    except ValueError as e:
        raise HTTPException(status_code=422, detail=f"Invalid DUID: {e}") from e
    if (scope.address_family or "ipv4") == "ipv6":
        if mac_c is None and duid_c is None:
            raise HTTPException(
                status_code=422,
                detail="A DHCPv6 reservation needs a DUID or a MAC address",
            )
    else:
        if duid_c is not None:
            raise HTTPException(
                status_code=422,
                detail="A DUID only identifies a DHCPv6 client; use a MAC address on an IPv4 scope",
            )
        if mac_c is None:
            raise HTTPException(status_code=422, detail="A DHCPv4 reservation needs a MAC address")
    return mac_c, duid_c


async def check_static_conflicts(
    db: AsyncSession,
    scope: DHCPScope,
    ip: str,
    mac: str | None,
    exclude_id: uuid.UUID | None = None,
    *,
    name_other_scope: bool = True,
    duid: str | None = None,
) -> None:
    """Conflict: same MAC in the group (across scopes), same IP in the scope,
    a malformed IP, an IP outside the scope's subnet, or its network or
    broadcast address.

    ``name_other_scope=False`` keeps the id of the scope already holding the
    MAC out of the 409: the request portal's submitter holds read on THIS
    scope only, and the holding scope may be one they cannot see (#2903).
    """
    # MAC dup across every scope of the same ADDRESS FAMILY served by the
    # group. The family matters (#3900): a dual-stack host legitimately holds
    # a v4 reservation and a v6 one under the same MAC, in different scopes.
    if mac is not None:
        same_mac = await db.execute(
            select(DHCPStaticAssignment)
            .join(DHCPScope, DHCPStaticAssignment.scope_id == DHCPScope.id)
            .where(
                DHCPScope.group_id == scope.group_id,
                DHCPScope.address_family == scope.address_family,
                DHCPStaticAssignment.mac_address == mac,
            )
        )
        for row in same_mac.scalars().all():
            if exclude_id is not None and row.id == exclude_id:
                continue
            plain = f"MAC {mac} already reserved in this group"
            if not name_other_scope:
                raise HTTPException(status_code=409, detail=plain)
            # The caller may be an approver applying a portal request: the
            # requester reads the failure and holds read on this scope only.
            raise HTTPRefusal(409, f"{plain} in scope {row.scope_id}", requester_text=plain)

    if duid is not None:
        same_duid = await db.execute(
            select(DHCPStaticAssignment).where(
                DHCPStaticAssignment.scope_id == scope.id,
                DHCPStaticAssignment.duid == duid,
            )
        )
        for row in same_duid.scalars().all():
            if exclude_id is not None and row.id == exclude_id:
                continue
            raise HTTPException(
                status_code=409, detail=f"DUID {duid} is already reserved in this scope"
            )

    try:
        ip_addr = ipaddress.ip_address(ip)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=f"Invalid IP: {e}") from e

    # The same IP twice in one scope — the partial unique index
    # ``uq_dhcp_static_scope_ip`` (scope_id, ip_address) would refuse it
    # anyway; naming it here gives the submit pre-check (#2903) and every
    # other caller one legible 409. After the parse, so a malformed IP keeps
    # its "Invalid IP" 422 instead of reaching the INET comparison.
    same_ip = await db.execute(
        select(DHCPStaticAssignment).where(
            DHCPStaticAssignment.scope_id == scope.id,
            DHCPStaticAssignment.ip_address == str(ip_addr),
        )
    )
    for row in same_ip.scalars().all():
        if exclude_id is not None and row.id == exclude_id:
            continue
        raise HTTPException(
            status_code=409,
            detail=f"IP {ip} is already reserved in this scope",
        )

    # The reservation's IP must fall inside the scope's subnet. Kea renders the
    # reservation *nested inside* that subnet's stanza
    # (``"subnet4": [{"subnet": "<cidr>", "reservations": [...]}]``) and Windows
    # keys reservations by the scope's network address, so an out-of-CIDR
    # reservation ships structurally invalid config to the backend. Catch it
    # here as a legible 422 instead of a downstream agent failure (#619).
    subnet_row = await db.get(Subnet, scope.subnet_id)
    if subnet_row is not None:
        try:
            network = ipaddress.ip_network(str(subnet_row.network), strict=False)
        except ValueError:  # pragma: no cover — a malformed subnet CIDR can't be validated against
            network = None
        if network is not None and ip_addr not in network:
            raise HTTPException(
                status_code=422,
                detail=(
                    f"IP {ip} is outside the scope's subnet {network}. "
                    "A reservation must fall inside the subnet its scope serves."
                ),
            )
        # #6489: the network and broadcast addresses, refused as Allocate IP
        # does. A reservation already stored on one stays editable.
        boundary = boundary_address_refusal(subnet_row, str(ip_addr))
        if boundary is not None:
            stored = (
                await db.get(DHCPStaticAssignment, exclude_id) if exclude_id is not None else None
            )
            if stored is None or ipaddress.ip_address(str(stored.ip_address)) != ip_addr:
                raise HTTPException(status_code=409, detail=boundary)

    # NOTE: a reservation whose IP lands inside a *dynamic* pool is explicitly
    # allowed. Pinning a MAC inside the range is the standard idiom on every
    # driver we ship — Kea honours it (default ``reservations-out-of-pool:
    # false`` runs the in-pool check and won't hand the address to another
    # client), FortiGate renders ``reserved-address`` independently of
    # ``ip-range``, and Windows *requires* the reservation to fall inside the
    # scope's StartRange–EndRange (which is derived from the dynamic pool). The
    # old in-pool 409 had no driver basis, its "exclude it first" workaround was
    # a no-op or actively harmful, and it looked like it broke Windows statics
    # outright (#631). Pool occupancy accounts for these reservations separately
    # (``services/dhcp/pool_occupancy.py``).


def same_host(row: IPAddress, mac: str | None, duid: str | None, hostname: str | None) -> bool:
    """Is ``row`` the address of the device being reserved?

    The same MAC or DUID, or, for a row that records neither, the same name.
    """
    if row.mac_address or row.duid:
        return bool(
            (mac and row.mac_address and norm_mac(str(row.mac_address)) == norm_mac(mac))
            or (duid and row.duid and norm_duid(row.duid) == norm_duid(duid))
        )
    name = (row.hostname or "").strip().rstrip(".").lower()
    return bool(name) and name == (hostname or "").strip().rstrip(".").lower()


async def static_takeover_warnings(
    db: AsyncSession,
    scope: DHCPScope,
    ip: str,
    mac: str | None,
    duid: str | None,
    hostname: str | None,
    *,
    user: User,
    static_id: uuid.UUID | None = None,
    name_holder: bool = True,
) -> list[dict[str, Any]]:
    """What a person has to confirm before a reservation takes ``ip`` (#6488, #6489).

    The subnet's gateway, or an address IPAM holds for another host: the
    reservation's mirror replaces that row's name and MAC, and DNS follows.
    Nothing to confirm for the row the reservation already owns or for the same
    device (its MAC or DUID; its name where the row records neither). The
    gateway takes only the device's MAC or DUID as "the same".

    The holder is named only to a ``user`` who may see that address, and never
    with ``name_holder=False`` (text stored on a portal request).

    Only the paths a person drives ask. Imports, the Windows pull and the IPAM
    side of the mirror call ``upsert_ipam_for_static`` without this.
    """
    from app.api.v1.ipam.router import _caller_sees_ip  # noqa: PLC0415

    subnet = await db.get(Subnet, scope.subnet_id)
    if subnet is None:
        return []
    row = await db.scalar(
        select(IPAddress).where(IPAddress.subnet_id == subnet.id, IPAddress.address == str(ip))
    )
    if row is not None:
        if static_id is not None and row.static_assignment_id == str(static_id):
            return []
        same_device = same_host(row, mac, duid, None)
    else:
        same_device = False
    address = str(ipaddress.ip_address(ip))
    gateway = subnet.gateway is not None and ipaddress.ip_address(
        str(subnet.gateway)
    ) == ipaddress.ip_address(address)
    if gateway:
        if same_device:
            return []
        return [
            {
                "kind": "gateway_address",
                "address": address,
                "message": (
                    f"{address} is the gateway of its subnet. The reservation hands the "
                    "router's address to this device."
                ),
            }
        ]
    if row is None or row.status in ("available", "orphan") and row.static_assignment_id is None:
        return []
    if same_host(row, mac, duid, hostname):
        return []
    who = "another host"
    warning: dict[str, Any] = {"kind": "address_held", "address": address}
    if name_holder and await _caller_sees_ip(db, user, row):
        label = (row.hostname or "").strip() or (str(row.mac_address) if row.mac_address else "")
        who = f"{label} ({row.status})" if label else f"another host ({row.status})"
        warning["existing_ip_id"] = str(row.id)
    warning["message"] = (
        f"{address} is already held in IPAM by {who}. The reservation takes the address "
        "over: its name and MAC there are replaced, and DNS follows the reservation."
    )
    return [warning]
