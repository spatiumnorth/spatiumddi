"""What a reservation took over (#6488, #6489) survives the paths that pass the
address to another reservation: a second server group's (#6079) and an import's
Overwrite (#6000)."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPServerGroup, DHCPStaticAssignment
from app.models.ipam import IPAddress, Subnet
from app.services.dhcp.static_ipam import remove_ipam_for_gone_statics
from tests.test_dhcp_import_reservations_in_ipam_6078 import (
    _estate as _import_estate,
)
from tests.test_dhcp_import_reservations_in_ipam_6078 import (
    _import,
    _res,
    _rows,
    _scope_of,
)
from tests.test_dhcp_reservation_takeover_6488 import (
    FREE,
    HOST,
    HOST_MAC,
    NEW_MAC,
    _create,
    _estate,
    _row,
    _state,
)
from tests.test_self_service_requests import _auth, _user

SECOND_MAC = "02:00:5e:00:00:77"


async def _second_scope(db: AsyncSession, subnet: Subnet) -> DHCPScope:
    group = DHCPServerGroup(name="second")
    db.add(group)
    await db.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, name="sc2", address_family="ipv4")
    db.add(scope)
    await db.commit()
    return scope


async def _two_reservations(
    client: AsyncClient, db: AsyncSession
) -> tuple[dict[str, str], Subnet, str, str]:
    """``db-primary``'s address taken over by one group's reservation, then
    reserved in a second group as well."""
    headers, one, subnet = await _estate(db)
    two = await _second_scope(db, subnet)
    first = await _create(client, headers, one, HOST, force=True)
    assert first.status_code == 201, first.text
    # A second group's reservation of the address, another device, asks too.
    asked = await _create(client, headers, two, HOST, mac=SECOND_MAC)
    assert asked.status_code == 409, asked.text
    second = await _create(client, headers, two, HOST, mac=SECOND_MAC, force=True)
    assert second.status_code == 201, second.text
    return headers, subnet, first.json()["id"], second.json()["id"]


@pytest.mark.asyncio
@pytest.mark.parametrize("order", [(0, 1), (1, 0)], ids=["first_first", "second_first"])
async def test_the_last_of_two_reservations_gives_the_row_back(
    client: AsyncClient, db_session: AsyncSession, order: tuple[int, int]
) -> None:
    headers, subnet, first, second = await _two_reservations(client, db_session)
    ids = (first, second)

    for i in order:
        r = await client.delete(f"/api/v1/dhcp/statics/{ids[i]}", headers=headers)
        assert r.status_code == 204, r.text

    assert _state(await _row(db_session, subnet, HOST)) == (
        "allocated",
        "db-primary",
        HOST_MAC,
        "the orders database",
    )


@pytest.mark.asyncio
async def test_a_move_hands_a_shared_address_on_instead_of_giving_it_back(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, subnet, first, second = await _two_reservations(client, db_session)
    # An edit of the first puts the address's row back under it.
    r = await client.put(
        f"/api/v1/dhcp/statics/{first}", headers=headers, json={"hostname": "camera-10"}
    )
    assert r.status_code == 200, r.text

    # It moves away while the second still reserves the address.
    r = await client.put(
        f"/api/v1/dhcp/statics/{first}", headers=headers, json={"ip_address": FREE}
    )
    assert r.status_code == 200, r.text
    assert _state(await _row(db_session, subnet, HOST))[:3] == (
        "static_dhcp",
        "camera-9",
        SECOND_MAC,
    )

    r = await client.delete(f"/api/v1/dhcp/statics/{second}", headers=headers)
    assert r.status_code == 204, r.text
    assert _state(await _row(db_session, subnet, HOST))[:3] == ("allocated", "db-primary", HOST_MAC)


@pytest.mark.asyncio
@pytest.mark.parametrize("second_mac", [False, True], ids=["same_mac", "other_mac"])
async def test_an_import_overwrite_keeps_what_was_taken_over(
    client: AsyncClient, db_session: AsyncSession, second_mac: bool
) -> None:
    env = await _import_estate(db_session)
    address = "10.71.5.1"
    await _import(client, env, [_res("10.71.5.9", "02:00:00:00:05:09", "seed")])
    held = IPAddress(
        subnet_id=uuid.UUID(env["subnet"]),
        address=address,
        status="allocated",
        hostname="db-primary",
        mac_address=HOST_MAC,
    )
    db_session.add(held)
    await db_session.commit()
    scope_id = (await _scope_of(db_session, env["group"])).id
    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope_id}/statics",
        headers=env["h"],
        json={
            "ip_address": address,
            "mac_address": NEW_MAC,
            "hostname": "camera-9",
            "force": True,
        },
    )
    assert r.status_code == 201, r.text

    mac = SECOND_MAC if second_mac else NEW_MAC
    preview, result = await _import(
        client, env, [_res(address, mac, "camera-9")], action="overwrite"
    )
    after = (await _rows(client, env))[address]
    assert (after["status"], after["mac_address"]) == ("static_dhcp", mac), result["warnings"]

    r = await client.delete(
        f"/api/v1/dhcp/statics/{after['static_assignment_id']}", headers=env["h"]
    )
    assert r.status_code == 204, r.text
    back = (await _rows(client, env))[address]
    assert (back["status"], back["hostname"], back["mac_address"]) == (
        "allocated",
        "db-primary",
        HOST_MAC,
    )


@pytest.mark.asyncio
async def test_a_restored_scope_keeps_what_its_reservation_took_over(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Restored beside the other group's reservation, then handed the address
    by a Windows pull, which deletes the holder before it writes the hand-over."""
    headers, subnet, first, second = await _two_reservations(client, db_session)
    earlier = await db_session.get(DHCPStaticAssignment, uuid.UUID(first))
    assert earlier is not None
    scope_id = earlier.scope_id
    r = await client.delete(f"/api/v1/dhcp/scopes/{scope_id}", headers=headers)
    assert r.status_code == 204, r.text
    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scope_id}/restore", headers=headers)
    assert r.status_code == 200, r.text

    gone = await db_session.get(DHCPStaticAssignment, uuid.UUID(second))
    assert gone is not None
    scope = await db_session.get(DHCPScope, gone.scope_id)
    assert scope is not None
    await remove_ipam_for_gone_statics(db_session, scope, [gone], touched_subnets=set(), audits=[])
    await db_session.commit()

    r = await client.delete(f"/api/v1/dhcp/statics/{first}", headers=headers)
    assert r.status_code == 204, r.text
    assert _state(await _row(db_session, subnet, HOST))[:3] == ("allocated", "db-primary", HOST_MAC)


@pytest.mark.asyncio
async def test_the_network_row_set_to_static_dhcp_gets_no_reservation(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _, subnet = await _estate(db_session)
    row = await _row(db_session, subnet, "10.77.0.0")
    assert row is not None

    r = await client.put(
        f"/api/v1/ipam/addresses/{row.id}",
        headers=headers,
        json={"status": "static_dhcp", "mac_address": NEW_MAC},
    )
    assert r.status_code == 200, r.text
    assert "network or broadcast address" in r.json()["dhcp_static_warning"]
    assert (await db_session.scalars(select(DHCPStaticAssignment))).all() == []


@pytest.mark.asyncio
async def test_the_holder_is_not_named_to_a_user_who_cannot_read_addresses(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, scope, subnet = await _estate(db_session)
    _, token = await _user(
        db_session,
        name="dhcp-only",
        permissions=[
            {"action": "*", "resource_type": "dhcp_static"},
            {"action": "read", "resource_type": "dhcp_scope"},
        ],
    )
    await db_session.commit()

    r = await _create(client, _auth(token), scope, HOST)
    assert r.status_code == 409, r.text
    warning = r.json()["detail"]["warnings"][0]
    assert "another host" in warning["message"]
    assert "db-primary" not in r.text and HOST_MAC not in r.text
    assert "existing_ip_id" not in warning
