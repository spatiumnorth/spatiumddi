"""A DHCP reservation does not take over another host's address, or the
gateway's, without being told to (#6488, #6489), and gives it back."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPServerGroup
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from tests.test_self_service_requests import (
    MODULE,
    REQUESTER_PERMS,
    _auth,
    _enable_module,
    _user,
)

GATEWAY = "10.77.0.1"
HOST = "10.77.0.5"
FREE = "10.77.0.9"
HOST_MAC = "02:00:5e:00:00:05"
NEW_MAC = "02:00:5e:fc:54:c9"


async def _estate(db: AsyncSession) -> tuple[dict[str, str], DHCPScope, Subnet]:
    _, token = await _user(db, name="adm", permissions=[{"action": "*", "resource_type": "*"}])
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add_all([space, group])
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="root")
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id, block_id=block.id, network="10.77.0.0/28", name="lan", gateway=GATEWAY
    )
    db.add(subnet)
    await db.flush()
    db.add_all(
        [
            IPAddress(subnet_id=subnet.id, address="10.77.0.0", status="network", hostname=""),
            IPAddress(
                subnet_id=subnet.id,
                address=GATEWAY,
                status="reserved",
                hostname="gateway",
                description="Gateway",
            ),
            IPAddress(
                subnet_id=subnet.id,
                address=HOST,
                status="allocated",
                hostname="db-primary",
                mac_address=HOST_MAC,
                description="the orders database",
            ),
        ]
    )
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, name="sc", address_family="ipv4")
    db.add(scope)
    await db.commit()
    return _auth(token), scope, subnet


async def _row(db: AsyncSession, subnet: Subnet, ip: str) -> IPAddress | None:
    return (
        await db.execute(
            select(IPAddress)
            .where(IPAddress.subnet_id == subnet.id, IPAddress.address == ip)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()


def _state(row: IPAddress | None) -> tuple[str, str, str | None, str]:
    assert row is not None
    mac = str(row.mac_address) if row.mac_address else None
    return row.status, row.hostname or "", mac, row.description or ""


async def _create(client, headers, scope, ip, *, mac=NEW_MAC, host="camera-9", force=None):
    body = {"ip_address": ip, "mac_address": mac, "hostname": host}
    if force is not None:
        body["force"] = force
    return await client.post(f"/api/v1/dhcp/scopes/{scope.id}/statics", headers=headers, json=body)


@pytest.mark.asyncio
async def test_another_hosts_address_is_asked_about_then_given_back(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, scope, subnet = await _estate(db_session)
    before = _state(await _row(db_session, subnet, HOST))

    r = await _create(client, headers, scope, HOST)
    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail["requires_confirmation"] is True
    assert [w["kind"] for w in detail["warnings"]] == ["address_held"]
    assert "db-primary" in detail["warnings"][0]["message"]
    assert _state(await _row(db_session, subnet, HOST)) == before

    r = await _create(client, headers, scope, HOST, force=True)
    assert r.status_code == 201, r.text
    assert _state(await _row(db_session, subnet, HOST))[:2] == ("static_dhcp", "camera-9")

    r = await client.delete(f"/api/v1/dhcp/statics/{r.json()['id']}", headers=headers)
    assert r.status_code == 204, r.text
    assert _state(await _row(db_session, subnet, HOST)) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("mac,host", [(HOST_MAC, "db-primary"), (HOST_MAC, "renamed")])
async def test_the_same_host_is_not_asked_and_keeps_its_row(
    client: AsyncClient, db_session: AsyncSession, mac: str, host: str
) -> None:
    headers, scope, subnet = await _estate(db_session)
    before = _state(await _row(db_session, subnet, HOST))

    r = await _create(client, headers, scope, HOST, mac=mac, host=host)
    assert r.status_code == 201, r.text
    # The reservation's own later edits ask nothing either.
    sid = r.json()["id"]
    r = await client.put(
        f"/api/v1/dhcp/statics/{sid}", headers=headers, json={"mac_address": NEW_MAC}
    )
    assert r.status_code == 200, r.text

    r = await client.delete(f"/api/v1/dhcp/statics/{sid}", headers=headers)
    assert r.status_code == 204, r.text
    status, _, _, description = _state(await _row(db_session, subnet, HOST))
    assert (status, description) == (before[0], before[3])


@pytest.mark.asyncio
async def test_a_move_onto_a_held_address_is_asked_about_and_moving_off_gives_it_back(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, scope, subnet = await _estate(db_session)
    before = _state(await _row(db_session, subnet, HOST))
    r = await _create(client, headers, scope, FREE)
    assert r.status_code == 201, r.text
    sid = r.json()["id"]

    r = await client.put(f"/api/v1/dhcp/statics/{sid}", headers=headers, json={"ip_address": HOST})
    assert r.status_code == 409, r.text
    r = await client.put(
        f"/api/v1/dhcp/statics/{sid}", headers=headers, json={"ip_address": HOST, "force": True}
    )
    assert r.status_code == 200, r.text
    r = await client.put(f"/api/v1/dhcp/statics/{sid}", headers=headers, json={"ip_address": FREE})
    assert r.status_code == 200, r.text
    assert _state(await _row(db_session, subnet, HOST)) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("ip", ["10.77.0.0", "10.77.0.15"])
async def test_network_and_broadcast_are_refused(
    client: AsyncClient, db_session: AsyncSession, ip: str
) -> None:
    headers, scope, _ = await _estate(db_session)
    r = await _create(client, headers, scope, ip, force=True)
    assert r.status_code == 409, r.text
    assert "network or broadcast address" in r.json()["detail"]


@pytest.mark.asyncio
async def test_the_gateway_is_asked_about_stays_the_gateway_and_is_never_offered(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, scope, subnet = await _estate(db_session)
    before = _state(await _row(db_session, subnet, GATEWAY))

    r = await _create(client, headers, scope, GATEWAY)
    assert r.status_code == 409, r.text
    assert [w["kind"] for w in r.json()["detail"]["warnings"]] == ["gateway_address"]
    r = await _create(client, headers, scope, GATEWAY, force=True)
    assert r.status_code == 201, r.text
    r = await client.delete(f"/api/v1/dhcp/statics/{r.json()['id']}", headers=headers)
    assert r.status_code == 204, r.text
    assert _state(await _row(db_session, subnet, GATEWAY)) == before


@pytest.mark.asyncio
async def test_next_available_skips_a_gateway_left_available(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """An install where the bug already freed the router's address."""
    headers, _, subnet = await _estate(db_session)
    row = await _row(db_session, subnet, GATEWAY)
    assert row is not None
    row.status, row.hostname = "available", ""
    await db_session.commit()

    r = await client.get(f"/api/v1/ipam/subnets/{subnet.id}/next-ip-preview", headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["address"] == "10.77.0.2"


@pytest.mark.asyncio
async def test_a_request_says_it_to_requester_and_approver_and_approval_goes_through(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _enable_module(db_session, MODULE)
    _, scope, subnet = await _estate(db_session)
    _, req = await _user(db_session, name="req", permissions=REQUESTER_PERMS)
    _, appr = await _user(
        db_session,
        name="appr",
        permissions=[
            {"action": "approve", "resource_type": "change_request"},
            {"action": "read", "resource_type": "change_request"},
            {"action": "write", "resource_type": "dhcp_static"},
            {"action": "read", "resource_type": "dhcp_static"},
        ],
    )

    async def _submit(ip: str):
        return await client.post(
            "/api/v1/requests",
            headers=_auth(req),
            json={
                "kind": "dhcp_reservation",
                "args": {
                    "scope_id": str(scope.id),
                    "ip_address": ip,
                    "mac_address": NEW_MAC,
                    "hostname": "camera-9",
                },
                "justification": "A camera.",
            },
        )

    r = await _submit("10.77.0.15")
    assert r.status_code in (400, 409), r.text

    r = await _submit(HOST)
    assert r.status_code == 201, r.text
    body = r.json()
    assert "already held in IPAM by another host" in body["preview_text"]
    assert "db-primary" not in body["preview_text"]
    now = await client.get(f"/api/v1/requests/{body['id']}/current-preview", headers=_auth(appr))
    assert "already held in IPAM" in now.json()["preview_text"], now.text
    assert now.json()["changed"] is False

    r = await client.post(
        f"/api/v1/requests/{body['id']}/approve",
        headers=_auth(appr),
        json={"decision_note": "ok"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "executed", r.text
    assert _state(await _row(db_session, subnet, HOST))[1] == "camera-9"


@pytest.mark.asyncio
async def test_bulk_edit_says_why_no_reservation_was_made(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, scope, subnet = await _estate(db_session)
    bare = IPAddress(subnet_id=subnet.id, address=FREE, status="allocated", hostname="bare")
    db_session.add(bare)
    await db_session.commit()
    host = await _row(db_session, subnet, HOST)
    assert host is not None

    await db_session.delete(scope)
    await db_session.commit()
    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=headers,
        json={"ip_ids": [str(host.id), str(bare.id)], "changes": {"status": "static_dhcp"}},
    )
    assert r.status_code == 200, r.text
    lines = " | ".join(r.json()["warnings"])
    assert "No DHCP scope serves 10.77.0.5" in lines
    assert f"{FREE}: No MAC address" in lines

    # A later edit of another field says nothing about it.
    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=headers,
        json={"ip_ids": [str(host.id)], "changes": {"description": "x"}},
    )
    assert r.json()["warnings"] == []


async def test_reprovision_does_not_pick_a_gateway_with_no_row(db_session: AsyncSession) -> None:
    from app.services.dhcp.reprovision import _taken_addresses

    subnet = Subnet(gateway="10.9.9.1")
    scope = DHCPScope()
    assert "10.9.9.1" in await _taken_addresses(db_session, scope, subnet)


async def _zone(db: AsyncSession, subnet: Subnet) -> DNSZone:
    group = DNSServerGroup(name=f"dns-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    zone = DNSZone(group_id=group.id, name="lan.example.", zone_type="primary", kind="forward")
    db.add(zone)
    await db.flush()
    subnet.dns_inherit_settings = False
    subnet.dns_group_ids = [str(group.id)]
    subnet.dns_zone_id = str(zone.id)
    await db.commit()
    return zone


async def _alias(client, headers, db: AsyncSession, subnet: Subnet, ip: str) -> uuid.UUID:
    row = await _row(db, subnet, ip)
    assert row is not None
    r = await client.post(
        f"/api/v1/ipam/addresses/{row.id}/aliases",
        headers=headers,
        json={"name": "www", "record_type": "CNAME"},
    )
    assert r.status_code == 201, r.text
    return row.id


async def _live_aliases(db: AsyncSession, ip_id: uuid.UUID) -> list[str]:
    rows = await db.scalars(
        select(DNSRecord)
        .where(DNSRecord.ip_address_id == ip_id, DNSRecord.ip_alias.is_(True))
        .execution_options(populate_existing=True)
    )
    return [r.name for r in rows]


@pytest.mark.asyncio
async def test_the_delete_previews_leave_out_aliases_that_stay_with_the_earlier_host(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, scope, subnet = await _estate(db_session)
    await _zone(db_session, subnet)
    r = await _create(client, headers, scope, HOST, force=True)
    assert r.status_code == 201, r.text
    static_id = r.json()["id"]
    ip_id = await _alias(client, headers, db_session, subnet, HOST)

    r = await client.get(f"/api/v1/dhcp/statics/{static_id}/delete-preview", headers=headers)
    assert r.status_code == 200, r.text
    assert r.json() == {"alias_count": 0, "aliases": []}
    r = await client.get(f"/api/v1/dhcp/scopes/{scope.id}/delete-preview", headers=headers)
    assert r.json() == {"alias_count": 0}, r.text

    r = await client.delete(f"/api/v1/dhcp/statics/{static_id}", headers=headers)
    assert r.status_code == 204, r.text
    assert _state(await _row(db_session, subnet, HOST))[:2] == ("allocated", "db-primary")
    assert await _live_aliases(db_session, ip_id) == ["www"]


@pytest.mark.asyncio
async def test_an_address_of_the_reservations_own_still_lists_its_aliases(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, scope, subnet = await _estate(db_session)
    await _zone(db_session, subnet)
    r = await _create(client, headers, scope, FREE)
    assert r.status_code == 201, r.text
    static_id = r.json()["id"]
    ip_id = await _alias(client, headers, db_session, subnet, FREE)

    r = await client.get(f"/api/v1/dhcp/statics/{static_id}/delete-preview", headers=headers)
    assert r.json()["alias_count"] == 1, r.text
    r = await client.get(f"/api/v1/dhcp/scopes/{scope.id}/delete-preview", headers=headers)
    assert r.json() == {"alias_count": 1}, r.text

    r = await client.delete(f"/api/v1/dhcp/statics/{static_id}", headers=headers)
    assert r.status_code == 204, r.text
    assert await _live_aliases(db_session, ip_id) == []
