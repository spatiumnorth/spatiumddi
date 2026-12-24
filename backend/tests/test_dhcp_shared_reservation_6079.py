"""#6079: an address reserved in two server groups' scopes stays in IPAM, with the
remaining reservation, when the other one goes. It used to be deleted with its
DNS records (Delete Scope, an import's Overwrite) or freed (deleting the one
reservation), and IPAM handed it out again while a reservation still held it."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import delete as sa_delete
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dhcp import DHCPScope, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress
from app.services.dhcp.static_ipam import (
    remove_ipam_for_gone_statics,
    sweep_orphaned_static_mirrors,
)
from tests.test_dhcp_static_readdress_live_lease import _group, _scope, _superadmin_token

IP = "10.0.0.12"
ELSEWHERE = "10.0.0.80"
MAC_ONE = "02:15:02:01:78:01"
MAC_TWO = "02:15:02:01:78:02"
FILE_MAC = "aa:bb:cc:dd:ee:99"
CIDR = "10.0.0.0/24"


async def _setup(client: AsyncClient, db: AsyncSession) -> dict[str, Any]:
    """A subnet bound to a forward zone with a scope in two groups, both
    reserving ``IP``. Scope one's is written last, so the address carries it."""
    token = await _superadmin_token(db)
    dns_group = DNSServerGroup(name=f"dg-{uuid.uuid4().hex[:6]}")
    db.add(dns_group)
    await db.flush()
    zone = DNSZone(
        group_id=dns_group.id,
        name="za.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.za.example.",
        admin_email="admin.za.example.",
    )
    db.add(zone)
    await db.flush()
    group_two, _ = await _group(db, servers=0)
    subnet, scope_two = await _scope(db, group_two)
    subnet.dns_zone_id = str(zone.id)
    subnet.dns_inherit_settings = False
    group_one, _ = await _group(db, servers=0)
    scope_one = DHCPScope(group_id=group_one.id, subnet_id=subnet.id, is_active=True)
    db.add(scope_one)
    await db.flush()
    ids: dict[str, Any] = {
        "h": {"Authorization": f"Bearer {token}"},
        "subnet": subnet.id,
        "space": subnet.space_id,
        "zone": zone.id,
        "group_one": group_one.id,
        "group_two": group_two.id,
        "one": scope_one.id,
        "two": scope_two.id,
    }
    await db.commit()
    ids["st_two"] = await _reserve(client, ids, ids["two"], MAC_TWO, "two-12")
    ids["st_one"] = await _reserve(client, ids, ids["one"], MAC_ONE, "one-12")
    row = await _row(db, ids)
    assert row is not None and row.static_assignment_id == str(ids["st_one"])
    ids["row"] = row.id
    return ids


async def _reserve(
    client: AsyncClient, ids: dict, scope_id: uuid.UUID, mac: str, host: str
) -> uuid.UUID:
    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope_id}/statics",
        headers=ids["h"],
        json={"ip_address": IP, "mac_address": mac, "hostname": host},
    )
    assert r.status_code == 201, r.text
    return uuid.UUID(r.json()["id"])


async def _row(db: AsyncSession, ids: dict, ip: str = IP) -> IPAddress | None:
    res = await db.execute(
        select(IPAddress)
        .where(IPAddress.subnet_id == ids["subnet"], IPAddress.address == ip)
        .execution_options(populate_existing=True)
    )
    return res.scalar_one_or_none()


async def _names(db: AsyncSession, ids: dict, rtype: str = "A") -> set[str]:
    res = await db.execute(
        select(DNSRecord.name)
        .where(DNSRecord.zone_id == ids["zone"], DNSRecord.record_type == rtype)
        .execution_options(populate_existing=True)
    )
    return set(res.scalars().all())


async def _static(db: AsyncSession, static_id: uuid.UUID) -> DHCPStaticAssignment:
    res = await db.execute(
        select(DHCPStaticAssignment)
        .where(DHCPStaticAssignment.id == static_id)
        .execution_options(include_deleted=True, populate_existing=True)
    )
    return res.scalar_one()


async def _assert_with_two(db: AsyncSession, ids: dict) -> IPAddress:
    """The address is the same row, now group two's in every respect."""
    row = await _row(db, ids)
    assert row is not None, "the address was deleted although a reservation holds it"
    assert row.id == ids["row"]
    assert (row.status, row.hostname, str(row.mac_address), row.static_assignment_id) == (
        "static_dhcp",
        "two-12",
        MAC_TWO,
        str(ids["st_two"]),
    )
    assert (await _static(db, ids["st_two"])).ip_address_id == row.id
    names = await _names(db, ids)
    assert "two-12" in names and "one-12" not in names
    return row


async def _delete_scope(client: AsyncClient, ids: dict, scope: str, **params: Any) -> None:
    r = await client.delete(f"/api/v1/dhcp/scopes/{ids[scope]}", headers=ids["h"], params=params)
    assert r.status_code == 204, r.text


async def _alias(client: AsyncClient, ids: dict) -> None:
    r = await client.post(
        f"/api/v1/ipam/addresses/{ids['row']}/aliases",
        headers=ids["h"],
        json={"name": "www", "record_type": "CNAME"},
    )
    assert r.status_code == 201, r.text


@pytest.mark.asyncio
@pytest.mark.parametrize("permanent", [False, True])
@pytest.mark.parametrize("alias", [False, True])
async def test_delete_scope_hands_the_address_over(
    client: AsyncClient, db_session: AsyncSession, permanent: bool, alias: bool
) -> None:
    ids = await _setup(client, db_session)
    if alias:
        await _alias(client, ids)

    await _delete_scope(client, ids, "one", permanent=permanent)

    await _assert_with_two(db_session, ids)
    if alias:
        assert "www" in await _names(db_session, ids, "CNAME")
    # IPAM does not hand the address to somebody else.
    r = await client.post(
        f"/api/v1/ipam/subnets/{ids['subnet']}/addresses",
        headers=ids["h"],
        json={"address": IP, "status": "allocated", "hostname": "someone-else"},
    )
    assert r.status_code == 409, r.text
    audits = await db_session.execute(
        select(AuditLog).where(
            AuditLog.resource_type == "ip_address",
            AuditLog.resource_id == str(ids["row"]),
            AuditLog.action == "update",
        )
    )
    assert any((a.new_value or {}).get("hostname") == "two-12" for a in audits.scalars())
    assert await sweep_orphaned_static_mirrors(db_session) == 0


@pytest.mark.asyncio
async def test_restore_leaves_the_address_with_the_reservation_that_holds_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)
    await _delete_scope(client, ids, "one")

    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{ids['one']}/restore", headers=ids["h"])

    assert r.status_code == 200, r.text
    assert any(IP in w and "another DHCP reservation" in w for w in r.json()["warnings"])
    await _assert_with_two(db_session, ids)
    assert (await _static(db_session, ids["st_one"])).ip_address_id is None
    # The restored one takes over again when the holder goes.
    await _delete_scope(client, ids, "two")
    row = await _row(db_session, ids)
    assert row is not None and row.id == ids["row"]
    assert (row.hostname, row.static_assignment_id) == ("one-12", str(ids["st_one"]))


@pytest.mark.asyncio
async def test_a_reservation_in_the_trash_does_not_keep_the_address(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)
    await _delete_scope(client, ids, "two")

    await _delete_scope(client, ids, "one")

    assert await _row(db_session, ids) is None
    assert not {"one-12", "two-12"} & await _names(db_session, ids)


@pytest.mark.asyncio
async def test_deleting_the_subnet_takes_the_address_and_restore_gives_it_back(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)
    row = await _row(db_session, ids)
    assert row is not None
    row.description = "kept by the operator"
    await db_session.commit()

    r = await client.delete(
        f"/api/v1/ipam/subnets/{ids['subnet']}", headers=ids["h"], params={"force": True}
    )
    assert r.status_code == 204, r.text
    assert not {"one-12", "two-12"} & await _names(db_session, ids)
    r = await client.post(f"/api/v1/admin/trash/subnet/{ids['subnet']}/restore", headers=ids["h"])
    assert r.status_code == 200, r.text

    row = await _row(db_session, ids)
    assert row is not None
    # The reservation that had it at the delete has it again, whatever order the
    # two scopes come back in, with the operator's columns.
    assert (row.hostname, row.static_assignment_id) == ("one-12", str(ids["st_one"]))
    assert row.description == "kept by the operator"
    names = await _names(db_session, ids)
    assert "one-12" in names and "two-12" not in names


@pytest.mark.asyncio
async def test_deleting_one_reservation_hands_the_address_over(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)
    await _alias(client, ids)
    url = f"/api/v1/dhcp/statics/{ids['st_one']}"
    r = await client.get(f"{url}/delete-preview", headers=ids["h"])
    assert r.json() == {"alias_count": 0, "aliases": []}, r.text

    r = await client.delete(url, headers=ids["h"])

    assert r.status_code == 204, r.text
    await _assert_with_two(db_session, ids)
    assert "www" in await _names(db_session, ids, "CNAME")


@pytest.mark.asyncio
async def test_moving_a_reservation_leaves_the_old_address_to_the_other(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)

    r = await client.put(
        f"/api/v1/dhcp/statics/{ids['st_one']}",
        headers=ids["h"],
        json={"ip_address": ELSEWHERE, "mac_address": MAC_ONE, "hostname": "one-12"},
    )

    assert r.status_code == 200, r.text
    row = await _row(db_session, ids)
    assert row is not None and row.id == ids["row"]
    assert (row.hostname, row.static_assignment_id) == ("two-12", str(ids["st_two"]))
    moved = await _row(db_session, ids, ELSEWHERE)
    assert moved is not None and moved.static_assignment_id == str(ids["st_one"])
    assert {"one-12", "two-12"} <= await _names(db_session, ids)


async def _overwrite(client: AsyncClient, ids: dict, reservations: list[dict]) -> tuple[dict, dict]:
    conf = json.dumps(
        {"Dhcp4": {"subnet4": [{"subnet": CIDR, "reservations": reservations}]}}
    ).encode()
    target = {"target_group_id": str(ids["group_one"]), "ipam_space_id": str(ids["space"])}
    r = await client.post(
        "/api/v1/dhcp/import/kea/preview",
        headers=ids["h"],
        files={"file": ("dhcp.conf", conf)},
        data=target,
    )
    assert r.status_code == 200, r.text
    preview = r.json()
    r = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers=ids["h"],
        json={**target, "plan": preview, "conflict_actions": {CIDR: {"action": "overwrite"}}},
    )
    assert r.status_code == 200, r.text
    (scope,) = r.json()["scopes"]
    assert scope["action_taken"] == "overwrote", scope
    return preview["conflicts"][0], scope


@pytest.mark.asyncio
async def test_overwrite_keeps_the_address_another_scope_reserves(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)

    conflict, scope = await _overwrite(
        client, ids, [{"hw-address": FILE_MAC, "ip-address": ELSEWHERE, "hostname": "other"}]
    )

    assert conflict["overwrite_keeps"] == [IP]
    assert conflict["overwrite_removes"] == []
    assert scope["addresses_kept"] == [IP]
    await _assert_with_two(db_session, ids)


@pytest.mark.asyncio
async def test_the_files_own_reservation_still_comes_before_the_other_scopes(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)

    await _overwrite(client, ids, [{"hw-address": FILE_MAC, "ip-address": IP, "hostname": "new"}])

    row = await _row(db_session, ids)
    assert row is not None
    assert (row.hostname, str(row.mac_address)) == ("new", FILE_MAC)
    assert row.static_assignment_id not in (str(ids["st_one"]), str(ids["st_two"]))


@pytest.mark.asyncio
async def test_a_reservation_gone_from_a_windows_server_leaves_the_address(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(client, db_session)
    scope = await db_session.get(DHCPScope, ids["one"])
    assert scope is not None

    audits: list[AuditLog] = []
    kept, freed = await remove_ipam_for_gone_statics(
        db_session,
        scope,
        [await _static(db_session, ids["st_one"])],
        touched_subnets=set(),
        audits=audits,
    )
    db_session.add_all(audits)
    await db_session.commit()

    assert (kept, freed) == ([IP], 0)
    await _assert_with_two(db_session, ids)


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["row_gone", "trashed"])
async def test_the_orphan_sweep_hands_the_address_over(
    client: AsyncClient, db_session: AsyncSession, how: str
) -> None:
    """Also what heals an address left linked to a trashed reservation (kept for
    its alias by the release before this one)."""
    ids = await _setup(client, db_session)
    if how == "row_gone":
        await db_session.execute(
            sa_delete(DHCPStaticAssignment).where(DHCPStaticAssignment.id == ids["st_one"])
        )
    else:
        (await _static(db_session, ids["st_one"])).deleted_at = datetime.now(UTC)
    await db_session.commit()

    assert await sweep_orphaned_static_mirrors(db_session) == 0
    await db_session.commit()

    await _assert_with_two(db_session, ids)
