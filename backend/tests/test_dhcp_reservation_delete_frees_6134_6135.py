"""Deleting a DHCP reservation frees its address for good (#6134, #6135).

The freed address kept the reservation's host name, so Sync DNS called the
withdrawn A record missing and auto-sync published the deleted host again
(#6134). Its DNS aliases were deleted outright, unannounced (#6135): they now
go to the Trash, the delete preview names them, and the Trash restores them
only onto the same host.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import Group, Role, User
from app.models.dhcp import DHCPLease, DHCPScope, DHCPServer, DHCPServerGroup
from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPAddress
from app.services.ai.operations import get_operation
from app.services.ai.operations_risky import DeleteScopeArgs
from tests.test_ipam_alias_cname_exclusive_2080 import _setup

ADDR = "10.98.5.41"
MAC = "02:61:34:00:00:01"


async def _scope(db: AsyncSession, sid: str) -> DHCPScope:
    grp = DHCPServerGroup(name=f"g6134-{uuid.uuid4().hex[:6]}", description="")
    db.add(grp)
    await db.flush()
    scope = DHCPScope(group_id=grp.id, subnet_id=uuid.UUID(sid), is_active=True)
    db.add(scope)
    await db.commit()
    return scope


async def _reserve(
    client: AsyncClient, headers: dict[str, str], scope: DHCPScope, host: str = "prn"
) -> str:
    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/statics",
        headers=headers,
        json={"ip_address": ADDR, "mac_address": MAC, "hostname": host},
    )
    assert r.status_code == 201, r.text
    return str(r.json()["id"])


async def _row(db: AsyncSession, sid: str) -> IPAddress:
    return (
        await db.execute(
            select(IPAddress)
            .where(IPAddress.subnet_id == uuid.UUID(sid), IPAddress.address == ADDR)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()


async def _alias(client: AsyncClient, headers: dict[str, str], db: AsyncSession, sid: str) -> None:
    ip_id = (await _row(db, sid)).id
    for name, rtype in (("www", "CNAME"), ("ftp", "A")):
        r = await client.post(
            f"/api/v1/ipam/addresses/{ip_id}/aliases",
            headers=headers,
            json={"name": name, "record_type": rtype},
        )
        assert r.status_code == 201, r.text


async def _records(db: AsyncSession, zone: DNSZone, *, trashed: bool = False) -> list[DNSRecord]:
    stmt = (
        select(DNSRecord)
        .where(DNSRecord.zone_id == zone.id, DNSRecord.record_type.in_(("A", "CNAME")))
        .execution_options(include_deleted=True, populate_existing=True)
    )
    rows = (await db.execute(stmt)).scalars().all()
    return sorted((r for r in rows if (r.deleted_at is not None) == trashed), key=lambda r: r.name)


async def _missing(client: AsyncClient, headers: dict[str, str], sid: str) -> list[str]:
    r = await client.get(f"/api/v1/ipam/subnets/{sid}/dns-sync/preview", headers=headers)
    assert r.status_code == 200, r.text
    return [m["expected_name"] for m in r.json()["missing"] if m["ip_address"] == ADDR]


async def _delete(client: AsyncClient, headers: dict[str, str], static_id: str) -> None:
    r = await client.delete(f"/api/v1/dhcp/statics/{static_id}", headers=headers)
    assert r.status_code == 204, r.text


async def _reserved_with_aliases(
    client: AsyncClient, db: AsyncSession
) -> tuple[dict[str, str], str, DNSZone, DHCPScope, str]:
    headers, sid, zone = await _setup(client, db)
    scope = await _scope(db, sid)
    static_id = await _reserve(client, headers, scope)
    await _alias(client, headers, db, sid)
    return headers, sid, zone, scope, static_id


async def _restore(client: AsyncClient, headers: dict[str, str], rec_id: uuid.UUID):
    return await client.post(f"/api/v1/admin/trash/dns_record/{rec_id}/restore", headers=headers)


@pytest.mark.asyncio
async def test_the_freed_address_loses_the_host_and_is_not_published_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, _, static_id = await _reserved_with_aliases(client, db_session)

    await _delete(client, headers, static_id)

    row = await _row(db_session, sid)
    assert (row.status, row.hostname, row.mac_address, row.fqdn) == ("available", "", None, None)
    assert await _records(db_session, zone) == []
    assert await _missing(client, headers, sid) == []


@pytest.mark.asyncio
async def test_the_aliases_go_to_the_trash(client: AsyncClient, db_session: AsyncSession) -> None:
    headers, _, zone, _, static_id = await _reserved_with_aliases(client, db_session)

    await _delete(client, headers, static_id)

    trashed = await _records(db_session, zone, trashed=True)
    assert [r.name for r in trashed] == ["ftp", "www"]
    assert len({r.deletion_batch_id for r in trashed}) == 1
    listing = await client.get("/api/v1/admin/trash?type=dns_record", headers=headers)
    assert {i["id"] for i in listing.json()["items"]} == {str(r.id) for r in trashed}


@pytest.mark.asyncio
async def test_the_aliases_restore_only_onto_the_same_host(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, scope, static_id = await _reserved_with_aliases(client, db_session)
    await _delete(client, headers, static_id)
    rec_id = (await _records(db_session, zone, trashed=True))[0].id

    # Free.
    r = await _restore(client, headers, rec_id)
    assert r.status_code == 409, r.text

    # Given to another host.
    other = await _reserve(client, headers, scope, "nas")
    r = await _restore(client, headers, rec_id)
    assert r.status_code == 409, r.text
    assert await _records(db_session, zone, trashed=True) != []
    await _delete(client, headers, other)

    # The same host again.
    await _reserve(client, headers, scope, "PRN")
    r = await _restore(client, headers, rec_id)
    assert r.status_code == 200, r.text
    live = {rec.name: rec for rec in await _records(db_session, zone)}
    assert live["www"].value == f"prn.{zone.name}"
    assert live["ftp"].value == ADDR
    row = await _row(db_session, sid)
    assert live["www"].ip_address_id == row.id == live["ftp"].ip_address_id


@pytest.mark.asyncio
async def test_a_permanently_deleted_address_leaves_the_aliases_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, _, static_id = await _reserved_with_aliases(client, db_session)
    await _delete(client, headers, static_id)
    rec_id = (await _records(db_session, zone, trashed=True))[0].id
    ip_id = (await _row(db_session, sid)).id

    r = await client.delete(f"/api/v1/ipam/addresses/{ip_id}?permanent=true", headers=headers)
    assert r.status_code == 204, r.text

    assert len(await _records(db_session, zone, trashed=True)) == 2
    r = await _restore(client, headers, rec_id)
    assert r.status_code == 409, r.text


@pytest.mark.asyncio
async def test_an_address_handed_to_a_live_lease_is_the_leases_and_the_aliases_are_trashed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, scope, static_id = await _reserved_with_aliases(client, db_session)
    server = DHCPServer(
        name=f"kea-{uuid.uuid4().hex[:6]}",
        driver="kea",
        host="10.9.9.8",
        server_group_id=scope.group_id,
    )
    db_session.add(server)
    await db_session.flush()
    now = datetime.now(UTC)
    db_session.add(
        DHCPLease(
            server_id=server.id,
            scope_id=scope.id,
            ip_address=ADDR,
            mac_address="02:61:34:00:00:02",
            hostname="laptop",
            state="active",
            expires_at=now + timedelta(hours=1),
            last_seen_at=now,
        )
    )
    await db_session.commit()

    await _delete(client, headers, static_id)

    row = await _row(db_session, sid)
    assert (row.status, row.hostname, str(row.mac_address)) == (
        "dhcp",
        "laptop",
        "02:61:34:00:00:02",
    )
    assert len(await _records(db_session, zone, trashed=True)) == 2


@pytest.mark.asyncio
async def test_a_row_freed_before_the_fix_is_not_reported_missing_but_a_named_one_is(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, _ = await _setup(client, db_session)
    # What an earlier release left: free, the name and the client's MAC still on.
    row = IPAddress(
        subnet_id=uuid.UUID(sid),
        address=ADDR,
        status="available",
        hostname="gone",
        mac_address=MAC,
    )
    db_session.add(row)
    await db_session.commit()
    assert await _missing(client, headers, sid) == []

    # A name an operator typed on a free address is still published.
    row.mac_address = None
    await db_session.commit()
    assert await _missing(client, headers, sid) == ["gone"]


async def _limited(db: AsyncSession, permissions: list[dict]) -> dict[str, str]:
    user = User(
        username=f"u6135-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="limited",
        hashed_password=hash_password("password123"),
    )
    role = Role(name=f"role-{uuid.uuid4().hex[:8]}", permissions=permissions)
    group = Group(name=f"grp-{uuid.uuid4().hex[:8]}")
    group.roles = [role]
    user.groups = [group]
    db.add_all([role, group, user])
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.mark.asyncio
async def test_the_preview_names_the_aliases_only_to_a_record_reader(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _, zone, _, static_id = await _reserved_with_aliases(client, db_session)
    url = f"/api/v1/dhcp/statics/{static_id}/delete-preview"
    zone_name = zone.name.rstrip(".")

    r = await client.get(url, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["alias_count"] == 2
    assert [a["fqdn"] for a in r.json()["aliases"]] == [f"ftp.{zone_name}", f"www.{zone_name}"]

    dhcp_only = await _limited(db_session, [{"action": "read", "resource_type": "dhcp_static"}])
    r = await client.get(url, headers=dhcp_only)
    assert r.status_code == 200, r.text
    assert r.json() == {"alias_count": 2, "aliases": []}


@pytest.mark.asyncio
async def test_the_scope_delete_previews_count_the_aliases(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _, _, scope, _ = await _reserved_with_aliases(client, db_session)

    r = await client.get(f"/api/v1/dhcp/scopes/{scope.id}/delete-preview", headers=headers)
    assert r.status_code == 200, r.text
    assert r.json() == {"alias_count": 2}

    user = (await db_session.execute(select(User).limit(1))).scalar_one()
    operation = get_operation("delete_scope")
    assert operation is not None
    for permanent, words in ((False, "kept until the Trash purge"), (True, "deleted for good")):
        preview = await operation.preview(
            db_session, user, DeleteScopeArgs(scope_id=scope.id, permanent=permanent)
        )
        assert "2 DNS aliases" in preview.preview_text and words in preview.preview_text
