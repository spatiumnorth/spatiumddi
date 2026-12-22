"""A CNAME alias follows its address's name (#6028).

The alias stored the name it was added under. A rename moved the A and PTR and
left the alias behind: NXDOMAIN at once, and the address of another machine as
soon as one took the old name. Sync DNS reported no drift.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dhcp import DHCPScope, DHCPServerGroup
from app.models.dns import DNSRecord, DNSRecordOp, DNSZone
from app.models.ipam import IPAddress, Subnet
from app.services.dns.ddns import apply_ddns_for_lease
from tests.test_ddns_lease_rename_1618 import _setup as _ddns_subnet
from tests.test_ipam_alias_cname_exclusive_2080 import _alloc, _setup

ADDR = "10.98.5.31"


async def _aliased(
    client: AsyncClient, headers: dict[str, str], sid: str, *, host: str = "h1", addr: str = ADDR
) -> str:
    r = await _alloc(
        client,
        headers,
        sid,
        addr,
        host,
        aliases=[{"name": "www", "record_type": "CNAME"}, {"name": "ftp", "record_type": "A"}],
    )
    assert r.status_code == 201, r.text
    return str(r.json()["id"])


async def _record(db: AsyncSession, zone_id: uuid.UUID, name: str) -> DNSRecord | None:
    return (
        await db.execute(
            select(DNSRecord)
            .where(DNSRecord.zone_id == zone_id, DNSRecord.name == name)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()


async def _value(db: AsyncSession, zone_id: uuid.UUID, name: str) -> str | None:
    rec = await _record(db, zone_id, name)
    return rec.value if rec else None


async def _ops(db: AsyncSession, zone_id: uuid.UUID, name: str) -> list[tuple[str, str]]:
    rows = (
        await db.execute(
            select(DNSRecordOp)
            .where(DNSRecordOp.zone_id == zone_id)
            .order_by(DNSRecordOp.created_at)
        )
    ).scalars()
    return [(r.op, r.record["value"]) for r in rows if r.record.get("name") == name]


async def _put(client: AsyncClient, headers: dict[str, str], ip_id: str, **body: object) -> None:
    r = await client.put(f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json=body)
    assert r.status_code == 200, r.text


async def _preview(client: AsyncClient, headers: dict[str, str], sid: str) -> list[dict]:
    r = await client.get(f"/api/v1/ipam/subnets/{sid}/dns-sync/preview", headers=headers)
    assert r.status_code == 200, r.text
    return [m for m in r.json()["mismatched"] if m["record_type"] == "CNAME"]


def _fqdn(host: str, zone: DNSZone) -> str:
    return f"{host}.{zone.name.rstrip('.')}."


@pytest.mark.asyncio
async def test_a_rename_repoints_the_cname_and_queues_the_update(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone = await _setup(client, db_session)
    ip_id = await _aliased(client, headers, sid)

    await _put(client, headers, ip_id, hostname="H2")

    assert await _value(db_session, zone.id, "www") == _fqdn("h2", zone)
    assert (await _ops(db_session, zone.id, "www"))[-1] == ("update", _fqdn("h2", zone))
    # The A alias holds the address, not the name.
    assert await _value(db_session, zone.id, "ftp") == ADDR
    assert await _preview(client, headers, sid) == []

    # Another machine takes the old name: the alias does not lead there.
    r = await _alloc(client, headers, sid, "10.98.5.32", "h1")
    assert r.status_code == 201, r.text
    assert await _value(db_session, zone.id, "www") == _fqdn("h2", zone)


@pytest.mark.asyncio
async def test_a_reservation_rename_repoints_the_cname(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone = await _setup(client, db_session)
    grp = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db_session.add(grp)
    await db_session.flush()
    scope = DHCPScope(group_id=grp.id, subnet_id=uuid.UUID(sid), is_active=True)
    db_session.add(scope)
    await db_session.commit()
    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/statics",
        headers=headers,
        json={"ip_address": ADDR, "mac_address": "02:60:01:02:0a:0b", "hostname": "prn"},
    )
    assert r.status_code == 201, r.text
    static_id = r.json()["id"]
    row = (await client.get(f"/api/v1/ipam/subnets/{sid}/addresses", headers=headers)).json()
    ip_id = next(a["id"] for a in row if a["address"] == ADDR)
    r = await client.post(
        f"/api/v1/ipam/addresses/{ip_id}/aliases",
        headers=headers,
        json={"name": "www", "record_type": "CNAME"},
    )
    assert r.status_code == 201, r.text

    r = await client.put(
        f"/api/v1/dhcp/statics/{static_id}", headers=headers, json={"hostname": "prn-new"}
    )
    assert r.status_code == 200, r.text

    assert await _value(db_session, zone.id, "www") == _fqdn("prn-new", zone)


@pytest.mark.asyncio
async def test_a_zone_change_repoints_the_cname(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone = await _setup(client, db_session)
    other = DNSZone(
        group_id=zone.group_id,
        name=f"m{uuid.uuid4().hex[:6]}.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
    )
    db_session.add(other)
    await db_session.commit()
    ip_id = await _aliased(client, headers, sid)

    await _put(client, headers, ip_id, dns_zone_id=str(other.id))

    # The alias stays where it is and names the host where it now lives.
    assert await _value(db_session, zone.id, "www") == _fqdn("h1", other)
    assert await _preview(client, headers, sid) == []


@pytest.mark.asyncio
async def test_an_alias_an_operator_pointed_elsewhere_is_left_alone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone = await _setup(client, db_session)
    ip_id = await _aliased(client, headers, sid)
    rec = await _record(db_session, zone.id, "www")
    assert rec is not None
    r = await client.put(
        f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/records/{rec.id}",
        headers=headers,
        json={"value": "cdn.elsewhere.example."},
    )
    assert r.status_code == 200, r.text

    await _put(client, headers, ip_id, hostname="h2")

    assert await _value(db_session, zone.id, "www") == "cdn.elsewhere.example."
    assert await _preview(client, headers, sid) == []


async def _leave_behind(db: AsyncSession, zone: DNSZone, value: str) -> uuid.UUID:
    """The state an install renamed before this fix is in."""
    rec = await _record(db, zone.id, "www")
    assert rec is not None
    rec.value = value
    rec_id = rec.id
    await db.commit()
    return rec_id


@pytest.mark.asyncio
async def test_sync_dns_reports_and_repairs_an_alias_left_behind(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone = await _setup(client, db_session)
    await _aliased(client, headers, sid)
    rec_id = await _leave_behind(db_session, zone, _fqdn("oldname", zone))

    (item,) = await _preview(client, headers, sid)
    assert (item["record_id"], item["current_value"], item["expected_value"]) == (
        str(rec_id),
        _fqdn("oldname", zone),
        _fqdn("h1", zone),
    )
    summary = await client.get(f"/api/v1/ipam/subnets/{sid}/dns-sync/summary", headers=headers)
    assert summary.json()["mismatched"] == 1

    # Unticked, it stays.
    url = f"/api/v1/ipam/subnets/{sid}/dns-sync/commit"
    r = await client.post(url, headers=headers, json={"update_record_ids": []})
    assert r.status_code == 200, r.text
    assert await _value(db_session, zone.id, "www") == _fqdn("oldname", zone)

    r = await client.post(url, headers=headers, json={"update_record_ids": [str(rec_id)]})
    assert r.status_code == 200, r.text
    assert r.json()["updated"] == 1 and r.json()["errors"] == []
    assert await _value(db_session, zone.id, "www") == _fqdn("h1", zone)
    assert await _preview(client, headers, sid) == []


@pytest.mark.asyncio
async def test_clearing_the_hostname_trashes_the_aliases_and_naming_brings_them_back(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone = await _setup(client, db_session)
    ip_id = await _aliased(client, headers, sid)

    await _put(client, headers, ip_id, hostname="")

    assert await _record(db_session, zone.id, "www") is None
    assert (await _ops(db_session, zone.id, "www"))[-1][0] == "delete"
    logged = await db_session.execute(
        select(AuditLog.resource_display).where(AuditLog.action == "soft_delete")
    )
    assert len(logged.scalars().all()) == 2
    trash = await client.get("/api/v1/admin/trash?type=dns_record", headers=headers)
    assert "www" in trash.text

    await _put(client, headers, ip_id, hostname="h3")

    assert await _value(db_session, zone.id, "www") == _fqdn("h3", zone)
    assert await _value(db_session, zone.id, "ftp") == ADDR


@pytest.mark.asyncio
async def test_a_background_sync_of_a_nameless_address_trashes_the_cname_only(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A reservation or an importer can leave the row nameless without the PUT."""
    from app.api.v1.ipam.router import _sync_dns_record
    from app.models.ipam import IPAddress

    headers, sid, zone = await _setup(client, db_session)
    ip_id = await _aliased(client, headers, sid)
    db_session.expire_all()
    ip = await db_session.get(IPAddress, uuid.UUID(ip_id))
    subnet = await db_session.get(Subnet, uuid.UUID(sid))
    assert ip is not None and subnet is not None
    ip.hostname = ""

    await _sync_dns_record(db_session, ip, subnet, action="update")
    await db_session.commit()

    assert await _record(db_session, zone.id, "www") is None
    assert await _value(db_session, zone.id, "ftp") == ADDR


@pytest.mark.asyncio
async def test_a_cname_cannot_be_restored_by_hand_while_the_address_has_no_name(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Restored then, it would carry the name the address gave up, and answer for
    whatever machine takes that name next."""
    headers, sid, zone = await _setup(client, db_session)
    ip_id = await _aliased(client, headers, sid)
    rec = await _record(db_session, zone.id, "www")
    assert rec is not None
    rec_id = rec.id
    await _put(client, headers, ip_id, hostname="")

    r = await client.post(f"/api/v1/admin/trash/dns_record/{rec_id}/restore", headers=headers)

    assert r.status_code == 409, r.text
    assert "has no name" in r.json()["detail"]
    assert await _value(db_session, zone.id, "www") is None

    # Naming it is the way back.
    await _put(client, headers, ip_id, hostname="h2")
    assert await _value(db_session, zone.id, "www") == _fqdn("h2", zone)


@pytest.mark.asyncio
async def test_an_import_that_renames_and_a_bulk_zone_change_repoint_the_cname(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone = await _setup(client, db_session)
    ip_id = await _aliased(client, headers, sid)

    r = await client.post(
        "/api/v1/ipam/import/addresses/commit",
        headers=headers,
        data={"subnet_id": sid, "strategy": "overwrite"},
        files={"file": ("a.csv", f"address,hostname\n{ADDR},h-imported\n", "text/csv")},
    )
    assert r.status_code == 200, r.text
    assert await _value(db_session, zone.id, "www") == _fqdn("h-imported", zone)

    other = DNSZone(
        group_id=zone.group_id,
        name=f"o{uuid.uuid4().hex[:6]}.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
    )
    db_session.add(other)
    await db_session.commit()
    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=headers,
        json={"ip_ids": [ip_id], "changes": {"dns_zone_id": str(other.id)}},
    )
    assert r.status_code == 200, r.text
    # The alias stays in its zone and names the host where it now lives.
    assert await _value(db_session, zone.id, "www") == _fqdn("h-imported", other)


@pytest.mark.asyncio
async def test_a_lease_that_renames_its_client_repoints_the_cname(db_session: AsyncSession) -> None:
    _server, subnet, zone, ip = await _ddns_subnet(db_session, 87)
    row = IPAddress(subnet_id=subnet.id, address=ip, status="dhcp", auto_from_lease=True)
    db_session.add(row)
    await db_session.flush()
    assert await apply_ddns_for_lease(
        db_session, subnet=subnet, ipam_row=row, client_hostname="lap-a"
    )
    db_session.add(
        DNSRecord(
            zone_id=zone.id,
            name="www",
            fqdn=_fqdn("www", zone),
            record_type="CNAME",
            value=_fqdn("lap-a", zone),
            auto_generated=True,
            ip_alias=True,
            ip_address_id=row.id,
        )
    )
    row.hostname = "lap-b"  # what the lease ingest stamps before its DDNS runs
    await db_session.commit()

    assert await apply_ddns_for_lease(
        db_session, subnet=subnet, ipam_row=row, client_hostname="lap-b"
    )
    await db_session.commit()

    assert await _value(db_session, zone.id, "www") == _fqdn("lap-b", zone)


# ── The address takes the name of its own CNAME alias ──────────────────────


async def _cam(
    client: AsyncClient, db: AsyncSession
) -> tuple[dict[str, str], str, DNSZone, str, DHCPScope]:
    """``cam-12`` with the CNAME aliases ``door-12`` and ``www``, in a subnet
    that has a DHCP scope."""
    headers, sid, zone = await _setup(client, db)
    db.add(
        DNSZone(
            group_id=zone.group_id,
            name="5.98.10.in-addr.arpa.",
            zone_type="primary",
            kind="reverse",
            primary_ns="ns1.example.",
            admin_email="admin.example.",
        )
    )
    await db.commit()
    r = await _alloc(
        client,
        headers,
        sid,
        ADDR,
        "cam-12",
        aliases=[
            {"name": "door-12", "record_type": "CNAME"},
            {"name": "www", "record_type": "CNAME"},
        ],
    )
    assert r.status_code == 201, r.text
    grp = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add(grp)
    await db.flush()
    scope = DHCPScope(group_id=grp.id, subnet_id=uuid.UUID(sid), is_active=True)
    db.add(scope)
    await db.commit()
    return headers, sid, zone, str(r.json()["id"]), scope


async def _served(db: AsyncSession, ip_id: str) -> set[tuple[str, str]]:
    """``(type, name-or-value)`` of the address's live records."""
    rows = (
        await db.execute(
            select(DNSRecord)
            .where(DNSRecord.ip_address_id == uuid.UUID(ip_id))
            .execution_options(populate_existing=True)
        )
    ).scalars()
    return {(r.record_type, r.value if r.record_type == "PTR" else r.name) for r in rows}


async def _op_count(db: AsyncSession) -> int:
    return len((await db.execute(select(DNSRecordOp.id))).all())


@pytest.mark.asyncio
async def test_a_reservation_cannot_take_the_name_of_its_addresss_own_alias(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, ip_id, scope = await _cam(client, db_session)
    create = f"/api/v1/dhcp/scopes/{scope.id}/statics"
    mac = "02:60:01:02:0a:0b"
    edit = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json={"hostname": "door-12"}
    )
    assert edit.status_code == 409, edit.text
    before, ops = await _served(db_session, ip_id), await _op_count(db_session)

    r = await client.post(
        create,
        headers=headers,
        json={"ip_address": ADDR, "mac_address": mac, "hostname": "Door-12"},
    )
    assert r.status_code == 409, r.text
    assert (await client.get(create, headers=headers)).json() == []

    # A reservation moved onto the address, carrying the alias's name.
    r = await client.post(
        create,
        headers=headers,
        json={
            "ip_address": "10.98.5.40",
            "mac_address": "02:60:01:02:0a:0c",
            "hostname": "door-12",
        },
    )
    assert r.status_code == 201, r.text
    moved = f"/api/v1/dhcp/statics/{r.json()['id']}"
    r = await client.put(moved, headers=headers, json={"ip_address": ADDR})
    assert r.status_code == 409, r.text
    assert await _served(db_session, ip_id) == before
    assert (await client.delete(moved, headers=headers)).status_code == 204

    r = await client.post(
        create, headers=headers, json={"ip_address": ADDR, "mac_address": mac, "hostname": "cam-12"}
    )
    assert r.status_code == 201, r.text
    static_url = f"/api/v1/dhcp/statics/{r.json()['id']}"
    before, ops = await _served(db_session, ip_id), await _op_count(db_session)

    r = await client.put(static_url, headers=headers, json={"hostname": "door-12"})

    assert r.status_code == 409, r.text
    assert r.json()["detail"] == edit.json()["detail"]
    assert await _served(db_session, ip_id) == before
    assert await _op_count(db_session) == ops
    (static,) = (await client.get(create, headers=headers)).json()
    assert static["hostname"] == "cam-12"


@pytest.mark.asyncio
async def test_the_copilot_reservation_is_refused_the_same_name(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from fastapi import HTTPException

    from app.models.auth import User
    from app.services.ai.operations import CreateDHCPStaticArgs, _apply_create_dhcp_static

    _headers, _sid, _zone, ip_id, scope = await _cam(client, db_session)
    user = (await db_session.execute(select(User).where(User.is_superadmin))).scalars().first()
    assert user is not None
    before = await _served(db_session, ip_id)

    with pytest.raises(HTTPException) as refused:
        await _apply_create_dhcp_static(
            db_session,
            user,
            CreateDHCPStaticArgs(
                scope_id=str(scope.id),
                ip_address=ADDR,
                mac_address="02:60:01:02:0a:0b",
                hostname="door-12",
            ),
        )
    assert refused.value.status_code == 409
    await db_session.rollback()
    assert await _served(db_session, ip_id) == before


@pytest.mark.asyncio
async def test_a_sync_that_cannot_ask_publishes_the_host_in_the_aliass_place(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A DHCP import, pull or cutover writes the reservation and mirrors it."""
    from app.models.dhcp import DHCPStaticAssignment
    from app.services.dhcp.static_ipam import upsert_ipam_for_static

    headers, _sid, zone, ip_id, scope = await _cam(client, db_session)
    static = DHCPStaticAssignment(
        scope_id=scope.id,
        ip_address=ADDR,
        mac_address="02:60:01:02:0a:0b",
        hostname="door-12",
    )
    db_session.add(static)
    await db_session.flush()
    warnings: list[str] = []

    await upsert_ipam_for_static(db_session, scope, static, warnings=warnings)
    await db_session.commit()

    ptr = ("PTR", _fqdn("door-12", zone))
    assert await _served(db_session, ip_id) == {("A", "door-12"), ("CNAME", "www"), ptr}
    assert await _value(db_session, zone.id, "www") == _fqdn("door-12", zone)
    assert [op for op, _ in await _ops(db_session, zone.id, "door-12")][-2:] == ["delete", "create"]
    (warning,) = warnings
    assert "door-12" in warning and "Trash" in warning

    # The withdrawn alias cannot come back beside the host record.
    trashed = (
        await db_session.execute(
            select(DNSRecord.id)
            .where(DNSRecord.record_type == "CNAME", DNSRecord.name == "door-12")
            .execution_options(include_deleted=True)
        )
    ).scalar_one()
    r = await client.post(f"/api/v1/admin/trash/dns_record/{trashed}/restore", headers=headers)
    assert r.status_code == 409, r.text


@pytest.mark.asyncio
async def test_an_import_onto_the_aliass_name_publishes_the_host_and_says_so(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, ip_id, _scope = await _cam(client, db_session)

    r = await client.post(
        "/api/v1/ipam/import/addresses/commit",
        headers=headers,
        data={"subnet_id": sid, "strategy": "overwrite"},
        # A second row syncs after the withdrawal, in the same transaction.
        files={
            "file": ("a.csv", f"address,hostname\n{ADDR},door-12\n10.98.5.60,late\n", "text/csv")
        },
    )

    assert r.status_code == 200, r.text
    assert any("door-12" in e and "Trash" in e for e in r.json()["errors"]), r.text
    assert await _served(db_session, ip_id) == {
        ("A", "door-12"),
        ("CNAME", "www"),
        ("PTR", _fqdn("door-12", zone)),
    }

    # Nor does it block orphaning the address and restoring it.
    r = await client.delete(f"/api/v1/ipam/addresses/{ip_id}", headers=headers)
    assert r.status_code == 204, r.text
    await _put(client, headers, ip_id, status="allocated")
    assert await _value(db_session, zone.id, "www") == _fqdn("door-12", zone)


@pytest.mark.asyncio
async def test_a_lease_named_after_its_own_alias_stays_published(db_session: AsyncSession) -> None:
    _server, subnet, zone, ip = await _ddns_subnet(db_session, 88)
    row = IPAddress(subnet_id=subnet.id, address=ip, status="dhcp", auto_from_lease=True)
    db_session.add(row)
    await db_session.flush()
    assert await apply_ddns_for_lease(
        db_session, subnet=subnet, ipam_row=row, client_hostname="lap-a"
    )
    db_session.add(
        DNSRecord(
            zone_id=zone.id,
            name="door",
            fqdn=_fqdn("door", zone),
            record_type="CNAME",
            value=_fqdn("lap-a", zone),
            auto_generated=True,
            ip_alias=True,
            ip_address_id=row.id,
        )
    )
    row.hostname = "door"
    await db_session.commit()

    assert await apply_ddns_for_lease(
        db_session, subnet=subnet, ipam_row=row, client_hostname="door"
    )
    await db_session.commit()

    assert await _served(db_session, str(row.id)) == {
        ("A", "door"),
        ("PTR", _fqdn("door", zone)),
    }


@pytest.mark.asyncio
async def test_an_alias_cannot_be_added_at_the_addresss_own_name(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _sid, _zone, ip_id, _scope = await _cam(client, db_session)

    r = await client.post(
        f"/api/v1/ipam/addresses/{ip_id}/aliases",
        headers=headers,
        json={"name": "CAM-12", "record_type": "CNAME"},
    )

    assert r.status_code == 409, r.text
