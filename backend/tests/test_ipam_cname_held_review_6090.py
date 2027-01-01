"""The held state of #6090 over time, and the doors the first tests left out."""

from __future__ import annotations

import uuid

import pytest
from fastapi import HTTPException
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import User
from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPAddress, Subnet
from tests.test_ipam_alias_cname_exclusive_2080 import _alloc, _setup
from tests.test_ipam_alias_follows_rename_6028 import (
    ADDR,
    _cam,
    _fqdn,
    _served,
    _value,
)
from tests.test_ipam_cname_held_name_6090 import _cname, _held, _import, _offered, _preview


async def _zone(db: AsyncSession, like: DNSZone) -> DNSZone:
    zone = DNSZone(
        group_id=like.group_id,
        name=f"x{uuid.uuid4().hex[:6]}.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
    )
    db.add(zone)
    await db.commit()
    return zone


async def _in_zones(db: AsyncSession, ip_id: str) -> set[tuple[str, uuid.UUID]]:
    rows = (
        await db.execute(
            select(DNSRecord)
            .where(DNSRecord.ip_address_id == uuid.UUID(ip_id), DNSRecord.record_type == "A")
            .where(DNSRecord.ip_alias.is_(False))
            .execution_options(populate_existing=True)
        )
    ).scalars()
    return {(r.name, r.zone_id) for r in rows}


async def _put(client: AsyncClient, headers: dict[str, str], ip_id: str, **body: object) -> None:
    r = await client.put(f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json=body)
    assert r.status_code == 200, r.text


async def _bulk_zone(
    client: AsyncClient, headers: dict[str, str], ip_id: str, zone: DNSZone
) -> list[str]:
    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=headers,
        json={"ip_ids": [ip_id], "changes": {"dns_zone_id": str(zone.id)}},
    )
    assert r.status_code == 200, r.text
    return list(r.json()["warnings"])


async def _with_extra(
    client: AsyncClient, db: AsyncSession
) -> tuple[dict[str, str], str, DNSZone, DNSZone, str]:
    """``cam-12`` published in its subnet's zone and in one additional zone."""
    headers, sid, zone, ip_id, _scope = await _cam(client, db)
    extra = await _zone(db, zone)
    await _put(client, headers, ip_id, extra_zone_ids=[str(extra.id)], force=True)
    assert await _in_zones(db, ip_id) == {("cam-12", zone.id), ("cam-12", extra.id)}
    return headers, sid, zone, extra, ip_id


@pytest.mark.asyncio
async def test_an_additional_zone_keeps_its_old_name_and_says_so(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, extra, ip_id = await _with_extra(client, db_session)
    db_session.add(_cname(extra, "new"))
    # An alias in that zone on the name the zone still serves.
    db_session.add(
        DNSRecord(
            zone_id=extra.id,
            name="xa",
            fqdn=f"xa.{extra.name[:-1]}",
            record_type="CNAME",
            value=_fqdn("cam-12", extra),
            auto_generated=True,
            ip_alias=True,
            ip_address_id=uuid.UUID(ip_id),
        )
    )
    await db_session.commit()

    refused = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json={"hostname": "new"}
    )
    assert refused.status_code == 409, refused.text

    result = await _import(client, headers, sid, f"{ADDR},new\n")

    assert any("holds a CNAME" in e for e in result["errors"]), result
    assert await _in_zones(db_session, ip_id) == {("new", zone.id), ("cam-12", extra.id)}
    assert await _value(db_session, extra.id, "xa") == _fqdn("cam-12", extra)
    report = await _preview(client, headers, sid)
    (blocked,) = report["blocked"]
    assert blocked["zone_id"] == str(extra.id)
    assert blocked["published_name"] == _fqdn("cam-12", extra)[:-1]
    # Nothing is offered that an Apply would leave undone.
    assert _offered(report, ip_id) == []

    r = await client.delete(f"/api/v1/ipam/addresses/{ip_id}?permanent=true", headers=headers)
    assert r.status_code == 204, r.text
    assert await _served(db_session, ip_id) == set()


@pytest.mark.asyncio
async def test_a_held_address_leaves_an_additional_zone_it_is_removed_from(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, extra, ip_id = await _with_extra(client, db_session)
    db_session.add(_cname(zone, "held"))
    await db_session.commit()
    await _import(client, headers, sid, f"{ADDR},held\n")
    assert await _in_zones(db_session, ip_id) == {("cam-12", zone.id), ("cam-12", extra.id)}

    await _put(client, headers, ip_id, extra_zone_ids=[])

    assert await _in_zones(db_session, ip_id) == {("cam-12", zone.id)}


@pytest.mark.asyncio
async def test_a_held_address_renamed_again_moves_everything_and_back(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, ip_id, _scope, before = await _held(client, db_session)
    await _import(client, headers, sid, f"{ADDR},held\n")

    await _import(client, headers, sid, f"{ADDR},cam-12\n")
    assert await _served(db_session, ip_id) == before
    assert (await _preview(client, headers, sid))["blocked"] == []

    await _import(client, headers, sid, f"{ADDR},held\n")
    await _put(client, headers, ip_id, hostname="third")
    assert await _served(db_session, ip_id) == {
        ("A", "third"),
        ("CNAME", "door-12"),
        ("CNAME", "www"),
        ("PTR", _fqdn("third", zone)),
    }
    assert await _value(db_session, zone.id, "www") == _fqdn("third", zone)


@pytest.mark.asyncio
async def test_an_alias_added_to_a_held_address_names_what_is_published(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, ip_id, _scope, _before = await _held(client, db_session)
    await _import(client, headers, sid, f"{ADDR},held\n")

    r = await client.post(
        f"/api/v1/ipam/addresses/{ip_id}/aliases",
        headers=headers,
        json={"name": "extra", "record_type": "CNAME"},
    )

    assert r.status_code == 201, r.text
    # Not at ``held``, which is a CNAME to somebody else.
    assert await _value(db_session, zone.id, "extra") == _fqdn("cam-12", zone)


@pytest.mark.asyncio
async def test_a_held_bulk_zone_change_then_delete_and_orphan_restore(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _sid, zone, ip_id, _scope, _before = await _held(client, db_session)
    other = await _zone(db_session, zone)
    db_session.add(_cname(other, "cam-12"))
    await db_session.commit()
    (warning,) = await _bulk_zone(client, headers, ip_id, other)
    assert "holds a CNAME" in warning

    # An alias added now lands in the new zone and names the old records.
    r = await client.post(
        f"/api/v1/ipam/addresses/{ip_id}/aliases",
        headers=headers,
        json={"name": "extra", "record_type": "CNAME"},
    )
    assert r.status_code == 201, r.text
    assert await _value(db_session, other.id, "extra") == _fqdn("cam-12", zone)

    # (Removed again: orphaning with aliases in two zones locks them out of
    # order, which is not this change's doing.)
    alias = await db_session.scalar(select(DNSRecord.id).where(DNSRecord.name == "extra"))
    r = await client.delete(f"/api/v1/ipam/addresses/{ip_id}/aliases/{alias}", headers=headers)
    assert r.status_code == 204, r.text

    # Orphaned: everything goes. Brought back under a free name: it is in the
    # zone that was asked for.
    r = await client.delete(f"/api/v1/ipam/addresses/{ip_id}", headers=headers)
    assert r.status_code == 204, r.text
    assert await _served(db_session, ip_id) == set()
    back = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json={"status": "allocated"}
    )
    assert back.status_code == 409, back.text
    await _put(client, headers, ip_id, status="allocated", hostname="third")
    assert await _in_zones(db_session, ip_id) == {("third", other.id)}
    assert ("PTR", _fqdn("third", other)) in await _served(db_session, ip_id)

    r = await client.delete(f"/api/v1/ipam/addresses/{ip_id}?permanent=true", headers=headers)
    assert r.status_code == 204, r.text
    assert await _served(db_session, ip_id) == set()


@pytest.mark.asyncio
async def test_deleting_a_held_address_removes_the_records_of_the_old_zone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _sid, zone, ip_id, _scope, _before = await _held(client, db_session)
    other = await _zone(db_session, zone)
    db_session.add(_cname(other, "cam-12"))
    await db_session.commit()
    await _bulk_zone(client, headers, ip_id, other)

    r = await client.delete(f"/api/v1/ipam/addresses/{ip_id}?permanent=true", headers=headers)

    assert r.status_code == 204, r.text
    assert await _served(db_session, ip_id) == set()


@pytest.mark.asyncio
async def test_a_ptr_with_no_host_record_of_its_own_is_kept(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The A alias serves the address's own name, so there is only the PTR."""
    headers, sid, zone, _ip_id, _scope, _before = await _held(client, db_session)
    r = await _alloc(client, headers, sid, "10.98.5.50", "own")
    assert r.status_code == 201, r.text
    ip_id = str(r.json()["id"])
    host = (
        await db_session.execute(
            select(DNSRecord).where(
                DNSRecord.ip_address_id == uuid.UUID(ip_id), DNSRecord.record_type == "A"
            )
        )
    ).scalar_one()
    host.ip_alias = True
    row = await db_session.get(IPAddress, uuid.UUID(ip_id))
    assert row is not None
    row.dns_record_id = None
    await db_session.commit()

    await _import(client, headers, sid, "10.98.5.50,held\n")

    assert ("PTR", _fqdn("own", zone)) in await _served(db_session, ip_id)


@pytest.mark.asyncio
async def test_an_unpublished_held_address_takes_another_additional_zone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, _ip_id, _scope, _before = await _held(client, db_session)
    await _import(client, headers, sid, "10.98.5.61,held\n")
    listed = (await client.get(f"/api/v1/ipam/subnets/{sid}/addresses", headers=headers)).json()
    ip_id = next(a["id"] for a in listed if a["address"] == "10.98.5.61")
    other = await _zone(db_session, zone)

    await _put(client, headers, ip_id, hostname="held", description="x")
    await _put(client, headers, ip_id, extra_zone_ids=[str(other.id)], force=True)


@pytest.mark.asyncio
async def test_what_does_not_count_as_a_cname_at_the_name(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from datetime import UTC, datetime

    headers, sid, zone, _ip_id, _scope, _before = await _held(client, db_session)
    elsewhere = await _zone(db_session, zone)
    trashed = _cname(zone, "gone")
    trashed.deleted_at = datetime.now(UTC)
    trashed.deletion_batch_id = uuid.uuid4()
    db_session.add_all([trashed, _cname(zone, "*"), _cname(elsewhere, "far"), _cname(zone, "deep")])
    await db_session.commit()

    for n, host in enumerate(("gone", "anything", "far", "a.deep", "heldx")):
        r = await _alloc(client, headers, sid, f"10.98.5.{80 + n}", host)
        assert r.status_code == 201, f"{host}: {r.text}"
    for host in ("HELD", "Held"):
        r = await _alloc(client, headers, sid, "10.98.5.90", host)
        assert r.status_code == 409, f"{host}: {r.text}"


@pytest.mark.asyncio
@pytest.mark.parametrize("on_collision", ["skip", "abort"])
async def test_the_bulk_allocate_commit_creates_nothing_at_a_cname_name(
    client: AsyncClient, db_session: AsyncSession, on_collision: str
) -> None:
    headers, sid, _zone_, _ip_id, _scope, _before = await _held(client, db_session)

    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/bulk-allocate",
        headers=headers,
        json={
            "range_start": "10.98.5.70",
            "range_end": "10.98.5.70",
            "hostname_template": "held",
            "on_collision": on_collision,
        },
    )

    assert r.status_code == (409 if on_collision == "abort" else 200), r.text
    listed = (await client.get(f"/api/v1/ipam/subnets/{sid}/addresses", headers=headers)).json()
    assert "10.98.5.70" not in {a["address"] for a in listed}


async def _admin(db: AsyncSession) -> User:
    user = (await db.execute(select(User).where(User.is_superadmin))).scalars().first()
    assert user is not None
    return user


@pytest.mark.asyncio
async def test_the_copilot_doors_refuse_a_foreign_cname(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.services.ai.operations import (
        CreateDHCPStaticArgs,
        CreateIPAddressArgs,
        _apply_create_dhcp_static,
        _apply_create_ip_address,
    )

    _headers, sid, _zone_, ip_id, scope, before = await _held(client, db_session)
    user = await _admin(db_session)
    scope_id, subnet_id = str(scope.id), uuid.UUID(sid)

    with pytest.raises(HTTPException) as static:
        await _apply_create_dhcp_static(
            db_session,
            user,
            CreateDHCPStaticArgs(
                scope_id=scope_id,
                ip_address=ADDR,
                mac_address="02:60:01:02:0a:0b",
                hostname="held",
            ),
        )
    assert static.value.status_code == 409
    # The portal requester reads this one: no zone, no target.
    safe = static.value.requester_text  # type: ignore[attr-defined]
    assert "CNAME" in safe and "elsewhere" not in safe and ".example" not in safe
    await db_session.rollback()

    user = await _admin(db_session)
    assert await db_session.get(Subnet, subnet_id) is not None
    with pytest.raises(HTTPException) as named:
        await _apply_create_ip_address(
            db_session,
            user,
            CreateIPAddressArgs(subnet_id=str(subnet_id), address="10.98.5.95", hostname="held"),
        )
    assert named.value.status_code == 409
    await db_session.rollback()
    assert await _served(db_session, ip_id) == before
    row = await db_session.scalar(select(IPAddress).where(IPAddress.address == "10.98.5.95"))
    assert row is None


@pytest.mark.asyncio
async def test_a_reservation_restored_from_the_trash_reports_the_cname(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, ip_id, scope = await _cam(client, db_session)
    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/statics",
        headers=headers,
        json={"ip_address": "10.98.5.44", "mac_address": "02:60:01:02:0a:0d", "hostname": "prn"},
    )
    assert r.status_code == 201, r.text
    r = await client.delete(f"/api/v1/dhcp/scopes/{scope.id}", headers=headers)
    assert r.status_code == 204, r.text
    db_session.add(_cname(zone, "prn"))
    await db_session.commit()

    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scope.id}/restore", headers=headers)

    assert r.status_code == 200, r.text
    assert any("holds a CNAME" in w for w in r.json()["warnings"]), r.text
    listed = (await client.get(f"/api/v1/ipam/subnets/{sid}/addresses", headers=headers)).json()
    new_id = next(a["id"] for a in listed if a["address"] == "10.98.5.44")
    assert await _served(db_session, new_id) == set()


@pytest.mark.asyncio
async def test_removing_a_held_reservation_gives_the_address_back(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.models.dhcp import DHCPStaticAssignment
    from app.services.dhcp.static_ipam import upsert_ipam_for_static

    headers, _sid, _zone_, ip_id, scope, before = await _held(client, db_session)
    static = DHCPStaticAssignment(
        scope_id=scope.id, ip_address=ADDR, mac_address="02:60:01:02:0a:0b", hostname="held"
    )
    db_session.add(static)
    await db_session.flush()
    await upsert_ipam_for_static(db_session, scope, static)
    await db_session.commit()
    assert await _served(db_session, ip_id) == before

    # Held, and every other field of the reservation still saves.
    r = await client.put(
        f"/api/v1/dhcp/statics/{static.id}",
        headers=headers,
        json={"hostname": "held", "ip_address": ADDR, "description": "x"},
    )
    assert r.status_code == 200, r.text
    r = await client.delete(f"/api/v1/dhcp/statics/{static.id}", headers=headers)
    assert r.status_code == 204, r.text

    # #6488: the reservation took over a hand allocation, which is given back
    # with what it served, and nothing of the reservation's beside it.
    assert await _served(db_session, ip_id) == before


@pytest.mark.asyncio
async def test_an_expired_lease_on_a_held_name_leaves_no_record(db_session: AsyncSession) -> None:
    from app.services.dns.ddns import apply_ddns_for_lease, revoke_ddns_for_lease
    from tests.test_ddns_lease_rename_1618 import _setup as _ddns_subnet

    _server, subnet, zone, ip = await _ddns_subnet(db_session, 91)
    row = IPAddress(subnet_id=subnet.id, address=ip, status="dhcp", auto_from_lease=True)
    db_session.add(row)
    await db_session.flush()
    await apply_ddns_for_lease(db_session, subnet=subnet, ipam_row=row, client_hostname="lap-a")
    db_session.add(_cname(zone, "held"))
    await db_session.commit()
    await apply_ddns_for_lease(db_session, subnet=subnet, ipam_row=row, client_hostname="held")
    await db_session.commit()

    await revoke_ddns_for_lease(db_session, subnet=subnet, ipam_row=row)
    await db_session.commit()

    assert await _served(db_session, str(row.id)) == set()


@pytest.mark.asyncio
async def test_an_ipv6_name_held_by_a_cname_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone = await _setup(client, db_session, "fd00:60::/48", "fd00:60:0:1::/64")
    db_session.add(_cname(zone, "held"))
    await db_session.commit()

    refused = [
        await _alloc(client, headers, sid, "fd00:60:0:1::10", "held"),
        await client.post(
            f"/api/v1/ipam/subnets/{sid}/next", headers=headers, json={"hostname": "held"}
        ),
    ]

    for r in refused:
        assert r.status_code == 409, r.text
        assert "AAAA record" in r.json()["detail"]


@pytest.mark.asyncio
async def test_a_released_address_is_listed_once_as_held_back(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Deleting the CNAME would not publish a released address (#6134), so it is
    not listed with that advice as well."""
    headers, sid, zone = await _setup(client, db_session)
    db_session.add(_cname(zone, "held"))
    db_session.add(
        IPAddress(
            subnet_id=uuid.UUID(sid),
            address=ADDR,
            status="available",
            hostname="held",
            mac_address="02:00:00:00:60:90",
            forward_zone_id=zone.id,
        )
    )
    await db_session.commit()

    report = await _preview(client, headers, sid)

    assert report["blocked"] == [] and report["missing"] == []
    assert [(h["ip_address"], h["published"]) for h in report["held_back"]] == [(ADDR, False)]
