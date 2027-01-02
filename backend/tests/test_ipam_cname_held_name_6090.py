"""An address named like a CNAME that is not its own keeps its records (#6090).

The host record cannot be written beside a CNAME (#1441), but the rename still
withdrew the old A and the PTR, answered 200 and left the machine with no name.
The doors with somebody to tell now refuse; the ones that cannot ask keep what
is published until the name is free.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPAddress
from app.services.dns.ddns import apply_ddns_for_lease
from tests.test_ddns_lease_rename_1618 import _setup as _ddns_subnet
from tests.test_ipam_alias_cname_exclusive_2080 import _alloc
from tests.test_ipam_alias_follows_rename_6028 import (
    ADDR,
    _cam,
    _fqdn,
    _op_count,
    _served,
    _value,
)


def _offered(report: dict, ip_id: str) -> list[dict]:
    """What Sync DNS offers to write or remove for this address."""
    return [i for k in ("missing", "mismatched", "stale") for i in report[k] if i["ip_id"] == ip_id]


def _cname(zone: DNSZone, name: str) -> DNSRecord:
    return DNSRecord(
        zone_id=zone.id,
        name=name,
        fqdn=f"{name}.{zone.name.rstrip('.')}",
        record_type="CNAME",
        value="elsewhere.example.",
        auto_generated=False,
    )


async def _held(
    client: AsyncClient, db: AsyncSession
) -> tuple[dict[str, str], str, DNSZone, str, DHCPScope, set[tuple[str, str]]]:
    """``cam-12`` with its A, PTR and aliases, and a hand-made CNAME ``held``."""
    headers, sid, zone, ip_id, scope = await _cam(client, db)
    db.add(_cname(zone, "held"))
    await db.commit()
    return headers, sid, zone, ip_id, scope, await _served(db, ip_id)


async def _preview(client: AsyncClient, headers: dict[str, str], sid: str) -> dict:
    r = await client.get(f"/api/v1/ipam/subnets/{sid}/dns-sync/preview", headers=headers)
    assert r.status_code == 200, r.text
    return dict(r.json())


async def _import(client: AsyncClient, headers: dict[str, str], sid: str, rows: str) -> dict:
    r = await client.post(
        "/api/v1/ipam/import/addresses/commit",
        headers=headers,
        data={"subnet_id": sid, "strategy": "overwrite"},
        files={"file": ("a.csv", f"address,hostname\n{rows}", "text/csv")},
    )
    assert r.status_code == 200, r.text
    return dict(r.json())


@pytest.mark.asyncio
async def test_every_door_that_can_ask_refuses_and_writes_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, ip_id, scope, before = await _held(client, db_session)
    create = f"/api/v1/dhcp/scopes/{scope.id}/statics"
    ops = await _op_count(db_session)

    refused = [
        await client.put(
            f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json={"hostname": "Held"}
        ),
        await _alloc(client, headers, sid, "10.98.5.41", "held"),
        await client.post(
            f"/api/v1/ipam/subnets/{sid}/next", headers=headers, json={"hostname": "held"}
        ),
        await client.post(
            create,
            headers=headers,
            json={"ip_address": ADDR, "mac_address": "02:60:01:02:0a:0b", "hostname": "held"},
        ),
        await client.post(
            create,
            headers=headers,
            json={
                "ip_address": "10.98.5.42",
                "mac_address": "02:60:01:02:0a:0c",
                "hostname": "held",
            },
        ),
    ]
    for r in refused:
        assert r.status_code == 409, r.text
        detail = r.json()["detail"]
        assert "CNAME to elsewhere.example." in detail and _fqdn("held", zone)[:-1] in detail

    assert await _served(db_session, ip_id) == before
    assert await _op_count(db_session) == ops
    assert (await client.get(create, headers=headers)).json() == []
    listed = (await client.get(f"/api/v1/ipam/subnets/{sid}/addresses", headers=headers)).json()
    assert not {"10.98.5.41", "10.98.5.42"} & {a["address"] for a in listed}

    # Renaming a reservation.
    r = await client.post(
        create,
        headers=headers,
        json={"ip_address": ADDR, "mac_address": "02:60:01:02:0a:0b", "hostname": "cam-12"},
    )
    assert r.status_code == 201, r.text
    r = await client.put(
        f"/api/v1/dhcp/statics/{r.json()['id']}", headers=headers, json={"hostname": "held"}
    )
    assert r.status_code == 409, r.text
    assert await _served(db_session, ip_id) == before


@pytest.mark.asyncio
async def test_the_refusal_names_no_record_to_a_user_who_cannot_read_the_zone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.api.v1.ipam.router import hostname_cname_refusal
    from app.models.auth import User
    from app.models.ipam import Subnet

    _headers, sid, zone, ip_id, _scope, _before = await _held(client, db_session)
    name = f"n{uuid.uuid4().hex[:6]}"
    nobody = User(
        username=name,
        email=f"{name}@example.test",
        display_name="n",
        auth_source="local",
        hashed_password="x",
    )
    db_session.add(nobody)
    await db_session.flush()
    await db_session.refresh(nobody, ["groups"])
    ip = await db_session.get(IPAddress, uuid.UUID(ip_id))
    subnet = await db_session.get(Subnet, uuid.UUID(sid))
    assert ip is not None and subnet is not None

    detail = await hostname_cname_refusal(
        db_session, subnet, "held", user=nobody, address=ADDR, ip=ip
    )

    assert detail is not None and "CNAME" in detail
    assert "elsewhere" not in detail and zone.name.rstrip(".") not in detail


@pytest.mark.asyncio
async def test_an_import_keeps_the_old_name_until_the_cname_is_gone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, ip_id, _scope, before = await _held(client, db_session)
    ops = await _op_count(db_session)

    result = await _import(client, headers, sid, f"{ADDR},held\n")

    assert any("holds a CNAME" in e and "cam-12" in e for e in result["errors"]), result
    assert await _served(db_session, ip_id) == before
    assert await _value(db_session, zone.id, "www") == _fqdn("cam-12", zone)
    assert await _op_count(db_session) == ops

    # Sync DNS lists the row with the reason and offers to remove nothing.
    report = await _preview(client, headers, sid)
    (blocked,) = report["blocked"]
    assert blocked["ip_id"] == ip_id and "holds a CNAME" in blocked["reason"]
    assert blocked["published_name"] == _fqdn("cam-12", zone)[:-1]
    assert _offered(report, ip_id) == []
    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/dns-sync/commit",
        headers=headers,
        json={"create_for_ip_ids": [ip_id]},
    )
    assert r.status_code == 200, r.text
    assert "holds a CNAME" in r.json()["errors"][0]
    assert await _served(db_session, ip_id) == before

    # An unrelated edit of a held row still saves, and changes nothing in DNS.
    r = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}",
        headers=headers,
        json={"hostname": "held", "description": "x"},
    )
    assert r.status_code == 200, r.text
    assert await _served(db_session, ip_id) == before

    # The CNAME goes: the next sync publishes the new name and drops the old.
    rec = (
        await db_session.execute(
            select(DNSRecord).where(DNSRecord.zone_id == zone.id, DNSRecord.name == "held")
        )
    ).scalar_one()
    await db_session.delete(rec)
    await db_session.commit()
    report = await _preview(client, headers, sid)
    assert report["blocked"] == []
    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/dns-sync/commit",
        headers=headers,
        json={"update_record_ids": [m["record_id"] for m in report["mismatched"]]},
    )
    assert r.status_code == 200, r.text
    assert await _served(db_session, ip_id) == {
        ("A", "held"),
        ("CNAME", "door-12"),
        ("CNAME", "www"),
        ("PTR", _fqdn("held", zone)),
    }
    assert await _value(db_session, zone.id, "www") == _fqdn("held", zone)


@pytest.mark.asyncio
async def test_a_bulk_zone_change_onto_a_cname_keeps_the_records_where_they_are(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _sid, zone, ip_id, _scope, before = await _held(client, db_session)
    other = DNSZone(
        group_id=zone.group_id,
        name=f"o{uuid.uuid4().hex[:6]}.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
    )
    db_session.add(other)
    await db_session.flush()
    db_session.add(_cname(other, "cam-12"))
    await db_session.commit()

    edit = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json={"dns_zone_id": str(other.id)}
    )
    assert edit.status_code == 409, edit.text
    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=headers,
        json={"ip_ids": [ip_id], "changes": {"dns_zone_id": str(other.id)}},
    )

    assert r.status_code == 200, r.text
    (warning,) = r.json()["warnings"]
    assert "holds a CNAME" in warning
    assert await _served(db_session, ip_id) == before


@pytest.mark.asyncio
async def test_a_reservation_mirrored_without_asking_keeps_the_old_name(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A DHCP import, pull or cutover, and a Trash restore."""
    from app.services.dhcp.static_ipam import upsert_ipam_for_static

    _headers, _sid, zone, ip_id, scope, before = await _held(client, db_session)
    static = DHCPStaticAssignment(
        scope_id=scope.id, ip_address=ADDR, mac_address="02:60:01:02:0a:0b", hostname="held"
    )
    db_session.add(static)
    await db_session.flush()
    warnings: list[str] = []

    await upsert_ipam_for_static(db_session, scope, static, warnings=warnings)
    await db_session.commit()

    assert await _served(db_session, ip_id) == before
    # The other line says what the reservation changed on the address (#6120).
    assert len([w for w in warnings if "holds a CNAME" in w]) == 1, warnings
    assert len(warnings) == 2, warnings


@pytest.mark.asyncio
async def test_a_new_row_that_cannot_ask_publishes_nothing_and_says_so(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, _zone, _ip_id, _scope, _before = await _held(client, db_session)

    result = await _import(client, headers, sid, "10.98.5.61,held\n")

    assert any("holds a CNAME" in e for e in result["errors"]), result
    report = await _preview(client, headers, sid)
    (blocked,) = report["blocked"]
    assert blocked["published_name"] is None and blocked["ip_address"] == "10.98.5.61"
    assert _offered(report, blocked["ip_id"]) == []


@pytest.mark.asyncio
async def test_a_lease_renamed_onto_a_cname_keeps_its_published_name(
    db_session: AsyncSession,
) -> None:
    _server, subnet, zone, ip = await _ddns_subnet(db_session, 89)
    row = IPAddress(subnet_id=subnet.id, address=ip, status="dhcp", auto_from_lease=True)
    db_session.add(row)
    await db_session.flush()
    assert await apply_ddns_for_lease(
        db_session, subnet=subnet, ipam_row=row, client_hostname="lap-a"
    )
    holder = _cname(zone, "held")
    db_session.add(holder)
    row.hostname = "held"  # what the lease ingest stamps before its DDNS runs
    await db_session.commit()
    before = await _served(db_session, str(row.id))

    await apply_ddns_for_lease(db_session, subnet=subnet, ipam_row=row, client_hostname="held")
    await db_session.commit()

    assert await _served(db_session, str(row.id)) == before
    assert row.hostname == "lap-a"

    await db_session.delete(holder)
    row.hostname = "held"
    await db_session.commit()
    assert await apply_ddns_for_lease(
        db_session, subnet=subnet, ipam_row=row, client_hostname="held"
    )
    await db_session.commit()
    assert await _served(db_session, str(row.id)) == {("A", "held"), ("PTR", _fqdn("held", zone))}


@pytest.mark.asyncio
async def test_bulk_allocate_counts_a_cname_name_as_taken(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, _zone, _ip_id, _scope, _before = await _held(client, db_session)

    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/bulk-allocate/preview",
        headers=headers,
        json={
            "range_start": "10.98.5.70",
            "range_end": "10.98.5.70",
            "hostname_template": "held",
        },
    )

    assert r.status_code == 200, r.text
    assert r.json()["conflicts_fqdn"] == 1
