"""#6000: an import's Overwrite of a live scope keeps a reservation's address that
something hangs off (a DNS alias, an OT descriptor, an E911 binding), as Delete
Scope does, and the preview says what it deletes and what it keeps."""

from __future__ import annotations

import json
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.e911 import ERLBinding
from app.models.ipam import IPAddress, Subnet
from app.models.ot import OTDevice
from app.services.dhcp.static_ipam import sweep_orphaned_static_mirrors
from tests.test_dhcp_static_readdress_live_lease import (
    MAC,
    OLD,
    _group,
    _reservation,
    _row,
    _scope,
    _superadmin_token,
)
from tests.test_e911_address_row_bindings_3899 import _bind_ip, _erl

CIDR = "10.0.0.0/24"
FILE_MAC = "aa:bb:cc:dd:ee:99"
ELSEWHERE = "10.0.0.77"


async def _setup(
    db: AsyncSession, *, alias: bool = False, ot: bool = False, bound: bool = False
) -> dict:
    """A subnet bound to a forward zone, a live scope and one reservation, whose
    address carries what the arguments ask for."""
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
    grp, _ = await _group(db, servers=0)
    subnet, scope = await _scope(db, grp)
    subnet.dns_zone_id = str(zone.id)
    subnet.dns_inherit_settings = False
    await db.flush()
    await _reservation(db, scope)
    row = await _row(db, subnet, OLD)
    assert row is not None
    if alias:
        db.add(
            DNSRecord(
                zone_id=zone.id,
                name="al1",
                fqdn="al1.za.example.",
                record_type="CNAME",
                value="printer-7.za.example.",
                auto_generated=True,
                ip_alias=True,
                ip_address_id=row.id,
            )
        )
    if ot:
        db.add(OTDevice(ip_address_id=row.id, ot_protocol="profinet"))
    erl_id = None
    if bound:
        erl = await _erl(db)
        erl_id = erl.id
        await _bind_ip(db, erl, row)
    ids = {
        "token": token,
        "group_id": grp.id,
        "space_id": subnet.space_id,
        "subnet_id": subnet.id,
        "scope_id": scope.id,
        "row_id": row.id,
        "erl_id": erl_id,
    }
    await db.commit()
    return ids


def _kea(ip: str | None, hostname: str) -> bytes:
    reservations = [{"hw-address": FILE_MAC, "ip-address": ip, "hostname": hostname}] if ip else []
    return json.dumps(
        {"Dhcp4": {"subnet4": [{"subnet": CIDR, "reservations": reservations}]}}
    ).encode()


def _isc(ip: str | None, hostname: str) -> bytes:
    conf = "subnet 10.0.0.0 netmask 255.255.255.0 {\n}\n"
    if ip:
        conf += f"host {hostname} {{\n  hardware ethernet {FILE_MAC};\n  fixed-address {ip};\n}}\n"
    return conf.encode()


async def _import(
    client: AsyncClient,
    ids: dict,
    conf: bytes,
    *,
    source: str = "kea",
    action: str = "overwrite",
) -> tuple[dict, dict]:
    """Preview, then commit with ``action``. Returns both bodies."""
    h = {"Authorization": f"Bearer {ids['token']}"}
    r = await client.post(
        f"/api/v1/dhcp/import/{source}/preview",
        headers=h,
        files={"file": ("dhcp.conf", conf)},
        data={"target_group_id": str(ids["group_id"]), "ipam_space_id": str(ids["space_id"])},
    )
    assert r.status_code == 200, r.text
    preview = r.json()
    r = await client.post(
        f"/api/v1/dhcp/import/{source}/commit",
        headers=h,
        json={
            "target_group_id": str(ids["group_id"]),
            "ipam_space_id": str(ids["space_id"]),
            "plan": preview,
            "conflict_actions": {CIDR: {"action": action}},
        },
    )
    assert r.status_code == 200, r.text
    return preview, r.json()


async def _addr(db: AsyncSession, ids: dict, ip: str = OLD) -> IPAddress | None:
    db.expire_all()
    subnet = await db.get(Subnet, ids["subnet_id"])
    assert subnet is not None
    return await _row(db, subnet, ip)


async def _records(db: AsyncSession, row_id: uuid.UUID) -> set[tuple[str, str]]:
    res = await db.execute(select(DNSRecord).where(DNSRecord.ip_address_id == row_id))
    return {(r.record_type, r.name) for r in res.scalars().all()}


async def _new_static(db: AsyncSession, ids: dict) -> DHCPStaticAssignment:
    res = await db.execute(
        select(DHCPStaticAssignment).join(DHCPScope).where(DHCPScope.group_id == ids["group_id"])
    )
    st = res.scalars().one()
    # The scope row stays (#6677); the reservation is the file's new one.
    assert st.scope_id == ids["scope_id"]
    return st


@pytest.mark.asyncio
@pytest.mark.parametrize("source", ["kea", "isc"])
async def test_the_files_reservation_takes_the_kept_address(
    client: AsyncClient, db_session: AsyncSession, source: str
) -> None:
    ids = await _setup(db_session, alias=True, ot=True)
    conf = (_kea if source == "kea" else _isc)(OLD, "scanner-2")

    preview, result = await _import(client, ids, conf, source=source)

    conflict = preview["conflicts"][0]
    assert conflict["overwrite_keeps"] == [OLD]
    assert conflict["overwrite_removes"] == []
    (scope,) = result["scopes"]
    assert scope["action_taken"] == "overwrote", scope
    assert scope["addresses_kept"] == [OLD]

    row = await _addr(db_session, ids)
    assert row is not None and row.id == ids["row_id"]
    st = await _new_static(db_session, ids)
    assert row.static_assignment_id == str(st.id) and st.ip_address_id == row.id
    assert (row.status, row.hostname, str(row.mac_address)) == (
        "static_dhcp",
        "scanner-2",
        FILE_MAC,
    )
    # The alias stays and the A record follows the file's hostname.
    records = await _records(db_session, row.id)
    assert {("CNAME", "al1"), ("A", "scanner-2")} <= records
    assert ("A", "printer-7") not in records
    ot = await db_session.execute(select(OTDevice).where(OTDevice.ip_address_id == row.id))
    assert ot.scalar_one_or_none() is not None
    assert await sweep_orphaned_static_mirrors(db_session) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("alias,ot", [(True, False), (False, True)])
async def test_a_kept_address_the_file_does_not_reserve_stays_allocated(
    client: AsyncClient, db_session: AsyncSession, alias: bool, ot: bool
) -> None:
    ids = await _setup(db_session, alias=alias, ot=ot)

    preview, result = await _import(client, ids, _kea(ELSEWHERE, "other"))

    assert preview["conflicts"][0]["overwrite_keeps"] == [OLD]
    assert result["scopes"][0]["addresses_kept"] == [OLD]
    row = await _addr(db_session, ids)
    assert row is not None and row.id == ids["row_id"]
    assert (row.status, row.static_assignment_id, row.hostname) == (
        "allocated",
        None,
        "printer-7",
    )
    assert str(row.mac_address) == MAC
    records = await _records(db_session, row.id)
    assert ("A", "printer-7") in records
    if alias:
        assert ("CNAME", "al1") in records
    # Nothing is left for the hourly sweep to take.
    assert await sweep_orphaned_static_mirrors(db_session) == 0
    assert await _addr(db_session, ids) is not None


@pytest.mark.asyncio
async def test_an_address_with_nothing_hanging_off_it_is_still_deleted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _setup(db_session)

    preview, result = await _import(client, ids, _kea(OLD, "printer-7"))

    conflict = preview["conflicts"][0]
    assert conflict["overwrite_removes"] == [OLD]
    assert conflict["overwrite_keeps"] == [] and conflict["overwrite_frees"] == []
    assert result["scopes"][0]["addresses_kept"] == []
    # The old row and its records are gone; the file's reservation gets its own (#6078).
    row = await _addr(db_session, ids)
    assert row is not None and row.id != ids["row_id"]
    st = await _new_static(db_session, ids)
    assert row.static_assignment_id == str(st.id)
    assert await _records(db_session, ids["row_id"]) == set()


@pytest.mark.asyncio
@pytest.mark.parametrize("reserved", [True, False])
async def test_an_e911_bound_address(
    client: AsyncClient, db_session: AsyncSession, reserved: bool
) -> None:
    """Reserved again, it stays reserved with its binding active; reserved no
    more, it is freed with the binding deactivated, as before (#3964)."""
    ids = await _setup(db_session, bound=True)

    preview, result = await _import(client, ids, _kea(OLD if reserved else None, "printer-7"))

    conflict = preview["conflicts"][0]
    assert conflict["overwrite_keeps"] == ([OLD] if reserved else [])
    assert conflict["overwrite_frees"] == ([] if reserved else [OLD])
    scope = result["scopes"][0]
    assert scope["addresses_freed"] == ([] if reserved else [OLD])
    row = await _addr(db_session, ids)
    assert row is not None and row.id == ids["row_id"]
    assert row.status == ("static_dhcp" if reserved else "available")
    assert (row.static_assignment_id is not None) is reserved
    binding = (
        await db_session.execute(select(ERLBinding).where(ERLBinding.erl_id == ids["erl_id"]))
    ).scalar_one()
    assert binding.is_active is reserved


@pytest.mark.asyncio
@pytest.mark.parametrize("linked_here", [True, False])
async def test_the_same_address_reserved_in_another_groups_scope(
    client: AsyncClient, db_session: AsyncSession, linked_here: bool
) -> None:
    ids = await _setup(db_session, alias=True)
    other_group, _ = await _group(db_session, servers=0)
    other_scope = DHCPScope(group_id=other_group.id, subnet_id=ids["subnet_id"], is_active=True)
    db_session.add(other_scope)
    await db_session.flush()
    other = DHCPStaticAssignment(
        scope_id=other_scope.id,
        ip_address=OLD,
        mac_address="aa:bb:cc:dd:ee:42",
        hostname="other-host",
    )
    db_session.add(other)
    await db_session.flush()
    other_id = other.id
    if not linked_here:
        row = await db_session.get(IPAddress, ids["row_id"])
        assert row is not None
        row.static_assignment_id = str(other_id)
    await db_session.commit()

    preview, result = await _import(client, ids, _kea(None, ""))

    assert result["scopes"][0]["action_taken"] == "overwrote", result
    assert preview["conflicts"][0]["overwrite_removes"] == []
    assert preview["conflicts"][0]["overwrite_keeps"] == ([OLD] if linked_here else [])
    row = await _addr(db_session, ids)
    assert row is not None and row.id == ids["row_id"]
    assert row.static_assignment_id == str(other_id) and row.status == "static_dhcp"
    assert ("CNAME", "al1") in await _records(db_session, row.id)
    assert await sweep_orphaned_static_mirrors(db_session) == 0


@pytest.mark.asyncio
async def test_commit_decides_on_the_state_at_commit_time(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """An alias added between preview and commit is still kept."""
    ids = await _setup(db_session)
    h = {"Authorization": f"Bearer {ids['token']}"}
    r = await client.post(
        "/api/v1/dhcp/import/kea/preview",
        headers=h,
        files={"file": ("dhcp.conf", _kea(None, ""))},
        data={"target_group_id": str(ids["group_id"]), "ipam_space_id": str(ids["space_id"])},
    )
    assert r.json()["conflicts"][0]["overwrite_removes"] == [OLD]
    db_session.add(OTDevice(ip_address_id=ids["row_id"], ot_protocol="profinet"))
    await db_session.commit()

    r = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers=h,
        json={
            "target_group_id": str(ids["group_id"]),
            "ipam_space_id": str(ids["space_id"]),
            "plan": r.json(),
            "conflict_actions": {CIDR: {"action": "overwrite"}},
        },
    )

    assert r.json()["scopes"][0]["addresses_kept"] == [OLD], r.text
    assert await _addr(db_session, ids) is not None


@pytest.mark.asyncio
async def test_a_reservation_the_commit_drops_reserves_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A second ``host`` with the same MAC is not stored, so its address is not
    reserved again: the preview says the bound address is freed, and it is."""
    ids = await _setup(db_session, bound=True)
    conf = json.dumps(
        {
            "Dhcp4": {
                "subnet4": [
                    {
                        "subnet": CIDR,
                        "reservations": [
                            {"hw-address": FILE_MAC, "ip-address": ELSEWHERE},
                            {"hw-address": FILE_MAC, "ip-address": OLD},
                        ],
                    }
                ]
            }
        }
    ).encode()

    preview, result = await _import(client, ids, conf)

    assert preview["conflicts"][0]["overwrite_frees"] == [OLD]
    assert preview["conflicts"][0]["overwrite_keeps"] == []
    assert result["scopes"][0]["addresses_freed"] == [OLD]
    row = await _addr(db_session, ids)
    assert row is not None and row.status == "available"
