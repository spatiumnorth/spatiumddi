"""#6025: a reservation removed (or moved) on a Windows server does not take the DNS
aliases and device records on its IPAM address with it.

The reconciler runs unattended, so nothing it deletes is asked about or reaches the
Trash. The address is kept by the rule Delete Scope and the DHCP import's Overwrite
(#6000) use.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dhcp import DHCPScope, DHCPServer, DHCPStaticAssignment
from app.models.dns import DNSRecord
from app.models.ipam import IPAddress, Subnet
from app.models.ot import OTDevice
from app.services.dhcp.pull_leases import PullLeasesResult, _merge_statics
from app.services.dhcp.static_ipam import sweep_orphaned_static_mirrors
from tests.test_dhcp_import_overwrite_keeps_6000 import FILE_MAC, _setup
from tests.test_dhcp_static_readdress_live_lease import (
    MAC,
    NEW,
    OLD,
    _group,
    _row,
)

OTHER_MAC = "aa:bb:cc:dd:ee:99"
THIRD = "10.0.0.22"


async def _poll(
    db: AsyncSession, scope_id: uuid.UUID, statics: list[tuple[str, str, str]]
) -> PullLeasesResult:
    """One pass of the reservation merge over a wire of ``(mac, ip, hostname)``."""
    db.expire_all()
    scope = await db.get(DHCPScope, scope_id)
    assert scope is not None
    result = PullLeasesResult()
    await _merge_statics(
        db,
        scope,
        {
            "subnet_cidr": "10.0.0.0/24",
            "statics": [{"mac_address": m, "ip_address": i, "hostname": h} for m, i, h in statics],
        },
        result,
        snapshot_at=datetime.now(UTC) + timedelta(minutes=1),
    )
    await db.commit()
    return result


async def _bystander(db: AsyncSession, scope_id: uuid.UUID) -> tuple[str, str, str]:
    """A second reservation, so a removal is not held back by the #482 floor."""
    scope = await db.get(DHCPScope, scope_id)
    assert scope is not None
    st = DHCPStaticAssignment(
        scope_id=scope.id, ip_address="10.0.0.200", mac_address="aa:bb:cc:dd:ee:77", hostname="by"
    )
    db.add(st)
    await db.commit()
    return ("aa:bb:cc:dd:ee:77", "10.0.0.200", "by")


async def _at(db: AsyncSession, subnet_id: uuid.UUID, ip: str) -> IPAddress | None:
    db.expire_all()
    subnet = await db.get(Subnet, subnet_id)
    assert subnet is not None
    return await _row(db, subnet, ip)


async def _aliases(db: AsyncSession, row_id: uuid.UUID) -> set[tuple[str, str]]:
    res = await db.execute(
        select(DNSRecord).where(DNSRecord.ip_address_id == row_id, DNSRecord.ip_alias.is_(True))
    )
    return {(r.name, r.value) for r in res.scalars().all()}


async def _ot_on(db: AsyncSession, row_id: uuid.UUID) -> bool:
    res = await db.execute(select(OTDevice).where(OTDevice.ip_address_id == row_id))
    return res.scalar_one_or_none() is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("alias,ot", [(True, False), (False, True)])
async def test_a_removed_reservation_keeps_the_address_and_what_hangs_off_it(
    db_session: AsyncSession, alias: bool, ot: bool
) -> None:
    ids = await _setup(db_session, alias=alias, ot=ot)
    by = await _bystander(db_session, ids["scope_id"])

    result = await _poll(db_session, ids["scope_id"], [by])

    assert result.statics_removed == 1 and result.addresses_kept == [OLD]
    row = await _at(db_session, ids["subnet_id"], OLD)
    assert row is not None and row.id == ids["row_id"]
    assert (row.status, row.static_assignment_id) == ("allocated", None)
    if alias:
        assert await _aliases(db_session, row.id) == {("al1", "printer-7.za.example.")}
    if ot:
        assert await _ot_on(db_session, row.id)
    audit = await db_session.execute(
        select(AuditLog).where(AuditLog.resource_id == str(row.id), AuditLog.action == "update")
    )
    assert any(a.new_value and a.new_value["status"] == "allocated" for a in audit.scalars())

    # The hourly sweep leaves it, and the next poll finds nothing to do.
    assert await sweep_orphaned_static_mirrors(db_session) == 0
    await db_session.commit()
    before = await db_session.scalar(select(func.count()).select_from(AuditLog))
    again = await _poll(db_session, ids["scope_id"], [by])
    assert (again.statics_removed, again.statics_synced, again.addresses_kept) == (0, 0, [])
    assert await db_session.scalar(select(func.count()).select_from(AuditLog)) == before
    assert await _at(db_session, ids["subnet_id"], OLD) is not None


@pytest.mark.asyncio
async def test_an_address_with_nothing_on_it_is_still_deleted(db_session: AsyncSession) -> None:
    ids = await _setup(db_session)
    by = await _bystander(db_session, ids["scope_id"])

    result = await _poll(db_session, ids["scope_id"], [by])

    assert result.statics_removed == 1 and result.addresses_kept == []
    assert await _at(db_session, ids["subnet_id"], OLD) is None


@pytest.mark.asyncio
async def test_an_empty_wire_still_removes_nothing(db_session: AsyncSession) -> None:
    ids = await _setup(db_session, alias=True)

    result = await _poll(db_session, ids["scope_id"], [])

    assert result.statics_removed == 0
    row = await _at(db_session, ids["subnet_id"], OLD)
    assert row is not None and row.status == "static_dhcp"


@pytest.mark.asyncio
async def test_a_replaced_client_takes_over_the_kept_address(db_session: AsyncSession) -> None:
    """A new network card: the old MAC is gone and a new one holds the same address."""
    ids = await _setup(db_session, alias=True, ot=True)

    result = await _poll(db_session, ids["scope_id"], [(FILE_MAC, OLD, "printer-7")])

    assert result.statics_removed == 1
    row = await _at(db_session, ids["subnet_id"], OLD)
    assert row is not None and row.id == ids["row_id"]
    assert (row.status, str(row.mac_address)) == ("static_dhcp", FILE_MAC)
    assert row.static_assignment_id is not None
    assert await _aliases(db_session, row.id) == {("al1", "printer-7.za.example.")}
    assert await _ot_on(db_session, row.id)


@pytest.mark.asyncio
async def test_another_scopes_reservation_takes_the_kept_address(
    db_session: AsyncSession,
) -> None:
    ids = await _setup(db_session, alias=True)
    by = await _bystander(db_session, ids["scope_id"])
    scope = await db_session.get(DHCPScope, ids["scope_id"])
    assert scope is not None
    grp_b, _ = await _group(db_session, servers=0)
    other_scope = DHCPScope(group_id=grp_b.id, subnet_id=ids["subnet_id"], is_active=True)
    db_session.add(other_scope)
    await db_session.flush()
    other = DHCPStaticAssignment(
        scope_id=other_scope.id, ip_address=OLD, mac_address=OTHER_MAC, hostname="twin"
    )
    db_session.add(other)
    await db_session.commit()
    other_id = str(other.id)

    result = await _poll(db_session, ids["scope_id"], [by])

    assert result.addresses_kept == [OLD]
    row = await _at(db_session, ids["subnet_id"], OLD)
    assert row is not None and row.id == ids["row_id"]
    assert (row.status, row.static_assignment_id) == ("static_dhcp", other_id)
    assert await _aliases(db_session, row.id)


@pytest.mark.asyncio
async def test_a_moved_reservation_takes_its_alias_and_device_along(
    db_session: AsyncSession,
) -> None:
    ids = await _setup(db_session, alias=True, ot=True)
    row = await _at(db_session, ids["subnet_id"], OLD)
    assert row is not None
    cname = (
        await db_session.execute(select(DNSRecord).where(DNSRecord.ip_alias.is_(True)))
    ).scalar_one()
    db_session.add(
        DNSRecord(
            zone_id=cname.zone_id,
            name="al2",
            fqdn="al2.za.example.",
            record_type="A",
            value=OLD,
            auto_generated=True,
            ip_alias=True,
            ip_address_id=row.id,
        )
    )
    await db_session.commit()

    result = await _poll(db_session, ids["scope_id"], [(MAC, NEW, "printer-7")])

    assert result.addresses_kept == []
    assert await _at(db_session, ids["subnet_id"], OLD) is None
    moved = await _at(db_session, ids["subnet_id"], NEW)
    assert moved is not None and moved.status == "static_dhcp"
    assert await _aliases(db_session, moved.id) == {
        ("al1", "printer-7.za.example."),
        ("al2", NEW),
    }
    assert await _ot_on(db_session, moved.id)


@pytest.mark.asyncio
async def test_a_renumber_chain_keeps_each_devices_records_with_it(
    db_session: AsyncSession,
) -> None:
    """A takes B's address while B moves on: each OT descriptor follows its own."""
    ids = await _setup(db_session, ot=True)
    scope = await db_session.get(DHCPScope, ids["scope_id"])
    assert scope is not None
    second = DHCPStaticAssignment(
        scope_id=scope.id, ip_address=NEW, mac_address=OTHER_MAC, hostname="b"
    )
    db_session.add(second)
    await db_session.flush()
    from app.services.dhcp.static_ipam import upsert_ipam_for_static

    await upsert_ipam_for_static(db_session, scope, second)
    subnet = await db_session.get(Subnet, ids["subnet_id"])
    assert subnet is not None
    b_row = await _row(db_session, subnet, NEW)
    assert b_row is not None
    db_session.add(OTDevice(ip_address_id=b_row.id, ot_protocol="modbus_tcp"))
    await db_session.commit()

    result = await _poll(
        db_session, ids["scope_id"], [(MAC, NEW, "printer-7"), (OTHER_MAC, THIRD, "b")]
    )

    assert result.addresses_kept == [] and result.errors == []
    protocols: dict[str, str] = {}
    for ip in (NEW, THIRD):
        row = await _at(db_session, ids["subnet_id"], ip)
        assert row is not None
        ot = (
            await db_session.execute(select(OTDevice).where(OTDevice.ip_address_id == row.id))
        ).scalar_one()
        protocols[ip] = ot.ot_protocol
    assert protocols == {NEW: "profinet", THIRD: "modbus_tcp"}


@pytest.mark.asyncio
async def test_a_move_onto_an_address_with_its_own_device_keeps_the_old_one(
    db_session: AsyncSession,
) -> None:
    ids = await _setup(db_session, alias=True, ot=True)
    target = IPAddress(subnet_id=ids["subnet_id"], address=NEW, status="allocated")
    db_session.add(target)
    await db_session.flush()
    db_session.add(OTDevice(ip_address_id=target.id, ot_protocol="modbus_tcp"))
    await db_session.commit()

    result = await _poll(db_session, ids["scope_id"], [(MAC, NEW, "printer-7")])

    assert result.addresses_kept == [OLD]
    old = await _at(db_session, ids["subnet_id"], OLD)
    assert old is not None and old.id == ids["row_id"]
    assert (old.status, old.static_assignment_id, old.hostname) == ("allocated", None, "")
    assert await _ot_on(db_session, old.id)
    # The name went with the reservation: no host record stays behind, and the
    # alias follows the name.
    left = await db_session.execute(select(DNSRecord).where(DNSRecord.ip_address_id == old.id))
    assert left.scalars().all() == []
    moved = await _at(db_session, ids["subnet_id"], NEW)
    assert moved is not None
    assert await _aliases(db_session, moved.id) == {("al1", "printer-7.za.example.")}


class _Windows:
    """A Windows server that reports one scope with ``statics`` and no leases."""

    def __init__(self, statics: list[dict[str, str]]) -> None:
        self._statics = statics

    async def get_scopes(self, _server: DHCPServer) -> list[dict[str, object]]:
        return [{"subnet_cidr": "10.0.0.0/24", "statics": self._statics, "pools": []}]

    async def get_leases(self, _server: DHCPServer) -> list[dict[str, str]]:
        return []


@pytest.mark.asyncio
async def test_sync_leases_names_the_addresses_it_kept(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services.dhcp import pull_leases as pl

    ids = await _setup(db_session, alias=True)
    _, by_ip, by_name = await _bystander(db_session, ids["scope_id"])
    server = DHCPServer(
        name=f"s-{uuid.uuid4().hex[:6]}",
        driver="windows_dhcp",
        host="127.0.0.1",
        port=67,
        server_group_id=ids["group_id"],
    )
    db_session.add(server)
    await db_session.commit()
    wire = [{"mac_address": "aa:bb:cc:dd:ee:77", "ip_address": by_ip, "hostname": by_name}]
    monkeypatch.setattr(pl, "get_driver", lambda _d: _Windows(wire))
    monkeypatch.setattr(pl, "is_agentless", lambda _d: True)

    r = await client.post(
        f"/api/v1/dhcp/servers/{server.id}/sync-leases",
        headers={"Authorization": f"Bearer {ids['token']}"},
    )

    assert r.status_code == 200, r.text
    assert r.json()["addresses_kept"] == [OLD]
    db_session.expire_all()
    logged = await db_session.execute(
        select(AuditLog).where(AuditLog.action == "dhcp.server.sync-leases")
    )
    assert logged.scalar_one().new_value["addresses_kept"] == [OLD]


@pytest.mark.asyncio
async def test_two_reservations_that_swap_keep_their_own_records(db_session: AsyncSession) -> None:
    """A takes B's address and B takes A's: each host's aliases and devices go with it."""
    ids = await _setup(db_session, alias=True, ot=True)
    by = await _bystander(db_session, ids["scope_id"])
    await _poll(db_session, ids["scope_id"], [(MAC, OLD, "printer-7"), by, (OTHER_MAC, NEW, "b")])
    other = await _at(db_session, ids["subnet_id"], NEW)
    assert other is not None
    db_session.add(OTDevice(ip_address_id=other.id, ot_protocol="modbus", ot_role="plc"))
    other.description = "host b"
    zone = await db_session.scalar(
        select(DNSRecord.zone_id).where(DNSRecord.ip_address_id == ids["row_id"])
    )
    db_session.add(
        DNSRecord(
            zone_id=zone,
            name="ftp-b",
            fqdn="ftp-b.za.example.",
            record_type="A",
            value=NEW,
            ip_address_id=other.id,
            ip_alias=True,
            auto_generated=True,
        )
    )
    await db_session.commit()
    other_id = other.id

    result = await _poll(
        db_session, ids["scope_id"], [(MAC, NEW, "printer-7"), by, (OTHER_MAC, OLD, "b")]
    )

    assert result.errors == [] and result.addresses_kept == []
    mine = await _at(db_session, ids["subnet_id"], NEW)
    assert mine is not None and (mine.id, mine.hostname) == (ids["row_id"], "printer-7")
    assert await _aliases(db_session, mine.id) == {("al1", "printer-7.za.example.")}
    assert await _ot_on(db_session, mine.id)
    theirs = await _at(db_session, ids["subnet_id"], OLD)
    assert theirs is not None and (theirs.id, theirs.hostname) == (other_id, "b")
    assert theirs.description == "host b"
    assert await _aliases(db_session, theirs.id) == {("ftp-b", OLD)}
    assert await _ot_on(db_session, theirs.id)
    hosts = await db_session.execute(
        select(DNSRecord.name, DNSRecord.value).where(
            DNSRecord.record_type == "A", DNSRecord.name.in_(["printer-7", "b"])
        )
    )
    assert set(hosts.tuples().all()) == {("printer-7", NEW), ("b", OLD)}
