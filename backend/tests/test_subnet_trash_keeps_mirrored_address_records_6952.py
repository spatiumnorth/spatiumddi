"""#6952: a subnet sent to the Trash keeps the firewall-mirrored addresses something
is registered on, so a Restore brings them back, as for an address typed in by hand."""

from __future__ import annotations

import asyncio
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.bacnet import BACnetDevice
from app.models.dicom import DICOMApplicationEntity
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.e911 import EmergencyResponseLocation, ERLBinding
from app.models.fortinet import FortinetFirewall
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.multicast import MulticastGroup, MulticastMembership
from app.models.ot import OTDevice
from app.services.dhcp.lease_cleanup import sweep_orphaned_lease_mirrors
from app.services.e911.resolver import resolve_location
from app.services.fortinet.client import _FortiLease
from app.services.fortinet.reconcile import reconcile_firewall
from app.services.ipam.mirror_rows import free_registered_rows
from tests.conftest import _TestSessionLocal
from tests.test_dhcp_static_readdress_live_lease import _group, _superadmin_token
from tests.test_fortinet_reconcile import _FakeClient, _make_fw, _patch
from tests.test_opnsense_reconcile import _FakeClient as _OpnClient
from tests.test_opnsense_reconcile import _make_router, _patch_client

ADDR = "10.69.1.20"
BARE = "10.69.1.21"
MAC = "aa:bb:cc:00:00:20"
KINDS = ["e911", "ot", "bacnet", "multicast", "dicom", "alias", "tags"]
RECORD_KINDS = ["e911", "ot", "bacnet", "multicast", "dicom"]


def _lease(address: str, mac: str = MAC) -> _FortiLease:
    return _FortiLease(address=address, mac=mac, hostname="phone", state="active")


async def _sync(db: AsyncSession, fw_id: uuid.UUID, *leases):
    db.expire_all()
    fw = await db.get(FortinetFirewall, fw_id)
    with _patch(_FakeClient(leases=list(leases))):
        summary = await reconcile_firewall(db, fw)
    assert summary.ok, summary.error
    db.expire_all()
    return summary


async def _subnet(db: AsyncSession) -> tuple[IPSpace, IPBlock, Subnet]:
    space = IPSpace(name=f"s6952-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.69.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id, block_id=block.id, network="10.69.1.0/24", name="s", total_ips=254
    )
    db.add(subnet)
    await db.flush()
    return space, block, subnet


async def _erl(db: AsyncSession, name: str) -> EmergencyResponseLocation:
    erl = EmergencyResponseLocation(name=name, country="US", a1="NY", rd="Broadway")
    db.add(erl)
    await db.flush()
    return erl


async def _hang(db: AsyncSession, kind: str, row: IPAddress) -> None:
    space_id = (await db.get(Subnet, row.subnet_id)).space_id
    if kind == "e911":
        erl = await _erl(db, f"Room 312 {uuid.uuid4().hex[:4]}")
        db.add(ERLBinding(erl_id=erl.id, rule_kind="ip", ip_address_id=row.id))
    elif kind == "ot":
        db.add(OTDevice(ip_address_id=row.id, ot_protocol="profinet"))
    elif kind == "bacnet":
        db.add(BACnetDevice(ip_address_id=row.id, subnet_id=row.subnet_id, device_instance=6952))
    elif kind == "multicast":
        g = MulticastGroup(space_id=space_id, address="239.69.0.1", name="g6952")
        db.add(g)
        await db.flush()
        db.add(MulticastMembership(group_id=g.id, ip_address_id=row.id, role="consumer"))
    elif kind == "dicom":
        db.add(
            DICOMApplicationEntity(ae_title="AE6952", ip_address_id=row.id, subnet_id=row.subnet_id)
        )
    elif kind == "alias":
        grp = DNSServerGroup(name=f"dg-{uuid.uuid4().hex[:6]}")
        db.add(grp)
        await db.flush()
        zone = DNSZone(
            group_id=grp.id,
            name="t6952.example.",
            zone_type="primary",
            primary_ns="ns1.t6952.example.",
            admin_email="h.t6952.example.",
        )
        db.add(zone)
        await db.flush()
        db.add(
            DNSRecord(
                zone_id=zone.id,
                name="intercom",
                fqdn="intercom.t6952.example.",
                record_type="A",
                value=str(row.address),
                auto_generated=True,
                ip_alias=True,
                ip_address_id=row.id,
            )
        )
    elif kind == "tags":
        row.tags = {"owner": "facilities"}
        row.custom_fields = {"desk": "12"}
    await db.commit()


async def _present(
    db: AsyncSession, kind: str, row_id: uuid.UUID, *, trashed: bool = False
) -> bool:
    """``trashed``: an alias is in the Trash batch with its subnet meanwhile."""
    if kind == "tags":
        row = await db.get(IPAddress, row_id, populate_existing=True)
        return row is not None and row.tags == {"owner": "facilities"} and bool(row.custom_fields)
    model = {
        "e911": ERLBinding,
        "ot": OTDevice,
        "bacnet": BACnetDevice,
        "multicast": MulticastMembership,
        "dicom": DICOMApplicationEntity,
        "alias": DNSRecord,
    }[kind]
    return (
        await db.execute(
            select(model)
            .where(model.ip_address_id == row_id)
            .execution_options(include_deleted=trashed)
        )
    ).scalars().first() is not None


async def _at(db: AsyncSession, address: str) -> list[IPAddress]:
    return list(
        await db.scalars(
            select(IPAddress)
            .where(IPAddress.address == address)
            .execution_options(populate_existing=True)
        )
    )


async def _mirrored(db: AsyncSession, kind: str | None):
    space, block, subnet = await _subnet(db)
    fw = await _make_fw(db, space, mirror_dhcp_leases=True)
    await db.commit()
    subnet_id, block_id, fw_id = subnet.id, block.id, fw.id
    await _sync(db, fw_id, _lease(ADDR), _lease(BARE, "aa:bb:cc:00:00:21"))
    (row,) = await _at(db, ADDR)
    row_id = row.id
    if kind:
        await _hang(db, kind, row)
    return fw_id, subnet_id, block_id, row_id


async def _auth(db: AsyncSession) -> dict[str, str]:
    token = await _superadmin_token(db)
    await db.commit()
    return {"Authorization": f"Bearer {token}"}


async def _trash(client, h, path: str) -> None:
    r = await client.delete(path, headers=h)
    assert r.status_code == 204, r.text


async def _restore(client, h, kind: str, rid: uuid.UUID) -> None:
    r = await client.post(f"/api/v1/admin/trash/{kind}/{rid}/restore", headers=h)
    assert r.status_code == 200, r.text


async def _binding(db: AsyncSession, row_id: uuid.UUID) -> ERLBinding:
    return (
        await db.execute(
            select(ERLBinding)
            .where(ERLBinding.ip_address_id == row_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", KINDS)
async def test_trash_round_trip_keeps_what_hangs_on_a_mirrored_address(
    kind: str, client: AsyncClient, db_session: AsyncSession
) -> None:
    fw, subnet_id, _, row_id = await _mirrored(db_session, kind)
    h = await _auth(db_session)

    await _trash(client, h, f"/api/v1/ipam/subnets/{subnet_id}")
    db_session.expire_all()
    assert await _present(db_session, kind, row_id, trashed=True)
    # Nothing hangs on the other lease: it goes, as before.
    assert await _at(db_session, BARE) == []

    # The integration syncs on: nothing is deleted, doubled or written into the Trash.
    summary = await _sync(db_session, fw, _lease(ADDR), _lease(BARE))
    assert (summary.addresses_created, summary.addresses_deleted) == (0, 0)
    assert [r.id for r in await _at(db_session, ADDR)] == [row_id]
    await _sync(db_session, fw)
    assert await _present(db_session, kind, row_id, trashed=True)

    await _restore(client, h, "subnet", subnet_id)
    db_session.expire_all()
    assert await _present(db_session, kind, row_id)
    await _sync(db_session, fw, _lease(ADDR))
    (row,) = await _at(db_session, ADDR)
    assert (row.id, row.status, row.auto_from_lease) == (row_id, "dhcp", True)
    assert await _present(db_session, kind, row_id)
    if kind == "e911":
        assert (await _binding(db_session, row_id)).is_active


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", RECORD_KINDS)
async def test_lease_gone_after_restore_keeps_the_records_and_says_so(
    kind: str, client: AsyncClient, db_session: AsyncSession
) -> None:
    fw, subnet_id, _, row_id = await _mirrored(db_session, kind)
    h = await _auth(db_session)
    await _trash(client, h, f"/api/v1/ipam/subnets/{subnet_id}")
    await _restore(client, h, "subnet", subnet_id)
    db_session.expire_all()

    summary = await _sync(db_session, fw)
    assert summary.addresses_deleted == 0
    assert [w for w in summary.warnings if ADDR in w and "kept as a free address" in w]
    # On the sync's audit row too: a "Sync Now" shows nobody its summary.
    audit = await db_session.scalar(
        select(AuditLog)
        .where(AuditLog.action == "fortinet.reconcile")
        .order_by(AuditLog.seq.desc())
        .limit(1)
    )
    assert [w for w in audit.new_value["warnings"] if ADDR in w]
    (row,) = await _at(db_session, ADDR)
    assert (row.id, row.status, row.auto_from_lease, row.mac_address) == (
        row_id,
        "available",
        False,
        None,
    )
    assert await _present(db_session, kind, row_id)
    if kind == "e911":
        assert not (await _binding(db_session, row_id)).is_active

    # An alias given to the free address since is not the sync's to retract.
    await _hang(db_session, "alias", row)
    # Said once; and the lease that comes back is mirrored onto the same row.
    again = await _sync(db_session, fw)
    assert await _present(db_session, "alias", row_id)
    assert not [w for w in again.warnings if ADDR in w]
    await _sync(db_session, fw, _lease(ADDR))
    (row,) = await _at(db_session, ADDR)
    assert (row.id, row.status, row.auto_from_lease) == (row_id, "dhcp", True)


@pytest.mark.asyncio
async def test_opnsense_lease_gone_keeps_the_device(db_session: AsyncSession) -> None:
    from app.services.opnsense.client import _OPNLease
    from app.services.opnsense.reconcile import reconcile_router

    space, _, _ = await _subnet(db_session)
    router = await _make_router(db_session, space)
    await db_session.commit()
    lease = _OPNLease(address=ADDR, mac=MAC, hostname="phone", state="active")
    with _patch_client(_OpnClient(leases=[lease])):
        assert (await reconcile_router(db_session, router)).ok
    (row,) = await _at(db_session, ADDR)
    row_id = row.id
    await _hang(db_session, "bacnet", row)
    await db_session.refresh(router)
    with _patch_client(_OpnClient()):
        summary = await reconcile_router(db_session, router)
    assert summary.ok, summary.error
    assert [w for w in summary.warnings if ADDR in w]
    db_session.expire_all()
    assert await _present(db_session, "bacnet", row_id)


@pytest.mark.asyncio
async def test_another_device_on_the_address_is_not_answered_the_old_room(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    fw, subnet_id, _, row_id = await _mirrored(db_session, "e911")
    h = await _auth(db_session)
    await _trash(client, h, f"/api/v1/ipam/subnets/{subnet_id}")
    db_session.expire_all()
    # In the Trash the kept mirror answers nothing.
    assert (await resolve_location(db_session, ip=ADDR)).rule_matched != "ip"

    await _restore(client, h, "subnet", subnet_id)
    db_session.expire_all()
    assert (await resolve_location(db_session, ip=ADDR)).rule_matched == "ip"
    await _sync(db_session, fw, _lease(ADDR, "aa:bb:cc:99:99:99"))
    assert not (await _binding(db_session, row_id)).is_active
    assert (await resolve_location(db_session, ip=ADDR)).rule_matched != "ip"


@pytest.mark.asyncio
@pytest.mark.parametrize("via", ["blocks", "spaces"])
async def test_block_and_space_round_trip(
    via: str, client: AsyncClient, db_session: AsyncSession
) -> None:
    fw, subnet_id, block_id, row_id = await _mirrored(db_session, "bacnet")
    h = await _auth(db_session)
    rid = block_id
    if via == "spaces":
        rid = (await db_session.get(Subnet, subnet_id)).space_id
        # An integration bound to a space holds it. Its row is un-claimed first:
        # the foreign key would take it.
        (row,) = await _at(db_session, ADDR)
        row.fortinet_firewall_id = None
        await db_session.commit()
        await db_session.delete(await db_session.get(FortinetFirewall, fw))
        await db_session.commit()
    await _trash(client, h, f"/api/v1/ipam/{via}/{rid}")
    db_session.expire_all()
    assert await _present(db_session, "bacnet", row_id)
    await _restore(client, h, "ip_block" if via == "blocks" else "ip_space", rid)
    db_session.expire_all()
    assert await _present(db_session, "bacnet", row_id)


@pytest.mark.asyncio
async def test_permanent_delete_still_takes_everything(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, subnet_id, _, row_id = await _mirrored(db_session, "ot")
    h = await _auth(db_session)
    await _trash(client, h, f"/api/v1/ipam/subnets/{subnet_id}?permanent=true&force=true")
    db_session.expire_all()
    assert await _at(db_session, ADDR) == []
    assert not await _present(db_session, "ot", row_id)


@pytest.mark.asyncio
async def test_purge_of_a_bound_subnet_is_still_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, subnet_id, _, row_id = await _mirrored(db_session, "e911")
    h = await _auth(db_session)
    await _trash(client, h, f"/api/v1/ipam/subnets/{subnet_id}")
    r = await client.delete(f"/api/v1/admin/trash/subnet/{subnet_id}", headers=h)
    assert r.status_code == 409, r.text
    db_session.expire_all()
    assert await _present(db_session, "e911", row_id)


async def _own_mirror(db: AsyncSession, kind: str):
    """A lease mirror of SpatiumDDI's own DHCP server, with its lease."""
    from datetime import UTC, datetime, timedelta

    from app.models.dhcp import DHCPLease, DHCPScope

    _, _, subnet = await _subnet(db)
    grp, (srv,) = await _group(db)
    scope = DHCPScope(group_id=grp.id, subnet_id=subnet.id, is_active=True, address_family="ipv4")
    db.add(scope)
    await db.flush()
    db.add(
        DHCPLease(
            server_id=srv.id,
            scope_id=scope.id,
            ip_address=ADDR,
            mac_address=MAC,
            state="active",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
            last_seen_at=datetime.now(UTC),
        )
    )
    row = IPAddress(
        subnet_id=subnet.id,
        address=ADDR,
        status="dhcp",
        mac_address=MAC,
        auto_from_lease=True,
    )
    db.add(row)
    await db.flush()
    ids = (subnet.id, scope.id, row.id)
    await _hang(db, kind, row)
    return ids


@pytest.mark.asyncio
@pytest.mark.parametrize("via", ["scope", "subnet"])
@pytest.mark.parametrize("kind", RECORD_KINDS)
async def test_own_lease_torn_down_with_its_scope_keeps_the_records(
    kind: str, via: str, client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet_id, scope_id, row_id = await _own_mirror(db_session, kind)
    h = await _auth(db_session)
    if via == "scope":
        await _trash(client, h, f"/api/v1/dhcp/scopes/{scope_id}")
        restore = ("dhcp_scope", scope_id)
    else:
        await _trash(client, h, f"/api/v1/ipam/subnets/{subnet_id}")
        restore = ("subnet", subnet_id)
    db_session.expire_all()
    # Not a live lease any more.
    (row,) = await _at(db_session, ADDR)
    assert (row.id, row.status, row.auto_from_lease) == (row_id, "available", False)
    assert await _present(db_session, kind, row_id)
    await _restore(client, h, *restore)
    db_session.expire_all()
    assert await _present(db_session, kind, row_id)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", RECORD_KINDS)
async def test_hourly_clean_up_keeps_the_records(kind: str, db_session: AsyncSession) -> None:
    _, _, subnet = await _subnet(db_session)
    row = IPAddress(
        subnet_id=subnet.id, address=ADDR, status="dhcp", mac_address=MAC, auto_from_lease=True
    )
    bare = IPAddress(subnet_id=subnet.id, address=BARE, status="dhcp", auto_from_lease=True)
    db_session.add_all([row, bare])
    await db_session.flush()
    row_id = row.id
    await _hang(db_session, kind, row)

    await sweep_orphaned_lease_mirrors(db_session)
    await db_session.commit()
    db_session.expire_all()

    assert await db_session.scalar(select(func.count()).select_from(IPAddress)) == 1
    assert await _present(db_session, kind, row_id)


@pytest.mark.asyncio
async def test_vanished_rows_are_locked_by_id_before_any_is_freed(
    db_session: AsyncSession,
) -> None:
    """A subnet delete locks the rows by id. A sync that wrote them in another
    order deadlocked with it."""
    _, _, subnet = await _subnet(db_session)
    rows = [
        IPAddress(
            subnet_id=subnet.id, address=a, status="dhcp", mac_address=MAC, auto_from_lease=True
        )
        for a in (ADDR, BARE)
    ]
    db_session.add_all(rows)
    await db_session.flush()
    for row in rows:
        db_session.add(OTDevice(ip_address_id=row.id, ot_protocol="profinet"))
    await db_session.commit()
    low, high = sorted(r.id for r in rows)

    def _lock(row_id: uuid.UUID, **kw):
        return select(IPAddress.id).where(IPAddress.id == row_id).with_for_update(**kw)

    async with _TestSessionLocal() as sync, _TestSessionLocal() as delete:
        await delete.execute(_lock(low))
        found = {r.id: r for r in await sync.scalars(select(IPAddress))}
        freeing = asyncio.create_task(free_registered_rows(sync, [found[high], found[low]], []))
        try:
            await asyncio.sleep(1)
            assert not freeing.done()
            # The sync holds nothing above the row it waits for.
            await delete.execute(_lock(high, nowait=True))
        finally:
            await delete.rollback()
            left = await asyncio.wait_for(freeing, 30)
        assert left == []
        await sync.rollback()
