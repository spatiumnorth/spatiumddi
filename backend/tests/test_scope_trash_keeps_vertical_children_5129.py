"""#5129: a scope or subnet sent to the Trash keeps a reservation's address row when a
BACnet/IP device, a multicast membership or a DICOM AE names it, so the restore finds
them on the same address id (extends #4870's rule)."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.bacnet import BACnetDevice
from app.models.dicom import DICOMApplicationEntity
from app.models.lorawan import LoRaWANGateway
from app.models.multicast import MulticastGroup, MulticastMembership
from tests.test_dhcp_static_readdress_live_lease import (
    OLD,
    _group,
    _reservation,
    _row,
    _scope,
    _superadmin_token,
)


async def _setup(db: AsyncSession, kind: str | None):
    grp, _ = await _group(db, servers=0)
    subnet, scope = await _scope(db, grp)
    await _reservation(db, scope)
    row = await _row(db, subnet, OLD)
    assert row is not None
    row_id = row.id
    if kind == "bacnet":
        db.add(BACnetDevice(ip_address_id=row_id, subnet_id=subnet.id, device_instance=5129))
    elif kind == "multicast":
        g = MulticastGroup(space_id=subnet.space_id, address="239.5.1.29", name="g5129")
        db.add(g)
        await db.flush()
        db.add(MulticastMembership(group_id=g.id, ip_address_id=row_id, role="consumer"))
    elif kind == "dicom":
        db.add(DICOMApplicationEntity(ae_title="AE5129", ip_address_id=row_id, subnet_id=subnet.id))
    elif kind == "lorawan":
        db.add(
            LoRaWANGateway(
                gateway_eui="a84041ffff5129ab", ip_address_id=row_id, subnet_id=subnet.id
            )
        )
    ids = (subnet.id, scope.id, row_id)
    await db.commit()
    return ids


async def _child_present(db: AsyncSession, kind: str, row_id) -> bool:
    if kind == "bacnet":
        q = select(BACnetDevice).where(BACnetDevice.ip_address_id == row_id)
    elif kind == "multicast":
        q = select(MulticastMembership).where(MulticastMembership.ip_address_id == row_id)
    elif kind == "lorawan":
        q = select(LoRaWANGateway).where(LoRaWANGateway.ip_address_id == row_id)
    else:
        q = select(DICOMApplicationEntity).where(DICOMApplicationEntity.ip_address_id == row_id)
    return (await db.execute(q)).scalars().first() is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("via", ["scope", "subnet", "block", "space"])
@pytest.mark.parametrize("kind", ["bacnet", "multicast", "dicom", "lorawan"])
async def test_trash_round_trip_keeps_vertical_child(
    kind: str, via: str, client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.models.ipam import Subnet

    h = {"Authorization": f"Bearer {await _superadmin_token(db_session)}"}
    subnet_id, scope_id, row_id = await _setup(db_session, kind)

    if via == "scope":
        assert (
            await client.delete(f"/api/v1/dhcp/scopes/{scope_id}", headers=h)
        ).status_code == 204
        trash, rid = "dhcp_scope", scope_id
    elif via == "subnet":
        r = await client.delete(f"/api/v1/ipam/subnets/{subnet_id}?force=true", headers=h)
        assert r.status_code == 204, r.text
        trash, rid = "subnet", subnet_id
    else:
        # A block's or a space's batch runs the same removal for every scope in it.
        sub = await db_session.get(Subnet, subnet_id)
        assert sub is not None
        rid = sub.block_id if via == "block" else sub.space_id
        trash = "ip_block" if via == "block" else "ip_space"
        path = "blocks" if via == "block" else "spaces"
        r = await client.delete(f"/api/v1/ipam/{path}/{rid}", headers=h)
        if kind == "multicast" and via == "space":
            # #5817: a multicast group holds its space, so the space is not sent to
            # the Trash at all (it could never be purged); nothing to round-trip.
            assert r.status_code == 409, r.text
            assert "multicast group" in r.json()["detail"]
            assert await _child_present(db_session, kind, row_id)
            return
        assert r.status_code == 204, r.text
    db_session.expire_all()
    # The delete kept the row, and the child on it.
    assert await _child_present(db_session, kind, row_id)
    r = await client.post(f"/api/v1/admin/trash/{trash}/{rid}/restore", headers=h)
    assert r.status_code == 200, r.text

    db_session.expire_all()
    row = await _row(db_session, await db_session.get(Subnet, subnet_id), OLD)
    assert row is not None and row.id == row_id
    assert await _child_present(db_session, kind, row_id)


@pytest.mark.asyncio
async def test_nothing_names_the_address_mirror_is_recreated(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.models.ipam import Subnet

    h = {"Authorization": f"Bearer {await _superadmin_token(db_session)}"}
    subnet_id, scope_id, row_id = await _setup(db_session, None)

    assert (await client.delete(f"/api/v1/dhcp/scopes/{scope_id}", headers=h)).status_code == 204
    db_session.expire_all()
    # Unchanged behaviour: the mirror row is torn down with the scope.
    assert await _row(db_session, await db_session.get(Subnet, subnet_id), OLD) is None
    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scope_id}/restore", headers=h)
    assert r.status_code == 200, r.text
    db_session.expire_all()
    row = await _row(db_session, await db_session.get(Subnet, subnet_id), OLD)
    assert row is not None and row.id != row_id


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["bacnet", "multicast", "dicom", "lorawan"])
async def test_trash_round_trip_keeps_child_with_its_module_off(
    kind: str, client: AsyncClient, db_session: AsyncSession
) -> None:
    """A module turned off after the child was made hides its pages, not its rows: the
    delete must neither fail on them nor lose them."""
    from app.models.feature_module import FeatureModule
    from app.models.ipam import Subnet

    h = {"Authorization": f"Bearer {await _superadmin_token(db_session)}"}
    subnet_id, scope_id, row_id = await _setup(db_session, kind)
    for mid in ("network.bacnet", "network.multicast", "network.dicom", "network.lorawan"):
        db_session.add(FeatureModule(id=mid, enabled=False))
    await db_session.commit()

    assert (await client.delete(f"/api/v1/dhcp/scopes/{scope_id}", headers=h)).status_code == 204
    db_session.expire_all()
    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scope_id}/restore", headers=h)
    assert r.status_code == 200, r.text
    db_session.expire_all()
    row = await _row(db_session, await db_session.get(Subnet, subnet_id), OLD)
    assert row is not None and row.id == row_id
    assert await _child_present(db_session, kind, row_id)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["bacnet", "multicast", "dicom", "lorawan"])
async def test_purge_of_the_trashed_scope_takes_the_kept_row(
    kind: str, client: AsyncClient, db_session: AsyncSession
) -> None:
    """Delete Permanently on the scope's Trash row still removes the kept row: the device
    and the membership go with it, and the AE stays, unlinked."""
    from app.models.ipam import Subnet

    h = {"Authorization": f"Bearer {await _superadmin_token(db_session)}"}
    subnet_id, scope_id, row_id = await _setup(db_session, kind)

    assert (await client.delete(f"/api/v1/dhcp/scopes/{scope_id}", headers=h)).status_code == 204
    db_session.expire_all()
    r = await client.delete(f"/api/v1/admin/trash/dhcp_scope/{scope_id}", headers=h)
    assert r.status_code in (200, 204), r.text

    db_session.expire_all()
    assert await _row(db_session, await db_session.get(Subnet, subnet_id), OLD) is None
    assert not await _child_present(db_session, kind, row_id)
    if kind == "dicom":
        ae = (
            await db_session.execute(
                select(DICOMApplicationEntity).where(DICOMApplicationEntity.ae_title == "AE5129")
            )
        ).scalar_one()
        assert ae.ip_address_id is None
    if kind == "lorawan":
        gw = (
            await db_session.execute(
                select(LoRaWANGateway).where(LoRaWANGateway.gateway_eui == "a84041ffff5129ab")
            )
        ).scalar_one()
        assert gw.ip_address_id is None


@pytest.mark.asyncio
@pytest.mark.parametrize("via", ["subnet", "block"])
@pytest.mark.parametrize("kind", ["bacnet", "multicast", "dicom", "lorawan"])
async def test_kept_rows_dns_record_rides_the_batch(
    kind: str, via: str, client: AsyncClient, db_session: AsyncSession
) -> None:
    """The kept row's own A record is not withdrawn before the stamp (as a torn-down
    mirror's is): it rides the batch, and the restore brings it back on the row."""
    import uuid

    from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
    from app.models.ipam import Subnet

    h = {"Authorization": f"Bearer {await _superadmin_token(db_session)}"}
    subnet_id, _scope_id, row_id = await _setup(db_session, kind)
    dgrp = DNSServerGroup(name=f"dg-{uuid.uuid4().hex[:6]}")
    db_session.add(dgrp)
    await db_session.flush()
    z = DNSZone(
        group_id=dgrp.id,
        name="zv.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
    )
    db_session.add(z)
    await db_session.flush()
    db_session.add(
        DNSRecord(
            zone_id=z.id,
            name="printer-7",
            fqdn="printer-7.zv.example.",
            record_type="A",
            value=OLD,
            auto_generated=True,
            ip_address_id=row_id,
        )
    )
    await db_session.commit()

    sub = await db_session.get(Subnet, subnet_id)
    assert sub is not None
    if via == "subnet":
        path, rid, trash = "subnets", subnet_id, "subnet"
        r = await client.delete(f"/api/v1/ipam/subnets/{subnet_id}?force=true", headers=h)
    else:
        path, rid, trash = "blocks", sub.block_id, "ip_block"
        r = await client.delete(f"/api/v1/ipam/{path}/{rid}", headers=h)
    assert r.status_code == 204, r.text
    db_session.expire_all()
    r = await client.post(f"/api/v1/admin/trash/{trash}/{rid}/restore", headers=h)
    assert r.status_code == 200, r.text

    db_session.expire_all()
    recs = (
        (await db_session.execute(select(DNSRecord).where(DNSRecord.ip_address_id == row_id)))
        .scalars()
        .all()
    )
    assert [x.fqdn for x in recs] == ["printer-7.zv.example."]
