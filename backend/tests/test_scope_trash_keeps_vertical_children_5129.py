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
    ids = (subnet.id, scope.id, row_id)
    await db.commit()
    return ids


async def _child_present(db: AsyncSession, kind: str, row_id) -> bool:
    if kind == "bacnet":
        q = select(BACnetDevice).where(BACnetDevice.ip_address_id == row_id)
    elif kind == "multicast":
        q = select(MulticastMembership).where(MulticastMembership.ip_address_id == row_id)
    else:
        q = select(DICOMApplicationEntity).where(DICOMApplicationEntity.ip_address_id == row_id)
    return (await db.execute(q)).scalars().first() is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("via", ["scope", "subnet"])
@pytest.mark.parametrize("kind", ["bacnet", "multicast", "dicom"])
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
    else:
        r = await client.delete(f"/api/v1/ipam/subnets/{subnet_id}?force=true", headers=h)
        assert r.status_code == 204, r.text
        trash, rid = "subnet", subnet_id
    db_session.expire_all()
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
