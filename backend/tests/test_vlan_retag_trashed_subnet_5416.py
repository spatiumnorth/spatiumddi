"""#5416 - retagging a VLAN reaches the subnets in the Trash too.

A restore keeps the subnet's VLAN link, so a subnet trashed before the retag
came back carrying the old tag beside the VLAN's new one.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import Subnet
from tests.test_vlan_vrf_delete_counts_trash_3892 import _admin, _trashed_subnet_on_vlan


@pytest.mark.asyncio
async def test_retag_updates_trashed_subnet(client: AsyncClient, db_session: AsyncSession) -> None:
    headers = await _admin(db_session)
    _router, vlan = await _trashed_subnet_on_vlan(db_session)
    vlan_pk = vlan.id
    r = await client.put(f"/api/v1/vlans/vlans/{vlan_pk}", json={"vlan_id": 2864}, headers=headers)
    assert r.status_code == 200, r.text
    db_session.expire_all()
    sub = (
        await db_session.execute(
            select(Subnet)
            .where(Subnet.vlan_ref_id == vlan_pk)
            .execution_options(include_deleted=True)
        )
    ).scalar_one()
    assert sub.deleted_at is not None
    assert sub.vlan_id == 2864


@pytest.mark.asyncio
async def test_restore_through_trash_endpoint_carries_new_tag(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Delete subnet -> retag VLAN -> restore via the real Trash endpoint."""
    headers = await _admin(db_session)
    _router, vlan = await _trashed_subnet_on_vlan(db_session)
    vlan_pk = vlan.id
    sub_id = (
        await db_session.execute(
            select(Subnet.id)
            .where(Subnet.vlan_ref_id == vlan_pk)
            .execution_options(include_deleted=True)
        )
    ).scalar_one()
    r = await client.put(f"/api/v1/vlans/vlans/{vlan_pk}", json={"vlan_id": 2864}, headers=headers)
    assert r.status_code == 200, r.text
    r = await client.post(f"/api/v1/admin/trash/subnet/{sub_id}/restore", headers=headers)
    assert r.status_code == 200, r.text
    r = await client.get(f"/api/v1/ipam/subnets/{sub_id}", headers=headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["vlan_id"] == 2864
    assert body["vlan"]["vlan_id"] == 2864
