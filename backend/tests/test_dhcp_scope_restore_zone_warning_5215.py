"""#5215: the warning a scope restore gives for a reservation whose DNS zone it
could not put back names that zone and says why, as the Trash dialog shows it
to an operator who knows the zone by name, not by id."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSServerGroup, DNSZone
from app.models.ipam import Subnet
from tests.test_dhcp_scope_restore_keeps_zone_4754 import _setup
from tests.test_dhcp_static_readdress_live_lease import OLD, _superadmin_token


@pytest.mark.asyncio
async def test_warning_names_a_trashed_zone(client: AsyncClient, db_session: AsyncSession) -> None:
    h = {"Authorization": f"Bearer {await _superadmin_token(db_session)}"}
    _subnet, scope, zb, _zc = await _setup(db_session)
    scope_id, zb_id, zb_name = scope.id, zb.id, zb.name

    r = await client.delete(f"/api/v1/dhcp/scopes/{scope_id}", headers=h)
    assert r.status_code == 204, r.text
    await db_session.commit()
    zone = await db_session.get(DNSZone, zb_id)
    assert zone is not None
    zone.deleted_at = datetime.now(UTC)
    await db_session.commit()

    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scope_id}/restore", headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["warnings"] == [
        f"{OLD}: its DNS zone {zb_name} is in the Trash, so the address is published "
        "in the subnet's zone instead"
    ]


@pytest.mark.asyncio
async def test_warning_names_a_zone_that_left_the_subnets_group(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = {"Authorization": f"Bearer {await _superadmin_token(db_session)}"}
    subnet, scope, zb, _zc = await _setup(db_session)
    scope_id, subnet_id, zb_name = scope.id, subnet.id, zb.name

    r = await client.delete(f"/api/v1/dhcp/scopes/{scope_id}", headers=h)
    assert r.status_code == 204, r.text
    await db_session.commit()
    other = DNSServerGroup(name="dg-other-5215")
    db_session.add(other)
    await db_session.flush()
    sn = await db_session.get(Subnet, subnet_id)
    assert sn is not None
    sn.dns_group_ids = [str(other.id)]
    sn.dns_zone_id = None
    await db_session.commit()

    r = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scope_id}/restore", headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["warnings"] == [
        f"{OLD}: its DNS zone {zb_name} is no longer in the subnet's DNS group, so the "
        "address is published in the subnet's zone instead"
    ]
