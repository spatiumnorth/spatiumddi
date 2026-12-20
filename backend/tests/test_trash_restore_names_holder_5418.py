"""#5418: a Trash restore refused over a live holder names that holder.

The create path's refusal of the same clash names the holding scope (a MAC)
or the twin (an identical record); the restore's words said only that
"a live scope" or "an identical record" existed.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPStaticAssignment
from app.models.ipam import Subnet
from tests.test_dhcp_scope_cascade_soft_delete import _make_admin, _make_scope
from tests.test_dns_record_twins import _admin as _dns_admin
from tests.test_dns_record_twins import _row, _url, _zone


@pytest.mark.asyncio
async def test_scope_restore_refused_over_mac_names_the_live_scope(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, token = await _make_admin(db_session)
    headers = {"Authorization": f"Bearer {token}"}
    scope, subnet, group = await _make_scope(db_session)
    mac = "aa:bb:cc:dd:ee:55"
    db_session.add(DHCPStaticAssignment(scope_id=scope.id, ip_address="10.50.0.5", mac_address=mac))
    other_subnet = Subnet(
        space_id=subnet.space_id, block_id=subnet.block_id, network="10.51.0.0/24", name="b"
    )
    db_session.add(other_subnet)
    await db_session.flush()
    scope_id = scope.id
    await db_session.commit()

    assert (
        await client.delete(f"/api/v1/dhcp/scopes/{scope_id}", headers=headers)
    ).status_code == 204

    other = DHCPScope(
        group_id=group.id, subnet_id=other_subnet.id, name="b-scope", address_family="ipv4"
    )
    db_session.add(other)
    await db_session.flush()
    other_id = other.id
    await db_session.commit()
    made = await client.post(
        f"/api/v1/dhcp/scopes/{other_id}/statics",
        headers=headers,
        json={"ip_address": "10.51.0.21", "mac_address": mac},
    )
    assert made.status_code == 201, made.text

    resp = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scope_id}/restore", headers=headers)
    assert resp.status_code == 409, resp.text
    reasons = " ".join(c["reason"] for c in resp.json()["detail"]["conflicts"])
    assert str(other_id) in reasons
    assert "10.51.0.21" in reasons
    assert "restore this scope" in reasons


@pytest.mark.asyncio
async def test_record_restore_refused_over_twin_names_the_twin(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _dns_admin(db_session)
    zone = await _zone(db_session)
    first = await _row(db_session, zone)
    first_id = first.id
    await db_session.commit()
    deleted = await client.delete(f"{_url(zone)}/{first_id}", headers=headers)
    assert deleted.status_code in (200, 204), deleted.text
    twin = await _row(db_session, zone)
    twin_id = twin.id
    await db_session.commit()

    resp = await client.post(f"/api/v1/admin/trash/dns_record/{first_id}/restore", headers=headers)
    assert resp.status_code == 409, resp.text
    reasons = " ".join(c["reason"] for c in resp.json()["detail"]["conflicts"])
    assert str(twin_id) in reasons
    assert "10.0.0.5" in reasons
