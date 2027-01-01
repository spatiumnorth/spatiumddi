"""A change of case alone publishes nothing for an address kept out of DNS (#6424)."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord
from tests.test_reservation_zone_none_6421 import _PREFIX, _allocate, _published, _setup

pytestmark = pytest.mark.asyncio


@pytest.mark.parametrize("extra", [{}, {"status": "static_dhcp"}], ids=["ordinary", "reservation"])
async def test_a_new_case_keeps_the_address_out(
    client: AsyncClient, db_session: AsyncSession, extra: dict
) -> None:
    headers, subnet_id, _, _ = await _setup(client, db_session)
    ip_id = await _allocate(
        client, headers, subnet_id, dns_zone_id="", **{"status": "allocated", **extra}
    )

    resp = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json={"hostname": "Mgmt-01"}
    )

    assert resp.status_code == 200, resp.text
    assert resp.json()["hostname"] == "Mgmt-01"
    assert resp.json()["forward_zone_id"] is None
    assert await _published(db_session) == []


async def test_a_new_name_still_publishes(client: AsyncClient, db_session: AsyncSession) -> None:
    headers, subnet_id, _, _ = await _setup(client, db_session)
    ip_id = await _allocate(client, headers, subnet_id, status="allocated", dns_zone_id="")

    resp = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json={"hostname": "Mgmt-02"}
    )

    assert resp.status_code == 200, resp.text
    assert await _published(db_session) == [("A", "mgmt-02"), ("PTR", "20")]


async def test_a_new_case_is_not_refused_for_a_name_a_cname_holds(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, subnet_id, _, zone = await _setup(client, db_session)
    ip_id = await _allocate(client, headers, subnet_id, status="allocated", dns_zone_id="")
    db_session.add(
        DNSRecord(zone_id=zone.id, name="mgmt-01", record_type="CNAME", value="other.example.")
    )
    await db_session.commit()

    resp = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json={"hostname": "MGMT-01"}
    )

    assert resp.status_code == 200, resp.text
    assert resp.json()["address"] == f"{_PREFIX}.20"
