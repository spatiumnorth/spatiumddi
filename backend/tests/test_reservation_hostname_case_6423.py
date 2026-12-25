"""A reservation's hostname saved in another case is stored in it (#6423)."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPStaticAssignment
from app.services.dhcp.reprovision import preview_reprovision
from tests.test_dhcp_reprovision_1287 import _setup as _lease_setup
from tests.test_reservation_zone_none_6421 import _allocate, _published, _reservation
from tests.test_reservation_zone_none_6421 import _setup as _setup_dhcp

pytestmark = pytest.mark.asyncio


@pytest.mark.parametrize("kept_out", [False, True], ids=["published", "none"])
async def test_a_new_case_is_stored_and_moves_no_record(
    client: AsyncClient, db_session: AsyncSession, kept_out: bool
) -> None:
    headers, subnet_id, scope_id, _ = await _setup_dhcp(client, db_session)
    await _allocate(client, headers, subnet_id, **({"dns_zone_id": ""} if kept_out else {}))
    static_id = await _reservation(db_session, scope_id)
    before = await _published(db_session)

    resp = await client.put(
        f"/api/v1/dhcp/statics/{static_id}", headers=headers, json={"hostname": "Mgmt-01"}
    )

    assert resp.status_code == 200, resp.text
    assert resp.json()["hostname"] == "Mgmt-01"
    stored = await db_session.scalar(
        select(DHCPStaticAssignment.hostname).where(DHCPStaticAssignment.id == uuid.UUID(static_id))
    )
    assert stored == "Mgmt-01"
    addresses = await client.get(f"/api/v1/ipam/subnets/{subnet_id}/addresses", headers=headers)
    assert "Mgmt-01" in {a["hostname"] for a in addresses.json()}
    assert await _published(db_session) == before


@pytest.mark.parametrize(
    ("sent", "stored"),
    [("UPS-Rack1", "UPS-Rack1"), ("APC-1A2B3C", "apc-1a2b3c")],
    ids=["typed", "the-lease's-own"],
)
async def test_reprovision_keeps_the_case_of_a_typed_name(
    db_session: AsyncSession, sent: str, stored: str
) -> None:
    s = await _lease_setup(db_session)

    plan = await preview_reprovision(db_session, s["lease"].id, hostname=sent)

    assert plan.hostname == stored
    assert plan.fqdn is not None and plan.fqdn == plan.fqdn.lower()
