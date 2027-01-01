"""The three firewall drift routes count every uncovered subnet and list the
range only of a subnet the caller may read."""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.fortinet import FortinetFirewall
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.models.meraki import MerakiOrg
from app.models.panos import PANOSFirewall
from tests.row_gate_helpers import builtin, make_user, read, set_modules

VENDORS = {
    "paloalto": ("panos_firewall", "paloalto/firewalls", PANOSFirewall, {"host": "a.test"}),
    "fortinet": ("fortinet_firewall", "fortinet/firewalls", FortinetFirewall, {"host": "a.test"}),
    "meraki": ("meraki_org", "meraki/orgs", MerakiOrg, {"org_id": "1"}),
}
RANGES = ["10.40.1.0/24", "10.40.2.0/24"]


async def _estate(db: AsyncSession, vendor: str) -> tuple[str, list[Subnet]]:
    _, path, model, extra = VENDORS[vendor]
    space = IPSpace(name="drift-rows")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.40.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnets = [Subnet(space_id=space.id, block_id=block.id, network=c, name="s") for c in RANGES]
    firewall: Any = model(name="fw", ipam_space_id=space.id, **extra)
    db.add_all([*subnets, firewall])
    await set_modules(db, **{f"integrations__{vendor}": True})
    return f"/api/v1/{path}/{firewall.id}/drift", subnets


@pytest.mark.parametrize("vendor", list(VENDORS))
@pytest.mark.parametrize("who", ["vendor-only", "one-subnet", "Viewer", "superadmin"])
async def test_ranges_follow_subnet_read(
    client: AsyncClient, db_session: AsyncSession, vendor: str, who: str
) -> None:
    url, subnets = await _estate(db_session, vendor)
    vendor_type = VENDORS[vendor][0]
    if who == "superadmin":
        _, headers = await make_user(db_session, superadmin=True)
    elif who == "Viewer":
        _, headers = await make_user(db_session, *builtin("Viewer"))
    elif who == "one-subnet":
        _, headers = await make_user(db_session, read(vendor_type), read("subnet", subnets[1].id))
    else:
        _, headers = await make_user(db_session, read(vendor_type))
    r = await client.get(url, headers=headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["subnets_uncovered"] == 2
    shown = {"vendor-only": [], "one-subnet": RANGES[1:]}.get(who, RANGES)
    assert sorted(body["subnets_uncovered_cidrs"]) == shown
    assert body["subnet_ranges_withheld"] is (len(shown) < 2)
