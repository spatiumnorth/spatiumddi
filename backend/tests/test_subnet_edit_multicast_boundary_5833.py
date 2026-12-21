"""Edit Subnet adds no network / broadcast rows to a multicast subnet (#5833).

New Subnet seeds none for one (``has_boundary_rows``) and the address create
refuses any row in it, but the update's ``manage_auto_addresses`` add path
only skipped Kubernetes subnets.
"""

from __future__ import annotations

import uuid

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPBlock, IPSpace
from tests.test_ipam_alias_cname_exclusive_2080 import _headers


async def _make(client: AsyncClient, db: AsyncSession, net: str = "239.84.0.0/26", **extra):
    h = await _headers(db)
    space = IPSpace(name=f"sp5833-{uuid.uuid4().hex[:8]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network=net.split(".")[0] + ".0.0.0/8", name="b")
    db.add(block)
    await db.flush()
    await db.commit()
    r = await client.post(
        "/api/v1/ipam/subnets",
        headers=h,
        json={
            "space_id": str(space.id),
            "block_id": str(block.id),
            "network": net,
            "skip_reverse_zone": True,
            **extra,
        },
    )
    assert r.status_code == 201, r.text
    return h, str(r.json()["id"])


async def _addresses(client, h, sid) -> dict[str, dict]:
    r = await client.get(f"/api/v1/ipam/subnets/{sid}/addresses", headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    rows = body["items"] if isinstance(body, dict) else body
    return {str(a["address"]): a for a in rows}


async def test_multicast_subnet_takes_no_boundary_rows_on_edit(
    client: AsyncClient, db_session: AsyncSession
):
    h, sid = await _make(client, db_session, kind="multicast")
    assert await _addresses(client, h, sid) == {}
    r = await client.put(
        f"/api/v1/ipam/subnets/{sid}", headers=h, json={"manage_auto_addresses": False}
    )
    assert r.status_code == 422, r.text
    assert await _addresses(client, h, sid) == {}


async def test_unicast_subnet_still_adds_boundary_rows(
    client: AsyncClient, db_session: AsyncSession
):
    h, sid = await _make(client, db_session, "10.84.0.0/26", skip_auto_addresses=True)
    r = await client.put(
        f"/api/v1/ipam/subnets/{sid}", headers=h, json={"manage_auto_addresses": False}
    )
    assert r.status_code == 200, r.text
    rows = await _addresses(client, h, sid)
    assert rows["10.84.0.0"]["status"] == "network"
    assert rows["10.84.0.63"]["status"] == "broadcast"
