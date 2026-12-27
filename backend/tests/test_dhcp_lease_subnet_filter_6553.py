"""#6553: a server's lease list can be narrowed to one subnet's leases.

A lease names its scope, and the scope names its subnet; the console compared
the chosen subnet's id with the lease's scope id, so its filter matched
nothing.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dhcp import DHCPLease, DHCPScope, DHCPServer, DHCPServerGroup
from app.models.ipam import IPBlock, IPSpace, Subnet


@pytest.mark.asyncio
async def test_subnet_id_keeps_the_leases_of_that_subnet_across_pages(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Test",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:8]}")
    db_session.add_all([user, group, space])
    await db_session.flush()
    block = IPBlock(space_id=space.id, network="10.6.0.0/16", name="b")
    srv = DHCPServer(name="s", driver="kea", host="127.0.0.1", port=67)
    db_session.add_all([block, srv])
    await db_session.flush()
    subnets = [
        Subnet(space_id=space.id, block_id=block.id, network=f"10.6.{n}.0/24", name=f"n{n}")
        for n in (1, 2, 3)
    ]
    db_session.add_all(subnets)
    await db_session.flush()
    scopes = [DHCPScope(group_id=group.id, subnet_id=s.id, name=s.name) for s in subnets[:2]]
    db_session.add_all(scopes)
    await db_session.flush()
    now = datetime.now(UTC)
    # Two leases of the first scope are the oldest of all, so without the filter
    # they are not on the first page. One lease has no scope.
    rows = [(scopes[1].id, f"10.6.2.{i}") for i in (1, 2, 3)]
    rows += [(None, "10.6.9.1")]
    rows += [(scopes[0].id, f"10.6.1.{i}") for i in (1, 2)]
    for age, (scope_id, ip) in enumerate(rows):
        db_session.add(
            DHCPLease(
                server_id=srv.id,
                scope_id=scope_id,
                ip_address=ip,
                mac_address=f"aa:bb:cc:00:65:{age:02x}",
                state="active",
                last_seen_at=now - timedelta(minutes=age),
            )
        )
    await db_session.commit()

    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    url = f"/api/v1/dhcp/servers/{srv.id}/leases"

    async def read(**params: object) -> tuple[int, list[str]]:
        r = await client.get(url, headers=headers, params=params)
        assert r.status_code == 200, r.text
        return r.json()["total"], [i["ip_address"] for i in r.json()["items"]]

    assert await read(subnet_id=str(subnets[0].id), page_size=2) == (2, ["10.6.1.1", "10.6.1.2"])
    assert (await read(subnet_id=str(subnets[1].id)))[0] == 3
    # A subnet with no scope has no leases.
    assert await read(subnet_id=str(subnets[2].id)) == (0, [])
    assert (await read())[0] == 6
