"""#5526 — a pool's edit holds ``pool_type`` to the create's rule.

Before, ``PUT /dhcp/pools/{id}`` stored "Dynamic" / "" / any word, and the Kea
render (which keeps only exactly ``dynamic``) silently dropped the pool.
"""

from __future__ import annotations

import json
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dhcp import DHCPPool, DHCPScope, DHCPServer, DHCPServerGroup
from app.models.ipam import IPBlock, IPSpace, Subnet


async def _setup(db: AsyncSession) -> tuple[dict[str, str], DHCPScope, DHCPServer]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Test",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    space = IPSpace(name=f"s-{uuid.uuid4().hex[:6]}", description="")
    db.add_all([user, space])
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.72.0.0/24", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.72.0.0/24", name="s")
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add_all([subnet, group])
    await db.flush()
    server = DHCPServer(
        name=f"k-{uuid.uuid4().hex[:6]}", driver="kea", host="127.0.0.1", server_group_id=group.id
    )
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, name="scope", lease_time=86400)
    db.add_all([server, scope])
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}, scope, server


async def _rendered_pools(client: AsyncClient, headers: dict[str, str], server: DHCPServer) -> str:
    r = await client.get(f"/api/v1/dhcp/servers/{server.id}/rendered-config", headers=headers)
    assert r.status_code == 200, r.text
    return json.dumps(json.loads(r.json()["config"]))


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["", "   ", "xdj13-not-a-type", "dyn"])
async def test_edit_refuses_unknown_pool_type_and_keeps_pool_rendered(
    client: AsyncClient, db_session: AsyncSession, bad: str
) -> None:
    headers, scope, server = await _setup(db_session)
    pool = DHCPPool(
        scope_id=scope.id,
        name="p",
        start_ip="10.72.0.100",
        end_ip="10.72.0.120",
        pool_type="dynamic",
    )
    db_session.add(pool)
    await db_session.commit()
    assert "10.72.0.100 - 10.72.0.120" in await _rendered_pools(client, headers, server)

    r = await client.put(f"/api/v1/dhcp/pools/{pool.id}", json={"pool_type": bad}, headers=headers)
    assert r.status_code == 422, r.text
    assert r.json()["detail"][0]["loc"][-1] == "pool_type"
    await db_session.refresh(pool)
    assert pool.pool_type == "dynamic"
    assert "10.72.0.100 - 10.72.0.120" in await _rendered_pools(client, headers, server)


@pytest.mark.asyncio
async def test_edit_and_create_normalise_case(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, scope, server = await _setup(db_session)
    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/pools",
        json={"start_ip": "10.72.0.100", "end_ip": "10.72.0.120", "pool_type": " Dynamic "},
        headers=headers,
    )
    assert r.status_code in (200, 201), r.text
    assert r.json()["pool_type"] == "dynamic"
    pool_id = r.json()["id"]

    r = await client.put(
        f"/api/v1/dhcp/pools/{pool_id}", json={"pool_type": "EXCLUDED"}, headers=headers
    )
    assert r.status_code == 200, r.text
    assert r.json()["pool_type"] == "excluded"
    r = await client.put(
        f"/api/v1/dhcp/pools/{pool_id}", json={"pool_type": "Dynamic"}, headers=headers
    )
    assert r.status_code == 200, r.text
    assert r.json()["pool_type"] == "dynamic"
    assert "10.72.0.100 - 10.72.0.120" in await _rendered_pools(client, headers, server)


@pytest.mark.asyncio
async def test_edit_without_pool_type_still_works(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, scope, _ = await _setup(db_session)
    pool = DHCPPool(
        scope_id=scope.id, name="p", start_ip="10.72.0.10", end_ip="10.72.0.20", pool_type="dynamic"
    )
    db_session.add(pool)
    await db_session.commit()
    r = await client.put(f"/api/v1/dhcp/pools/{pool.id}", json={"name": "x"}, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["pool_type"] == "dynamic"
