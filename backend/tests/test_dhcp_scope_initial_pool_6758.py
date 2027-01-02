"""A scope and its first pool are one request: both are stored or neither
(#6758). And the DHCP Editor reads subnets (#6795)."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.main import _BUILTIN_ROLES
from app.models.auth import User
from app.models.dhcp import DHCPPool, DHCPScope, DHCPServerGroup
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet


@pytest.mark.asyncio
async def test_a_refused_initial_pool_leaves_no_scope(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Test",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    space = IPSpace(name=f"s-{uuid.uuid4().hex[:6]}", description="")
    db_session.add_all([user, space])
    await db_session.flush()
    block = IPBlock(space_id=space.id, network="10.20.21.0/24", name="b")
    db_session.add(block)
    await db_session.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.20.21.0/24", name="s")
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add_all([subnet, group])
    await db_session.flush()
    db_session.add(IPAddress(subnet_id=subnet.id, address="10.20.21.15", status="allocated"))
    await db_session.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    url = f"/api/v1/dhcp/subnets/{subnet.id}/dhcp-scopes"

    def body(end: str) -> dict:
        return {
            "group_id": str(group.id),
            "name": "n",
            "initial_pool": {"start_ip": "10.20.21.10", "end_ip": end},
        }

    r = await client.post(url, json=body("10.20.22.199"), headers=headers)
    assert r.status_code == 422 and "not inside" in r.text, r.text
    assert (await db_session.execute(select(DHCPScope))).scalars().all() == []

    async def _push(*_a: Any, warnings: list[str], **_k: Any) -> None:
        warnings.append("dc1 did not take all of it")

    monkeypatch.setattr("app.api.v1.dhcp.scopes.push_scope_upsert", _push)
    r = await client.post(url, json=body("10.20.21.199"), headers=headers)
    assert r.status_code == 201, r.text
    assert [a["address"] for a in r.json()["initial_pool_existing_ips"]] == ["10.20.21.15"]
    assert r.json()["warnings"] == ["dc1 did not take all of it"]  # #7442
    (pool,) = (await db_session.execute(select(DHCPPool))).scalars().all()
    assert (str(pool.end_ip), pool.pool_type, pool.name) == ("10.20.21.199", "dynamic", "default")


def test_the_dhcp_editor_reads_subnets() -> None:
    _, perms = _BUILTIN_ROLES["DHCP Editor"]
    assert {"action": "read", "resource_type": "subnet"} in perms
    assert not any(p["resource_type"] == "subnet" and p["action"] != "read" for p in perms)
