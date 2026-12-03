"""#5216: a scope restored over addresses allocated while it was in the Trash warns."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dhcp import DHCPPool, DHCPScope, DHCPServerGroup
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet


@pytest.mark.asyncio
async def test_scope_restore_warns_of_addresses_in_dynamic_pool(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    db = db_session
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="x",
        hashed_password=hash_password("x"),
        is_superadmin=True,
        force_password_change=False,
        password_changed_at=datetime.now(UTC),
    )
    grp = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add_all([user, grp, space])
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.30.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.30.1.0/24", name="s")
    db.add(subnet)
    await db.flush()
    scope = DHCPScope(group_id=grp.id, subnet_id=subnet.id, is_active=True)
    db.add(scope)
    await db.flush()
    db.add(
        DHCPPool(scope_id=scope.id, start_ip="10.30.1.10", end_ip="10.30.1.20", pool_type="dynamic")
    )
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    scid, sid = scope.id, subnet.id
    await db.commit()

    gone = await client.delete(f"/api/v1/dhcp/scopes/{scid}", headers=headers)
    assert gone.status_code == 204, gone.text
    db.add(IPAddress(subnet_id=sid, address="10.30.1.12", status="allocated", hostname="web1"))
    await db.commit()

    back = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scid}/restore", headers=headers)
    assert back.status_code == 200, back.text
    warnings = back.json()["warnings"]
    assert len(warnings) == 1
    assert "10.30.1.12" in warnings[0] and "web1" in warnings[0]
    assert "conflict with dynamic DHCP leases" in warnings[0]


@pytest.mark.asyncio
async def test_scope_restore_clean_pool_has_no_warning(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    db = db_session
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="x",
        hashed_password=hash_password("x"),
        is_superadmin=True,
        force_password_change=False,
        password_changed_at=datetime.now(UTC),
    )
    grp = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add_all([user, grp, space])
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.31.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.31.1.0/24", name="s")
    db.add(subnet)
    await db.flush()
    scope = DHCPScope(group_id=grp.id, subnet_id=subnet.id, is_active=True)
    db.add(scope)
    await db.flush()
    db.add(
        DHCPPool(scope_id=scope.id, start_ip="10.31.1.10", end_ip="10.31.1.20", pool_type="dynamic")
    )
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    scid = scope.id
    await db.commit()
    assert (await client.delete(f"/api/v1/dhcp/scopes/{scid}", headers=headers)).status_code == 204
    back = await client.post(f"/api/v1/admin/trash/dhcp_scope/{scid}/restore", headers=headers)
    assert back.status_code == 200, back.text
    assert back.json()["warnings"] == []
