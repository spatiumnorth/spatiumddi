"""Bulk allocate's preview refuses a multicast subnet as the commit does (#5165)."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.ipam import IPBlock, IPSpace, Subnet


@pytest.mark.asyncio
async def test_preview_refuses_multicast_like_commit(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = User(
        username=f"u5165-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="admin",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    user.groups = []
    db_session.add(user)
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db_session.add(space)
    await db_session.flush()
    block = IPBlock(space_id=space.id, network="239.255.0.0/24", name="b")
    db_session.add(block)
    await db_session.flush()
    subnet = Subnet(
        space_id=space.id, block_id=block.id, network="239.255.0.0/28", name="s", kind="multicast"
    )
    db_session.add(subnet)
    await db_session.flush()
    await db_session.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    body = {
        "range_start": "239.255.0.1",
        "range_end": "239.255.0.4",
        "hostname_template": "host-{n}",
        "create_dns_records": False,
    }
    base = f"/api/v1/ipam/subnets/{subnet.id}/bulk-allocate"
    commit = await client.post(base, json=body, headers=headers)
    preview = await client.post(f"{base}/preview", json=body, headers=headers)
    assert commit.status_code == 422
    assert preview.status_code == 422, preview.text
    assert preview.json()["detail"] == commit.json()["detail"]
    assert "multicast" in preview.json()["detail"]
