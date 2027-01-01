"""#6740: the pool list says which restrictions name a class the group lacks.

Kea accepts a pool bound to a class it does not define and never matches it,
and Edit Pool called every such name "built-in or generated".
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dhcp import DHCPClientClass, DHCPPool, DHCPScope, DHCPServerGroup
from app.models.dhcp_device_policy import DHCPDevicePolicy
from app.models.ipam import IPBlock, IPSpace, Subnet


@pytest.mark.asyncio
async def test_pool_list_flags_only_names_nothing_defines(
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
    block = IPBlock(space_id=space.id, network="10.67.0.0/16", name="b")
    db_session.add(block)
    await db_session.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.67.0.0/24", name="n")
    db_session.add(subnet)
    await db_session.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, name="s")
    db_session.add_all(
        [
            scope,
            DHCPClientClass(group_id=group.id, name="printers"),
            DHCPDevicePolicy(group_id=group.id, name="iot", class_name="spatium-device-iot"),
        ]
    )
    await db_session.flush()
    # ``None`` = the pool has no restriction.
    names = {
        "phones": True,
        "printers": False,
        "spatium-device-iot": False,
        "KNOWN": False,
        "HA_server1": False,
        "voip-0123abcd": False,
        "pxe-0123abcd-4567cdef": False,
        None: False,
    }
    for i, name in enumerate(names):
        db_session.add(
            DHCPPool(
                scope_id=scope.id,
                start_ip=f"10.67.0.{10 + i}",
                end_ip=f"10.67.0.{10 + i}",
                pool_type="dynamic",
                class_restriction=name,
            )
        )
    await db_session.commit()

    r = await client.get(
        f"/api/v1/dhcp/scopes/{scope.id}/pools",
        headers={"Authorization": f"Bearer {create_access_token(str(user.id))}"},
    )
    assert r.status_code == 200, r.text
    assert {p["class_restriction"]: p["class_missing"] for p in r.json()} == names
