"""The MAC block server list names a failed sync without the server's own text
to somebody who may not read DHCP servers.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import Group, Role, User
from app.models.dhcp import DHCPServer, DHCPServerGroup
from app.services.ai.tools.dhcp import ListDHCPMACBlocksArgs, list_dhcp_mac_blocks

STORED = "WinRM to dhcp1.example.com:5986 as EXAMPLE\\svc-dhcp: access is denied"
PLAIN = "the last sync failed"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("resource_types", "expected"),
    [(["dhcp_mac_block"], PLAIN), (["dhcp_mac_block", "dhcp_server"], STORED)],
    ids=["without", "with"],
)
async def test_the_text_goes_with_read_on_the_server(
    client: AsyncClient,
    db_session: AsyncSession,
    resource_types: list[str],
    expected: str,
) -> None:
    role = Role(
        name=f"r-{uuid.uuid4().hex[:6]}",
        description="",
        permissions=[{"action": "read", "resource_type": t} for t in resource_types],
    )
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="T",
        hashed_password=hash_password("x"),
    )
    group = Group(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    group.roles = [role]
    group.users = [user]
    servers = DHCPServerGroup(name=f"s-{uuid.uuid4().hex[:6]}", description="")
    db_session.add_all([role, user, group, servers])
    await db_session.flush()
    db_session.add(
        DHCPServer(
            name="dhcp1",
            driver="windows_dhcp",
            host="192.0.2.5",
            server_group_id=servers.id,
            deny_filter_state={"error": STORED},
        )
    )
    await db_session.commit()
    await db_session.refresh(user, ["groups"])

    r = await client.get(
        f"/api/v1/dhcp/server-groups/{servers.id}/mac-blocks/server-entries",
        headers={"Authorization": f"Bearer {create_access_token(str(user.id))}"},
    )
    assert r.status_code == 200, r.text
    assert [row["error"] for row in r.json()] == [expected]

    listed = await list_dhcp_mac_blocks(
        db_session, user, ListDHCPMACBlocksArgs(group_id=str(servers.id))
    )
    assert [row["unreadable"] for row in listed] == [expected]
