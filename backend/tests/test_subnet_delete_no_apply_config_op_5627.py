"""#5627: a permanent subnet delete queues no ``apply_config`` op.

The DHCP agent's config long-poll answers at once while any op is pending, and
the agent acks an op only at its periodic heartbeat, so an op queued here kept
the long-poll answering (the agent re-rendering and re-applying the same bundle
about once a second) for the 5 to 23 s until that ack. The scopes' removal
already shifts the bundle ETag, so the poll answers on its own.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPConfigOp, DHCPScope, DHCPServer, DHCPServerGroup
from app.services.dhcp.config_bundle import build_config_bundle
from tests.test_approval_workflows import _auth, _subnet, _user


async def _scope(
    db: AsyncSession, subnet_id: uuid.UUID
) -> tuple[DHCPScope, DHCPServer, DHCPServerGroup]:
    group = DHCPServerGroup(name="g-5627")
    db.add(group)
    await db.flush()
    server = DHCPServer(name="s-5627", driver="kea", host="127.0.0.1", server_group_id=group.id)
    scope = DHCPScope(group_id=group.id, subnet_id=subnet_id, name="sc", address_family="ipv4")
    db.add_all([server, scope])
    await db.flush()
    return scope, server, group


@pytest.mark.asyncio
async def test_permanent_delete_queues_no_apply_config_op(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet = await _subnet(db_session)
    _scope_row, server, _group = await _scope(db_session, subnet.id)
    await db_session.commit()
    etag_before = (await build_config_bundle(db_session, server)).etag
    _, token = await _user(db_session, name="su", superadmin=True)

    r = await client.delete(
        f"/api/v1/ipam/subnets/{subnet.id}?permanent=true&force=true", headers=_auth(token)
    )
    assert r.status_code == 204, r.text

    ops = (
        (await db_session.execute(select(DHCPConfigOp).where(DHCPConfigOp.server_id == server.id)))
        .scalars()
        .all()
    )
    assert ops == []
    # The scope is gone, so the bundle the agent polls for did change: the
    # ETag long-poll converges without an op.
    await db_session.refresh(server)
    assert (await build_config_bundle(db_session, server)).etag != etag_before
