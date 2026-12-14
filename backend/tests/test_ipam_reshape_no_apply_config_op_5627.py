"""#5627: subnet split / merge / resize queue no ``apply_config`` op.

The DHCP agent's config long-poll answers at once while any op is pending. The
bundle change these operations make already shifts the ETag (and dirties the
stored bundle), so an op on top only kept the poll answering until the agent
acked it. The servers are still woken.
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPConfigOp, DHCPScope, DHCPServer, DHCPServerGroup
from app.services.dhcp.config_bundle import build_config_bundle
from app.services.ipam.resize import commit_subnet_resize
from app.services.ipam.subnet_merge import commit_subnet_merge
from app.services.ipam.subnet_split import commit_subnet_split
from tests.test_subnet_merge import _make_pair
from tests.test_subnet_split import _make_subnet


async def _kea_scope(db: AsyncSession, subnet_id: uuid.UUID) -> DHCPServer:
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add(group)
    await db.flush()
    server = DHCPServer(
        name=f"s-{uuid.uuid4().hex[:6]}",
        driver="kea",
        host="127.0.0.1",
        server_group_id=group.id,
    )
    db.add(server)
    db.add(DHCPScope(group_id=group.id, subnet_id=subnet_id, name="sc", address_family="ipv4"))
    await db.flush()
    return server


async def _ops(db: AsyncSession, server: DHCPServer) -> list[DHCPConfigOp]:
    res = await db.execute(select(DHCPConfigOp).where(DHCPConfigOp.server_id == server.id))
    return list(res.scalars().all())


@pytest.mark.asyncio
async def test_split_queues_no_apply_config_op(db_session: AsyncSession) -> None:
    subnet = await _make_subnet(db_session, "10.0.0.0/24")
    server = await _kea_scope(db_session, subnet.id)
    before = (await build_config_bundle(db_session, server)).etag

    await commit_subnet_split(db_session, subnet, 25, confirm_cidr="10.0.0.0/24")

    assert await _ops(db_session, server) == []
    assert (await build_config_bundle(db_session, server)).etag != before


@pytest.mark.asyncio
async def test_merge_queues_no_apply_config_op(db_session: AsyncSession) -> None:
    a, b = await _make_pair(db_session)
    server = await _kea_scope(db_session, a.id)
    before = (await build_config_bundle(db_session, server)).etag

    await commit_subnet_merge(db_session, a, [b.id], confirm_cidr="10.0.0.0/24")

    assert await _ops(db_session, server) == []
    assert (await build_config_bundle(db_session, server)).etag != before


@pytest.mark.asyncio
async def test_resize_queues_no_apply_config_op(db_session: AsyncSession) -> None:
    subnet = await _make_subnet(db_session, "10.0.0.0/24")
    server = await _kea_scope(db_session, subnet.id)
    before = (await build_config_bundle(db_session, server)).etag

    await commit_subnet_resize(db_session, subnet, "10.0.0.0/23")

    assert await _ops(db_session, server) == []
    assert (await build_config_bundle(db_session, server)).etag != before
