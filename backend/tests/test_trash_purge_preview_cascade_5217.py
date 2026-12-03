"""A Trash purge's approval request counts what the purge takes (#5217)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPServerGroup
from app.models.ipam import IPAddress
from tests.test_trash_purge_approval import (
    _module,
    _policy,
    _superadmin,
    _trashed,
)


async def _scope_and_ip(db: AsyncSession, subnet_id: uuid.UUID) -> None:
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    db.add(
        DHCPScope(
            group_id=group.id,
            subnet_id=subnet_id,
            name="sc",
            deleted_at=datetime.now(UTC),
        )
    )
    db.add(IPAddress(subnet_id=subnet_id, address="10.77.1.5", status="allocated"))
    await db.flush()


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["subnet", "ip_block"])
async def test_trash_purge_request_counts_scopes_and_addresses(
    client: AsyncClient, db_session: AsyncSession, kind: str
) -> None:
    from sqlalchemy import select

    from app.models.ipam import Subnet

    await _module(db_session, True)
    await _policy(db_session, kind, applies_to_superadmin=True)
    _, row_id = await _trashed(db_session, kind)
    sn = (
        await db_session.execute(
            select(Subnet).execution_options(include_deleted=True).where(Subnet.name == "s")
        )
    ).scalar_one()
    await _scope_and_ip(db_session, sn.id)
    _, h = await _superadmin(db_session)

    r = await client.delete(f"/api/v1/admin/trash/{kind}/{row_id}", headers=h)
    assert r.status_code == 202, r.text
    assert "cascades 1 DHCP scope(s) + 1 IP row(s)" in r.json()["preview_text"]
