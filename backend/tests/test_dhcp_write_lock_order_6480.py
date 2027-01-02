"""#6480: a change committing beside another writer of a DHCP server's row.

The commit of a DHCP change took every server's row after the audit-chain lock.
"Sync Leases" held its server's row and then asked for that lock, and a Kea
server's edit or config sync flushed its row first. Each was a deadlock and a
500. Held and raced as in ``test_ipam_delete_beside_edit_6208``.
"""

# ruff: noqa: F811  (pytest fixtures imported from the sibling modules)

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.api.v1.dhcp import mac_blocks, servers
from app.models.auth import User
from app.models.dhcp import DHCPServer, DHCPServerGroup
from tests.test_dhcp_write_lock_order_6208 import _fake_windows, _windows  # noqa: F401
from tests.test_ipam_delete_beside_edit_6208 import (  # noqa: F401  (fixtures)
    Race,
    engine,
    race,
    succeeded,
)

pytestmark = pytest.mark.asyncio


async def test_sync_leases_beside_a_new_mac_block(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    race: Race,
) -> None:
    w = await _windows(client, db_session, engine, 103, range(20, 22))

    async def _sync(db: AsyncSession, user: User) -> Any:
        return await servers.sync_leases_now(w.server_id, db, user)

    async def _block(db: AsyncSession, user: User) -> Any:
        return await mac_blocks.create_mac_block(
            w.group_id, mac_blocks.MACBlockCreate(mac_address="02:00:00:00:99:99"), db, user
        )

    # Held with its audit row flushed, before the commit that bumps the servers.
    race.hold(AsyncSession, "commit")
    blocked, synced = await race.run(w.net.user_id, _block, _sync)

    succeeded(synced, blocked)


@pytest.mark.parametrize("write", ["edit", "config-sync"])
async def test_a_write_of_a_kea_server_beside_a_new_mac_block(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    race: Race,
    write: str,
) -> None:
    w = await _windows(
        client, db_session, engine, {"edit": 106, "config-sync": 107}[write], range(0)
    )
    group = DHCPServerGroup(name=uuid.uuid4().hex[:8])
    db_session.add(group)
    await db_session.flush()
    kea = DHCPServer(
        name=uuid.uuid4().hex[:8], driver="kea", host="10.0.0.8", server_group_id=group.id
    )
    other = DHCPServerGroup(name=uuid.uuid4().hex[:8])
    db_session.add_all([kea, other])
    await db_session.commit()

    async def _block(db: AsyncSession, user: User) -> Any:
        return await mac_blocks.create_mac_block(
            w.group_id, mac_blocks.MACBlockCreate(mac_address="02:00:00:00:99:99"), db, user
        )

    async def _write(db: AsyncSession, user: User) -> Any:
        if write == "config-sync":
            return await servers.sync_server(kea.id, db, user)
        # A move reads more after it has set the columns, which flushes the row.
        return await servers.update_server(
            kea.id, servers.ServerUpdate(server_group_id=other.id), db, user
        )

    race.hold(AsyncSession, "commit")
    blocked, written = await race.run(w.net.user_id, _block, _write)

    succeeded(blocked, written)
