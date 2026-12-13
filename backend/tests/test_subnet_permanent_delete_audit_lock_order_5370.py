"""#5370: a permanent subnet delete locks the subnet's address rows BEFORE the
audit-chain lock.

A Sync DNS Apply holds an address row from its record write until its commit,
where it asks for the audit-chain advisory lock. The permanent delete used to
stage its audit rows first, so its next flush took the chain lock and the
cascade's ``DELETE FROM ip_address`` then waited for the Apply's row: 40P01.

The test holds one address row ``FOR UPDATE`` (the Apply's position), starts
the delete, waits until Postgres reports the delete parked on a lock, and
asserts the chain lock is still FREE: the delete is waiting for the row and
holds nothing the Apply needs. Releasing the row lets the delete finish.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import AsyncGenerator

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.security import hash_password
from app.models.auth import User
from app.models.ipam import IPAddress, Subnet
from app.services.ai.operations_risky import DeleteSubnetArgs, _apply_delete_subnet
from app.services.audit_chain import _AUDIT_CHAIN_LOCK_KEY
from tests.test_lock_order_3617 import _plain_subnet

_DEADLINE_S = 20.0


@pytest.fixture
async def engine() -> AsyncGenerator[AsyncEngine, None]:
    eng = create_async_engine(os.environ["DATABASE_URL"], poolclass=NullPool)
    try:
        yield eng
    finally:
        await eng.dispose()


@pytest.mark.asyncio
async def test_permanent_subnet_delete_waits_for_addresses_without_the_audit_lock(
    db_session: AsyncSession, engine: AsyncEngine
) -> None:
    subnet = await _plain_subnet(db_session, "10.53.70.0/24")
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Test",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    ip = IPAddress(subnet_id=subnet.id, address="10.53.70.5", status="allocated", hostname="h5")
    db_session.add_all([user, ip])
    await db_session.commit()
    subnet_id, user_id, ip_id = subnet.id, user.id, ip.id

    async with AsyncSession(engine, expire_on_commit=False) as holder:
        await holder.execute(select(IPAddress.id).where(IPAddress.id == ip_id).with_for_update())

        async def _delete() -> None:
            async with AsyncSession(engine, expire_on_commit=False) as db:
                u = await db.get(User, user_id)
                await _apply_delete_subnet(
                    db, u, DeleteSubnetArgs(subnet_id=subnet_id, force=True, permanent=True)
                )

        task = asyncio.create_task(_delete())
        chain_free = False
        try:
            async with AsyncSession(engine) as probe:
                loop = asyncio.get_running_loop()
                deadline = loop.time() + _DEADLINE_S
                while True:
                    assert not task.done(), "the delete finished while the row was held"
                    await probe.execute(text("SELECT pg_stat_clear_snapshot()"))
                    parked = (
                        await probe.execute(
                            text(
                                "SELECT count(*) FROM pg_stat_activity "
                                "WHERE wait_event_type = 'Lock' AND pid <> pg_backend_pid()"
                            )
                        )
                    ).scalar_one()
                    if parked:
                        break
                    assert loop.time() < deadline, "the delete never parked on a lock"
                    await asyncio.sleep(0.05)
                chain_free = (
                    await probe.execute(
                        text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": _AUDIT_CHAIN_LOCK_KEY}
                    )
                ).scalar_one()
                await probe.rollback()
        finally:
            await holder.rollback()
            await asyncio.wait_for(task, timeout=60)

    assert chain_free, "the delete holds the audit-chain lock while it waits for an address row"
    gone = (
        await db_session.execute(
            select(Subnet.id).where(Subnet.id == subnet_id).execution_options(include_deleted=True)
        )
    ).scalar_one_or_none()
    assert gone is None
