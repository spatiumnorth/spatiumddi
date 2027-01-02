"""An edit of a block or a subnet beside a write that recounts it (#883).

A recount holds the audit-chain lock and then writes the subnet and block rows
(``router._lock_for_recount``). Since #883 an edit locks its row before it
reads the old values. Taken before the audit-chain lock, each waits for the
other (40P01), and one of the two requests answers 500.

The test is the recount: it holds the audit-chain lock until the edit is parked
on it, then takes the rows. No timed sleep decides anything.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.api.v1.ipam import router
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.ipam import IPBlock, Subnet
from app.services.audit_chain import lock_audit_chain
from tests.test_dhcp_static_readdress_live_lease import _superadmin_token
from tests.test_ipam_delete_beside_edit_6208 import (  # noqa: F401
    Net,
    engine,
    make_net,
    make_subnet,
)

pytestmark = pytest.mark.asyncio


async def _edit(kind: str, net: Net, other: uuid.UUID, db: AsyncSession, user: User) -> Any:
    if kind in ("block", "block-move"):
        fields: dict[str, Any] = {"description": "edited"}
        if kind == "block-move":
            fields["parent_block_id"] = None
        return await router.update_block(
            uuid.UUID(net.block_id), router.IPBlockUpdate(**fields), user, db
        )
    if kind == "subnets-bulk":
        ids = sorted([net.subnet_id, other], reverse=True)
        return await router.bulk_edit_subnets(
            router.SubnetBulkEditRequest(
                subnet_ids=ids, changes=router.SubnetBulkChanges(description="edited")
            ),
            user,
            db,
        )
    fields = {
        "subnet": {},
        "subnet-gateway": {"gateway": net.address(254)},
        "subnet-boundary-rows": {"manage_auto_addresses": True},
    }[kind]
    return await router.update_subnet(
        net.subnet_id, router.SubnetUpdate(description="edited", **fields), user, db
    )


@pytest.mark.parametrize(
    ("kind", "second"),
    [
        ("block", 101),
        ("block-move", 102),
        ("subnet", 103),
        ("subnet-gateway", 104),
        ("subnet-boundary-rows", 105),
        ("subnets-bulk", 106),
    ],
)
async def test_an_edit_waits_for_a_recount_without_holding_its_rows(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,  # noqa: F811
    kind: str,
    second: int,
) -> None:
    net = await make_net(client, db_session, second)
    h = {"Authorization": f"Bearer {await _superadmin_token(db_session)}"}
    await db_session.commit()
    other = uuid.UUID(await make_subnet(client, h, net, f"10.{second}.2.0/24"))

    async def _run() -> Any:
        async with AsyncSession(engine, expire_on_commit=False) as db:
            user = await db.get(User, net.user_id)
            assert user is not None
            return await _edit(kind, net, other, db, user)

    async with AsyncSession(engine) as recount:
        await lock_audit_chain(recount)
        pid = await recount.scalar(text("SELECT pg_backend_pid()"))
        task = asyncio.create_task(_run())
        try:
            async with asyncio.timeout(30):
                while not await recount.scalar(
                    text(
                        "SELECT count(*) FROM pg_stat_activity "
                        "WHERE :pid = ANY(pg_blocking_pids(pid))"
                    ),
                    {"pid": pid},
                ):
                    assert not task.done(), task.exception() or "never took the audit-chain lock"
                    await asyncio.sleep(0.05)
                    await recount.execute(text("SELECT pg_stat_clear_snapshot()"))
            # NOWAIT: a row the parked edit holds is an error here, not a wait.
            for model, ids in (
                (Subnet, [net.subnet_id, other]),
                (IPBlock, [uuid.UUID(net.block_id)]),
            ):
                await recount.execute(
                    select(model.id)
                    .where(model.id.in_(ids))
                    .order_by(model.id)
                    .with_for_update(key_share=True, nowait=True)
                )
        finally:
            await recount.rollback()
            result = (await asyncio.gather(task, return_exceptions=True))[0]
    assert not isinstance(result, BaseException), repr(result)

    resource, edited = ("ip_block", net.block_id) if "block" in kind else ("subnet", net.subnet_id)
    row = await db_session.scalar(
        select(AuditLog).where(
            AuditLog.resource_type == resource,
            AuditLog.resource_id == str(edited),
            AuditLog.action == "update",
        )
    )
    assert row is not None and "description" in (row.changed_fields or [])
