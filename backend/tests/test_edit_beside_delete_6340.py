"""#6340: an edit read its row back after the commit. The commit frees the row,
so a delete waiting for it could remove it first, and the saved edit answered
500 (``Could not refresh instance``). Here the delete runs exactly there."""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.api.v1.dhcp import statics
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPServerGroup
from app.models.ipam import IPAddress
from tests.test_ipam_delete_beside_edit_6208 import (  # noqa: F401 — fixtures
    Net,
    add_address,
    delete,
    edit,
    engine,
    make_net,
)

pytestmark = pytest.mark.asyncio


async def _run_with_delete_after_commit(
    engine: AsyncEngine,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    net: Net,
    address: str,
    write: Callable[[AsyncSession, User], Awaitable[Any]],
) -> Any:
    real = AsyncSession.commit
    deleted: list[uuid.UUID] = []

    async with AsyncSession(engine, expire_on_commit=False) as mine:

        async def _commit(self: AsyncSession) -> None:
            await real(self)
            if self is not mine or deleted:
                return
            async with AsyncSession(engine, expire_on_commit=False) as other:
                ip_id = await other.scalar(select(IPAddress.id).where(IPAddress.address == address))
                deleted.append(ip_id)
                await delete(ip_id)(other, await other.get(User, net.user_id))

        monkeypatch.setattr(AsyncSession, "commit", _commit)
        result = await write(mine, await mine.get(User, net.user_id))
    assert deleted, "the delete never ran"
    return result


async def _scope(db: AsyncSession, net: Net) -> uuid.UUID:
    group = DHCPServerGroup(name=uuid.uuid4().hex[:8])
    db.add(group)
    await db.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=net.subnet_id, name="s", is_active=True)
    db.add(scope)
    await db.commit()
    return scope.id


async def test_address_edit(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    net = await make_net(client, db_session, 160)
    victim = await add_address(engine, net, 20)
    out = await _run_with_delete_after_commit(
        engine, monkeypatch, net, net.address(20), edit(victim)
    )
    assert out.description == "edited"


@pytest.mark.parametrize("change", ["create", "update"])
async def test_reservation_write(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    change: str,
) -> None:
    net = await make_net(client, db_session, 161 if change == "create" else 162)
    scope_id = await _scope(db_session, net)

    async def _create(db: AsyncSession, user: User) -> Any:
        body = statics.StaticCreate(
            ip_address=net.address(30), mac_address="aa:bb:cc:63:40:01", hostname="res"
        )
        return await statics.create_static(scope_id, body, db, user)

    write = _create
    if change == "update":
        async with AsyncSession(engine, expire_on_commit=False) as db:
            static_id = (await _create(db, await db.get(User, net.user_id))).id

        async def write(db: AsyncSession, user: User) -> Any:
            return await statics.update_static(
                static_id, statics.StaticUpdate(description="edited"), db, user
            )

    out = await _run_with_delete_after_commit(engine, monkeypatch, net, net.address(30), write)
    assert str(out.ip_address) == net.address(30)
