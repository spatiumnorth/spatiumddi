"""#6208: the Windows lease pull beside a delete of what it read.

A permanent address delete that ran between the pull's read of the server and
its writes had its reservations created again from the stale read. A scope
delete takes the scope row and then the address rows, which the pull holds
while it writes that scope row: the pull takes the scope's gate.
"""

# ruff: noqa: F811  (pytest fixtures imported from the sibling modules)

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.api.v1.dhcp import statics
from app.api.v1.ipam import router
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPStaticAssignment
from app.models.ipam import IPAddress
from app.services.ai.operations import get_operation
from app.services.ai.operations_risky import DeleteScopeArgs
from app.services.dhcp import pull_leases, windows_writethrough
from tests.test_dhcp_write_lock_order_6208 import (  # noqa: F401  (fixtures)
    FakeWindows,
    Race,
    _fake_windows,
    _pull,
    _pull_once,
    _reservations,
    _windows,
    engine,
    race,
    succeeded,
)

pytestmark = pytest.mark.asyncio


async def test_a_pull_does_not_bring_back_what_a_permanent_delete_removed(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    w = await _windows(client, db_session, engine, 106, range(20, 24))
    rows = await _reservations(engine, w)
    gone = [w.net.address(20), w.net.address(21)]
    ids = [rows[a][0] for a in gone]
    real = FakeWindows.get_scopes

    async def _read_then_delete(self: Any, server: Any) -> list[dict[str, Any]]:
        read = await real(self, server)
        async with AsyncSession(engine, expire_on_commit=False) as db:
            user = await db.get(User, w.net.user_id)
            await router.bulk_delete_addresses(
                router.IPAddressBulkDeleteRequest(ip_ids=ids, permanent=True), user, db, None
            )
        return read

    monkeypatch.setattr(FakeWindows, "get_scopes", _read_then_delete)
    async with AsyncSession(engine, expire_on_commit=False) as db:
        result = await _pull_once(db, w)

    assert not result.errors, result.errors
    assert sorted(await _reservations(engine, w)) == [w.net.address(22), w.net.address(23)]
    async with AsyncSession(engine) as db:
        left = await db.scalars(
            select(DHCPStaticAssignment.ip_address)
            .join(DHCPScope, DHCPScope.id == DHCPStaticAssignment.scope_id)
            .where(DHCPScope.group_id == w.group_id)
        )
        assert not set(gone) & {str(a) for a in left}
        addresses = await db.scalars(select(IPAddress.id).where(IPAddress.id.in_(ids)))
        assert addresses.all() == []


async def test_pull_beside_a_delete_of_its_scope(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    race: Race,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    w = await _windows(client, db_session, engine, 107, range(20, 24))
    async with AsyncSession(engine) as db:
        scope_id = await db.scalar(select(DHCPScope.id).where(DHCPScope.group_id == w.group_id))

    async def _pushed(*_args: Any) -> None:
        return None

    # The push to the server is not what is judged here.
    monkeypatch.setattr(windows_writethrough, "push_scope_delete", _pushed)
    real = FakeWindows.get_scopes

    async def _longer(self: Any, server: Any) -> list[dict[str, Any]]:
        return [{**s, "lease_time": 7200} for s in await real(self, server)]

    monkeypatch.setattr(FakeWindows, "get_scopes", _longer)

    async def _delete(db: AsyncSession, user: User) -> Any:
        op = get_operation("delete_scope")
        assert op is not None
        return await op.apply(db, user, DeleteScopeArgs(scope_id=scope_id))

    # Held with its address rows locked and the scope row not yet written.
    race.hold(pull_leases, "_upsert_scope")
    pulled, deleted = await race.run(w.net.user_id, _pull(w), _delete)

    succeeded(pulled, deleted)


@pytest.mark.parametrize("permanent", [False, True])
async def test_a_pull_does_not_bring_back_a_scope_deleted_after_its_read(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
    permanent: bool,
) -> None:
    w = await _windows(client, db_session, engine, 108 + permanent, range(20, 22))
    async with AsyncSession(engine) as db:
        scope_id = await db.scalar(select(DHCPScope.id).where(DHCPScope.group_id == w.group_id))

    async def _pushed(*_args: Any) -> None:
        return None

    monkeypatch.setattr(windows_writethrough, "push_scope_delete", _pushed)
    real = FakeWindows.get_scopes

    async def _read_then_delete(self: Any, server: Any) -> list[dict[str, Any]]:
        read = await real(self, server)
        async with AsyncSession(engine, expire_on_commit=False) as db:
            op = get_operation("delete_scope")
            user = await db.get(User, w.net.user_id)
            assert op is not None and user is not None
            await op.apply(db, user, DeleteScopeArgs(scope_id=scope_id, permanent=permanent))
        return read

    monkeypatch.setattr(FakeWindows, "get_scopes", _read_then_delete)
    async with AsyncSession(engine, expire_on_commit=False) as db:
        result = await _pull_once(db, w)

    assert any("was deleted in SpatiumDDI" in m for m in result.warnings), result.warnings
    async with AsyncSession(engine) as db:
        live = await db.scalars(select(DHCPScope.id).where(DHCPScope.group_id == w.group_id))
        assert live.all() == []


async def test_a_pull_does_not_bring_back_a_reservation_deleted_after_its_read(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    w = await _windows(client, db_session, engine, 112, range(20, 23))
    _, static_id = (await _reservations(engine, w))[w.net.address(20)]

    async def _pushed(*_args: Any, **_kwargs: Any) -> list[str]:
        return []

    monkeypatch.setattr(statics, "push_static_change", _pushed)
    real = FakeWindows.get_scopes

    async def _read_then_delete(self: Any, server: Any) -> list[dict[str, Any]]:
        read = await real(self, server)
        async with AsyncSession(engine, expire_on_commit=False) as db:
            user = await db.get(User, w.net.user_id)
            await statics.delete_static(static_id, db, user)
        return read

    monkeypatch.setattr(FakeWindows, "get_scopes", _read_then_delete)
    async with AsyncSession(engine, expire_on_commit=False) as db:
        result = await _pull_once(db, w)

    assert not result.errors, result.errors
    assert sorted(await _reservations(engine, w)) == [w.net.address(21), w.net.address(22)]
