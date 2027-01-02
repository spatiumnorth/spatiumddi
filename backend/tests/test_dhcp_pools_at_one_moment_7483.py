"""#7483: the pool doors looked for an overlap, and for the scope's subnet, then
wrote, with nothing held between. Two saves at one moment both answered 201
although the pools overlapped, a pool saved beside a split of its subnet lay
outside its scope, and Kea then refused the whole group's configuration.

Every request runs on a connection of its own. The first is held just before
its commit until the second has finished or is parked on one of its locks."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from typing import Any

import pytest
from httpx import AsyncClient, Response
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.config import settings
from app.db import get_db
from app.main import app
from app.models.dhcp import DHCPPool, DHCPScope
from app.models.ipam import Subnet
from app.services import lock_order
from tests.test_dhcp_import_reservations_in_ipam_6078 import _estate, _res

pytestmark = pytest.mark.asyncio

CIDR = "10.71.5.0/24"
NET = ipaddress.ip_network(CIDR)
HALF = next(NET.subnets())


def _at(host: int) -> str:
    return str(NET.network_address + host)


@pytest.fixture
async def own_sessions(client: AsyncClient) -> AsyncGenerator[Any, None]:
    """Each request, and each caller of the factory, on a connection of its own."""
    engine = create_async_engine(settings.database_url, poolclass=NullPool)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    async def override() -> AsyncGenerator[AsyncSession, None]:
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = override
    yield factory
    await engine.dispose()


async def _done_or_waiting_on(db: AsyncSession, task: asyncio.Task[Any]) -> None:
    """Until ``task`` has ended or is parked on a lock of ``db``'s transaction."""
    pid = (await db.execute(text("SELECT pg_backend_pid()"))).scalar_one()
    for _ in range(400):
        if task.done():
            return
        await db.execute(text("SELECT pg_stat_clear_snapshot()"))
        blocked = await db.execute(
            text("SELECT count(*) FROM pg_stat_activity WHERE :p = ANY(pg_blocking_pids(pid))"),
            {"p": pid},
        )
        if blocked.scalar_one():
            return
        await asyncio.sleep(0.05)
    raise AssertionError("the second request neither ended nor waited")


Request = Callable[[], Awaitable[Any]]


async def _together(monkeypatch: pytest.MonkeyPatch, first: Request, second: Request) -> list[Any]:
    """``second`` sent while ``first`` has checked and written but not committed."""
    real = AsyncSession.commit
    seconds: list[asyncio.Task[Any]] = []
    held = False

    async def _commit(self: AsyncSession) -> None:
        nonlocal held
        if not held:
            held = True
            await self.flush()
            seconds.append(asyncio.create_task(second()))
            await _done_or_waiting_on(self, seconds[0])
        await real(self)

    monkeypatch.setattr(AsyncSession, "commit", _commit)
    one = await asyncio.wait_for(first(), timeout=60)
    assert seconds, "the first request never committed"
    return [one, await asyncio.wait_for(seconds[0], timeout=60)]


class Rig:
    def __init__(self, client: AsyncClient, env: dict[str, Any], scope: str) -> None:
        self.client, self.env, self.scope = client, env, scope

    def post(self, start: int, end: int) -> Request:
        return lambda: self.client.post(
            f"/api/v1/dhcp/scopes/{self.scope}/pools",
            headers=self.env["h"],
            json={"start_ip": _at(start), "end_ip": _at(end)},
        )

    def put(self, pool_id: str, **body: int) -> Request:
        return lambda: self.client.put(
            f"/api/v1/dhcp/pools/{pool_id}",
            headers=self.env["h"],
            json={key: _at(host) for key, host in body.items()},
        )

    def split(self) -> Request:
        return lambda: self.client.post(
            f"/api/v1/ipam/subnets/{self.env['subnet']}/split/commit",
            headers=self.env["h"],
            json={"new_prefix_length": NET.prefixlen + 1, "confirm_cidr": CIDR},
        )

    async def pool(self, start: int, end: int) -> str:
        r = await self.post(start, end)()
        assert r.status_code == 201, r.text
        return str(r.json()["id"])


@pytest.fixture
async def rig(client: AsyncClient, db_session: AsyncSession, own_sessions: Any) -> Rig:
    env = await _estate(db_session)
    subnet = await db_session.get(Subnet, uuid.UUID(env["subnet"]))
    assert subnet is not None
    subnet.network = CIDR
    await db_session.commit()
    r = await client.post(
        f"/api/v1/dhcp/subnets/{env['subnet']}/dhcp-scopes",
        headers=env["h"],
        json={"group_id": env["group"], "name": "s"},
    )
    assert r.status_code == 201, r.text
    return Rig(client, env, str(r.json()["id"]))


async def _pools_are_sound(factory: Any) -> list[tuple[str, str]]:
    """No two live pools of a scope share an address, and each lies inside its
    scope's subnet. Returns the ranges."""
    async with factory() as db:
        rows = (
            await db.execute(
                select(DHCPPool.start_ip, DHCPPool.end_ip, Subnet.network)
                .join(DHCPScope, DHCPScope.id == DHCPPool.scope_id)
                .join(Subnet, Subnet.id == DHCPScope.subnet_id)
            )
        ).all()
    ranges = sorted(
        (ipaddress.ip_address(str(a)), ipaddress.ip_address(str(b))) for a, b, _ in rows
    )
    for a, b, network in rows:
        net = ipaddress.ip_network(str(network))
        assert (
            ipaddress.ip_address(str(a)) in net and ipaddress.ip_address(str(b)) in net
        ), f"pool {a}-{b} is outside {net}"
    for (_, end), (start, _) in zip(ranges, ranges[1:], strict=False):
        assert end < start, f"pools overlap: {ranges}"
    return [(str(a), str(b)) for a, b in ranges]


def _codes(results: list[Response]) -> list[int]:
    return [r.status_code for r in results]


@pytest.mark.parametrize("second", [(40, 90), (10, 60)], ids=["overlapping", "the_same_twice"])
async def test_two_new_pools(
    rig: Rig, own_sessions: Any, monkeypatch: pytest.MonkeyPatch, second: tuple[int, int]
) -> None:
    results = await _together(monkeypatch, rig.post(10, 60), rig.post(*second))

    assert _codes(results) == [201, 409], [r.text for r in results]
    assert "overlaps existing pool" in results[1].json()["detail"]
    assert await _pools_are_sound(own_sessions) == [(_at(10), _at(60))]


async def test_two_pools_that_do_not_overlap(
    rig: Rig, own_sessions: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    results = await _together(monkeypatch, rig.post(10, 30), rig.post(40, 60))

    assert _codes(results) == [201, 201], [r.text for r in results]
    assert len(await _pools_are_sound(own_sessions)) == 2


@pytest.mark.parametrize("new_first", [True, False], ids=["new_first", "edit_first"])
async def test_a_new_pool_and_another_made_longer_over_it(
    rig: Rig, own_sessions: Any, monkeypatch: pytest.MonkeyPatch, new_first: bool
) -> None:
    old = await rig.pool(10, 20)
    new, longer = rig.post(30, 40), rig.put(old, end_ip=35)

    results = await _together(monkeypatch, *((new, longer) if new_first else (longer, new)))

    assert _codes(results) == ([201, 409] if new_first else [200, 409]), [r.text for r in results]
    await _pools_are_sound(own_sessions)


async def test_two_edits_of_one_pool_each_of_one_end(
    rig: Rig, own_sessions: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The half an edit does not send comes from what the other one saved."""
    pool = await rig.pool(10, 50)

    results = await _together(monkeypatch, rig.put(pool, start_ip=40), rig.put(pool, end_ip=30))

    assert _codes(results) == [200, 422], [r.text for r in results]
    assert await _pools_are_sound(own_sessions) == [(_at(40), _at(50))]


@pytest.mark.parametrize("change", ["new", "longer"])
@pytest.mark.parametrize("split_first", [True, False], ids=["split_first", "pool_first"])
async def test_a_pool_beside_a_split(
    rig: Rig,
    own_sessions: Any,
    monkeypatch: pytest.MonkeyPatch,
    change: str,
    split_first: bool,
) -> None:
    # A pool in the lower half holds the scope there; the other save reaches
    # into the upper half.
    old = await rig.pool(10, 20)
    upper = HALF.num_addresses + 20
    write = rig.post(upper, upper + 10) if change == "new" else rig.put(old, end_ip=upper)

    results = await _together(
        monkeypatch, *((rig.split(), write) if split_first else (write, rig.split()))
    )

    saved = 201 if change == "new" else 200
    expected = [200, 422] if split_first else [saved, 409]
    assert _codes(results) == expected, [r.text for r in results]
    await _pools_are_sound(own_sessions)


async def test_a_pool_beside_a_delete_of_its_scope(
    rig: Rig, own_sessions: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def delete() -> Awaitable[Response]:
        return rig.client.delete(f"/api/v1/dhcp/scopes/{rig.scope}", headers=rig.env["h"])

    results = await _together(monkeypatch, delete, rig.post(10, 20))

    assert _codes(results) == [204, 404], [r.text for r in results]


async def test_a_pool_beside_an_imports_overwrite(
    rig: Rig, own_sessions: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Overwrite replaces the scope's pools: one saved while it is about to
    read them is replaced too, not left over the imported one."""
    config = {
        "Dhcp4": {
            "subnet4": [
                {
                    "subnet": CIDR,
                    "pools": [{"pool": f"{_at(30)} - {_at(80)}"}],
                    "reservations": [_res(_at(5), "02:00:00:00:74:83", "seed")],
                }
            ]
        }
    }
    r = await rig.client.post(
        "/api/v1/dhcp/import/kea/preview",
        headers=rig.env["h"],
        files={"file": ("kea.json", json.dumps(config).encode(), "application/json")},
        data={"target_group_id": rig.env["group"]},
    )
    assert r.status_code == 200, r.text
    body = {
        "target_group_id": rig.env["group"],
        "ipam_space_id": rig.env["space"],
        "plan": r.json(),
        "conflict_actions": {CIDR: {"action": "overwrite"}},
    }

    def overwrite() -> Awaitable[Response]:
        return rig.client.post("/api/v1/dhcp/import/kea/commit", headers=rig.env["h"], json=body)

    results = await _together(monkeypatch, rig.post(20, 40), overwrite)

    assert _codes(results) == [201, 200], [r.text for r in results]
    assert await _pools_are_sound(own_sessions) == [(_at(30), _at(80))]


async def test_a_reservation_is_not_held_up_by_a_pool_save(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = AsyncSession.commit
    statuses: list[int] = []
    held = False

    async def _commit(self: AsyncSession) -> None:
        nonlocal held
        if not held:
            # No flush here: that would write the audit row, and hold the
            # audit chain that every other write waits for.
            held = True
            r = await asyncio.wait_for(
                rig.client.post(
                    f"/api/v1/dhcp/scopes/{rig.scope}/statics",
                    headers=rig.env["h"],
                    json={"ip_address": _at(5), "mac_address": "02:00:00:00:74:84"},
                ),
                timeout=20,
            )
            statuses.append(r.status_code)
        await real(self)

    monkeypatch.setattr(AsyncSession, "commit", _commit)
    r = await rig.post(10, 20)()

    assert (r.status_code, statuses) == (201, [201])


async def test_a_wait_that_is_too_long_answers_423(
    rig: Rig, own_sessions: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lock_order, "IPAM_SPACE_LOCK_TIMEOUT", "500ms")
    real = AsyncSession.commit
    seconds: list[Response] = []
    held = False

    async def _commit(self: AsyncSession) -> None:
        nonlocal held
        if not held:
            held = True
            await self.flush()
            seconds.append(await asyncio.wait_for(rig.post(40, 60)(), timeout=30))
        await real(self)

    monkeypatch.setattr(AsyncSession, "commit", _commit)
    r = await rig.post(10, 20)()

    assert r.status_code == 201, r.text
    assert seconds[0].status_code == 423, seconds[0].text
    assert await _pools_are_sound(own_sessions) == [(_at(10), _at(20))]
