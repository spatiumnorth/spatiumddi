"""A transaction that marks the DHCP bundles and writes a server row of its own
takes the rows in one order with every other marker (#6717).

``agent_bundle._bump`` locks every agent server's row at commit, lowest id
first. An agent's heartbeat that reported a new set of applied subnets came
there with its own row in hand and asked for the lower ones, while a DHCP
change that had those waited for that row: 40P01, a bare 500 for one of them.

Each test sends two requests through the real routes, every request on a
connection of its own. A third transaction holds a row the first one needs (a
commit that takes its time), the second request starts once Postgres reports
the first one waiting, and the row is let go once both wait. Postgres then has
one order to run them in, or a cycle.
"""

from __future__ import annotations

import asyncio
import contextlib
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import Executable, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dhcp import agents as dhcp_agents
from app.core.security import create_access_token, hash_password
from app.db import get_db
from app.main import app
from app.models.auth import User
from app.models.dhcp import DHCPServer, DHCPServerGroup
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.models.metrics import DHCPMetricSample
from tests.conftest import _TestSessionLocal
from tests.test_dhcp_windows_scope_sync import _patch as _windows_reports
from tests.test_dhcp_windows_scope_sync import wire_scope

_STEP = 20.0  # bound on any single wait; Postgres breaks a deadlock after 1 s

Request = Callable[[], Awaitable[Response]]


@pytest_asyncio.fixture
async def api() -> AsyncGenerator[AsyncClient, None]:
    """A client whose every request has its own session, as in production."""

    async def own_session() -> AsyncGenerator[AsyncSession, None]:
        async with _TestSessionLocal() as session:
            yield session

    app.dependency_overrides[get_db] = own_session
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client
    app.dependency_overrides.clear()


class Estate:
    """One group, a subnet without a scope, and three Kea servers whose ids
    rise in this order: ``low`` (held by the slow commit), ``mid``, ``high``.
    ``windows`` has the highest id of all."""

    def __init__(self, api: AsyncClient) -> None:
        self.api = api
        self.ids = sorted(uuid.uuid4() for _ in range(4))
        self.low, self.mid, self.high, self.windows = self.ids

    async def create(self, db: AsyncSession) -> Estate:
        user = User(
            username=f"u-{uuid.uuid4().hex[:8]}",
            email=f"{uuid.uuid4().hex[:8]}@example.test",
            display_name="x",
            hashed_password=hash_password("x"),
            is_superadmin=True,
            force_password_change=False,
            password_changed_at=datetime.now(UTC),
        )
        group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
        win_group = DHCPServerGroup(name=f"w-{uuid.uuid4().hex[:6]}", description="")
        space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
        db.add_all([user, group, win_group, space])
        await db.flush()
        block = IPBlock(space_id=space.id, network="10.67.0.0/16", name="b")
        db.add(block)
        await db.flush()
        subnet = Subnet(space_id=space.id, block_id=block.id, network="10.67.1.0/24", name="s")
        servers = [
            DHCPServer(
                id=sid,
                name=f"kea-{n}-{uuid.uuid4().hex[:6]}",
                driver="kea",
                host=f"10.67.0.{n + 2}",
                roles=["standalone"],
                server_group_id=group.id,
                agent_id=uuid.uuid4(),
                agent_approved=True,
                agent_capabilities=[],
                agent_fingerprint="fp",
            )
            for n, sid in enumerate(self.ids[:3])
        ]
        db.add_all([subnet, *servers])
        db.add(
            DHCPServer(
                id=self.windows,
                name=f"win-{uuid.uuid4().hex[:6]}",
                driver="windows_dhcp",
                host="127.0.0.1",
                server_group_id=win_group.id,
            )
        )
        await db.commit()
        self.group_id, self.win_group_id, self.subnet_id = group.id, win_group.id, subnet.id
        self.names = {s.id: s.name for s in servers}
        self.agents = {s.id: s.agent_id for s in servers}
        self.admin = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
        return self

    def add_scope(self) -> Request:
        return lambda: self.api.post(
            f"/api/v1/dhcp/subnets/{self.subnet_id}/dhcp-scopes",
            headers=self.admin,
            json={"group_id": str(self.group_id), "name": "s"},
        )

    def add_mac_block(self) -> Request:
        return lambda: self.api.post(
            f"/api/v1/dhcp/server-groups/{self.win_group_id}/mac-blocks",
            headers=self.admin,
            json={"mac_address": "02:00:00:00:67:17"},
        )

    def heartbeat(self, server_id: uuid.UUID, **report: Any) -> Request:
        token, _ = dhcp_agents.mint_agent_token(
            server_id=str(server_id), agent_id=str(self.agents[server_id]), fingerprint="fp"
        )
        return lambda: self.api.post(
            "/api/v1/dhcp/agents/heartbeat",
            headers={"Authorization": f"Bearer {token}"},
            json={"status": "ok", **report},
        )

    def register_with_new_capability(self, monkeypatch: pytest.MonkeyPatch) -> Request:
        monkeypatch.setenv("DHCP_AGENT_KEY", "psk")
        return lambda: self.api.post(
            "/api/v1/dhcp/agents/register",
            headers={"X-DHCP-Agent-Key": "psk"},
            json={
                "hostname": self.names[self.high],
                "agent_id": str(self.agents[self.high]),
                "fingerprint": "fp",
                "capabilities": ["ha_peer_tls"],
            },
        )

    async def marks(self) -> list[int]:
        """``bundle_dirty_seq`` of the Kea servers that are left, in id order."""
        async with _TestSessionLocal() as db:
            seqs = await db.execute(
                select(DHCPServer.bundle_dirty_seq)
                .where(DHCPServer.driver == "kea")
                .order_by(DHCPServer.id)
            )
            return list(seqs.scalars())


@pytest_asyncio.fixture
async def estate(api: AsyncClient, db_session: AsyncSession) -> Estate:
    return await Estate(api).create(db_session)


async def _until_waiting(count: int, tasks: list[asyncio.Task[Response]]) -> None:
    """Until ``count`` backends of this database wait for a lock."""
    async with _TestSessionLocal() as probe:
        for _ in range(int(_STEP / 0.05)):
            for task in tasks:
                assert not task.done(), f"answered instead of waiting: {task.result()}"
            waiting = await probe.scalar(
                text(
                    "SELECT count(*) FROM pg_stat_activity"
                    " WHERE datname = current_database() AND wait_event_type = 'Lock'"
                )
            )
            await probe.rollback()  # a fresh pg_stat_activity snapshot each time
            if waiting == count:
                return
            await asyncio.sleep(0.05)
    raise AssertionError(f"{count} requests never waited for a lock")


def _hold_row(server_id: uuid.UUID) -> Executable:
    return select(DHCPServer.id).where(DHCPServer.id == server_id).with_for_update(key_share=True)


async def _side_by_side(held: Executable, *requests: Request) -> list[int]:
    """The status of each request. They are sent in this order, each one once
    the one before it waits, while another transaction holds what ``held``
    locks; it lets go when all of them wait."""
    tasks: list[asyncio.Task[Response]] = []
    async with _TestSessionLocal() as slow_commit:
        await slow_commit.execute(held)
        try:
            for request in requests:
                tasks.append(asyncio.ensure_future(request()))
                await _until_waiting(len(tasks), tasks)
            await slow_commit.rollback()
            answers = await asyncio.wait_for(asyncio.gather(*tasks), _STEP)
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
                    with contextlib.suppress(BaseException):
                        await task
    return [answer.status_code for answer in answers]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "report",
    [{"applied_subnet_ids": [1, 2]}, {"capabilities": ["ha_peer_tls"]}],
    ids=["applied_subnets", "capability"],
)
async def test_a_scope_create_beside_a_heartbeat_that_marks(
    estate: Estate, report: dict[str, Any]
) -> None:
    before = await estate.marks()
    answers = await _side_by_side(
        _hold_row(estate.low), estate.add_scope(), estate.heartbeat(estate.high, **report)
    )
    assert answers == [201, 200]
    assert await estate.marks() == [seq + 2 for seq in before], "both marks land"


@pytest.mark.asyncio
@pytest.mark.parametrize("writer", ["heartbeat", "register", "put", "switch", "delete"])
async def test_a_heartbeat_that_marks_beside_another_writer_of_a_server_row(
    estate: Estate, monkeypatch: pytest.MonkeyPatch, writer: str
) -> None:
    """Every other request that marks by a change of a server's own row: the
    partner's heartbeat, a registration, an edit, a switch to a driver without
    an agent, and a delete of the server."""
    url = f"/api/v1/dhcp/servers/{estate.high}"
    write: Request = {
        "heartbeat": estate.heartbeat(estate.high, applied_subnet_ids=[1, 2]),
        "register": estate.register_with_new_capability(monkeypatch),
        "put": lambda: estate.api.put(
            url, headers=estate.admin, json={"ha_peer_url": "http://10.67.0.4:8001/"}
        ),
        "switch": lambda: estate.api.put(
            url, headers=estate.admin, json={"driver": "windows_dhcp", "server_group_id": None}
        ),
        "delete": lambda: estate.api.delete(url, headers=estate.admin),
    }[writer]
    left = 2 if writer in ("switch", "delete") else 3
    before = await estate.marks()
    answers = await _side_by_side(
        _hold_row(estate.low), estate.heartbeat(estate.mid, applied_subnet_ids=[1, 2]), write
    )
    assert answers == [200, 204 if writer == "delete" else 200]
    assert await estate.marks() == [seq + 2 for seq in before[:left]], "both marks land"


@pytest.mark.asyncio
async def test_a_heartbeat_that_reports_a_repaired_lease_file(estate: Estate) -> None:
    """Its audit row takes the audit-chain lock, which a DHCP change has when
    it asks for the server rows. The heartbeat is held up at its memory sample,
    the statement after the one that writes its row."""
    minute = datetime.now(UTC).replace(second=0, microsecond=0)
    sample = pg_insert(DHCPMetricSample).values(
        [{"server_id": estate.high, "bucket_at": minute + timedelta(minutes=n)} for n in range(3)]
    )
    repair = {"family": 4, "file": "kea-leases4.csv", "problem": "bad_header", "rows_kept": 1}
    answers = await _side_by_side(
        sample,
        estate.heartbeat(estate.high, lease_repairs=[repair], memory={"used_bytes": 1}),
        estate.add_scope(),
    )
    assert answers == [200, 201]


@pytest.mark.asyncio
async def test_a_server_moved_to_another_group(estate: Estate, db_session: AsyncSession) -> None:
    """A move writes the server row before its audit row is staged, so it takes
    the audit-chain lock first. It is held up at the row of the new group."""
    group = DHCPServerGroup(name=f"n-{uuid.uuid4().hex[:6]}", description="")
    db_session.add(group)
    await db_session.commit()
    answers = await _side_by_side(
        select(DHCPServerGroup.id).where(DHCPServerGroup.id == group.id).with_for_update(),
        lambda: estate.api.put(
            f"/api/v1/dhcp/servers/{estate.high}",
            headers=estate.admin,
            json={"server_group_id": str(group.id)},
        ),
        estate.add_scope(),
    )
    assert answers == [200, 201]


@pytest.mark.asyncio
async def test_sync_leases_of_an_agentless_server(
    estate: Estate, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It holds its server's row while it waits for the audit-chain lock
    (#6480). That server has no bundle, so nobody who marks asks for the row."""
    _windows_reports(monkeypatch, [])
    answers = await _side_by_side(
        _hold_row(estate.low),
        estate.add_mac_block(),
        lambda: estate.api.post(
            f"/api/v1/dhcp/servers/{estate.windows}/sync-leases", headers=estate.admin
        ),
    )
    assert answers == [201, 200]


@pytest.mark.asyncio
async def test_sync_leases_that_brings_a_new_scope(
    estate: Estate, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It marks, and writes its server's row again before its audit row is
    staged. That row is no agent's, so it asks for the agents' rows where every
    DHCP change does: at commit, with the audit-chain lock in hand."""
    scope = {**wire_scope(pools=[]), "scope_id": "10.67.1.0", "subnet_cidr": "10.67.1.0/24"}
    _windows_reports(monkeypatch, [scope])
    before = await estate.marks()
    answers = await _side_by_side(
        _hold_row(estate.high),
        lambda: estate.api.post(
            f"/api/v1/dhcp/servers/{estate.windows}/sync-leases", headers=estate.admin
        ),
        estate.add_scope(),
    )
    assert answers == [200, 201]
    assert await estate.marks() == [seq + 2 for seq in before], "both marks land"


@pytest.mark.asyncio
async def test_a_heartbeat_with_nothing_new_waits_for_no_other_server(estate: Estate) -> None:
    async with _TestSessionLocal() as slow_commit:
        await slow_commit.execute(_hold_row(estate.low))
        answer = await asyncio.wait_for(estate.heartbeat(estate.high)(), 5)
    assert answer.status_code == 200


@pytest.mark.asyncio
async def test_the_row_lock_guard_sees_a_mark_that_comes_after_a_server_row(
    estate: Estate, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``_before_flush`` cannot help a transaction that wrote the row in an
    earlier flush, before anything marked: conftest fails the test that makes
    one (``tests/_row_lock_order_guard.py``)."""
    from tests import _row_lock_order_guard as guard

    recorded: list[str] = []
    monkeypatch.setattr(guard, "_record", lambda _s, what, **_kw: recorded.append(what))
    server = await db_session.get(DHCPServer, estate.high)
    assert server is not None
    server.applied_subnet_ids = [1]  # marks in the flush that writes the row
    await db_session.commit()
    assert recorded == []

    server.agent_version = "9"
    await db_session.flush()
    server.applied_subnet_ids = [1, 2]
    await db_session.commit()
    assert len(recorded) == 1 and str(estate.high) in recorded[0]
