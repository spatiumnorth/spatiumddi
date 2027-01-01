"""#6737: a lease the expiry sweep fails on keeps no other lease from being swept.

The sweep takes the leases that ran out oldest first, a batch at a time, and
the first error ended the run. A lease that failed every time was the first
one of the next run too, so every lease that ran out after it stayed
``active``, with its address in IPAM and its name in DNS, and the two passes
that follow in the same task never ran.

Here Postgres refuses every change of the leases a test names. The batch size
is two, so six leases make three batches.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable
from typing import Any

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

import app.tasks.dhcp_lease_cleanup as cleanup
from app.models.dhcp import DHCPServer
from app.models.ipam import IPAddress, Subnet
from tests.test_dhcp_static_delete_lease_race_2580 import _available_with_lease
from tests.test_lease_events_insert_order_3480 import _fresh, concurrent_client  # noqa: F401
from tests.test_lease_sweep_batches_6447 import (
    _IPS,
    _a_records,
    _audit,
    _estate,
    _mirrors,
    _states,
)

pytestmark = pytest.mark.asyncio

Refuse = Callable[..., Awaitable[None]]


@pytest_asyncio.fixture
async def refuse(db_session: AsyncSession) -> AsyncGenerator[Refuse, None]:
    """``await refuse(ip, ...)``: Postgres refuses to change or delete the
    leases on these addresses, and no others."""

    async def _refuse(*ips: str) -> None:
        await db_session.execute(text("DROP TRIGGER IF EXISTS refuse_lease ON dhcp_lease"))
        if ips:
            named = ", ".join(f"'{ip}'" for ip in ips)
            await db_session.execute(
                text(
                    "CREATE OR REPLACE FUNCTION refuse_lease() RETURNS trigger LANGUAGE plpgsql"
                    " AS $$ BEGIN RAISE EXCEPTION 'lease % stays', host(OLD.ip_address); END $$"
                )
            )
            await db_session.execute(
                text(
                    "CREATE TRIGGER refuse_lease BEFORE UPDATE OR DELETE ON dhcp_lease"
                    f" FOR EACH ROW WHEN (host(OLD.ip_address) IN ({named}))"
                    " EXECUTE FUNCTION refuse_lease()"
                )
            )
        await db_session.commit()

    yield _refuse
    await db_session.rollback()
    await _refuse()
    await db_session.execute(text("DROP FUNCTION IF EXISTS refuse_lease()"))
    await db_session.commit()


@pytest_asyncio.fixture
async def ran_out(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[Subnet, DHCPServer]:
    """Six leases that ran out, the first of ``_IPS`` longest ago."""
    monkeypatch.setattr(cleanup, "EXPIRY_BATCH", 2)
    monkeypatch.setattr(cleanup, "EXPIRY_BATCH_PAUSE_S", 0)
    subnet, agent, _peer = await _estate(concurrent_client, db_session)
    return subnet, agent


def _told(logs: list[Any]) -> list[list[str]]:
    """The addresses of every batch the log says failed."""
    return [e["addresses"] for e in logs if e["event"] == "dhcp_lease_sweep_batch_failed"]


def _counts(logs: list[Any]) -> list[tuple[int, int]]:
    """(left, failed) of every run that did not take all of its leases."""
    return [
        (e["leases_left"], e["leases_failed"])
        for e in logs
        if e["event"] == "dhcp_lease_sweep_cut_short"
    ]


@pytest.mark.parametrize("n", [0, 3])
async def test_only_the_lease_that_fails_stays(
    ran_out: tuple[Subnet, DHCPServer], db_session: AsyncSession, refuse: Refuse, n: int
) -> None:
    """The oldest of all, and one inside a later batch."""
    subnet, agent = ran_out
    stuck = _IPS[n]
    rest = [ip for ip in _IPS if ip != stuck]
    await refuse(stuck)

    with capture_logs() as logs, pytest.raises(DBAPIError, match=f"lease {stuck} stays"):
        await cleanup._sweep()

    assert await _states(db_session, agent) == {**dict.fromkeys(rest, "expired"), stuck: "active"}
    assert list(await _mirrors(db_session, subnet)) == [stuck]
    assert await _a_records(db_session) == [stuck]
    assert _told(logs) == [_IPS[n // 2 * 2 :][:2], [stuck]]
    assert _counts(logs) == [(1, 1)]
    (audit,) = await _audit(db_session)
    assert sorted(audit["addresses"]) == rest
    assert (audit["leases_left"], audit["leases_failed"]) == (1, 1)
    await db_session.commit()

    # The next run fails on it again. It changed nothing, so it audits nothing.
    with pytest.raises(DBAPIError, match=f"lease {stuck} stays"):
        await cleanup._sweep()
    assert len(await _audit(db_session)) == 1

    await refuse()
    assert await cleanup._sweep() == (1, 0)
    assert await _mirrors(db_session, subnet) == {}


async def test_a_batch_that_fails_once_leaves_nothing(
    ran_out: tuple[Subnet, DHCPServer], db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A deadlock with a lease report, for one. Its leases go one at a time
    once the other batches are through, and with none left behind the run has
    not failed."""
    subnet, agent = ran_out
    real = cleanup._expire_batch
    sizes: list[int] = []

    async def _fails_once(new_session: Any, lease_ids: list[Any], *args: Any) -> Any:
        sizes.append(len(lease_ids))
        if len(sizes) == 2:
            raise RuntimeError("deadlock detected")
        return await real(new_session, lease_ids, *args)

    monkeypatch.setattr(cleanup, "_expire_batch", _fails_once)
    with capture_logs() as logs:
        assert await cleanup._sweep() == (6, 0)

    assert sizes == [2, 2, 2, 1, 1]
    assert _told(logs) == [_IPS[2:4]]
    assert await _states(db_session, agent) == dict.fromkeys(_IPS, "expired")
    assert await _mirrors(db_session, subnet) == {}
    (audit,) = await _audit(db_session)
    assert (audit["leases_left"], audit["leases_failed"]) == (0, 0)


async def test_the_passes_after_it_run_and_the_task_still_fails(
    ran_out: tuple[Subnet, DHCPServer],
    db_session: AsyncSession,
    refuse: Refuse,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    row, _lease = await _available_with_lease(db_session)
    row_id = row.id
    await refuse(_IPS[0])
    real, scopes_in_trash = cleanup._tear_down_trashed_scopes, 0

    async def _seen(**kw: Any) -> Any:
        nonlocal scopes_in_trash
        scopes_in_trash += 1
        return await real(**kw)

    monkeypatch.setattr(cleanup, "_tear_down_trashed_scopes", _seen)
    with capture_logs() as logs, pytest.raises(DBAPIError, match=f"lease {_IPS[0]} stays"):
        await asyncio.to_thread(cleanup.sweep_expired_leases)

    assert (await _fresh(db_session, IPAddress, row_id)).status == "dhcp"
    assert scopes_in_trash == 1
    events = [e["event"] for e in logs]
    assert "dhcp_lease_sweep_remirrored_available_rows" in events
    assert "dhcp_lease_sweep_complete" not in events


async def test_a_lost_database_ends_the_run(
    ran_out: tuple[Subnet, DHCPServer], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Then no lease can be swept, nor any of the later passes run: one try,
    and no line for every batch."""
    asked = []

    async def _gone(*args: Any, **_kw: Any) -> Any:
        asked.append(args)
        raise OperationalError("SELECT", {}, Exception("gone"), connection_invalidated=True)

    for step in ("_expire_batch", "_remirror_live_leases", "_tear_down_trashed_scopes"):
        monkeypatch.setattr(cleanup, step, _gone)
    with capture_logs() as logs, pytest.raises(OperationalError):
        await cleanup._run_both()

    assert len(asked) == 1
    assert _told(logs) == []
    assert _counts(logs) == [(6, 0)]


async def test_a_run_out_of_time_says_that_a_batch_failed(
    ran_out: tuple[Subnet, DHCPServer], refuse: Refuse, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The time is up before its leases had their second turn: they are left,
    and the task fails with what their batch did."""
    monkeypatch.setattr(cleanup, "EXPIRY_BUDGET_S", 0)
    await refuse(_IPS[0])
    with capture_logs() as logs, pytest.raises(DBAPIError, match=f"lease {_IPS[0]} stays"):
        await cleanup._sweep()
    assert _counts(logs) == [(6, 0)]


async def test_a_fault_in_many_leases(
    ran_out: tuple[Subnet, DHCPServer],
    db_session: AsyncSession,
    refuse: Refuse,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The log names the first few failures only. Every lease without the
    fault is still swept, whatever batch it is in."""
    monkeypatch.setattr(cleanup, "EXPIRY_FAILURES_LOGGED", 2, raising=False)
    _subnet, agent = ran_out
    await refuse(*_IPS[:3])

    with capture_logs() as logs, pytest.raises(DBAPIError, match=r"lease [\d.]+ stays"):
        await cleanup._sweep()

    assert _told(logs) == [_IPS[:2], _IPS[2:4]]
    assert _counts(logs) == [(3, 3)]
    states = await _states(db_session, agent)
    assert sorted(ip for ip, state in states.items() if state == "expired") == _IPS[3:]


async def test_two_runs_at_once(
    ran_out: tuple[Subnet, DHCPServer], db_session: AsyncSession, refuse: Refuse
) -> None:
    """The scheduled run and one started by hand: each lease goes once, and
    both say which one stays."""
    subnet, agent = ran_out
    await refuse(_IPS[0])
    ended = await asyncio.gather(cleanup._sweep(), cleanup._sweep(), return_exceptions=True)

    assert [f"lease {_IPS[0]} stays" in str(e) for e in ended] == [True, True], ended
    assert await _states(db_session, agent) == {
        **dict.fromkeys(_IPS[1:], "expired"),
        _IPS[0]: "active",
    }
    assert list(await _mirrors(db_session, subnet)) == [_IPS[0]]
    freed = [ip for audit in await _audit(db_session) for ip in audit["addresses"]]
    assert sorted(freed) == _IPS[1:]
