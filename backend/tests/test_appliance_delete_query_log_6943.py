"""The delete of an appliance leaves the log of its DNS server to the worker,
as the delete of that server on the DNS page does (#6943).

It used to delete the server's row in the request, and Postgres then sets
``server_id`` to NULL in every logged query of the server, in one statement.
With a day of queries that ran into the 30 s limit of a statement, or it held
up every sign-in and every change until it was done.

No test here measures a time. Another transaction has one of the logged
queries, so a request that writes the log waits for it.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alerts import AlertRule
from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.models.audit import AuditLog
from app.models.dns import DNSServer
from app.models.dns_rpz_hit import DNSRPZHit
from app.models.logs import DNSQueryLogEntry
from app.services.alerts import _matching_server_subjects
from app.tasks import dns_server_removal
from app.tasks.dns import _dns_agent_stale_sweep_async
from tests.conftest import _TestSessionLocal
from tests.test_appliance_delete_dependents import finish_removals
from tests.test_dns_mark_lock_order_6855 import (  # noqa: F401 - api, estate: fixtures
    _STEP,
    Estate,
    _until_waiting,
    api,
    estate,
)

_LOGS = [DNSQueryLogEntry, DNSRPZHit]


@pytest.fixture
def started(monkeypatch: pytest.MonkeyPatch) -> list[tuple[uuid.UUID, bool]]:
    """The removals that were started, each with whether a worker could read the
    server's mark at that moment."""
    calls: list[tuple[uuid.UUID, bool]] = []

    async def marked(server_id: uuid.UUID) -> bool:
        async with _TestSessionLocal() as worker:
            server = await worker.get(DNSServer, server_id)
            return server is not None and server.removing_at is not None

    def delay(server_id: str) -> None:  # called in a thread, by ``dispatch``
        calls.append((uuid.UUID(server_id), asyncio.run(marked(uuid.UUID(server_id)))))

    monkeypatch.setattr(dns_server_removal.remove_dns_server, "delay", delay)
    return calls


async def _logged(db: AsyncSession, server_id: uuid.UUID) -> None:
    """One query and one RPZ hit, from before the logs had the server's name."""
    row = {"server_id": server_id, "ts": datetime.now(UTC), "qname": "www.example.", "raw": "x"}
    db.add_all([DNSQueryLogEntry(**row), DNSRPZHit(trigger="QNAME", policy="NXDOMAIN", **row)])
    await db.commit()


@asynccontextmanager
async def _log_in_use(log: Any, server_id: uuid.UUID) -> AsyncGenerator[None, None]:
    async with _TestSessionLocal() as other:
        rows = select(log.id).where(log.server_id == server_id).with_for_update()
        assert len(list(await other.scalars(rows))) == 1
        yield
        await other.rollback()


async def _servers(estate: Estate) -> dict[uuid.UUID, DNSServer]:  # noqa: F811
    async with _TestSessionLocal() as db:
        rows = await db.scalars(select(DNSServer).where(DNSServer.group_id == estate.group_id))
        return {server.id: server for server in rows}


async def _belongs_too(estate: Estate, server_id: uuid.UUID) -> None:  # noqa: F811
    """An appliance has two servers in a group when its server was renamed and
    its agent then came back with a new id."""
    async with _TestSessionLocal() as db:
        await db.execute(
            update(DNSServer)
            .where(DNSServer.id == server_id)
            .values(appliance_id=estate.appliance_id)
        )
        await db.commit()


async def _since(estate: Estate, age: timedelta) -> None:  # noqa: F811
    async with _TestSessionLocal() as db:
        await db.execute(
            update(DNSServer)
            .where(DNSServer.group_id == estate.group_id, DNSServer.removing_at.is_not(None))
            .values(removing_at=datetime.now(UTC) - age)
        )
        await db.commit()


@pytest.mark.asyncio
@pytest.mark.parametrize("log", _LOGS)
@pytest.mark.parametrize("page", ["fleet", "dns"])
async def test_a_dns_server_is_deleted_while_its_log_is_in_use(
    estate: Estate,  # noqa: F811
    started: list[tuple[uuid.UUID, bool]],
    db_session: AsyncSession,
    page: str,
    log: Any,
) -> None:
    """The primary of its group, deleted with its appliance or by itself. The
    request marks it and moves the primary; the worker does the rest."""
    await _logged(db_session, estate.high)
    delete = {"fleet": estate.delete_appliance(), "dns": estate.delete(estate.high)}[page]
    async with _log_in_use(log, estate.high):
        answer = await asyncio.wait_for(delete(), _STEP)
        assert answer.status_code == (200 if page == "fleet" else 202), answer.text
        servers = await _servers(estate)
        assert [sid for sid, s in servers.items() if s.removing_at is not None] == [estate.high]
        assert [sid for sid, s in servers.items() if s.is_primary] == [estate.mid]
        assert started == [(estate.high, True)], "once, and after the commit"
    assert await db_session.scalar(select(log.server_id)) == estate.high

    await finish_removals(db_session)
    assert set(await _servers(estate)) == {estate.low, estate.held, estate.mid}
    for kept in _LOGS:
        rows = (await db_session.execute(select(kept.server_id, kept.server_name))).tuples()
        assert rows.all() == [(None, estate.name)]


@pytest.mark.asyncio
async def test_the_next_primary_is_not_a_server_that_goes_too(
    estate: Estate,  # noqa: F811
    started: list[tuple[uuid.UUID, bool]],
    db_session: AsyncSession,
) -> None:
    """``mid`` is next in line, and it is the appliance's second server."""
    await _belongs_too(estate, estate.mid)
    answer = await estate.delete_appliance()()
    assert answer.status_code == 200, answer.text
    servers = await _servers(estate)
    going = {sid for sid, s in servers.items() if s.removing_at is not None}
    assert going == {estate.mid, estate.high}
    assert [sid for sid, s in servers.items() if s.is_primary] == [estate.low]
    assert sorted(started) == sorted((sid, True) for sid in going)
    audit = await db_session.scalar(
        select(AuditLog.new_value).where(AuditLog.resource_id == str(estate.appliance_id))
    )
    assert audit is not None
    assert sorted(audit["cascaded_dns_servers"]) == sorted(servers[sid].name for sid in going)
    assert audit["dns_primary_elected"] == [servers[estate.low].name]


@pytest.mark.asyncio
async def test_a_removal_that_could_not_be_started_is_started_later(
    estate: Estate, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    """The marks are committed when the broker turns out to be away, so the
    appliance is gone either way. The sweep that runs every minute starts what
    should be over by now, and leaves a removal alone that has just begun."""
    await _belongs_too(estate, estate.mid)
    asked: list[str] = []

    def away(server_id: str) -> None:
        asked.append(server_id)
        raise ConnectionError("no broker")

    monkeypatch.setattr(dns_server_removal.remove_dns_server, "delay", away)
    answer = await estate.delete_appliance()()
    assert answer.status_code == 200, answer.text
    going = sorted([str(estate.mid), str(estate.high)])
    assert sorted(asked) == going

    asked.clear()
    monkeypatch.setattr(dns_server_removal.remove_dns_server, "delay", asked.append)
    await _dns_agent_stale_sweep_async()
    assert asked == []
    await _since(estate, timedelta(minutes=6))
    await _dns_agent_stale_sweep_async()
    assert sorted(asked) == going


@pytest.mark.asyncio
async def test_a_server_is_removed_by_one_run_at_a_time(
    estate: Estate,  # noqa: F811
    started: list[tuple[uuid.UUID, bool]],
    db_session: AsyncSession,
) -> None:
    """The sweep starts a long removal again, and so does a second delete on the
    DNS page. A second run beside the first would take the first one's batch for
    the end of the log, and delete the row while the rest still names it."""
    await _logged(db_session, estate.high)
    assert (await estate.delete(estate.high)()).status_code == 202
    # The hits come after the queries, so the first run has committed by then.
    async with _log_in_use(DNSRPZHit, estate.high):
        first = asyncio.ensure_future(dns_server_removal._run(estate.high))
        await _until_waiting(1, [first])  # type: ignore[list-item]
        second = await asyncio.wait_for(dns_server_removal._run(estate.high), _STEP)
        assert second == {"status": "running"}
    assert (await asyncio.wait_for(first, _STEP))["status"] == "removed"
    assert (await dns_server_removal._run(estate.high))["status"] == "gone"


@pytest.mark.asyncio
async def test_an_appliance_that_comes_back_gets_a_new_server(
    estate: Estate,  # noqa: F811
    started: list[tuple[uuid.UUID, bool]],
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Authorized again while its old server is still being removed, its agent is
    refused until that one is gone, and then registers as a new server. A second
    delete in between starts the same removal again."""
    register = estate.register(monkeypatch)
    assert (await estate.delete_appliance()()).status_code == 200
    await _since(estate, timedelta(minutes=1))
    marked = (await _servers(estate))[estate.high].removing_at
    for again in (False, True):
        if again:
            await db_session.execute(
                update(Appliance)
                .where(Appliance.id == estate.appliance_id)
                .values(state=APPLIANCE_STATE_APPROVED, revoked_at=None)
            )
            await db_session.commit()
            assert (await estate.delete_appliance()()).status_code == 200
        assert (await estate.heartbeat(estate.high)()).status_code == 404
        assert (await register()).status_code == 409
        assert (await _servers(estate))[estate.high].removing_at == marked
    assert started == [(estate.high, True)] * 2

    await finish_removals(db_session)
    answer = await register()
    assert answer.status_code == 200, answer.text
    named = [sid for sid, s in (await _servers(estate)).items() if s.name == estate.name]
    assert named == [uuid.UUID(answer.json()["server_id"])] != [estate.high]


@pytest.mark.asyncio
async def test_a_server_raises_no_alert_while_it_is_being_removed(
    estate: Estate,  # noqa: F811
    started: list[tuple[uuid.UUID, bool]],
    db_session: AsyncSession,
) -> None:
    """Its agent is refused, so the sweep takes it for unreachable after 90 s, and
    the log of a busy server takes longer than that. A removal that fails every
    time is not kept quiet for good."""
    assert (await estate.delete_appliance()()).status_code == 200
    await db_session.execute(
        update(DNSServer)
        .where(DNSServer.id.in_([estate.low, estate.high]))
        .values(status="unreachable")
    )
    await db_session.commit()
    rule = AlertRule(name="r", rule_type="server_unreachable", server_type="dns", severity="info")
    for age, named in (
        (timedelta(minutes=50), [estate.low]),
        (timedelta(minutes=70), [estate.low, estate.high]),
    ):
        await _since(estate, age)
        subjects = await _matching_server_subjects(db_session, rule)
        assert sorted(subject for subject, _, _ in subjects) == [f"dns:{sid}" for sid in named]
