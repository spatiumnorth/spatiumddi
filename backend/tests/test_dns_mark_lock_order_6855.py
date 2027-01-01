"""A transaction that marks the DNS bundles and writes a server row of its own
takes the rows in one order with every other marker (#6855).

``bundle_dirty._bump`` locks the rows of the marked servers at commit, lowest
id first. A change of a server's host or primary flag came there with its own
row in hand and asked for the lower ones, while a lease report that had those,
and was publishing its names, waited for that row: 40P01. The report is
answered 200 whatever becomes of its names, so when it was the one that
Postgres cancelled, the lease stayed without a name until its renewal.

Each test sends two requests through the real routes, every request on a
connection of its own. A third transaction holds a row the first one needs (a
commit that takes its time), the second request starts once Postgres reports
the first one waiting, and the row is let go once both wait. Postgres then has
one order to run them in, or a cycle. The last test makes a cycle on purpose:
what a deadlock cancelled of a report is published by a second run.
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
from sqlalchemy import Executable, delete, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

from app.api.v1.dns import agents as dns_agents
from app.db import get_db
from app.main import app
from app.models.appliance import Appliance
from app.models.dhcp import DHCPLease, DHCPServer, DHCPServerGroup
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSZone
from app.services.audit_chain import lock_audit_chain
from app.services.dns.tsig import ensure_group_tsig_key
from tests.conftest import _TestSessionLocal
from tests.test_appliance_delete_dependents import _make_superadmin, _seed_appliance
from tests.test_lease_events_insert_order_3480 import _ddns_subnet, _lease, _two_agents

_STEP = 20.0  # bound on any single wait; Postgres breaks a deadlock after 1 s
_PASSWORD = "test-pw-6855"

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
    """A group of four BIND servers whose ids rise in this order: ``low``,
    ``held`` (by the slow commit), ``mid`` (the oldest, elected when the primary
    goes) and ``high`` (the primary, on an appliance of its own, which has a DHCP
    server too). A DHCP agent reports the leases of a subnet that publishes into
    the group's zone."""

    def __init__(self, api: AsyncClient) -> None:
        self.api = api
        self.ids = sorted(uuid.uuid4() for _ in range(4))
        self.low, self.held, self.mid, self.high = self.ids

    async def create(self, db: AsyncSession) -> Estate:
        subnet, _block = await _ddns_subnet(db)
        self.reporter = (await _two_agents(db, [subnet]))[0].id
        zone = await db.get(DNSZone, uuid.UUID(str(subnet.dns_zone_id)))
        assert zone is not None
        self.zone_id, self.group_id = zone.id, zone.group_id
        await db.execute(delete(DNSServer).where(DNSServer.group_id == zone.group_id))
        group = await db.get(DNSServerGroup, zone.group_id)
        assert group is not None
        ensure_group_tsig_key(group)  # as the first registration did
        self.group_name = group.name
        other = DNSServerGroup(name=f"other-{uuid.uuid4().hex[:6]}")
        appliance: Appliance = await _seed_appliance(db, f"ddi-{uuid.uuid4().hex[:6]}")
        now = datetime.now(UTC)
        servers = [
            DNSServer(
                id=sid,
                group_id=zone.group_id,
                name=f"ns{n}-{uuid.uuid4().hex[:6]}",
                driver="bind9",
                host=f"10.68.0.{n + 2}",
                agent_id=uuid.uuid4(),
                agent_fingerprint="fp",
                is_enabled=True,
                is_primary=sid == self.high,
                created_at=now - timedelta(days=9 if sid == self.mid else 1),
            )
            for n, sid in enumerate(self.ids)
        ]
        # As a registration wrote it before agents sent their host (#3757).
        servers[-1].host = servers[-1].name
        servers[-1].appliance_id = appliance.id
        dhcp_group = DHCPServerGroup(name=f"dhcp-{uuid.uuid4().hex[:6]}")
        db.add_all([other, dhcp_group, *servers])
        await db.flush()
        db.add(
            DHCPServer(
                name=servers[-1].name,
                driver="kea",
                host=servers[-1].name,
                server_group_id=dhcp_group.id,
                appliance_id=appliance.id,
            )
        )
        _, token = await _make_superadmin(db, password=_PASSWORD)
        await db.commit()
        self.other_id, self.appliance_id = other.id, appliance.id
        self.name, self.agent_id = servers[-1].name, servers[-1].agent_id
        self.admin = {"Authorization": f"Bearer {token}"}
        return self

    def report_lease(self) -> Request:
        return lambda: self.api.post(
            "/api/v1/dhcp/agents/lease-events",
            headers={"x-test-server": str(self.reporter)},
            json={"leases": [_lease("10.31.1.40", 40)]},
        )

    def edit(self, server_id: uuid.UUID, **changes: Any) -> Request:
        url = f"/api/v1/dns/groups/{self.group_id}/servers/{server_id}"
        return lambda: self.api.put(url, headers=self.admin, json=changes)

    def delete(self, server_id: uuid.UUID) -> Request:
        url = f"/api/v1/dns/groups/{self.group_id}/servers/{server_id}"
        return lambda: self.api.delete(url, headers=self.admin)

    def add_record(self) -> Request:
        return lambda: self.api.post(
            f"/api/v1/dns/groups/{self.group_id}/zones/{self.zone_id}/records",
            headers=self.admin,
            json={"name": "www", "record_type": "A", "value": "10.31.1.80"},
        )

    def register(self, monkeypatch: pytest.MonkeyPatch, host: str | None = "dns.svc") -> Request:
        """The agent of ``high`` starts again. It may send the host it can be
        reached at, which its row does not have yet (#3757)."""
        monkeypatch.setenv("DNS_AGENT_KEY", "psk")
        return lambda: self.api.post(
            "/api/v1/dns/agents/register",
            headers={"X-DNS-Agent-Key": "psk"},
            json={
                "hostname": self.name,
                "group_name": self.group_name,
                "host": f"{self.name}.{host}" if host else None,
                "driver": "bind9",
                "version": "1.1.2",
                "agent_id": str(self.agent_id),
                "fingerprint": "fp",
            },
        )

    def assign_group(self, group_id: uuid.UUID) -> Request:
        """The Fleet page gives the appliance another DNS group."""
        url = f"/api/v1/appliance/appliances/{self.appliance_id}/roles"
        return lambda: self.api.put(url, headers=self.admin, json={"dns_group_id": str(group_id)})

    def delete_appliance(self) -> Request:
        return lambda: self.api.request(
            "DELETE",
            f"/api/v1/appliance/appliances/{self.appliance_id}",
            headers=self.admin,
            json={"password": _PASSWORD},
        )

    def heartbeat(self, server_id: uuid.UUID) -> Request:
        token, _ = dns_agents.mint_agent_token(
            server_id=str(server_id), agent_id=str(self.agent_id), fingerprint="fp"
        )
        return lambda: self.api.post(
            "/api/v1/dns/agents/heartbeat",
            headers={"Authorization": f"Bearer {token}"},
            json={"agent_version": "1.1.2"},
        )

    async def names(self) -> list[str]:
        async with _TestSessionLocal() as db:
            found = await db.scalars(
                select(DNSRecord.name).where(
                    DNSRecord.zone_id == self.zone_id,
                    DNSRecord.record_type == "A",
                    DNSRecord.deleted_at.is_(None),
                )
            )
            return list(found)

    async def marks(self) -> dict[uuid.UUID, int]:
        async with _TestSessionLocal() as db:
            rows = await db.execute(
                select(DNSServer.id, DNSServer.bundle_dirty_seq).where(DNSServer.id.in_(self.ids))
            )
            return {sid: seq for sid, seq in rows}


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


def _row(server_id: uuid.UUID) -> Executable:
    return select(DNSServer.id).where(DNSServer.id == server_id).with_for_update(key_share=True)


def _op_for(server_id: uuid.UUID) -> Executable:
    """The lock that queuing a record op for a server takes on its row."""
    return (
        select(DNSServer.id)
        .where(DNSServer.id == server_id)
        .with_for_update(read=True, key_share=True)
    )


async def _free(db: AsyncSession, server_ids: list[uuid.UUID]) -> list[uuid.UUID]:
    """Those of ``server_ids`` whose row nobody else has. Locks them."""
    rows = select(DNSServer.id).where(DNSServer.id.in_(server_ids)).order_by(DNSServer.id)
    return list(await db.scalars(rows.with_for_update(key_share=True, skip_locked=True)))


async def _side_by_side(held: uuid.UUID, *requests: Request) -> list[int]:
    """The status of each request. They are sent in this order, each one once
    the one before it waits, while another transaction holds the row of the
    server ``held``; it lets go when all of them wait."""
    tasks: list[asyncio.Task[Response]] = []
    async with _TestSessionLocal() as slow_commit:
        await slow_commit.execute(_row(held))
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
    "change", ["host", "primary", "delete", "delete_appliance", "register", "first register"]
)
async def test_a_lease_gets_its_name_beside_a_change_of_a_dns_server(
    estate: Estate, monkeypatch: pytest.MonkeyPatch, db_session: AsyncSession, change: str
) -> None:
    """Each change marks the group and writes one or two of its rows. The
    report has ``low`` and waits for ``held``, so the change must not have a
    row of its own when it asks for ``low``."""
    if change == "first register":
        # It gives the group its key, and so has marked it before the flush
        # that writes the server's row, which marks nothing itself.
        await db_session.execute(
            update(DNSServerGroup)
            .where(DNSServerGroup.id == estate.group_id)
            .values(tsig_key_secret_encrypted=None)
        )
        await db_session.commit()
    write = {
        "host": estate.edit(estate.high, host="10.68.0.99"),
        "primary": estate.edit(estate.mid, is_primary=True),
        "delete": estate.delete(estate.high),
        "delete_appliance": estate.delete_appliance(),
        "register": estate.register(monkeypatch),
        "first register": estate.register(monkeypatch, host=None),
    }[change]
    before = await estate.marks()
    with capture_logs() as log:
        answers = await _side_by_side(estate.held, estate.report_lease(), write)
    assert answers == [200, 202 if change == "delete" else 200]
    assert await estate.names() == ["host-40"]
    assert not [e for e in log if e["event"].startswith("dhcp_agent_lease_ddns_chunk_")]
    after = await estate.marks()
    assert all(after[sid] >= seq + 2 for sid, seq in before.items()), "both marks land"


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["primary", "host and primary", "delete_appliance", "register"])
async def test_a_record_is_created_beside_a_change_of_a_dns_server(
    estate: Estate, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """The record has the audit-chain lock when it asks for the servers' rows,
    so a change that needs that lock for its own audit row must not have one of
    them yet. The registration marks nothing (the row has this host already),
    but it writes its row and then reads on."""
    write = {
        "primary": estate.edit(estate.mid, is_primary=True),
        "host and primary": estate.edit(estate.mid, host="10.68.0.99", is_primary=True),
        "delete_appliance": estate.delete_appliance(),
        "register": estate.register(monkeypatch, host=None),
    }[change]
    assert await _side_by_side(estate.low, estate.add_record(), write) == [201, 200]


@pytest.mark.asyncio
async def test_a_registration_that_changes_the_agent_id_waits_with_nothing(
    estate: Estate, monkeypatch: pytest.MonkeyPatch, db_session: AsyncSession
) -> None:
    """A server that was entered by hand has no agent id until its agent comes,
    and giving it one takes the row ``FOR UPDATE``. A record change that has
    queued an op for the server goes on to the audit-chain lock and the rows."""
    await db_session.execute(
        update(DNSServer).where(DNSServer.id == estate.high).values(agent_id=None)
    )
    await db_session.commit()
    async with _TestSessionLocal() as record:
        await record.execute(_op_for(estate.high))
        task = asyncio.ensure_future(estate.register(monkeypatch)())
        await _until_waiting(1, [task])
        await asyncio.wait_for(lock_audit_chain(record), _STEP)
        assert await _free(record, estate.ids[:3]) == estate.ids[:3]
        await record.rollback()
        answer = await asyncio.wait_for(task, _STEP)
    assert answer.status_code == 200, answer.text


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["rename", "move"])
async def test_a_change_that_waits_for_a_report_has_no_other_server(
    estate: Estate, change: str
) -> None:
    """These need the server's row ``FOR UPDATE``. A lease report that has
    queued an op for the server holds it by the op's foreign key, and goes on
    to ask for every row of the group."""
    write = {
        "rename": estate.edit(estate.high, name="renamed", host="10.68.0.99"),
        "move": estate.edit(estate.high, group_id=str(estate.other_id)),
    }[change]
    async with _TestSessionLocal() as report:
        await report.execute(_op_for(estate.high))
        task = asyncio.ensure_future(write())
        await _until_waiting(1, [task])
        assert await _free(report, estate.ids[:3]) == estate.ids[:3]
        await report.rollback()
        answer = await asyncio.wait_for(task, _STEP)
    assert answer.status_code == 200, answer.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("page", "change"),
    [("dns", "notes"), ("dns", "host"), ("dns", "register"), ("fleet", "host")],
)
async def test_a_move_has_the_audit_chain_when_it_waits_for_another_server(
    estate: Estate,
    monkeypatch: pytest.MonkeyPatch,
    db_session: AsyncSession,
    page: str,
    change: str,
) -> None:
    """A move has its own server's row before anything else, and writes the
    one it elects (``mid``) later. The other change has to wait for the
    audit-chain lock meanwhile: with that lock it would ask for a row the move
    has, and the move for the lock."""
    await db_session.execute(
        update(Appliance)
        .where(Appliance.id == estate.appliance_id)
        .values(assigned_roles=["dns-bind9"], assigned_dns_group_id=estate.group_id)
    )
    await db_session.commit()
    move = {
        "dns": estate.edit(estate.high, group_id=str(estate.other_id)),
        "fleet": estate.assign_group(estate.other_id),
    }[page]
    write = {
        "notes": estate.edit(estate.mid, notes="rack 7"),
        "host": estate.edit(estate.low, host="10.68.0.99"),
        "register": estate.register(monkeypatch, host=None),
    }[change]
    assert await _side_by_side(estate.mid, move, write) == [200, 200]


@pytest.mark.asyncio
async def test_an_appliance_is_deleted_beside_a_change_that_queues_no_op(estate: Estate) -> None:
    """The new host of another server marks the group, and the delete finds no op
    to wait for. Only the order of their locks keeps the two apart."""
    change = estate.edit(estate.mid, host="10.68.0.99")
    assert await _side_by_side(estate.low, change, estate.delete_appliance()) == [200, 200]


@pytest.mark.asyncio
async def test_the_delete_of_an_appliance_waits_for_the_audit_chain_with_nothing(
    estate: Estate,
) -> None:
    """Whoever has the audit-chain lock goes on to ask for every row of the group.
    The delete reads the leases of the appliance's DHCP server, and that must not
    write its DNS server's row before the audit row."""
    async with _TestSessionLocal() as change:
        await lock_audit_chain(change)
        task = asyncio.ensure_future(estate.delete_appliance()())
        await _until_waiting(1, [task])
        assert await _free(change, estate.ids) == estate.ids
        await change.rollback()
        answer = await asyncio.wait_for(task, _STEP)
    assert answer.status_code == 200, answer.text


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["heartbeat", "notes", "disable"])
async def test_a_change_that_no_other_server_reads_waits_for_none(
    estate: Estate, change: str
) -> None:
    beat = estate.heartbeat(estate.high)
    assert (await beat()).status_code == 200  # the first one settles the SOA timers
    write = {
        "heartbeat": beat,
        "notes": estate.edit(estate.high, notes="rack 7"),
        "disable": estate.edit(estate.high, is_enabled=False),
    }[change]
    async with _TestSessionLocal() as slow_commit:
        await slow_commit.execute(_row(estate.low))
        answer = await asyncio.wait_for(write(), _STEP)
    assert answer.status_code == 200, answer.text


@pytest.mark.asyncio
@pytest.mark.parametrize("meanwhile", ["nothing", "the address went to another client"])
async def test_a_report_that_a_deadlock_cancelled_publishes_once_more(
    estate: Estate, meanwhile: str
) -> None:
    """Another transaction has ``high`` and asks for ``low``, which the report
    has, and then the report asks for ``high``. The report is the one that
    looks for a deadlock, so it is the one Postgres cancels. Its leases were
    stored before that, and it is answered 200."""
    async with _TestSessionLocal() as slow_commit, _TestSessionLocal() as other:
        await other.execute(text("SET LOCAL deadlock_timeout = '60s'"))
        await other.execute(_row(estate.high))
        await slow_commit.execute(_row(estate.held))
        report = asyncio.ensure_future(estate.report_lease()())
        await _until_waiting(1, [report])
        ask = asyncio.ensure_future(other.execute(_row(estate.low)))
        await _until_waiting(2, [report])
        if meanwhile != "nothing":
            # Committed before the cycle closes. The report runs again as soon
            # as it is cancelled, and a change made then raced its read of the
            # lease: when the second run won, it published the old name.
            async with _TestSessionLocal() as moved:
                await moved.execute(
                    update(DHCPLease)
                    .where(DHCPLease.server_id == estate.reporter)
                    .values(mac_address="02:00:00:00:00:99", hostname="another")
                )
                await moved.commit()
        await slow_commit.rollback()
        await asyncio.wait_for(ask, _STEP)
        await other.commit()
        answer = await asyncio.wait_for(report, _STEP)
    assert answer.status_code == 200, answer.text
    assert await estate.names() == (["host-40"] if meanwhile == "nothing" else [])
