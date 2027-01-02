"""#6051 — a lease end the agent reports is kept in lease history, once.

The lease row only changed state, and the expiry sweep deleted it a day later:
nothing then said who had held the address. The end is recorded per server,
and not again when the agent re-reads its lease file, when a batch is replayed,
or when the sweep or a teardown sees the same lease.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import event, select
from sqlalchemy.engine import Engine
from sqlalchemy.ext.asyncio import AsyncSession

import app.tasks.dhcp_lease_cleanup as cleanup
from app.api.v1.dhcp.agents import _auth_agent
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.auth import User
from app.models.dhcp import DHCPLease, DHCPLeaseHistory, DHCPServer, DHCPServerGroup
from app.services.dhcp.lease_history import RecordedLeaseEnds

IP = "10.60.51.10"
MAC = "aa:bb:cc:60:51:01"


async def _servers(db: AsyncSession, count: int = 1) -> list[DHCPServer]:
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add(group)
    await db.flush()
    servers = [
        DHCPServer(
            name=f"s-{uuid.uuid4().hex[:6]}",
            driver="kea",
            host="127.0.0.1",
            port=67,
            server_group_id=group.id,
        )
        for _ in range(count)
    ]
    db.add_all(servers)
    await db.commit()
    return servers


def _ev(
    state: str,
    start: datetime | None,
    *,
    hours: int = 1,
    ip: str = IP,
    mac: str | None = MAC,
    **extra: Any,
) -> dict[str, Any]:
    end = (start + timedelta(hours=hours)).isoformat() if start else None
    return {
        "ip_address": ip,
        "mac_address": mac,
        "hostname": "printer",
        "state": state,
        "starts_at": start.isoformat() if start else None,
        "ends_at": end,
        "expires_at": end,
        **extra,
    }


async def _post(
    client: AsyncClient, db: AsyncSession, server: DHCPServer, *events: dict[str, Any]
) -> None:
    db.expunge_all()  # the request loads its rows as production does
    app.dependency_overrides[_auth_agent] = lambda: (server, {})
    try:
        resp = await client.post("/api/v1/dhcp/agents/lease-events", json={"leases": list(events)})
    finally:
        app.dependency_overrides.pop(_auth_agent, None)
    assert resp.status_code == 200, resp.text


async def _history(db: AsyncSession, server: DHCPServer) -> list[DHCPLeaseHistory]:
    db.expunge_all()
    res = await db.execute(
        select(DHCPLeaseHistory)
        .where(DHCPLeaseHistory.server_id == server.id)
        .order_by(DHCPLeaseHistory.expired_at)
    )
    return list(res.scalars().all())


async def _leases(db: AsyncSession, server: DHCPServer) -> list[str]:
    db.expunge_all()
    res = await db.execute(select(DHCPLease.state).where(DHCPLease.server_id == server.id))
    return list(res.scalars().all())


def _long_ago() -> datetime:
    """A start whose one-hour lease is past the sweep's 24 h delete grace."""
    return (datetime.now(UTC) - timedelta(hours=30)).replace(microsecond=0)


@pytest.mark.asyncio
async def test_expiry_report_writes_history_that_outlives_the_lease(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    (server,) = await _servers(db_session)
    start = _long_ago()

    await _post(client, db_session, server, _ev("active", start))
    await _post(client, db_session, server, _ev("expired", start))
    await cleanup._sweep()

    assert await _leases(db_session, server) == []
    (row,) = await _history(db_session, server)
    assert str(row.ip_address) == IP
    assert str(row.mac_address) == MAC
    assert row.hostname == "printer"
    assert row.lease_state == "expired"
    assert row.started_at == start
    assert row.expired_at == start + timedelta(hours=1)


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["released", "declined"])
async def test_release_and_decline_end_when_reported(
    client: AsyncClient, db_session: AsyncSession, state: str
) -> None:
    (server,) = await _servers(db_session)
    start = datetime.now(UTC).replace(microsecond=0)

    await _post(client, db_session, server, _ev("active", start))
    await _post(client, db_session, server, _ev(state, start))

    (row,) = await _history(db_session, server)
    assert row.lease_state == state
    assert row.started_at == start
    assert row.expired_at <= datetime.now(UTC), "Kea's end time still lies ahead"


@pytest.mark.asyncio
async def test_lease_file_replay_writes_nothing_more(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    (server,) = await _servers(db_session)
    start = _long_ago()
    pair = (_ev("active", start), _ev("expired", start))

    await _post(client, db_session, server, *pair)
    await _post(client, db_session, server, *pair)
    assert len(await _history(db_session, server)) == 1

    # The sweep deletes the lease row; a later restart re-reads the file.
    await cleanup._sweep()
    await _post(client, db_session, server, *pair)
    assert len(await _history(db_session, server)) == 1

    # A replayed grant alone puts the lapsed lease back as active: the sweep
    # must not record it a second time either.
    await cleanup._sweep()
    await _post(client, db_session, server, _ev("active", start))
    await cleanup._sweep()
    assert len(await _history(db_session, server)) == 1


@pytest.mark.asyncio
async def test_report_after_the_sweep_writes_nothing_more(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    (server,) = await _servers(db_session)
    start = (datetime.now(UTC) - timedelta(hours=2)).replace(microsecond=0)

    await _post(client, db_session, server, _ev("active", start))
    await cleanup._sweep()
    assert [h.lease_state for h in await _history(db_session, server)] == ["expired"]

    await _post(client, db_session, server, _ev("expired", start))
    assert len(await _history(db_session, server)) == 1


@pytest.mark.asyncio
async def test_each_lease_of_one_client_gets_its_own_row(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    (server,) = await _servers(db_session)
    first = (datetime.now(UTC) - timedelta(minutes=30)).replace(microsecond=0)
    second = first + timedelta(minutes=10)

    # One batch, as a spool replays it.
    await _post(
        client,
        db_session,
        server,
        _ev("active", first),
        _ev("released", first),
        _ev("active", second),
        _ev("released", second),
    )

    assert sorted(h.started_at for h in await _history(db_session, server)) == [first, second]


@pytest.mark.asyncio
async def test_end_of_a_lease_never_seen_active_is_recorded(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    (server,) = await _servers(db_session)

    await _post(client, db_session, server, _ev("expired", _long_ago()))

    assert len(await _history(db_session, server)) == 1


@pytest.mark.asyncio
async def test_each_ha_peer_records_its_own_lease(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    a, b = await _servers(db_session, 2)
    start = datetime.now(UTC).replace(microsecond=0)
    await _post(client, db_session, a, _ev("active", start))
    await _post(client, db_session, b, _ev("active", start))

    await _post(client, db_session, a, _ev("released", start))
    assert len(await _history(db_session, a)) == 1
    assert await _history(db_session, b) == [], "peer b still holds it"

    await _post(client, db_session, b, _ev("released", start))
    await _post(client, db_session, a, _ev("released", start))
    assert len(await _history(db_session, a)) == 1
    assert len(await _history(db_session, b)) == 1


@pytest.mark.asyncio
async def test_deletion_record_that_cuts_a_lease_short_is_removed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    (server,) = await _servers(db_session)
    start = datetime.now(UTC).replace(microsecond=0)
    await _post(client, db_session, server, _ev("active", start))
    deletion = _ev("expired", None, deleted=True)

    await _post(client, db_session, server, deletion)
    await _post(client, db_session, server, deletion)

    (row,) = await _history(db_session, server)
    assert row.lease_state == "removed"
    assert row.started_at == start


@pytest.mark.asyncio
async def test_v6_lease_is_matched_by_duid(client: AsyncClient, db_session: AsyncSession) -> None:
    (server,) = await _servers(db_session)
    start = _long_ago()
    ident = {"ip": "2001:db8:6051::10", "mac": None, "duid": "00:01:00:01:aa", "iaid": 7}

    await _post(client, db_session, server, _ev("expired", start, **ident))
    await cleanup._sweep()
    await _post(client, db_session, server, _ev("expired", start, **ident))

    (row,) = await _history(db_session, server)
    assert row.duid == "00:01:00:01:aa"
    assert row.iaid == 7
    assert row.mac_address is None


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["released", "declined"])
async def test_sweep_deletes_old_ended_rows_and_records_an_unrecorded_one(
    db_session: AsyncSession, state: str
) -> None:
    """A row the agent ended before this fix has no history. The sweep never
    deleted it; now it does, and writes the history first."""
    (server,) = await _servers(db_session)
    start = _long_ago()
    db_session.add(
        DHCPLease(
            server_id=server.id,
            ip_address=IP,
            mac_address=MAC,
            state=state,
            starts_at=start,
            ends_at=start + timedelta(hours=1),
            expires_at=start + timedelta(hours=1),
        )
    )
    await db_session.commit()

    _cleaned, deleted = await cleanup._sweep()

    assert deleted == 1
    assert await _leases(db_session, server) == []
    (row,) = await _history(db_session, server)
    assert (row.lease_state, row.started_at) == (state, start)


@pytest.mark.asyncio
async def test_deleting_an_ended_lease_does_not_record_it_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    (server,) = await _servers(db_session)
    start = datetime.now(UTC).replace(microsecond=0)
    await _post(client, db_session, server, _ev("active", start))
    await _post(client, db_session, server, _ev("released", start))
    user = User(
        username="u6051",
        email="u6051@example.com",
        display_name="T",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.commit()
    token = create_access_token(str(user.id))
    lease_id = (
        await db_session.execute(select(DHCPLease.id).where(DHCPLease.server_id == server.id))
    ).scalar_one()

    resp = await client.delete(
        f"/api/v1/dhcp/servers/{server.id}/leases/{lease_id}",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert resp.status_code == 204, resp.text
    assert [h.lease_state for h in await _history(db_session, server)] == ["released"]


@pytest.mark.asyncio
async def test_history_is_read_once_per_batch(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    (server,) = await _servers(db_session)
    start = _long_ago()
    events = [
        _ev("expired", start, ip=f"10.60.51.{n}", mac=f"aa:bb:cc:60:51:{n:02x}")
        for n in range(1, 101)
    ]
    reads: list[str] = []

    def _count(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        if statement.lstrip().startswith("SELECT") and "dhcp_lease_history" in statement:
            reads.append(statement)

    event.listen(Engine, "before_cursor_execute", _count)
    try:
        await _post(client, db_session, server, *events)
    finally:
        event.remove(Engine, "before_cursor_execute", _count)

    assert len(reads) == 1
    assert len(await _history(db_session, server)) == 100


@pytest.mark.asyncio
async def test_release_as_kea_reports_it_is_one_released_row(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The memfile's release row, its replay, then the lease-table snapshot,
    which gives a released lease no start and its grant time as ``ends_at``."""
    (server,) = await _servers(db_session)
    start = datetime.now(UTC).replace(microsecond=0)
    grant = _ev("active", start)
    release = _ev("released", None, deleted=True)
    snapshot = _ev("released", None, ends_at=start.isoformat(), expires_at=start.isoformat())
    reclaimed = {**snapshot, "state": "expired"}

    await _post(client, db_session, server, grant, release)
    for later in (snapshot, snapshot, reclaimed, release):
        await _post(client, db_session, server, later)

    (row,) = await _history(db_session, server)
    assert (row.lease_state, row.started_at) == ("released", start)


@pytest.mark.asyncio
async def test_snapshot_of_a_released_lease_never_seen_is_recorded_once(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    (server,) = await _servers(db_session)
    granted = (datetime.now(UTC) - timedelta(minutes=10)).replace(microsecond=0)
    snapshot = _ev("released", None, ends_at=granted.isoformat(), expires_at=granted.isoformat())

    for _ in range(3):
        await _post(client, db_session, server, snapshot)

    (row,) = await _history(db_session, server)
    assert row.started_at == granted


@pytest.mark.asyncio
async def test_history_lookup_reads_only_the_starts_asked_for(
    db_session: AsyncSession,
) -> None:
    """A short lease leaves hundreds of ends per address within retention."""
    (server,) = await _servers(db_session)
    now = datetime.now(UTC).replace(microsecond=0)
    starts = [now - timedelta(hours=n) for n in range(1, 51)]
    db_session.add_all(
        DHCPLeaseHistory(
            server_id=server.id,
            ip_address=IP,
            mac_address=MAC,
            started_at=s,
            expired_at=s + timedelta(minutes=5),
            lease_state="expired",
        )
        for s in starts
    )
    await db_session.commit()
    fetched: list[int] = []

    def _count(_conn: Any, cursor: Any, statement: str, *_args: Any) -> None:
        if "FROM dhcp_lease_history" in statement:
            fetched.append(cursor.rowcount)

    event.listen(Engine, "after_cursor_execute", _count)
    try:
        ends = await RecordedLeaseEnds.load(
            db_session, server_ids=[server.id], leases=[(IP, starts[3])]
        )
    finally:
        event.remove(Engine, "after_cursor_execute", _count)

    assert fetched == [1]
    lease = DHCPLease(server_id=server.id, ip_address=IP, mac_address=MAC, starts_at=starts[3])
    assert ends.holds(lease)
