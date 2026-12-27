"""#6447: the lease expiry sweep takes a backlog in batches, not in one go.

The sweep expired every lease that had run out in one transaction and held
each of their rows to its commit: 164 s for 4,800 leases on an appliance. A
lease report locks its own leases first, so every report naming one of them
waited, and the API answered it 503 after 30 s. The DHCP agents reported
nothing for that server until the sweep was done.

It now commits a batch of leases at a time and holds nothing between two of
them. The batch size is set to one or two here, so that a few leases make
several batches, and the tests force the interleave rather than hope for it:
the sweep is held inside a batch at one address's teardown, or between two
batches in its pause.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

import app.tasks.dhcp_lease_cleanup as cleanup
from app.models.audit import AuditLog
from app.models.dhcp import DHCPLease, DHCPLeaseHistory, DHCPServer
from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPAddress, Subnet
from tests.test_lease_events_insert_order_3480 import (  # noqa: F401
    _ddns_subnet,
    _fresh,
    _lease,
    _two_agents,
    concurrent_client,
)

# How long a report may take while the sweep is held. Far longer than it needs
# when nothing blocks it, and under the API's own 30 s statement timeout.
_ANSWER_S = 20.0
# How long a hold lasts when the test never ends it.
_HOLD_S = 60.0
_IPS = [f"10.31.1.{host}" for host in range(10, 16)]


async def _post(client: AsyncClient, server: DHCPServer, *events: dict[str, Any]) -> Any:
    return await client.post(
        "/api/v1/dhcp/agents/lease-events",
        headers={"x-test-server": str(server.id)},
        json={"leases": list(events)},
    )


async def _ran_out(db: AsyncSession, server: DHCPServer, ago: dict[str, timedelta]) -> None:
    """Put the end of ``server``'s leases that long ago. The sweep takes the
    oldest end first, so this decides which leases share a batch."""
    now = datetime.now(UTC)
    for ip, delta in ago.items():
        await db.execute(
            update(DHCPLease)
            .where(DHCPLease.server_id == server.id, DHCPLease.ip_address == ip)
            .values(expires_at=now - delta)
        )
    await db.commit()


async def _estate(
    client: AsyncClient, db: AsyncSession, *, ddns: bool = True, ips: list[str] = _IPS
) -> tuple[Subnet, DHCPServer, DHCPServer]:
    """A subnet with two DHCP servers. The first has leased ``ips``, and they
    ran out an hour ago and more, the first address longest ago."""
    subnet, _block = await _ddns_subnet(db)
    subnet.ddns_enabled = ddns
    agent, peer = await _two_agents(db, [subnet])
    seeded = await _post(client, agent, *(_lease(ip, n) for n, ip in enumerate(ips)))
    assert seeded.status_code == 200, seeded.text
    await _ran_out(db, agent, {ip: timedelta(hours=2, minutes=-n) for n, ip in enumerate(ips)})
    return subnet, agent, peer


async def _states(db: AsyncSession, server: DHCPServer) -> dict[str, str]:
    rows = await db.execute(
        select(DHCPLease.ip_address, DHCPLease.state).where(DHCPLease.server_id == server.id)
    )
    return {str(ip): state for ip, state in rows.all()}


async def _mirrors(db: AsyncSession, subnet: Subnet) -> dict[str, str | None]:
    rows = await db.execute(
        select(IPAddress.address, IPAddress.hostname).where(
            IPAddress.subnet_id == subnet.id, IPAddress.auto_from_lease.is_(True)
        )
    )
    return {str(ip): hostname for ip, hostname in rows.all()}


async def _a_records(db: AsyncSession) -> list[str]:
    rows = await db.execute(
        select(DNSRecord.value).where(DNSRecord.record_type == "A", DNSRecord.deleted_at.is_(None))
    )
    return sorted(rows.scalars().all())


async def _history(db: AsyncSession) -> list[tuple[Any, str, str]]:
    rows = await db.execute(
        select(
            DHCPLeaseHistory.server_id, DHCPLeaseHistory.ip_address, DHCPLeaseHistory.lease_state
        )
    )
    return sorted(((sid, str(ip), state) for sid, ip, state in rows.all()), key=str)


async def _audit(db: AsyncSession) -> list[dict[str, Any]]:
    rows = await db.execute(
        select(AuditLog.new_value)
        .where(AuditLog.action == "dhcp-lease-expiry-sweep")
        .order_by(AuditLog.seq)
    )
    return list(rows.scalars().all())


class _HeldPause:
    """Stands in for ``asyncio`` in the sweep's module, where only its pause
    between two batches sleeps: that pause lasts until ``go_on`` is set."""

    def __init__(self) -> None:
        self.reached = asyncio.Event()
        self.go_on = asyncio.Event()

    async def sleep(self, _delay: float) -> None:
        self.reached.set()
        await asyncio.wait_for(self.go_on.wait(), timeout=_HOLD_S)


async def _sweep_to_its_first_pause(
    monkeypatch: pytest.MonkeyPatch, *, batch: int
) -> tuple[asyncio.Task[tuple[int, int]], _HeldPause]:
    """Start the sweep and return once it stands between two batches."""
    monkeypatch.setattr(cleanup, "EXPIRY_BATCH", batch, raising=False)
    pause = _HeldPause()
    monkeypatch.setattr(cleanup, "asyncio", pause)
    sweep = asyncio.create_task(cleanup._sweep())
    reached = asyncio.create_task(pause.reached.wait())
    await asyncio.wait({sweep, reached}, timeout=_HOLD_S, return_when=asyncio.FIRST_COMPLETED)
    reached.cancel()
    if not pause.reached.is_set():
        outcome = await asyncio.wait_for(sweep, timeout=1)
        raise AssertionError(f"the sweep took every lease in one transaction: {outcome}")
    return sweep, pause


@pytest.mark.asyncio
async def test_reports_answer_while_the_sweep_is_inside_another_batch(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The issue's case. The sweep is held at its third address, inside its
    second batch of two. One report renews a lease of the first batch, one a
    lease of the third: both answer while the sweep is held."""
    from app.services.dns import ddns

    monkeypatch.setattr(cleanup, "EXPIRY_BATCH", 2, raising=False)
    subnet, agent, _peer = await _estate(concurrent_client, db_session, ddns=False)
    real = ddns.revoke_ddns_for_lease
    inside, release = asyncio.Event(), asyncio.Event()

    async def _held(db: AsyncSession, **kw: Any) -> Any:
        if str(kw["ipam_row"].address) == _IPS[2]:
            inside.set()
            await asyncio.wait_for(release.wait(), timeout=_HOLD_S)
        return await real(db, **kw)

    monkeypatch.setattr(ddns, "revoke_ddns_for_lease", _held)
    sweep = asyncio.create_task(cleanup._sweep())
    await asyncio.wait_for(inside.wait(), timeout=_HOLD_S)
    swept = asyncio.create_task(_post(concurrent_client, agent, _lease(_IPS[0], 0)))
    not_yet = asyncio.create_task(_post(concurrent_client, agent, _lease(_IPS[5], 5)))
    try:
        await asyncio.wait({swept, not_yet}, timeout=_ANSWER_S)
        waited = [
            name
            for name, report in (("a swept lease", swept), ("a lease not yet taken", not_yet))
            if not report.done()
        ]
    finally:
        release.set()
    counts = await asyncio.wait_for(sweep, timeout=_HOLD_S)
    answers = await asyncio.wait_for(asyncio.gather(swept, not_yet), timeout=_HOLD_S)

    assert waited == [], "the report of these waited for the whole sweep"
    assert [a.status_code for a in answers] == [200, 200], [a.text for a in answers]
    # The sweep left the lease renewed ahead of it alone, and freed the rest.
    assert counts == (5, 0)
    active = {ip for ip, state in (await _states(db_session, agent)).items() if state == "active"}
    assert active == {_IPS[0], _IPS[5]}
    assert set(await _mirrors(db_session, subnet)) == active
    assert (await _fresh(db_session, Subnet, subnet.id)).allocated_ips == 2


@pytest.mark.asyncio
async def test_between_two_batches_a_report_gets_every_row_it_needs(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With DDNS on, a batch holds the subnet's zones too. In the pause after
    it, a report renewing every lease, the swept ones and the ones still to
    come, publishes them all and answers."""
    subnet, agent, _peer = await _estate(concurrent_client, db_session)
    sweep, pause = await _sweep_to_its_first_pause(monkeypatch, batch=2)
    assert list((await _states(db_session, agent)).values()).count("expired") == 2
    await db_session.commit()

    renewed = await asyncio.wait_for(
        _post(concurrent_client, agent, *(_lease(ip, n) for n, ip in enumerate(_IPS))),
        timeout=_ANSWER_S,
    )
    assert renewed.status_code == 200, renewed.text
    pause.go_on.set()

    assert await asyncio.wait_for(sweep, timeout=_HOLD_S) == (2, 0)
    assert await _states(db_session, agent) == dict.fromkeys(_IPS, "active")
    assert sorted(await _mirrors(db_session, subnet)) == _IPS
    assert await _a_records(db_session) == _IPS
    assert (await _fresh(db_session, Subnet, subnet.id)).allocated_ips == len(_IPS)


@pytest.mark.asyncio
async def test_a_failed_batch_keeps_and_audits_the_batches_before_it(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An error that lasts, from the second batch on, fails the task, as it
    must. The first batch is committed by then, so the audit row names what it
    removed, and says how many leases are left. The next run takes those."""
    monkeypatch.setattr(cleanup, "EXPIRY_BATCH", 2, raising=False)
    subnet, agent, _peer = await _estate(concurrent_client, db_session)
    real = cleanup.purge_trashed_address_records
    calls = 0

    async def _fails_from_there_on(db: AsyncSession, row_ids: list[Any]) -> Any:
        nonlocal calls
        calls += 1
        if calls >= 3:
            raise RuntimeError("the third address")
        return await real(db, row_ids)

    monkeypatch.setattr(cleanup, "purge_trashed_address_records", _fails_from_there_on)

    with pytest.raises(RuntimeError, match="the third address"):
        await cleanup._sweep()
    assert await _states(db_session, agent) == {
        **dict.fromkeys(_IPS[:2], "expired"),
        **dict.fromkeys(_IPS[2:], "active"),
    }
    assert sorted(await _mirrors(db_session, subnet)) == _IPS[2:]
    assert await _a_records(db_session) == _IPS[2:]
    (first,) = await _audit(db_session)
    assert first["ipam_rows_removed"] == 2
    assert sorted(first["addresses"]) == _IPS[:2]
    assert first["leases_left"] == 4
    await db_session.commit()

    monkeypatch.setattr(cleanup, "purge_trashed_address_records", real)
    assert await cleanup._sweep() == (4, 0)
    assert await _mirrors(db_session, subnet) == {}
    assert await _a_records(db_session) == []
    _first, second = await _audit(db_session)
    assert sorted(second["addresses"]) == _IPS[2:]
    assert second["leases_left"] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(("limit", "value"), [("EXPIRY_BUDGET_S", 0.0), ("EXPIRY_MAX_PER_RUN", 2)])
async def test_a_run_past_its_limit_leaves_the_newest_to_the_next_one(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    limit: str,
    value: float,
) -> None:
    """A run past its time budget, or its number of leases, stops after the
    batch it is in, and its log line and audit row say what is left. Every run
    takes a batch, whatever its budget, so a backlog always ends."""
    monkeypatch.setattr(cleanup, "EXPIRY_BATCH", 2, raising=False)
    monkeypatch.setattr(cleanup, limit, value, raising=False)
    subnet, agent, _peer = await _estate(concurrent_client, db_session)

    with capture_logs() as logs:
        for run in range(1, 4):
            assert await cleanup._sweep() == (2, 0)
            left = _IPS[2 * run :]
            states = await _states(db_session, agent)
            assert sorted(ip for ip, state in states.items() if state == "active") == left
            assert sorted(await _mirrors(db_session, subnet)) == left
            await db_session.commit()
        assert await cleanup._sweep() == (0, 0)

    assert [row["leases_left"] for row in await _audit(db_session)] == [4, 2, 0]
    cut_short = [e for e in logs if e["event"] == "dhcp_lease_sweep_cut_short"]
    assert [e["leases_left"] for e in cut_short] == [4, 2]


@pytest.mark.asyncio
@pytest.mark.parametrize("renewed", [False, True])
async def test_an_ha_pair_in_two_batches_frees_its_address_once(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    renewed: bool,
) -> None:
    """Both servers of a pair hold a lease on one address, and the two rows
    fall in different batches. The first batch frees the address: the
    partner's lease has run out as well, so it holds nothing. The second finds
    no mirror and only ends the partner's lease. When the partner renews
    between the two, the address is its own again and the sweep leaves it."""
    ip = _IPS[0]
    subnet, agent, peer = await _estate(concurrent_client, db_session, ips=[ip])
    partner = await _post(concurrent_client, peer, _lease(ip, 1))
    assert partner.status_code == 200, partner.text
    await _ran_out(db_session, peer, {ip: timedelta(hours=1)})

    sweep, pause = await _sweep_to_its_first_pause(monkeypatch, batch=1)
    assert await _states(db_session, agent) == {ip: "expired"}
    assert await _states(db_session, peer) == {ip: "active"}
    assert await _mirrors(db_session, subnet) == {}
    assert await _a_records(db_session) == []
    await db_session.commit()
    if renewed:
        again = await _post(concurrent_client, peer, _lease(ip, 1))
        assert again.status_code == 200, again.text
    pause.go_on.set()

    assert await asyncio.wait_for(sweep, timeout=_HOLD_S) == (1, 0)
    (audit,) = await _audit(db_session)
    assert audit["addresses"] == [ip]
    assert await _states(db_session, peer) == {ip: "active" if renewed else "expired"}
    assert await _mirrors(db_session, subnet) == ({ip: "host-1"} if renewed else {})
    assert await _a_records(db_session) == ([ip] if renewed else [])
    ended = [agent] if renewed else [agent, peer]
    assert await _history(db_session) == sorted(((s.id, ip, "expired") for s in ended), key=str)


@pytest.mark.asyncio
async def test_an_end_reported_between_two_batches_is_in_history_once(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The sweep records an end nobody reported, so a batch asks which ends
    are recorded once it holds its leases. Here the agent reports the end of
    the second batch's lease before that batch: the sweep adds no other."""
    first, second = _IPS[:2]
    _subnet, agent, _peer = await _estate(concurrent_client, db_session, ips=[first, second])
    # Past the 24 h grace too: the sweep deletes the row, its last chance to
    # record the end.
    ended_at = datetime.now(UTC) - timedelta(hours=30)
    await _ran_out(db_session, agent, {first: timedelta(hours=31), second: timedelta(hours=30)})

    sweep, pause = await _sweep_to_its_first_pause(monkeypatch, batch=1)
    assert await _states(db_session, agent) == {second: "active"}
    starts_at = (
        await db_session.execute(select(DHCPLease.starts_at).where(DHCPLease.ip_address == second))
    ).scalar_one()
    await db_session.commit()
    end = {
        **_lease(second, 1),
        "state": "expired",
        "starts_at": starts_at.isoformat() if starts_at else None,
        "ends_at": ended_at.isoformat(),
        "expires_at": ended_at.isoformat(),
    }
    reported = await _post(concurrent_client, agent, end)
    assert reported.status_code == 200, reported.text
    assert [ip for _s, ip, _state in await _history(db_session)] == [first, second]
    await db_session.commit()
    pause.go_on.set()

    await asyncio.wait_for(sweep, timeout=_HOLD_S)
    assert await _states(db_session, agent) == {}
    assert [ip for _s, ip, _state in await _history(db_session)] == [first, second]


@pytest.mark.asyncio
async def test_a_zone_published_into_between_two_batches_keeps_counting_up(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A batch counts a zone's serial on from the row it has just locked, not
    from what an earlier batch saw: a report published into the zone in
    between, and a serial that goes back stops every secondary's transfer."""
    _subnet, agent, peer = await _estate(concurrent_client, db_session, ips=_IPS[:2])

    async def _serials() -> dict[str, int]:
        rows = (await db_session.execute(select(DNSZone.name, DNSZone.last_serial))).all()
        await db_session.commit()
        return {name: int(serial) for name, serial in rows}

    sweep, pause = await _sweep_to_its_first_pause(monkeypatch, batch=1)
    swept_one = await _serials()
    for n, ip in enumerate(_IPS[2:]):
        new = await _post(concurrent_client, peer, _lease(ip, 20 + n))
        assert new.status_code == 200, new.text
    published = await _serials()
    pause.go_on.set()
    assert await asyncio.wait_for(sweep, timeout=_HOLD_S) == (2, 0)
    swept_two = await _serials()

    assert len(published) == 2, published  # the forward and the reverse zone
    for zone, serial in published.items():
        assert swept_one[zone] < serial < swept_two[zone], (swept_one, published, swept_two)
    active = (
        await db_session.execute(select(func.count()).where(DHCPLease.state == "active"))
    ).scalar_one()
    assert active == len(_IPS) - 2
