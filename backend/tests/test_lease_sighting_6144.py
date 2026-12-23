"""#6144 — a lease a DHCP agent sends again is not a new sighting.

A Kea agent sends its whole lease table after a start and after a control-plane
outage. Each of those reports stamped every lease and its address as seen now,
so a device that had left read as present again. Only a grant or a renewal
moves Kea's start time (``cltt``), and only that moves ``last_seen_at``.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dhcp.agents import _auth_agent
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.auth import User
from app.models.dhcp import DHCPLease, DHCPServer
from app.models.ipam import IPAddress, IpMacHistory
from tests.test_dhcp_hostname_to_ipam_sync_2269 import IP, MAC, _post, _seed

pytestmark = pytest.mark.asyncio

IP6 = "fd00:6144::100"


def _ev(started_ago: float | None, *, ip: str = IP, **extra: Any) -> dict[str, Any]:
    """An active lease whose Kea start time is ``started_ago`` seconds back."""
    now = datetime.now(UTC).replace(microsecond=0)
    end = (now + timedelta(hours=2)).isoformat()
    start = None if started_ago is None else (now - timedelta(seconds=started_ago)).isoformat()
    return {
        "ip_address": ip,
        "mac_address": MAC,
        "state": "active",
        "starts_at": start,
        "ends_at": end,
        "expires_at": end,
        **extra,
    }


async def _send(client: AsyncClient, server: DHCPServer, *events: dict[str, Any]) -> None:
    await _post(client, server, {"leases": list(events)})


async def _server(db: AsyncSession) -> DHCPServer:
    server, _subnet = await _seed(db, "on_lease")
    await db.commit()
    return server


async def _age(db: AsyncSession, seconds: int = 3600) -> datetime:
    """Put every sighting ``seconds`` back, as if that time had since passed."""
    then = datetime.now(UTC) - timedelta(seconds=seconds)
    await db.execute(update(DHCPLease).values(last_seen_at=then))
    await db.execute(update(IPAddress).values(last_seen_at=then))
    await db.execute(update(IpMacHistory).values(last_seen=then, first_seen=then))
    await db.commit()
    return then


async def _seen(db: AsyncSession, ip: str = IP) -> tuple[datetime, datetime]:
    """``(lease, address)`` last-seen stamps."""
    lease = (
        await db.execute(
            select(DHCPLease.last_seen_at)
            .where(DHCPLease.ip_address == ip)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    row = (
        await db.execute(
            select(IPAddress.last_seen_at)
            .where(IPAddress.address == ip)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    return lease, row


def _is_now(stamp: datetime) -> bool:
    return datetime.now(UTC) - stamp < timedelta(seconds=60)


async def _present(client: AsyncClient, db: AsyncSession) -> bool:
    user = User(
        username="p6144",
        email="p6144@example.test",
        display_name="p",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    existing = (await db.execute(select(User).where(User.username == "p6144"))).scalar_one_or_none()
    if existing is None:
        db.add(user)
        await db.commit()
        existing = user
    resp = await client.post(
        "/api/v1/presence",
        headers={"Authorization": f"Bearer {create_access_token(str(existing.id))}"},
        json={"macs": [MAC], "window_seconds": 600},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["items"][0]["present"]


async def test_an_unchanged_lease_sent_again_is_not_a_sighting(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server = await _server(db_session)
    grant = _ev(1)
    await _send(client, server, grant)
    assert await _present(client, db_session) is True
    then = await _age(db_session)

    await _send(client, server, grant)  # the agent started again

    assert await _seen(db_session) == (then, then)
    assert await _present(client, db_session) is False


@pytest.mark.parametrize(
    ("ip", "extra"),
    [(IP, {}), (IP6, {"mac_address": MAC, "duid": "00:03:00:01:aa", "iaid": 9})],
)
async def test_a_renewal_is_a_sighting(
    client: AsyncClient, db_session: AsyncSession, ip: str, extra: dict[str, Any]
) -> None:
    server, subnet = await _seed(db_session, "on_lease")
    if ip == IP6:
        subnet.network = "fd00:6144::/64"
    await db_session.commit()
    await _send(client, server, _ev(1800, ip=ip, **extra))
    then = await _age(db_session)

    await _send(client, server, _ev(0, ip=ip, **extra))

    lease, row = await _seen(db_session, ip)
    assert lease > then and _is_now(lease)
    assert row == lease


async def test_a_renewal_counts_when_the_kea_clock_is_behind(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Kea's start is compared with Kea's start, never with this clock."""
    server = await _server(db_session)
    await _send(client, server, _ev(7200))
    await _age(db_session)

    await _send(client, server, _ev(3600))  # renewed, by a clock 1 h behind

    lease, row = await _seen(db_session)
    assert _is_now(lease) and _is_now(row)


async def test_a_lease_first_reported_long_after_its_grant(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A new server row or a restored database meets old leases first."""
    server = await _server(db_session)
    await _send(client, server, _ev(3600))

    lease, row = await _seen(db_session)
    assert timedelta(seconds=3590) < datetime.now(UTC) - lease < timedelta(seconds=3700)
    assert row == lease
    assert await _present(client, db_session) is False


async def test_old_rows_of_the_lease_file_read_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A restarted agent re-reads every row Kea appended, oldest first, and may
    cut them into several batches."""
    server = await _server(db_session)
    grant, renewal, latest = _ev(3000), _ev(2000), _ev(1000)
    for ev in (grant, renewal, latest):
        await _send(client, server, ev)
    then = await _age(db_session)

    await _send(client, server, grant)
    await _send(client, server, renewal)
    await _send(client, server, latest)

    assert await _seen(db_session) == (then, then)


@pytest.mark.parametrize("held_ago", [3600, -86400])
async def test_no_start_time_or_a_corrected_clock_still_counts(
    client: AsyncClient, db_session: AsyncSession, held_ago: int
) -> None:
    """No start time is no evidence either way; a stored start in the future is
    a Kea clock that has since been set back."""
    server = await _server(db_session)
    await _send(client, server, _ev(held_ago))
    await _age(db_session)

    await _send(client, server, _ev(None if held_ago > 0 else 0))

    lease, row = await _seen(db_session)
    assert _is_now(lease) and _is_now(row)


async def test_a_later_ping_on_the_address_is_kept(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server = await _server(db_session)
    grant = _ev(1)
    await _send(client, server, grant)
    await _age(db_session)
    pinged = datetime.now(UTC) - timedelta(seconds=30)
    await db_session.execute(update(IPAddress).values(last_seen_at=pinged, last_seen_method="ping"))
    await db_session.commit()

    await _send(client, server, grant)

    _lease, row = await _seen(db_session)
    assert row == pinged
    method = (await db_session.execute(select(IPAddress.last_seen_method))).scalar_one()
    assert method == "ping"


async def _send_at(
    client: AsyncClient, server: DHCPServer, clock_off: int, *events: dict[str, Any]
) -> None:
    """Send from an agent whose clock (Kea's) is ``clock_off`` seconds off ours."""
    agent_time = (datetime.now(UTC) + timedelta(seconds=clock_off)).isoformat()
    app.dependency_overrides[_auth_agent] = lambda: (server, {})
    try:
        resp = await client.post(
            "/api/v1/dhcp/agents/lease-events",
            headers={"X-Agent-Time": agent_time},
            json={"leases": list(events)},
        )
    finally:
        app.dependency_overrides.pop(_auth_agent, None)
    assert resp.status_code == 200, resp.text


def _ago(stamp: datetime) -> float:
    return (datetime.now(UTC) - stamp).total_seconds()


@pytest.mark.parametrize("clock_off", [0, -3600, 3600])
async def test_a_renewal_replayed_after_an_outage_is_dated_at_the_renewal(
    client: AsyncClient, db_session: AsyncSession, clock_off: int
) -> None:
    server = await _server(db_session)
    await _send_at(client, server, clock_off, _ev(7200 - clock_off))
    await _age(db_session, 7200)

    # Renewed 30 minutes ago, while the control plane was away.
    await _send_at(client, server, clock_off, _ev(1800 - clock_off))

    lease, row = await _seen(db_session)
    assert 1790 < _ago(lease) < 1900 and row == lease
    assert await _present(client, db_session) is False


@pytest.mark.parametrize("clock_off", [-3600, 3600])
async def test_a_new_lease_from_a_kea_clock_that_is_off(
    client: AsyncClient, db_session: AsyncSession, clock_off: int
) -> None:
    server = await _server(db_session)
    await _send_at(client, server, clock_off, _ev(1 - clock_off))

    lease, row = await _seen(db_session)
    assert _is_now(lease) and row == lease
    assert await _present(client, db_session) is True


async def test_a_start_in_the_future_sent_again_is_not_a_sighting(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A Kea clock that stays ahead: the unchanged lease carries no news."""
    server = await _server(db_session)
    grant = _ev(-86400)
    await _send(client, server, grant)
    then = await _age(db_session)

    await _send(client, server, grant)

    assert await _seen(db_session) == (then, then)


async def test_a_history_row_of_an_old_lease_is_not_first_seen_after_last_seen(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server = await _server(db_session)
    await _send(client, server, _ev(3600))

    first_seen, last_seen = (
        await db_session.execute(select(IpMacHistory.first_seen, IpMacHistory.last_seen))
    ).one()
    assert first_seen <= last_seen


async def test_the_watch_history_follows_the_same_rule(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server = await _server(db_session)  # the suite runs with the watch on

    async def history() -> tuple[datetime, datetime, str]:
        return (
            await db_session.execute(
                select(
                    IpMacHistory.first_seen, IpMacHistory.last_seen, IpMacHistory.source
                ).execution_options(populate_existing=True)
            )
        ).one()

    # A lease first met an hour after its grant: both stamps are the grant's.
    old = _ev(3600)
    await _send(client, server, old)
    first_seen, last_seen, source = await history()
    assert first_seen == last_seen and not _is_now(last_seen) and source == "dhcp_lease"
    assert await _present(client, db_session) is False

    # Sent again after an L2 sighting: neither the time nor the source moves.
    await db_session.execute(
        update(IpMacHistory).values(last_seen=datetime.now(UTC), source="l2_sniff")
    )
    await db_session.commit()
    before = await history()
    await _send(client, server, old)
    assert await history() == before

    then = await _age(db_session)
    await _send(client, server, old)
    assert (await history())[1] == then
    assert await _present(client, db_session) is False

    await _send(client, server, _ev(0))  # renewed
    _first, last_seen, source = await history()
    assert _is_now(last_seen) and source == "dhcp_lease"
    assert await _present(client, db_session) is True
