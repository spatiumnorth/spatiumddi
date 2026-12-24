"""A grant ends the lease another client had on the address before (#6391).

A member of a Kea HA pair that was away while an address went from client A to
client B gets B's lease from its partner, never the end of A's. Its list kept
A's lease active, and that held the address: when B gave it back, the IPAM row
and the DNS records stayed until A's lease would have run out.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPLease, DHCPLeaseHistory, DHCPScope, DHCPServer
from app.models.ipam import IPAddress
from tests.test_lease_events_ddns_moved_client_6294 import _names, _records, _send
from tests.test_lease_events_insert_order_3480 import _ddns_subnet, _two_agents
from tests.test_lease_events_trashed_scope_3733 import (
    concurrent_client,  # noqa: F401 — the fixture, shared
)

_IP = "10.31.1.60"
_NEXT = "10.31.1.160"
_A = "aa:bb:cc:63:91:0a"
_B = "aa:bb:cc:63:91:0b"


def _grant(
    mac: str | None, name: str, ago: timedelta, ip: str = _IP, **extra: Any
) -> dict[str, Any]:
    """A two-hour lease granted ``ago``."""
    start = datetime.now(UTC) - ago
    end = (start + timedelta(hours=2)).isoformat()
    return {
        "ip_address": ip,
        "mac_address": mac,
        "hostname": name,
        "state": "active",
        "starts_at": start.isoformat(),
        "ends_at": end,
        "expires_at": end,
        **extra,
    }


def _release(mac: str | None, name: str, ip: str = _IP, **extra: Any) -> dict[str, Any]:
    ended = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
    return {
        "ip_address": ip,
        "mac_address": mac,
        "hostname": name,
        "state": "released",
        "ends_at": ended,
        "expires_at": ended,
        **extra,
    }


_OLD_A = timedelta(hours=1)
_NEW_B = timedelta(minutes=10)


async def _states(db: AsyncSession, server: DHCPServer, ip: str = _IP) -> dict[str, str]:
    """Client (MAC or DUID) -> the state of its lease on ``server``."""
    rows = (
        (
            await db.execute(
                select(DHCPLease)
                .where(DHCPLease.server_id == server.id, DHCPLease.ip_address == ip)
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    return {str(r.duid or r.mac_address): r.state for r in rows}


async def _ends(db: AsyncSession, server: DHCPServer) -> list[tuple[str, str]]:
    rows = (
        await db.execute(
            select(DHCPLeaseHistory.mac_address, DHCPLeaseHistory.lease_state).where(
                DHCPLeaseHistory.server_id == server.id
            )
        )
    ).all()
    return sorted((str(m), s) for m, s in rows)


async def _pair_with_a(client: AsyncClient, db: AsyncSession) -> tuple[DHCPServer, DHCPServer, Any]:
    """Both members report client A at ``_IP``."""
    subnet, _block = await _ddns_subnet(db)
    one, two = await _two_agents(db, [subnet])
    grant = _grant(_A, "host-a", _OLD_A)
    await _send(client, one, grant)
    await _send(client, two, grant)
    assert ("A", "host-a", _IP) in await _records(db)
    return one, two, subnet


async def _nothing_left(db: AsyncSession) -> None:
    assert await _names(db) == {}
    assert await _records(db) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("first", ["one", "two"])
async def test_an_address_that_changed_hands_while_a_member_was_away_is_freed(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    first: str,
) -> None:
    one, two, _subnet = await _pair_with_a(concurrent_client, db_session)
    # ``two`` is away: only ``one`` reports A's release and B's grant.
    await _send(concurrent_client, one, _release(_A, "host-a"))
    grant_b = _grant(_B, "host-b", _NEW_B)
    await _send(concurrent_client, one, grant_b)
    # ``two`` returns with what its partner gave it: B's lease, no end of A's.
    await _send(concurrent_client, two, grant_b)
    assert await _states(db_session, two) == {_A: "expired", _B: "active"}
    assert await _ends(db_session, two) == [(_A, "superseded")]
    assert await _names(db_session) == {_IP: "host-b"}

    servers = [one, two] if first == "one" else [two, one]
    for server in servers:
        await _send(concurrent_client, server, _release(_B, "host-b"))
    await _nothing_left(db_session)


@pytest.mark.asyncio
async def test_the_client_that_moved_on_keeps_its_name(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    one, two, _subnet = await _pair_with_a(concurrent_client, db_session)
    await _send(concurrent_client, one, _release(_A, "host-a"))
    grant_b = _grant(_B, "host-b", _NEW_B)
    await _send(concurrent_client, one, grant_b)
    await _send(concurrent_client, two, grant_b)
    # B starts over and gets another address.
    moved = _grant(_B, "host-b", timedelta(seconds=30), ip=_NEXT)
    for server in (one, two):
        await _send(concurrent_client, server, moved, _release(_B, "host-b"))
    assert await _names(db_session) == {_NEXT: "host-b"}
    assert [(n, v) for t, n, v in await _records(db_session) if t == "A"] == [("host-b", _NEXT)]


@pytest.mark.asyncio
async def test_both_members_away_each_ends_its_own_row_when_it_returns(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    one, two, _subnet = await _pair_with_a(concurrent_client, db_session)
    grant_b = _grant(_B, "host-b", _NEW_B)
    await _send(concurrent_client, one, grant_b)
    # Only this server's list: the partner's is for the partner to report.
    assert await _states(db_session, one) == {_A: "expired", _B: "active"}
    assert await _states(db_session, two) == {_A: "active"}
    await _send(concurrent_client, two, grant_b)
    assert await _states(db_session, two) == {_A: "expired", _B: "active"}
    for server in (one, two):
        await _send(concurrent_client, server, _release(_B, "host-b"))
    await _nothing_left(db_session)


@pytest.mark.asyncio
async def test_a_replayed_lease_file_ends_the_old_lease_once(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    one, two, _subnet = await _pair_with_a(concurrent_client, db_session)
    grant_a = _grant(_A, "host-a", _OLD_A)
    grant_b = _grant(_B, "host-b", _NEW_B)
    await _send(concurrent_client, two, grant_a, grant_b)
    # The agent starts again and re-reads the file, whole and cut in two.
    await _send(concurrent_client, two, grant_a, grant_b)
    await _send(concurrent_client, two, grant_a)
    await _send(concurrent_client, two, grant_b)
    assert await _states(db_session, two) == {_A: "expired", _B: "active"}
    assert await _ends(db_session, two) == [(_A, "superseded")]
    assert await _names(db_session) == {_IP: "host-b"}

    # After B has given it back, its old lines bring A up and end it again.
    for server in (one, two):
        await _send(concurrent_client, server, grant_b, _release(_B, "host-b"))
    await _send(concurrent_client, two, grant_a, grant_b, _release(_B, "host-b"))
    assert (await _states(db_session, two))[_A] == "expired"
    await _send(concurrent_client, one, _release(_B, "host-b"))
    await _nothing_left(db_session)


@pytest.mark.asyncio
async def test_a_renewal_on_the_partner_ends_nothing(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    one, two, _subnet = await _pair_with_a(concurrent_client, db_session)
    renewed = _grant(_A, "host-a", timedelta(minutes=1))
    await _send(concurrent_client, one, renewed)
    await _send(concurrent_client, two, renewed)
    for server in (one, two):
        assert await _states(db_session, server) == {_A: "active"}
        assert await _ends(db_session, server) == []


@pytest.mark.asyncio
async def test_a_later_grant_a_moment_apart_ends_and_an_earlier_or_undated_one_does_not(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    one, two, _subnet = await _pair_with_a(concurrent_client, db_session)
    grant_a = _grant(_A, "host-a", timedelta(minutes=30))
    await _send(concurrent_client, one, grant_a)
    start = datetime.fromisoformat(grant_a["starts_at"])
    end = grant_a["ends_at"]

    # No start time says nothing about which came first.
    await _send(concurrent_client, one, _grant(_B, "host-b", _NEW_B, starts_at=None))
    assert await _states(db_session, one) == {_A: "active", _B: "active"}
    # A partner clock behind: B's start reads earlier than A's. Superseded (#2391).
    behind = (start - timedelta(seconds=2)).isoformat()
    other = "aa:bb:cc:63:91:0c"
    await _send(
        concurrent_client, one, _grant(other, "host-c", _NEW_B, starts_at=behind, ends_at=end)
    )
    assert (await _states(db_session, one))[_A] == "active"
    assert other not in await _states(db_session, one)

    later = (start + timedelta(seconds=1)).isoformat()
    await _send(concurrent_client, two, _grant(_B, "host-b", _NEW_B, starts_at=later, ends_at=end))
    assert await _states(db_session, two) == {_A: "expired", _B: "active"}


@pytest.mark.asyncio
async def test_dhcpv6_clients_are_told_apart_by_duid(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    subnet, _block = await _ddns_subnet(db_session)
    server, _ = await _two_agents(db_session, [subnet])
    ip = "2001:db8:63::91"
    first, second = "00:01:00:01:aa", "00:01:00:01:bb"
    await _send(concurrent_client, server, _grant(None, "v6-a", _OLD_A, ip=ip, duid=first, iaid=1))
    await _send(concurrent_client, server, _grant(None, "v6-b", _NEW_B, ip=ip, duid=second, iaid=1))
    assert await _states(db_session, server, ip) == {first: "expired", second: "active"}


@pytest.mark.asyncio
async def test_a_grant_for_a_trashed_scope_ends_nothing(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    one, _two, subnet = await _pair_with_a(concurrent_client, db_session)
    scope = (
        await db_session.execute(select(DHCPScope).where(DHCPScope.subnet_id == subnet.id))
    ).scalar_one()
    scope.deleted_at = datetime.now(UTC)
    await db_session.commit()
    await _send(concurrent_client, one, _grant(_B, "host-b", _NEW_B))
    assert await _states(db_session, one) == {_A: "active"}
    assert (
        await db_session.execute(select(IPAddress.hostname).where(IPAddress.address == _IP))
    ).scalar_one() == "host-a"


@pytest.mark.asyncio
async def test_a_replayed_grant_that_had_ended_does_not_end_a_current_lease(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    """A's start reads LATER than B's (the clock was stepped back, or the other
    member's ran ahead). B holds the address now. A's old lines, replayed in a
    batch of their own, must not take it from B."""
    subnet, _block = await _ddns_subnet(db_session)
    server, _ = await _two_agents(db_session, [subnet])
    grant_a = _grant(_A, "host-a", timedelta(minutes=5))
    release_a = _release(_A, "host-a")
    await _send(concurrent_client, server, grant_a)
    await _send(concurrent_client, server, release_a)
    await _send(concurrent_client, server, _grant(_B, "host-b", timedelta(minutes=30)))
    assert await _names(db_session) == {_IP: "host-b"}

    await _send(concurrent_client, server, grant_a)
    await _send(concurrent_client, server, release_a)

    assert (await _states(db_session, server))[_B] == "active"
    assert (_B, "superseded") not in await _ends(db_session, server)
    # The row is still there. (It reads A until B renews, because B's start
    # time says it is the older one.)
    assert _IP in await _names(db_session)
    await _send(concurrent_client, server, _grant(_B, "host-b", timedelta()))
    assert await _names(db_session) == {_IP: "host-b"}
    assert ("A", "host-b", _IP) in await _records(db_session)


async def _a_superseded_then_b_gone(client: AsyncClient, db: AsyncSession) -> tuple[Any, ...]:
    """A was granted, renewed, then B's grant ended it, and B gave the address
    back. Returns the server and A's two grant lines."""
    subnet, _block = await _ddns_subnet(db)
    one, _two = await _two_agents(db, [subnet])
    grant = _grant(_A, "host-a", _OLD_A)
    await _send(client, one, grant)
    renewal = _grant(_A, "host-a", timedelta(minutes=30))
    await _send(client, one, renewal)
    await _send(client, one, _grant(_B, "host-b", _NEW_B))
    await _send(client, one, _release(_B, "host-b"))
    assert await _states(db, one) == {_A: "expired", _B: "released"}
    return one, grant, renewal


@pytest.mark.asyncio
@pytest.mark.parametrize("lines", ["grants", "one-batch-each", "with-release"])
async def test_a_replay_does_not_bring_back_a_superseded_lease(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    lines: str,
) -> None:
    """Kea wrote no end of A's lease on the member that was away, so the file it
    replays after a restart carries A's grant lines alone."""
    server, grant, renewal = await _a_superseded_then_b_gone(concurrent_client, db_session)
    ends = await _ends(db_session, server)
    assert await _names(db_session) == {}

    if lines == "grants":
        await _send(concurrent_client, server, grant, renewal)
    elif lines == "one-batch-each":
        await _send(concurrent_client, server, grant)
        await _send(concurrent_client, server, renewal)
    else:
        release = _release(_A, "host-a", starts_at=renewal["starts_at"])
        await _send(concurrent_client, server, grant, renewal, release)

    assert (await _states(db_session, server))[_A] == "expired"
    assert await _ends(db_session, server) == ends
    await _nothing_left(db_session)


@pytest.mark.asyncio
@pytest.mark.parametrize("b_start", ["before", "ahead-of-this-clock"])
async def test_a_client_that_had_been_superseded_gets_the_address_again(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    b_start: str,
) -> None:
    """A's next real grant starts after the lease that was ended, also when it
    reads older than B's (a clock stepped back)."""
    server, _grant_line, _renewal = await _a_superseded_then_b_gone(concurrent_client, db_session)
    ago = timedelta() if b_start == "before" else timedelta(minutes=20)

    await _send(concurrent_client, server, _grant(_A, "host-a", ago))

    assert (await _states(db_session, server))[_A] == "active"
    assert await _names(db_session) == {_IP: "host-a"}
    assert ("A", "host-a", _IP) in await _records(db_session)
