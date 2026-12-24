"""#6251 — a release a DHCP agent sends again is not applied again.

A Kea agent sends its lease file from the first row after a start, so the
release a device sent earlier arrives again, between the grant it ended and the
grant that followed it. The control plane took the address row and its DNS
record away and made them again, forgot the device's MAC history, and read a
device that was switched off as seen now.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dhcp import DHCPLease, DHCPLeaseHistory, DHCPServer
from app.models.dns import DNSRecord
from app.models.ipam import IPAddress, IpMacHistory, Subnet
from tests.test_lease_events_insert_order_3480 import _ddns_subnet, _two_agents
from tests.test_lease_events_trashed_scope_3733 import (
    concurrent_client,  # noqa: F401 — the fixture, shared
)

pytestmark = pytest.mark.asyncio

IP = "10.31.1.50"
MAC = "aa:bb:cc:62:51:01"
OTHER_MAC = "aa:bb:cc:62:51:02"
NAME = "dev-u"


def _at(seconds_ago: float) -> str:
    moment = datetime.now(UTC).replace(microsecond=0) - timedelta(seconds=seconds_ago)
    return moment.isoformat()


def _grant(start: str, *, mac: str = MAC, name: str = NAME, **extra: Any) -> dict[str, Any]:
    end = (datetime.fromisoformat(start) + timedelta(hours=2)).isoformat()
    return {
        "ip_address": IP,
        "mac_address": mac,
        "hostname": name,
        "state": "active",
        "starts_at": start,
        "ends_at": end,
        "expires_at": end,
        "deleted": False,
        **extra,
    }


def _release(start: str | None, *, mac: str = MAC, **extra: Any) -> dict[str, Any]:
    """Kea's deletion row as the agent sends it: the start of the lease it
    ended, or, from an agent without #6251, no time at all."""
    return {
        "ip_address": IP,
        "mac_address": mac,
        "hostname": NAME,
        "state": "released",
        "starts_at": start,
        "ends_at": None,
        "expires_at": None,
        "deleted": True,
        **extra,
    }


async def _send(client: AsyncClient, server: DHCPServer, *events: dict[str, Any]) -> None:
    r = await client.post(
        "/api/v1/dhcp/agents/lease-events",
        # The agent's clock, as it sends it (#6144).
        headers={"x-test-server": str(server.id), "x-agent-time": _at(0)},
        json={"leases": list(events)},
    )
    assert r.status_code == 200, r.text


async def _setup(db: AsyncSession) -> tuple[DHCPServer, DHCPServer, Subnet]:
    subnet, _block = await _ddns_subnet(db)
    server, peer = await _two_agents(db, [subnet])
    return server, peer, subnet


async def _state(db: AsyncSession) -> dict[str, Any]:
    """Everything a restart must leave as it was."""

    async def rows(*columns: Any) -> list[tuple[Any, ...]]:
        res = await db.execute(select(*columns).execution_options(populate_existing=True))
        return sorted((tuple(r) for r in res.all()), key=repr)

    return {
        "address": await rows(IPAddress.id, IPAddress.hostname, IPAddress.last_seen_at),
        "records": await rows(DNSRecord.id, DNSRecord.record_type, DNSRecord.value),
        "history": await rows(IpMacHistory.id, IpMacHistory.first_seen, IpMacHistory.last_seen),
        "lease": await rows(
            DHCPLease.id, DHCPLease.state, DHCPLease.starts_at, DHCPLease.last_seen_at
        ),
        "ended": await rows(DHCPLeaseHistory.started_at, DHCPLeaseHistory.lease_state),
        "first_seen": (
            await db.execute(
                select(func.count())
                .select_from(AuditLog)
                .where(AuditLog.resource_type == "ip_mac_observation")
            )
        ).scalar_one(),
    }


async def _took_again(
    client: AsyncClient, server: DHCPServer
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """A device that was granted, released and was granted again, as reported
    while it happened."""
    first, last = _at(120), _at(100)
    rows = (_grant(first), _release(first), _grant(last))
    for row in rows:
        await _send(client, server, row)
    return rows


@pytest.mark.parametrize("agent", ["current", "old"])
async def test_the_lease_file_sent_again_changes_nothing(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    agent: str,
) -> None:
    server, _peer, _subnet = await _setup(db_session)
    first, release, last = await _took_again(concurrent_client, server)
    before = await _state(db_session)
    assert len(before["records"]) == 2

    if agent == "old":
        release = _release(None)
    await _send(concurrent_client, server, first, release, last)

    assert await _state(db_session) == before


@pytest.mark.parametrize(
    ("agent", "cuts"),
    [
        ("current", [("first",), ("release",), ("last",)]),
        ("current", [("first",), ("release", "last")]),
        ("old", [("first", "release"), ("last",)]),
    ],
    ids=["current-row-by-row", "current-cut-before-release", "old-cut-after-release"],
)
async def test_a_batch_cut_between_the_rows_takes_nothing_away(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    agent: str,
    cuts: list[tuple[str, ...]],
) -> None:
    server, _peer, _subnet = await _setup(db_session)
    first, release, last = await _took_again(concurrent_client, server)
    before = await _state(db_session)
    rows = {
        "first": first,
        "release": release if agent == "current" else _release(None),
        "last": last,
    }
    for batch in cuts:
        await _send(concurrent_client, server, *(rows[word] for word in batch))

    assert await _state(db_session) == before


async def test_a_device_that_released_and_left_stays_gone(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    server, _peer, _subnet = await _setup(db_session)
    start = _at(120)
    renewal = _at(110)
    for row in (_grant(start), _grant(renewal), _release(renewal)):
        await _send(concurrent_client, server, row)
    before = await _state(db_session)
    assert before["address"] == [] and before["records"] == []

    # With the renewal the current agent leaves out, and with it.
    await _send(concurrent_client, server, _grant(renewal), _release(renewal))
    await _send(concurrent_client, server, _grant(start), _grant(renewal), _release(None))

    assert await _state(db_session) == before


async def test_a_release_is_not_a_sighting(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    """An outage: the release and the next grant are both first heard late."""
    server, _peer, _subnet = await _setup(db_session)
    first, last = _at(3600), _at(3500)
    await _send(concurrent_client, server, _grant(first))
    await _send(concurrent_client, server, _release(first), _grant(last))

    seen = (await db_session.execute(select(DHCPLease.last_seen_at))).scalar_one()
    assert datetime.now(UTC) - seen > timedelta(seconds=3400)


async def test_a_release_not_seen_before_is_recorded_and_the_name_stays(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    """Released and granted again while the agent was down."""
    server, _peer, _subnet = await _setup(db_session)
    first, last = _at(300), _at(200)
    await _send(concurrent_client, server, _grant(first))
    before = await _state(db_session)

    await _send(concurrent_client, server, _grant(first), _release(first), _grant(last))

    after = await _state(db_session)
    assert after["ended"] == [(datetime.fromisoformat(first), "released")]
    assert after["address"][0][0] == before["address"][0][0]
    assert after["records"] == before["records"]
    assert after["first_seen"] == before["first_seen"]
    assert after["history"][0][0] == before["history"][0][0]


@pytest.mark.parametrize("start_sent", [True, False], ids=["current", "old"])
async def test_a_release_not_seen_before_is_applied(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    start_sent: bool,
) -> None:
    server, _peer, _subnet = await _setup(db_session)
    start = _at(300)
    await _send(concurrent_client, server, _grant(start))

    await _send(concurrent_client, server, _release(start if start_sent else None))

    state = await _state(db_session)
    assert state["address"] == [] and state["records"] == []
    assert state["ended"] == [(datetime.fromisoformat(start), "released")]


async def test_a_grant_and_release_in_the_second_of_the_last_release(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    """Kea's times are whole seconds: a lease taken again in the second it was
    released has the released lease's start."""
    server, _peer, _subnet = await _setup(db_session)
    start = _at(60)
    await _send(concurrent_client, server, _grant(start), _release(start))

    await _send(concurrent_client, server, _grant(start))
    assert len((await _state(db_session))["records"]) == 2

    await _send(concurrent_client, server, _release(start))
    state = await _state(db_session)
    assert state["address"] == [] and state["records"] == []


async def test_a_release_from_a_kea_clock_that_was_set_back_is_applied(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    """A renewal after the clock stepped back starts before the grant held."""
    server, _peer, _subnet = await _setup(db_session)
    await _send(concurrent_client, server, _grant(_at(60)))
    renewal = _at(90)
    await _send(concurrent_client, server, _grant(renewal))

    await _send(concurrent_client, server, _release(renewal))

    assert (await _state(db_session))["records"] == []


async def test_an_address_that_went_to_another_client(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    server, _peer, _subnet = await _setup(db_session)
    first, second = _at(120), _at(60)
    rows = (_grant(first), _release(first), _grant(second, mac=OTHER_MAC, name="dev-v"))
    for row in rows:
        await _send(concurrent_client, server, row)
    before = await _state(db_session)

    await _send(concurrent_client, server, *rows)
    await _send(concurrent_client, server, rows[0])
    await _send(concurrent_client, server, rows[1], rows[2])

    after = await _state(db_session)
    for key in ("address", "records", "ended", "first_seen"):
        assert after[key] == before[key], key


async def test_both_members_of_a_pair_send_the_file_again(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    server, peer, _subnet = await _setup(db_session)
    first, last = _at(120), _at(100)
    for row in (_grant(first), _release(first), _grant(last)):
        await _send(concurrent_client, server, row)
        await _send(concurrent_client, peer, row)
    before = await _state(db_session)

    for member in (server, peer):
        await _send(concurrent_client, member, _grant(first), _release(first), _grant(last))

    assert await _state(db_session) == before


async def test_a_released_lease_from_keas_table_is_not_a_sighting(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    """``lease4-get-page`` gives a released lease a lifetime of 0: no start."""
    server, _peer, _subnet = await _setup(db_session)
    start = _at(3600)
    await _send(concurrent_client, server, _grant(start))
    held = (await _state(db_session))["lease"][0][3]
    released = _grant(start, state="released", starts_at=None, ends_at=start, expires_at=start)

    await _send(concurrent_client, server, released)

    lease = (await _state(db_session))["lease"][0]
    assert (lease[1], lease[3]) == ("released", held)


async def test_a_dhcpv6_lease_file_sent_again_changes_nothing(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    subnet, _block = await _ddns_subnet(db_session)
    subnet.network = "fd00:6251::/64"
    server, _peer = await _two_agents(db_session, [subnet])
    identity = {"ip_address": "fd00:6251::100", "mac_address": None, "iaid": 7}
    identity["duid"] = "00:03:00:01:aa:bb:cc:62:51:03"
    first, last = _at(120), _at(100)
    rows = (_grant(first, **identity), _release(first, **identity), _grant(last, **identity))
    for row in rows:
        await _send(concurrent_client, server, row)
    before = await _state(db_session)

    await _send(concurrent_client, server, *rows)
    await _send(concurrent_client, server, rows[0])
    await _send(concurrent_client, server, rows[1])
    await _send(concurrent_client, server, rows[2])

    assert await _state(db_session) == before


@pytest.mark.parametrize("start_sent", [True, False], ids=["current", "old"])
async def test_a_declined_lease_taken_in_the_same_second_is_still_removed(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    start_sent: bool,
) -> None:
    """A client can decline within the second it was granted. The history of
    that decline then carries the start the removal of the declined lease
    carries (probation over, or ``lease4-del``), which is not a replay."""
    server, _peer, _subnet = await _setup(db_session)
    start = _at(60)
    nobody = "00:00:00:00:00:00"
    end = (datetime.fromisoformat(start) + timedelta(days=1)).isoformat()
    declined = _grant(start, mac=nobody, name="", state="declined", ends_at=end, expires_at=end)
    await _send(concurrent_client, server, _grant(start))
    await _send(concurrent_client, server, declined)
    assert (await _state(db_session))["address"] != []

    removal = _release(start if start_sent else None, mac=nobody, state="declined", hostname=None)
    await _send(concurrent_client, server, removal)

    state = await _state(db_session)
    assert state["address"] == []
    assert [row[1] for row in state["lease"]] == ["expired"]
