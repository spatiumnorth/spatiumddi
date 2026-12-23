"""#6096 — a declined lease is seen, and the address stays taken.

Kea clears the client's identity on a declined lease: the DHCPv4 memfile row
has no hardware address (the agent sends all zeros), the DHCPv6 one the DUID
``00:00:00``. The events here are the ones the agent builds from rows taken
from kea-dhcp4 / kea-dhcp6 3.2.1 with a client that found its address in use.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

import app.tasks.dhcp_lease_cleanup as cleanup
from app.api.v1.ipam.router import _pick_next_available_ip
from app.models.dhcp import DHCPLease, DHCPLeaseHistory, DHCPServer
from app.models.dns import DNSRecord
from app.models.ipam import IPAddress, Subnet
from app.tasks.ipam_dns_sync import _reapply_ddns_for_active_leases
from tests.test_lease_events_insert_order_3480 import _ddns_subnet, _two_agents

IP = "10.31.1.1"  # outside any pool, so next-free would offer it if it were free
MAC = "02:00:00:00:51:aa"
OTHER = "02:00:00:00:51:bb"
NOBODY = "00:00:00:00:00:00"


def _now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _grant(start: datetime, *, mac: str = MAC, seconds: int = 600, **extra: Any) -> dict[str, Any]:
    end = (start + timedelta(seconds=seconds)).isoformat()
    return {
        "ip_address": IP,
        "mac_address": mac,
        "hostname": "box",
        "state": "active",
        "starts_at": start.isoformat(),
        "ends_at": end,
        "expires_at": end,
        **extra,
    }


def _decline(at: datetime, *, probation: int = 86400, **extra: Any) -> dict[str, Any]:
    end = (at + timedelta(seconds=probation)).isoformat()
    return {
        "ip_address": IP,
        "mac_address": NOBODY,
        "hostname": None,
        "state": "declined",
        "starts_at": at.isoformat(),
        "ends_at": end,
        "expires_at": end,
        "deleted": False,
        **extra,
    }


def _recovered(**extra: Any) -> dict[str, Any]:
    """The lifetime-0 row Kea writes when the probation period ends."""
    return {
        "ip_address": IP,
        "mac_address": NOBODY,
        "state": "declined",
        "starts_at": None,
        "ends_at": None,
        "expires_at": None,
        "deleted": True,
        **extra,
    }


async def _post(client: AsyncClient, server: DHCPServer, *events: dict[str, Any]) -> None:
    resp = await client.post(
        "/api/v1/dhcp/agents/lease-events",
        headers={"x-test-server": str(server.id)},
        json={"leases": list(events)},
    )
    assert resp.status_code == 200, resp.text


async def _estate(db: AsyncSession) -> tuple[DHCPServer, DHCPServer, Subnet]:
    subnet, _block = await _ddns_subnet(db)
    a, b = await _two_agents(db, [subnet])
    return a, b, subnet


async def _leases(db: AsyncSession, server: DHCPServer) -> list[DHCPLease]:
    res = await db.execute(
        select(DHCPLease)
        .where(DHCPLease.server_id == server.id)
        .execution_options(populate_existing=True)
    )
    return list(res.scalars().all())


async def _history(db: AsyncSession, server: DHCPServer) -> list[tuple[str, str, datetime]]:
    res = await db.execute(
        select(DHCPLeaseHistory)
        .where(DHCPLeaseHistory.server_id == server.id)
        .order_by(DHCPLeaseHistory.expired_at)
        .execution_options(populate_existing=True)
    )
    return [(h.lease_state, str(h.mac_address), h.started_at) for h in res.scalars().all()]


async def _row(db: AsyncSession, subnet: Subnet) -> IPAddress | None:
    res = await db.execute(
        select(IPAddress)
        .where(IPAddress.subnet_id == subnet.id, IPAddress.address == IP)
        .execution_options(populate_existing=True)
    )
    return res.scalar_one_or_none()


async def _names(db: AsyncSession) -> list[str]:
    res = await db.execute(
        select(DNSRecord.record_type)
        .where(DNSRecord.auto_generated.is_(True))
        .execution_options(populate_existing=True)
    )
    return sorted(res.scalars().all())


def _assert_held(row: IPAddress | None) -> None:
    assert row is not None, "a declined address must stay taken"
    assert (row.status, row.hostname, row.mac_address) == ("dhcp", "", None)
    assert row.description.startswith("Declined by a DHCP client")


async def _next_free(db: AsyncSession, subnet: Subnet) -> str:
    return str((await _pick_next_available_ip(db, subnet)).address)


@pytest.mark.asyncio
async def test_a_declined_lease_keeps_its_client_and_holds_the_address(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, _other, subnet = await _estate(db_session)
    start = _now()
    await _post(client, server, _grant(start))
    assert await _names(db_session) == ["A", "PTR"]

    await _post(client, server, _decline(start + timedelta(seconds=2)))

    (lease,) = await _leases(db_session, server)
    assert (lease.state, str(lease.mac_address), lease.hostname) == ("declined", MAC, "box")
    assert lease.starts_at == start
    assert lease.expires_at == start + timedelta(seconds=86402)
    assert await _history(db_session, server) == [("declined", MAC, start)]
    _assert_held(await _row(db_session, subnet))
    assert await _names(db_session) == [], "a declined address keeps no name in DNS"
    assert await _next_free(db_session, subnet) != IP

    # The agent re-reads its lease file, and walks Kea's table, after a restart.
    for _ in range(2):
        await _post(client, server, _grant(start), _decline(start + timedelta(seconds=2)))
        await _post(client, server, _decline(start + timedelta(seconds=2)))
    assert len(await _leases(db_session, server)) == 1
    assert await _history(db_session, server) == [("declined", MAC, start)]
    _assert_held(await _row(db_session, subnet))
    assert await _names(db_session) == []


@pytest.mark.asyncio
async def test_the_dns_reapply_gives_a_held_address_no_name(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, _other, subnet = await _estate(db_session)
    start = _now()
    await _post(client, server, _grant(start))
    await _post(client, server, _decline(start))

    fired, errors = await _reapply_ddns_for_active_leases(db_session, subnet)
    await db_session.commit()

    assert (fired, errors) == (0, [])
    assert await _names(db_session) == []


@pytest.mark.asyncio
async def test_probation_over_frees_the_address_and_it_can_be_given_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, _other, subnet = await _estate(db_session)
    start = _now() - timedelta(seconds=120)
    await _post(client, server, _grant(start), _decline(start, probation=30))

    await _post(client, server, _recovered())

    assert await _row(db_session, subnet) is None
    assert await _next_free(db_session, subnet) == IP
    assert [x.state for x in await _leases(db_session, server)] == ["expired"]
    assert await _history(db_session, server) == [("declined", MAC, start)]

    await _post(client, server, _grant(_now(), mac=OTHER))
    row = await _row(db_session, subnet)
    assert row is not None
    assert (str(row.mac_address), row.hostname, row.description) == (OTHER, "box", "")


@pytest.mark.asyncio
async def test_the_address_given_again_while_still_held_takes_the_row(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, _other, subnet = await _estate(db_session)
    start = _now() - timedelta(seconds=120)
    await _post(client, server, _grant(start), _decline(start, probation=30))

    await _post(client, server, _grant(_now(), mac=OTHER))

    row = await _row(db_session, subnet)
    assert row is not None
    assert (str(row.mac_address), row.description) == (OTHER, "")
    assert await _names(db_session) == ["A", "PTR"]


@pytest.mark.asyncio
async def test_the_sweep_frees_the_address_when_no_report_does(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, _other, subnet = await _estate(db_session)
    start = _now() - timedelta(hours=2)
    await _post(client, server, _grant(start), _decline(start, probation=60))
    _assert_held(await _row(db_session, subnet))

    await cleanup._sweep()

    assert await _row(db_session, subnet) is None
    assert await _history(db_session, server) == [("declined", MAC, start)]


@pytest.mark.asyncio
async def test_the_sweep_leaves_a_held_address_in_probation(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, _other, subnet = await _estate(db_session)
    start = _now() - timedelta(hours=2)
    await _post(client, server, _grant(start), _decline(start))

    await cleanup._sweep()

    _assert_held(await _row(db_session, subnet))
    assert [x.state for x in await _leases(db_session, server)] == ["declined"]


@pytest.mark.asyncio
async def test_dhcpv6_decline_updates_the_lease_instead_of_adding_one(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, _other, _subnet = await _estate(db_session)
    ip = "2001:db8:6096::100"
    duid = "00:01:00:01:32:bc:fc:af:02:00:00:00:51:aa"
    start = _now()
    v6 = {"ip_address": ip, "iaid": 1}
    grant = _grant(start, **v6, duid=duid)
    decline = _decline(start, mac_address=None, duid="00:00:00", **v6)

    await _post(client, server, grant)
    await _post(client, server, decline)
    await _post(client, server, decline)

    (lease,) = await _leases(db_session, server)
    assert (lease.state, lease.duid, str(lease.mac_address)) == ("declined", duid, MAC)
    assert await _history(db_session, server) == [("declined", MAC, start)]

    await _post(client, server, _recovered(mac_address=None, duid="00:00:00", **v6))
    assert [x.state for x in await _leases(db_session, server)] == ["expired"]
    assert len(await _history(db_session, server)) == 1


@pytest.mark.asyncio
async def test_ha_peers_each_record_their_own_decline(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    a, b, subnet = await _estate(db_session)
    start = _now()
    await _post(client, a, _grant(start))
    await _post(client, b, _grant(start))

    await _post(client, a, _decline(start))
    assert await _row(db_session, subnet) is not None, "peer b still reports it active"

    await _post(client, b, _decline(start))
    _assert_held(await _row(db_session, subnet))
    assert await _names(db_session) == []
    for server in (a, b):
        assert await _history(db_session, server) == [("declined", MAC, start)]

    # A replayed end of an older lease of the address does not free it.
    old = start - timedelta(hours=1)
    await _post(client, a, _grant(old, mac=OTHER, seconds=60, state="released"))
    _assert_held(await _row(db_session, subnet))


@pytest.mark.asyncio
async def test_an_old_decline_replayed_leaves_a_newer_lease_alone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, _other, subnet = await _estate(db_session)
    start = _now()
    await _post(client, server, _grant(start, mac=OTHER))

    await _post(client, server, _decline(start - timedelta(hours=1)), _recovered())

    assert [x.state for x in await _leases(db_session, server)] == ["active"]
    assert await _history(db_session, server) == []
    row = await _row(db_session, subnet)
    assert row is not None and str(row.mac_address) == OTHER


@pytest.mark.asyncio
async def test_a_decline_of_a_lease_never_seen_stores_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, _other, subnet = await _estate(db_session)

    await _post(client, server, _decline(_now()), _recovered())

    assert await _leases(db_session, server) == []
    assert await _history(db_session, server) == []
    assert await _row(db_session, subnet) is None


@pytest.mark.asyncio
async def test_a_nameless_row_left_by_an_older_control_plane_writes_no_history(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, _other, _subnet = await _estate(db_session)
    past = _now() - timedelta(days=3)
    db_session.add(
        DHCPLease(
            server_id=server.id,
            ip_address=IP,
            mac_address=NOBODY,
            state="declined",
            starts_at=past,
            ends_at=past + timedelta(days=1),
            expires_at=past + timedelta(days=1),
        )
    )
    await db_session.commit()

    await cleanup._sweep()

    assert await _leases(db_session, server) == []
    assert await _history(db_session, server) == []
