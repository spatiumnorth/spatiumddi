"""The known leases of a DHCP server waiting for approval stay as they are.

Such a server cannot report, so nothing may conclude from its silence that a
lease ended: the expiry sweep leaves its leases, their IPAM rows and their DNS
records alone, and goes on leaving them for ``CATCH_UP_GRACE`` after the
approval so the agent can send what it kept. A partner of the group that has
seen the address since decides for it as usual.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPLease, DHCPServer
from app.models.dns import DNSRecord
from app.models.ipam import IPAddress, Subnet
from app.services.dhcp import lease_cleanup
from app.tasks.dhcp_lease_cleanup import _sweep
from tests import test_lease_events_insert_order_3480 as two_agents
from tests.test_agent_server_held_for_approval import _admin
from tests.test_appliance_delete_dependents import finish_removals
from tests.test_lease_events_insert_order_3480 import _ddns_subnet, _two_agents

pytestmark = pytest.mark.asyncio

# The fixture of that module, under this one's name for it.
agent_client = two_agents.concurrent_client

_IP = "10.31.1.10"


def _event(
    n: int = 1, *, ip: str = _IP, ago: timedelta = timedelta(), state: str = "active"
) -> dict[str, Any]:
    """A lease of client ``n``, granted ``ago`` for one hour."""
    start = datetime.now(UTC) - ago
    end = (start + timedelta(hours=1)).isoformat()
    return {
        "ip_address": ip,
        "mac_address": f"aa:bb:cc:00:00:{n:02x}",
        "hostname": f"host-{n}",
        "state": state,
        "starts_at": start.isoformat(),
        "ends_at": end,
        "expires_at": end,
    }


async def _report(client: AsyncClient, server: DHCPServer, *events: dict[str, Any]) -> None:
    answer = await client.post(
        "/api/v1/dhcp/agents/lease-events",
        headers={"x-test-server": str(server.id)},
        json={"leases": list(events)},
    )
    assert answer.status_code == 200, answer.text


async def _setup(db: AsyncSession) -> tuple[Subnet, DHCPServer, DHCPServer]:
    """Two servers of one group; a test that wants one server ignores ``p``."""
    subnet, _block = await _ddns_subnet(db)
    h, p = await _two_agents(db, [subnet])
    for server in (h, p):
        server.agent_registered = True
        server.agent_approved = True
    await db.commit()
    return subnet, h, p


async def _set_approved(db: AsyncSession, server: DHCPServer, value: bool) -> None:
    await db.execute(
        update(DHCPServer).where(DHCPServer.id == server.id).values(agent_approved=value)
    )
    await db.commit()


async def _lapse(db: AsyncSession, server: DHCPServer, by: timedelta) -> None:
    """Move a server's leases ``by`` into the past, past their expiry."""
    await db.execute(
        update(DHCPLease)
        .where(DHCPLease.server_id == server.id)
        .values(
            starts_at=DHCPLease.starts_at - by,
            ends_at=DHCPLease.ends_at - by,
            expires_at=DHCPLease.expires_at - by,
            last_seen_at=DHCPLease.last_seen_at - by,
        )
    )
    await db.commit()


async def _approve(client: AsyncClient, db: AsyncSession, server: DHCPServer) -> None:
    admin = await _admin(db)
    await db.commit()
    answer = await client.post(f"/api/v1/dhcp/servers/{server.id}/approve", headers=admin)
    assert answer.status_code == 200, answer.text


async def _state(db: AsyncSession, subnet: Subnet) -> dict[str, tuple[str | None, int]]:
    """address -> (MAC of its lease mirror, A records naming it)."""
    rows = (
        await db.execute(
            select(IPAddress)
            .where(IPAddress.subnet_id == subnet.id, IPAddress.auto_from_lease.is_(True))
            .execution_options(populate_existing=True)
        )
    ).scalars()
    out: dict[str, tuple[str | None, int]] = {}
    for row in rows:
        values = (
            await db.execute(
                select(DNSRecord.name).where(
                    DNSRecord.record_type == "A", DNSRecord.value == str(row.address)
                )
            )
        ).scalars()
        out[str(row.address)] = (str(row.mac_address), len(list(values)))
    return out


_MAC1, _MAC2 = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
_TWO_HOURS = timedelta(hours=2)


async def test_a_lapsed_lease_of_a_server_that_was_never_held_is_swept(
    agent_client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet, h, _p = await _setup(db_session)
    await _report(agent_client, h, _event())
    assert await _state(db_session, subnet) == {_IP: (_MAC1, 1)}
    await _lapse(db_session, h, _TWO_HOURS)

    assert await _sweep() == (1, 0)
    assert await _state(db_session, subnet) == {}


@pytest.mark.parametrize("age", [timedelta(hours=2), timedelta(days=3)], ids=["lapsed", "old"])
async def test_the_sweep_keeps_what_a_waiting_server_reported(
    agent_client: AsyncClient, db_session: AsyncSession, age: timedelta
) -> None:
    subnet, h, _p = await _setup(db_session)
    gone = _event(2, ip="10.31.1.11", state="released")
    await _report(agent_client, h, _event(), _event(2, ip="10.31.1.11"))
    await _report(agent_client, h, gone)
    await _set_approved(db_session, h, False)
    await _lapse(db_session, h, age)

    assert await _sweep() == (0, 0)
    assert await _state(db_session, subnet) == {_IP: (_MAC1, 1)}


async def test_right_after_approval_the_sweep_waits_for_the_agent(
    agent_client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet, h, _p = await _setup(db_session)
    await _report(agent_client, h, _event())
    await _set_approved(db_session, h, False)
    await _lapse(db_session, h, _TWO_HOURS)

    await _approve(agent_client, db_session, h)

    assert await _sweep() == (0, 0)
    assert await _state(db_session, subnet) == {_IP: (_MAC1, 1)}


async def test_an_agent_that_never_comes_back_keeps_nothing_past_the_grace(
    agent_client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    subnet, h, _p = await _setup(db_session)
    await _report(agent_client, h, _event())
    await _set_approved(db_session, h, False)
    await _lapse(db_session, h, _TWO_HOURS)
    await _approve(agent_client, db_session, h)

    monkeypatch.setattr(lease_cleanup, "CATCH_UP_GRACE", timedelta())

    assert await _sweep() == (1, 0)
    assert await _state(db_session, subnet) == {}


async def test_catch_up_renews_releases_and_reassigns(
    agent_client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    subnet, h, _p = await _setup(db_session)
    renewed, released, reassigned = "10.31.1.20", "10.31.1.21", "10.31.1.22"
    await _report(
        agent_client,
        h,
        _event(1, ip=renewed),
        _event(2, ip=released),
        _event(3, ip=reassigned),
    )
    await _set_approved(db_session, h, False)
    await _lapse(db_session, h, _TWO_HOURS)
    assert await _sweep() == (0, 0)
    await _approve(agent_client, db_session, h)

    # What the agent kept, then the sweep, then the end of the grace.
    await _report(
        agent_client,
        h,
        _event(1, ip=renewed),
        _event(2, ip=released, ago=_TWO_HOURS, state="released"),
        _event(4, ip=reassigned),
    )
    await _sweep()
    monkeypatch.setattr(lease_cleanup, "CATCH_UP_GRACE", timedelta())
    await _sweep()

    assert await _state(db_session, subnet) == {
        renewed: (_MAC1, 1),
        reassigned: ("aa:bb:cc:00:00:04", 1),
    }


async def test_a_partner_that_saw_the_lease_since_decides(
    agent_client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet, h, p = await _setup(db_session)
    first = _event(ago=timedelta(minutes=30))
    await _report(agent_client, h, first)
    await _report(agent_client, p, first)
    await _set_approved(db_session, h, False)

    # The partner reports the release: the waiting server's unexpired copy
    # does not hold the address against it.
    await _report(agent_client, p, {**first, "state": "released"})

    assert await _state(db_session, subnet) == {}


async def test_a_partner_copy_that_lapses_takes_the_lease_with_it(
    agent_client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet, h, p = await _setup(db_session)
    first = _event()
    await _report(agent_client, h, first)
    await _report(agent_client, p, first)
    await _set_approved(db_session, h, False)
    await _lapse(db_session, h, _TWO_HOURS)
    await _lapse(db_session, p, _TWO_HOURS)

    assert (await _sweep())[0] == 1
    assert await _state(db_session, subnet) == {}


@pytest.mark.parametrize("partner_has", ["nothing", "an older sighting"])
async def test_what_only_the_waiting_server_knows_is_kept(
    agent_client: AsyncClient, db_session: AsyncSession, partner_has: str
) -> None:
    subnet, h, p = await _setup(db_session)
    if partner_has != "nothing":
        # A partner that stopped reporting long before the other was held.
        await _report(agent_client, p, _event(ago=timedelta(minutes=40)))
    await _report(agent_client, h, _event())
    await _set_approved(db_session, h, False)
    await _lapse(db_session, h, _TWO_HOURS)
    await _lapse(db_session, p, _TWO_HOURS)

    await _sweep()

    assert await _state(db_session, subnet) == {_IP: (_MAC1, 1)}


async def test_deleting_the_waiting_server_cleans_up(
    agent_client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet, h, _p = await _setup(db_session)
    await _report(agent_client, h, _event())
    await _set_approved(db_session, h, False)
    await _lapse(db_session, h, _TWO_HOURS)
    admin = await _admin(db_session)
    await db_session.commit()

    answer = await agent_client.delete(f"/api/v1/dhcp/servers/{h.id}", headers=admin)

    assert answer.status_code == 202, answer.text
    await finish_removals(db_session)
    assert await _state(db_session, subnet) == {}


async def test_an_agentless_server_is_never_waiting(
    agent_client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet, h, _p = await _setup(db_session)
    await _report(agent_client, h, _event())
    await db_session.execute(
        update(DHCPServer)
        .where(DHCPServer.id == h.id)
        .values(driver="windows_dhcp", agent_approved=False)
    )
    await db_session.commit()
    await _lapse(db_session, h, _TWO_HOURS)

    assert await _sweep() == (1, 0)


async def test_a_partner_renewal_keeps_the_lease_when_the_waiting_copy_lapses(
    agent_client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet, h, p = await _setup(db_session)
    first = _event(ago=timedelta(minutes=50))
    await _report(agent_client, h, first)
    await _report(agent_client, p, first)
    await _set_approved(db_session, h, False)
    await _report(agent_client, p, _event())
    await _lapse(db_session, h, _TWO_HOURS)

    await _sweep()

    assert await _state(db_session, subnet) == {_IP: (_MAC1, 1)}


async def test_deleting_the_partner_keeps_what_the_waiting_server_has(
    agent_client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet, h, p = await _setup(db_session)
    first = _event()
    await _report(agent_client, h, first)
    await _report(agent_client, p, first)
    await _set_approved(db_session, h, False)
    await _lapse(db_session, h, _TWO_HOURS)
    admin = await _admin(db_session)
    await db_session.commit()

    answer = await agent_client.delete(f"/api/v1/dhcp/servers/{p.id}", headers=admin)

    assert answer.status_code == 202, answer.text
    await finish_removals(db_session)
    assert await _state(db_session, subnet) == {_IP: (_MAC1, 1)}
