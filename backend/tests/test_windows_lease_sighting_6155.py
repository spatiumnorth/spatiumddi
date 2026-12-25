"""#6155 — a Windows DHCP lease a poll lists again is not a new sighting.

The lease pull stamped every lease, its address and its MAC history as seen now
on every poll, so a device that had left read as present until its lease
expired. Windows gives no start time, only the expiry, which stays the same
until the client renews. The stub answers in the shapes a Windows Server 2025
returned, parsed by the driver's own parser.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.drivers.dhcp.windows import _parse_leases
from app.models.auth import User
from app.models.dhcp import DHCPLease, DHCPServer, DHCPServerGroup
from app.models.ipam import IPAddress, IPBlock, IpMacHistory, IPSpace, Subnet
from app.services.dhcp import pull_leases as pl

pytestmark = pytest.mark.asyncio

IP = "10.61.55.20"
CLIENT = "aa-bb-cc-61-55-20"
OTHER = "aa-bb-cc-61-55-21"
UNLIMITED = "9999-12-31T23:59:59.9999999"


class _Windows:
    def __init__(self) -> None:
        self.raw = ""

    async def get_leases(self, _server: DHCPServer) -> list[dict[str, Any]]:
        return _parse_leases(self.raw)

    def answer(self, expiry: str | None, *, client: str = CLIENT, state: str = "Active") -> None:
        self.raw = json.dumps(
            {
                "ScopeId": "10.61.55.0",
                "IPAddress": IP,
                "ClientId": client,
                "HostName": "laptop",
                "AddressState": state,
                "LeaseExpiryTime": expiry,
            }
        )


@pytest.fixture
def windows(monkeypatch: pytest.MonkeyPatch) -> _Windows:
    stub = _Windows()
    monkeypatch.setattr(pl, "get_driver", lambda _name: stub)
    return stub


def _expiry(hours: float) -> str:
    """``.ToString('o')`` of a local time: 7-digit fraction and an offset."""
    zone = timezone(timedelta(hours=-5))
    at = datetime.now(zone) + timedelta(hours=hours)
    return f"{at:%Y-%m-%dT%H:%M:%S}.5790000-05:00"


async def _server(db: AsyncSession) -> DHCPServer:
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add(group)
    space = (await db.execute(select(IPSpace).where(IPSpace.name == "s6155"))).scalar_one_or_none()
    if space is None:
        space = IPSpace(name="s6155", description="")
        db.add(space)
        await db.flush()
        block = IPBlock(space_id=space.id, network="10.61.0.0/16", name="b")
        db.add(block)
        await db.flush()
        db.add(Subnet(space_id=space.id, block_id=block.id, network="10.61.55.0/24", name="n"))
    await db.flush()
    server = DHCPServer(
        name=f"w-{uuid.uuid4().hex[:6]}",
        driver="windows_dhcp",
        host="127.0.0.1",
        port=67,
        server_group_id=group.id,
    )
    db.add(server)
    await db.commit()
    return server


async def _poll(db: AsyncSession, server: DHCPServer) -> None:
    result = await pl.pull_leases_from_server(db, server)
    assert result.errors == []
    await db.commit()


async def _age(db: AsyncSession, seconds: int = 3600) -> datetime:
    """Put every sighting ``seconds`` back, as if that time had since passed."""
    then = datetime.now(UTC) - timedelta(seconds=seconds)
    await db.execute(update(DHCPLease).values(last_seen_at=then))
    await db.execute(update(IPAddress).values(last_seen_at=then))
    await db.execute(update(IpMacHistory).values(last_seen=then, first_seen=then))
    await db.commit()
    return then


async def _stamps(db: AsyncSession, server: DHCPServer) -> tuple[datetime, datetime, datetime]:
    """``(lease, address, MAC history)`` of the client the address has now."""
    lease = (
        await db.execute(
            select(DHCPLease.last_seen_at, DHCPLease.mac_address)
            .where(DHCPLease.server_id == server.id)
            .execution_options(populate_existing=True)
        )
    ).one()
    row = (
        await db.execute(
            select(IPAddress.last_seen_at, IPAddress.id)
            .where(IPAddress.address == IP)
            .execution_options(populate_existing=True)
        )
    ).one()
    history = (
        await db.execute(
            select(IpMacHistory.last_seen).where(
                IpMacHistory.ip_address_id == row.id,
                IpMacHistory.mac_address == lease.mac_address,
            )
        )
    ).scalar_one()
    return lease.last_seen_at, row.last_seen_at, history


def _is_now(stamp: datetime) -> bool:
    return abs(datetime.now(UTC) - stamp) < timedelta(seconds=60)


async def _present(client: AsyncClient, db: AsyncSession) -> bool:
    user = User(
        username=f"u{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="p",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    resp = await client.post(
        "/api/v1/presence",
        headers={"Authorization": f"Bearer {create_access_token(str(user.id))}"},
        json={"macs": [CLIENT], "window_seconds": 600},
    )
    assert resp.status_code == 200, resp.text
    return bool(resp.json()["items"][0]["present"])


async def test_the_same_lease_polled_again_is_not_a_sighting(
    client: AsyncClient, db_session: AsyncSession, windows: _Windows
) -> None:
    server = await _server(db_session)
    windows.answer(_expiry(192))
    await _poll(db_session, server)
    assert all(_is_now(s) for s in await _stamps(db_session, server))
    assert await _present(client, db_session) is True
    then = await _age(db_session)

    await _poll(db_session, server)

    assert await _stamps(db_session, server) == (then, then, then)
    assert await _present(client, db_session) is False


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (100, 192),  # renewed
        (192, 24),  # renewed after the scope's lease time was shortened
    ],
)
async def test_a_rewritten_expiry_is_a_renewal(
    db_session: AsyncSession, windows: _Windows, before: int, after: int
) -> None:
    server = await _server(db_session)
    windows.answer(_expiry(before))
    await _poll(db_session, server)
    then = await _age(db_session)

    windows.answer(_expiry(after))
    await _poll(db_session, server)

    stamps = await _stamps(db_session, server)
    assert all(_is_now(s) and s > then for s in stamps), stamps


async def test_an_expiry_moved_into_the_past_is_not(
    db_session: AsyncSession, windows: _Windows
) -> None:
    server = await _server(db_session)
    windows.answer(_expiry(8))
    await _poll(db_session, server)
    then = await _age(db_session)

    windows.answer(_expiry(-0.5))
    await _poll(db_session, server)

    assert await _stamps(db_session, server) == (then, then, then)


async def test_a_fraction_of_a_second_is_the_same_expiry(
    db_session: AsyncSession, windows: _Windows
) -> None:
    server = await _server(db_session)
    at = datetime.now(UTC).replace(microsecond=100000) + timedelta(hours=8)
    windows.answer(at.isoformat())
    await _poll(db_session, server)
    then = await _age(db_session)

    windows.answer((at + timedelta(milliseconds=230)).isoformat())
    await _poll(db_session, server)

    assert await _stamps(db_session, server) == (then, then, then)


async def test_a_reservation_has_no_expiry_and_is_seen_once(
    db_session: AsyncSession, windows: _Windows
) -> None:
    server = await _server(db_session)
    windows.answer(None, state="ActiveReservation")
    await _poll(db_session, server)
    assert all(_is_now(s) for s in await _stamps(db_session, server))
    then = await _age(db_session)

    await _poll(db_session, server)

    assert await _stamps(db_session, server) == (then, then, then)


async def test_an_unlimited_lease_is_seen_once_until_it_is_limited_again(
    db_session: AsyncSession, windows: _Windows
) -> None:
    server = await _server(db_session)
    windows.answer(UNLIMITED)
    await _poll(db_session, server)
    then = await _age(db_session)

    await _poll(db_session, server)
    assert await _stamps(db_session, server) == (then, then, then)

    windows.answer(_expiry(8))  # the scope got a lease time again; renewed
    await _poll(db_session, server)
    assert all(_is_now(s) for s in await _stamps(db_session, server))


async def test_another_client_on_the_address_is_a_sighting(
    db_session: AsyncSession, windows: _Windows
) -> None:
    server = await _server(db_session)
    windows.answer(_expiry(192))
    await _poll(db_session, server)
    await _age(db_session)

    windows.answer(_expiry(24), client=OTHER)
    await _poll(db_session, server)

    assert all(_is_now(s) for s in await _stamps(db_session, server))


async def test_an_expired_lease_windows_still_lists_is_dated_at_its_expiry(
    db_session: AsyncSession, windows: _Windows
) -> None:
    """Windows lists an expired lease as Active until its cleanup runs; meeting
    one for the first time does not make its client present."""
    server = await _server(db_session)
    windows.answer(_expiry(-2))
    await _poll(db_session, server)

    for stamp in await _stamps(db_session, server):
        assert timedelta(minutes=119) < datetime.now(UTC) - stamp < timedelta(minutes=121)


async def test_a_swept_lease_comes_back_only_when_it_is_renewed(
    db_session: AsyncSession, windows: _Windows
) -> None:
    server = await _server(db_session)
    expiry = _expiry(-0.5)
    windows.answer(expiry)
    await _poll(db_session, server)
    then = await _age(db_session)
    await db_session.execute(update(DHCPLease).values(state="expired"))
    await db_session.commit()

    await _poll(db_session, server)  # still not cleaned up on the server
    assert (await _stamps(db_session, server))[0] == then

    windows.answer(_expiry(8))
    await _poll(db_session, server)
    assert all(_is_now(s) for s in await _stamps(db_session, server))


async def test_a_later_ping_on_the_address_stays(
    db_session: AsyncSession, windows: _Windows
) -> None:
    server = await _server(db_session)
    windows.answer(_expiry(192))
    await _poll(db_session, server)
    then = await _age(db_session)
    pinged = then + timedelta(minutes=30)
    await db_session.execute(update(IPAddress).values(last_seen_at=pinged, last_seen_method="ping"))
    await db_session.commit()

    await _poll(db_session, server)

    assert (await _stamps(db_session, server))[:2] == (then, pinged)


async def test_both_partners_of_a_failover_pair(
    db_session: AsyncSession, windows: _Windows
) -> None:
    """Each server has its own lease row; their expiries differ by ms and the
    shared address only moves forward."""
    one, two = await _server(db_session), await _server(db_session)
    at = datetime.now(UTC).replace(microsecond=100000) + timedelta(hours=8)
    for server, ms in ((one, 0), (two, 30)):
        windows.answer((at + timedelta(milliseconds=ms)).isoformat())
        await _poll(db_session, server)
    then = await _age(db_session)

    for server, ms in ((one, 0), (two, 30)):
        windows.answer((at + timedelta(milliseconds=ms)).isoformat())
        await _poll(db_session, server)
    assert (await _stamps(db_session, two))[1] == then

    windows.answer((at + timedelta(hours=1)).isoformat())  # renewed via one
    await _poll(db_session, one)
    windows.answer((at + timedelta(milliseconds=30)).isoformat())  # not yet on two
    await _poll(db_session, two)

    assert _is_now((await _stamps(db_session, one))[1])
    assert (await _stamps(db_session, two))[0] == then
