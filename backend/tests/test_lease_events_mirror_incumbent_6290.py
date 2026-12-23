"""A mirror row committed under a batch's feet is not waited for (#6290).

A lease-events batch locks the mirror rows it finds, ascending id, and then
inserts the ones it did not find. An insert that met a row another
transaction had committed in between locked it ``FOR UPDATE`` on the spot,
outside that order. The other member's DDNS publish takes the same rows in
one ``lock_mirror_rows`` pass: holding the new row, waiting for one the batch
held, while the batch waited for the new one. Postgres broke the cycle with
40P01: the batch answered 500, or the publish was dropped and its names
waited for the next renewal.

Each test makes that interleaving happen: just before the insert, a second
session commits the row and then takes it and the batch's own row in id
order. The last tests are the neighbouring writers of the same rows, which
stamped them one at a time in the order they arrived: the L2 sniffer's
sightings and the discovery sweep.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from contextlib import suppress
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.v1.dhcp import agents
from app.models.dhcp import DHCPLease, DHCPServer
from app.models.ipam import IPAddress, Subnet
from app.services.dhcp import pull_leases
from app.services.dhcp.ipam_mirror import insert_ipam_mirror_row
from app.services.ipam import discovery
from app.services.lock_order import lock_address_rows, lock_mirror_rows
from tests.test_lease_events_ha_renewal_3773 import _ev, _post
from tests.test_lease_events_insert_order_3480 import _ddns_subnet, _two_agents
from tests.test_lease_events_trashed_scope_3733 import (
    concurrent_client,  # noqa: F401 — the fixture, shared
)

_OLD_IP = "10.31.1.40"
_NEW_IP = "10.31.1.41"
# Lower than any uuid4, so an id-ordered pass takes the new row first.
_NEW_ID = uuid.UUID(int=1)


async def _blocked_on_a_lock(db: AsyncSession) -> bool:
    return bool(
        (
            await db.execute(
                text(
                    "SELECT count(*) FROM pg_stat_activity "
                    "WHERE datname = current_database() AND wait_event_type = 'Lock'"
                )
            )
        ).scalar_one()
    )


def _publisher_before_insert(
    monkeypatch: pytest.MonkeyPatch,
    owner: Any,
    factory: async_sessionmaker[AsyncSession],
    subnet_id: uuid.UUID,
) -> list[asyncio.Task[int]]:
    """Just before ``owner`` inserts ``_NEW_IP``'s mirror, commit that row from
    another session and take it and ``_OLD_IP``'s in one ordered pass, as a
    DDNS publish chunk does. Returns the task doing so."""
    real: Callable[..., Awaitable[Any]] = owner.insert_ipam_mirror_row
    tasks: list[asyncio.Task[int]] = []

    async def _publish() -> int:
        async with factory() as other:
            rows = await lock_mirror_rows(other, {(subnet_id, _OLD_IP), (subnet_id, _NEW_IP)})
            await other.commit()
            return len(rows)

    async def _insert(db: AsyncSession, row: IPAddress, **kwargs: Any) -> Any:
        if str(row.address) == _NEW_IP and not tasks:
            async with factory() as other:
                other.add(
                    IPAddress(
                        id=_NEW_ID,
                        subnet_id=subnet_id,
                        address=_NEW_IP,
                        status="dhcp",
                        auto_from_lease=True,
                    )
                )
                await other.commit()
            tasks.append(asyncio.create_task(_publish()))
            async with factory() as watch:
                for _ in range(100):
                    if tasks[0].done() or await _blocked_on_a_lock(watch):
                        break
                    await asyncio.sleep(0.05)
        return await real(db, row, **kwargs)

    monkeypatch.setattr(owner, "insert_ipam_mirror_row", _insert)
    return tasks


@pytest.mark.asyncio
async def test_a_batch_leaves_a_row_committed_and_held_under_it(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    subnet, _block = await _ddns_subnet(db_session)
    _peer_a, peer_b = await _two_agents(db_session, [subnet])
    first = await _post(concurrent_client, peer_b, [_ev(_OLD_IP)])
    assert first.status_code == 200, first.text
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False)
    publisher = _publisher_before_insert(monkeypatch, agents, factory, subnet.id)

    # A changed name, so the batch locks the old row and waits for it.
    events = [_ev(_OLD_IP, "renamed"), _ev(_NEW_IP)]
    response: Any = None
    with suppress(Exception):
        response = await asyncio.wait_for(_post(concurrent_client, peer_b, events), 60)

    assert publisher, "the insert was never reached"
    assert await asyncio.wait_for(publisher[0], 30) == 2
    assert response is not None and response.status_code == 200
    assert response.json()["upserted"] == 2
    rows = (
        await db_session.execute(
            select(IPAddress.address, IPAddress.hostname)
            .where(IPAddress.subnet_id == subnet.id, IPAddress.auto_from_lease.is_(True))
            .execution_options(populate_existing=True)
        )
    ).all()
    assert sorted(str(address) for address, _name in rows) == [_OLD_IP, _NEW_IP]
    assert dict((str(a), h) for a, h in rows)[_OLD_IP] == "renamed"


@pytest.mark.asyncio
async def test_an_insert_that_skips_says_whether_the_row_is_held(
    db_session: AsyncSession,
) -> None:
    subnet, _block = await _ddns_subnet(db_session)
    subnet_id = subnet.id
    await db_session.commit()
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False)

    def _row() -> IPAddress:
        return IPAddress(subnet_id=subnet_id, address=_NEW_IP, status="dhcp")

    async with factory() as first:
        _made, created = await insert_ipam_mirror_row(first, _row(), incumbent="skip")
        assert created
        await first.commit()

    async with factory() as holder, factory() as writer:
        await holder.execute(
            select(IPAddress.id).where(IPAddress.subnet_id == subnet_id).with_for_update()
        )
        held = await asyncio.wait_for(insert_ipam_mirror_row(writer, _row(), incumbent="skip"), 10)
        assert held == (None, False)
        await holder.rollback()
        row, created = await insert_ipam_mirror_row(writer, _row(), incumbent="skip")
        assert row is not None and str(row.address) == _NEW_IP and not created
        await writer.rollback()


class _WindowsLeases:
    def __init__(self, leases: list[dict[str, Any]]) -> None:
        self.leases = leases

    async def get_scopes(self, server: Any) -> list[dict[str, Any]]:
        return []

    async def get_failover_relationships(self, server: Any) -> dict[str, Any]:
        return {"ok": True, "relationships": []}

    async def get_leases(self, server: Any) -> list[dict[str, Any]]:
        return [dict(lease) for lease in self.leases]


@pytest.mark.asyncio
async def test_a_lease_pull_leaves_a_row_committed_and_held_under_it(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Windows lease pull holds its mirrors the same way, and inserts."""
    subnet, _block = await _ddns_subnet(db_session)
    server = DHCPServer(
        name=f"w-{uuid.uuid4().hex[:6]}", driver="windows_dhcp", host="192.0.2.1", port=67
    )
    db_session.add(server)
    await db_session.commit()
    subnet_id, server_id = subnet.id, server.id
    wire = [{"ip_address": _OLD_IP, "mac_address": "aa:bb:cc:62:90:28", "hostname": "old"}]
    monkeypatch.setattr(pull_leases, "get_driver", lambda _name: _WindowsLeases(wire))
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False)

    async def _pull() -> Any:
        async with factory() as db:
            own = await db.get(DHCPServer, server_id)
            result = await pull_leases.pull_leases_from_server(db, own, apply=True)
            await db.commit()
            return result

    assert (await _pull()).ipam_created == 1
    wire.append({"ip_address": _NEW_IP, "mac_address": "aa:bb:cc:62:90:29", "hostname": "new"})
    publisher = _publisher_before_insert(monkeypatch, pull_leases, factory, subnet_id)

    result: Any = None
    with suppress(Exception):
        result = await asyncio.wait_for(_pull(), 60)

    assert publisher, "the insert was never reached"
    assert await asyncio.wait_for(publisher[0], 30) == 2
    assert result is not None and not result.errors
    assert result.imported == 1 and result.refreshed == 1


# ── The batch's end state is the one a serial run gives ──
#
# The agent counts an answered batch as delivered, and Kea writes a lease again
# only when it changes: after a release or an expiry, or for the last grant
# before a client leaves, no "next report" repairs an event that was left out.

_OLD_CLIENT = "aa:bb:cc:62:90:a0"


def _holder_before_insert(
    monkeypatch: pytest.MonkeyPatch,
    factory: async_sessionmaker[AsyncSession],
    subnet_id: uuid.UUID,
    ending: str,
) -> list[asyncio.Task[None]]:
    """Just before the batch inserts ``_NEW_IP``'s mirror, commit that row for
    an earlier client from another session and hold it, until the batch waits
    for it or has answered; then ``ending`` it. Returns the holder's task."""
    real: Callable[..., Awaitable[Any]] = agents.insert_ipam_mirror_row
    tasks: list[asyncio.Task[None]] = []
    answered = asyncio.Event()

    async def _hold(held: asyncio.Event) -> None:
        async with factory() as other:
            rows = await lock_address_rows(other, [_NEW_ID])
            assert rows
            held.set()
            async with factory() as watch:
                for _ in range(200):
                    if answered.is_set() or await _blocked_on_a_lock(watch):
                        break
                    await watch.rollback()
                    await asyncio.sleep(0.05)
            row = await other.get(IPAddress, _NEW_ID)
            assert row is not None
            if ending == "deletes":
                await other.delete(row)
                await other.commit()
                return
            row.description = "held"
            if ending == "commits":
                await other.commit()
            else:
                await other.rollback()

    async def _insert(db: AsyncSession, row: IPAddress, **kwargs: Any) -> Any:
        if str(row.address) == _NEW_IP and not tasks:
            async with factory() as other:
                other.add(
                    IPAddress(
                        id=_NEW_ID,
                        subnet_id=subnet_id,
                        address=_NEW_IP,
                        status="dhcp",
                        auto_from_lease=True,
                        hostname="earlier",
                        mac_address=_OLD_CLIENT,
                    )
                )
                await other.commit()
            held = asyncio.Event()
            tasks.append(asyncio.create_task(_hold(held)))
            await asyncio.wait_for(held.wait(), 10)
        try:
            return await real(db, row, **kwargs)
        except BaseException:
            answered.set()
            raise

    monkeypatch.setattr(agents, "insert_ipam_mirror_row", _insert)
    return tasks


async def _mirror_at(db: AsyncSession, subnet_id: uuid.UUID) -> IPAddress | None:
    return (
        await db.execute(
            select(IPAddress)
            .where(IPAddress.subnet_id == subnet_id, IPAddress.address == _NEW_IP)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()


@pytest.mark.parametrize("ending", ["commits", "rolls_back", "deletes"])
@pytest.mark.asyncio
async def test_a_grant_is_applied_when_its_row_was_held_under_the_batch(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    ending: str,
) -> None:
    subnet, _block = await _ddns_subnet(db_session)
    _peer_a, peer_b = await _two_agents(db_session, [subnet])
    subnet_id = subnet.id
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False)
    holder = _holder_before_insert(monkeypatch, factory, subnet_id, ending)

    response = await asyncio.wait_for(_post(concurrent_client, peer_b, [_ev(_NEW_IP)]), 60)

    assert holder, "the insert was never reached"
    await asyncio.wait_for(holder[0], 30)
    assert response.status_code == 200, response.text
    assert response.json()["upserted"] == 1
    row = await _mirror_at(db_session, subnet_id)
    assert row is not None, "the address is leased and has no row"
    sent = _ev(_NEW_IP)
    assert (row.status, row.hostname) == ("dhcp", sent["hostname"])
    assert str(row.mac_address).lower() == sent["mac_address"].lower()
    assert row.dhcp_lease_id is not None


@pytest.mark.asyncio
async def test_a_grant_after_a_release_is_applied_when_its_row_was_held(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The mirror pass's own insert, of an address whose batch starts with an
    earlier client's release."""
    subnet, _block = await _ddns_subnet(db_session)
    _peer_a, peer_b = await _two_agents(db_session, [subnet])
    subnet_id = subnet.id
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False)
    holder = _holder_before_insert(monkeypatch, factory, subnet_id, "commits")
    gone = {**_ev(_NEW_IP, "earlier"), "mac_address": _OLD_CLIENT, "state": "released"}

    response = await asyncio.wait_for(_post(concurrent_client, peer_b, [gone, _ev(_NEW_IP)]), 60)

    assert holder, "the insert was never reached"
    await asyncio.wait_for(holder[0], 30)
    assert response.status_code == 200, response.text
    row = await _mirror_at(db_session, subnet_id)
    assert row is not None and row.hostname == _ev(_NEW_IP)["hostname"]


@pytest.mark.asyncio
async def test_a_decline_is_applied_when_its_row_was_held_under_the_batch(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A decline is reported once: left out, the row would keep naming the
    client that gave the address up."""
    subnet, _block = await _ddns_subnet(db_session)
    _peer_a, peer_b = await _two_agents(db_session, [subnet])
    subnet_id = subnet.id
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False)
    holder = _holder_before_insert(monkeypatch, factory, subnet_id, "commits")
    declined = {**_ev(_NEW_IP), "state": "declined"}

    response = await asyncio.wait_for(_post(concurrent_client, peer_b, [declined]), 60)

    assert holder, "the insert was never reached"
    await asyncio.wait_for(holder[0], 30)
    assert response.status_code == 200, response.text
    row = await _mirror_at(db_session, subnet_id)
    assert row is not None
    assert (row.hostname, row.mac_address) == ("", None)


@pytest.mark.asyncio
async def test_a_batch_whose_row_is_held_every_time_is_refused_whole(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Out of tries, the batch answers 503 with nothing committed, receipt
    included, so the agent's resend is applied."""
    subnet, _block = await _ddns_subnet(db_session)
    _peer_a, peer_b = await _two_agents(db_session, [subnet])
    subnet_id, server_id = subnet.id, peer_b.id
    real = agents.insert_ipam_mirror_row
    tries: list[str] = []

    async def _always_held(db: AsyncSession, row: IPAddress, **kwargs: Any) -> Any:
        tries.append(str(row.address))
        return None, False

    monkeypatch.setattr(agents, "insert_ipam_mirror_row", _always_held)
    body = {"batch_id": uuid.uuid4().hex, "leases": [_ev(_NEW_IP)]}

    async def _send() -> Any:
        return await concurrent_client.post(
            "/api/v1/dhcp/agents/lease-events",
            headers={"x-test-server": str(server_id)},
            json=body,
        )

    refused = await asyncio.wait_for(_send(), 60)

    assert refused.status_code == 503, refused.text
    assert refused.headers["Retry-After"] == "1"
    assert len(tries) == agents._HELD_ROW_TRIES
    assert (
        await db_session.execute(select(DHCPLease.id).where(DHCPLease.server_id == server_id))
    ).all() == []

    monkeypatch.setattr(agents, "insert_ipam_mirror_row", real)
    resent = await asyncio.wait_for(_send(), 60)
    assert resent.status_code == 200, resent.text
    assert resent.json()["duplicate"] is False
    assert await _mirror_at(db_session, subnet_id) is not None


# ── The sighting writers: rows stamped one at a time, in the wire's order ──

_LOW, _HIGH = uuid.UUID(int=2), uuid.UUID(int=3)


async def _two_rows(db: AsyncSession) -> tuple[Any, list[str]]:
    """A subnet with a low-id and a high-id address row."""
    subnet, _block = await _ddns_subnet(db)
    for row_id, address in ((_LOW, _OLD_IP), (_HIGH, _NEW_IP)):
        db.add(IPAddress(id=row_id, subnet_id=subnet.id, address=address, status="allocated"))
    await db.commit()
    return subnet, [_OLD_IP, _NEW_IP]


def _ordered_locker_after(
    monkeypatch: pytest.MonkeyPatch,
    owner: Any,
    name: str,
    factory: async_sessionmaker[AsyncSession],
) -> list[asyncio.Task[int]]:
    """After ``owner.name``'s first call, lock both rows ascending id from
    another session, as every other writer does."""
    real: Callable[..., Awaitable[Any]] = getattr(owner, name)
    tasks: list[asyncio.Task[int]] = []

    async def _lock() -> int:
        async with factory() as other:
            locked = await lock_address_rows(other, [_LOW, _HIGH])
            await other.commit()
            return len(locked)

    async def _hooked(*args: Any, **kwargs: Any) -> Any:
        result = await real(*args, **kwargs)
        if not tasks:
            tasks.append(asyncio.create_task(_lock()))
            async with factory() as watch:
                for _ in range(100):
                    if tasks[0].done() or await _blocked_on_a_lock(watch):
                        break
                    await asyncio.sleep(0.05)
        return result

    monkeypatch.setattr(owner, name, _hooked)
    return tasks


@pytest.mark.asyncio
async def test_mac_sightings_take_their_rows_in_id_order(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    subnet, (low_ip, high_ip) = await _two_rows(db_session)
    server, _other = await _two_agents(db_session, [subnet])
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False)
    locker = _ordered_locker_after(monkeypatch, agents, "insert_ipam_mirror_row", factory)
    # High id first, then an address with no row, then the low id: the insert's
    # savepoint flushed the first stamp before the second was taken.
    sightings = [
        {"ip_address": ip, "mac_address": f"aa:bb:cc:62:90:{n:02x}"}
        for n, ip in enumerate((high_ip, "10.31.1.42", low_ip))
    ]

    response: Any = None
    with suppress(Exception):
        response = await asyncio.wait_for(
            concurrent_client.post(
                "/api/v1/dhcp/agents/mac-sightings",
                headers={"x-test-server": str(server.id)},
                json={"sightings": sightings},
            ),
            60,
        )

    assert locker, "the insert was never reached"
    assert await asyncio.wait_for(locker[0], 30) == 2
    assert response is not None and response.status_code == 200
    assert response.json()["recorded"] == 3


@pytest.mark.asyncio
async def test_a_replayed_sighting_batch_inserts_nothing_back(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    """The missing rows are committed ahead of the receipt, but not for a
    batch already ingested: a row deleted since stays deleted."""
    subnet, _block = await _ddns_subnet(db_session)
    server, _other = await _two_agents(db_session, [subnet])
    body = {
        "batch_id": uuid.uuid4().hex,
        "sightings": [{"ip_address": _NEW_IP, "mac_address": "aa:bb:cc:62:90:29"}],
    }

    async def _send() -> Any:
        answer = await concurrent_client.post(
            "/api/v1/dhcp/agents/mac-sightings",
            headers={"x-test-server": str(server.id)},
            json=body,
        )
        assert answer.status_code == 200, answer.text
        return answer.json()

    assert (await _send())["recorded"] == 1
    at_address = select(IPAddress).where(IPAddress.subnet_id == subnet.id)
    await db_session.delete((await db_session.execute(at_address)).scalar_one())
    await db_session.commit()

    assert (await _send())["duplicate"] is True
    assert (await db_session.execute(at_address)).scalar_one_or_none() is None


@pytest.mark.asyncio
async def test_a_discovery_pass_takes_its_rows_in_id_order(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    subnet, (low_ip, high_ip) = await _two_rows(db_session)
    subnet_id = subnet.id
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False)
    locker = _ordered_locker_after(monkeypatch, discovery, "record_mac_observation", factory)

    class _Sweep:
        alive = [high_ip, low_ip]
        arp = {high_ip: "aa:bb:cc:62:90:01", low_ip: "aa:bb:cc:62:90:02"}

        def method_for(self, _ip: str) -> str:
            return "ping"

    async def _reconcile() -> dict[str, int]:
        async with factory() as db:
            own = await db.get(Subnet, subnet_id)
            counts = await discovery.reconcile_subnet(db, own, _Sweep())  # type: ignore[arg-type]
            await db.commit()
            return counts

    counts: dict[str, int] | None = None
    with suppress(Exception):
        counts = await asyncio.wait_for(_reconcile(), 60)

    assert locker, "no observation was recorded"
    assert await asyncio.wait_for(locker[0], 30) == 2
    assert counts is not None and counts["updated"] == 2
