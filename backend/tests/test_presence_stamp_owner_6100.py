"""#6100: presence must not credit a MAC with another device's sighting."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPAddress, IpMacHistory
from tests.test_presence_2147 import MAC_A, MAC_B, _by_mac, _estate, _lease, _user


def _ago(seconds: int) -> datetime:
    return datetime.now(UTC) - timedelta(seconds=seconds)


async def _swept(db: AsyncSession, ip: IPAddress, at: datetime) -> None:
    """A ping-only sweep: the stamp, and no MAC behind it."""
    ip.last_seen_at = at
    ip.last_seen_method = "ping"
    await db.commit()


async def _type(client: AsyncClient, token: str, ip_id: object, mac: str | None) -> None:
    r = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}",
        headers={"Authorization": f"Bearer {token}"},
        json={"mac_address": mac},
    )
    assert r.status_code == 200, r.text


async def _setup(db: AsyncSession, *addresses: str):
    _, token = await _user(db, superadmin=True)
    e = await _estate(db, "10.1.0.0/24")
    rows = [IPAddress(subnet_id=e.subnet.id, address=a, status="allocated") for a in addresses]
    db.add_all(rows)
    await db.commit()
    return token, e, rows


async def test_a_sweep_from_before_the_mac_was_typed_is_not_its_sighting(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    token, e, (ip,) = await _setup(db_session, "10.1.0.5")
    await _lease(db_session, e, "10.1.0.5", MAC_A, seen_ago=3600)  # the device has gone
    await _swept(db_session, ip, _ago(300))
    ip_id = ip.id
    await _type(client, token, ip_id, MAC_A)
    await _type(client, token, ip_id, MAC_A)  # a later save changes nothing

    row = (await _by_mac(client, token, [MAC_A]))[MAC_A]
    assert row["present"] is False
    assert row["source"] == "dhcp"  # the lease's own, an hour old

    # What a sweep sees from now on does count.
    ip = await db_session.get(IPAddress, ip_id, populate_existing=True)
    assert ip is not None
    await _swept(db_session, ip, datetime.now(UTC))
    row = (await _by_mac(client, token, [MAC_A]))[MAC_A]
    assert row["present"] is True and row["source"] == "ping"


async def test_a_mac_typed_again_does_not_take_the_other_ones_time(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A, then B, then A again: the stamp between is not A's."""
    token, _, (ip,) = await _setup(db_session, "10.1.0.5")
    ip_id = ip.id
    await _type(client, token, ip_id, MAC_A)
    ip = await db_session.get(IPAddress, ip_id, populate_existing=True)
    assert ip is not None
    await _swept(db_session, ip, datetime.now(UTC))
    assert (await _by_mac(client, token, [MAC_A]))[MAC_A]["source"] == "ping"

    await _type(client, token, ip_id, MAC_B)
    await _type(client, token, ip_id, MAC_A)
    assert (await _by_mac(client, token, [MAC_A]))[MAC_A]["last_seen_at"] is None


async def test_a_moved_mac_does_not_take_the_new_addresss_stamp(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    token, _, (old, new) = await _setup(db_session, "10.1.0.5", "10.1.0.6")
    old_id, new_id = old.id, new.id
    await _swept(db_session, new, _ago(300))
    await _type(client, token, old_id, MAC_A)
    await _type(client, token, old_id, MAC_B)
    await _type(client, token, new_id, MAC_A)

    assert (await _by_mac(client, token, [MAC_A]))[MAC_A]["last_seen_at"] is None


async def test_a_save_does_not_make_an_old_sighting_new(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Also the rows written before #5966, which say ``sweep`` for a typed MAC."""
    token, e, (ip,) = await _setup(db_session, "10.1.0.5")
    await _lease(db_session, e, "10.1.0.5", MAC_A, seen_ago=7200)
    seen = _ago(3600).replace(microsecond=0)  # the API sends milliseconds
    db_session.add(
        IpMacHistory(
            ip_address_id=ip.id,
            mac_address=MAC_A,
            first_seen=seen,
            last_seen=seen,
            source="sweep",
        )
    )
    await db_session.commit()
    ip_id = ip.id
    await _type(client, token, ip_id, MAC_A)

    row = (await _by_mac(client, token, [MAC_A]))[MAC_A]
    assert row["present"] is False
    assert datetime.fromisoformat(row["last_seen_at"]) == seen
    stored = await db_session.scalar(
        select(IpMacHistory.last_seen).where(IpMacHistory.ip_address_id == ip_id)
    )
    assert stored == seen
