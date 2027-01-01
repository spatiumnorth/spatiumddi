"""#6155 — a Windows reservation or unlimited lease shows no renewals: unknown.

The device may be there or gone, and nothing the server says tells which, so
unless another source saw the address it is neither present nor away, and no
"it went away" rule may fire on it.
"""

from __future__ import annotations

import ipaddress
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import insert, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.alerts import AlertRule
from app.models.auth import User
from app.models.dhcp import DHCPLease, DHCPServer
from app.models.ipam import IPAddress, IPBlock, IpMacHistory, IPSpace, Subnet
from app.services import alerts
from app.services.ai.tools.ipam import FindIPArgs, find_ip
from app.services.conformity.checks import check_last_seen_within
from app.services.ipam.discovery import build_reconciliation_report
from app.services.ipam.renewal_blind import blind_address_ids
from app.services.ipam.stale_ips import count_stale_per_subnet
from tests.test_windows_lease_sighting_6155 import (  # noqa: F401 — fixture
    CLIENT,
    IP,
    UNLIMITED,
    _age,
    _expiry,
    _poll,
    _server,
    _Windows,
    windows,
)

pytestmark = pytest.mark.asyncio

RESERVATION = "Windows does not report renewals for reservations"


async def _admin(db: AsyncSession) -> tuple[User, dict[str, str]]:
    user = User(
        username=f"u{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="p",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _presence(client: AsyncClient, headers: dict[str, str]) -> tuple[object, object]:
    resp = await client.post(
        "/api/v1/presence", headers=headers, json={"macs": [CLIENT], "window_seconds": 600}
    )
    assert resp.status_code == 200, resp.text
    item = resp.json()["items"][0]
    return item["present"], item["unknown_reason"]


async def _address(client: AsyncClient, db: AsyncSession, headers: dict[str, str]) -> dict:
    subnet_id = await db.scalar(select(IPAddress.subnet_id).where(IPAddress.address == IP))
    resp = await client.get(f"/api/v1/ipam/subnets/{subnet_id}/addresses", headers=headers)
    assert resp.status_code == 200, resp.text
    return next(a for a in resp.json() if a["address"] == IP)


async def _stamp_address(db: AsyncSession, method: str, at: datetime) -> None:
    await db.execute(
        update(IPAddress)
        .where(IPAddress.address == IP)
        .values(last_seen_at=at, last_seen_method=method)
    )
    await db.commit()


@pytest.mark.parametrize(
    ("expiry", "state", "reason"),
    [
        (None, "ActiveReservation", RESERVATION),
        (UNLIMITED, "Active", "An unlimited lease shows no renewals"),
    ],
)
async def test_a_lease_without_renewals_is_unknown(
    client: AsyncClient,
    db_session: AsyncSession,
    windows: _Windows,  # noqa: F811
    expiry: str | None,
    state: str,
    reason: str,
) -> None:
    user, headers = await _admin(db_session)
    server = await _server(db_session)
    windows.answer(expiry, state=state)
    await _poll(db_session, server)

    # Just listed, and hours later: neither is a sighting and neither is away.
    for _ in range(2):
        assert await _presence(client, headers) == (None, reason)
        assert (await _address(client, db_session, headers))["seen_unknown_reason"] == reason
        await _age(db_session)
        await _poll(db_session, server)

    leases = await client.get(f"/api/v1/dhcp/servers/{server.id}/leases", headers=headers)
    assert leases.json()["items"][0]["seen_unknown_reason"] == reason
    found = await find_ip(db_session, user, FindIPArgs(address=IP))
    assert found["matches"][0]["seen_unknown_reason"] == reason


async def test_another_sources_sighting_decides(
    client: AsyncClient, db_session: AsyncSession, windows: _Windows  # noqa: F811
) -> None:
    _, headers = await _admin(db_session)
    server = await _server(db_session)
    windows.answer(None, state="ActiveReservation")
    await _poll(db_session, server)
    await _age(db_session)

    await _stamp_address(db_session, "ping", datetime.now(UTC))
    assert await _presence(client, headers) == (True, None)
    assert (await _address(client, db_session, headers))["seen_unknown_reason"] is None

    # Older than the presence window, inside the address pages' 7 days.
    await _stamp_address(db_session, "ping", datetime.now(UTC) - timedelta(days=2))
    assert await _presence(client, headers) == (None, RESERVATION)
    assert (await _address(client, db_session, headers))["seen_unknown_reason"] is None

    await _stamp_address(db_session, "ping", datetime.now(UTC) - timedelta(days=8))
    assert (await _address(client, db_session, headers))["seen_unknown_reason"] == RESERVATION


async def test_an_agent_lease_without_expiry_is_not_unknown(
    client: AsyncClient, db_session: AsyncSession, windows: _Windows  # noqa: F811
) -> None:
    """A Kea agent reports each renewal, so silence there does mean away."""
    _, headers = await _admin(db_session)
    server = await _server(db_session)
    windows.answer(None, state="ActiveReservation")
    await _poll(db_session, server)
    await _age(db_session)
    await db_session.execute(update(DHCPServer).values(driver="kea"))
    await db_session.commit()

    assert await _presence(client, headers) == (False, None)
    assert (await _address(client, db_session, headers))["seen_unknown_reason"] is None


async def test_lease_to_reservation_and_back(
    client: AsyncClient, db_session: AsyncSession, windows: _Windows  # noqa: F811
) -> None:
    _, headers = await _admin(db_session)
    server = await _server(db_session)
    windows.answer(_expiry(8))
    await _poll(db_session, server)
    then = await _age(db_session)
    assert await _presence(client, headers) == (False, None)

    windows.answer(None, state="ActiveReservation")
    await _poll(db_session, server)
    lease = (
        await db_session.execute(
            select(DHCPLease.expires_at, DHCPLease.last_seen_at).where(
                DHCPLease.server_id == server.id
            )
        )
    ).one()
    # The old expiry is gone, so nothing expires the reservation and re-imports
    # it as new a day later; and the change itself is not a sighting.
    assert tuple(lease) == (None, then)
    assert await _presence(client, headers) == (None, RESERVATION)

    windows.answer(_expiry(8))
    await _poll(db_session, server)
    assert await _presence(client, headers) == (False, None)
    windows.answer(_expiry(9))  # renewed
    await _poll(db_session, server)
    assert await _presence(client, headers) == (True, None)


async def test_no_going_away_rule_fires_on_unknown(
    client: AsyncClient, db_session: AsyncSession, windows: _Windows  # noqa: F811
) -> None:
    """The reserved address is an operator's ``static_dhcp`` row, last pinged
    long ago: stale by every rule, if its lease could show a renewal."""
    _, headers = await _admin(db_session)
    server = await _server(db_session)
    windows.answer(None, state="ActiveReservation")
    await _poll(db_session, server)
    long_ago = datetime.now(UTC) - timedelta(days=200)
    await db_session.execute(
        update(IPAddress).values(status="static_dhcp", auto_from_lease=False, last_seen_at=long_ago)
    )
    await db_session.commit()
    rule = AlertRule(name="r", rule_type=alerts.RULE_TYPE_STALE_RESERVATION, threshold_days=90)
    row = (
        await db_session.execute(select(IPAddress).execution_options(populate_existing=True))
    ).scalar_one()
    subnet = await db_session.get(Subnet, row.subnet_id)
    assert subnet is not None

    assert await alerts._matching_stale_reservation_subjects(db_session, rule) == []
    outcome = await check_last_seen_within(
        db_session,
        target=row,
        target_kind="ip_address",
        args={"max_age_days": 30},
        now=datetime.now(UTC),
    )
    assert outcome.status == "not_applicable", outcome
    report = await build_reconciliation_report(db_session, subnet)
    assert report["in_ipam_not_seen"] == []

    # The stale report and its bulk deprecate look at allocated rows.
    await db_session.execute(update(IPAddress).values(status="allocated"))
    await db_session.commit()
    assert await count_stale_per_subnet(db_session, stale_days=90) == {}
    listed = await client.get("/api/v1/ipam/reports/stale-ips", headers=headers)
    assert listed.json()["total"] == 0, listed.text
    done = await client.post(
        "/api/v1/ipam/reports/stale-ips/deprecate",
        headers=headers,
        json={"ip_ids": [str(row.id)], "stale_days": 90},
    )
    assert done.json()["deprecated_count"] == 0, done.text


async def test_a_listing_is_not_an_answering_host(
    db_session: AsyncSession, windows: _Windows  # noqa: F811
) -> None:
    server = await _server(db_session)
    windows.answer(None, state="ActiveReservation")
    await _poll(db_session, server)
    await db_session.execute(update(IPAddress).values(status="available"))
    await db_session.execute(update(IpMacHistory).values(source="dhcp_lease"))
    await db_session.commit()
    rule = AlertRule(name="r", rule_type=alerts.RULE_TYPE_IP_FREE_BUT_RESPONDING)

    assert await alerts._matching_ip_free_but_responding_subjects(db_session, rule) == []
    await _stamp_address(db_session, "ping", datetime.now(UTC))
    assert len(await alerts._matching_ip_free_but_responding_subjects(db_session, rule)) == 1


async def test_a_subnet_of_more_rows_than_one_statement_takes(
    client: AsyncClient,
    db_session: AsyncSession,
    windows: _Windows,  # noqa: F811
) -> None:
    """Every id is one argument, and asyncpg takes 32,767 of them."""
    _, headers = await _admin(db_session)
    server = await _server(db_session)
    windows.answer(None, state="ActiveReservation")
    await _poll(db_session, server)
    row = await db_session.scalar(select(IPAddress).where(IPAddress.address == IP))
    assert row is not None
    subnet_id, row_id = row.subnet_id, row.id
    # What counts here is the number of rows, so they need not fit the subnet.
    first = ipaddress.ip_address("10.200.0.1")
    await db_session.execute(
        insert(IPAddress),
        [
            {"subnet_id": subnet_id, "address": str(first + n), "status": "allocated"}
            for n in range(33_000)
        ],
    )
    await db_session.commit()

    ids = list(await db_session.scalars(select(IPAddress.id).order_by(IPAddress.id)))
    assert await blind_address_ids(db_session, ids) == {row_id}
    resp = await client.get(f"/api/v1/ipam/subnets/{subnet_id}/reconciliation", headers=headers)
    assert resp.status_code == 200, resp.text
    subnet = await db_session.get(Subnet, subnet_id)
    outcome = await check_last_seen_within(
        db_session,
        target=subnet,
        target_kind="subnet",
        args={"max_age_days": 30},
        now=datetime.now(UTC),
    )
    assert outcome.status == "fail"


async def test_a_lease_without_a_scope_speaks_for_one_ip_space_only(
    client: AsyncClient,
    db_session: AsyncSession,
    windows: _Windows,  # noqa: F811
) -> None:
    """The pull leaves the scope out where it cannot tell whose network it is."""
    _, headers = await _admin(db_session)
    server = await _server(db_session)
    windows.answer(None, state="ActiveReservation")
    await _poll(db_session, server)
    row = await db_session.scalar(select(IPAddress).where(IPAddress.address == IP))
    assert row is not None
    row_id, subnet_id = row.id, row.subnet_id
    await db_session.execute(update(DHCPLease).values(scope_id=None))
    await db_session.commit()
    # The number stands in one network: the lease is about this row.
    assert await blind_address_ids(db_session, [row_id]) == {row_id}

    network = str(await db_session.scalar(select(Subnet.network).where(Subnet.id == subnet_id)))
    space = IPSpace(name=f"twin-{uuid.uuid4().hex[:6]}")
    db_session.add(space)
    await db_session.flush()
    block = IPBlock(space_id=space.id, network=network, name="twin")
    db_session.add(block)
    await db_session.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network=network, name="twin")
    db_session.add(subnet)
    await db_session.flush()
    twin = IPAddress(subnet_id=subnet.id, address=IP, status="allocated")
    db_session.add(twin)
    await db_session.commit()
    twin_id, twin_subnet_id = twin.id, subnet.id

    assert await blind_address_ids(db_session, [row_id, twin_id]) == set()
    for sid in (subnet_id, twin_subnet_id):
        resp = await client.get(f"/api/v1/ipam/subnets/{sid}/addresses", headers=headers)
        shown = next(a for a in resp.json() if a["address"] == IP)
        assert shown["seen_unknown_reason"] is None

    # A network in the Trash does not count.
    await db_session.execute(
        update(Subnet).where(Subnet.id == twin_subnet_id).values(deleted_at=datetime.now(UTC))
    )
    await db_session.commit()
    assert await blind_address_ids(db_session, [row_id]) == {row_id}
