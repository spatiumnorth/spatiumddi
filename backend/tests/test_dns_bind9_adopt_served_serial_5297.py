"""A BIND9 group's later served serial is adopted (#5297).

named numbers every RFC 2136 update that carries no later SOA itself, so a
change that still reaches it in several updates is served past the control
plane's serial, with no free serial between them to set explicitly. The zone
state report moves ``last_serial`` up to the LOWEST serial the group's servers
serve, once every one of them has reported the zone since its last change and
serves it ahead of ours: no server then reads behind.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dns import DNSServer, DNSServerGroup, DNSZone
from tests.test_dns_agent_zone_state_1408 import _report, _token
from tests.test_dns_powerdns_serial_1965 import _last_serial, _setup


async def _bind9(db: AsyncSession, **zone_kw: object):
    grp, srv, zone = await _setup(db, "bind9")
    srv.agent_reports_served_serials = True
    for k, v in zone_kw.items():
        setattr(zone, k, v)
    await db.flush()
    return grp, srv, zone


@pytest.mark.asyncio
async def test_the_only_bind9_server_ahead_of_us_is_adopted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, srv, zone = await _bind9(db_session)
    zone_id = zone.id
    await db_session.commit()
    await _report(client, db_session, srv, [("lab.example.test.", 2026101603)])
    assert await _last_serial(db_session, zone_id) == 2026101603
    audit = (
        (
            await db_session.execute(
                select(AuditLog).where(
                    AuditLog.action == "dns.zone.serial_adopted",
                    AuditLog.resource_id == str(zone_id),
                )
            )
        )
        .scalars()
        .all()
    )
    assert len(audit) == 1 and "BIND9" in audit[0].new_value["reason"]


@pytest.mark.asyncio
async def test_a_lower_bind9_report_never_lowers_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, srv, zone = await _bind9(db_session)
    zone_id = zone.id
    await db_session.commit()
    await _report(client, db_session, srv, [("lab.example.test.", 2026101599)])
    assert await _last_serial(db_session, zone_id) == 2026101600


async def _peer(
    db: AsyncSession, grp: DNSServerGroup, *, served_serials: bool = True, **kw: Any
) -> DNSServer:
    peer = DNSServer(
        group_id=grp.id,
        name=f"ns2-{uuid.uuid4().hex[:6]}",
        driver=kw.pop("driver", "bind9"),
        host="10.0.0.54",
        port=53,
        agent_reports_served_serials=served_serials,
        **kw,
    )
    db.add(peer)
    await db.flush()
    return peer


async def _adoptions(db: AsyncSession, zone_id: uuid.UUID) -> list[AuditLog]:
    return list(
        (
            await db.execute(
                select(AuditLog).where(
                    AuditLog.action == "dns.zone.serial_adopted",
                    AuditLog.resource_id == str(zone_id),
                )
            )
        )
        .scalars()
        .all()
    )


@pytest.mark.asyncio
async def test_a_second_server_that_has_not_reported_holds_the_serial(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    grp, srv, zone = await _bind9(db_session)
    await _peer(db_session, grp)
    zone_id = zone.id
    await db_session.commit()
    await _report(client, db_session, srv, [("lab.example.test.", 2026101603)])
    assert await _last_serial(db_session, zone_id) == 2026101600


@pytest.mark.asyncio
async def test_a_group_whose_servers_all_serve_the_same_later_serial_takes_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The HA case: both servers got the change in the same three updates."""
    grp, srv, zone = await _bind9(db_session)
    peer = await _peer(db_session, grp)
    zone_id = zone.id
    await db_session.commit()
    await _report(client, db_session, peer, [("lab.example.test.", 2026101603)])
    assert await _last_serial(db_session, zone_id) == 2026101600, "one server is not the group"
    await _report(client, db_session, srv, [("lab.example.test.", 2026101603)])
    assert await _last_serial(db_session, zone_id) == 2026101603
    (row,) = await _adoptions(db_session, zone_id)
    assert row.new_value["previous_serial"] == 2026101600
    assert row.new_value["serial"] == 2026101603
    # Each server reports again (a periodic read): nothing moves, no second row.
    await _report(client, db_session, peer, [("lab.example.test.", 2026101603)])
    await _report(client, db_session, srv, [("lab.example.test.", 2026101603)])
    assert await _last_serial(db_session, zone_id) == 2026101603
    assert len(await _adoptions(db_session, zone_id)) == 1


@pytest.mark.asyncio
async def test_the_group_takes_the_lowest_serial_its_servers_serve(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """One server replayed a failed batch op by op and is further on: the zone
    moves to the other one's serial, so neither reads behind."""
    token = await _token(db_session)
    grp, srv, zone = await _bind9(db_session)
    peer = await _peer(db_session, grp)
    ids = (zone.id, srv.id, peer.id)
    await db_session.commit()
    zone_id, srv_id, peer_id = ids
    await _report(client, db_session, peer, [("lab.example.test.", 2026101605)])
    await _report(client, db_session, srv, [("lab.example.test.", 2026101602)])
    assert await _last_serial(db_session, zone_id) == 2026101602
    # The server further on is read as ahead, not behind.
    h = {"Authorization": f"Bearer {token}"}
    r = await client.get(f"/api/v1/dns/servers/{peer_id}/zone-state", headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["summary"]["drift"] == 1 and r.json()["summary"]["ahead"] == 1
    r = await client.get(f"/api/v1/dns/servers/{srv_id}/zone-state", headers=h)
    assert r.json()["summary"]["in_sync"] == 1 and r.json()["summary"]["ahead"] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("peer_serial", [2026101600, 2026101599], ids=["at-ours", "below-ours"])
async def test_a_server_not_ahead_of_us_is_not_skipped(
    client: AsyncClient, db_session: AsyncSession, peer_serial: int
) -> None:
    """A server the change has not reached yet (or one behind for any other
    reason): the zone does not move past it."""
    grp, srv, zone = await _bind9(db_session)
    peer = await _peer(db_session, grp)
    zone_id = zone.id
    await db_session.commit()
    await _report(client, db_session, peer, [("lab.example.test.", peer_serial)])
    await _report(client, db_session, srv, [("lab.example.test.", 2026101603)])
    assert await _last_serial(db_session, zone_id) == 2026101600
    assert await _adoptions(db_session, zone_id) == []


@pytest.mark.asyncio
async def test_a_report_from_before_the_zones_last_change_is_not_read(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A server that has not reported since the zone changed (down, or the
    change not applied yet) holds the serial, whatever it served before."""
    grp, srv, zone = await _bind9(db_session)
    peer = await _peer(db_session, grp)
    zone_id = zone.id
    await db_session.commit()
    await _report(client, db_session, peer, [("lab.example.test.", 2026101603)])
    # The zone changes after that report (a record write bumps the serial).
    z = await db_session.get(DNSZone, zone_id)
    assert z is not None
    z.last_serial = 2026101601
    await db_session.commit()
    await _report(client, db_session, srv, [("lab.example.test.", 2026101604)])
    assert await _last_serial(db_session, zone_id) == 2026101601


@pytest.mark.asyncio
async def test_a_group_with_an_older_agent_is_not_adopted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """An agent without ``served-serials`` reports the bundle's serial, not
    named's: the group's floor is unknown."""
    grp, srv, zone = await _bind9(db_session)
    peer = await _peer(db_session, grp, served_serials=False)
    zone_id = zone.id
    await db_session.commit()
    await _report(client, db_session, peer, [("lab.example.test.", 2026101603)])
    await _report(client, db_session, srv, [("lab.example.test.", 2026101603)])
    assert await _last_serial(db_session, zone_id) == 2026101600


@pytest.mark.asyncio
async def test_a_disabled_server_does_not_hold_the_group(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    grp, srv, zone = await _bind9(db_session)
    await _peer(db_session, grp, is_enabled=False)
    zone_id = zone.id
    await db_session.commit()
    await _report(client, db_session, srv, [("lab.example.test.", 2026101603)])
    assert await _last_serial(db_session, zone_id) == 2026101603


@pytest.mark.asyncio
async def test_a_report_behind_the_adopted_serial_never_moves_it_back(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    grp, srv, zone = await _bind9(db_session)
    peer = await _peer(db_session, grp)
    zone_id = zone.id
    await db_session.commit()
    await _report(client, db_session, peer, [("lab.example.test.", 2026101603)])
    await _report(client, db_session, srv, [("lab.example.test.", 2026101603)])
    assert await _last_serial(db_session, zone_id) == 2026101603
    await _report(client, db_session, peer, [("lab.example.test.", 2026101601)])
    assert await _last_serial(db_session, zone_id) == 2026101603


@pytest.mark.asyncio
async def test_a_signed_bind9_zone_is_not_adopted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, srv, zone = await _bind9(db_session, dnssec_enabled=True)
    zone_id = zone.id
    await db_session.commit()
    await _report(client, db_session, srv, [("lab.example.test.", 2026101603)])
    assert await _last_serial(db_session, zone_id) == 2026101600
