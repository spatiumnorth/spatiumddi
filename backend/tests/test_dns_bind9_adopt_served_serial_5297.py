"""A single BIND9 server's later served serial is adopted (#5297).

named numbers every RFC 2136 update that carries no later SOA itself, so a
change that still reaches it in several updates is served past the control
plane's serial, with no free serial between them to set explicitly. The zone
state report moves ``last_serial`` up to what the only server in the group
serves; with a second server it does not, since that one would read behind.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dns import DNSServer
from tests.test_dns_agent_zone_state_1408 import _report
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


@pytest.mark.asyncio
async def test_a_group_with_a_second_enabled_server_is_not_adopted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    grp, srv, zone = await _bind9(db_session)
    db_session.add(
        DNSServer(
            group_id=grp.id,
            name=f"ns2-{uuid.uuid4().hex[:6]}",
            driver="bind9",
            host="10.0.0.54",
            port=53,
        )
    )
    zone_id = zone.id
    await db_session.commit()
    await _report(client, db_session, srv, [("lab.example.test.", 2026101603)])
    assert await _last_serial(db_session, zone_id) == 2026101600


@pytest.mark.asyncio
async def test_a_signed_bind9_zone_is_not_adopted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, srv, zone = await _bind9(db_session, dnssec_enabled=True)
    zone_id = zone.id
    await db_session.commit()
    await _report(client, db_session, srv, [("lab.example.test.", 2026101603)])
    assert await _last_serial(db_session, zone_id) == 2026101600
