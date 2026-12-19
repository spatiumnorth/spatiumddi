"""#5510 — Kea's reclaimed copy of a lease has an empty host name; the
lease row keeps the last name it was seen with. A live lease's name still
follows the wire, and another client on the address does not inherit it."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPLease, DHCPServer
from tests.test_dhcp_hostname_to_ipam_sync_2269 import IP, MAC, _post, _seed


def _ev(state: str, hostname: str | None, mac: str = MAC) -> dict:
    end = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    return {
        "leases": [
            {
                "ip_address": IP,
                "mac_address": mac,
                "hostname": hostname,
                "state": state,
                "starts_at": datetime.now(UTC).isoformat(),
                "ends_at": end,
                "expires_at": end,
            }
        ]
    }


async def _leases(db: AsyncSession) -> list[DHCPLease]:
    db.expire_all()
    rows = (await db.execute(select(DHCPLease).where(DHCPLease.ip_address == IP))).scalars()
    return sorted(rows, key=lambda r: str(r.mac_address))


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["expired", "released"])
async def test_reclaim_with_empty_hostname_keeps_name(
    client: AsyncClient, db_session: AsyncSession, state: str
) -> None:
    server, _ = await _seed(db_session, "on_lease")
    await db_session.commit()
    await _post(client, server, _ev("active", "laptop-1"))
    await _post(client, server, _ev(state, None))
    (lease,) = await _leases(db_session)
    assert lease.state == state
    assert lease.hostname == "laptop-1"


@pytest.mark.asyncio
async def test_live_rename_and_new_client_do_not_inherit(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, _ = await _seed(db_session, "on_lease")
    server_id = server.id
    await db_session.commit()
    await _post(client, server, _ev("active", "laptop-1"))
    await _post(client, server, _ev("active", "laptop-2"))
    (lease,) = await _leases(db_session)
    assert lease.hostname == "laptop-2"
    server = await db_session.get(DHCPServer, server_id)
    await _post(client, server, _ev("expired", None))
    other = "aa:bb:cc:dd:ee:99"
    await _leases(db_session)
    server = await db_session.get(DHCPServer, server_id)
    await _post(client, server, _ev("active", None, mac=other))
    rows = {str(r.mac_address): r for r in await _leases(db_session)}
    assert rows[MAC].hostname == "laptop-2"
    assert not rows[other].hostname
