"""One lease the database cannot store does not cost the batch (#6280).

A power cut leaves zero bytes in Kea's lease file, and an agent without the
fix sends them on as part of the address. The whole batch answered 422, and
the agent drops a refused batch.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.test_dhcpv6_lease_ingest import _leases, _post, _seed, _v6


def _v4(ip: str, **over: Any) -> dict[str, Any]:
    end = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    ev: dict[str, Any] = {
        "ip_address": ip,
        "mac_address": "bc:24:11:41:b7:45",
        "state": "active",
        "ends_at": end,
        "expires_at": end,
    }
    ev.update(over)
    return ev


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad",
    [
        _v4("\0" * 40 + "10.71.1.9"),
        _v4("10.71.1.9" + "\0" * 40),
        _v4("10.71.1"),
        _v4("fe80::1%eth0", duid="00:01:00:01:aa:bb"),
        _v4("10.71.1.9", mac_address="aa:bb"),
        _v4("10.71.1.9", client_id="a\0b"),
        # No MAC: the model used to take this v6 address for a v4 one and
        # refuse the batch before the handler saw it.
        _v6("\0" * 40 + "2001:db8:83::9"),
        # A torn DUID: its validator used to refuse the whole batch.
        _v6("2001:db8:83::9", duid="00:01\0\0\0"),
    ],
    ids=["zeros-first", "zeros-last", "short", "zone-id", "mac", "client-id", "v6-no-mac", "duid"],
)
async def test_the_other_leases_of_the_batch_are_stored(
    client: AsyncClient, db_session: AsyncSession, bad: dict[str, Any]
) -> None:
    server, _s6, _s4 = await _seed(db_session)
    await db_session.commit()

    resp = await _post(client, server, _v4("10.71.1.5"), bad, _v4("10.71.1.6"))

    assert resp.status_code == 200, resp.text
    assert (resp.json()["upserted"], resp.json()["skipped"]) == (2, 1)
    assert await _leases(db_session, "10.71.1.5")
    assert await _leases(db_session, "10.71.1.6")


@pytest.mark.asyncio
async def test_a_v6_lease_with_an_unstorable_mac_is_stored_without_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, _s6, _s4 = await _seed(db_session)
    await db_session.commit()

    infiniband = ":".join(["ab"] * 20)
    resp = await _post(client, server, _v6("2001:db8:83::9", mac_address=infiniband))

    assert resp.status_code == 200, resp.text
    assert (resp.json()["upserted"], resp.json()["skipped"]) == (1, 0)
    (lease,) = await _leases(db_session, "2001:db8:83::9")
    assert lease.mac_address is None


@pytest.mark.asyncio
async def test_a_batch_with_nothing_readable_is_not_a_success(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, _s6, _s4 = await _seed(db_session)
    await db_session.commit()

    resp = await _post(client, server, _v4("\0\0\x0010.71.1.9"))

    assert resp.status_code == 422, resp.text
    # CPPoster retries a 422 that names ``batch_id`` without it.
    assert "batch_id" not in resp.text


@pytest.mark.asyncio
async def test_an_unknown_key_still_refuses_the_batch(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, _s6, _s4 = await _seed(db_session)
    await db_session.commit()
    from app.api.v1.dhcp.agents import _auth_agent
    from app.main import app

    app.dependency_overrides[_auth_agent] = lambda: (server, {})
    try:
        resp = await client.post("/api/v1/dhcp/agents/lease-events", json={"events": []})
    finally:
        app.dependency_overrides.pop(_auth_agent, None)
    assert resp.status_code == 422
