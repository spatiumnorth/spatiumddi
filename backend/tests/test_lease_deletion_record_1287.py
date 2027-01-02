"""#1287 — a Kea memfile deletion record never creates or rewrites a lease.

``lease4-del`` makes Kea append the lease once more with ``valid_lifetime`` 0
and ``expire`` = the lease's last-client-time (its START). The agent ships it
flagged ``deleted``; read as an ordinary event it re-created the lease the
re-provision commit had just removed, and for a listed lease rewrote
``starts_at`` / ``ends_at`` with the start time.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPLease
from tests.test_dhcp_lease_peer_guard import (  # noqa: F401
    IP,
    MAC,
    _lease,
    _pair,
    _post_events,
    ddns,
)


def _deletion() -> dict[str, Any]:
    return {
        "ip_address": IP,
        "mac_address": MAC,
        "state": "expired",
        "deleted": True,
        # What the agent sends for a deletion row: no times.
        "starts_at": None,
        "ends_at": None,
        "expires_at": None,
    }


@pytest.mark.asyncio
@pytest.mark.usefixtures("ddns")
async def test_deletion_record_creates_no_lease(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    a, _b, _scope, _subnet, _mirror = await _pair(db_session, driver="kea")
    await db_session.commit()
    a_id = a.id
    await _post_events(client, db_session, a, [_deletion()])
    rows = (await db_session.execute(select(DHCPLease).where(DHCPLease.server_id == a_id))).all()
    assert rows == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("ddns")
async def test_deletion_record_retires_listed_lease_without_touching_start(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    a, _b, scope, _subnet, _mirror = await _pair(db_session, driver="kea")
    start = datetime.now(UTC) - timedelta(minutes=30)
    db_session.add(
        _lease(a, scope, starts_at=start, ends_at=datetime.now(UTC) + timedelta(hours=1))
    )
    await db_session.commit()
    a_id = a.id
    await _post_events(client, db_session, a, [_deletion()])
    db_session.expunge_all()
    lease = (
        await db_session.execute(select(DHCPLease).where(DHCPLease.server_id == a_id))
    ).scalar_one()
    assert lease.state == "expired"
    assert lease.starts_at is not None and abs(lease.starts_at - start) < timedelta(seconds=1)
    assert lease.ends_at is not None and lease.ends_at >= lease.starts_at
    assert lease.ends_at <= datetime.now(UTC)
