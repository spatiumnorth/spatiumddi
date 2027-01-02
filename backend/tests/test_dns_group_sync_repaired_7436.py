"""#7436 — the group's Sync with Servers reports the records it repaired.

The job kept only the zones that failed and counted no repairs, so a run that
repaired damaged rows read like one in which nothing was wrong.
"""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns import windows
from app.models.audit import AuditLog
from tests.dns_sync_job_helpers import sync_and_wait
from tests.test_dns_sync_server_1697 import _admin_headers
from tests.test_windows_damaged_rows_6168 import (
    DAMAGED,
    ON_WINDOWS,
    ZONE,
    _Windows,
    _zone,
    win,  # noqa: F401 — fixture
)


async def test_group_sync_reports_and_audits_repaired_records(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    win: _Windows,  # noqa: F811
) -> None:
    async def _zones(self: Any, server: Any) -> list[dict[str, Any]]:
        return [{"name": ZONE, "zone_type": "primary"}]

    monkeypatch.setattr(windows.WindowsDNSDriver, "pull_zones_from_server", _zones)
    zone = await _zone(db_session, DAMAGED)
    headers = await _admin_headers(db_session)
    await db_session.commit()
    win.records = ON_WINDOWS
    url = f"/api/v1/dns/groups/{zone.group_id}/sync-with-servers"

    job = await sync_and_wait(client, monkeypatch, url, headers)

    assert job["status"] == "succeeded", job
    assert job["total_repaired"] == 5
    (srv,) = job["result"]["servers"]
    assert srv["result"]["total_repaired"] == 5
    assert srv["result"]["failed_items"] == []
    assert srv["result"]["repaired_items_total"] == 1
    (item,) = srv["result"]["repaired_items"]
    assert (item["zone"], item["repaired"]) == (ZONE.rstrip("."), 5)
    for action in ("dns.group.sync_with_servers", "dns.server.sync_from_server"):
        db_session.expire_all()
        row = await db_session.scalar(select(AuditLog).where(AuditLog.action == action))
        assert row is not None and row.new_value["total_repaired"] == 5, action

    # Nothing is left to repair: the next run lists no zone for it.
    job = await sync_and_wait(client, monkeypatch, url, headers)
    (srv,) = job["result"]["servers"]
    assert (job["total_repaired"], srv["result"]["repaired_items"]) == (0, [])
