"""Deleting a forward, stub or secondary zone leaves a primary zone with records
on a Windows server (#7388).

``_Windows`` stands in for the server: it takes the delete script as PowerShell
would read its guards, and keeps the zone when the script asks it to.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns import windows
from app.models.audit import AuditLog
from app.models.dns import DNSZone

from .test_dns_windows_unread_6171 import _group, _token, _windows_server


class _Windows:
    def __init__(self, records: int) -> None:
        self.records = records
        self.deleted = False

    def run(self, server: Any, creds: Any, script: str) -> str:
        if "Remove-DnsServerZone" not in script:
            return ""
        if "$own.Count -gt 0" in script and self.records:
            name = re.search(r"Get-DnsServerZone -Name '([^']+)'", script)
            assert name
            return f"zone '{name[1]}' was left on server: it is a primary zone there"
        self.deleted = True
        return "zone deleted"


def _serve(monkeypatch: pytest.MonkeyPatch, records: int) -> _Windows:
    server = _Windows(records)
    monkeypatch.setattr(windows, "_load_credentials", lambda s: {})
    monkeypatch.setattr(windows, "_run_ps", server.run)
    return server


@pytest.mark.parametrize("kind", ["forward", "stub", "secondary"])
def test_delete_asks_for_records_unless_the_zone_is_primary(kind: str) -> None:
    script = windows._ps_apply_zone(DNSZone(name="z.test.", zone_type=kind), "delete")
    assert script.index("Get-DnsServerResourceRecord") < script.index("Remove-DnsServerZone")
    assert "@('SOA', 'NS') -contains $_.RecordType" in script
    assert "$own.Count -gt 0" in script
    primary = windows._ps_apply_zone(DNSZone(name="z.test.", zone_type="primary"), "delete")
    assert "Get-DnsServerResourceRecord" not in primary


async def _zone(db: AsyncSession, zone_type: str, *, trashed_days: int | None = None) -> Any:
    group = await _group(db)
    await _windows_server(db, group)
    zone = DNSZone(group_id=group.id, name="branch.example.com.", zone_type=zone_type)
    if trashed_days is not None:
        zone.deleted_at = datetime.now(UTC) - timedelta(days=trashed_days)
    db.add(zone)
    await db.flush()
    await db.commit()
    return zone


@pytest.mark.parametrize("kind", ["forward", "stub", "secondary"])
async def test_permanent_delete_leaves_the_zone_and_says_so(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    server = _serve(monkeypatch, records=5)
    headers = {"Authorization": f"Bearer {await _token(db_session)}"}
    zone = await _zone(db_session, kind)
    r = await client.delete(
        f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}?permanent=true", headers=headers
    )
    assert r.status_code == 204, r.text
    assert not server.deleted
    assert (
        "dc1: zone 'branch.example.com' was left on server" in r.headers["x-provider-copies-kept"]
    )


async def test_trash_delete_and_purge_leave_the_zone(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.tasks.trash_purge import _purge_dns_zones

    server = _serve(monkeypatch, records=5)
    headers = {"Authorization": f"Bearer {await _token(db_session)}"}
    zone = await _zone(db_session, "forward", trashed_days=1)
    r = await client.delete(f"/api/v1/admin/trash/dns_zone/{zone.id}", headers=headers)
    assert r.status_code == 204, r.text
    assert "was left on server" in r.headers["x-provider-copies-kept"]

    old = await _zone(db_session, "forward", trashed_days=40)
    old_id = str(old.id)
    purged, skipped = await _purge_dns_zones(db_session, datetime.now(UTC) - timedelta(days=30))
    await db_session.commit()
    assert (purged, skipped) == (1, 0)
    assert not server.deleted
    rows = await db_session.scalars(select(AuditLog).where(AuditLog.resource_id == old_id))
    (note,) = [n for row in rows for n in (row.new_value or {}).get("provider_copies_kept", [])]
    assert note.startswith("dc1: zone 'branch.example.com' was left on server")


@pytest.mark.parametrize(("kind", "records"), [("forward", 0), ("primary", 5)])
async def test_an_empty_or_own_zone_still_goes(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    records: int,
) -> None:
    server = _serve(monkeypatch, records=records)
    headers = {"Authorization": f"Bearer {await _token(db_session)}"}
    zone = await _zone(db_session, kind)
    r = await client.delete(
        f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}?permanent=true", headers=headers
    )
    assert r.status_code == 204, r.text
    assert server.deleted
    assert "x-provider-copies-kept" not in r.headers


async def test_a_delete_held_for_a_server_that_is_off_keeps_the_kind(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.models.dns import DNSRecordOp, DNSServer
    from app.services.dns.agentless_held import ZONE_DELETE, send_zone_delete

    server = _serve(monkeypatch, records=5)
    headers = {"Authorization": f"Bearer {await _token(db_session)}"}
    zone = await _zone(db_session, "forward")
    dc = await db_session.scalar(select(DNSServer).where(DNSServer.group_id == zone.group_id))
    assert dc is not None
    dc.is_enabled = False
    await db_session.commit()
    r = await client.delete(
        f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}?permanent=true", headers=headers
    )
    assert r.status_code == 204, r.text
    op = await db_session.scalar(select(DNSRecordOp).where(DNSRecordOp.op == ZONE_DELETE))
    assert op is not None
    dc.is_enabled = True
    op.state = "in_flight"
    op_id = op.id
    await db_session.commit()
    assert await send_zone_delete(db_session.bind, op_id) is None
    assert not server.deleted
    rows = await db_session.scalars(select(AuditLog).where(AuditLog.resource_id == str(op_id)))
    assert [r.new_value["provider_copies_kept"][0][:4] for r in rows if r.new_value] == ["dc1:"]
