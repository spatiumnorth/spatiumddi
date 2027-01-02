"""#6504 — the audit rows of a request.

A failed approval is recorded as an error with its reason, and the summary is
plain words, not the preview's Markdown.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dns import DNSRecord
from app.services.approvals.service import _plain_text
from tests.test_portal_dns_provider_6490 import _approver, _record, _requester_hdr, _zone


async def _rows(db: AsyncSession, rid: str) -> dict[str, AuditLog]:
    rows = (await db.execute(select(AuditLog).where(AuditLog.resource_id == rid))).scalars()
    return {r.action: r for r in rows}


@pytest.mark.asyncio
async def test_failed_approval_is_an_error_and_the_summary_is_plain(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    zone = await _zone(db_session, "bind9")
    hdr = await _requester_hdr(db_session)
    appr = await _approver(db_session)
    made = await client.post("/api/v1/requests", headers=hdr, json=_record(zone))
    assert made.status_code == 201, made.text
    rid = made.json()["id"]
    # Someone else creates the same record first.
    db_session.add(
        DNSRecord(
            zone_id=zone.id,
            name="app",
            fqdn=f"app.{zone.name}",
            record_type="A",
            value="192.0.2.11",
        )
    )
    await db_session.commit()

    done = await client.post(f"/api/v1/requests/{rid}/approve", headers=appr, json={})
    assert done.json()["state"] == "failed", done.text

    rows = await _rows(db_session, rid)
    assert rows["failed"].result == "error"
    assert "identical" in (rows["failed"].error_detail or "")
    assert rows["requested"].result == "success"
    for row in rows.values():
        assert "**" not in row.resource_display and "`" not in row.resource_display
        assert row.resource_display.startswith("Create A record app in zone")


def test_plain_text_keeps_what_is_inside_a_code_span() -> None:
    assert _plain_text("Create **A** record `**.x`, value=`a*b`") == (
        "Create A record **.x, value=a*b"
    )
