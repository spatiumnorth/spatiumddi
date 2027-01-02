"""#6503 — an approved request is not recorded as an AI's change."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.services.ai.operations import _provenance
from tests.test_portal_dns_provider_6490 import _approver, _record, _requester_hdr, _zone


@pytest.mark.asyncio
async def test_approved_record_is_recorded_as_a_request(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    zone = await _zone(db_session, "bind9")
    hdr = await _requester_hdr(db_session)
    appr = await _approver(db_session)
    made = await client.post("/api/v1/requests", headers=hdr, json=_record(zone))
    rid = made.json()["id"]
    done = await client.post(f"/api/v1/requests/{rid}/approve", headers=appr, json={})
    assert done.json()["state"] == "executed", done.text

    row = (
        await db_session.execute(select(AuditLog).where(AuditLog.resource_type == "dns_record"))
    ).scalar_one()
    assert row.new_value["via"] == "request"
    assert row.new_value["request_id"] == rid
    # Outside a request the operation is the Copilot's, as before.
    assert _provenance() == {"via": "ai_proposal"}
