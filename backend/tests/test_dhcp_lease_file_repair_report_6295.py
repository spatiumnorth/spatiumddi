"""The DHCP agent's report of a repaired lease file lands in the audit log (#6295)."""

from __future__ import annotations

import uuid

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dhcp import DHCPServer, DHCPServerGroup
from app.services.dhcp import agent_token as dhcp_tokens


async def _agent(db: AsyncSession) -> tuple[DHCPServer, dict[str, str]]:
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:8]}")
    db.add(group)
    await db.flush()
    server = DHCPServer(
        name=f"kea-{uuid.uuid4().hex[:6]}",
        driver="kea",
        host="10.0.0.1",
        port=67,
        server_group_id=group.id,
        agent_id=uuid.uuid4(),
        agent_registered=True,
        agent_approved=True,
        agent_fingerprint="fp",
    )
    db.add(server)
    await db.flush()
    token, _ = dhcp_tokens.mint_agent_token(str(server.id), str(server.agent_id), "fp")
    server.agent_token_hash = dhcp_tokens.hash_token(token)
    await db.commit()
    return server, {"Authorization": f"Bearer {token}"}


async def test_a_repair_is_written_to_the_audit_log(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, headers = await _agent(db_session)
    report = {
        "id": "abc",
        "at": "2026-12-23T10:00:00Z",
        "family": 4,
        "file": "kea-leases4.csv",
        "problem": "bad_header",
        "rows_kept": 12,
        "rows_dropped": 2,
        "zero_bytes": 4096,
        "kept_as": "kea-leases4.csv.damaged-20261223T100000.000000000Z",
    }
    resp = await client.post(
        "/api/v1/dhcp/agents/heartbeat", headers=headers, json={"lease_repairs": [report]}
    )
    assert resp.status_code == 200, resp.text
    # A later heartbeat without it adds nothing.
    assert (
        await client.post("/api/v1/dhcp/agents/heartbeat", headers=headers, json={})
    ).status_code == 200

    rows = (
        (
            await db_session.execute(
                select(AuditLog).where(AuditLog.action == "dhcp.agent.lease_file_repaired")
            )
        )
        .scalars()
        .all()
    )
    [row] = rows
    assert row.resource_id == str(server.id) and row.resource_display == server.name
    assert row.new_value["rows_kept"] == 12 and row.new_value["rows_dropped"] == 2
    assert row.new_value["kept_as"] == report["kept_as"]
