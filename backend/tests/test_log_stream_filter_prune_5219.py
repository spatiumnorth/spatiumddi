"""A deleted group / server leaves a target's stream filter (#5219).

``log_stream_filters`` is JSONB with no foreign key. A filter naming only a
deleted group matched nothing, so the target forwarded none of that stream
while its Edit dialog read "none = all". The delete now takes the id out.
"""

from __future__ import annotations

import uuid
from typing import Any

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit_forward import AuditForwardTarget
from app.models.dhcp import DHCPServer, DHCPServerGroup
from app.models.dns import DNSServerGroup
from app.services.log_stream_forward import prune_filter_ids
from tests.test_log_stream_forward_4545 import _add_target, _admin


async def _filters(db: AsyncSession, t: AuditForwardTarget) -> Any:
    await db.refresh(t)
    return t.log_stream_filters


async def test_prune_keeps_other_ids_and_drops_an_emptied_key(db_session: AsyncSession) -> None:
    gone, kept = uuid.uuid4(), uuid.uuid4()
    only = await _add_target(db_session, log_stream_filters={"dhcp_server_group_ids": [str(gone)]})
    mixed = await _add_target(
        db_session,
        log_stream_filters={
            "dhcp_server_group_ids": [str(gone), str(kept)],
            "dns_rcodes": ["NXDOMAIN"],
        },
    )
    assert await prune_filter_ids(db_session, "dhcp_server_group_ids", [gone]) == 2
    await db_session.commit()
    assert await _filters(db_session, only) is None
    assert await _filters(db_session, mixed) == {
        "dhcp_server_group_ids": [str(kept)],
        "dns_rcodes": ["NXDOMAIN"],
    }


async def test_deleting_a_dns_group_prunes_target_filters(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    g = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(g)
    await db_session.flush()
    t = await _add_target(db_session, log_stream_filters={"dns_server_group_ids": [str(g.id)]})
    r = await client.delete(f"/api/v1/dns/groups/{g.id}", headers=h)
    assert r.status_code == 204, r.text
    assert await _filters(db_session, t) is None


async def test_deleting_a_dhcp_group_and_server_prunes_target_filters(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    g = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(g)
    await db_session.flush()
    srv = DHCPServer(
        name=f"kea-{uuid.uuid4().hex[:6]}",
        driver="kea",
        host="127.0.0.1",
        port=67,
        status="active",
        server_group_id=g.id,
    )
    db_session.add(srv)
    await db_session.flush()
    t = await _add_target(
        db_session,
        log_stream_filters={
            "dhcp_server_group_ids": [str(g.id)],
            "dhcp_server_ids": [str(srv.id)],
        },
    )
    r = await client.delete(f"/api/v1/dhcp/servers/{srv.id}", headers=h)
    assert r.status_code == 204, r.text
    assert await _filters(db_session, t) == {"dhcp_server_group_ids": [str(g.id)]}
    r = await client.delete(f"/api/v1/dhcp/server-groups/{g.id}", headers=h)
    assert r.status_code == 204, r.text
    assert await _filters(db_session, t) is None
