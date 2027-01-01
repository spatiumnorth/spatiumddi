"""A deleted group / server leaves a target's stream filter (#5219).

``log_stream_filters`` is JSONB with no foreign key. A filter naming only a
deleted group matched nothing, so the target forwarded none of that stream
while its Edit dialog read "none = all". The delete now takes the id out,
and when that empties a list it turns the stream off instead of widening it
to every entry (a collector sent one group's queries must not start getting
all of them because the group was retired).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.audit_forward import AuditForwardTarget
from app.models.auth import User
from app.models.dhcp import DHCPServer, DHCPServerGroup
from app.models.dns import DNSServer, DNSServerGroup
from app.services.appliance.dns_group_move import retire_stale_engine_rows
from app.services.log_stream_forward import accepts, prune_filter_ids
from app.tasks.dns_server_removal import remove_server_with_session
from tests.test_appliance_delete_dependents import finish_removals
from tests.test_dns_server_group_move import _fleet_appliance_roles, _group, _server
from tests.test_log_stream_forward_4545 import _add_target, _admin


async def _filters(db: AsyncSession, t: AuditForwardTarget) -> Any:
    await db.refresh(t)
    return t.log_stream_filters


async def _target_audits(db: AsyncSession, t: AuditForwardTarget) -> list[AuditLog]:
    rows = await db.execute(
        select(AuditLog).where(
            AuditLog.resource_type == "audit_forward_target",
            AuditLog.resource_id == str(t.id),
            AuditLog.action == "update",
        )
    )
    return list(rows.scalars().all())


def _snap(t: AuditForwardTarget) -> dict[str, Any]:
    return {
        "stream_dns_query_log": t.stream_dns_query_log,
        "stream_dhcp_activity_log": t.stream_dhcp_activity_log,
        "log_stream_filters": t.log_stream_filters,
        "dns_query_sample_percent": 100,
    }


async def test_prune_keeps_other_ids_and_drops_an_emptied_key(db_session: AsyncSession) -> None:
    gone, kept = uuid.uuid4(), uuid.uuid4()
    only = await _add_target(
        db_session,
        stream_dhcp_activity_log=True,
        log_stream_filters={"dhcp_server_group_ids": [str(gone)]},
    )
    mixed = await _add_target(
        db_session,
        stream_dhcp_activity_log=True,
        log_stream_filters={
            "dhcp_server_group_ids": [str(gone), str(kept)],
            "dns_rcodes": ["NXDOMAIN"],
        },
    )
    assert await prune_filter_ids(db_session, "dhcp_server_group_ids", [gone]) == 2
    await db_session.commit()
    assert await _filters(db_session, only) is None
    # The emptied filter does not widen: the stream is off, so an entry from
    # any other group is still not forwarded.
    assert only.stream_dhcp_activity_log is False
    other = {"stream": "dhcp_activity_log", "server_group_id": str(uuid.uuid4())}
    assert not accepts(_snap(only), other)
    (row,) = await _target_audits(db_session, only)
    assert row.old_value["stream_dhcp_activity_log"] is True
    assert row.new_value["stream_dhcp_activity_log"] is False
    assert "turned off" in row.new_value["reason"]

    assert await _filters(db_session, mixed) == {
        "dhcp_server_group_ids": [str(kept)],
        "dns_rcodes": ["NXDOMAIN"],
    }
    assert mixed.stream_dhcp_activity_log is True
    (row,) = await _target_audits(db_session, mixed)
    assert "turned off" not in row.new_value["reason"]


async def test_emptying_a_server_list_does_not_widen_to_the_group(
    db_session: AsyncSession,
) -> None:
    """Filter = group G and server S. Dropping S alone would forward every
    server of G; the stream goes off instead, the group filter stays."""
    g, s = uuid.uuid4(), uuid.uuid4()
    t = await _add_target(
        db_session,
        stream_dns_query_log=True,
        stream_dhcp_activity_log=True,
        log_stream_filters={"dns_server_group_ids": [str(g)], "dns_server_ids": [str(s)]},
    )
    assert await prune_filter_ids(db_session, "dns_server_ids", [s]) == 1
    await db_session.commit()
    assert await _filters(db_session, t) == {"dns_server_group_ids": [str(g)]}
    assert t.stream_dns_query_log is False
    assert t.stream_dhcp_activity_log is True  # the other stream is untouched
    sibling = {"stream": "dns_query_log", "server_group_id": str(g), "server_id": "x"}
    assert not accepts(_snap(t), sibling)


async def test_deleting_a_dns_group_prunes_target_filters(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    g = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(g)
    await db_session.flush()
    t = await _add_target(
        db_session,
        stream_dns_query_log=True,
        log_stream_filters={"dns_server_group_ids": [str(g.id)]},
    )
    r = await client.delete(f"/api/v1/dns/groups/{g.id}", headers=h)
    assert r.status_code == 204, r.text
    assert await _filters(db_session, t) is None
    assert t.stream_dns_query_log is False
    (row,) = await _target_audits(db_session, t)
    assert g.name in row.new_value["reason"]
    assert row.user_id is not None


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
        stream_dhcp_activity_log=True,
        log_stream_filters={
            "dhcp_server_group_ids": [str(g.id)],
            "dhcp_server_ids": [str(srv.id), str(uuid.uuid4())],
        },
    )
    keep = t.log_stream_filters["dhcp_server_ids"][1]
    r = await client.delete(f"/api/v1/dhcp/servers/{srv.id}", headers=h)
    assert r.status_code == 202, r.text
    await finish_removals(db_session)
    assert await _filters(db_session, t) == {
        "dhcp_server_group_ids": [str(g.id)],
        "dhcp_server_ids": [keep],
    }
    assert t.stream_dhcp_activity_log is True
    r = await client.delete(f"/api/v1/dhcp/server-groups/{g.id}", headers=h)
    assert r.status_code == 204, r.text
    assert await _filters(db_session, t) == {"dhcp_server_ids": [keep]}
    assert t.stream_dhcp_activity_log is False
    assert len(await _target_audits(db_session, t)) == 2


async def test_dns_server_removal_task_prunes_target_filters(db_session: AsyncSession) -> None:
    g = await _group(db_session, f"g-{uuid.uuid4().hex[:6]}")
    srv = await _server(db_session, g, "ns-gone")
    srv.removing_at = datetime.now(UTC)
    await db_session.commit()
    t = await _add_target(
        db_session,
        stream_dns_query_log=True,
        log_stream_filters={"dns_server_ids": [str(srv.id)]},
    )
    sid = srv.id
    assert (await remove_server_with_session(db_session, sid))["status"] == "removed"
    assert await db_session.get(DNSServer, sid) is None
    assert await _filters(db_session, t) is None
    assert t.stream_dns_query_log is False
    (row,) = await _target_audits(db_session, t)
    assert row.user_display_name == "<system>"
    assert "ns-gone" in row.new_value["reason"]


async def test_retired_stale_engine_row_prunes_target_filters(db_session: AsyncSession) -> None:
    user = User(
        username=f"u{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.com",
        display_name="root",
        hashed_password="x",
        is_superadmin=True,
    )
    db_session.add(user)
    g = await _group(db_session, f"g-{uuid.uuid4().hex[:6]}")
    appliance = await _fleet_appliance_roles(db_session, g, ["dns-technitium"])
    dead = await _server(db_session, g, "seed", appliance_id=appliance.id)
    await db_session.commit()
    t = await _add_target(
        db_session,
        stream_dns_query_log=True,
        log_stream_filters={"dns_server_ids": [str(dead.id), str(uuid.uuid4())]},
    )
    keep = t.log_stream_filters["dns_server_ids"][1]
    assert await retire_stale_engine_rows(db_session, appliance, g, user) == ["seed"]
    await db_session.commit()
    assert await _filters(db_session, t) == {"dns_server_ids": [keep]}
    assert t.stream_dns_query_log is True
    (row,) = await _target_audits(db_session, t)
    assert row.user_id == user.id
