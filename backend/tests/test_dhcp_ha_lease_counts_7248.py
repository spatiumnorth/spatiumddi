"""#7248 — a lease reported by both peers of a DHCP HA pair is counted once, and
the same private address in another group or scope is still its own lease."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alerts import AlertEvent, AlertRule
from app.models.audit import AuditLog
from app.models.dhcp import DHCPLease, DHCPScope, DHCPServer, DHCPServerGroup
from app.services import alerts as alerts_svc
from app.services.ai import operations_risky
from app.tasks.ai_digest import _gather_activity

from .test_small_fixes_1_1_2 import _admin, _subnet

pytestmark = pytest.mark.asyncio


async def _pair(db: AsyncSession, **subnet_fields: str) -> tuple[DHCPScope, list[DHCPServer]]:
    subnet = await _subnet(db, **subnet_fields)
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:8]}")
    db.add(group)
    await db.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, name="sc")
    servers = [
        DHCPServer(
            server_group_id=group.id, name=f"kea{uuid.uuid4().hex[:6]}", driver="kea", host=h
        )
        for h in ("192.0.2.1", "192.0.2.2")
    ]
    db.add_all([scope, *servers])
    await db.flush()
    return scope, servers


def _leases(scope: DHCPScope, servers: list[DHCPServer], count: int) -> list[DHCPLease]:
    now = datetime.now(UTC)
    return [
        DHCPLease(
            server_id=server.id,
            scope_id=scope.id,
            ip_address=f"10.66.0.{i}",
            mac_address=f"02:00:00:00:00:{i:02x}",
            state="active",
            starts_at=now - timedelta(minutes=5),
            expires_at=now + timedelta(hours=1),
        )
        for i in range(1, count + 1)
        for server in servers
    ]


async def test_the_voice_alert_counts_a_pair_s_leases_once(db_session: AsyncSession) -> None:
    scope, servers = await _pair(db_session, subnet_role="voice")
    db_session.add_all(_leases(scope, servers, 7))
    db_session.add(
        AlertRule(
            name="voice",
            rule_type="voice_lease_count_below",
            severity="warning",
            enabled=True,
            threshold_percent=10,
        )
    )
    await db_session.commit()

    await alerts_svc.evaluate_all(db_session)

    event = (await db_session.execute(select(AlertEvent))).scalar_one()
    assert "has 7 active lease(s)" in event.message


async def test_the_digest_keeps_groups_and_scopes_apart(db_session: AsyncSession) -> None:
    scope, servers = await _pair(db_session)
    other_scope, other_servers = await _pair(db_session)  # same addresses, another space
    db_session.add_all(_leases(scope, servers, 3))
    db_session.add_all(_leases(other_scope, other_servers[:1], 2))
    await db_session.flush()

    now = datetime.now(UTC)
    rollup = await _gather_activity(db_session, since=now - timedelta(days=1), until=now)

    assert rollup["dhcp"] == {"active_leases": 5, "granted_in_window": 5}


@pytest.mark.parametrize("permanent", [False, True])
async def test_a_deleted_scope_s_audit_row_counts_addresses(
    db_session: AsyncSession, permanent: bool
) -> None:
    user, _ = await _admin(db_session)
    scope, servers = await _pair(db_session)
    db_session.add_all(_leases(scope, servers, 7))
    await db_session.commit()

    await operations_risky._apply_delete_scope(
        db_session,
        user,
        operations_risky.DeleteScopeArgs(scope_id=scope.id, permanent=permanent),
    )

    action = "delete" if permanent else "soft_delete"
    row = (
        await db_session.execute(
            select(AuditLog).where(
                AuditLog.action == action, AuditLog.resource_type == "dhcp_scope"
            )
        )
    ).scalar_one()
    assert row.old_value["leases_removed"] == 7
