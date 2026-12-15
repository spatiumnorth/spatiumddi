"""#5614: a forced permanent subnet delete audits each LIVE DHCP scope it takes.

The scopes in the Trash already got a ``delete dhcp_scope`` row (#4871); a live
scope, the common case, left only the subnet's own row, which names nothing of
the scope, its pools, reservations or leases that went with it.

Block / space permanent deletes refuse while any subnet remains (#4871) and a
Trash purge refuses while a live child remains, so the API subnet delete (which
the copilot ``delete_subnet`` operation shares) is the one path that cascades a
live scope.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dhcp import (
    DHCPLease,
    DHCPPool,
    DHCPScope,
    DHCPServer,
    DHCPServerGroup,
    DHCPStaticAssignment,
)
from tests.test_approval_workflows import _auth, _subnet, _user


async def _scope(
    db: AsyncSession, subnet_id: uuid.UUID, name: str, base: int, *, leases: int
) -> tuple[DHCPScope, DHCPServerGroup]:
    group = DHCPServerGroup(name=f"g-{name}")
    db.add(group)
    await db.flush()
    server = DHCPServer(name=f"s-{name}", driver="kea", host="127.0.0.1", server_group_id=group.id)
    scope = DHCPScope(group_id=group.id, subnet_id=subnet_id, name=name, address_family="ipv4")
    db.add_all([server, scope])
    await db.flush()
    db.add(
        DHCPPool(
            scope_id=scope.id,
            name="p",
            start_ip=f"10.0.5.{base}",
            end_ip=f"10.0.5.{base + 9}",
        )
    )
    db.add(
        DHCPStaticAssignment(
            scope_id=scope.id,
            ip_address=f"10.0.5.{base + 20}",
            mac_address=f"02:00:00:56:14:{base:02x}",
            hostname=f"r{base}",
        )
    )
    for n in range(leases):
        db.add(
            DHCPLease(
                server_id=server.id,
                scope_id=scope.id,
                ip_address=f"10.0.5.{base + n}",
                mac_address=f"aa:bb:cc:56:14:{base + n:02x}",
                state="active",
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
        )
    await db.flush()
    return scope, group


async def _rows(db: AsyncSession, resource_type: str) -> list[AuditLog]:
    return list(
        (await db.execute(select(AuditLog).where(AuditLog.resource_type == resource_type)))
        .scalars()
        .all()
    )


async def _force_delete(client: AsyncClient, db: AsyncSession, subnet_id: uuid.UUID) -> None:
    _, token = await _user(db, name="su", superadmin=True)
    r = await client.delete(
        f"/api/v1/ipam/subnets/{subnet_id}?permanent=true&force=true", headers=_auth(token)
    )
    assert r.status_code == 204, r.text


@pytest.mark.asyncio
async def test_two_live_scopes_each_get_an_audit_row(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    woken: list[str] = []
    import app.core.agent_wake as agent_wake

    monkeypatch.setattr(agent_wake, "collect_wake", lambda *ch: woken.extend(ch))

    subnet = await _subnet(db_session)
    a, ga = await _scope(db_session, subnet.id, "scope-a", 10, leases=2)
    b, gb = await _scope(db_session, subnet.id, "scope-b", 100, leases=0)
    await db_session.commit()
    ids = {str(a.id): "scope-a", str(b.id): "scope-b"}

    await _force_delete(client, db_session, subnet.id)

    rows = await _rows(db_session, "dhcp_scope")
    assert {r.resource_id: r.action for r in rows} == {i: "delete" for i in ids}
    by_id = {r.resource_id: r for r in rows}
    for sid, name in ids.items():
        old = by_id[sid].old_value
        assert by_id[sid].resource_display == name
        assert old["name"] == name
        assert old["subnet_id"] == str(subnet.id)
        assert "10.0.5.0/24" in old["subnet"]
        assert old["pools_removed"] == 1
        assert old["reservations_removed"] == 1
    assert by_id[str(a.id)].old_value["leases_removed"] == 2
    assert by_id[str(b.id)].old_value["leases_removed"] == 0
    assert len(await _rows(db_session, "subnet")) == 1
    # Both groups' agents are woken, not only the ConfigOp queued.
    from app.core.agent_wake import dhcp_group_channel

    assert {dhcp_group_channel(ga.id), dhcp_group_channel(gb.id)} <= set(woken)


@pytest.mark.asyncio
async def test_subnet_without_scopes_writes_only_its_own_row(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    subnet = await _subnet(db_session)
    await db_session.commit()

    await _force_delete(client, db_session, subnet.id)

    assert await _rows(db_session, "dhcp_scope") == []
    assert len(await _rows(db_session, "subnet")) == 1
