"""A DNS or DHCP agent server held for approval may register, poll its config
and heartbeat. Every other agent route refuses it with 425, so nothing it
reports is stored until it is approved; and the control plane queues nothing
for it meanwhile."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dhcp import agents as dhcp_agents
from app.api.v1.dns import agents as dns_agents
from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dhcp import DHCPConfigOp, DHCPLease, DHCPServer, DHCPServerGroup
from app.models.dns import DNSRecordOp, DNSServer, DNSServerGroup, DNSZone
from app.services.dhcp import agent_token as dhcp_token
from app.services.dns import agent_token as dns_token
from app.services.dns.ingest import _enabled_agent_peers
from app.services.dns.record_ops import enqueue_agent_record_ops, enqueue_record_op

#: What a held server may still call.
OPEN_WHILE_HELD = {"/agents/register", "/agents/config", "/agents/heartbeat"}


def _other_routes() -> list[tuple[str, str, str]]:
    """(family, method, path) of every other DNS and DHCP agent route, so a
    route added later is covered without anyone remembering to list it.
    A path parameter is filled with a fixed value, so the test ids are the
    same in every process."""
    out = []
    for family, module in (("dns", dns_agents), ("dhcp", dhcp_agents)):
        for route in module.router.routes:
            if route.path in OPEN_WHILE_HELD:  # type: ignore[attr-defined]
                continue
            path = route.path.replace("{op_id}", str(uuid.UUID(int=0)))  # type: ignore[attr-defined]
            for method in sorted(route.methods):  # type: ignore[attr-defined]
                out.append((family, method, f"/api/v1/{family}{path}"))
    return out


async def _dns_server(
    db: AsyncSession, group: DNSServerGroup, *, held: bool, primary: bool = False
) -> tuple[DNSServer, dict[str, str]]:
    server = DNSServer(
        group_id=group.id,
        driver="bind9",
        host="10.0.0.1",
        name=f"ns-{uuid.uuid4().hex[:6]}",
        is_primary=primary,
        is_enabled=True,
        agent_id=uuid.uuid4(),
        agent_fingerprint="fp",
        pending_approval=held,
    )
    db.add(server)
    await db.flush()
    token, _ = dns_token.mint_agent_token(str(server.id), str(server.agent_id), "fp")
    server.agent_jwt_hash = dns_token.hash_token(token)
    await db.flush()
    return server, {"Authorization": f"Bearer {token}"}


async def _dhcp_server(db: AsyncSession, *, held: bool) -> tuple[DHCPServer, dict[str, str]]:
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    server = DHCPServer(
        server_group_id=group.id,
        driver="kea",
        host="10.0.0.2",
        name=f"kea-{uuid.uuid4().hex[:6]}",
        agent_id=uuid.uuid4(),
        agent_fingerprint="fp",
        agent_approved=not held,
    )
    db.add(server)
    await db.flush()
    token, _ = dhcp_token.mint_agent_token(str(server.id), str(server.agent_id), "fp")
    server.agent_token_hash = dhcp_token.hash_token(token)
    await db.flush()
    return server, {"Authorization": f"Bearer {token}"}


async def _dns_group(db: AsyncSession) -> tuple[DNSServerGroup, DNSZone]:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    zone = DNSZone(group_id=group.id, name="example.com.", zone_type="primary", kind="forward")
    db.add(zone)
    await db.flush()
    return group, zone


async def _admin(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Approver",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.mark.parametrize(("family", "method", "path"), _other_routes())
@pytest.mark.asyncio
async def test_every_other_agent_route_refuses_a_held_server(
    client: AsyncClient, db_session: AsyncSession, family: str, method: str, path: str
) -> None:
    if family == "dns":
        group, _zone = await _dns_group(db_session)
        _server, headers = await _dns_server(db_session, group, held=True)
    else:
        _server, headers = await _dhcp_server(db_session, held=True)
    await db_session.commit()
    before = await db_session.scalar(select(func.count()).select_from(AuditLog))

    answer = await client.request(method, path, headers=headers, json={})

    assert answer.status_code == 425, f"{method} {path}: {answer.status_code} {answer.text}"
    assert answer.headers["retry-after"] == "30"
    # The held agent asks again for as long as it is held.
    assert await db_session.scalar(select(func.count()).select_from(AuditLog)) == before


def test_the_route_walk_finds_the_routes() -> None:
    assert len(_other_routes()) >= 18


def _lease() -> dict[str, Any]:
    ends = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    return {
        "batch_id": uuid.uuid4().hex,
        "leases": [{"ip_address": "10.1.2.3", "mac_address": "02:00:00:00:00:01", "ends_at": ends}],
    }


@pytest.mark.asyncio
async def test_the_batch_refused_while_held_is_stored_once_approved(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, headers = await _dhcp_server(db_session, held=True)
    admin = await _admin(db_session)
    await db_session.commit()
    batch = _lease()
    count = select(func.count()).select_from(DHCPLease).where(DHCPLease.server_id == server.id)

    held = await client.post("/api/v1/dhcp/agents/lease-events", headers=headers, json=batch)
    assert held.status_code == 425, held.text
    assert await db_session.scalar(count) == 0

    approved = await client.post(
        f"/api/v1/dhcp/servers/{server.id}/approve", headers=admin, json={}
    )
    assert approved.status_code == 200, approved.text
    sent = await client.post("/api/v1/dhcp/agents/lease-events", headers=headers, json=batch)
    assert sent.status_code == 200, sent.text
    assert await db_session.scalar(count) == 1


@pytest.mark.parametrize("family", ["dns", "dhcp"])
@pytest.mark.asyncio
async def test_a_held_server_still_polls_and_heartbeats(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    family: str,
) -> None:
    monkeypatch.setattr(dns_agents, "LONGPOLL_TIMEOUT_SECONDS", 1)
    monkeypatch.setattr(dhcp_agents, "LONGPOLL_TIMEOUT_SECONDS", 1)
    server: DNSServer | DHCPServer
    if family == "dns":
        group, _zone = await _dns_group(db_session)
        server, headers = await _dns_server(db_session, group, held=True)
    else:
        server, headers = await _dhcp_server(db_session, held=True)
    await db_session.commit()

    config = await client.get(f"/api/v1/{family}/agents/config", headers=headers)
    assert config.status_code == 200, config.text
    assert config.json()["pending_approval"] is True
    beat = await client.post(f"/api/v1/{family}/agents/heartbeat", headers=headers, json={})
    assert beat.status_code == 200, beat.text


@pytest.mark.asyncio
async def test_a_held_server_acknowledges_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    group, zone = await _dns_group(db_session)
    server, headers = await _dns_server(db_session, group, held=True, primary=True)
    op = DNSRecordOp(
        server_id=server.id,
        zone_id=zone.id,
        zone_name=zone.name,
        op="create",
        record={"name": "a", "type": "A", "value": "10.0.0.9"},
        state="in_flight",
    )
    db_session.add(op)
    await db_session.commit()

    beat = await client.post(
        "/api/v1/dns/agents/heartbeat",
        headers=headers,
        json={"ops_ack": [{"op_id": str(op.id), "result": "ok"}]},
    )

    assert beat.status_code == 200, beat.text
    await db_session.refresh(op)
    assert op.state != "applied"


@pytest.mark.asyncio
async def test_a_held_dhcp_server_acknowledges_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    server, headers = await _dhcp_server(db_session, held=True)
    op = DHCPConfigOp(server_id=server.id, op_type="apply_config", payload={}, status="pending")
    db_session.add(op)
    await db_session.commit()

    beat = await client.post(
        "/api/v1/dhcp/agents/heartbeat",
        headers=headers,
        json={"ops_ack": [{"op_id": str(op.id), "result": "ok"}]},
    )

    assert beat.status_code == 200, beat.text
    await db_session.refresh(op)
    assert op.status == "pending"


@pytest.mark.asyncio
async def test_record_changes_are_not_queued_for_a_held_server(db_session: AsyncSession) -> None:
    group, zone = await _dns_group(db_session)
    approved, _ = await _dns_server(db_session, group, held=False, primary=True)
    held, _ = await _dns_server(db_session, group, held=True)
    record = {"name": "a", "type": "A", "value": "10.0.0.9", "ttl": 300}

    await enqueue_record_op(db_session, zone, "create", record)
    await enqueue_agent_record_ops(db_session, zone, [{"op": "create", "record": record}])

    targets = set(await db_session.scalars(select(DNSRecordOp.server_id)))
    assert targets == {approved.id}
    # Nor does a record learned from the other server go to it.
    assert [s.id for s in await _enabled_agent_peers(db_session, zone, approved)] == []
    assert held.pending_approval is True


@pytest.mark.asyncio
async def test_approving_a_dns_server_re_renders_it_instead_of_replaying(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    group, zone = await _dns_group(db_session)
    server, _ = await _dns_server(db_session, group, held=True, primary=True)
    op = DNSRecordOp(
        server_id=server.id,
        zone_id=zone.id,
        zone_name=zone.name,
        op="create",
        record={"name": "old", "type": "A", "value": "10.0.0.9"},
        state="pending",
    )
    db_session.add(op)
    admin = await _admin(db_session)
    await db_session.commit()
    url = f"/api/v1/dns/groups/{group.id}/servers/{server.id}/approve"
    seq = server.zone_resync_seq or 0

    answer = await client.post(url, headers=admin)

    assert answer.status_code == 200, answer.text
    await db_session.refresh(server)
    await db_session.refresh(op)
    assert server.zone_resync_seq == seq + 1
    assert op.state == "applied"
    # A second click changes nothing.
    assert (await client.post(url, headers=admin)).status_code == 200
    await db_session.refresh(server)
    assert server.zone_resync_seq == seq + 1
