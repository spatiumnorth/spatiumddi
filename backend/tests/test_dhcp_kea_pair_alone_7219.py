"""A hot-standby / load-balancing Kea pair that does not work is alerted (#7219).

``dhcp_scope_uncoordinated`` looked at ``standalone`` groups only, so a pair
with no HA peer URL, with both members in ``partner-down`` or with a refused
configuration handed out the same addresses with no alert.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import redis_client
from app.models.alerts import AlertEvent, AlertRule
from app.models.dhcp import DHCPScope, DHCPServer, DHCPServerGroup
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services.alerts import (
    RULE_TYPE_DHCP_SCOPE_UNCOORDINATED,
    _matching_dhcp_scope_uncoordinated_subjects,
)
from app.services.dhcp import agent_token as dhcp_tokens

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=UTC)
LATER = NOW + timedelta(minutes=6)


class _Redis:
    """The three commands the wait uses, over a dict that outlives a client."""

    store: dict[str, str] = {}
    down = False

    async def set(self, key: str, value: str, nx: bool = False) -> None:
        if self.down:
            raise RedisConnectionError("down")
        if not (nx and key in self.store):
            self.store[key] = value

    async def get(self, key: str) -> str | None:
        return self.store.get(key)

    async def delete(self, key: str) -> None:
        if self.down:
            raise RedisConnectionError("down")
        self.store.pop(key, None)

    async def expire(self, key: str, ttl: timedelta) -> None:
        pass

    async def aclose(self) -> None:
        pass


@pytest.fixture(autouse=True)
def fake_redis(monkeypatch: pytest.MonkeyPatch) -> type[_Redis]:
    _Redis.store = {}
    _Redis.down = False
    monkeypatch.setattr(redis_client, "make_async_redis", lambda *a, **k: _Redis())
    return _Redis


async def _group(
    db: AsyncSession,
    *,
    mode: str = "hot-standby",
    urls: bool = True,
    **server_fields: Any,
) -> tuple[DHCPServerGroup, list[DHCPServer]]:
    grp = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:8]}", description="", mode=mode)
    db.add(grp)
    await db.flush()
    servers = []
    for n in (1, 2):
        srv = DHCPServer(
            name=f"kea{n}-{uuid.uuid4().hex[:5]}",
            driver="kea",
            host=f"10.0.0.{n}",
            port=67,
            server_group_id=grp.id,
            ha_peer_url=f"http://10.0.0.{n}:8000/" if urls else "",
            **server_fields,
        )
        db.add(srv)
        servers.append(srv)
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.80.0.0/16", name="blk")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.80.1.0/24", name="n")
    db.add(subnet)
    await db.flush()
    db.add(DHCPScope(group_id=grp.id, subnet_id=subnet.id, is_active=True))
    await db.flush()
    return grp, servers


def _report(server: DHCPServer, state: str | None, at: datetime) -> None:
    server.ha_state = state
    server.ha_last_heartbeat_at = at


async def _hits(db: AsyncSession, now: datetime, rule: Any = None) -> list[str]:
    await db.flush()
    return [h[0] for h in await _matching_dhcp_scope_uncoordinated_subjects(db, rule, now)]


async def _after_the_wait(db: AsyncSession, servers: list[DHCPServer]) -> list[str]:
    """One pass now and one past the wait, with the agents still reporting."""
    await _hits(db, NOW)
    for s in servers:
        if s.ha_last_heartbeat_at is not None:
            s.ha_last_heartbeat_at = LATER
        if s.agent_last_seen is not None:
            s.agent_last_seen = LATER
    return await _hits(db, LATER)


@pytest.mark.parametrize("mode", ["hot-standby", "load-balancing"])
async def test_no_peer_url_is_flagged_after_the_wait(db_session: AsyncSession, mode: str) -> None:
    grp, servers = await _group(db_session, mode=mode, urls=False)
    assert await _hits(db_session, NOW) == []
    assert await _hits(db_session, NOW + timedelta(minutes=4)) == []
    assert await _hits(db_session, LATER) == [f"{grp.id}:ha-alone"]
    message = (await _matching_dhcp_scope_uncoordinated_subjects(db_session, None, LATER))[0][2]
    assert "HA Peer URL" in message
    assert all(s.name in message for s in servers)


async def test_both_in_partner_down_is_flagged(db_session: AsyncSession) -> None:
    grp, servers = await _group(db_session)
    for s in servers:
        _report(s, "partner-down", NOW)
    assert await _after_the_wait(db_session, servers) == [f"{grp.id}:ha-alone"]


async def test_a_refused_configuration_is_flagged(db_session: AsyncSession) -> None:
    grp, servers = await _group(db_session, config_apply_status="reverted", agent_last_seen=NOW)
    assert await _after_the_wait(db_session, servers) == [f"{grp.id}:ha-alone"]


async def test_one_refused_and_its_partner_in_partner_down(db_session: AsyncSession) -> None:
    grp, servers = await _group(db_session)
    _report(servers[0], "partner-down", NOW)
    servers[1].config_apply_status = "reverted"
    servers[1].agent_last_seen = NOW
    assert await _after_the_wait(db_session, servers) == [f"{grp.id}:ha-alone"]


@pytest.mark.parametrize(
    "states",
    [
        ("hot-standby", "hot-standby"),
        ("partner-down", "waiting"),
        ("communications-interrupted", "communications-interrupted"),
        (None, None),
    ],
)
async def test_a_pair_that_is_not_apart_stays_quiet(
    db_session: AsyncSession, states: tuple[str | None, str | None]
) -> None:
    _grp, servers = await _group(db_session)
    for s, state in zip(servers, states, strict=True):
        if state is not None:
            _report(s, state, NOW)
    assert await _after_the_wait(db_session, servers) == []


async def test_a_working_pair_that_refused_a_later_change_stays_quiet(
    db_session: AsyncSession,
) -> None:
    _grp, servers = await _group(db_session, config_apply_status="reverted", agent_last_seen=NOW)
    for s in servers:
        _report(s, "hot-standby", NOW)
    assert await _after_the_wait(db_session, servers) == []


async def test_a_switched_off_partner_is_a_plain_failover(db_session: AsyncSession) -> None:
    _grp, (a, b) = await _group(db_session)
    # ``b`` keeps the state it reported before it was switched off.
    _report(b, "partner-down", NOW - timedelta(hours=1))
    _report(a, "partner-down", NOW)
    await _hits(db_session, NOW)
    a.ha_last_heartbeat_at = LATER
    assert await _hits(db_session, LATER) == []


async def test_a_short_restart_starts_the_wait_again(db_session: AsyncSession) -> None:
    grp, servers = await _group(db_session)
    for s in servers:
        _report(s, "partner-down", NOW)
    await _hits(db_session, NOW)
    for s in servers:
        _report(s, "hot-standby", NOW + timedelta(minutes=2))
    await _hits(db_session, NOW + timedelta(minutes=2))
    for s in servers:
        _report(s, "partner-down", LATER)
    assert await _hits(db_session, LATER) == []


@pytest.mark.parametrize("urls", [True, False])
async def test_a_paused_server_keeps_it_quiet(db_session: AsyncSession, urls: bool) -> None:
    _grp, servers = await _group(db_session, urls=urls)
    for s in servers:
        _report(s, "partner-down", NOW)
    servers[1].maintenance_mode = True
    assert await _after_the_wait(db_session, servers) == []


async def test_a_paused_server_in_a_standalone_group(db_session: AsyncSession) -> None:
    grp, servers = await _group(db_session, mode="standalone", urls=False)
    assert await _hits(db_session, NOW) == [f"{grp.id}:standalone"]
    servers[1].maintenance_mode = True
    assert await _hits(db_session, NOW) == []


async def test_a_group_with_a_windows_member_is_left_to_its_report(
    db_session: AsyncSession,
) -> None:
    grp, _ = await _group(db_session, urls=False)
    db_session.add(
        DHCPServer(
            name=f"w-{uuid.uuid4().hex[:5]}",
            driver="windows_dhcp",
            host="10.9.1.1",
            port=67,
            server_group_id=grp.id,
        )
    )
    await _hits(db_session, NOW)
    assert f"{grp.id}:ha-alone" not in await _hits(db_session, LATER)


async def test_a_group_made_a_pair_again_waits_anew(db_session: AsyncSession) -> None:
    grp, _ = await _group(db_session, urls=False)
    alone = f"{grp.id}:ha-alone"
    await _hits(db_session, NOW)
    assert alone in await _hits(db_session, LATER)
    grp.mode = "standalone"
    assert alone not in await _hits(db_session, LATER + timedelta(minutes=1))
    grp.mode = "hot-standby"
    again = LATER + timedelta(minutes=3)
    assert alone not in await _hits(db_session, again)
    assert alone in await _hits(db_session, again + timedelta(minutes=6))


async def test_an_open_event_does_not_wait_again(
    db_session: AsyncSession, fake_redis: type[_Redis]
) -> None:
    grp, _ = await _group(db_session, urls=False)
    rule = AlertRule(name="pair", rule_type=RULE_TYPE_DHCP_SCOPE_UNCOORDINATED)
    db_session.add(rule)
    await db_session.flush()
    # Without Redis nothing new is opened ...
    fake_redis.down = True
    assert await _hits(db_session, LATER, rule) == []
    # ... and what is open stays open.
    db_session.add(
        AlertEvent(
            rule_id=rule.id,
            subject_type="dhcp_scope",
            subject_id=f"{grp.id}:ha-alone",
            fired_at=NOW,
        )
    )
    assert await _hits(db_session, LATER, rule) == [f"{grp.id}:ha-alone"]


@pytest.mark.parametrize(
    ("state", "interrupted", "stored"),
    [
        ("hot-standby", True, "communications-interrupted"),
        ("load-balancing", True, "communications-interrupted"),
        ("hot-standby", False, "hot-standby"),
        ("partner-down", True, "partner-down"),
    ],
)
async def test_a_lost_partner_is_not_stored_as_hot_standby(
    client: AsyncClient,
    db_session: AsyncSession,
    state: str,
    interrupted: bool,
    stored: str,
) -> None:
    _grp, (a, _b) = await _group(
        db_session,
        agent_registered=True,
        agent_approved=True,
        agent_fingerprint="fp",
    )
    a.agent_id = uuid.uuid4()
    await db_session.flush()
    token, _exp = dhcp_tokens.mint_agent_token(
        server_id=str(a.id), agent_id=str(a.agent_id), fingerprint="fp"
    )
    a.agent_token_hash = dhcp_tokens.hash_token(token)
    server_id = a.id
    await db_session.commit()
    remote = {"last-state": "normal", "communication-interrupted": interrupted}
    r = await client.post(
        "/api/v1/dhcp/agents/ha-status",
        json={
            "state": state,
            "raw": {"high-availability": [{"ha-servers": {"remote": remote}}]},
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 200, r.text
    got = await db_session.scalar(select(DHCPServer.ha_state).where(DHCPServer.id == server_id))
    assert got == stored
