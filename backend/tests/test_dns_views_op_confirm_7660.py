"""A record op under views is ``applied`` once the agent RUNS it (#7660).

The split-horizon render used to mark the op ``applied`` before any agent had
asked for the bundle, so an ACME DNS-01 wait ended with nothing loaded. The op
now stays ``rendered`` until a heartbeat names a bundle that carries it.

Driven through the agent endpoints; the server says it reports what it runs the
way the agent does, with the ``running-config`` feature token.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import (
    DNSAgentBundle,
    DNSRecord,
    DNSRecordOp,
    DNSServer,
    DNSServerGroup,
    DNSView,
    DNSZone,
)
from app.services.acme import wait_for_ops_applied
from app.services.dns.agent_bundle_render import render_and_store
from app.services.dns.agent_token import mint_agent_token
from app.services.dns.record_ops import enqueue_record_op, queued_op_counts
from app.services.dns.serial import bump_zone_serial
from tests.conftest import _TestSessionLocal

HEARTBEAT_URL = "/api/v1/dns/agents/heartbeat"
CONFIG_URL = "/api/v1/dns/agents/config"
REPORTS = {"X-Spatium-Agent-Features": "soa-timers,running-config"}
OLD = {"X-Spatium-Agent-Features": "soa-timers"}


class Agent:
    def __init__(self, client: AsyncClient, db: AsyncSession, server: DNSServer) -> None:
        self.client, self.db, self.server = client, db, server
        token, _ = mint_agent_token(str(server.id), str(server.agent_id), "fp")
        self.auth = {"Authorization": f"Bearer {token}"}

    async def heartbeat(
        self,
        running: str = "",
        *,
        features: dict[str, str] = REPORTS,
        unserved: list[dict[str, Any]] | None = None,
        **config: Any,
    ) -> None:
        block: dict[str, Any] = {"status": "ok", "etag": running or None, **config}
        if features is REPORTS:
            block.update(running_etag=running, unserved_zones=unserved or [])
        resp = await self.client.post(
            HEARTBEAT_URL, json={"config": block}, headers={**self.auth, **features}
        )
        assert resp.status_code == 200, resp.text

    async def render(self) -> str:
        """The worker's render of this server's stored bundle; returns its etag."""
        await render_and_store(self.db, self.server, rendered_by="test")
        await self.db.commit()
        return str(self.server.bundle_etag)


async def _group(
    client: AsyncClient, db: AsyncSession, *, servers: int = 1, views: bool = True
) -> tuple[DNSServerGroup, DNSZone, list[Agent]]:
    tag = uuid.uuid4().hex[:8]
    group = DNSServerGroup(name=f"g7660-{tag}", description="")
    db.add(group)
    await db.flush()
    rows = []
    for i in range(servers):
        server = DNSServer(
            group_id=group.id,
            name=f"ns{i}-{tag}",
            host=f"192.0.2.{i + 1}",
            driver="bind9",
            is_primary=i == 0,
            is_enabled=True,
            agent_id=uuid.uuid4(),
        )
        db.add(server)
        rows.append(server)
    if views:
        db.add(DNSView(group_id=group.id, name="default", match_clients=["any"]))
    zone = DNSZone(group_id=group.id, name=f"z{tag}.example.", zone_type="primary", kind="forward")
    db.add(zone)
    await db.commit()
    return group, zone, [Agent(client, db, s) for s in rows]


async def _change(
    db: AsyncSession, zone: DNSZone, name: str = "_acme-challenge"
) -> list[uuid.UUID]:
    """Add a TXT record the way the API does; returns the ops it queued."""
    before = set(await db.scalars(select(DNSRecordOp.id).where(DNSRecordOp.zone_id == zone.id)))
    db.add(
        DNSRecord(
            zone_id=zone.id,
            name=name,
            fqdn=f"{name}.{zone.name}",
            record_type="TXT",
            value="tok",
        )
    )
    await enqueue_record_op(
        db,
        zone,
        "create",
        {"name": name, "type": "TXT", "value": "tok", "ttl": 60},
        target_serial=bump_zone_serial(zone),
    )
    await db.commit()
    after = await db.scalars(select(DNSRecordOp.id).where(DNSRecordOp.zone_id == zone.id))
    return [i for i in after if i not in before]


async def _states(db: AsyncSession, ids: list[uuid.UUID]) -> list[str]:
    rows = await db.execute(
        select(DNSRecordOp.server_id, DNSRecordOp.state).where(DNSRecordOp.id.in_(ids))
    )
    return sorted(state for _, state in rows.all())


async def _errors(db: AsyncSession, ids: list[uuid.UUID]) -> set[str]:
    return set(
        await db.scalars(
            select(func.coalesce(DNSRecordOp.last_error, "")).where(DNSRecordOp.id.in_(ids))
        )
    )


async def _wait(ids: list[uuid.UUID], timeout: float = 1.0) -> list[str]:
    states = await wait_for_ops_applied(ids, timeout=timeout, session_factory=_TestSessionLocal)
    return sorted(states.values())


async def test_nobody_has_loaded_it_so_the_wait_times_out(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    group, zone, agents = await _group(client, db_session, servers=4)
    for a in agents:
        await a.heartbeat()
    ids = await _change(db_session, zone)
    for a in agents:
        await a.render()
    assert await _states(db_session, ids) == ["rendered"] * 4
    assert await _wait(ids) == ["timeout"] * 4
    # Still pending where people look.
    counts = await queued_op_counts(db_session, server_ids=[a.server.id for a in agents])
    assert sorted(counts.values()) == [1, 1, 1, 1]


async def test_only_the_servers_that_run_it_confirm(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    group, zone, agents = await _group(client, db_session, servers=4)
    for a in agents:
        await a.heartbeat()
    ids = await _change(db_session, zone)
    etags = [await a.render() for a in agents]
    # Fetched is not loaded: a poll alone confirms nothing, and ships no op.
    poll = await client.get(CONFIG_URL, headers={**agents[3].auth, **REPORTS})
    assert poll.status_code == 200 and poll.json()["pending_record_ops"] == []
    assert await _states(db_session, ids) == ["rendered"] * 4
    for a, etag in zip(agents[:3], etags[:3], strict=True):
        await a.heartbeat(etag)
    assert await _states(db_session, ids) == ["applied"] * 3 + ["rendered"]
    assert await _wait(ids) == ["applied"] * 3 + ["timeout"]


async def test_an_agent_that_skipped_a_version_confirms_all_it_runs(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    group, zone, [agent] = await _group(client, db_session)
    await agent.heartbeat()
    first = await _change(db_session, zone, "one")
    old_etag = await agent.render()
    second = await _change(db_session, zone, "two")
    new_etag = await agent.render()
    third = await _change(db_session, zone, "three")
    await agent.heartbeat(old_etag)
    assert await _states(db_session, first) == ["applied"]
    assert await _states(db_session, second) == ["rendered"]
    await agent.heartbeat(new_etag)
    assert await _states(db_session, second) == ["applied"]
    assert await _states(db_session, third) == ["pending"]


async def test_the_same_etag_at_a_later_watermark_confirms_the_later_op(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A change the body does not show: nothing new is fetched."""
    group, zone, [agent] = await _group(client, db_session)
    await agent.heartbeat()
    etag = await agent.render()
    await enqueue_record_op(
        db_session, zone, "delete", {"name": "gone", "type": "TXT", "value": "x", "ttl": 60}
    )
    await db_session.commit()
    ids = list(
        await db_session.scalars(select(DNSRecordOp.id).where(DNSRecordOp.zone_id == zone.id))
    )
    assert await agent.render() == etag
    assert await _states(db_session, ids) == ["rendered"]
    await agent.heartbeat(etag)
    assert await _states(db_session, ids) == ["applied"]


async def test_a_config_the_agent_rejects_fails_the_op_and_a_later_load_applies_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    group, zone, [agent] = await _group(client, db_session)
    await agent.heartbeat()
    good = await _change(db_session, zone, "good")
    good_etag = await agent.render()
    bad = await _change(db_session, zone, "bad")
    bad_etag = await agent.render()
    await agent.heartbeat(
        good_etag,
        status="reverted",
        etag=good_etag,
        failed_etag=bad_etag,
        error="named-checkconf: nope",
    )
    assert await _states(db_session, good) == ["applied"]
    assert await _states(db_session, bad) == ["failed"]
    assert await _wait(bad) == ["failed"]
    [reason] = await _errors(db_session, bad)
    assert "rejected the config" in reason and "named-checkconf: nope" in reason
    # The agent's retry of the same bundle goes through.
    await agent.heartbeat(bad_etag)
    assert await _states(db_session, bad) == ["applied"]
    assert await _errors(db_session, bad) == {""}


async def test_a_held_back_zone_does_not_confirm(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    group, zone, [agent] = await _group(client, db_session)
    await agent.heartbeat()
    ids = await _change(db_session, zone)
    etag = await agent.render()
    held = zone.name.rstrip(".")
    await agent.heartbeat(
        etag,
        status="reverted",
        failed_etag=etag,
        error=f"partial apply: held back: {held}",
        unserved=[{"zone": held, "view": "default"}],
    )
    assert await _states(db_session, ids) == ["failed"]
    [reason] = await _errors(db_session, ids)
    assert "held back" in reason
    await agent.heartbeat(etag)
    assert await _states(db_session, ids) == ["applied"]


@pytest.mark.parametrize(
    ("held_view", "failed"),
    [
        ("inner", ["inner"]),
        ("default", ["outer"]),
        # A view of geo steering carries every zone of the name.
        ("spatium-geo-1", ["inner", "outer"]),
    ],
)
@pytest.mark.parametrize("outer_pinned", [True, False])
async def test_a_zone_of_the_same_name_in_another_view_is_confirmed(
    client: AsyncClient,
    db_session: AsyncSession,
    held_view: str,
    failed: list[str],
    outer_pinned: bool,
) -> None:
    group, outer, [agent] = await _group(client, db_session)
    default = await db_session.scalar(select(DNSView).where(DNSView.group_id == group.id))
    view = DNSView(group_id=group.id, name="inner", match_clients=["192.0.2.0/24"])
    db_session.add(view)
    await db_session.flush()
    inner = DNSZone(
        group_id=group.id, name=outer.name, zone_type="primary", kind="forward", view_id=view.id
    )
    if outer_pinned:
        assert default is not None
        outer.view_id = default.id
    db_session.add(inner)
    await db_session.commit()
    await agent.heartbeat()
    ops = {"inner": await _change(db_session, inner), "outer": await _change(db_session, outer)}
    etag = await agent.render()
    await agent.heartbeat(
        etag,
        status="reverted",
        failed_etag=etag,
        error="partial apply: held back",
        unserved=[{"zone": outer.name.rstrip("."), "view": held_view}],
    )
    for which, ids in ops.items():
        want = "failed" if which in failed else "applied"
        assert await _states(db_session, ids) == [want], which
    await agent.heartbeat(etag)
    for ids in ops.values():
        assert await _states(db_session, ids) == ["applied"]


async def test_an_agent_that_does_not_report_keeps_the_old_behaviour(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    group, zone, [agent] = await _group(client, db_session)
    await agent.heartbeat(features=OLD)
    ids = await _change(db_session, zone)
    await agent.render()
    assert await _states(db_session, ids) == ["applied"]


async def test_a_rolled_back_agent_leaves_no_op_waiting(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    group, zone, [agent] = await _group(client, db_session)
    await agent.heartbeat()
    ids = await _change(db_session, zone)
    await agent.render()
    assert await _states(db_session, ids) == ["rendered"]
    await agent.heartbeat(features=OLD)
    assert await _states(db_session, ids) == ["applied"]


async def test_views_removed_with_open_ops(client: AsyncClient, db_session: AsyncSession) -> None:
    group, zone, [agent] = await _group(client, db_session)
    await agent.heartbeat()
    ids = await _change(db_session, zone)
    await agent.render()
    await db_session.execute(delete(DNSView).where(DNSView.group_id == group.id))
    await db_session.commit()
    agent.server.bundle_dirty_seq += 1
    await db_session.commit()
    etag = await agent.render()
    # Without views the poll ships ops, but never one already in a config.
    poll = await client.get(CONFIG_URL, headers={**agent.auth, **REPORTS})
    assert poll.json()["pending_record_ops"] == []
    assert await _states(db_session, ids) == ["rendered"]
    await agent.heartbeat(etag)
    assert await _states(db_session, ids) == ["applied"]


async def test_views_added_with_open_ops(client: AsyncClient, db_session: AsyncSession) -> None:
    group, zone, [agent] = await _group(client, db_session, views=False)
    await agent.heartbeat()
    before = await agent.render()
    ids = await _change(db_session, zone)
    await agent.heartbeat(before)
    # No views: the op ships and is acked, as ever.
    assert await _states(db_session, ids) == ["pending"]
    db_session.add(DNSView(group_id=group.id, name="default", match_clients=["any"]))
    await db_session.commit()
    after = await agent.render()
    await agent.heartbeat(before)
    assert await _states(db_session, ids) == ["rendered"]
    await agent.heartbeat(after)
    assert await _states(db_session, ids) == ["applied"]


async def test_renders_that_outrun_a_load_keep_the_bundle_being_loaded(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    group, zone, [agent] = await _group(client, db_session)
    await agent.heartbeat()
    ids = await _change(db_session, zone, "first")
    sent = await agent.render()
    resp = await client.get(CONFIG_URL, headers={**agent.auth, **REPORTS})
    assert resp.json()["etag"] == sent
    for n in range(4):
        await _change(db_session, zone, f"later{n}")
        await agent.render()
    kept = await db_session.scalar(
        select(func.count()).where(
            DNSAgentBundle.server_id == agent.server.id, DNSAgentBundle.etag == sent
        )
    )
    assert kept == 1
    await agent.heartbeat(sent)
    assert await _states(db_session, ids) == ["applied"]
