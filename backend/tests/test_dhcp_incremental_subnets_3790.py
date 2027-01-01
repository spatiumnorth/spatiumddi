"""Incremental subnet apply on a Kea HA pair (#3790): the bundle's permission
block, the ordering input and the heartbeat report."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dhcp.agents import _record_applied_subnet_ids
from app.models.dhcp import DHCPServer, DHCPServerGroup
from app.services.dhcp.config_bundle import (
    HA_PEER_STAND_IN_CAPABILITY,
    INCREMENTAL_CAPABILITY,
    build_config_bundle,
)

CAP = [INCREMENTAL_CAPABILITY]


async def _group(db: AsyncSession, mode: str, n: int = 2):
    grp = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:8]}", description="", mode=mode)
    db.add(grp)
    await db.flush()
    srvs = []
    for i in range(n):
        s = DHCPServer(
            name=f"s{i}-{uuid.uuid4().hex[:5]}",
            driver="kea",
            host=f"10.0.0.{i + 1}",
            port=67,
            server_group_id=grp.id,
            ha_peer_url=f"http://s{i}:8000/",
            agent_capabilities=list(CAP),
            applied_subnet_ids=[1, 2],
            agent_last_seen=datetime.now(UTC),
            last_health_check_at=datetime.now(UTC),
        )
        db.add(s)
        srvs.append(s)
    await db.flush()
    await db.refresh(grp, ["servers"])
    srvs.sort(key=lambda s: str(s.id))  # primary = first by id
    return grp, srvs


@pytest.mark.asyncio
async def test_hot_standby_members_get_role_and_partner_set(db_session: AsyncSession) -> None:
    _g, (primary, standby) = await _group(db_session, "hot-standby")
    primary.applied_subnet_ids = [1, 2, 3]
    standby.applied_subnet_ids = [1, 2]
    pb = await build_config_bundle(db_session, primary)
    sb = await build_config_bundle(db_session, standby)
    assert pb.incremental == {
        "ok": True,
        "role": "primary",
        # #7221 — 3 is its own: it serves it already and keeps it.
        "partner_applied_subnet_ids": [1, 2, 3],
    }
    assert sb.incremental == {
        "ok": True,
        "role": "standby",
        "partner_applied_subnet_ids": [1, 2, 3],
    }


@pytest.mark.asyncio
async def test_partner_report_changes_the_etag(db_session: AsyncSession) -> None:
    _g, (primary, standby) = await _group(db_session, "hot-standby")
    before = (await build_config_bundle(db_session, primary)).etag
    standby.applied_subnet_ids = [1, 2, 9]
    assert (await build_config_bundle(db_session, primary)).etag != before


@pytest.mark.asyncio
async def test_load_balancing_keeps_full_reload(db_session: AsyncSession) -> None:
    _g, (a, _b) = await _group(db_session, "load-balancing")
    assert (await build_config_bundle(db_session, a)).incremental is None


@pytest.mark.asyncio
async def test_three_member_group_keeps_full_reload(db_session: AsyncSession) -> None:
    _g, members = await _group(db_session, "hot-standby", n=3)
    assert (await build_config_bundle(db_session, members[0])).incremental is None


@pytest.mark.asyncio
@pytest.mark.parametrize("what", ["no_capability", "partner_no_capability", "partner_unreported"])
async def test_no_permission_when_the_pair_cannot_be_ordered(
    db_session: AsyncSession, what: str
) -> None:
    _g, (primary, standby) = await _group(db_session, "hot-standby")
    if what == "no_capability":
        primary.agent_capabilities = []
    elif what == "partner_no_capability":
        standby.agent_capabilities = []
    else:
        standby.applied_subnet_ids = None
    assert (await build_config_bundle(db_session, primary)).incremental is None


def _silence(server: DHCPServer) -> None:
    """Stopped ten minutes ago: the health sweep still stamps its own check."""
    server.agent_last_seen = datetime.now(UTC) - timedelta(minutes=10)
    server.last_health_check_at = datetime.now(UTC)
    server.status = "unreachable"


@pytest.mark.asyncio
@pytest.mark.parametrize("gone", ["primary", "standby"])
@pytest.mark.parametrize("never_seen", [False, True])
async def test_a_silent_partner_is_not_waited_for(
    db_session: AsyncSession, gone: str, never_seen: bool
) -> None:
    _g, (primary, standby) = await _group(db_session, "hot-standby")
    left, away = (standby, primary) if gone == "primary" else (primary, standby)
    left.agent_capabilities = [*CAP, HA_PEER_STAND_IN_CAPABILITY]
    _silence(away)
    if never_seen:
        away.agent_last_seen = None
        away.applied_subnet_ids = None
    assert (await build_config_bundle(db_session, left)).incremental == {
        "ok": True,
        "role": "standby" if gone == "primary" else "primary",
        "partner_applied_subnet_ids": None,
    }


@pytest.mark.asyncio
async def test_a_primary_keeps_the_subnets_it_reported_itself(db_session: AsyncSession) -> None:
    """A server moved into the group reports an empty set, or another group's."""
    _g, (primary, standby) = await _group(db_session, "hot-standby")
    primary.applied_subnet_ids = [1, 2]
    standby.applied_subnet_ids = [7]
    pb = await build_config_bundle(db_session, primary)
    sb = await build_config_bundle(db_session, standby)
    assert pb.incremental["partner_applied_subnet_ids"] == [1, 2, 7]
    assert sb.incremental["partner_applied_subnet_ids"] == [1, 2]


@pytest.mark.asyncio
async def test_the_etag_holds_while_the_partner_heartbeats_late(db_session: AsyncSession) -> None:
    _g, (primary, standby) = await _group(db_session, "hot-standby")
    before = (await build_config_bundle(db_session, primary)).etag
    for seconds in (0, 45, 100):
        standby.agent_last_seen = datetime.now(UTC) - timedelta(seconds=seconds)
        standby.last_health_check_at = datetime.now(UTC) - timedelta(minutes=10)
        assert (await build_config_bundle(db_session, primary)).etag == before


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("urls", "stand_in", "waits"),
    [("names", False, True), ("names", True, False), ("addresses", False, False)],
)
async def test_an_older_agent_is_not_re_rendered_against_a_name_that_is_gone(
    db_session: AsyncSession, urls: str, stand_in: bool, waits: bool
) -> None:
    """An agent from before #7209 writes the name into Kea's file, which Kea
    refuses: for it the last reported set stays."""
    _g, (primary, standby) = await _group(db_session, "hot-standby")
    if urls == "addresses":
        primary.ha_peer_url = "http://10.0.0.1:8000/"
        standby.ha_peer_url = "http://10.0.0.2:8000/"
    if stand_in:
        primary.agent_capabilities = [*CAP, HA_PEER_STAND_IN_CAPABILITY]
    _silence(standby)
    incremental = (await build_config_bundle(db_session, primary)).incremental
    assert incremental["partner_applied_subnet_ids"] == ([1, 2] if waits else None)


def _reports(server: DHCPServer, state: str | None, ago: int = 10) -> None:
    server.ha_state = state
    server.ha_last_heartbeat_at = datetime.now(UTC) - timedelta(seconds=ago)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("state", "ago", "kept"),
    [
        ("hot-standby", 10, True),
        ("ready", 10, True),
        ("syncing", 10, True),
        ("partner-in-maintenance", 10, True),
        ("partner-down", 10, False),
        ("communication-recovery", 10, False),
        ("waiting", 10, False),
        ("terminated", 10, False),
        ("", 10, False),
        (None, 10, False),
        ("hot-standby", 600, False),
    ],
)
async def test_a_live_pair_keeps_waiting_for_a_partner_whose_agent_is_silent(
    db_session: AsyncSession, state: str | None, ago: int, kept: bool
) -> None:
    """The partner's Kea may run without its agent: it would reject lease
    updates for a subnet it lacks, and the pair ends TERMINATED (#7221)."""
    _g, (primary, standby) = await _group(db_session, "hot-standby")
    primary.agent_capabilities = [*CAP, HA_PEER_STAND_IN_CAPABILITY]
    _silence(standby)
    _reports(primary, state, ago)
    incremental = (await build_config_bundle(db_session, primary)).incremental
    assert incremental["partner_applied_subnet_ids"] == ([1, 2] if kept else None)


@pytest.mark.asyncio
async def test_the_etag_moves_once_as_the_pair_reports_the_loss(
    db_session: AsyncSession,
) -> None:
    _g, (primary, standby) = await _group(db_session, "hot-standby")
    primary.agent_capabilities = [*CAP, HA_PEER_STAND_IN_CAPABILITY]
    healthy = (await build_config_bundle(db_session, primary)).etag
    _silence(standby)
    etags = []
    for state in ("hot-standby", "communication-recovery", "partner-down", "partner-down"):
        _reports(primary, state)
        etags.append((await build_config_bundle(db_session, primary)).etag)
    assert etags[0] == healthy
    assert etags[1] != healthy
    assert len(set(etags[1:])) == 1


@pytest.mark.asyncio
async def test_standalone_group_member_is_allowed_alone(db_session: AsyncSession) -> None:
    _g, (a, _b) = await _group(db_session, "standalone")
    assert (await build_config_bundle(db_session, a)).incremental == {
        "ok": True,
        "role": "standalone",
        "partner_applied_subnet_ids": None,
    }


@pytest.mark.asyncio
async def test_bundle_etag_unchanged_for_servers_that_do_not_use_it(
    db_session: AsyncSession,
) -> None:
    _g, (a, _b) = await _group(db_session, "standalone")
    a.agent_capabilities = []
    bundle = await build_config_bundle(db_session, a)
    assert bundle.incremental is None
    assert bundle.etag == bundle.compute_etag()


def test_record_applied_subnet_ids() -> None:
    s = DHCPServer(name="x", driver="kea", host="h", port=67)
    _record_applied_subnet_ids(s, None)
    assert s.applied_subnet_ids is None  # never reported stays UNKNOWN
    _record_applied_subnet_ids(s, [3, 1, 1])
    assert s.applied_subnet_ids == [1, 3]
    _record_applied_subnet_ids(s, [])
    assert s.applied_subnet_ids == []
