"""A demote whose leave failed after the node reset itself (#6399).

The node has removed its own etcd member and wiped its identity; only its k3s
did not turn Ready in time. Kept as a member it read ``failed`` for good, a
second demote was refused (it counted as a dead voter) and a Replace held the
control plane's size for a replacement nobody had asked for.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import (
    CLUSTER_JOIN_STATE_EVICTING,
    CLUSTER_JOIN_STATE_FAILED,
    CLUSTER_JOIN_STATE_LEAVING,
    CLUSTER_JOIN_STATE_LEFT,
    CLUSTER_ROLE_MEMBER,
    DESIRED_CLUSTER_ROLE_NONE,
)
from tests.test_appliance_demote_quorum import DEMOTE, _admin, _hdr, _sessions, _three
from tests.test_appliance_evict_etcd import _beat

pytestmark = pytest.mark.asyncio

WIPED = "leave failed; k3s not Ready"
HEALTHY = {"kubeapi_ready": True, "nodes_total": 1, "nodes_ready": 1}


def _leaving(row) -> None:
    row.desired_cluster_role = DESIRED_CLUSTER_ROLE_NONE
    row.cluster_join_state = CLUSTER_JOIN_STATE_LEAVING
    row.cluster_join_state_at = datetime.now(UTC)


async def _cluster(db: AsyncSession):
    """Seed + one member that stays + one member mid-demote."""
    seed, stays, leaver = await _three(db)
    _leaving(leaver)
    tokens = await _sessions(db, seed, stays, leaver)
    return seed, stays, leaver, tokens


async def _fail_leave(client, leaver, tokens, **extra) -> None:
    await _beat(
        client,
        leaver,
        tokens[leaver.hostname],
        cluster_join_state="failed",
        cluster_join_reason=WIPED,
        **extra,
    )


async def test_a_leave_that_failed_after_the_reset_leaves_the_cluster(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    seed, stays, leaver, tokens = await _cluster(db_session)

    await _fail_leave(client, leaver, tokens)

    await db_session.refresh(leaver)
    assert leaver.cluster_role is None and leaver.desired_cluster_role is None
    assert leaver.evict_requested and leaver.evict_after_demote
    assert leaver.cluster_join_state == CLUSTER_JOIN_STATE_EVICTING

    out = await _beat(client, seed, tokens["seed"])
    assert out["control_plane_size"] == 2  # seed + the member that stayed
    assert out["demote_evict_node_names"] == ["m2"]
    assert out["replace_node_names"] == []  # no size hold on the seed


async def test_it_reads_failed_until_etcd_agrees_and_the_node_is_ready(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    seed, _stays, leaver, tokens = await _cluster(db_session)
    await _fail_leave(client, leaver, tokens)

    # A healthy node before etcd agrees is not done.
    await _beat(client, leaver, tokens["m2"], cluster_health=HEALTHY)
    await db_session.refresh(leaver)
    assert leaver.cluster_join_state == CLUSTER_JOIN_STATE_EVICTING

    # The seed waits; what the row says survives its reason.
    await _beat(client, seed, tokens["seed"], evict_pending={"m2": "etcd still lists it"})
    await _beat(client, seed, tokens["seed"], evicted_node_names=["m2"])
    await db_session.refresh(leaver)
    assert not leaver.evict_requested
    assert leaver.cluster_join_state == CLUSTER_JOIN_STATE_FAILED

    # Nor is a node that does not show itself Ready.
    for health in (None, {}, {**HEALTHY, "nodes_ready": 0}, {**HEALTHY, "nodes_total": 3}):
        await _beat(client, leaver, tokens["m2"], cluster_health=health)
        await db_session.refresh(leaver)
        assert leaver.cluster_join_state == CLUSTER_JOIN_STATE_FAILED

    await _beat(client, leaver, tokens["m2"], cluster_health=HEALTHY)
    await db_session.refresh(leaver)
    assert leaver.cluster_join_state == CLUSTER_JOIN_STATE_LEFT
    assert leaver.cluster_join_reason is None


async def test_a_row_an_older_release_left_failed_is_picked_up(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """Member, ``failed``, no desired role; the node reports no join state."""
    _seed_row, _stays, leaver, tokens = await _cluster(db_session)
    leaver.desired_cluster_role = None
    leaver.cluster_join_state = CLUSTER_JOIN_STATE_FAILED
    leaver.cluster_join_reason = WIPED
    await db_session.commit()

    await _beat(client, leaver, tokens["m2"], cluster_health=HEALTHY)

    await db_session.refresh(leaver)
    assert leaver.cluster_role is None and leaver.evict_requested


async def test_a_refused_leave_stays_a_member(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    _seed_row, _stays, leaver, tokens = await _cluster(db_session)

    await _beat(
        client,
        leaver,
        tokens["m2"],
        cluster_join_state="failed",
        cluster_join_reason="leave refused: nothing shows the member was removed",
        cluster_health=HEALTHY,
    )

    await db_session.refresh(leaver)
    assert leaver.cluster_role == CLUSTER_ROLE_MEMBER
    assert not leaver.evict_requested
    assert leaver.cluster_join_state == CLUSTER_JOIN_STATE_FAILED


async def test_a_second_demote_takes_out_a_row_stuck_on_an_offline_node(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    token = await _admin(db_session)
    seed, stays, stuck = await _three(db_session)
    stays.cluster_role = None  # the other member left already
    stuck.cluster_join_state = CLUSTER_JOIN_STATE_FAILED
    stuck.cluster_join_reason = WIPED
    stuck.last_seen_at = None
    await db_session.commit()

    resp = await client.post(DEMOTE, json={"appliance_ids": [str(stuck.id)]}, headers=_hdr(token))

    assert resp.status_code == 200, resp.text
    await db_session.refresh(stuck)
    assert stuck.cluster_role is None
    assert stuck.desired_cluster_role is None  # nothing for the node to do
    assert stuck.evict_requested and stuck.evict_after_demote


async def test_a_wiped_member_is_no_voter_in_another_demote(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    token = await _admin(db_session)
    _seed_row, other, stuck = await _three(db_session)
    stuck.cluster_join_state = CLUSTER_JOIN_STATE_FAILED
    stuck.cluster_join_reason = WIPED
    stuck.last_seen_at = None
    await db_session.commit()

    resp = await client.post(
        DEMOTE, json={"appliance_ids": [str(other.id), str(stuck.id)]}, headers=_hdr(token)
    )

    assert resp.status_code == 200, resp.text


@pytest.mark.parametrize("cleared_first", [False, True])
async def test_replacing_a_node_that_was_being_demoted_holds_no_size(
    db_session: AsyncSession, client: AsyncClient, cleared_first: bool
) -> None:
    """A node whose k3s never comes up reports nothing and stays ``leaving``."""
    token = await _admin(db_session)
    seed, stays, leaver, tokens = await _cluster(db_session)
    base = f"/api/v1/appliance/fleet/control-plane/{leaver.id}"
    if cleared_first:
        resp = await client.post(
            f"{base}/clear-cluster-state", json={"force": True}, headers=_hdr(token)
        )
        assert resp.status_code == 200, resp.text

    resp = await client.post(f"{base}/replace", headers=_hdr(token))
    assert resp.status_code == 200, resp.text

    out = await _beat(client, seed, tokens["seed"])
    assert out["demote_evict_node_names"] == ["m2"]
    assert out["replace_node_names"] == []


async def test_a_cleared_demote_is_forgotten_once_the_node_is_a_member(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    token = await _admin(db_session)
    seed, _stays, leaver, tokens = await _cluster(db_session)
    base = f"/api/v1/appliance/fleet/control-plane/{leaver.id}"
    await client.post(f"{base}/clear-cluster-state", json={"force": True}, headers=_hdr(token))
    await _beat(client, leaver, tokens["m2"], cluster_join_state="ready")

    resp = await client.post(f"{base}/replace", headers=_hdr(token))
    assert resp.status_code == 200, resp.text

    out = await _beat(client, seed, tokens["seed"])
    assert out["replace_node_names"] == ["m2"]  # a dead-node Replace again
