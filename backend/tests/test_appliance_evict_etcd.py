"""#1284 — a replaced node settles ``left`` only once the seed's etcd drops it.

Replace flags the row ``evict_requested``; the seed deletes the node's k8s Node
and, since #1284, removes its etcd member too (k3s removes a server's member
only through its Node, and a node can be an etcd voter with no Node). The
backend's side:
- it hands the seed each evicting node's addresses, so a member that has no
  name yet can be matched by its peer URL;
- a name the seed reports as still pending keeps its row ``evicting``, with the
  seed's reason on it;
- a name the seed reports as evicted settles ``left`` and drops that reason;
- it names the nodes it has asked to join, so the seed never takes a node
  promoted again after its eviction for a late arrival of the evicted one.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import (
    APPLIANCE_STATE_APPROVED,
    CLUSTER_JOIN_STATE_EVICTING,
    CLUSTER_JOIN_STATE_LEAVING,
    CLUSTER_JOIN_STATE_LEFT,
    CLUSTER_ROLE_MEMBER,
    DESIRED_CLUSTER_ROLE_NONE,
    Appliance,
)
from app.models.settings import PlatformSettings
from app.services.appliance.ca import generate_session_token


async def _row(db: AsyncSession, hostname: str, **kw: object) -> tuple[Appliance, str]:
    settings_row = await db.get(PlatformSettings, 1)
    if settings_row is None:
        settings_row = PlatformSettings(id=1)
        db.add(settings_row)
    settings_row.supervisor_registration_enabled = True
    token, token_hash = generate_session_token()
    row = Appliance(
        id=uuid.uuid4(),
        hostname=hostname,
        state=APPLIANCE_STATE_APPROVED,
        public_key_der=b"fake-key",
        public_key_fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
        cert_serial=uuid.uuid4().hex[:8],
        deployment_kind="appliance",
        session_token_hash=token_hash,
        **kw,
    )
    db.add(row)
    await db.flush()
    return row, token


async def _seed_and_ghost(db: AsyncSession) -> tuple[Appliance, str, Appliance]:
    seed, token = await _row(
        db,
        f"seed-{uuid.uuid4().hex[:6]}",
        appliance_variant="control-plane",
        cluster_role="primary",
    )
    ghost, _ = await _row(
        db,
        f"member-{uuid.uuid4().hex[:6]}",
        appliance_variant="appliance",
        node_ip="192.168.122.86",
        node_ips=["192.168.122.86", "fd00::86"],
        cluster_join_state=CLUSTER_JOIN_STATE_EVICTING,
        cluster_join_state_at=datetime.now(UTC),
        evict_requested=True,
    )
    await db.commit()
    return seed, token, ghost


async def _beat(client: AsyncClient, seed: Appliance, token: str, **body: object) -> dict:
    resp = await client.post(
        "/api/v1/appliance/supervisor/heartbeat",
        json={"appliance_id": str(seed.id), "session_token": token, **body},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


@pytest.mark.asyncio
async def test_the_seed_gets_each_evicting_nodes_addresses(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    seed, token, ghost = await _seed_and_ghost(db_session)

    out = await _beat(client, seed, token)

    assert ghost.hostname in out["evict_node_names"]
    assert out["evict_node_addresses"][ghost.hostname] == ["192.168.122.86", "fd00::86"]
    # #1541 — a Replace's eviction arms #1059's hold on the seed.
    assert ghost.hostname in out["replace_node_names"]
    assert ghost.hostname not in out["demote_evict_node_names"]


@pytest.mark.asyncio
async def test_the_seed_is_told_which_nodes_are_asked_to_join(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Replace on a failed joiner exists so the same node can be promoted
    again. The seed watches an evicted name for late etcd members; a promoted
    node is wanted, and only the backend knows that."""
    seed, token, ghost = await _seed_and_ghost(db_session)
    again, again_token = await _row(
        db_session,
        f"member-{uuid.uuid4().hex[:6]}",
        appliance_variant="appliance",
        cluster_join_state="joining",
        desired_cluster_role="member",
        desired_k3s_server_url="https://10.0.0.1:6443",
        desired_k3s_join_token_encrypted=b"enc",
    )
    await db_session.commit()

    out = await _beat(client, seed, token)

    assert out["join_node_names"] == [again.hostname]
    assert ghost.hostname not in out["join_node_names"]
    # Only the seed needs the list.
    assert (await _beat(client, again, again_token))["join_node_names"] == []


@pytest.mark.asyncio
async def test_a_pending_eviction_stays_evicting_with_the_seeds_reason(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    seed, token, ghost = await _seed_and_ghost(db_session)
    why = (
        f"waiting for the seed's etcd to drop {ghost.hostname}: etcd member "
        f"5652301283934544556 {ghost.hostname}-7d1c4ad1 still listed"
    )

    out = await _beat(client, seed, token, evict_pending={ghost.hostname: why})

    await db_session.refresh(ghost)
    assert ghost.cluster_join_state == CLUSTER_JOIN_STATE_EVICTING
    assert ghost.evict_requested is True
    assert ghost.cluster_join_reason == why
    assert ghost.hostname in out["evict_node_names"]  # still asked of the seed


@pytest.mark.asyncio
async def test_an_eviction_etcd_agreed_to_settles_left_and_drops_the_reason(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    seed, token, ghost = await _seed_and_ghost(db_session)
    await _beat(client, seed, token, evict_pending={ghost.hostname: "checking"})

    out = await _beat(client, seed, token, evicted_node_names=[ghost.hostname])

    await db_session.refresh(ghost)
    assert ghost.cluster_join_state == CLUSTER_JOIN_STATE_LEFT
    assert ghost.evict_requested is False
    assert ghost.cluster_join_reason is None
    assert ghost.hostname not in out["evict_node_names"]


@pytest.mark.asyncio
async def test_a_pending_reason_never_touches_a_row_that_is_not_evicting(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    seed, token, _ghost = await _seed_and_ghost(db_session)
    live, _ = await _row(
        db_session,
        f"member-{uuid.uuid4().hex[:6]}",
        appliance_variant="appliance",
        cluster_role="member",
        cluster_join_state="ready",
    )
    await db_session.commit()

    await _beat(client, seed, token, evict_pending={live.hostname: "stale reason"})

    await db_session.refresh(live)
    assert live.cluster_join_reason is None
    assert live.cluster_join_state == "ready"


@pytest.mark.asyncio
async def test_a_demoted_member_settles_left_only_once_the_seed_confirms(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """#1541 — a demote used to settle on the leaving node's own ``left``, and
    nobody removed its Node or etcd member from the seed. The node now leaves
    etcd itself before it wipes; its ``left`` hands the row to the seed's
    eviction, which deletes the stale Node and confirms etcd agrees, and only
    that report settles it."""
    seed, seed_token, _ = await _seed_and_ghost(db_session)
    member, member_token = await _row(
        db_session,
        f"member-{uuid.uuid4().hex[:6]}",
        appliance_variant="appliance",
        node_ip="192.168.122.160",
        node_ips=["192.168.122.160"],
        cluster_role=CLUSTER_ROLE_MEMBER,
        desired_cluster_role=DESIRED_CLUSTER_ROLE_NONE,
        cluster_join_state=CLUSTER_JOIN_STATE_LEAVING,
        cluster_join_state_at=datetime.now(UTC),
    )
    await db_session.commit()

    await _beat(client, member, member_token, cluster_join_state=CLUSTER_JOIN_STATE_LEFT)
    await db_session.refresh(member)
    assert member.cluster_role is None
    assert member.desired_cluster_role is None
    assert member.evict_requested is True
    assert member.evict_after_demote is True
    assert member.cluster_join_state == CLUSTER_JOIN_STATE_EVICTING

    # The node keeps reporting ``left``; that alone must not settle the row.
    await _beat(client, member, member_token, cluster_join_state=CLUSTER_JOIN_STATE_LEFT)
    await db_session.refresh(member)
    assert member.cluster_join_state == CLUSTER_JOIN_STATE_EVICTING

    out = await _beat(client, seed, seed_token)
    assert member.hostname in out["evict_node_names"]
    # #1541 (walk finding 1) — it is a demote's cleanup, not a Replace: the
    # seed must not arm #1059's size hold on it, or the cluster stays at its
    # old size for good. The committed count already excludes it.
    assert member.hostname in out["demote_evict_node_names"]
    assert member.hostname not in out["replace_node_names"]
    assert out["control_plane_size"] == 1

    await _beat(client, seed, seed_token, evicted_node_names=[member.hostname])
    await db_session.refresh(member)
    assert member.cluster_join_state == CLUSTER_JOIN_STATE_LEFT
    assert member.evict_requested is False
    assert member.evict_after_demote is False


@pytest.mark.asyncio
async def test_the_seed_is_told_the_demote_target_before_the_leavers_leave(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """#1261 — an accepted demote drops the committed count only when the
    leaver reports ``left``, minutes later. The seed is told the size the
    cluster is headed for at once, so it can lower the synchronous Postgres
    block before a commit waits on a departing standby."""
    seed, seed_token, _ = await _seed_and_ghost(db_session)
    await _row(
        db_session,
        f"member-{uuid.uuid4().hex[:6]}",
        appliance_variant="appliance",
        cluster_role=CLUSTER_ROLE_MEMBER,
        desired_cluster_role=DESIRED_CLUSTER_ROLE_NONE,
        cluster_join_state=CLUSTER_JOIN_STATE_LEAVING,
        cluster_join_state_at=datetime.now(UTC),
    )
    stays, _ = await _row(
        db_session,
        f"member-{uuid.uuid4().hex[:6]}",
        appliance_variant="appliance",
        cluster_role=CLUSTER_ROLE_MEMBER,
    )
    await db_session.commit()

    out = await _beat(client, seed, seed_token)
    assert out["control_plane_size"] == 3
    assert out["control_plane_size_target"] == 2
    assert stays.hostname not in out["evict_node_names"]
