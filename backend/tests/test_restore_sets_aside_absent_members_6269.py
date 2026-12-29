"""A restore onto another cluster drops the members that cluster has no node for.

A three-node backup restored onto one rebuilt node used to leave the two other
members counted, so the database was asked for instances no node could run
(#6269); under another hostname the old seed stayed ``primary`` as well, which
nothing in Fleet could remove (#6270). Each case archives a control plane,
replaces it with what the rebuilt install holds, and restores through
``apply_backup_restore`` with the real ``pg_dump`` / ``pg_restore``. Only the
cluster's Node list is stood in for.
"""

from __future__ import annotations

import shutil
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from httpx import AsyncClient
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.appliance import supervisor as supervisor_mod
from app.models.appliance import Appliance
from app.models.settings import PlatformSettings
from app.services.appliance import k8s
from app.services.appliance.ca import generate_session_token
from app.services.backup import cluster_nodes, restore
from app.services.backup.migrations import MigrationOutcome
from app.services.backup.rewrap import RewrapOutcome
from tests.test_appliance_revoke_cluster_member import _revoke, _superadmin_headers
from tests.test_restore_clears_newer_schema import _URL, _create_db, _drop_db, _pg_dump
from tests.test_restore_keeps_cluster_membership_6256 import _TEST_DB, _Cluster

pytestmark = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("pg_dump", "pg_restore", "psql")),
    reason="needs the PostgreSQL client tools",
)

_SYNC = {"enabled": True, "method": "any", "number": 1, "data_durability": "required"}


@pytest.fixture
async def cluster(db_session: AsyncSession) -> _Cluster:
    cluster = _Cluster(db_session)
    await cluster.seed()
    return cluster


def _nodes(monkeypatch: pytest.MonkeyPatch, *names: str) -> None:
    monkeypatch.setattr(cluster_nodes, "_cluster_node_names", lambda: set(names))


async def _archive(cluster: _Cluster, tmp_path: Path) -> bytes:
    dump = tmp_path / "archive.dump"
    await _pg_dump(_TEST_DB, dump, "custom")
    return dump.read_bytes()


async def _rebuild(cluster: _Cluster, hostname: str) -> None:
    """The install a fresh ISO leaves: its own row only, with no role."""
    await cluster.db.execute(delete(Appliance))
    await cluster.db.commit()
    await cluster.add(hostname, last_seen_at=datetime.now(UTC))
    await cluster.db.commit()
    # The add() helper only calls "node1" a control plane.
    (await cluster.row(hostname)).appliance_variant = "control-plane"
    await cluster.db.commit()


async def _restore(
    cluster: _Cluster, monkeypatch: pytest.MonkeyPatch, dump: bytes
) -> restore.RestoreOutcome:
    manifest = {"format_version": next(iter(restore.SUPPORTED_FORMAT_VERSIONS))}

    async def none(*_a, **_k):
        return None

    async def no_warnings(_url):
        return []

    async def up_to_date(**_k):
        return MigrationOutcome(
            state="up_to_date", source_head=None, local_head=None, migrations_applied=[]
        )

    async def rewrapped(**_k):
        return RewrapOutcome()

    monkeypatch.setattr(
        restore, "extract_archive_members", lambda _b: (manifest, dump, "custom", b"enc")
    )
    monkeypatch.setattr(restore, "decrypt_secrets", lambda *_a, **_k: {})
    monkeypatch.setattr(restore, "schema_direction_error", lambda _v: None)
    monkeypatch.setattr(restore, "_write_pre_restore_safety_dump", none)
    monkeypatch.setattr(restore, "maybe_upgrade_after_restore", up_to_date)
    monkeypatch.setattr(restore, "rewrap_secrets", rewrapped)
    monkeypatch.setattr(restore, "_collect_post_restore_warnings", no_warnings)
    await cluster.db.close()
    return await restore.apply_backup_restore(
        cluster.db,
        db_url=_URL,
        archive_bytes=b"zip",
        passphrase="hunter2hunter2",
        confirmation_phrase=restore.CONFIRM_PHRASE,
    )


async def _roles(cluster: _Cluster) -> dict[str, str | None]:
    rows = await cluster.db.execute(
        select(Appliance.hostname, Appliance.cluster_role).order_by(Appliance.hostname)
    )
    return {hostname: role for hostname, role in rows}


async def _assert_ready_changes_nothing(
    cluster: _Cluster, client: AsyncClient, hostname: str
) -> None:
    await cluster.heartbeat(client, hostname, "ready")
    row = await cluster.row(hostname)
    assert (row.cluster_role, row.cluster_join_state) == (None, "evicting")


async def _evicted(cluster: _Cluster, client: AsyncClient, *names: str) -> None:
    resp = await client.post(
        "/api/v1/appliance/supervisor/heartbeat",
        json={
            "appliance_id": str(cluster.ids["node1"]),
            "session_token": cluster.tokens["node1"],
            "evicted_node_names": list(names),
        },
    )
    assert resp.status_code == 200, resp.text


async def _rows(cluster: _Cluster) -> list[Appliance]:
    rows = await cluster.db.execute(select(Appliance).execution_options(populate_existing=True))
    return list(rows.scalars())


async def _size(cluster: _Cluster, client: AsyncClient, hostname: str) -> dict:
    """What the rebuilt node's own supervisor is told."""
    row = await cluster.row(hostname)
    token, row.session_token_hash = generate_session_token()
    await cluster.db.commit()
    cluster.ids[hostname], cluster.tokens[hostname] = row.id, token
    return await cluster.heartbeat(client, hostname, None)


@pytest.mark.asyncio
async def test_a_rebuilt_node_under_the_seeds_name_is_the_whole_control_plane(
    cluster: _Cluster, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    settings_row = await cluster.db.get(PlatformSettings, 1)
    settings_row.postgres_synchronous = _SYNC
    await cluster.db.commit()
    dump = await _archive(cluster, tmp_path)
    await _rebuild(cluster, "node1")
    _nodes(monkeypatch, "node1")

    outcome = await _restore(cluster, monkeypatch, dump)

    assert await _roles(cluster) == {"node1": "primary", "node2": None, "node3": None}
    answer = await _size(cluster, client, "node1")
    assert (answer["control_plane_size"], answer["control_plane_size_target"]) == (1, 1)
    assert answer["cluster_peer_cidrs"] == []
    # As after a demote, so the seed lowers the database past a copy that is
    # not ready. Not a Replace, which would hold the size.
    assert sorted(answer["demote_evict_node_names"]) == ["node2", "node3"]
    assert sorted(answer["evict_node_names"]) == ["node2", "node3"]
    assert answer["replace_node_names"] == []
    # The saved setting is restored; on one instance the supervisor renders it off.
    assert answer["desired_postgres_synchronous"] == _SYNC
    said = "\n".join(outcome.warnings)
    assert "node2 (was a member), node3 (was a member)" in said
    assert "node1 is now recorded as the control-plane seed" in said
    assert "The archive lists" not in said
    assert sorted(r["hostname"] for r in outcome.set_aside_appliances) == ["node2", "node3"]

    # An old member that is switched on again, before the seed has answered.
    await _assert_ready_changes_nothing(cluster, client, "node2")
    # The seed reports what etcd no longer lists.
    await _evicted(cluster, client, "node2", "node3")
    for hostname in ("node2", "node3"):
        row = await cluster.row(hostname)
        assert (row.cluster_join_state, row.evict_requested, row.evict_after_demote) == (
            "left",
            False,
            False,
        )
    assert (await _size(cluster, client, "node1"))["evict_node_names"] == []


@pytest.mark.asyncio
async def test_under_another_name_the_old_seed_can_be_removed(
    cluster: _Cluster, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    dump = await _archive(cluster, tmp_path)
    await _rebuild(cluster, "Fresh")
    _nodes(monkeypatch, "fresh")  # k3s lowercases the Node's name

    outcome = await _restore(cluster, monkeypatch, dump)

    assert await _roles(cluster) == {
        "Fresh": "primary",
        "node1": None,
        "node2": None,
        "node3": None,
    }
    assert "node1 (was the seed)" in "\n".join(outcome.warnings)
    assert (await _size(cluster, client, "Fresh"))["control_plane_size"] == 1
    headers = await _superadmin_headers(cluster.db)
    await cluster.db.commit()
    resp = await _revoke(client, headers, await cluster.row("node1"))
    assert resp.status_code in (200, 204), resp.text


@pytest.mark.asyncio
async def test_a_lost_database_on_a_running_cluster_keeps_its_members(
    cluster: _Cluster, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    dump = await _archive(cluster, tmp_path)
    await _rebuild(cluster, "node1")
    _nodes(monkeypatch, "node1", "node2", "node3")

    outcome = await _restore(cluster, monkeypatch, dump)

    assert await _roles(cluster) == {"node1": "primary", "node2": "member", "node3": "member"}
    assert outcome.set_aside_appliances == []
    answer = await _size(cluster, client, "node1")
    assert (answer["control_plane_size"], answer["evict_node_names"]) == (3, [])


@pytest.mark.asyncio
async def test_a_restore_on_the_same_cluster_changes_nothing(
    cluster: _Cluster, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    dump = await _archive(cluster, tmp_path)
    _nodes(monkeypatch, "node1", "node2", "node3")

    outcome = await _restore(cluster, monkeypatch, dump)

    assert await _roles(cluster) == {"node1": "primary", "node2": "member", "node3": "member"}
    assert outcome.set_aside_appliances == []
    assert not [w for w in outcome.warnings if "seed" in w or "control plane" in w]
    assert not [r for r in await _rows(cluster) if r.evict_requested]


@pytest.mark.asyncio
async def test_a_second_restore_keeps_an_eviction_the_seed_has_not_confirmed(
    cluster: _Cluster, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    dump = await _archive(cluster, tmp_path)
    await _rebuild(cluster, "node1")
    _nodes(monkeypatch, "node1")
    await _restore(cluster, monkeypatch, dump)

    await _restore(cluster, monkeypatch, dump)

    assert await _roles(cluster) == {"node1": "primary", "node2": None, "node3": None}
    answer = await _size(cluster, client, "node1")
    assert sorted(answer["demote_evict_node_names"]) == ["node2", "node3"]
    assert answer["replace_node_names"] == []
    await _evicted(cluster, client, "node2", "node3")
    assert {(r.hostname, r.cluster_join_state) for r in await _rows(cluster)} == {
        ("node1", None),
        ("node2", "left"),
        ("node3", "left"),
    }


@pytest.mark.asyncio
async def test_onto_another_formed_cluster_nothing_is_evicted(
    cluster: _Cluster, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Three new nodes that already are a control plane: its own rows are the
    members, and the archive's are not handed to its seed."""
    dump = await _archive(cluster, tmp_path)
    await cluster.db.execute(delete(Appliance))
    await cluster.db.commit()
    await cluster.add("new1", cluster_role="primary")
    for hostname in ("new2", "new3"):
        await cluster.add(hostname, cluster_role="member", cluster_join_state="ready")
    await cluster.db.commit()
    _nodes(monkeypatch, "new1", "new2", "new3")

    await _restore(cluster, monkeypatch, dump)

    roles = await _roles(cluster)
    assert {name: role for name, role in roles.items() if role} == {
        "new1": "primary",
        "new2": "member",
        "new3": "member",
    }
    assert not [r for r in await _rows(cluster) if r.evict_requested]


@pytest.mark.asyncio
async def test_restoring_again_repairs_an_install_already_left_with_a_dead_seed(
    cluster: _Cluster, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    dump = await _archive(cluster, tmp_path)
    # What an earlier restore left: the archive's three rows beside the new one.
    cluster.db.add(
        Appliance(
            id=uuid.uuid4(),
            hostname="fresh",
            state="approved",
            public_key_der=b"fresh",
            public_key_fingerprint=uuid.uuid4().hex * 2,
            appliance_variant="control-plane",
            last_seen_at=datetime.now(UTC),
        )
    )
    await cluster.db.commit()
    _nodes(monkeypatch, "fresh")

    await _restore(cluster, monkeypatch, dump)

    assert await _roles(cluster) == {
        "fresh": "primary",
        "node1": None,
        "node2": None,
        "node3": None,
    }


@pytest.mark.asyncio
async def test_restoring_again_frees_an_install_stuck_on_its_old_members(
    cluster: _Cluster, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """What an earlier release left: the rebuilt node has the old seed's row
    with no role, and the two members, which have no node, still counted."""
    dump = await _archive(cluster, tmp_path)
    row = await cluster.row("node1")
    row.cluster_role, row.last_seen_at = None, datetime.now(UTC)
    await cluster.db.commit()
    _nodes(monkeypatch, "node1")

    await _restore(cluster, monkeypatch, dump)

    answer = await _size(cluster, client, "node1")
    assert answer["control_plane_size"] == 1
    assert sorted(answer["demote_evict_node_names"]) == ["node2", "node3"]


@pytest.mark.asyncio
async def test_a_name_another_row_is_joining_under_is_not_evicted(
    cluster: _Cluster, client: AsyncClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A re-installed box pairs as a new row, and the seed removes etcd members
    by hostname."""
    await cluster.add("NODE2", desired_cluster_role="member", cluster_join_state="joining")
    await cluster.db.commit()
    dump = await _archive(cluster, tmp_path)
    _nodes(monkeypatch, "node1")

    await _restore(cluster, monkeypatch, dump)

    assert (await cluster.row("node2")).cluster_role is None
    answer = await _size(cluster, client, "node1")
    assert answer["demote_evict_node_names"] == ["node3"]


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["compose", "unreadable", "unmatched"])
async def test_without_a_node_list_to_match_the_roles_stay(
    cluster: _Cluster, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: str
) -> None:
    dump = await _archive(cluster, tmp_path)
    await _rebuild(cluster, "fresh")

    def names() -> set[str] | None:
        if case == "compose":
            return None
        if case == "unreadable":
            raise k8s.KubeapiUnavailableError("timed out")
        return {"some-worker"}

    monkeypatch.setattr(cluster_nodes, "_cluster_node_names", names)

    outcome = await _restore(cluster, monkeypatch, dump)

    assert await _roles(cluster) == {
        "fresh": None,
        "node1": "primary",
        "node2": "member",
        "node3": "member",
    }
    said = "\n".join(outcome.warnings)
    assert "The archive lists node2, node3 as control-plane members" in said
    assert ("Could not read this cluster's nodes (timed out)" in said) == (case == "unreadable")


@pytest.mark.asyncio
async def test_a_schema_older_than_the_eviction_columns_is_settled_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A put-back leaves the schema as old as the archive."""
    name = await _create_db(
        "CREATE TABLE appliance (id uuid PRIMARY KEY, hostname text, state text, "
        "appliance_variant text, cluster_role text);"
        "INSERT INTO appliance VALUES "
        f"('{uuid.uuid4()}', 'node1', 'approved', 'control-plane', 'primary'), "
        f"('{uuid.uuid4()}', 'node2', 'approved', 'appliance', 'member');"
    )
    _nodes(monkeypatch, "node1")
    try:
        out = await cluster_nodes.settle(_URL.rsplit("/", 1)[0] + f"/{name}")
    finally:
        await _drop_db(name)
    assert [r["hostname"] for r in out.set_aside] == ["node2"]
    assert out.seed is None


@pytest.mark.asyncio
@pytest.mark.parametrize("has_node", [False, True], ids=["no-node", "has-node"])
async def test_a_ready_report_takes_back_only_a_member_with_a_node(
    cluster: _Cluster,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    has_node: bool,
) -> None:
    """The old members can still be running, on the cluster left behind."""
    dump = await _archive(cluster, tmp_path)
    await _rebuild(cluster, "node1")
    _nodes(monkeypatch, "node1")
    await _restore(cluster, monkeypatch, dump)
    # "Clear stuck state" (or a role lost without an eviction) leaves a row
    # whose node's own report counts again.
    row = await cluster.row("node2")
    row.evict_requested = row.evict_after_demote = False
    row.cluster_join_state = None
    await cluster.db.commit()
    names = {"node1": True, "node2": True} if has_node else {"node1": True}
    monkeypatch.setattr(supervisor_mod, "_node_ready_map", lambda: names)

    await cluster.heartbeat(client, "node2", "ready")

    assert (await cluster.row("node2")).cluster_role == ("member" if has_node else None)
    size = (await _size(cluster, client, "node1"))["control_plane_size"]
    assert size == (2 if has_node else 1)


# ── Replace, for a member that has no node ───────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("nodes", "silent", "cleanup"),
    [
        ({"node1": True}, True, True),
        ({"node1": True, "node2": False}, True, False),  # died, its Node stays
        ({"node1": True}, False, False),  # still heartbeating
        (None, True, False),  # not on k3s
    ],
    ids=["no-node", "dead-node", "alive", "no-kubeapi"],
)
async def test_replace_of_a_member_with_no_node_lets_the_seed_scale_down(
    cluster: _Cluster,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    nodes: dict[str, bool] | None,
    silent: bool,
    cleanup: bool,
) -> None:
    row = await cluster.row("node2")
    row.last_seen_at = datetime.now(UTC) - (timedelta(days=1) if silent else timedelta(0))
    headers = await _superadmin_headers(cluster.db)
    await cluster.db.commit()
    monkeypatch.setattr(supervisor_mod, "_node_ready_map", lambda: nodes)

    resp = await client.post(
        f"/api/v1/appliance/fleet/control-plane/{row.id}/replace", headers=headers
    )

    assert resp.status_code == 200, resp.text
    answer = await cluster.heartbeat(client, "node1", None)
    assert answer["control_plane_size"] == 2
    assert answer["demote_evict_node_names"] == (["node2"] if cleanup else [])
    assert answer["replace_node_names"] == ([] if cleanup else ["node2"])
    assert (await cluster.row("node2")).cluster_role is None
