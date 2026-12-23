"""A restore does not bring a cluster membership change back (#6256).

An archive taken during a promote, a demote or a Replace holds it as pending on
the appliance row. Restoring it used to ask for it again: a healthy member was
told to leave (and wiped itself), or the seed was told to evict it.

Each case seeds a three-node control plane, archives it, changes it to what the
nodes are now, and replays the archive over it with the real ``pg_dump`` /
``pg_restore`` / ``psql``. Then the nodes heartbeat, and what they are answered
is handed to the supervisor's own functions.
"""

from __future__ import annotations

import importlib.util
import shutil
import sys
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType

import asyncpg
import pytest
from httpx import AsyncClient
from sqlalchemy import delete, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.appliance import supervisor as supervisor_mod
from app.config import settings
from app.core.agent_wake import WakeResult
from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.models.settings import PlatformSettings
from app.services.appliance.ca import generate_session_token
from app.services.backup import appliance_identity, restore
from tests.test_restore_clears_newer_schema import _URL, _create_db, _drop_db, _pg_dump

pytestmark = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("pg_dump", "pg_restore", "psql")),
    reason="needs the PostgreSQL client tools",
)

_TEST_DB = _URL.rsplit("/", 1)[1]
_SEED_URL = "https://10.0.0.1:6443"
_APPLIANCE_STATE = (
    Path(__file__).resolve().parents[2] / "agent/supervisor/spatium_supervisor/appliance_state.py"
)

_MEMBER = {"cluster_role": "member", "cluster_join_state": "ready"}
_NOT_MEMBER = {"cluster_role": None, "cluster_join_state": "left"}


def _joining() -> dict:
    return {
        "cluster_role": None,
        "desired_cluster_role": "member",
        "cluster_join_state": "joining",
        "cluster_join_state_at": datetime.now(UTC) - timedelta(days=1),
        "cluster_transition_id": str(uuid.uuid4()),
        "cluster_transition_at": datetime.now(UTC) - timedelta(days=1),
        "desired_k3s_server_url": _SEED_URL,
        "desired_k3s_join_token_encrypted": b"token",
    }


_LEAVING = {
    "cluster_role": "member",
    "desired_cluster_role": "none",
    "cluster_join_state": "leaving",
}
_EVICTING = {"cluster_role": None, "cluster_join_state": "evicting", "evict_requested": True}

_BLANK = {
    "cluster_role": None,
    "desired_cluster_role": None,
    "cluster_join_state": None,
    "cluster_join_reason": None,
    "cluster_join_state_at": None,
    "cluster_transition_id": None,
    "cluster_transition_at": None,
    "desired_k3s_server_url": None,
    "desired_k3s_join_token_encrypted": None,
    "evict_requested": False,
    "evict_after_demote": False,
}


@pytest.fixture
def supervisor(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> ModuleType:
    """The supervisor's ``appliance_state``, with its host files in tmp_path."""
    name = "supervisor_appliance_state_6256"
    spec = importlib.util.spec_from_file_location(name, _APPLIANCE_STATE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, module)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "detect_deployment_kind", lambda: "appliance")
    for attr in (
        "_CLUSTER_JOIN_TRIGGER_FILE",
        "_CLUSTER_LEAVE_TRIGGER_FILE",
        "_CLUSTER_JOIN_STATE_SIDECAR",
        "_CLUSTER_JOIN_STATE_CONSUMED",
        "_CLUSTER_JOIN_TRANSITION",
    ):
        monkeypatch.setattr(module, attr, tmp_path / attr.lower())
    return module


class _Cluster:
    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.ids: dict[str, uuid.UUID] = {}
        self.tokens: dict[str, str] = {}

    async def add(self, hostname: str, **columns: object) -> None:
        token, token_hash = generate_session_token()
        ip = f"10.0.0.{len(self.ids) + 1}"
        row = Appliance(
            id=uuid.uuid4(),
            hostname=hostname,
            state=APPLIANCE_STATE_APPROVED,
            public_key_der=hostname.encode(),
            public_key_fingerprint=uuid.uuid4().hex * 2,
            cert_serial=uuid.uuid4().hex[:8],
            deployment_kind="appliance",
            appliance_variant="control-plane" if hostname == "node1" else "appliance",
            session_token_hash=token_hash,
            node_ip=ip,
            node_ips=[ip],
            **columns,
        )
        self.db.add(row)
        self.ids[hostname], self.tokens[hostname] = row.id, token

    async def seed(self) -> None:
        """A formed three-node control plane."""
        self.db.add(PlatformSettings(id=1, supervisor_registration_enabled=True))
        await self.add("node1", cluster_role="primary")
        await self.add("node2", **_MEMBER)
        await self.add("node3", **_MEMBER)
        await self.db.commit()

    async def row(self, hostname: str) -> Appliance:
        return (
            await self.db.execute(
                select(Appliance)
                .where(Appliance.hostname == hostname)
                .execution_options(populate_existing=True)
            )
        ).scalar_one()

    async def set(self, hostname: str, columns: dict) -> None:
        row = await self.row(hostname)
        for column, value in {**_BLANK, **columns}.items():
            setattr(row, column, value)
        await self.db.commit()

    async def restore_over(
        self, tmp_path: Path, *, archive: dict[str, dict], live: dict[str, dict]
    ) -> list[str]:
        """Archive the cluster as ``archive``, change it to ``live``, replay."""
        for hostname, columns in archive.items():
            await self.set(hostname, columns)
        dump = tmp_path / "archive.dump"
        await _pg_dump(_TEST_DB, dump, "custom")
        for hostname, columns in live.items():
            await self.set(hostname, columns)
        await self.db.close()
        return await restore._run_pg_restore(dump, _URL)

    async def heartbeat(self, client: AsyncClient, hostname: str, state: str | None) -> dict:
        resp = await client.post(
            "/api/v1/appliance/supervisor/heartbeat",
            json={
                "appliance_id": str(self.ids[hostname]),
                "session_token": self.tokens[hostname],
                "cluster_join_state": state,
            },
        )
        assert resp.status_code == 200, resp.text
        return resp.json()


@pytest.fixture
async def cluster(db_session: AsyncSession) -> _Cluster:
    cluster = _Cluster(db_session)
    await cluster.seed()
    return cluster


def _node_reports(supervisor: ModuleType, state: str) -> str:
    """What the node's host runner last wrote, as the supervisor reports it."""
    supervisor._CLUSTER_JOIN_STATE_SIDECAR.write_text(f"{state}\t{_SEED_URL}\n")
    reported, _ = supervisor.read_cluster_join_state()
    return reported


def _assert_nothing_fires(supervisor: ModuleType, answer: dict) -> None:
    """The answer makes the supervisor neither join nor leave. The token travels
    sealed to a real supervisor, so one is handed in here."""
    assert not supervisor.maybe_fire_cluster_join(
        answer["desired_cluster_role"],
        answer["desired_k3s_server_url"],
        "K10::token",
        answer["desired_cluster_transition_id"],
        answer["desired_cluster_transition_age_s"],
    )
    assert not supervisor.maybe_fire_cluster_leave(answer["desired_cluster_role"])
    assert not supervisor._CLUSTER_JOIN_TRIGGER_FILE.exists()
    assert not supervisor._CLUSTER_LEAVE_TRIGGER_FILE.exists()
    assert answer["desired_cluster_role"] is None


async def _assert_seed_sees(
    cluster: _Cluster, client: AsyncClient, *, size: int, peers: list[str]
) -> None:
    answer = await cluster.heartbeat(client, "node1", None)
    assert answer["evict_node_names"] == []
    assert answer["join_node_names"] == []
    assert answer["control_plane_size"] == size
    assert answer["control_plane_size_target"] == size
    assert answer["cluster_peer_cidrs"] == [f"{ip}/32" for ip in peers]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "archived",
    [_LEAVING, _joining(), _EVICTING, _NOT_MEMBER],
    ids=["leaving", "joining", "evicting", "not-a-member"],
)
async def test_a_healthy_member_stays_one(
    cluster: _Cluster,
    client: AsyncClient,
    supervisor: ModuleType,
    tmp_path: Path,
    archived: dict,
) -> None:
    warnings = await cluster.restore_over(
        tmp_path, archive={"node3": archived}, live={"node3": _MEMBER}
    )

    # Before any node has reported: the database is still sized for three, and
    # the seed is asked to evict nobody.
    await _assert_seed_sees(cluster, client, size=3, peers=["10.0.0.2", "10.0.0.3"])

    reported = _node_reports(supervisor, "ready")
    answer = await cluster.heartbeat(client, "node3", reported)
    _assert_nothing_fires(supervisor, answer)
    row = await cluster.row("node3")
    assert (row.cluster_role, row.cluster_join_state) == ("member", "ready")
    assert row.desired_cluster_role is None and not row.evict_requested
    await _assert_seed_sees(cluster, client, size=3, peers=["10.0.0.2", "10.0.0.3"])
    said = "\n".join(warnings)
    for label, columns in (("demote", _LEAVING), ("promote", _joining())):
        assert (f"{label} on node3" in said) == (
            archived.get("desired_cluster_role") == columns["desired_cluster_role"]
        )
    assert ("eviction on node3" in said) == bool(archived.get("evict_requested"))
    assert "Could not" not in said


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "archived", [_MEMBER, _LEAVING, _joining()], ids=["member", "leaving", "joining"]
)
async def test_a_node_that_has_left_since_is_not_brought_back(
    cluster: _Cluster,
    client: AsyncClient,
    supervisor: ModuleType,
    tmp_path: Path,
    archived: dict,
) -> None:
    """Both members were demoted since the archive (three to one, the odd-count
    rule's only demote there)."""
    warnings = await cluster.restore_over(
        tmp_path,
        archive={"node2": archived, "node3": archived},
        live={"node2": _NOT_MEMBER, "node3": _NOT_MEMBER},
    )

    reported = _node_reports(supervisor, "left")
    answer = await cluster.heartbeat(client, "node3", reported)
    _assert_nothing_fires(supervisor, answer)
    row = await cluster.row("node3")
    assert (row.cluster_role, row.cluster_join_state) == (None, "left")
    await _assert_seed_sees(cluster, client, size=1, peers=[])
    if archived.get("cluster_role"):
        assert "node3 (archive: member, kept: not a member)" in "\n".join(warnings)


@pytest.mark.asyncio
async def test_a_replaced_node_that_is_still_up_does_not_rejoin(
    cluster: _Cluster, client: AsyncClient, supervisor: ModuleType, tmp_path: Path
) -> None:
    """Such a node reports ``ready`` for ever (#1317)."""
    await cluster.restore_over(tmp_path, archive={}, live={"node3": _NOT_MEMBER})

    answer = await cluster.heartbeat(client, "node3", _node_reports(supervisor, "ready"))
    _assert_nothing_fires(supervisor, answer)
    assert (await cluster.row("node3")).cluster_role is None
    await _assert_seed_sees(cluster, client, size=2, peers=["10.0.0.2"])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "under_way", [_LEAVING, _joining(), _EVICTING], ids=["leaving", "joining", "evicting"]
)
async def test_a_change_under_way_before_the_restore_is_still_under_way(
    cluster: _Cluster, tmp_path: Path, under_way: dict
) -> None:
    warnings = await cluster.restore_over(tmp_path, archive={}, live={"node3": under_way})

    row = await cluster.row("node3")
    for column, value in under_way.items():
        assert getattr(row, column) == value, column
    assert not [w for w in warnings if "cluster change" in w]


@pytest.mark.asyncio
async def test_a_row_this_cluster_no_longer_has_is_not_a_member(
    cluster: _Cluster, client: AsyncClient, tmp_path: Path
) -> None:
    """Demoted and deleted since the archive: nothing will ever report for it."""
    await cluster.add("node4", **_MEMBER)
    await cluster.add("node5", **_EVICTING)
    await cluster.db.commit()
    dump = tmp_path / "archive.dump"
    await _pg_dump(_TEST_DB, dump, "custom")
    await cluster.db.execute(delete(Appliance).where(Appliance.hostname.in_(["node4", "node5"])))
    await cluster.db.commit()
    await cluster.db.close()

    warnings = await restore._run_pg_restore(dump, _URL)

    row = await cluster.row("node4")
    assert (row.cluster_role, row.cluster_join_state) == (None, None)
    await _assert_seed_sees(cluster, client, size=3, peers=["10.0.0.2", "10.0.0.3"])
    said = "\n".join(warnings)
    assert "this install's cluster did not have them: node4" in said
    assert "eviction on node5" in said


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "archived",
    [_LEAVING, _joining(), _EVICTING, _NOT_MEMBER],
    ids=["leaving", "joining", "evicting", "not-a-member"],
)
async def test_a_lost_database_takes_the_members_back_on_their_reports(
    cluster: _Cluster,
    client: AsyncClient,
    supervisor: ModuleType,
    tmp_path: Path,
    archived: dict,
) -> None:
    """No live rows to compare with: the archive's members stay counted, so the
    size does not drop on a guess, and nothing pending comes back."""
    await cluster.set("node3", archived)
    dump = tmp_path / "archive.dump"
    await _pg_dump(_TEST_DB, dump, "custom")
    await cluster.db.execute(delete(Appliance))
    await cluster.db.commit()
    await cluster.db.close()

    warnings = await restore._run_pg_restore(dump, _URL)

    answer = await cluster.heartbeat(client, "node3", _node_reports(supervisor, "ready"))
    _assert_nothing_fires(supervisor, answer)
    row = await cluster.row("node3")
    assert (row.cluster_role, row.cluster_join_state) == ("member", "ready")
    assert row.desired_cluster_role is None and not row.evict_requested
    await _assert_seed_sees(cluster, client, size=3, peers=["10.0.0.2", "10.0.0.3"])
    # Only a row that was a member in the archive is named as one.
    named = "node2, node3" if archived.get("cluster_role") else "node2"
    assert f"The archive lists {named} as control-plane members" in "\n".join(warnings)


@pytest.mark.asyncio
async def test_a_selective_restore_that_reloads_appliances_keeps_the_membership(
    cluster: _Cluster, tmp_path: Path
) -> None:
    from app.services.backup.sections import cascade_closure

    tables = sorted(cascade_closure(["user"]))
    assert "appliance" in tables
    await cluster.set("node3", _LEAVING)
    dump = tmp_path / "archive.dump"
    await _pg_dump(_TEST_DB, dump, "custom")
    await cluster.set("node3", _MEMBER)
    await cluster.db.close()

    await restore._run_selective_restore(dump, _URL, ["user", *(t for t in tables if t != "user")])

    row = await cluster.row("node3")
    assert (row.desired_cluster_role, row.cluster_join_state) == (None, "ready")


@pytest.mark.asyncio
async def test_an_archive_without_the_newer_columns_still_restores(tmp_path: Path) -> None:
    """A put-back leaves the schema as old as the archive: no transition id, no
    ``evict_after_demote``."""
    old = (
        "CREATE TABLE appliance (id integer PRIMARY KEY, hostname text, state text, "
        "cluster_role text, desired_cluster_role text, cluster_join_state text);"
        "INSERT INTO appliance VALUES (1, 'node1', 'approved', 'primary', NULL, NULL), "
    )
    source = await _create_db(old + "(2, 'node2', 'approved', 'member', 'none', 'leaving');")
    dest = await _create_db(old + "(2, 'node2', 'approved', 'member', NULL, 'ready');")
    dump = tmp_path / "older.dump"
    url = _URL.rsplit("/", 1)[0] + f"/{dest}"
    try:
        await _pg_dump(source, dump, "custom")
        said = await restore._run_pg_restore(dump, url)
        assert [w for w in said if "demote on node2" in w]
        assert not [w for w in said if "Could not" in w]
        assert await restore._run_pg_restore(dump, url)
    finally:
        await _drop_db(source)
        await _drop_db(dest)


# ── Five nodes, both directions ──────────────────────────────────────


_ALONE = {"cluster_role": None, "cluster_join_state": None}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("archived", "live", "size"),
    [(_ALONE, _MEMBER, 5), (_MEMBER, _NOT_MEMBER, 1)],
    ids=["archive-1-live-5", "archive-5-live-1"],
)
async def test_the_size_is_the_installs_before_any_report(
    cluster: _Cluster,
    client: AsyncClient,
    tmp_path: Path,
    archived: dict,
    live: dict,
    size: int,
) -> None:
    await cluster.add("node4", **_MEMBER)
    await cluster.add("node5", **_MEMBER)
    await cluster.db.commit()
    others = ["node2", "node3", "node4", "node5"]

    await cluster.restore_over(
        tmp_path, archive=dict.fromkeys(others, archived), live=dict.fromkeys(others, live)
    )

    peers = [f"10.0.0.{n}" for n in range(2, 6)] if size == 5 else []
    await _assert_seed_sees(cluster, client, size=size, peers=peers)


# ── Heartbeats while the restore lock is held ────────────────────────


async def _restore_lock():
    lock = await asyncpg.connect(str(settings.database_url).replace("+asyncpg", "", 1))
    await lock.fetchval("SELECT pg_advisory_lock($1)", restore._RESTORE_LOCK_KEY)
    return lock


@pytest.mark.asyncio
async def test_no_heartbeat_is_answered_while_a_restore_runs(
    cluster: _Cluster, client: AsyncClient
) -> None:
    """Between the replay and the identity carry (#4677) an appliance paired
    after the archive has no row, so a size computed then leaves it out."""
    body = {"appliance_id": str(cluster.ids["node1"]), "session_token": cluster.tokens["node1"]}
    lock = await _restore_lock()
    try:
        resp = await client.post("/api/v1/appliance/supervisor/heartbeat", json=body)
    finally:
        await lock.close()

    assert resp.status_code == 503, resp.text
    assert resp.headers["Retry-After"] == "1"
    assert (await cluster.row("node1")).last_seen_at is None
    await _assert_seed_sees(cluster, client, size=3, peers=["10.0.0.2", "10.0.0.3"])


@pytest.mark.asyncio
async def test_a_held_heartbeat_is_not_answered_when_a_restore_started_meanwhile(
    cluster: _Cluster, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    locks: list = []

    class _Sub:
        async def wait(self, _timeout: float) -> WakeResult:
            locks.append(await _restore_lock())
            return WakeResult.WAKE

    @asynccontextmanager
    async def _subscription(_channels: object):
        yield _Sub()

    monkeypatch.setattr(supervisor_mod, "wake_subscription", _subscription)
    try:
        resp = await client.post(
            "/api/v1/appliance/supervisor/heartbeat",
            json={
                "appliance_id": str(cluster.ids["node2"]),
                "session_token": cluster.tokens["node2"],
                "wait_seconds": 5,
            },
        )
    finally:
        for lock in locks:
            await lock.close()

    assert locks, "the heartbeat was not held"
    assert resp.status_code == 503, resp.text


# ── An archive older than the cluster columns ────────────────────────


_CLUSTER_COLUMNS = (
    "cluster_role",
    "desired_cluster_role",
    "cluster_join_state",
    "cluster_join_reason",
    "cluster_join_state_at",
    "cluster_transition_id",
    "cluster_transition_at",
    "desired_k3s_server_url",
    "desired_k3s_join_token_encrypted",
    "k3s_join_token_encrypted",
    "evict_requested",
    "evict_after_demote",
    "node_ip",
    "node_ips",
)


async def _ddl(*statements: str) -> None:
    conn = await asyncpg.connect(_URL.replace("+asyncpg", "", 1))
    try:
        for statement in statements:
            await conn.execute(statement)
    finally:
        await conn.close()


def _add_columns() -> list[str]:
    """What the post-restore migration does to such an archive."""
    out = []
    for name in _CLUSTER_COLUMNS:
        column = Appliance.__table__.c[name]
        ddl = column.type.compile(dialect=postgresql.dialect())
        extra = " NOT NULL DEFAULT false" if name.startswith("evict_") else ""
        out.append(f"ALTER TABLE appliance ADD COLUMN IF NOT EXISTS {name} {ddl}{extra}")
    return out


@pytest.mark.asyncio
async def test_an_archive_older_than_the_cluster_columns_keeps_the_membership(
    cluster: _Cluster, client: AsyncClient, tmp_path: Path
) -> None:
    """The replayed table has nowhere to put the live membership; it goes back
    after the migration, with the identity carry."""
    await cluster.db.commit()
    await cluster.db.close()
    snapshot = await appliance_identity.snapshot(_URL)
    assert snapshot is not None
    dump = tmp_path / "older.dump"
    try:
        # An old release's table: none of the columns. The dump is taken of
        # that, then the live install gets them (and its rows) back.
        live = tmp_path / "live.dump"
        await _pg_dump(_TEST_DB, live, "custom")
        await _ddl(*(f"ALTER TABLE appliance DROP COLUMN {c}" for c in _CLUSTER_COLUMNS))
        await _pg_dump(_TEST_DB, dump, "custom")
        await restore._run_pg_restore(live, _URL)

        warnings = await restore._run_pg_restore(dump, _URL)
        await _ddl(*_add_columns())
        await appliance_identity.adopt(_URL, snapshot)
    finally:
        await _ddl(*_add_columns())

    rows = {n: await cluster.row(n) for n in ("node1", "node2", "node3")}
    assert [r.cluster_role for r in rows.values()] == ["primary", "member", "member"]
    await _assert_seed_sees(cluster, client, size=3, peers=["10.0.0.2", "10.0.0.3"])
    assert "Could not" not in "\n".join(warnings)


@pytest.mark.asyncio
async def test_the_identity_carry_accepts_a_table_missing_some_cluster_columns(
    cluster: _Cluster,
) -> None:
    """A put-back leaves the table as old as the snapshot. A column it lacks
    must not cost the whole identity carry."""
    await cluster.db.commit()
    await cluster.db.close()
    snapshot = await appliance_identity.snapshot(_URL)
    assert snapshot is not None
    try:
        await _ddl(
            "ALTER TABLE appliance DROP COLUMN cluster_transition_id",
            "ALTER TABLE appliance DROP COLUMN evict_after_demote",
            "UPDATE appliance SET cluster_role = NULL",
        )
        outcome = await appliance_identity.adopt(_URL, snapshot)
    finally:
        await _ddl(*_add_columns())

    assert not [w for w in outcome.warnings if "could not" in w.lower()]
    assert (await cluster.row("node2")).cluster_role == "member"


# ── The archive's seed, with no cluster to compare with ──────────────


@pytest.mark.asyncio
async def test_the_archives_seed_is_named_on_a_fresh_appliance(
    cluster: _Cluster, tmp_path: Path
) -> None:
    """It stays ``primary`` and counted, so the warning has to say so."""
    dump = tmp_path / "archive.dump"
    await _pg_dump(_TEST_DB, dump, "custom")
    await cluster.db.execute(delete(Appliance))
    await cluster.add("fresh")
    await cluster.db.commit()
    await cluster.db.close()

    said = "\n".join(await restore._run_pg_restore(dump, _URL))

    assert (await cluster.row("node1")).cluster_role == "primary"
    assert "The archive lists node2, node3 as control-plane members" in said
    assert "node1 as the control-plane seed" in said
    # Replace alone does not size the database down, so the warning says so.
    assert "keeps asking for its copy until another appliance is promoted" in said
