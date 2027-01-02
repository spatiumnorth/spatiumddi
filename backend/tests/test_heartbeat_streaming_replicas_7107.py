"""#7107 — the heartbeat says how many replicas stream.

With durability ``required`` the seed may ask for no more replicas than there
are. The Ready count it reads itself comes late: CloudNativePG counts a replica
that stopped for another 20 seconds, and one that runs without replicating for
good.
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.settings import PlatformSettings
from app.services.appliance import postgres_instances
from tests.test_restore_keeps_cluster_membership_6256 import _Cluster

pytestmark = pytest.mark.asyncio

_REPLAYS = "0/3000000"


@pytest.fixture
async def cluster(db_session: AsyncSession) -> _Cluster:
    cluster = _Cluster(db_session)
    await cluster.seed()
    return cluster


async def _walsenders(db: AsyncSession, *rows: tuple[str, str | None, str | None]) -> None:
    """The primary's list, as a temporary table that hides the real view."""
    await db.execute(
        text(
            "CREATE TEMP TABLE pg_stat_replication "
            "(application_name text, state text, replay_lsn pg_lsn)"
        )
    )
    for name, state, replayed in rows:
        await db.execute(
            text("INSERT INTO pg_stat_replication VALUES (:n, :s, CAST(:r AS text)::pg_lsn)"),
            {"n": name, "s": state, "r": replayed},
        )


@pytest.mark.parametrize(
    ("rows", "count"),
    [
        ([], 0),
        ([("pg-2", "streaming", _REPLAYS), ("pg-3", "streaming", _REPLAYS)], 2),
        ([("pg-2", "streaming", _REPLAYS), ("pg-3", "catchup", _REPLAYS)], 1),
        # A base backup under way has two lines, and the one that streams never
        # says how far it has replayed.
        (
            [
                ("pg-2", "streaming", _REPLAYS),
                ("pg-3-join", "backup", None),
                ("pg-3-join", "streaming", None),
            ],
            1,
        ),
        # A replica that came back before its old line was gone.
        ([("pg-2", "streaming", _REPLAYS), ("pg-2", "streaming", _REPLAYS)], 1),
        # The app's role is not in ``pg_monitor`` (``appRoleMonitor: false``, or not
        # granted yet): it sees the names and no state. That is not known, not none.
        ([("pg-2", None, None), ("pg-3", None, None)], None),
    ],
)
async def test_a_replica_counts_when_it_streams_and_replays(
    db_session: AsyncSession, rows: list[tuple[str, str | None, str | None]], count: int | None
) -> None:
    await _walsenders(db_session, *rows)
    assert await postgres_instances.count_streaming_replicas(db_session) == count


async def test_the_real_view_of_a_primary_without_replicas(db_session: AsyncSession) -> None:
    assert await postgres_instances.count_streaming_replicas(db_session) == 0


async def test_a_view_that_cannot_be_read_is_not_known(db_session: AsyncSession) -> None:
    await db_session.execute(text("CREATE TEMP TABLE pg_stat_replication (nothing int)"))
    assert await postgres_instances.count_streaming_replicas(db_session) is None
    # The caller's transaction goes on.
    assert await db_session.scalar(text("SELECT 1")) == 1


@pytest.mark.parametrize(
    ("saved", "told"),
    [
        ({"enabled": True, "number": 1, "data_durability": "required"}, 1),
        # The supervisor takes a setting without a durability for `required`.
        ({"enabled": True, "number": 1}, 1),
        ({"enabled": True, "number": 1, "data_durability": "preferred"}, None),
        ({"enabled": False, "number": 1, "data_durability": "required"}, None),
        ({}, None),
    ],
)
async def test_the_seed_is_told_while_required_is_saved(
    cluster: _Cluster,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    saved: dict,
    told: int | None,
) -> None:
    count = AsyncMock(return_value=1)
    monkeypatch.setattr(postgres_instances, "count_streaming_replicas", count)
    settings_row = await cluster.db.get(PlatformSettings, 1)
    settings_row.postgres_synchronous = saved
    await cluster.db.commit()

    answer = await cluster.heartbeat(client, "node1", None)

    assert answer["postgres_streaming_replicas"] == told
    assert answer["desired_postgres_synchronous"] == saved
    assert count.await_count == (told is not None)
