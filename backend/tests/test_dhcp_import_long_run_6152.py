"""#6152 — a long DHCP import is followed to its end, not reported as failed.

A commit of thousands of reservations outlives the proxy's and the browser's
patience. Each commit now has a run record; ``background`` answers 202 and the
run is followed at ``/dhcp/import/runs``. A second start of the same import is
refused while the first runs, a change that waits on the rows it holds is told
so, and an Overwrite counts what it deleted.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import AsyncGenerator
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.api.v1.dhcp_import import router as router_mod
from app.config import settings
from app.db import get_db
from app.main import app
from app.models.audit import AuditLog
from app.models.dhcp import DHCPScope, DHCPStaticAssignment
from app.models.dns import DNSZone
from app.models.ipam import IPAddress
from app.services.dhcp_import import commit as commit_mod
from app.services.dhcp_import import runs
from app.services.dns import sync_job as sj
from tests.conftest import _TestSessionLocal
from tests.dns_sync_job_helpers import FakeAsyncRedis
from tests.test_dhcp_import_reservations_in_ipam_6078 import CIDR, _estate, _import, _res

pytestmark = pytest.mark.asyncio

BASE = "/api/v1/dhcp/import"


class _Redis(FakeAsyncRedis):
    """The job store's fake, with the sorted set the run list is kept in."""

    def __init__(self) -> None:
        super().__init__()
        self.sorted: dict[str, float] = {}

    async def zadd(self, key: str, mapping: dict[str, float]) -> None:
        self.sorted.update(mapping)

    async def zremrangebyrank(self, key: str, start: int, stop: int) -> None:
        for member in sorted(self.sorted, key=self.sorted.__getitem__)[start : stop + 1 or None]:
            if len(self.sorted) > -stop - 1:
                del self.sorted[member]

    async def zrevrange(self, key: str, start: int, stop: int) -> list[str]:
        return sorted(self.sorted, key=self.sorted.__getitem__, reverse=True)[start : stop + 1]


@pytest.fixture
def redis(monkeypatch: pytest.MonkeyPatch) -> _Redis:
    fake = _Redis()
    monkeypatch.setattr(sj, "make_async_redis", lambda *a, **k: fake)
    monkeypatch.setattr(runs, "session_factory", _TestSessionLocal)
    return fake


class _Gate:
    """Holds a commit inside its transaction until the test lets it go."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.inside = asyncio.Event()
        self.release = asyncio.Event()
        real = commit_mod._mirror_statics

        async def held(*args: Any, **kwargs: Any) -> Any:
            out = await real(*args, **kwargs)
            self.inside.set()
            await asyncio.wait_for(self.release.wait(), 30)
            return out

        monkeypatch.setattr(commit_mod, "_mirror_statics", held)


_OVERWRITE = {CIDR: {"action": "overwrite"}}
RESERVATIONS = [
    _res("10.71.5.1", "02:00:00:00:05:01", "one"),
    _res("10.71.5.2", "02:00:00:00:05:02", "two"),
    _res("10.71.5.3", "02:00:00:00:05:03", "three"),
]


async def _plan(
    client: AsyncClient, env: dict[str, Any], reservations: list[dict[str, str]]
) -> dict[str, Any]:
    conf = json.dumps({"Dhcp4": {"subnet4": [{"subnet": CIDR, "reservations": reservations}]}})
    preview = await client.post(
        f"{BASE}/kea/preview",
        headers=env["h"],
        files={"file": ("kea.conf", conf.encode(), "application/json")},
        data={"target_group_id": env["group"], "ipam_space_id": env["space"]},
    )
    assert preview.status_code == 200, preview.text
    return preview.json()


def _body(env: dict[str, Any], plan: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {
        "target_group_id": env["group"],
        "ipam_space_id": env["space"],
        "plan": plan,
        **extra,
    }


async def _ended(client: AsyncClient, env: dict[str, Any], run_id: str) -> dict[str, Any]:
    for _ in range(300):
        run = (await client.get(f"{BASE}/runs/{run_id}", headers=env["h"])).json()
        if run["status"] != "running":
            # Let the task finish releasing its claim.
            await asyncio.gather(*router_mod._background)
            return run
        await asyncio.sleep(0.1)
    raise AssertionError("the run did not end")


async def _statics(db: AsyncSession) -> list[str]:
    rows = await db.scalars(select(DHCPStaticAssignment))
    return sorted(str(r.ip_address) for r in rows)


@pytest.mark.parametrize(
    ("path", "source"), [("kea", "kea"), ("isc", "isc_dhcp"), ("windows", "windows_dhcp")]
)
async def test_background_commit_answers_at_once_and_is_followed(
    db_session: AsyncSession,
    client: AsyncClient,
    redis: _Redis,
    monkeypatch: pytest.MonkeyPatch,
    path: str,
    source: str,
) -> None:
    env = await _estate(db_session, dns=True)
    plan = {**await _plan(client, env, RESERVATIONS), "source": source}
    gate = _Gate(monkeypatch)

    started = await client.post(
        f"{BASE}/{path}/commit", headers=env["h"], json=_body(env, plan, background=True)
    )

    assert started.status_code == 202, started.text
    run = started.json()
    assert (run["status"], run["source"], run["reservations_total"]) == ("running", source, 3)
    await asyncio.wait_for(gate.inside.wait(), 30)
    # Another page, which did not start it, finds it.
    listed = (await client.get(f"{BASE}/runs", headers=env["h"])).json()
    assert [(r["run_id"], r["status"], r["current_scope"]) for r in listed] == [
        (run["run_id"], "running", CIDR)
    ]

    gate.release.set()
    ended = await _ended(client, env, run["run_id"])
    assert ended["status"] == "succeeded", ended
    assert ended["reservations_done"] == 3
    assert ended["result"]["total_reservations_created"] == 3
    assert await _statics(db_session) == ["10.71.5.1", "10.71.5.2", "10.71.5.3"]
    assert not any(k.startswith(runs.ACTIVE_PREFIX) for k in redis.store)


@pytest.mark.parametrize("background", [True, False])
async def test_the_same_import_is_not_started_twice(
    db_session: AsyncSession,
    client: AsyncClient,
    redis: _Redis,
    monkeypatch: pytest.MonkeyPatch,
    background: bool,
) -> None:
    env = await _estate(db_session)
    plan = await _plan(client, env, RESERVATIONS)
    gate = _Gate(monkeypatch)
    started = await client.post(
        f"{BASE}/kea/commit", headers=env["h"], json=_body(env, plan, background=True)
    )
    await asyncio.wait_for(gate.inside.wait(), 30)

    again = await client.post(
        f"{BASE}/kea/commit", headers=env["h"], json=_body(env, plan, background=background)
    )

    assert again.status_code == 409, again.text
    assert "already running" in again.json()["detail"]
    assert started.json()["run_id"] in again.json()["detail"]
    gate.release.set()
    await _ended(client, env, started.json()["run_id"])
    assert len(await _statics(db_session)) == 3


async def test_a_commit_that_waits_still_answers_and_is_recorded(
    db_session: AsyncSession, client: AsyncClient, redis: _Redis
) -> None:
    env = await _estate(db_session)
    plan = await _plan(client, env, RESERVATIONS)

    done = await client.post(f"{BASE}/kea/commit", headers=env["h"], json=_body(env, plan))

    assert done.status_code == 200, done.text
    assert done.json()["total_reservations_created"] == 3
    [run] = (await client.get(f"{BASE}/runs", headers=env["h"])).json()
    assert run["status"] == "succeeded" and run["result"] is None
    full = (await client.get(f"{BASE}/runs/{run['run_id']}", headers=env["h"])).json()
    assert full["result"]["total_reservations_created"] == 3


async def test_a_commit_that_waits_needs_no_redis(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Down:
        async def eval(self, *a: Any) -> Any:
            raise ConnectionError("down")

        async def aclose(self) -> None:
            pass

    monkeypatch.setattr(sj, "make_async_redis", lambda *a, **k: _Down())
    env = await _estate(db_session)
    plan = await _plan(client, env, RESERVATIONS)

    refused = await client.post(
        f"{BASE}/kea/commit", headers=env["h"], json=_body(env, plan, background=True)
    )
    done = await client.post(f"{BASE}/kea/commit", headers=env["h"], json=_body(env, plan))

    assert refused.status_code == 503, refused.text
    assert done.status_code == 200, done.text
    assert done.json()["total_reservations_created"] == 3


async def test_a_run_whose_process_died_reads_failed(
    db_session: AsyncSession,
    client: AsyncClient,
    redis: _Redis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = await _estate(db_session)
    plan = await _plan(client, env, RESERVATIONS)
    gate = _Gate(monkeypatch)
    run = (
        await client.post(
            f"{BASE}/kea/commit", headers=env["h"], json=_body(env, plan, background=True)
        )
    ).json()
    await asyncio.wait_for(gate.inside.wait(), 30)

    # No heartbeat: the claim lapsed.
    for key in [k for k in redis.store if k.startswith(runs.ACTIVE_PREFIX)]:
        del redis.store[key]
    stale = (await client.get(f"{BASE}/runs/{run['run_id']}", headers=env["h"])).json()

    assert stale["status"] == "failed"
    assert "api stopped" in stale["error"]
    gate.release.set()
    await asyncio.gather(*router_mod._background)


async def test_overwrite_counts_what_it_deletes(
    db_session: AsyncSession, client: AsyncClient, redis: _Redis
) -> None:
    env = await _estate(db_session, dns=True)
    first = await _plan(client, env, RESERVATIONS)
    await client.post(f"{BASE}/kea/commit", headers=env["h"], json=_body(env, first))
    second = await _plan(client, env, RESERVATIONS[:2])
    [conflict] = second["conflicts"]
    assert conflict["overwrite_removes"] == ["10.71.5.3"]

    done = await client.post(
        f"{BASE}/kea/commit",
        headers=env["h"],
        json=_body(env, second, conflict_actions={CIDR: {"action": "overwrite"}}),
    )

    [scope] = done.json()["scopes"]
    assert scope["addresses_removed"] == conflict["overwrite_removes"]
    assert scope["reservations_removed"] == conflict["existing_reservation_count"] == 3
    assert scope["pools_removed"] == conflict["existing_pool_count"] == 0
    assert done.json()["total_addresses_removed"] == 1
    audit = (
        await db_session.scalars(
            select(AuditLog).where(
                AuditLog.resource_type == "dhcp_scope", AuditLog.action == "update"
            )
        )
    ).one()
    assert audit.new_value["addresses_removed"] == ["10.71.5.3"]
    assert audit.new_value["reservations_removed"] == 3


async def test_a_scope_created_meanwhile_is_given_as_the_reason(
    db_session: AsyncSession,
    client: AsyncClient,
    redis: _Redis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = await _estate(db_session)
    plan = await _plan(client, env, RESERVATIONS)
    db_session.add(DHCPScope(group_id=uuid.UUID(env["group"]), subnet_id=uuid.UUID(env["subnet"])))
    await db_session.commit()

    async def not_yet_there(*a: Any, **k: Any) -> None:
        return None  # read before the other import committed

    monkeypatch.setattr(commit_mod, "_existing_scope", not_yet_there)
    done = await client.post(f"{BASE}/kea/commit", headers=env["h"], json=_body(env, plan))

    [scope] = done.json()["scopes"]
    assert scope["action_taken"] == "failed"
    assert "already has a scope for this subnet" in scope["error"]
    assert "INSERT" not in scope["error"] and "dhcp_scope" not in scope["error"]


async def test_a_scope_that_times_out_says_so(
    db_session: AsyncSession,
    client: AsyncClient,
    redis: _Redis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = await _estate(db_session)
    plan = await _plan(client, env, RESERVATIONS)

    async def timed_out(*a: Any, **k: Any) -> None:
        raise TimeoutError

    monkeypatch.setattr(commit_mod, "_mirror_statics", timed_out)
    done = await client.post(f"{BASE}/kea/commit", headers=env["h"], json=_body(env, plan))

    [scope] = done.json()["scopes"]
    assert "did not answer in time" in scope["error"], scope


@pytest.fixture
async def short_timeout_db(client: AsyncClient) -> AsyncGenerator[None, None]:
    """The request's database with a command timeout a test can outwait."""
    engine = create_async_engine(
        settings.database_url, poolclass=NullPool, connect_args={"command_timeout": 2}
    )
    factory = async_sessionmaker(engine, expire_on_commit=False)

    async def override() -> AsyncGenerator[AsyncSession, None]:
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = override
    yield
    await engine.dispose()


async def test_a_change_waiting_on_the_import_is_told_so(
    db_session: AsyncSession,
    client: AsyncClient,
    redis: _Redis,
    monkeypatch: pytest.MonkeyPatch,
    short_timeout_db: None,
) -> None:
    env = await _estate(db_session, dns=True)
    plan = await _plan(client, env, RESERVATIONS)
    zone = await db_session.get(DNSZone, env["zone"])
    assert zone is not None
    record_url = f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/records"
    await db_session.commit()
    gate = _Gate(monkeypatch)
    run = (
        await client.post(
            f"{BASE}/kea/commit", headers=env["h"], json=_body(env, plan, background=True)
        )
    ).json()
    await asyncio.wait_for(gate.inside.wait(), 30)

    blocked = await client.post(
        record_url,
        headers=env["h"],
        json={"name": "byhand", "record_type": "A", "value": "10.9.9.9"},
    )

    assert blocked.status_code == 503, blocked.text
    assert "A DHCP import is running" in blocked.json()["detail"]
    gate.release.set()
    await _ended(client, env, run["run_id"])


async def test_a_change_waiting_on_another_lock_is_not_told_it_is_the_import(
    db_session: AsyncSession,
    client: AsyncClient,
    redis: _Redis,
    monkeypatch: pytest.MonkeyPatch,
    short_timeout_db: None,
) -> None:
    env = await _estate(db_session, dns=True)
    plan = await _plan(client, env, RESERVATIONS)
    zone = await db_session.get(DNSZone, env["zone"])
    assert zone is not None
    other = DNSZone(
        group_id=zone.group_id,
        name="other.example.org.",
        zone_type="primary",
        primary_ns="ns1.other.example.org.",
        admin_email="admin.other.example.org.",
    )
    db_session.add(other)
    await db_session.commit()
    record_url = f"/api/v1/dns/groups/{zone.group_id}/zones/{other.id}/records"
    gate = _Gate(monkeypatch)
    run = (
        await client.post(
            f"{BASE}/kea/commit", headers=env["h"], json=_body(env, plan, background=True)
        )
    ).json()
    await asyncio.wait_for(gate.inside.wait(), 30)

    # The import holds its own zone; someone else holds this one.
    async with _TestSessionLocal() as holder:
        await holder.execute(select(DNSZone.id).where(DNSZone.id == other.id).with_for_update())
        blocked = await client.post(
            record_url,
            headers=env["h"],
            json={"name": "byhand", "record_type": "A", "value": "10.9.9.9"},
        )
        await holder.rollback()

    assert blocked.status_code == 503, blocked.text
    assert "DHCP import" not in blocked.json()["detail"]
    gate.release.set()
    await _ended(client, env, run["run_id"])


async def test_deleting_a_reservation_the_import_holds_is_told_so(
    db_session: AsyncSession,
    client: AsyncClient,
    redis: _Redis,
    monkeypatch: pytest.MonkeyPatch,
    short_timeout_db: None,
) -> None:
    """#6788: the wait is on the reservation's address row, whose statement
    names neither a subnet nor a zone."""
    env = await _estate(db_session, dns=True)
    await _import(client, env, RESERVATIONS)
    static_id = await db_session.scalar(
        select(DHCPStaticAssignment.id).where(DHCPStaticAssignment.ip_address == "10.71.5.1")
    )
    plan = await _plan(client, env, RESERVATIONS)
    await db_session.commit()
    gate = _Gate(monkeypatch)
    run = (
        await client.post(
            f"{BASE}/kea/commit",
            headers=env["h"],
            json=_body(env, plan, background=True, conflict_actions=_OVERWRITE),
        )
    ).json()
    await asyncio.wait_for(gate.inside.wait(), 30)

    blocked = await client.delete(f"/api/v1/dhcp/statics/{static_id}", headers=env["h"])

    assert blocked.status_code == 503, blocked.text
    assert "A DHCP import is running" in blocked.json()["detail"]
    gate.release.set()
    await _ended(client, env, run["run_id"])


@pytest.mark.parametrize("elsewhere", [False, True], ids=["no_import", "import_of_another"])
async def test_deleting_a_reservation_another_lock_holds_keeps_the_old_text(
    db_session: AsyncSession,
    client: AsyncClient,
    redis: _Redis,
    monkeypatch: pytest.MonkeyPatch,
    short_timeout_db: None,
    elsewhere: bool,
) -> None:
    env = await _estate(db_session, dns=True)
    await _import(client, env, RESERVATIONS)
    static_id = await db_session.scalar(
        select(DHCPStaticAssignment.id).where(DHCPStaticAssignment.ip_address == "10.71.5.1")
    )
    await db_session.commit()
    if elsewhere:
        # A running import that holds another subnet.
        run = await runs.ImportRun.start(
            group_id=uuid.uuid4(),
            source="kea",
            scope_keys=["x"],
            reservations_total=0,
            requested_by="t",
        )
        await run.holding(uuid.uuid4(), set())

    async with _TestSessionLocal() as holder:
        await holder.execute(
            select(IPAddress.id)
            .where(IPAddress.static_assignment_id == str(static_id))
            .with_for_update()
        )
        blocked = await client.delete(f"/api/v1/dhcp/statics/{static_id}", headers=env["h"])
        await holder.rollback()

    assert blocked.status_code == 503, blocked.text
    assert "DHCP import" not in blocked.json()["detail"]
    if elsewhere:
        await run.fail("done")


async def test_a_run_is_listed_again_after_redis_lost_its_data(
    db_session: AsyncSession,
    client: AsyncClient,
    redis: _Redis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = await _estate(db_session)
    plan = await _plan(client, env, RESERVATIONS)
    gate = _Gate(monkeypatch)
    run = (
        await client.post(
            f"{BASE}/kea/commit", headers=env["h"], json=_body(env, plan, background=True)
        )
    ).json()
    await asyncio.wait_for(gate.inside.wait(), 30)

    redis.store.clear()
    redis.sorted.clear()
    gate.release.set()
    await asyncio.gather(*router_mod._background)

    listed = (await client.get(f"{BASE}/runs", headers=env["h"])).json()
    assert [(r["run_id"], r["status"]) for r in listed] == [(run["run_id"], "succeeded")]


async def test_an_end_redis_did_not_take_is_written_when_it_is_back(
    db_session: AsyncSession,
    client: AsyncClient,
    redis: _Redis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(runs, "END_RETRY_S", 0.05)
    env = await _estate(db_session)
    plan = await _plan(client, env, RESERVATIONS)
    gate = _Gate(monkeypatch)
    run = (
        await client.post(
            f"{BASE}/kea/commit", headers=env["h"], json=_body(env, plan, background=True)
        )
    ).json()
    await asyncio.wait_for(gate.inside.wait(), 30)
    real_set = redis.set

    async def away(*a: Any, **k: Any) -> Any:
        raise ConnectionError("down")

    monkeypatch.setattr(redis, "set", away)
    gate.release.set()
    await asyncio.gather(*router_mod._background)
    monkeypatch.setattr(redis, "set", real_set)
    await asyncio.wait_for(asyncio.gather(*runs._unwritten), 30)

    ended = (await client.get(f"{BASE}/runs/{run['run_id']}", headers=env["h"])).json()
    assert ended["status"] == "succeeded", ended
    assert ended["result"]["total_reservations_created"] == 3
    assert not any(k.startswith(runs.ACTIVE_PREFIX) for k in redis.store)


async def test_a_timeout_with_no_import_keeps_its_own_answer(
    db_session: AsyncSession, redis: _Redis
) -> None:
    assert await runs.import_hold_detail(TimeoutError()) is None


async def test_preview_says_a_large_scope_holds_its_zone(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(commit_mod, "_LARGE_SCOPE", 3)
    env = await _estate(db_session, dns=True)

    plan = await _plan(client, env, RESERVATIONS)

    assert any("large scope" in w for w in plan["warnings"]), plan["warnings"]
