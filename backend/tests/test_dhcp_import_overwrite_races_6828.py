"""What happens beside an import's Overwrite of a DHCP scope.

An edit of a reservation it replaces no longer deadlocks with it (#6828), one
added while it runs is kept and named (#6829), and a change that has to wait is
told it waited on the import. Each request and the import run on connections of
their own, so the row locks are real."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.exc import PendingRollbackError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.api.v1.dhcp import statics as statics_api
from app.api.v1.ipam import router as ipam_router
from app.config import settings
from app.db import get_db
from app.main import app
from app.models.auth import User
from app.models.dhcp import DHCPPool, DHCPStaticAssignment
from app.models.ipam import IPAddress
from app.services.ai import operations as ops
from app.services.dhcp_import import commit as commit_mod
from app.services.lock_order import lock_scope_gates
from tests.test_dhcp_import_long_run_6152 import (
    BASE,
    _body,
    _ended,
    _Gate,
    _plan,
    _Redis,
    redis,  # noqa: F401 - fixture
)
from tests.test_dhcp_import_reservations_in_ipam_6078 import (
    CIDR,
    _estate,
    _import,
    _res,
    _rows,
    _scope_of,
)

pytestmark = pytest.mark.asyncio

OLD = "10.71.5.1"
ADDED = "10.71.5.5"
FIRST = [_res(OLD, "02:00:00:00:05:01", "one"), _res("10.71.5.2", "02:00:00:00:05:02", "two")]
# The same addresses under other MACs.
AGAIN = [_res(OLD, "02:00:00:00:06:01", "one"), _res("10.71.5.2", "02:00:00:00:06:02", "two")]


@pytest.fixture
async def own_sessions(client: AsyncClient) -> AsyncGenerator[Any, None]:
    """Each request, and each caller of the factory, on a connection of its own."""
    engine = create_async_engine(
        settings.database_url, poolclass=NullPool, connect_args={"command_timeout": 10}
    )
    factory = async_sessionmaker(engine, expire_on_commit=False)

    async def override() -> AsyncGenerator[AsyncSession, None]:
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = override
    yield factory
    await engine.dispose()


async def _done_or_waiting_on(db: AsyncSession, task: asyncio.Task[Any]) -> None:
    """Until ``task`` has ended or is parked on a lock of ``db``'s transaction."""
    pid = (await db.execute(text("SELECT pg_backend_pid()"))).scalar_one()
    for _ in range(200):
        if task.done():
            return
        await db.execute(text("SELECT pg_stat_clear_snapshot()"))
        blocked = await db.execute(
            text("SELECT count(*) FROM pg_stat_activity WHERE :p = ANY(pg_blocking_pids(pid))"),
            {"p": pid},
        )
        if blocked.scalar_one():
            return
        await asyncio.sleep(0.05)
    raise AssertionError("the request neither ended nor waited")


def _while_overwriting(
    monkeypatch: pytest.MonkeyPatch, request: Callable[[], Awaitable[Any]]
) -> list[asyncio.Task[Any]]:
    """Send ``request`` once the Overwrite has planned and holds its rows, and
    let the import go on when the request has ended or waits for it."""
    tasks: list[asyncio.Task[Any]] = []
    real = commit_mod._lock_overwrite

    async def between(db: AsyncSession, *args: Any) -> None:
        if not tasks:
            tasks.append(asyncio.ensure_future(request()))
            await _done_or_waiting_on(db, tasks[0])
        await real(db, *args)

    monkeypatch.setattr(commit_mod, "_lock_overwrite", between)
    return tasks


async def _setup(client: AsyncClient, db: AsyncSession) -> dict[str, Any]:
    env = await _estate(db, dns=True)
    await _import(client, env, FIRST)
    env["scope"] = str((await _scope_of(db, env["group"])).id)
    env["old"] = str(
        await db.scalar(
            select(DHCPStaticAssignment.id).where(DHCPStaticAssignment.ip_address == OLD)
        )
    )
    await db.commit()
    return env


@pytest.mark.parametrize(
    "change", [{"hostname": "renamed"}, {"ip_address": "10.71.5.6"}], ids=["name", "address"]
)
async def test_an_edit_beside_an_overwrite_does_not_fail_the_import(
    client: AsyncClient,
    db_session: AsyncSession,
    own_sessions: Any,
    monkeypatch: pytest.MonkeyPatch,
    change: dict[str, str],
) -> None:
    env = await _setup(client, db_session)
    edits = _while_overwriting(
        monkeypatch,
        lambda: client.put(f"/api/v1/dhcp/statics/{env['old']}", headers=env["h"], json=change),
    )

    _, result = await _import(client, env, AGAIN, action="overwrite")

    (scope,) = result["scopes"]
    assert scope["action_taken"] == "overwrote", scope
    # The reservation it edited is the one the file replaced.
    edit = await edits[0]
    assert edit.status_code == 404, edit.text
    assert (await _rows(client, env))[OLD]["mac_address"] == "02:00:00:00:06:01"


async def test_a_reservation_added_during_an_overwrite_is_kept_and_named(
    client: AsyncClient,
    db_session: AsyncSession,
    own_sessions: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = await _setup(client, db_session)
    adds = _while_overwriting(
        monkeypatch,
        lambda: client.post(
            f"/api/v1/dhcp/scopes/{env['scope']}/statics",
            headers=env["h"],
            json={"ip_address": ADDED, "mac_address": "02:00:00:00:07:09", "hostname": "added"},
        ),
    )

    _, result = await _import(client, env, AGAIN, action="overwrite")

    added = await adds[0]
    assert added.status_code == 201, added.text
    (scope,) = result["scopes"]
    assert scope["action_taken"] == "overwrote", scope
    assert (scope["reservations_removed"], scope["reservations_created"]) == (2, 2)
    assert ADDED not in scope["addresses_removed"]
    assert any(f"reservation {ADDED}" in w for w in result["warnings"]), result["warnings"]
    row = (await _rows(client, env))[ADDED]
    assert (row["status"], row["static_assignment_id"]) == ("static_dhcp", added.json()["id"])


@pytest.mark.parametrize("overlaps", [False, True], ids=["apart", "overlapping"])
async def test_a_pool_added_during_an_overwrite_is_not_dropped(
    client: AsyncClient,
    db_session: AsyncSession,
    own_sessions: Any,
    monkeypatch: pytest.MonkeyPatch,
    overlaps: bool,
) -> None:
    env = await _setup(client, db_session)
    start, end = ("10.71.5.4", "10.71.5.5") if overlaps else ("10.71.5.5", "10.71.5.6")
    adds = _while_overwriting(
        monkeypatch,
        lambda: client.post(
            f"/api/v1/dhcp/scopes/{env['scope']}/pools",
            headers=env["h"],
            json={"name": "by hand", "start_ip": start, "end_ip": end},
        ),
    )
    conf = json.dumps(
        {
            "Dhcp4": {
                "subnet4": [
                    {
                        "subnet": CIDR,
                        "pools": [{"pool": "10.71.5.3 - 10.71.5.4"}],
                        "reservations": AGAIN,
                    }
                ]
            }
        }
    )
    preview = await client.post(
        f"{BASE}/kea/preview",
        headers=env["h"],
        files={"file": ("kea.conf", conf.encode(), "application/json")},
        data={"target_group_id": env["group"], "ipam_space_id": env["space"]},
    )
    assert preview.status_code == 200, preview.text

    done = await client.post(
        f"{BASE}/kea/commit",
        headers=env["h"],
        json=_body(env, preview.json(), conflict_actions={CIDR: {"action": "overwrite"}}),
    )

    assert (await adds[0]).status_code == 201
    result = done.json()
    (scope,) = result["scopes"]
    pools = sorted(str(p.start_ip) for p in await db_session.scalars(select(DHCPPool)))
    if overlaps:
        assert scope["action_taken"] == "failed", scope
        assert "was added to this scope while this import ran" in scope["error"]
        assert pools == [start]
    else:
        assert scope["action_taken"] == "overwrote", scope
        assert pools == ["10.71.5.3", start]
        assert any(f"pool {start}-{end}" in w for w in result["warnings"]), result["warnings"]


@pytest.mark.parametrize("surface", ["rest", "operation"])
async def test_a_create_at_an_address_the_file_reserves_does_not_deadlock(
    client: AsyncClient,
    db_session: AsyncSession,
    own_sessions: Any,
    monkeypatch: pytest.MonkeyPatch,
    surface: str,
) -> None:
    """The address has an IPAM row already, which the import holds."""
    env = await _setup(client, db_session)
    r = await client.post(
        f"/api/v1/ipam/subnets/{env['subnet']}/addresses",
        headers=env["h"],
        json={"address": ADDED, "hostname": "host", "mac_address": "02:00:00:00:08:09"},
    )
    assert r.status_code == 201, r.text
    mac = "02:00:00:00:07:09"

    async def create() -> str:
        if surface == "rest":
            made = await client.post(
                f"/api/v1/dhcp/scopes/{env['scope']}/statics",
                headers=env["h"],
                json={"ip_address": ADDED, "mac_address": mac, "force": True},
            )
            return f"{made.status_code} {made.text}"
        async with own_sessions() as db:
            user = await db.scalar(select(User))
            args = ops.CreateDHCPStaticArgs(
                scope_id=env["scope"], ip_address=ADDED, mac_address=mac
            )
            try:
                await ops._apply_create_dhcp_static(db, user, args)
            except Exception as exc:  # noqa: BLE001 - the outcome is asserted
                return str(exc)
            return "made"

    creates = _while_overwriting(monkeypatch, create)

    _, result = await _import(
        client, env, [*AGAIN, _res(ADDED, "02:00:00:00:06:09", "nine")], action="overwrite"
    )

    (scope,) = result["scopes"]
    assert scope["action_taken"] == "overwrote", scope
    outcome = await creates[0]
    assert "deadlock" not in outcome.lower(), outcome
    # The file's reservation is there first.
    assert outcome.startswith("409") or "uq_dhcp_static_scope_ip" in outcome, outcome


@pytest.fixture
async def short_timeout_db(client: AsyncClient) -> AsyncGenerator[None, None]:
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


async def test_an_add_that_waits_on_the_import_is_told_so(
    db_session: AsyncSession,
    client: AsyncClient,
    redis: _Redis,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    short_timeout_db: None,
) -> None:
    """Its wait is inside the DNS publish of the new name (#6829)."""
    env = await _setup(client, db_session)
    plan = await _plan(client, env, AGAIN)
    gate = _Gate(monkeypatch)
    run = (
        await client.post(
            f"{BASE}/kea/commit",
            headers=env["h"],
            json=_body(
                env, plan, background=True, conflict_actions={CIDR: {"action": "overwrite"}}
            ),
        )
    ).json()
    await asyncio.wait_for(gate.inside.wait(), 30)

    blocked = await client.post(
        f"/api/v1/dhcp/scopes/{env['scope']}/statics",
        headers=env["h"],
        json={"ip_address": ADDED, "mac_address": "02:00:00:00:07:09", "hostname": "added"},
    )

    assert blocked.status_code == 503, blocked.text
    assert "A DHCP import is running" in blocked.json()["detail"]
    gate.release.set()
    await _ended(client, env, run["run_id"])


# ── A create or edit beside a delete of the scope ───────────────────────────


@pytest.mark.parametrize("delete", ["scope", "subnet"])
@pytest.mark.parametrize("write", ["create", "edit"])
async def test_a_reservation_write_beside_a_delete_does_not_deadlock(
    client: AsyncClient,
    db_session: AsyncSession,
    own_sessions: Any,
    monkeypatch: pytest.MonkeyPatch,
    write: str,
    delete: str,
) -> None:
    """The delete takes the scope row, then address rows; the write the other
    way round (its foreign key takes the scope)."""
    env = await _setup(client, db_session)
    # A lease's mirror, which a subnet delete locks with the scope row.
    db_session.add(
        IPAddress(
            subnet_id=env["subnet"],
            address=ADDED,
            status="dhcp",
            mac_address="02:00:00:00:07:09",
            auto_from_lease=True,
        )
    )
    await db_session.commit()
    path = (
        f"/api/v1/dhcp/scopes/{env['scope']}"
        if delete == "scope"
        else f"/api/v1/ipam/subnets/{env['subnet']}?force=true"
    )
    deletes: list[asyncio.Task[Any]] = []
    real = statics_api.lock_reservation_rows

    async def between(db: AsyncSession, *args: Any) -> None:
        await real(db, *args)
        deletes.append(asyncio.ensure_future(client.delete(path, headers=env["h"])))
        await _done_or_waiting_on(db, deletes[0])

    monkeypatch.setattr(statics_api, "lock_reservation_rows", between)

    if write == "create":
        r = await client.post(
            f"/api/v1/dhcp/scopes/{env['scope']}/statics",
            headers=env["h"],
            json={"ip_address": ADDED, "mac_address": "02:00:00:00:07:09", "force": True},
        )
        assert r.status_code == 201, r.text
    else:
        r = await client.put(
            f"/api/v1/dhcp/statics/{env['old']}", headers=env["h"], json={"hostname": "renamed"}
        )
        assert r.status_code == 200, r.text

    gone = await deletes[0]
    assert gone.status_code == 204, gone.text


@pytest.mark.parametrize("surface", ["rest", "operation"])
async def test_a_create_that_waited_out_a_delete_of_its_scope_is_refused(
    client: AsyncClient,
    db_session: AsyncSession,
    own_sessions: Any,
    monkeypatch: pytest.MonkeyPatch,
    surface: str,
) -> None:
    env = await _setup(client, db_session)
    async with own_sessions() as other:
        await lock_scope_gates(other, [uuid.UUID(env["scope"])], exclusive=True)

        async def create() -> str:
            if surface == "rest":
                made = await client.post(
                    f"/api/v1/dhcp/scopes/{env['scope']}/statics",
                    headers=env["h"],
                    json={"ip_address": ADDED, "mac_address": "02:00:00:00:07:09"},
                )
                return f"{made.status_code} {made.text}"
            async with own_sessions() as db:
                user = await db.scalar(select(User))
                args = ops.CreateDHCPStaticArgs(
                    scope_id=env["scope"], ip_address=ADDED, mac_address="02:00:00:00:07:09"
                )
                try:
                    await ops._apply_create_dhcp_static(db, user, args)
                except ValueError as exc:
                    return f"refused {exc}"
                return "made"

        task = asyncio.ensure_future(create())
        await _done_or_waiting_on(other, task)
        await other.execute(
            text("UPDATE dhcp_scope SET deleted_at = now() WHERE id = :s"),
            {"s": uuid.UUID(env["scope"])},
        )
        await other.commit()

    outcome = await task
    assert outcome.startswith(("404", "refused")) and "not found" in outcome, outcome


# ── A best-effort DNS step lets a broken transaction out ────────────────────


def _times_out(monkeypatch: pytest.MonkeyPatch, module: Any, name: str) -> None:
    async def timed_out(*args: Any, **kwargs: Any) -> None:
        raise TimeoutError

    monkeypatch.setattr(module, name, timed_out)


@pytest.mark.parametrize("change", ["create", "delete", "overwrite", "address"])
async def test_a_timed_out_dns_publish_is_not_swallowed(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    change: str,
) -> None:
    env = await _setup(client, db_session)
    if change == "address":
        from app.services.dns import reverse_zone

        _times_out(monkeypatch, reverse_zone, "ensure_reverse_zones_for_subnet")
    else:
        _times_out(monkeypatch, ipam_router, "_sync_dns_record")

    if change == "create":
        r = await client.post(
            f"/api/v1/dhcp/scopes/{env['scope']}/statics",
            headers=env["h"],
            json={"ip_address": ADDED, "mac_address": "02:00:00:00:07:09", "hostname": "added"},
        )
        assert r.status_code == 503, r.text
    elif change == "delete":
        r = await client.delete(f"/api/v1/dhcp/statics/{env['old']}", headers=env["h"])
        assert r.status_code == 503, r.text
    elif change == "address":
        r = await client.post(
            f"/api/v1/ipam/subnets/{env['subnet']}/addresses",
            headers=env["h"],
            json={"address": ADDED, "hostname": "host", "mac_address": "02:00:00:00:08:09"},
        )
        assert r.status_code == 503, r.text
    else:
        _, result = await _import(client, env, FIRST[:1], action="overwrite")
        (scope,) = result["scopes"]
        assert "did not answer in time" in (scope["error"] or ""), scope


async def test_the_scope_error_names_a_swallowed_deadlock() -> None:
    """A deadlock met inside a step that went on leaves only this behind."""
    exc = PendingRollbackError(
        "This Session's transaction has been rolled back due to a previous exception during "
        "flush. Original exception was: <class 'asyncpg.exceptions.DeadlockDetectedError'>: "
        "deadlock detected"
    )
    assert "at the same moment" in commit_mod._scope_error(exc)


async def test_an_edit_of_a_reservation_that_is_gone_answers_404(
    client: AsyncClient, db_session: AsyncSession, own_sessions: Any
) -> None:
    """Deleted while the edit waits for its address: 404, not a 500."""
    env = await _setup(client, db_session)
    async with own_sessions() as other:
        await other.execute(
            text("SELECT id FROM ip_address WHERE static_assignment_id = :s FOR UPDATE"),
            {"s": env["old"]},
        )
        edit = asyncio.ensure_future(
            client.put(
                f"/api/v1/dhcp/statics/{env['old']}", headers=env["h"], json={"hostname": "x"}
            )
        )
        await _done_or_waiting_on(other, edit)
        await other.execute(
            text("DELETE FROM dhcp_static_assignment WHERE id = :s"),
            {"s": uuid.UUID(env["old"])},
        )
        await other.commit()
    r = await edit
    assert r.status_code == 404, r.text
