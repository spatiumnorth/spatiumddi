"""An address a reservation had taken over goes back to that host when an
import's Overwrite or a Windows pull drops the reservation, also when something
hangs off it (#6786), and a delete by hand cannot slip in between what such a
pass reads and what it writes (#6787). Giving back locks its zones in id order
(#3617)."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncGenerator
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.config import settings
from app.db import get_db
from app.main import app
from app.models.dhcp import DHCPScope, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSZone
from app.models.e911 import ERLBinding
from app.models.ipam import IPAddress
from app.services.dhcp import static_ipam
from app.services.dhcp_import import commit as commit_mod
from tests.test_dhcp_import_reservations_in_ipam_6078 import (
    _estate,
    _import,
    _res,
    _rows,
    _scope_of,
)
from tests.test_e911_address_row_bindings_3899 import _bind_ip, _erl

pytestmark = pytest.mark.asyncio

ADDR = "10.71.5.1"
SEED = "10.71.5.2"
HOST_MAC = "02:00:78:01:00:1a"
RES_MAC = "02:00:78:01:00:2a"
FILE = [_res(SEED, "02:00:00:00:05:09", "seed")]
BACK = ("allocated", "web-1", HOST_MAC)


async def _setup(client: AsyncClient, db: AsyncSession) -> dict[str, Any]:
    """A subnet with a forward zone, then a reverse zone (so the forward zone's
    id sorts first), and a scope with one unrelated reservation."""
    env = await _estate(db, dns=True)
    zone = await db.get(DNSZone, env["zone"])
    assert zone is not None
    reverse = DNSZone(
        group_id=zone.group_id,
        name="5.71.10.in-addr.arpa.",
        zone_type="primary",
        kind="reverse",
    )
    db.add(reverse)
    await db.commit()
    await _import(client, env, FILE)
    env["scope"] = str((await _scope_of(db, env["group"])).id)
    return env


async def _host(client: AsyncClient, env: dict[str, Any], *, alias: bool) -> str:
    """``web-1`` at ADDR, published, optionally with the alias ``www1``."""
    r = await client.post(
        f"/api/v1/ipam/subnets/{env['subnet']}/addresses",
        headers=env["h"],
        json={"address": ADDR, "hostname": "web-1", "mac_address": HOST_MAC},
    )
    assert r.status_code == 201, r.text
    row_id = str(r.json()["id"])
    if alias:
        r = await client.post(
            f"/api/v1/ipam/addresses/{row_id}/aliases",
            headers=env["h"],
            json={"name": "www1", "record_type": "CNAME"},
        )
        assert r.status_code == 201, r.text
    return row_id


async def _reserve(
    client: AsyncClient,
    env: dict[str, Any],
    scope: str,
    *,
    mac: str = RES_MAC,
    name: str = "web-r1",
) -> str:
    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope}/statics",
        headers=env["h"],
        json={"ip_address": ADDR, "mac_address": mac, "hostname": name, "force": True},
    )
    assert r.status_code == 201, r.text
    return str(r.json()["id"])


async def _held(client: AsyncClient, env: dict[str, Any]) -> tuple[str, str, str | None]:
    row = (await _rows(client, env))[ADDR]
    return row["status"], row["hostname"], row["mac_address"]


async def _names(db: AsyncSession, row_id: str) -> set[tuple[str, str, str]]:
    res = await db.execute(
        select(DNSRecord)
        .where(DNSRecord.ip_address_id == uuid.UUID(row_id))
        .execution_options(populate_existing=True)
    )
    return {(r.record_type, r.name, r.value) for r in res.scalars().all()}


def _published(records: set[tuple[str, str, str]]) -> None:
    """``web-1``'s A and PTR, and its alias pointing at it."""
    assert {("A", "web-1", ADDR), ("CNAME", "www1", "web-1.lab.test.")} <= records
    assert ("PTR", "1", "web-1.lab.test.") in records
    assert not [r for r in records if "web-r1" in (r[1] + r[2])]


@pytest.mark.parametrize("alias", [True, False], ids=["alias", "no_alias"])
async def test_overwrite_gives_a_dropped_reservations_address_back(
    client: AsyncClient, db_session: AsyncSession, alias: bool
) -> None:
    env = await _setup(client, db_session)
    row_id = await _host(client, env, alias=alias)
    await _reserve(client, env, env["scope"])

    preview, result = await _import(client, env, FILE, action="overwrite")

    conflict = preview["conflicts"][0]
    assert conflict["overwrite_returns"] == [ADDR]
    assert ADDR not in conflict["overwrite_keeps"] + conflict["overwrite_removes"]
    (scope,) = result["scopes"]
    assert scope["addresses_returned"] == [ADDR], scope
    assert ADDR not in scope["addresses_kept"] + scope["addresses_removed"]
    assert await _held(client, env) == BACK
    if alias:
        _published(await _names(db_session, row_id))


async def test_a_pull_gives_a_gone_reservations_aliased_address_back(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    env = await _setup(client, db_session)
    row_id = await _host(client, env, alias=True)
    st = await db_session.get(
        DHCPStaticAssignment, uuid.UUID(await _reserve(client, env, env["scope"]))
    )
    assert st is not None
    scope = await db_session.get(DHCPScope, st.scope_id)
    assert scope is not None

    kept, freed = await static_ipam.remove_ipam_for_gone_statics(
        db_session, scope, [st], touched_subnets=set(), audits=[]
    )
    await db_session.commit()

    assert (kept, freed) == ([ADDR], 0)
    assert await _held(client, env) == BACK
    _published(await _names(db_session, row_id))


async def test_overwrite_gives_an_e911_bound_address_back(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    env = await _setup(client, db_session)
    row_id = await _host(client, env, alias=False)
    await _reserve(client, env, env["scope"])
    row = await db_session.get(IPAddress, uuid.UUID(row_id))
    assert row is not None
    await _bind_ip(db_session, await _erl(db_session), row)
    await db_session.commit()

    preview, result = await _import(client, env, FILE, action="overwrite")

    assert preview["conflicts"][0]["overwrite_returns"] == [ADDR]
    assert preview["conflicts"][0]["overwrite_frees"] == []
    assert result["scopes"][0]["addresses_freed"] == []
    assert await _held(client, env) == BACK
    binding = (await db_session.execute(select(ERLBinding))).scalar_one()
    assert binding.ip_address_id == uuid.UUID(row_id)


async def test_the_other_groups_reservation_inherits_what_was_taken_over(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The other group imported its reservation while the host held the
    address, so it recorded nothing of its own."""
    env = await _setup(client, db_session)
    await _host(client, env, alias=True)
    await _import(client, env, [_res(ADDR, "02:00:78:01:00:3a", "web-r2")], group=env["other"])
    assert await _held(client, env) == BACK
    await _reserve(client, env, env["scope"])

    await _import(client, env, FILE, action="overwrite")
    row = (await _rows(client, env))[ADDR]
    assert (row["status"], row["hostname"]) == ("static_dhcp", "web-r2")

    r = await client.delete(f"/api/v1/dhcp/statics/{row['static_assignment_id']}", headers=env["h"])
    assert r.status_code == 204, r.text
    assert await _held(client, env) == BACK


@pytest.mark.parametrize("permanent", [False, True], ids=["to_trash", "permanent"])
async def test_a_scope_delete_that_gives_back_locks_zones_in_order(
    client: AsyncClient, db_session: AsyncSession, permanent: bool
) -> None:
    """The row-lock guard (``conftest``) fails this on a zone taken out of id
    order: the give-back withdraws the PTR before the A record."""
    env = await _setup(client, db_session)
    # The taken-over address alone: another reservation removed first would
    # lock both zones, in order, for it.
    seed = (await _rows(client, env))[SEED]["static_assignment_id"]
    r = await client.delete(f"/api/v1/dhcp/statics/{seed}", headers=env["h"])
    assert r.status_code == 204, r.text
    await _host(client, env, alias=False)
    await _reserve(client, env, env["scope"])

    r = await client.delete(
        f"/api/v1/dhcp/scopes/{env['scope']}",
        headers=env["h"],
        params={"permanent": str(permanent).lower()},
    )

    assert r.status_code == 204, r.text
    assert await _held(client, env) == BACK


# ── A delete by hand beside the pass (#6787) ────────────────────────────────


@pytest.fixture
async def own_sessions(client: AsyncClient) -> AsyncGenerator[Any, None]:
    """Each request, and each caller of the factory, on a connection of its own."""
    engine = create_async_engine(settings.database_url, poolclass=NullPool)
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
    for _ in range(400):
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
    raise AssertionError("the delete neither ended nor waited")


async def test_a_delete_as_an_overwrite_starts_does_not_lose_the_earlier_host(
    client: AsyncClient,
    db_session: AsyncSession,
    own_sessions: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = await _setup(client, db_session)
    await _host(client, env, alias=False)
    old = await _reserve(client, env, env["scope"])
    deletes: list[asyncio.Task[Any]] = []
    real = commit_mod._lock_overwrite

    async def between(db: AsyncSession, *args: Any) -> None:
        if not deletes:
            deletes.append(
                asyncio.create_task(client.delete(f"/api/v1/dhcp/statics/{old}", headers=env["h"]))
            )
            await _done_or_waiting_on(db, deletes[0])
        await real(db, *args)

    monkeypatch.setattr(commit_mod, "_lock_overwrite", between)

    _, result = await _import(
        client, env, [*FILE, _res(ADDR, "02:00:78:01:00:4a", "web-r1")], action="overwrite"
    )
    assert result["scopes"][0]["action_taken"] == "overwrote", result
    # #6208 — it waits for the import, which has replaced the reservation by then.
    assert (await deletes[0]).status_code == 404

    new = (await _rows(client, env))[ADDR]["static_assignment_id"]
    r = await client.delete(f"/api/v1/dhcp/statics/{new}", headers=env["h"])
    assert r.status_code == 204, r.text
    assert await _held(client, env) == BACK


async def test_a_delete_as_a_pull_drops_it_does_not_lose_the_earlier_host(
    client: AsyncClient,
    db_session: AsyncSession,
    own_sessions: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = await _setup(client, db_session)
    await _host(client, env, alias=False)
    old = await _reserve(client, env, env["scope"])
    deletes: list[asyncio.Task[Any]] = []
    real = static_ipam._plan_mirror_rows

    async with own_sessions() as pull:

        async def after_plan(db: AsyncSession, *args: Any) -> Any:
            plan = await real(db, *args)
            if db is pull and not deletes:
                deletes.append(
                    asyncio.create_task(
                        client.delete(f"/api/v1/dhcp/statics/{old}", headers=env["h"])
                    )
                )
                await _done_or_waiting_on(db, deletes[0])
            return plan

        monkeypatch.setattr(static_ipam, "_plan_mirror_rows", after_plan)
        st = await pull.get(DHCPStaticAssignment, uuid.UUID(old))
        assert st is not None
        scope = await pull.get(DHCPScope, st.scope_id)
        assert scope is not None
        await static_ipam.remove_ipam_for_gone_statics(
            pull, scope, [st], touched_subnets=set(), audits=[]
        )
        await pull.commit()
    assert (await deletes[0]).status_code in (204, 404)

    assert await _held(client, env) == BACK
