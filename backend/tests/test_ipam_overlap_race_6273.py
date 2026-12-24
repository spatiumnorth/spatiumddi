"""#6273: two requests that arrive together must not both pass the overlap check.

The check ("does this range overlap a live subnet, block or hold?") and the
insert that follows ran unserialised, so parallel creates each saw a free range.
Every writer that adds a range now takes the space's write lock first
(``app.services.lock_order.lock_ipam_spaces``).

Each test runs real sessions on their own connections. For the writers other
than a plain create, the first create is held just before its commit, its row
inserted and invisible, until the second writer is parked on one of its locks
or has finished (``pg_blocking_pids``, no timed sleep decides anything).
"""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi import HTTPException
from httpx import AsyncClient
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.api.v1.ipam import plans, router, templates_router
from app.api.v1.subnet_holds.router import HoldCreate, create_hold
from app.models.auth import User
from app.models.ipam import IPAMTemplate, IPBlock, IPSpace, Subnet
from app.models.subnet_hold import SubnetHold
from app.models.tailscale import TailscaleTenant
from app.services import lock_order, soft_delete
from app.services.dhcp_import import commit as dhcp_commit
from app.services.ipam_io import importer
from app.services.ipam_io.parser import ParsedPayload
from app.services.netbox_import import commit as netbox_commit
from app.services.netbox_import.canonical import ImportedSubnet
from app.services.tailscale import reconcile as tailscale
from tests.test_dhcp_static_readdress_live_lease import _superadmin_token

pytestmark = pytest.mark.asyncio


@pytest.fixture
async def engine() -> AsyncGenerator[AsyncEngine, None]:
    """Sessions of their own, each on its own connection."""
    eng = create_async_engine(os.environ["DATABASE_URL"], poolclass=NullPool)
    try:
        yield eng
    finally:
        await eng.dispose()


class World:
    """A space holding 10.0.0.0/8, and a way to run writers against it."""

    def __init__(self, engine: AsyncEngine) -> None:
        self.engine = engine
        self.user_id: uuid.UUID
        self.space_id: uuid.UUID
        self.block_id: uuid.UUID

    async def space(self) -> tuple[uuid.UUID, uuid.UUID]:
        async with AsyncSession(self.engine, expire_on_commit=False) as db:
            space = IPSpace(name=f"s-{uuid.uuid4().hex[:8]}")
            db.add(space)
            await db.flush()
            block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="top")
            db.add(block)
            await db.commit()
            return space.id, block.id

    async def run(self, writer: Callable[[AsyncSession, User], Awaitable[Any]]) -> Any:
        """The writer's result, or the exception it raised."""
        async with AsyncSession(self.engine, expire_on_commit=False) as db:
            user = await db.get(User, self.user_id)
            try:
                return await writer(db, user)
            except Exception as exc:  # noqa: BLE001 — the outcome under test
                await db.rollback()
                return exc

    def create(
        self, network: str, *, space: tuple[uuid.UUID, uuid.UUID] | None = None
    ) -> Callable[[AsyncSession, User], Awaitable[Any]]:
        space_id, block_id = space or (self.space_id, self.block_id)

        async def _create(db: AsyncSession, user: User) -> Any:
            body = router.SubnetCreate(
                space_id=space_id, block_id=block_id, network=network, name="n"
            )
            return await router.create_subnet(body, user, db)

        return _create

    async def behind(
        self,
        first: Callable[[AsyncSession, User], Awaitable[Any]],
        second: Callable[[AsyncSession, User], Awaitable[Any]],
    ) -> Any:
        """Run ``second`` while ``first`` has done its work and not committed.

        ``first`` must succeed; returns the outcome of ``second``."""
        reached, second_done = asyncio.Event(), asyncio.Event()

        async def _first(db: AsyncSession, user: User) -> Any:
            real_commit = db.commit

            async def _held_commit() -> None:
                await db.flush()
                pid = await db.scalar(text("SELECT pg_backend_pid()"))
                reached.set()
                async with asyncio.timeout(20):
                    while not second_done.is_set():
                        await db.execute(text("SELECT pg_stat_clear_snapshot()"))
                        if await db.scalar(
                            text(
                                "SELECT count(*) FROM pg_stat_activity "
                                "WHERE :pid = ANY(pg_blocking_pids(pid))"
                            ),
                            {"pid": pid},
                        ):
                            break
                        await asyncio.sleep(0.05)
                await real_commit()

            db.commit = _held_commit  # type: ignore[method-assign]
            return await first(db, user)

        one = asyncio.create_task(self.run(_first))
        await asyncio.wait_for(reached.wait(), timeout=30)
        two = asyncio.create_task(self.run(second))
        two.add_done_callback(lambda _t: second_done.set())
        a, b = await asyncio.wait_for(asyncio.gather(one, two), timeout=60)
        assert not isinstance(a, BaseException), repr(a)
        return b

    async def subnets(self) -> list[str]:
        async with AsyncSession(self.engine) as db:
            rows = await db.execute(
                select(Subnet.network)
                .where(Subnet.space_id == self.space_id)
                .order_by(Subnet.network)
            )
            return [str(n) for n in rows.scalars().all()]


@pytest.fixture
async def world(engine: AsyncEngine, db_session: AsyncSession) -> World:
    await _superadmin_token(db_session)
    await db_session.commit()
    w = World(engine)
    w.user_id = (await db_session.execute(select(User.id).limit(1))).scalar_one()
    await db_session.commit()
    w.space_id, w.block_id = await w.space()
    return w


def refused(result: Any, code: int = 409) -> None:
    assert isinstance(result, HTTPException), repr(result)
    assert result.status_code == code, result.detail


# ── Parallel requests ───────────────────────────────────────────────────────


async def test_parallel_creates_of_one_subnet_leave_one(world: World) -> None:
    for i in range(5):
        results = await asyncio.gather(
            *(world.run(world.create(f"10.{i}.0.0/24")) for _ in range(4))
        )
        won = [r for r in results if isinstance(r, Subnet)]
        assert len(won) == 1, results
        for lost in (r for r in results if r is not won[0]):
            refused(lost)
            assert "overlaps with existing subnet" in lost.detail
    assert await world.subnets() == [f"10.{i}.0.0/24" for i in range(5)]


async def test_parallel_creates_of_different_subnets_all_succeed(world: World) -> None:
    results = await asyncio.gather(*(world.run(world.create(f"10.{i}.0.0/24")) for i in range(20)))
    assert all(isinstance(r, Subnet) for r in results), results
    assert len(await world.subnets()) == 20


async def test_parallel_creates_of_one_top_level_block_leave_one(world: World) -> None:
    for i in range(3):
        network = f"172.{16 + i}.0.0/16"

        async def _block(db: AsyncSession, user: User, network: str = network) -> Any:
            body = router.IPBlockCreate(space_id=world.space_id, network=network, name="b")
            return await router.create_block(body, user, db)

        results = await asyncio.gather(*(world.run(_block) for _ in range(4)))
        won = [r for r in results if isinstance(r, dict)]
        assert len(won) == 1, results
        for lost in (r for r in results if r is not won[0]):
            refused(lost)


# ── Every other writer, behind a create that has not committed ──────────────


async def test_a_hold_waits_for_the_create(world: World) -> None:
    async def _hold(db: AsyncSession, user: User) -> Any:
        body = HoldCreate(space_id=world.space_id, network="10.1.0.0/24", reason="r")
        return await create_hold(body, user, db)

    refused(await world.behind(world.create("10.1.0.0/24"), _hold))
    async with AsyncSession(world.engine) as db:
        assert await db.scalar(select(func.count()).select_from(SubnetHold)) == 0


async def test_a_csv_import_waits_for_the_create(world: World) -> None:
    async def _import(db: AsyncSession, user: User) -> Any:
        result = await importer.commit_import(
            db,
            ParsedPayload(subnets=[{"network": "10.2.0.0/24", "name": "csv"}]),
            current_user=user,
            space_id=world.space_id,
            strategy="skip",
        )
        await db.commit()
        return result

    result = await world.behind(world.create("10.2.0.0/24"), _import)
    assert not isinstance(result, BaseException), repr(result)
    assert result.skipped == 1
    assert await world.subnets() == ["10.2.0.0/24"]


async def test_a_netbox_import_waits_for_the_create(world: World) -> None:
    async def _import(db: AsyncSession, user: User) -> Any:
        result, _, _ = await netbox_commit._commit_subnet(
            db,
            ImportedSubnet(network="10.3.0.0/24"),
            action="skip",
            actor=netbox_commit._Actor(id=user.id, display_name="u", auth_source="local"),
            now=datetime.now(UTC),
            space_id=world.space_id,
            customer_id=None,
            site_id=None,
            vlan_id=None,
        )
        return result

    result = await world.behind(world.create("10.3.0.0/24"), _import)
    assert not isinstance(result, BaseException), repr(result)
    assert result.action_taken == "skipped"
    assert await world.subnets() == ["10.3.0.0/24"]


async def test_a_dhcp_import_waits_for_the_create(world: World) -> None:
    async def _import(db: AsyncSession, user: User) -> Any:
        await dhcp_commit._create_subnet(
            db,
            cidr="10.4.0.0/24",
            space_id=world.space_id,
            block_id=world.block_id,
            now=datetime.now(UTC),
        )
        await db.commit()

    result = await world.behind(world.create("10.4.0.0/24"), _import)
    assert isinstance(result, ValueError), repr(result)
    assert await world.subnets() == ["10.4.0.0/24"]


async def test_a_subnet_plan_waits_for_the_create(world: World) -> None:
    async with AsyncSession(world.engine, expire_on_commit=False) as db:
        user = await db.get(User, world.user_id)
        root = plans.PlanNode(
            id="root",
            network="10.0.0.0/8",
            kind="block",
            existing_block_id=str(world.block_id),
            children=[plans.PlanNode(id="a", network="10.5.0.0/24", kind="subnet")],
        )
        plan = await plans.create_plan(
            plans.SubnetPlanCreate(name="p", space_id=str(world.space_id), tree=root), user, db
        )

    async def _apply(db: AsyncSession, user: User) -> Any:
        return await plans.apply_plan(uuid.UUID(str(plan.id)), user, db)

    refused(await world.behind(world.create("10.5.0.0/24"), _apply))
    assert await world.subnets() == ["10.5.0.0/24"]


async def test_a_template_carve_waits_for_the_create(world: World) -> None:
    async with AsyncSession(world.engine, expire_on_commit=False) as db:
        template = IPAMTemplate(
            name="carve", applies_to="block", child_layout={"children": [{"prefix": 24}]}
        )
        db.add(template)
        await db.flush()
        # Already stamped: the apply writes nothing on the block, so no row
        # lock makes it wait by accident.
        (await db.get(IPBlock, world.block_id)).applied_template_id = template.id
        await db.commit()

    async def _carve(db: AsyncSession, user: User) -> Any:
        body = templates_router.TemplateApplyRequest(block_id=world.block_id)
        return await templates_router.apply_template(template.id, body, user, db)

    await world.behind(world.create("10.0.0.0/24"), _carve)
    assert await world.subnets() == ["10.0.0.0/24"]


async def test_a_resize_waits_for_the_create(world: World) -> None:
    grown = await world.run(world.create("10.6.0.0/25"))

    async def _resize(db: AsyncSession, user: User) -> Any:
        body = router.SubnetResizeCommitRequest(new_cidr="10.6.0.0/24")
        return await router.resize_subnet_commit(grown.id, body, user, db)

    result = await world.behind(world.create("10.6.0.128/25"), _resize)
    assert isinstance(result, HTTPException), repr(result)
    assert await world.subnets() == ["10.6.0.0/25", "10.6.0.128/25"]


async def test_a_trash_restore_waits_for_the_create(world: World) -> None:
    old = await world.run(world.create("10.7.0.0/24"))

    async def _trash(db: AsyncSession, user: User) -> Any:
        row = await db.get(Subnet, old.id)
        batch = await soft_delete.collect_soft_delete_batch(db, row)
        await soft_delete.apply_soft_delete(db, batch, user.id)
        await db.commit()
        return batch.batch_id

    batch_id = await world.run(_trash)
    assert isinstance(batch_id, uuid.UUID), repr(batch_id)

    async def _restore(db: AsyncSession, user: User) -> Any:
        async def _check(obj: Any) -> str | None:
            return await soft_delete.default_conflict_check(db, obj)

        result = await soft_delete.restore_batch(db, batch_id, conflict_check=_check)
        await db.commit()
        return result

    result = await world.behind(world.create("10.7.0.0/24"), _restore)
    assert not isinstance(result, BaseException), repr(result)
    assert result.conflicts and not result.restored
    assert await world.subnets() == ["10.7.0.0/24"]


async def test_a_mirror_pass_never_waits_and_never_twins(world: World) -> None:
    async with AsyncSession(world.engine, expire_on_commit=False) as db:
        tenant = TailscaleTenant(name="t", ipam_space_id=world.space_id)
        holder_block = IPBlock(space_id=world.space_id, network="100.64.0.0/10", name="cg")
        db.add_all([tenant, holder_block])
        await db.commit()

    async def _mirror(db: AsyncSession, user: User) -> Any:
        summary = tailscale.ReconcileSummary(ok=False)
        row = await db.get(TailscaleTenant, tenant.id)
        await tailscale._ensure_block_and_subnet(db, row, "100.64.0.0/10", "v4", summary)
        await db.commit()
        return summary

    by_hand = world.create("100.64.0.0/10", space=(world.space_id, holder_block.id))
    busy = await world.behind(by_hand, _mirror)
    assert not isinstance(busy, BaseException), repr(busy)
    assert busy.subnets_created == 0
    assert "deferred to the next pass" in busy.warnings[0]

    # The next pass finds the hand-made subnet and reuses it.
    after = await world.run(_mirror)
    assert after.subnets_matched == 1 and after.subnets_created == 0
    assert await world.subnets() == ["100.64.0.0/10"]


# ── Waiting ─────────────────────────────────────────────────────────────────


async def test_another_space_does_not_wait_and_a_long_wait_answers_423(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lock_order, "IPAM_SPACE_LOCK_TIMEOUT", "300ms")
    other = await world.space()
    async with AsyncSession(world.engine) as holder:
        await lock_order.lock_ipam_spaces(holder, [world.space_id])
        elsewhere = await world.run(world.create("10.1.0.0/24", space=other))
        assert isinstance(elsewhere, Subnet), repr(elsewhere)
        refused(await world.run(world.create("10.1.0.0/24")), 423)
    assert isinstance(await world.run(world.create("10.1.0.0/24")), Subnet)


# ── The target deleted while the request waited ────────────────────────────


@pytest.mark.parametrize("writer", ["subnet", "child_block", "hold"])
async def test_a_block_trashed_during_the_wait_takes_no_new_row(world: World, writer: str) -> None:
    async def _child(db: AsyncSession, user: User) -> Any:
        body = router.IPBlockCreate(
            space_id=world.space_id,
            network="10.2.0.0/16",
            name="c",
            parent_block_id=world.block_id,
        )
        return await router.create_block(body, user, db)

    async def _hold(db: AsyncSession, user: User) -> Any:
        body = HoldCreate(space_id=world.space_id, network="10.3.0.0/24", reason="r")
        return await create_hold(body, user, db)

    second = {"subnet": world.create("10.1.0.0/24"), "child_block": _child, "hold": _hold}[writer]

    async def _trash(db: AsyncSession, user: User) -> Any:
        row = await db.get(IPBlock, world.block_id)
        batch = await soft_delete.collect_soft_delete_batch(db, row)
        await soft_delete.apply_soft_delete(db, batch, user.id)
        await db.commit()

    async with AsyncSession(world.engine) as holder:
        await lock_order.lock_ipam_spaces(holder, [world.space_id])
        pid = await holder.scalar(text("SELECT pg_backend_pid()"))
        waiting = asyncio.create_task(world.run(second))
        async with asyncio.timeout(15):
            while not await holder.scalar(
                text(
                    "SELECT count(*) FROM pg_stat_activity "
                    "WHERE :pid = ANY(pg_blocking_pids(pid))"
                ),
                {"pid": pid},
            ):
                assert not waiting.done(), waiting.result()
                await asyncio.sleep(0.05)
                await holder.execute(text("SELECT pg_stat_clear_snapshot()"))
        assert await world.run(_trash) is None
        await holder.commit()

    refused(await waiting, 404)
    assert await world.subnets() == []


# ── An install that already holds a pair ────────────────────────────────────


async def test_restore_of_a_duplicate_answers_409(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = {"Authorization": f"Bearer {await _superadmin_token(db_session)}"}
    space = IPSpace(name="dups")
    db_session.add(space)
    await db_session.flush()
    blocks = [IPBlock(space_id=space.id, network="10.0.0.0/8", name=n) for n in "ab"]
    db_session.add_all(blocks)
    await db_session.flush()
    rows = [
        Subnet(space_id=space.id, block_id=blocks[0].id, network="10.9.0.0/24", name=f"d{i}")
        for i in range(3)
    ]
    db_session.add_all(rows)
    await db_session.commit()
    subnet_id, twin_block_id = rows[0].id, blocks[1].id

    # One of three goes to the Trash; two live twins remain.
    r = await client.delete(f"/api/v1/ipam/subnets/{subnet_id}", headers=headers)
    assert r.status_code == 204, r.text
    r = await client.post(f"/api/v1/admin/trash/subnet/{subnet_id}/restore", headers=headers)
    assert r.status_code == 409, r.text
    assert "already exists" in r.text

    # A twin block the same way.
    third = IPBlock(space_id=space.id, network="10.0.0.0/8", name="c")
    db_session.add(third)
    await db_session.commit()
    r = await client.delete(f"/api/v1/ipam/blocks/{twin_block_id}", headers=headers)
    assert r.status_code == 204, r.text
    r = await client.post(f"/api/v1/admin/trash/ip_block/{twin_block_id}/restore", headers=headers)
    assert r.status_code == 409, r.text
    assert "already exists" in r.text
