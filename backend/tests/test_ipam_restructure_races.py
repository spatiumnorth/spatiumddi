"""#6383, #6396, #6448: a delete, resize, move, split or merge beside a create.

* #6383: the delete of a block read what was under it before a create
  committed, so the new subnet stayed live under a block in the Trash.
* #6396: a merge, delete or split of the subnet a DHCP import was writing into
  went through, and a merge took the new scope with it.
* #6448: a create or delete takes the audit-chain lock and then recounts the
  subnet and block rows; these requests wrote such a row first, or held it
  ``FOR UPDATE``, and then asked for the audit-chain lock: 40P01.

Each test runs two real sessions: the first writer is held part of the way
through until the second is parked on one of its locks (``pg_blocking_pids``,
no timed sleep decides anything) or has finished.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from typing import Any

import pytest
from fastapi import HTTPException
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.api.v1.ipam import router
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPServerGroup, DHCPStaticAssignment
from app.models.ipam import IPBlock, Subnet
from app.services import lock_order
from app.services.ai import operations_risky as risky
from app.services.dhcp_import import commit as dhcp_commit
from app.services.dhcp_import.canonical import ImportedReservation, ImportedScope, ImportPreview
from app.services.ipam import subnet_merge
from tests.test_dhcp_static_readdress_live_lease import _superadmin_token

pytestmark = pytest.mark.asyncio

_PARK_DEADLINE_S = 20.0


@pytest.fixture
async def engine() -> AsyncGenerator[AsyncEngine, None]:
    """Sessions of their own, each on its own connection."""
    eng = create_async_engine(os.environ["DATABASE_URL"], poolclass=NullPool)
    try:
        yield eng
    finally:
        await eng.dispose()


class Race:
    """Hold one writer inside a call until the other is parked on it."""

    def __init__(self, engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch) -> None:
        self.engine = engine
        self.monkeypatch = monkeypatch
        self.first_db: AsyncSession | None = None
        self.reached = asyncio.Event()
        self.second_done = asyncio.Event()
        self.parked: bool | None = None

    def hold(self, owner: Any, name: str) -> None:
        """Wrap ``owner.name``: the first call on the first writer's session
        flushes, then waits before the real call."""
        real = getattr(owner, name)
        calls: list[int] = []

        async def _wrapped(*args: Any, **kwargs: Any) -> Any:
            db = next((a for a in (*args, *kwargs.values()) if a is self.first_db), None)
            if db is not None and not calls:
                calls.append(1)
                await self._wait_on(db)
            return await real(*args, **kwargs)

        self.monkeypatch.setattr(owner, name, _wrapped)

    async def _wait_on(self, db: AsyncSession) -> None:
        await db.flush()
        with db.no_autoflush:
            pid = (await db.execute(text("SELECT pg_backend_pid()"))).scalar_one()
            self.reached.set()
            loop = asyncio.get_running_loop()
            deadline = loop.time() + _PARK_DEADLINE_S
            while loop.time() < deadline:
                # pg_stat_activity is frozen at a transaction's first read.
                await db.execute(text("SELECT pg_stat_clear_snapshot()"))
                blocked = await db.scalar(
                    text(
                        "SELECT count(*) FROM pg_stat_activity "
                        "WHERE :pid = ANY(pg_blocking_pids(pid))"
                    ),
                    {"pid": pid},
                )
                if blocked or self.second_done.is_set():
                    self.parked = bool(blocked)
                    return
                await asyncio.sleep(0.05)

    async def run(
        self,
        user_id: uuid.UUID,
        first: Callable[[AsyncSession, User], Awaitable[Any]],
        second: Callable[[AsyncSession, User], Awaitable[Any]],
    ) -> tuple[Any, Any]:
        """Each writer's result, or the exception it raised."""

        async def _as(writer: Callable[..., Awaitable[Any]], is_first: bool) -> Any:
            async with AsyncSession(self.engine, expire_on_commit=False) as db:
                if is_first:
                    self.first_db = db
                user = await db.get(User, user_id)
                return await writer(db, user)

        one = asyncio.create_task(_as(first, True))
        await asyncio.wait_for(self.reached.wait(), timeout=30)
        two = asyncio.create_task(_as(second, False))
        two.add_done_callback(lambda _t: self.second_done.set())
        results = await asyncio.wait_for(
            asyncio.gather(one, two, return_exceptions=True), timeout=90
        )
        assert self.parked is not None, "the hold timed out"
        return results[0], results[1]


@pytest.fixture
def race(engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch) -> Race:
    return Race(engine, monkeypatch)


def succeeded(*results: Any) -> None:
    errors = [r for r in results if isinstance(r, BaseException)]
    assert not errors, repr(errors)


def refused(result: Any, status: int) -> str:
    assert isinstance(result, HTTPException), repr(result)
    assert result.status_code == status, result.detail
    return str(result.detail)


class Net:
    """A space, and what a test puts in it, made through the API."""

    def __init__(self, client: AsyncClient, headers: dict[str, str]) -> None:
        self.client = client
        self.headers = headers
        self.user_id: uuid.UUID
        self.space_id = ""

    async def post(self, path: str, **body: Any) -> dict[str, Any]:
        resp = await self.client.post(f"/api/v1{path}", json=body, headers=self.headers)
        assert resp.status_code in (200, 201), resp.text
        return dict(resp.json())

    async def space(self) -> str:
        got = await self.post("/ipam/spaces", name=f"s-{uuid.uuid4().hex[:8]}")
        return str(got["id"])

    async def block(self, network: str, parent: str | None = None, space: str = "") -> str:
        got = await self.post(
            "/ipam/blocks",
            space_id=space or self.space_id,
            network=network,
            name=network,
            parent_block_id=parent,
        )
        return str(got["id"])

    async def subnet(self, network: str, block: str) -> uuid.UUID:
        got = await self.post(
            "/ipam/subnets", space_id=self.space_id, block_id=block, network=network, name=network
        )
        return uuid.UUID(got["id"])

    async def address(self, subnet: uuid.UUID, address: str) -> uuid.UUID:
        got = await self.post(
            f"/ipam/subnets/{subnet}/addresses",
            address=address,
            hostname=f"h-{address.rsplit('.', 1)[-1]}",
        )
        return uuid.UUID(got["id"])


@pytest.fixture
async def net(client: AsyncClient, db_session: AsyncSession) -> Net:
    token = await _superadmin_token(db_session)
    await db_session.commit()
    made = Net(client, {"Authorization": f"Bearer {token}"})
    made.user_id = (await db_session.execute(select(User.id))).scalars().one()
    made.space_id = await made.space()
    return made


# ── The writers ───────────────────────────────────────────────────────────


def new_subnet(net: Net, block: str, network: str) -> Callable[..., Awaitable[Any]]:
    async def _go(db: AsyncSession, user: User) -> Any:
        body = router.SubnetCreate(space_id=net.space_id, block_id=block, network=network)
        return await router.create_subnet(body, user, db)

    return _go


def new_address(subnet: uuid.UUID, address: str) -> Callable[..., Awaitable[Any]]:
    async def _go(db: AsyncSession, user: User) -> Any:
        body = router.IPAddressCreate(address=address, hostname="new")
        return await router.create_address(subnet, body, user, db)

    return _go


def next_address(subnet: uuid.UUID) -> Callable[..., Awaitable[Any]]:
    async def _go(db: AsyncSession, user: User) -> Any:
        body = router.NextIPRequest(hostname="next")
        return await router.allocate_next_ip(subnet, body, user, db)

    return _go


def drop_address(address_id: uuid.UUID) -> Callable[..., Awaitable[Any]]:
    async def _go(db: AsyncSession, user: User) -> Any:
        return await router.delete_address(address_id, user, db, permanent=True)

    return _go


def drop_block(block: str) -> Callable[..., Awaitable[Any]]:
    async def _go(db: AsyncSession, user: User) -> Any:
        args = risky.DeleteBlockArgs(block_id=uuid.UUID(block))
        return await risky._apply_delete_block(db, user, args)

    return _go


def drop_space(space: str) -> Callable[..., Awaitable[Any]]:
    async def _go(db: AsyncSession, user: User) -> Any:
        args = risky.DeleteSpaceArgs(space_id=uuid.UUID(space))
        return await risky._apply_delete_space(db, user, args)

    return _go


def drop_subnet(subnet: uuid.UUID) -> Callable[..., Awaitable[Any]]:
    async def _go(db: AsyncSession, user: User) -> Any:
        args = risky.DeleteSubnetArgs(subnet_id=subnet)
        return await risky._apply_delete_subnet(db, user, args)

    return _go


def merge(subnet: uuid.UUID, other: uuid.UUID, cidr: str) -> Callable[..., Awaitable[Any]]:
    async def _go(db: AsyncSession, user: User) -> Any:
        body = router.MergeSubnetCommitRequest(sibling_subnet_ids=[other], confirm_cidr=cidr)
        return await router.merge_subnet_commit(subnet, body, user, db)

    return _go


def split(subnet: uuid.UUID, cidr: str, prefix: int) -> Callable[..., Awaitable[Any]]:
    async def _go(db: AsyncSession, user: User) -> Any:
        body = router.SplitSubnetCommitRequest(new_prefix_length=prefix, confirm_cidr=cidr)
        return await router.split_subnet_commit(subnet, body, user, db)

    return _go


async def live_orphans(engine: AsyncEngine) -> int:
    """Live subnets and blocks under a block or space that is in the Trash."""
    async with engine.connect() as conn:
        return int(
            await conn.scalar(
                text(
                    "SELECT (SELECT count(*) FROM subnet s JOIN ip_block b ON b.id = s.block_id "
                    "WHERE s.deleted_at IS NULL AND b.deleted_at IS NOT NULL) + "
                    "(SELECT count(*) FROM ip_block c JOIN ip_block p ON p.id = c.parent_block_id "
                    "WHERE c.deleted_at IS NULL AND p.deleted_at IS NOT NULL) + "
                    "(SELECT count(*) FROM subnet s JOIN ip_space p ON p.id = s.space_id "
                    "WHERE s.deleted_at IS NULL AND p.deleted_at IS NOT NULL)"
                )
            )
        )


# ── #6383 ─────────────────────────────────────────────────────────────────


async def test_subnet_created_while_its_block_is_deleted(net: Net, race: Race) -> None:
    block = await net.block("10.0.0.0/8")
    race.hold(risky, "_gate_batch_scopes")  # after the delete read what is below

    deleted, created = await race.run(
        net.user_id, drop_block(block), new_subnet(net, block, "10.1.0.0/24")
    )

    succeeded(deleted)
    assert "Block not found" in refused(created, 404)
    assert await live_orphans(race.engine) == 0


async def test_block_deleted_while_a_subnet_is_created(net: Net, race: Race) -> None:
    block = await net.block("10.0.0.0/8")
    race.hold(router, "_update_block_utilization")  # the create, before its commit

    created, deleted = await race.run(
        net.user_id, new_subnet(net, block, "10.1.0.0/24"), drop_block(block)
    )

    succeeded(created, deleted)
    assert race.parked, "the delete did not wait for the create"
    assert await live_orphans(race.engine) == 0


async def test_subnet_created_while_its_space_is_deleted(net: Net, race: Race) -> None:
    block = await net.block("10.0.0.0/8")
    race.hold(risky, "_gate_batch_scopes")

    deleted, created = await race.run(
        net.user_id, drop_space(net.space_id), new_subnet(net, block, "10.1.0.0/24")
    )

    succeeded(deleted)
    refused(created, 404)
    assert await live_orphans(race.engine) == 0


async def test_split_beside_delete_of_the_block(net: Net, race: Race) -> None:
    block = await net.block("10.0.0.0/8")
    subnet = await net.subnet("10.1.0.0/24", block)
    race.hold(risky, "_gate_batch_scopes")

    deleted, halves = await race.run(
        net.user_id, drop_block(block), split(subnet, "10.1.0.0/24", 25)
    )

    succeeded(deleted)
    refused(halves, 404)
    assert await live_orphans(race.engine) == 0


# ── #6396 ─────────────────────────────────────────────────────────────────


def dhcp_import(
    net: Net,
    group_id: uuid.UUID,
    cidr: str,
    *,
    space: bool = True,
) -> Callable[..., Awaitable[Any]]:
    async def _go(db: AsyncSession, user: User) -> Any:
        scope = ImportedScope(
            subnet_cidr=cidr,
            address_family="ipv4",
            name="imported",
            reservations=[
                ImportedReservation(
                    ip_address="10.1.0.10", mac_address="02:00:00:00:00:01", hostname="one"
                )
            ],
        )
        preview = ImportPreview(
            source="kea",
            scopes=[scope],
            client_classes=[],
            conflicts=[],
            warnings=[],
            unsupported=[],
            total_pools=0,
            total_reservations=1,
            address_family_histogram={},
        )
        result = await dhcp_commit.commit_import(
            db,
            preview=preview,
            target_group_id=group_id,
            ipam_space_id=uuid.UUID(net.space_id) if space else None,
            ipam_block_id=None,
            conflict_actions={},
            current_user=user,
        )
        return result.scopes[0]

    return _go


async def two_subnets(net: Net, db: AsyncSession) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    """Two adjacent /24s and a DHCP server group."""
    block = await net.block("10.0.0.0/8")
    first = await net.subnet("10.1.0.0/24", block)
    other = await net.subnet("10.1.1.0/24", block)
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:8]}")
    db.add(group)
    await db.commit()
    return first, other, group.id


async def scope_state(db: AsyncSession) -> tuple[int, int]:
    """(live scopes in a live subnet, their reservations)."""
    scopes = (
        await db.execute(
            select(DHCPScope.id)
            .join(Subnet, Subnet.id == DHCPScope.subnet_id)
            .where(DHCPScope.deleted_at.is_(None), Subnet.deleted_at.is_(None))
        )
    ).scalars()
    ids = list(scopes)
    statics = (
        await db.execute(
            select(DHCPStaticAssignment.id).where(DHCPStaticAssignment.scope_id.in_(ids))
        )
    ).scalars()
    return len(ids), len(list(statics))


async def test_merge_during_dhcp_import_waits_and_is_refused(
    net: Net, race: Race, db_session: AsyncSession
) -> None:
    first, other, group = await two_subnets(net, db_session)
    race.hold(dhcp_commit, "_mirror_statics")  # the scope is written, not committed

    imported, merged = await race.run(
        net.user_id, dhcp_import(net, group, "10.1.0.0/24"), merge(first, other, "10.1.0.0/23")
    )

    succeeded(imported)
    assert imported.action_taken == "created", imported.error
    assert race.parked
    assert "DHCP server group" in refused(merged, 409)
    assert await scope_state(db_session) == (1, 1)


async def test_delete_during_dhcp_import_takes_the_scope_with_it(
    net: Net, race: Race, db_session: AsyncSession
) -> None:
    first, _other, group = await two_subnets(net, db_session)
    race.hold(dhcp_commit, "_mirror_statics")

    imported, deleted = await race.run(
        net.user_id, dhcp_import(net, group, "10.1.0.0/24"), drop_subnet(first)
    )

    succeeded(imported, deleted)
    assert race.parked, "the delete did not wait for the import"
    live = await db_session.scalar(
        select(DHCPScope.id)
        .join(Subnet, Subnet.id == DHCPScope.subnet_id)
        .where(DHCPScope.deleted_at.is_(None), Subnet.deleted_at.is_not(None))
        .execution_options(include_deleted=True)
    )
    assert live is None, "a live scope is left in a trashed subnet"


async def test_split_during_dhcp_import_keeps_the_scope(
    net: Net, race: Race, db_session: AsyncSession
) -> None:
    first, _other, group = await two_subnets(net, db_session)
    race.hold(dhcp_commit, "_mirror_statics")

    imported, halves = await race.run(
        net.user_id, dhcp_import(net, group, "10.1.0.0/24"), split(first, "10.1.0.0/24", 25)
    )

    # The split waits, then re-checks and does what it does after an import:
    # the scope moves to the half that holds it.
    succeeded(imported, halves)
    assert imported.action_taken == "created", imported.error
    assert race.parked, "the split did not wait for the import"
    assert await scope_state(db_session) == (1, 1)


@pytest.mark.parametrize("with_space", [True, False])
async def test_dhcp_import_after_its_subnet_was_merged_fails(
    net: Net, race: Race, db_session: AsyncSession, with_space: bool
) -> None:
    first, other, group = await two_subnets(net, db_session)
    race.hold(subnet_merge, "registry_referenced_ip_ids")  # merge checked, not committed

    merged, imported = await race.run(
        net.user_id,
        merge(first, other, "10.1.0.0/23"),
        dhcp_import(net, group, "10.1.0.0/24", space=with_space),
    )

    succeeded(merged, imported)
    assert imported.action_taken == "failed"
    assert imported.error
    assert "database" not in imported.error
    assert await scope_state(db_session) == (0, 0)


# ── #6448 ─────────────────────────────────────────────────────────────────


async def test_next_address_beside_delete(net: Net, race: Race) -> None:
    block = await net.block("10.0.0.0/8")
    subnet = await net.subnet("10.1.0.0/24", block)
    old = await net.address(subnet, "10.1.0.50")
    race.hold(router, "_pick_next_available_ip")

    picked, deleted = await race.run(net.user_id, next_address(subnet), drop_address(old))

    succeeded(picked, deleted)


async def test_create_beside_next_address(net: Net, race: Race) -> None:
    block = await net.block("10.0.0.0/8")
    subnet = await net.subnet("10.1.0.0/24", block)
    race.hold(router, "_pick_next_available_ip")

    created = new_address(subnet, "10.1.0.60")
    picked, written = await race.run(net.user_id, next_address(subnet), created)

    succeeded(picked, written)


async def test_next_address_beside_an_uncommitted_create(net: Net, race: Race) -> None:
    """Next available waits for the create and picks past its address."""
    block = await net.block("10.0.0.0/8")
    subnet = await net.subnet("10.1.0.0/24", block)
    race.hold(router, "_update_block_utilization")

    created = new_address(subnet, "10.1.0.2")
    written, picked = await race.run(net.user_id, created, next_address(subnet))

    succeeded(written, picked)
    assert str(picked.address) != "10.1.0.2"


@pytest.mark.parametrize("writer", ["create", "delete"])
async def test_block_resize_beside_an_address_write(net: Net, race: Race, writer: str) -> None:
    block = await net.block("10.1.0.0/16")
    subnet = await net.subnet("10.1.0.0/24", block)
    old = await net.address(subnet, "10.1.0.50")
    race.hold(router, "_update_block_utilization")

    async def _resize(db: AsyncSession, user: User) -> Any:
        body = router.BlockResizeCommitRequest(new_cidr="10.0.0.0/15")
        return await router.resize_block_commit(uuid.UUID(block), body, user, db)

    second = new_address(subnet, "10.1.0.60") if writer == "create" else drop_address(old)
    resized, written = await race.run(net.user_id, _resize, second)

    succeeded(resized, written)


@pytest.mark.parametrize("writer", ["create", "delete"])
async def test_subnet_resize_beside_an_address_write(net: Net, race: Race, writer: str) -> None:
    block = await net.block("10.0.0.0/8")
    subnet = await net.subnet("10.1.0.0/24", block)
    old = await net.address(subnet, "10.1.0.50")
    race.hold(router, "_update_utilization")

    async def _resize(db: AsyncSession, user: User) -> Any:
        body = router.SubnetResizeCommitRequest(new_cidr="10.1.0.0/23")
        return await router.resize_subnet_commit(subnet, body, user, db)

    second = new_address(subnet, "10.1.0.60") if writer == "create" else drop_address(old)
    resized, written = await race.run(net.user_id, _resize, second)

    succeeded(resized, written)


@pytest.mark.parametrize("writer", ["create", "delete", "next"])
@pytest.mark.parametrize("where", ["moved", "reparented"])
async def test_block_move_beside_an_address_write(
    net: Net, race: Race, writer: str, where: str
) -> None:
    block = await net.block("10.0.0.0/8")
    subnet = await net.subnet("10.1.0.0/24", block)
    target = await net.space()
    # A block of the target space that the moved one takes under itself.
    under = await net.block("10.9.0.0/16", space=target)
    if where == "reparented":
        net.space_id = target
        subnet = await net.subnet("10.9.0.0/24", under)
    address = "10.1.0." if where == "moved" else "10.9.0."
    old = await net.address(subnet, address + "50")
    race.hold(router, "_update_block_utilization")

    async def _move(db: AsyncSession, user: User) -> Any:
        body = router.BlockMoveCommitRequest(
            target_space_id=uuid.UUID(target), confirmation_cidr="10.0.0.0/8"
        )
        return await router.move_block_commit(uuid.UUID(block), body, user, db)

    second = {
        "create": new_address(subnet, address + "60"),
        "delete": drop_address(old),
        "next": next_address(subnet),
    }[writer]
    moved, written = await race.run(net.user_id, _move, second)

    succeeded(moved, written)


async def test_block_create_that_takes_blocks_under_it_beside_a_delete(
    net: Net, race: Race
) -> None:
    outer = await net.block("10.0.0.0/8")
    inner = await net.block("10.1.0.0/24", parent=outer)
    subnet = await net.subnet("10.1.0.0/25", inner)
    old = await net.address(subnet, "10.1.0.50")
    race.hold(router, "_update_block_utilization")

    async def _new_block(db: AsyncSession, user: User) -> Any:
        body = router.IPBlockCreate(
            space_id=net.space_id, parent_block_id=outer, network="10.1.0.0/16"
        )
        return await router.create_block(body, user, db)

    created, deleted = await race.run(net.user_id, _new_block, drop_address(old))

    succeeded(created, deleted)


async def test_allocate_subnet_beside_delete(net: Net, race: Race) -> None:
    block = await net.block("10.1.0.0/16")
    subnet = await net.subnet("10.1.0.0/24", block)
    old = await net.address(subnet, "10.1.0.50")
    race.hold(router, "create_subnet")

    async def _carve(db: AsyncSession, user: User) -> Any:
        body = router.SubnetAllocate(prefix_len=24)
        return await router.allocate_subnet(uuid.UUID(block), body, user, db)

    carved, deleted = await race.run(net.user_id, _carve, drop_address(old))

    succeeded(carved, deleted)


async def test_gateway_edit_beside_delete(net: Net, race: Race) -> None:
    block = await net.block("10.1.0.0/16")
    subnet = await net.subnet("10.1.0.0/24", block)
    old = await net.address(subnet, "10.1.0.50")
    race.hold(router, "add_gateway_row")  # the new gateway is on the row

    async def _edit(db: AsyncSession, user: User) -> Any:
        body = router.SubnetUpdate(gateway="10.1.0.254")
        return await router.update_subnet(subnet, body, user, db)

    done, deleted = await race.run(net.user_id, _edit, drop_address(old))

    succeeded(done, deleted)


async def test_restructure_that_cannot_get_the_space_answers_423(
    net: Net, engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services import lock_order

    monkeypatch.setattr(lock_order, "IPAM_SPACE_LOCK_TIMEOUT", "300ms")
    block = await net.block("10.0.0.0/8")
    async with AsyncSession(engine) as importer:
        await lock_order.share_ipam_hold(importer, [net.space_id])
        async with AsyncSession(engine) as db:
            user = await db.get(User, net.user_id)
            with pytest.raises(HTTPException) as caught:
                await drop_block(block)(db, user)
    assert caught.value.status_code == 423
    assert "DHCP import" in str(caught.value.detail)
    assert await _block_is_live(engine, block)


async def _block_is_live(engine: AsyncEngine, block: str) -> bool:
    async with AsyncSession(engine) as db:
        return await db.get(IPBlock, uuid.UUID(block)) is not None


async def test_block_create_over_a_subnet_that_appeared_meanwhile_beside_a_delete(
    net: Net, race: Race, engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What a new block takes under it is read once the space lock is held: a
    subnet committed just before it is waited for like any other (#6448)."""
    outer = await net.block("10.0.0.0/8")
    real = router.lock_ipam_spaces
    made: list[uuid.UUID] = []

    async def _a_subnet_commits_first(db: AsyncSession, space_ids: Any) -> None:
        if db is race.first_db and not made:
            made.append(uuid.uuid4())  # the calls below come back through here
            subnet = await net.subnet("10.1.0.0/24", outer)
            made.append(await net.address(subnet, "10.1.0.5"))
        await real(db, space_ids)

    monkeypatch.setattr(router, "lock_ipam_spaces", _a_subnet_commits_first)
    race.hold(router, "_update_block_utilization")
    succeeded(
        *await race.run(
            net.user_id,
            lambda db, user: router.create_block(
                router.IPBlockCreate(
                    space_id=uuid.UUID(net.space_id),
                    network="10.1.0.0/16",
                    name="inner",
                    parent_block_id=uuid.UUID(outer),
                ),
                user,
                db,
            ),
            lambda db, user: router.delete_address(made[1], user, db, permanent=True),
        )
    )


@pytest.mark.parametrize("writer", ["create", "next"])
async def test_address_write_that_cannot_get_the_subnet_answers_423(
    net: Net, engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch, writer: str
) -> None:
    """The allocation gate is waited for no longer than the other gates: a
    request left waiting ran into the driver's timeout and answered 500."""
    block = await net.block("10.0.0.0/8")
    subnet = await net.subnet("10.1.0.0/24", block)
    monkeypatch.setattr(lock_order, "IPAM_SPACE_LOCK_TIMEOUT", "300ms")
    async with AsyncSession(engine) as holder:
        # A bulk allocate holds the gate exclusively, an address write shared.
        if writer == "create":
            await lock_order.lock_subnet_allocation(holder, subnet)
            path, body = "addresses", {"address": "10.1.0.9", "hostname": "h"}
        else:
            await lock_order.share_subnet_allocation(holder, subnet)
            path, body = "next", {"hostname": "h"}
        resp = await asyncio.wait_for(
            net.client.post(
                f"/api/v1/ipam/subnets/{subnet}/{path}", json=body, headers=net.headers
            ),
            timeout=10,
        )
    assert resp.status_code == 423, resp.text
