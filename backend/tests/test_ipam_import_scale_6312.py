"""#6312 / #6313: a large subnet import must not stop everyone else, and a row
must not cost more the more subnets the space holds.

#6312: the first audit row flushed takes the audit-chain lock, which every
audited write and login waits for until the commit. The import now keeps its
audit rows, and its rewrites of existing subnets, for the end of the run.

#6313: each row was compared with every subnet of the space, parsed again for
every row. The space is now indexed once; the answers must be those of the walk.

The "other writer" here is a second session on its own connection, run from
inside the import at a row's hold check, with a short ``lock_timeout``.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import random
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.api.v1.ipam.router import _sync_dns_record
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.ai.operations_risky import (
    DeleteBlockArgs,
    DeleteSpaceArgs,
    _apply_delete_block,
    _apply_delete_space,
)
from app.services.audit_chain import lock_audit_chain, verify_chain
from app.services.ipam_io import importer
from app.services.ipam_io.parser import ParsedPayload

pytestmark = pytest.mark.asyncio


@pytest.fixture
async def engine() -> AsyncGenerator[AsyncEngine, None]:
    eng = create_async_engine(os.environ["DATABASE_URL"], poolclass=NullPool)
    try:
        yield eng
    finally:
        await eng.dispose()


class World:
    """A space holding 10.0.0.0/8, and an importing user."""

    def __init__(self, engine: AsyncEngine) -> None:
        self.engine = engine
        self.user_id: uuid.UUID
        self.space_id: uuid.UUID
        self.block_id: uuid.UUID

    def session(self) -> AsyncSession:
        return AsyncSession(self.engine, expire_on_commit=False)

    async def add_subnets(self, *networks: str) -> None:
        async with self.session() as db:
            db.add_all(
                Subnet(space_id=self.space_id, block_id=self.block_id, network=n, name=n)
                for n in networks
            )
            await db.commit()

    async def commit_import(self, rows: list[dict[str, Any]], **kw: Any) -> importer.ImportResult:
        async with self.session() as db:
            user = await db.get(User, self.user_id)
            assert user is not None
            result = await importer.commit_import(
                db,
                ParsedPayload(subnets=[dict(r) for r in rows]),
                current_user=user,
                space_id=self.space_id,
                **kw,
            )
            await db.commit()
            return result


@pytest.fixture
async def world(engine: AsyncEngine) -> World:
    w = World(engine)
    async with w.session() as db:
        user = User(
            username=f"u-{uuid.uuid4().hex[:8]}",
            email=f"{uuid.uuid4().hex[:8]}@example.com",
            display_name="Importer",
            hashed_password="x",
        )
        space = IPSpace(name=f"s-{uuid.uuid4().hex[:8]}")
        db.add_all([user, space])
        await db.flush()
        block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="top")
        db.add(block)
        await db.commit()
        w.user_id, w.space_id, w.block_id = user.id, space.id, block.id
    return w


def _during_row(
    monkeypatch: pytest.MonkeyPatch, network: str, other: Callable[[], Awaitable[None]]
) -> list[bool]:
    """Run ``other`` while the import is at ``network``'s hold check."""
    ran: list[bool] = []
    real = importer.hold_overlap_detail

    async def hook(db: AsyncSession, space_id: Any, canonical: str, *a: Any) -> Any:
        if canonical == network:
            await other()
            ran.append(True)
        return await real(db, space_id, canonical, *a)

    monkeypatch.setattr(importer, "hold_overlap_detail", hook)
    return ran


async def _short_waits(db: AsyncSession) -> None:
    await db.execute(text("SET LOCAL lock_timeout = '2s'"))


async def _other_write(world: World) -> None:
    """An audited write elsewhere, as any create or login is."""
    async with world.session() as db:
        await _short_waits(db)
        db.add(
            AuditLog(
                user_display_name="someone else",
                action="create",
                resource_type="ip_space",
                resource_id="x",
                resource_display="x",
            )
        )
        await db.commit()


@pytest.mark.parametrize("auto_block", [False, True])
async def test_another_write_gets_through_while_rows_are_created(
    world: World, monkeypatch: pytest.MonkeyPatch, auto_block: bool
) -> None:
    base = "172.16" if auto_block else "10.1"
    ran = _during_row(monkeypatch, f"{base}.3.0/24", lambda: _other_write(world))
    result = await world.commit_import([{"network": f"{base}.{i}.0/24"} for i in range(5)])
    assert ran and result.created_subnets == 5
    assert result.auto_created_blocks == (5 if auto_block else 0)


async def test_another_write_gets_through_after_an_overwrite_row(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An address create under way takes the audit lock and then updates its
    subnet's counters. Had the import written that subnet already, the two would
    deadlock; and what the other write committed must survive the overwrite."""
    await world.add_subnets("10.9.0.0/24")

    async def address_create() -> None:
        async with world.session() as db:
            await _short_waits(db)
            await lock_audit_chain(db)
            await db.execute(
                text(
                    "UPDATE subnet SET allocated_ips = 7, "
                    "custom_fields = '{\"theirs\": 1}' WHERE network = '10.9.0.0/24'"
                )
            )
            await db.commit()

    ran = _during_row(monkeypatch, "10.1.1.0/24", address_create)
    result = await world.commit_import(
        [
            {"network": "10.9.0.0/24", "name": "renamed", "custom_fields": {"mine": 2}},
            {"network": "10.1.1.0/24"},
        ],
        strategy="overwrite",
    )
    assert ran and (result.updated_subnets, result.created_subnets) == (1, 1)
    async with world.session() as db:
        subnet = await db.scalar(select(Subnet).where(Subnet.network == "10.9.0.0/24"))
        assert subnet is not None
        assert subnet.name == "renamed"
        assert subnet.custom_fields == {"theirs": 1, "mine": 2}


@pytest.mark.parametrize("target", ["block", "subnet"])
async def test_a_target_deleted_during_the_run_refuses_the_import(
    world: World, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    await world.add_subnets("10.9.0.0/24")

    async def delete() -> None:
        async with world.session() as db:
            await _short_waits(db)
            await lock_audit_chain(db)
            row: IPBlock | Subnet | None = await db.scalar(
                select(IPBlock).where(IPBlock.id == world.block_id)
                if target == "block"
                else select(Subnet).where(Subnet.network == "10.9.0.0/24")
            )
            assert row is not None
            row.deleted_at = datetime.now(UTC)
            await db.commit()

    _during_row(monkeypatch, "10.1.1.0/24", delete)
    with pytest.raises(HTTPException) as refused:
        await world.commit_import(
            [{"network": "10.9.0.0/24", "name": "renamed"}, {"network": "10.1.1.0/24"}],
            strategy="overwrite",
        )
    assert refused.value.status_code == 409
    async with world.session() as db:
        assert not await db.scalar(
            select(func.count()).select_from(Subnet).where(Subnet.network == "10.1.1.0/24")
        )
        assert not await db.scalar(select(func.count()).select_from(AuditLog))


async def test_audit_rows_follow_the_file_and_the_chain_verifies(world: World) -> None:
    await world.add_subnets("10.9.0.0/24")
    result = await world.commit_import(
        [
            {"network": "10.1.0.0/24", "name": "a"},
            {"network": "10.9.0.0/24", "name": "renamed", "gateway": "10.9.0.9"},
            {"network": "10.9.0.0/25"},  # refused: overlaps
            {"network": "192.168.1.0/24", "name": "b"},  # auto block
            {"network": "10.1.0.0/24", "name": "again"},  # overwrites row 0
        ],
        strategy="overwrite",
    )
    assert result.errors == ["10.9.0.0/25: overlaps existing subnet 10.9.0.0/24"]
    async with world.session() as db:
        rows = list(await db.scalars(select(AuditLog).order_by(AuditLog.seq)))
        assert [(r.action, r.resource_type, r.resource_display) for r in rows] == [
            ("create", "subnet", "10.1.0.0/24 (a)"),
            ("update", "subnet", "10.9.0.0/24 (renamed)"),
            ("create", "ip_block", "192.168.1.0/24 (auto:192.168.1.0/24)"),
            ("create", "subnet", "192.168.1.0/24 (b)"),
            ("update", "subnet", "10.1.0.0/24 (again)"),
        ]
        assert [r.timestamp for r in rows] == sorted(r.timestamp for r in rows)
        assert {r.user_display_name for r in rows} == {"Importer"}
        assert not (await verify_chain(db)).breaks


async def test_networks_are_read_once_however_full_the_space(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = 0
    real = ipaddress.ip_network

    def counting(*args: Any, **kw: Any) -> Any:
        nonlocal calls
        calls += 1
        return real(*args, **kw)

    async def parses(third: int) -> tuple[int, int]:
        nonlocal calls
        rows = [{"network": f"10.{third}.{i}.0/24"} for i in range(10)]
        monkeypatch.setattr(ipaddress, "ip_network", counting)
        calls = 0
        async with world.session() as db:
            await importer.preview_import(db, ParsedPayload(subnets=rows), space_id=world.space_id)
        previewed, calls = calls, 0
        await world.commit_import(rows)
        monkeypatch.setattr(ipaddress, "ip_network", real)
        return previewed, calls

    before = await parses(1)
    await world.add_subnets(*(f"10.100.{i}.0/24" for i in range(100)))
    after = await parses(2)
    # The 110 subnets added in between are each read once, not once per row.
    assert after[0] - before[0] <= 150
    assert after[1] - before[1] <= 150


# ── The index gives the answers of the walk ────────────────────────────────


def _walk_first_overlap(net: Any, others: list[Any]) -> Any:
    for other in others:
        if other.version != net.version:
            continue
        if other != net and other.overlaps(net):
            return other
    return None


def _walk_parent(net: Any, blocks: list[tuple[Any, int]]) -> int | None:
    candidates = [b for b in blocks if b[0].version == net.version and net.subnet_of(b[0])]
    candidates.sort(key=lambda b: b[0].prefixlen, reverse=True)
    return candidates[0][1] if candidates else None


def _random_network(rng: random.Random) -> Any:
    """Networks crowded into a small range so that they often meet, with host
    bits set and both families."""
    if rng.random() < 0.5:
        prefix = rng.choice([0, 1, 7, 8, 16, 22, 23, 24, 25, 30, 31, 32])
        address = int(ipaddress.IPv4Address("10.0.0.0")) + rng.getrandbits(rng.choice([4, 11, 24]))
        return ipaddress.ip_network((address, prefix), strict=False)
    prefix = rng.choice([0, 1, 32, 48, 63, 64, 96, 126, 127, 128])
    address = int(ipaddress.IPv6Address("2001:db8::")) + rng.getrandbits(rng.choice([3, 66]))
    return ipaddress.ip_network((address, prefix), strict=False)


async def test_the_index_answers_as_the_walk_does() -> None:
    rng = random.Random(6313)
    for _ in range(300):
        held = [_random_network(rng) for _ in range(rng.randrange(0, 30))]
        held += rng.sample(held, min(len(held), 3))  # duplicates
        blocks = list(zip(held, range(len(held)), strict=True))
        index = importer._NetworkIndex(blocks)
        for step in range(40):
            net = rng.choice(held) if held and rng.random() < 0.2 else _random_network(rng)
            assert index.first_overlap(net) == _walk_first_overlap(net, [n for n, _ in blocks])
            assert index.parent(net) == _walk_parent(net, blocks)
            if rng.random() < 0.4:  # as the import does: added while being asked
                index.add(net, 1000 + step)
                blocks.append((net, 1000 + step))


def _file(rng: random.Random, count: int) -> list[str]:
    return [str(_random_network(rng)) for _ in range(count)]


async def test_preview_and_commit_refuse_the_same_rows_as_the_walk(world: World) -> None:
    rng = random.Random(495)
    # Wide ranges would swallow every later row; the unit test covers them.
    usable = [n for n in _file(rng, 600) if ipaddress.ip_network(n).prefixlen >= 16]
    seeded = list(dict.fromkeys(usable))[:25]
    held: list[Any] = []
    keep = []
    for n in seeded:
        if _walk_first_overlap(ipaddress.ip_network(n), held) is None:
            held.append(ipaddress.ip_network(n))
            keep.append(n)
    await world.add_subnets(*keep)
    async with world.session() as db:
        # The walk names the first clash in the order the space loads.
        held = [
            ipaddress.ip_network(str(n))
            for n in await db.scalars(
                select(Subnet.network).where(Subnet.space_id == world.space_id)
            )
        ]
    rows = list(dict.fromkeys(list(dict.fromkeys(usable[60:]))[:80] + keep[:5]))

    expected: list[str] = []
    for n in rows:
        net = ipaddress.ip_network(n)
        if net in held:
            continue
        clash = _walk_first_overlap(net, held)
        if clash is None:
            held.append(net)
        else:
            expected.append(f"{n}: overlaps existing subnet {clash}")
    assert len(expected) > 5 and len(held) > len(keep) + 5  # both outcomes happen

    for strategy in ("skip", "overwrite"):
        async with world.session() as db:
            preview = await importer.preview_import(
                db,
                ParsedPayload(subnets=[{"network": n} for n in rows]),
                space_id=world.space_id,
                strategy=strategy,
            )
        refused = [f"{e.network}: {e.reason}" for e in preview.errors]
        assert refused == [e.replace(": overlaps", ": Overlaps") for e in expected], strategy
        result = await world.commit_import([{"network": n} for n in rows], strategy=strategy)
        overlaps = [e for e in result.errors if "overlaps existing subnet" in e]
        if strategy == "skip":
            assert overlaps == expected
            async with world.session() as db:
                held = [
                    ipaddress.ip_network(str(n))
                    for n in await db.scalars(
                        select(Subnet.network).where(Subnet.space_id == world.space_id)
                    )
                ]
            # The second pass meets everything the first one wrote.
            expected = []
            for n in rows:
                net = ipaddress.ip_network(n)
                if net not in held:
                    expected.append(
                        f"{n}: overlaps existing subnet {_walk_first_overlap(net, held)}"
                    )
        else:
            assert overlaps == expected


async def test_an_overwrite_that_moves_a_published_gateway_locks_its_zone_first(
    world: World,
) -> None:
    """The move retracts the old gateway's records, so their zone row is taken
    before the audit-chain lock (the suite's lock-order guard fails otherwise)."""
    async with world.session() as db:
        group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:8]}")
        db.add(group)
        await db.flush()
        zone = DNSZone(group_id=group.id, name="ex.test.", kind="forward")
        db.add(zone)
        await db.flush()
        block = await db.get(IPBlock, world.block_id)
        assert block is not None
        block.dns_group_ids = [str(group.id)]
        block.dns_zone_id = str(zone.id)
        block.dns_inherit_settings = False
        await db.commit()
    await world.commit_import([{"network": "10.4.0.0/24"}])
    async with world.session() as db:
        row = await db.scalar(select(IPAddress).where(IPAddress.hostname == "gateway"))
        subnet = await db.scalar(select(Subnet).where(Subnet.network == "10.4.0.0/24"))
        assert row is not None and subnet is not None
        assert await _sync_dns_record(db, row, subnet, action="create")
        await db.commit()

    result = await world.commit_import(
        [{"network": "10.4.0.0/24", "gateway": "10.4.0.9"}], strategy="overwrite"
    )
    assert (result.updated_subnets, result.errors) == (1, [])
    async with world.session() as db:
        assert not await db.scalar(select(func.count()).select_from(DNSRecord))
        assert [
            str(a)
            for a in await db.scalars(
                select(IPAddress.address).where(IPAddress.hostname == "gateway")
            )
        ] == ["10.4.0.9"]


async def _waiting_on_a_lock(world: World) -> None:
    """Until some backend of this database waits for a lock."""
    query = text(
        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
        "AND wait_event_type = 'Lock'"
    )
    async with world.session() as db:
        for _ in range(100):
            if await db.scalar(query):
                return
            await asyncio.sleep(0.05)
            await db.rollback()  # pg_stat_activity is a snapshot per transaction
    raise AssertionError("nothing waited")


async def test_audit_rows_are_dated_when_written_not_when_read(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The compliance alert scans by timestamp past a watermark: a row another
    write commits during the run must not be newer than the import's rows."""
    await world.add_subnets("10.9.0.0/24")
    ran = _during_row(monkeypatch, "10.1.2.0/24", lambda: _other_write(world))
    await world.commit_import(
        [{"network": "10.9.0.0/24", "name": "renamed"}]
        + [{"network": f"10.1.{i}.0/24"} for i in range(3)],
        strategy="overwrite",
    )
    assert ran
    async with world.session() as db:
        rows = list(await db.scalars(select(AuditLog).order_by(AuditLog.seq)))
        theirs, ours = rows[0], rows[1:]
        assert theirs.user_display_name == "someone else" and len(ours) == 4
        assert all(r.timestamp > theirs.timestamp for r in ours)
        assert [r.timestamp for r in ours] == sorted({r.timestamp for r in ours})


async def test_a_block_moved_to_another_space_during_the_run_refuses_the_import(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def move() -> None:
        async with world.session() as db:
            await _short_waits(db)
            elsewhere = IPSpace(name=f"e-{uuid.uuid4().hex[:8]}")
            db.add(elsewhere)
            await db.flush()
            block = await db.get(IPBlock, world.block_id)
            assert block is not None
            block.space_id = elsewhere.id
            await db.commit()

    _during_row(monkeypatch, "10.1.1.0/24", move)
    with pytest.raises(HTTPException) as refused:
        await world.commit_import([{"network": "10.1.0.0/24"}, {"network": "10.1.1.0/24"}])
    assert refused.value.status_code == 409
    async with world.session() as db:
        assert not await db.scalar(select(func.count()).select_from(Subnet))


async def test_a_deadlock_in_the_last_step_answers_409_and_imports_nothing(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A soft delete has stamped its rows and waits for the audit lock the
    import has just taken; the import's recount then waits for those rows."""
    real = importer.lock_audit_chain
    others: list[asyncio.Task[None]] = []

    async def stamp_then_audit() -> None:
        async with world.session() as db:
            await db.execute(
                text("UPDATE ip_block SET description = 'mine' WHERE id = :id"),
                {"id": world.block_id},
            )
            await lock_audit_chain(db)
            await db.commit()

    async def lock_then_let_it_queue(db: AsyncSession) -> None:
        await real(db)
        others.append(asyncio.create_task(stamp_then_audit()))
        await _waiting_on_a_lock(world)
        # Past its deadlock check, so that the import's is the one to find it.
        await asyncio.sleep(1.5)

    monkeypatch.setattr(importer, "lock_audit_chain", lock_then_let_it_queue)
    with pytest.raises(HTTPException) as refused:
        await world.commit_import([{"network": "10.1.0.0/24"}])
    assert refused.value.status_code == 409
    await asyncio.gather(*others)
    async with world.session() as db:
        assert not await db.scalar(select(func.count()).select_from(Subnet))
        assert not await db.scalar(select(func.count()).select_from(AuditLog))


@pytest.mark.parametrize("target", ["block", "space"])
async def test_a_permanent_delete_of_an_empty_target_waits_for_the_import(
    world: World, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    """The target looks empty while the import runs. The delete must wait and
    then refuse, not deadlock with the import over the rows it cannot see."""
    async with world.session() as db:
        user = await db.get(User, world.user_id)
        assert user is not None
        user.is_superadmin = True
        if target == "space":
            await db.delete(await db.get(IPBlock, world.block_id))
        await db.commit()
    deletes: list[asyncio.Task[Any]] = []

    async def delete() -> Any:
        async with world.session() as db:
            user = await db.get(User, world.user_id)
            assert user is not None
            if target == "block":
                args = DeleteBlockArgs(block_id=world.block_id, permanent=True)
                return await _apply_delete_block(db, user, args)
            return await _apply_delete_space(
                db, user, DeleteSpaceArgs(space_id=world.space_id, permanent=True)
            )

    async def start() -> None:
        deletes.append(asyncio.create_task(delete()))
        await _waiting_on_a_lock(world)

    _during_row(monkeypatch, "10.1.1.0/24", start)
    result = await world.commit_import([{"network": "10.1.0.0/24"}, {"network": "10.1.1.0/24"}])
    assert result.created_subnets == 2
    with pytest.raises(HTTPException) as refused:
        await deletes[0]
    assert refused.value.status_code == 409 and "still contains" in refused.value.detail


async def test_a_gateway_changed_during_the_run_still_locks_its_zone_first(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The line names the gateway the subnet had when the run started. Someone
    moved it since, so the line moves it back and retracts the new records."""
    async with world.session() as db:
        group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:8]}")
        db.add(group)
        await db.flush()
        zone = DNSZone(group_id=group.id, name="ex.test.", kind="forward")
        db.add(zone)
        await db.flush()
        block = await db.get(IPBlock, world.block_id)
        assert block is not None
        block.dns_group_ids = [str(group.id)]
        block.dns_zone_id = str(zone.id)
        block.dns_inherit_settings = False
        await db.commit()
    await world.commit_import([{"network": "10.4.0.0/24"}])

    async def move_and_publish() -> None:
        await world.commit_import(
            [{"network": "10.4.0.0/24", "gateway": "10.4.0.9"}], strategy="overwrite"
        )
        async with world.session() as db:
            row = await db.scalar(select(IPAddress).where(IPAddress.hostname == "gateway"))
            subnet = await db.scalar(select(Subnet).where(Subnet.network == "10.4.0.0/24"))
            assert row is not None and subnet is not None
            assert await _sync_dns_record(db, row, subnet, action="create")
            await db.commit()

    # The other writer needs the space's write lock free: it stands in for an
    # Edit Subnet, which takes none.
    async def unlocked(db: AsyncSession, ids: Any) -> None:
        return None

    real_space_lock = importer.lock_ipam_spaces
    ran: list[bool] = []

    async def other() -> None:
        monkeypatch.setattr(importer, "lock_ipam_spaces", unlocked)
        await move_and_publish()
        monkeypatch.setattr(importer, "lock_ipam_spaces", real_space_lock)
        ran.append(True)

    real_hold = importer.hold_overlap_detail

    async def hook(db: AsyncSession, space_id: Any, canonical: str, *a: Any) -> Any:
        if canonical == "10.5.0.0/24" and not ran:
            await other()
        return await real_hold(db, space_id, canonical, *a)

    monkeypatch.setattr(importer, "hold_overlap_detail", hook)
    result = await world.commit_import(
        [{"network": "10.4.0.0/24", "gateway": "10.4.0.1"}, {"network": "10.5.0.0/24"}],
        strategy="overwrite",
    )
    assert ran and result.errors == []
    async with world.session() as db:
        assert not await db.scalar(select(func.count()).select_from(DNSRecord))


async def test_a_run_that_fails_at_the_last_step_writes_nothing(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fail(*a: Any, **kw: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr("app.api.v1.ipam.router._update_blocks_utilization", fail)
    with pytest.raises(RuntimeError):
        await world.commit_import([{"network": "10.1.0.0/24"}])
    async with world.session() as db:
        assert not await db.scalar(select(func.count()).select_from(Subnet))
        assert not await db.scalar(select(func.count()).select_from(AuditLog))


async def test_audit_forwarding_gets_the_rows_held_to_the_end(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[str] = []

    def capture(name: str, make: Any, count: int = 1) -> None:
        sent.extend([name] * count)

    monkeypatch.setattr("app.services.audit_forward.dispatch", capture)
    await world.commit_import([{"network": f"10.1.{i}.0/24"} for i in range(3)])
    assert sent == ["audit_forward"] * 3


async def test_a_repeated_line_moves_the_gateway_row_of_a_subnet_just_created(
    world: World,
) -> None:
    await world.commit_import(
        [{"network": "10.1.0.0/24"}, {"network": "10.1.0.0/24", "gateway": "10.1.0.9"}],
        strategy="overwrite",
    )
    async with world.session() as db:
        rows = await db.scalars(select(IPAddress.address).where(IPAddress.hostname == "gateway"))
        assert [str(a) for a in rows] == ["10.1.0.9"]
