"""#7488: what a Restore brought back must not be deleted by a purge.

"Delete permanently" and the nightly purge looked at the row's ``deleted_at``
once and deleted it by id later, after calls to a DNS server that take seconds.
A Restore saved in between answered 200, and the delete then took the restored
rows, a zone at its server too.

Each race runs two real sessions: the first writer is held part of the way
through until the second is parked on one of its locks (``pg_blocking_pids``,
no timed sleep decides anything) or has finished.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import HTTPException
from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

import app.api.v1.dns.router as dns_router
from app.api.v1.admin import trash
from app.core.security import hash_password
from app.models.auth import User
from app.models.dhcp import DHCPPool, DHCPScope, DHCPServerGroup
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services import trash_claim
from app.services.dns import record_ops
from app.tasks import trash_purge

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
        self.first_is_sweep = False
        self.reached = asyncio.Event()
        self.second_done = asyncio.Event()
        self.parked: bool | None = None
        #: Keep holding until the second writer has answered, parked or not.
        self.until_done = False

    def hold(self, owner: Any, name: str) -> None:
        """Wrap ``owner.name``: the first call on the first writer's session
        flushes, then waits before the real call."""
        real = getattr(owner, name)
        held: list[int] = []

        async def _wrapped(*args: Any, **kwargs: Any) -> Any:
            db = next((a for a in args if isinstance(a, AsyncSession)), None)
            if not held and db is not None and (self.first_is_sweep or db is self.first_db):
                held.append(1)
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
                if self.second_done.is_set() or (blocked and not self.until_done):
                    self.parked = not self.second_done.is_set()
                    return
                await asyncio.sleep(0.05)

    async def run(
        self,
        user_id: uuid.UUID,
        first: Callable[[AsyncSession, User], Awaitable[Any]] | None,
        second: Callable[[AsyncSession, User], Awaitable[Any]],
    ) -> tuple[Any, Any]:
        """Each writer's result, or the exception it raised. ``first=None`` is
        the nightly purge."""
        self.first_is_sweep = first is None

        async def _as(writer: Callable[..., Awaitable[Any]], is_first: bool) -> Any:
            async with AsyncSession(self.engine, expire_on_commit=False) as db:
                if is_first:
                    self.first_db = db
                user = await db.get(User, user_id)
                await db.commit()
                return await writer(db, user)

        one = asyncio.create_task(trash_purge._sweep() if first is None else _as(first, True))
        await asyncio.wait_for(self.reached.wait(), timeout=30)
        # The sweep's calls are the held ones; nothing of the second writer is.
        self.first_is_sweep = False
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


def restore(
    kind: str, row_id: uuid.UUID, others: bool = False
) -> Callable[[AsyncSession, User], Awaitable[Any]]:
    async def _go(db: AsyncSession, user: User) -> Any:
        return await trash.restore_row(kind, row_id, db, user, others)

    return _go


def purge(kind: str, row_id: uuid.UUID) -> Callable[[AsyncSession, User], Awaitable[Any]]:
    async def _go(db: AsyncSession, user: User) -> Any:
        return await trash.purge_trashed_row(db, user, kind, row_id)

    return _go


def refused(result: Any, status: int) -> None:
    assert isinstance(result, HTTPException), repr(result)
    assert result.status_code == status, result.detail


def succeeded(result: Any) -> None:
    assert not isinstance(result, BaseException), repr(result)


async def _user(db: AsyncSession) -> uuid.UUID:
    u = User(
        username=f"t7488-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="t7488",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(u)
    await db.commit()
    return u.id


def _trash(row: Any, batch: uuid.UUID, age_days: int = 31) -> Any:
    row.deleted_at = datetime.now(UTC) - timedelta(days=age_days)
    row.deletion_batch_id = batch
    return row


async def _zone(
    db: AsyncSession,
    *,
    batch: uuid.UUID | None = None,
    age_days: int = 31,
    name: str | None = None,
    **extra: Any,
) -> DNSZone:
    group = DNSServerGroup(name=f"g{uuid.uuid4().hex[:8]}")
    db.add(group)
    await db.flush()
    zone = DNSZone(
        group_id=group.id,
        name=name or f"z{uuid.uuid4().hex[:8]}.example.",
        zone_type="primary",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
        kind=extra.pop("kind", "forward"),
        **extra,
    )
    db.add(_trash(zone, batch or uuid.uuid4(), age_days))
    await db.commit()
    return zone


async def _scope(db: AsyncSession) -> DHCPScope:
    space = IPSpace(name=f"s{uuid.uuid4().hex[:8]}")
    group = DHCPServerGroup(name=f"g{uuid.uuid4().hex[:8]}")
    db.add_all([space, group])
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.74.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.74.1.0/24", name="n")
    db.add(subnet)
    await db.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, name="sc")
    batch = uuid.uuid4()
    db.add(_trash(scope, batch))
    await db.flush()
    pool = DHCPPool(scope_id=scope.id, start_ip="10.74.1.10", end_ip="10.74.1.20")
    db.add(_trash(pool, batch))
    await db.commit()
    return scope


async def _tree(db: AsyncSession) -> tuple[IPSpace, IPBlock, Subnet]:
    space = IPSpace(name=f"s{uuid.uuid4().hex[:8]}")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.88.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.88.1.0/24", name="n")
    db.add(subnet)
    await db.commit()
    return space, block, subnet


async def _trashed(db: AsyncSession, kind: str) -> tuple[type, uuid.UUID]:
    """A trashed, expired row of ``kind`` with its batch."""
    if kind == "dns_zone":
        return DNSZone, (await _zone(db)).id
    if kind == "dhcp_scope":
        return DHCPScope, (await _scope(db)).id
    space, block, subnet = await _tree(db)
    batch = uuid.uuid4()
    rows = {
        "subnet": [subnet],
        "ip_block": [subnet, block],
        "ip_space": [subnet, block, space],
    }[kind]
    for row in rows:
        _trash(row, batch)
    await db.commit()
    return type(rows[-1]), rows[-1].id


async def _state(engine: AsyncEngine, model: type, row_id: uuid.UUID) -> str:
    async with AsyncSession(engine) as db:
        row = (
            await db.execute(
                select(model.deleted_at)  # type: ignore[attr-defined]
                .where(model.id == row_id)  # type: ignore[attr-defined]
                .execution_options(include_deleted=True)
            )
        ).first()
    if row is None:
        return "gone"
    return "live" if row[0] is None else "trashed"


#: Where a "Delete permanently" is held: past its look at the row, before the delete.
_PURGE_HOLDS = {
    "dns_zone": (record_ops, "sweep_zone_ops"),
    "dhcp_scope": (trash, "remove_ipam_for_scope_statics"),
    "subnet": (trash, "_prepare_subnet_purge"),
    "ip_block": (trash, "_prepare_subnet_purge"),
    "ip_space": (trash, "_prepare_subnet_purge"),
}
_KINDS = list(_PURGE_HOLDS)


@pytest.mark.parametrize("kind", _KINDS)
async def test_restore_during_delete_permanently_is_404(
    db_session: AsyncSession, engine: AsyncEngine, race: Race, kind: str
) -> None:
    user = await _user(db_session)
    model, row_id = await _trashed(db_session, kind)
    race.hold(*_PURGE_HOLDS[kind])

    first, second = await race.run(user, purge(kind, row_id), restore(kind, row_id))

    succeeded(first)
    refused(second, 404)
    assert await _state(engine, model, row_id) == "gone"


@pytest.mark.parametrize("kind", _KINDS)
async def test_delete_permanently_during_restore_is_404(
    db_session: AsyncSession, engine: AsyncEngine, race: Race, kind: str
) -> None:
    user = await _user(db_session)
    model, row_id = await _trashed(db_session, kind)
    race.hold(trash, "_restored_name_warnings")

    first, second = await race.run(user, restore(kind, row_id), purge(kind, row_id))

    succeeded(first)
    assert first.restored >= 1
    refused(second, 404)
    assert await _state(engine, model, row_id) == "live"


async def _slow_server_zone(db: AsyncSession, monkeypatch: pytest.MonkeyPatch) -> DNSZone:
    """An expired trashed zone, and the calls its server gets."""

    async def _push(_db: Any, zone: Any, op: str, **_kw: Any) -> list[str]:
        _CALLS.append((zone.name, op))
        return []

    _CALLS.clear()
    monkeypatch.setattr(dns_router, "_push_zone_to_agentless_servers", _push)
    return await _zone(db)


_CALLS: list[tuple[str, str]] = []


async def test_restore_during_a_slow_zone_delete_answers_423(
    db_session: AsyncSession, engine: AsyncEngine, race: Race, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _user(db_session)
    zone = await _slow_server_zone(db_session, monkeypatch)
    monkeypatch.setattr(trash_claim, "CLAIM_TIMEOUT", "1s")
    race.until_done = True
    race.hold(dns_router, "_push_zone_to_agentless_servers")

    first, second = await race.run(user, purge("dns_zone", zone.id), restore("dns_zone", zone.id))

    succeeded(first)
    refused(second, 423)
    assert await _state(engine, DNSZone, zone.id) == "gone"


async def test_restore_during_the_nightly_purge_of_its_zone_is_404(
    db_session: AsyncSession, engine: AsyncEngine, race: Race, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _user(db_session)
    zone = await _slow_server_zone(db_session, monkeypatch)
    race.hold(dns_router, "_push_zone_to_agentless_servers")

    first, second = await race.run(user, None, restore("dns_zone", zone.id))

    succeeded(first)
    refused(second, 404)
    assert await _state(engine, DNSZone, zone.id) == "gone"


async def test_a_zone_restored_before_its_turn_in_the_nightly_purge_stays(
    db_session: AsyncSession, engine: AsyncEngine, race: Race, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _user(db_session)
    first_zone = await _slow_server_zone(db_session, monkeypatch)
    zones = [first_zone, await _zone(db_session), await _zone(db_session)]
    race.until_done = True
    # Held at the first zone's server; restore whichever comes later.
    turn: list[uuid.UUID] = []

    async def _push(_db: Any, zone: Any, op: str, **_kw: Any) -> list[str]:
        _CALLS.append((zone.name, op))
        turn.append(zone.id)
        return []

    monkeypatch.setattr(dns_router, "_push_zone_to_agentless_servers", _push)
    race.hold(dns_router, "_push_zone_to_agentless_servers")

    async def _restore_a_later_one(db: AsyncSession, current: User) -> Any:
        async with AsyncSession(engine) as probe:
            listed = (
                await probe.execute(select(DNSZone.id).execution_options(include_deleted=True))
            ).scalars()
        # The held zone has not reached the fake yet; the list order is the sweep's.
        later = list(listed)[-1]
        _CALLS.append(("restored", str(later)))
        return await trash.restore_row("dns_zone", later, db, current)

    first, second = await race.run(user, None, _restore_a_later_one)

    succeeded(first)
    succeeded(second)
    later = uuid.UUID(next(v for k, v in _CALLS if k == "restored"))
    assert later != turn[0]
    assert await _state(engine, DNSZone, later) == "live"
    name = next(z.name for z in zones if z.id == later)
    assert (name, "delete") not in _CALLS
    for zone in zones:
        if zone.id != later:
            assert await _state(engine, DNSZone, zone.id) == "gone"


@pytest.mark.parametrize("kind", _KINDS)
async def test_the_nightly_purge_leaves_what_is_being_restored(
    db_session: AsyncSession, engine: AsyncEngine, race: Race, kind: str
) -> None:
    user = await _user(db_session)
    model, row_id = await _trashed(db_session, kind)
    race.hold(trash, "_restored_name_warnings")

    async def _sweep(_db: AsyncSession, _user: User) -> Any:
        return await trash_purge._sweep()

    first, second = await race.run(user, restore(kind, row_id), _sweep)

    succeeded(first)
    succeeded(second)
    assert await _state(engine, model, row_id) == "live"


@pytest.mark.parametrize("kind", ["subnet", "ip_block", "ip_space"])
async def test_restore_during_the_nightly_purge_is_404(
    db_session: AsyncSession, engine: AsyncEngine, race: Race, kind: str
) -> None:
    user = await _user(db_session)
    model, row_id = await _trashed(db_session, kind)
    # Past the sweep's reads of what is expired, before its deletes.
    race.hold(record_ops, "retract_address_records")

    first, second = await race.run(user, None, restore(kind, row_id))

    succeeded(first)
    refused(second, 404)
    assert await _state(engine, model, row_id) == "gone"


async def test_restore_between_the_lease_teardown_and_the_purge_wins(
    db_session: AsyncSession, engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The teardown commits, which gives up whatever was held before it."""
    user = await _user(db_session)
    scope = await _scope(db_session)
    scope_id = scope.id
    real = trash._tear_down_scope_leases_before_purge

    async def _teardown(db: AsyncSession, *args: Any) -> None:
        await real(db, *args)
        async with AsyncSession(engine, expire_on_commit=False) as other:
            await restore("dhcp_scope", scope_id)(other, await other.get(User, user))

    monkeypatch.setattr(trash, "_tear_down_scope_leases_before_purge", _teardown)

    async with AsyncSession(engine, expire_on_commit=False) as db:
        with pytest.raises(HTTPException) as exc:
            await purge("dhcp_scope", scope_id)(db, await db.get(User, user))

    refused(exc.value, 404)
    assert await _state(engine, DHCPScope, scope_id) == "live"


async def _records(db: AsyncSession) -> list[DNSRecord]:
    """Three records of a live zone, deleted together yesterday."""
    group = DNSServerGroup(name=f"g{uuid.uuid4().hex[:8]}")
    db.add(group)
    await db.flush()
    zone = DNSZone(
        group_id=group.id,
        name="batch7488.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
    )
    db.add(zone)
    await db.flush()
    batch = uuid.uuid4()
    records = [
        _trash(
            DNSRecord(
                zone_id=zone.id,
                name=f"h{i}",
                fqdn=f"h{i}.{zone.name}",
                record_type="A",
                value=f"203.0.113.{i}",
            ),
            batch,
            age_days=1,
        )
        for i in (1, 2, 3)
    ]
    db.add_all(records)
    await db.commit()
    return records


async def test_restore_of_a_batch_beside_the_purge_of_one_member_says_so(
    db_session: AsyncSession, engine: AsyncEngine, race: Race
) -> None:
    user = await _user(db_session)
    records = await _records(db_session)
    gone, kept = records[0].id, records[1].id
    # Held before its delete, with the other two still to be restored.
    race.hold(trash, "recount_subnets_and_blocks")

    first, second = await race.run(user, purge("dns_record", gone), restore("dns_record", kept))

    succeeded(first)
    refused(second, 409)
    assert await _state(engine, DNSRecord, gone) == "gone"
    assert await _state(engine, DNSRecord, kept) == "trashed"


async def test_restore_the_others_twice_does_not_call_them_deleted(
    db_session: AsyncSession, engine: AsyncEngine, race: Race
) -> None:
    """The first press leaves one row behind and takes the rest out of the batch."""
    user = await _user(db_session)
    records = await _records(db_session)
    ids = [r.id for r in records]
    again = records[0]
    db_session.add(
        DNSRecord(
            zone_id=again.zone_id,
            name=again.name,
            fqdn=again.fqdn,
            record_type=again.record_type,
            value=again.value,
        )
    )
    await db_session.commit()
    race.hold(trash, "_restored_name_warnings")

    first, second = await race.run(
        user, restore("dns_record", ids[1], True), restore("dns_record", ids[1], True)
    )

    succeeded(first)
    refused(second, 404)
    assert [await _state(engine, DNSRecord, i) for i in ids] == ["trashed", "live", "live"]


async def test_restore_during_a_nightly_purge_of_a_part_says_so(
    db_session: AsyncSession, engine: AsyncEngine, race: Race
) -> None:
    """The run takes the scope and its pool and keeps the subnet."""
    user = await _user(db_session)
    scope = await _scope(db_session)
    scope_id, batch = scope.id, scope.deletion_batch_id
    subnet = await db_session.get(Subnet, scope.subnet_id)
    assert subnet is not None and batch is not None
    _trash(subnet, batch, age_days=1)
    subnet_id = subnet.id
    await db_session.commit()
    race.hold(trash_purge, "_purge_dns_zones")  # after the deletes, before the commit

    first, second = await race.run(user, None, restore("subnet", subnet_id))

    succeeded(first)
    refused(second, 409)
    assert second.detail.startswith("2 rows deleted with this one were permanently deleted")
    assert await _state(engine, DHCPScope, scope_id) == "gone"
    assert await _state(engine, Subnet, subnet_id) == "trashed"


async def test_restore_of_a_reverse_zone_during_its_subnets_purge_is_404(
    db_session: AsyncSession, engine: AsyncEngine, race: Race
) -> None:
    """A reverse zone trashed on its own goes with the subnet's purge."""
    user = await _user(db_session)
    _space, _block, subnet = await _tree(db_session)
    _trash(subnet, uuid.uuid4())
    zone = await _zone(
        db_session,
        name="1.88.10.in-addr.arpa.",
        kind="reverse",
        is_auto_generated=True,
        linked_subnet_id=subnet.id,
    )
    race.hold(record_ops, "sweep_zone_ops")

    first, second = await race.run(user, purge("subnet", subnet.id), restore("dns_zone", zone.id))

    succeeded(first)
    refused(second, 404)
    assert await _state(engine, DNSZone, zone.id) == "gone"


async def test_row_by_row_fallback_leaves_a_restored_row(
    db_session: AsyncSession, engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    space = IPSpace(name=f"s{uuid.uuid4().hex[:8]}")
    db_session.add(_trash(space, uuid.uuid4()))
    await db_session.commit()
    space_id = space.id
    cutoff = datetime.now(UTC) - timedelta(days=30)

    async with AsyncSession(engine) as db:
        real = db.execute
        calls: list[int] = []

        async def _execute(statement: Any, *args: Any, **kwargs: Any) -> Any:
            calls.append(1)
            if len(calls) == 1:
                raise IntegrityError("bulk delete", {}, Exception("refused"))
            result = await real(statement, *args, **kwargs)
            if len(calls) == 2:
                # Restored after the ids were read.
                async with AsyncSession(engine) as other:
                    await other.execute(
                        update(IPSpace)
                        .where(IPSpace.id == space_id)
                        .values(deleted_at=None, deletion_batch_id=None)
                        .execution_options(include_deleted=True)
                    )
                    await other.commit()
            return result

        monkeypatch.setattr(db, "execute", _execute)
        removed, _refused = await trash_purge._delete_expired(db, IPSpace, cutoff)
        await db.commit()

    assert removed == 0
    assert await _state(engine, IPSpace, space_id) == "live"
