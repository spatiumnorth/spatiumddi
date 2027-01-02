"""#6208: a permanent delete of addresses beside an edit of one of them.

The bulk delete and the orphan purge took one address row at a time with the
audit-chain lock already held; an edit holds its row and then asks for that
lock: 40P01, and the delete lost everything with a 500. And an edit that came
after the delete answered 500 (``StaleDataError``) where the address is gone.

Each test runs two real sessions: the first writer is held part of the way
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
from fastapi import HTTPException, Response
from httpx import AsyncClient
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.api.v1.dhcp import statics
from app.api.v1.ipam import router
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPServerGroup
from app.models.ipam import IPAddress
from app.services.ai.operations import get_operation
from app.services.ai.operations_risky import DeleteSubnetArgs
from app.services.dhcp import pull_leases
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
        self.held_args: tuple[Any, ...] = ()
        self.reached = asyncio.Event()
        self.second_done = asyncio.Event()
        self.parked: bool | None = None

    def hold(self, owner: Any, name: str, *, nth: int = 1) -> None:
        """Wrap ``owner.name``: the ``nth`` call on the first writer's session
        flushes, then waits before the real call."""
        real = getattr(owner, name)
        calls: list[int] = []

        async def _wrapped(*args: Any, **kwargs: Any) -> Any:
            db = next((a for a in (*args, *kwargs.values()) if a is self.first_db), None)
            if db is not None:
                calls.append(1)
                if len(calls) == nth:
                    self.held_args = args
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


class Net:
    """A space, a block that publishes into a zone, and one /24 in it."""

    user_id: uuid.UUID
    space_id: str
    block_id: str
    subnet_id: uuid.UUID
    second: int

    def address(self, host: int, third: int = 1) -> str:
        return f"10.{self.second}.{third}.{host}"


async def make_net(client: AsyncClient, db: AsyncSession, second: int) -> Net:
    h = {"Authorization": f"Bearer {await _superadmin_token(db)}"}
    await db.commit()

    async def post(path: str, body: dict[str, Any]) -> dict[str, Any]:
        r = await client.post(f"/api/v1{path}", headers=h, json=body)
        assert r.status_code == 201, r.text
        return r.json()

    net = Net()
    net.second = second
    tag = uuid.uuid4().hex[:8]
    zone_name = f"z{tag}.example"
    group = (await post("/dns/groups", {"name": tag}))["id"]
    zone = await post(
        f"/dns/groups/{group}/zones",
        {
            "name": zone_name,
            "zone_type": "primary",
            "primary_ns": f"ns1.{zone_name}",
            "admin_email": f"admin.{zone_name}",
        },
    )
    net.space_id = (await post("/ipam/spaces", {"name": tag}))["id"]
    block = await post(
        "/ipam/blocks",
        {
            "space_id": net.space_id,
            "network": f"10.{second}.0.0/16",
            "name": tag,
            "dns_inherit_settings": False,
            "dns_group_ids": [group],
            "dns_zone_id": zone["id"],
        },
    )
    net.block_id = block["id"]
    net.subnet_id = uuid.UUID(await make_subnet(client, h, net, f"10.{second}.1.0/24"))
    net.user_id = (await db.execute(select(User.id).limit(1))).scalar_one()
    await db.commit()
    return net


async def make_subnet(client: AsyncClient, h: dict[str, str], net: Net, cidr: str) -> str:
    r = await client.post(
        "/api/v1/ipam/subnets",
        headers=h,
        json={"space_id": net.space_id, "block_id": net.block_id, "network": cidr, "name": "s"},
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


async def add_address(engine: AsyncEngine, net: Net, host: int, **fields: Any) -> uuid.UUID:
    async with AsyncSession(engine, expire_on_commit=False) as db:
        user = await db.get(User, net.user_id)
        ip = await router.create_address(
            net.subnet_id,
            router.IPAddressCreate(
                address=net.address(host), hostname=fields.pop("hostname", f"h{host}"), **fields
            ),
            user,
            db,
        )
        return ip.id


def delete(address_id: uuid.UUID) -> Any:
    async def _write(db: AsyncSession, user: User) -> Any:
        return await router.delete_address(address_id, user, db, permanent=True)

    return _write


def edit(address_id: uuid.UUID) -> Any:
    async def _write(db: AsyncSession, user: User) -> Any:
        return await router.update_address(
            address_id, router.IPAddressUpdate(description="edited"), user, db
        )

    return _write


async def _left(engine: AsyncEngine, ids: list[uuid.UUID]) -> dict[uuid.UUID, str]:
    async with AsyncSession(engine) as db:
        res = await db.execute(select(IPAddress.id, IPAddress.status).where(IPAddress.id.in_(ids)))
        return dict(res.all())  # type: ignore[arg-type]


@pytest.mark.parametrize("kind", ["bulk", "bulk-orphan", "purge"])
async def test_edit_of_an_address_a_running_delete_takes(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    race: Race,
    kind: str,
) -> None:
    net = await make_net(client, db_session, {"bulk": 91, "bulk-orphan": 92, "purge": 93}[kind])
    ids = [await add_address(engine, net, host) for host in (20, 21)]
    if kind == "purge":
        await db_session.execute(
            update(IPAddress).where(IPAddress.id.in_(ids)).values(status="orphan")
        )
        await db_session.commit()

    async def _delete(db: AsyncSession, user: User) -> Any:
        if kind == "purge":
            return await router.purge_orphans(
                net.subnet_id, router.PurgeOrphansRequest(ip_ids=ids), user, db
            )
        return await router.bulk_delete_addresses(
            router.IPAddressBulkDeleteRequest(ip_ids=ids, permanent=kind == "bulk"), user, db, None
        )

    # Held part of the way through, all three working in sets: a permanent
    # delete and a purge at the mark between the records and the addresses,
    # marking orphans after the address rows are written (#6334).
    if kind == "bulk-orphan":
        race.hold(router, "_audit_and_delete_statics")
    else:
        race.hold(router, "mark_bundles_dirty")

    async def _edit(db: AsyncSession, user: User) -> Any:
        return await edit(ids[1])(db, user)

    deleted, edited = await race.run(net.user_id, _delete, _edit)
    succeeded(deleted)
    if kind == "bulk-orphan":
        succeeded(edited)
        assert set((await _left(engine, ids)).values()) == {"orphan"}
    else:
        assert isinstance(edited, HTTPException) and edited.status_code == 404, repr(edited)
        assert await _left(engine, ids) == {}


async def test_edit_of_an_address_a_single_delete_takes(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    race: Race,
) -> None:
    net = await make_net(client, db_session, 94)
    victim = await add_address(engine, net, 20)
    race.hold(router, "_update_utilization")
    deleted, edited = await race.run(net.user_id, delete(victim), edit(victim))
    succeeded(deleted)
    assert isinstance(edited, HTTPException) and edited.status_code == 404, repr(edited)


async def test_bulk_edit_over_an_address_being_deleted(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    race: Race,
) -> None:
    net = await make_net(client, db_session, 95)
    gone, kept = [await add_address(engine, net, host) for host in (20, 21)]

    async def _bulk_edit(db: AsyncSession, user: User) -> Any:
        return await router.bulk_edit_addresses(
            router.IPAddressBulkEditRequest(
                ip_ids=[gone, kept], changes=router.IPAddressBulkChanges(description="edited")
            ),
            user,
            db,
        )

    race.hold(router, "_update_utilization")
    deleted, edited = await race.run(net.user_id, delete(gone), _bulk_edit)
    succeeded(deleted, edited)
    assert edited.not_found == [gone]
    assert edited.updated_count == 1


async def test_stale_deprecate_beside_an_edit(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    race: Race,
) -> None:
    net = await make_net(client, db_session, 96)
    victim = await add_address(engine, net, 20)
    await db_session.execute(
        update(IPAddress)
        .where(IPAddress.id == victim)
        .values(last_seen_at=datetime.now(UTC) - timedelta(days=400))
    )
    await db_session.commit()

    async def _deprecate(db: AsyncSession, user: User) -> Any:
        return await router.deprecate_stale_ips(
            router.StaleIPDeprecateRequest(ip_ids=[victim]), user, db
        )

    # Held with the edited row written and no audit entry yet.
    race.hold(router, "sync_static_for_ipam_row")
    edited, deprecated = await race.run(net.user_id, edit(victim), _deprecate)
    succeeded(edited, deprecated)
    assert deprecated.deprecated_count == 1


@pytest.mark.parametrize("first", ["edit", "delete"])
async def test_reservation_edit_beside_a_delete_of_its_address(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    race: Race,
    first: str,
) -> None:
    """The edit writes the reservation and then the address row: a delete that
    took the address first deadlocked with it."""
    net = await make_net(client, db_session, 99)
    group = DHCPServerGroup(name=uuid.uuid4().hex[:8])
    db_session.add(group)
    await db_session.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=net.subnet_id, name="s", is_active=True)
    db_session.add(scope)
    await db_session.commit()
    async with AsyncSession(engine, expire_on_commit=False) as db:
        user = await db.get(User, net.user_id)
        static = await statics.create_static(
            scope.id,
            statics.StaticCreate(
                ip_address=net.address(30), mac_address="aa:bb:cc:62:08:30", hostname="res"
            ),
            db,
            user,
        )
    address_id = await db_session.scalar(
        select(IPAddress.id).where(IPAddress.address == net.address(30))
    )
    assert address_id

    async def _rename(db: AsyncSession, user: User) -> Any:
        return await statics.update_static(
            static.id, statics.StaticUpdate(hostname="renamed"), db, user
        )

    if first == "edit":
        race.hold(statics, "upsert_ipam_for_static")
        renamed, deleted = await race.run(net.user_id, _rename, delete(address_id))
        succeeded(renamed, deleted)
    else:
        race.hold(router, "_remove_linked_statics")
        deleted, renamed = await race.run(net.user_id, delete(address_id), _rename)
        succeeded(deleted)
        assert isinstance(renamed, HTTPException) and renamed.status_code == 404, repr(renamed)
    assert await _left(engine, [address_id]) == {}


@pytest.mark.parametrize("kind", ["single", "bulk"])
async def test_edit_of_a_reservation_address_beside_its_delete(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    race: Race,
    kind: str,
) -> None:
    """The IPAM edit writes the address row and then its reservation: a delete,
    which takes the reservation first, deadlocked with it."""
    net = await make_net(client, db_session, {"single": 120, "bulk": 121}[kind])
    group = DHCPServerGroup(name=uuid.uuid4().hex[:8])
    db_session.add(group)
    await db_session.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=net.subnet_id, name="s", is_active=True)
    db_session.add(scope)
    await db_session.commit()
    async with AsyncSession(engine, expire_on_commit=False) as db:
        user = await db.get(User, net.user_id)
        await statics.create_static(
            scope.id,
            statics.StaticCreate(
                ip_address=net.address(30), mac_address="aa:bb:cc:62:08:31", hostname="res"
            ),
            db,
            user,
        )
    address_id = await db_session.scalar(
        select(IPAddress.id).where(IPAddress.address == net.address(30))
    )
    assert address_id

    async def _edit(db: AsyncSession, user: User) -> Any:
        if kind == "single":
            return await edit(address_id)(db, user)
        return await router.bulk_edit_addresses(
            router.IPAddressBulkEditRequest(
                ip_ids=[address_id], changes=router.IPAddressBulkChanges(description="edited")
            ),
            user,
            db,
        )

    # Held with the address row locked and the reservation not yet written.
    race.hold(router, "sync_static_for_ipam_row")
    edited, deleted = await race.run(net.user_id, _edit, delete(address_id))
    succeeded(edited, deleted)
    assert await _left(engine, [address_id]) == {}


async def test_permanent_delete_of_a_subnet_beside_a_delete_of_a_reservation_address(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    race: Race,
) -> None:
    """A delete of the whole subnet takes the address rows and then the
    reservations; an address delete must not take them the other way round."""
    net = await make_net(client, db_session, 133)
    group = DHCPServerGroup(name=uuid.uuid4().hex[:8])
    db_session.add(group)
    await db_session.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=net.subnet_id, name="s", is_active=True)
    db_session.add(scope)
    await db_session.commit()
    async with AsyncSession(engine, expire_on_commit=False) as db:
        user = await db.get(User, net.user_id)
        await statics.create_static(
            scope.id,
            statics.StaticCreate(
                ip_address=net.address(30), mac_address="aa:bb:cc:62:08:32", hostname="res"
            ),
            db,
            user,
        )
    address_id = await db_session.scalar(
        select(IPAddress.id).where(IPAddress.address == net.address(30))
    )
    assert address_id

    async def _delete_subnet(db: AsyncSession, user: User) -> Any:
        op = get_operation("delete_subnet")
        assert op is not None
        args = DeleteSubnetArgs(subnet_id=net.subnet_id, force=True, permanent=True)
        return await op.apply(db, user, args)

    # Held with the address row locked and the reservation not yet removed.
    race.hold(router, "_remove_linked_statics")
    deleted, removed = await race.run(net.user_id, delete(address_id), _delete_subnet)
    succeeded(deleted, removed)


@pytest.mark.parametrize("first", ["edit", "delete"])
async def test_reservation_edit_beside_a_bulk_delete_of_its_address(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    race: Race,
    first: str,
) -> None:
    net = await make_net(client, db_session, {"edit": 140, "delete": 141}[first])
    static_id, address_id = await _reservation(db_session, engine, net)

    async def _rename(db: AsyncSession, user: User) -> Any:
        return await statics.update_static(
            static_id, statics.StaticUpdate(hostname="renamed"), db, user
        )

    async def _delete(db: AsyncSession, user: User) -> Any:
        return await router.bulk_delete_addresses(
            router.IPAddressBulkDeleteRequest(ip_ids=[address_id], permanent=True), user, db, None
        )

    if first == "edit":
        race.hold(statics, "upsert_ipam_for_static")
        renamed, deleted = await race.run(net.user_id, _rename, _delete)
        succeeded(renamed, deleted)
    else:
        race.hold(router, "_purge_withdrawn_aliases")
        deleted, renamed = await race.run(net.user_id, _delete, _rename)
        succeeded(deleted)
        assert isinstance(renamed, HTTPException) and renamed.status_code == 404, repr(renamed)
    assert await _left(engine, [address_id]) == {}


async def test_alias_added_to_an_address_being_deleted(
    client: AsyncClient, db_session: AsyncSession, engine: AsyncEngine, race: Race
) -> None:
    net = await make_net(client, db_session, 142)
    victim = await add_address(engine, net, 20)
    race.hold(router, "_update_utilization")

    async def _alias(db: AsyncSession, user: User) -> Any:
        return await router.add_alias(
            victim, router.AliasInput(name="www", record_type="CNAME"), user, db, Response()
        )

    deleted, added = await race.run(net.user_id, delete(victim), _alias)
    succeeded(deleted)
    assert isinstance(added, HTTPException) and added.status_code == 404, repr(added)


async def test_bulk_delete_reports_an_address_already_gone(
    client: AsyncClient, db_session: AsyncSession, engine: AsyncEngine, race: Race
) -> None:
    net = await make_net(client, db_session, 143)
    gone, other = [await add_address(engine, net, host) for host in (20, 21)]
    race.hold(router, "_update_utilization")

    async def _delete(db: AsyncSession, user: User) -> Any:
        return await router.bulk_delete_addresses(
            router.IPAddressBulkDeleteRequest(ip_ids=[gone, other], permanent=True), user, db, None
        )

    single, bulk = await race.run(net.user_id, delete(gone), _delete)
    succeeded(single, bulk)
    assert bulk.not_found == [gone]
    assert bulk.deleted_count == 1
    assert await _left(engine, [gone, other]) == {}


async def _reservation(
    db_session: AsyncSession, engine: AsyncEngine, net: Net
) -> tuple[uuid.UUID, uuid.UUID]:
    """A reservation in ``net``'s subnet, and the address row mirroring it."""
    group = DHCPServerGroup(name=uuid.uuid4().hex[:8])
    db_session.add(group)
    await db_session.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=net.subnet_id, name="s", is_active=True)
    db_session.add(scope)
    await db_session.commit()
    async with AsyncSession(engine, expire_on_commit=False) as db:
        user = await db.get(User, net.user_id)
        static = await statics.create_static(
            scope.id,
            statics.StaticCreate(
                ip_address=net.address(30), mac_address="aa:bb:cc:62:08:40", hostname="res"
            ),
            db,
            user,
        )
    address_id = await db_session.scalar(
        select(IPAddress.id).where(IPAddress.address == net.address(30))
    )
    assert address_id
    return static.id, address_id


async def test_reservation_created_on_an_address_being_deleted(
    client: AsyncClient, db_session: AsyncSession, engine: AsyncEngine, race: Race
) -> None:
    """The create read the row unlocked and then wrote a row that was gone: a
    500. It waits for the delete and makes a new one."""
    net = await make_net(client, db_session, 144)
    group = DHCPServerGroup(name=uuid.uuid4().hex[:8])
    db_session.add(group)
    await db_session.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=net.subnet_id, name="s", is_active=True)
    db_session.add(scope)
    await db_session.commit()
    victim = await add_address(engine, net, 30)
    race.hold(router, "_update_utilization")

    async def _reserve(db: AsyncSession, user: User) -> Any:
        return await statics.create_static(
            scope.id,
            statics.StaticCreate(
                ip_address=net.address(30),
                mac_address="aa:bb:cc:62:08:44",
                hostname="res",
                force=True,
            ),
            db,
            user,
        )

    deleted, reserved = await race.run(net.user_id, delete(victim), _reserve)
    succeeded(deleted, reserved)
    rows = (
        await db_session.execute(
            select(IPAddress.id, IPAddress.status).where(IPAddress.address == net.address(30))
        )
    ).all()
    assert len(rows) == 1 and rows[0][0] != victim and rows[0][1] == "static_dhcp", rows


@pytest.mark.parametrize("change", ["rename", "move"])
async def test_windows_pull_of_a_reservation_beside_a_delete_of_its_address(
    client: AsyncClient,
    db_session: AsyncSession,
    engine: AsyncEngine,
    race: Race,
    change: str,
) -> None:
    """The pull wrote the reservation and then the address row: a delete that
    held the address deadlocked with it."""
    net = await make_net(client, db_session, {"rename": 145, "move": 146}[change])
    _static_id, address_id = await _reservation(db_session, engine, net)
    wire = {
        "ip_address": net.address(30 if change == "rename" else 31),
        "mac_address": "aa:bb:cc:62:08:40",
        "hostname": "renamed",
    }

    async def _pull(db: AsyncSession, user: User) -> Any:
        scope = (
            await db.execute(select(DHCPScope).where(DHCPScope.subnet_id == net.subnet_id))
        ).scalar_one()
        await pull_leases._merge_statics(
            db,
            scope,
            {"subnet_cidr": net.address(0) + "/24", "statics": [wire]},
            pull_leases.PullLeasesResult(),
            snapshot_at=datetime.now(UTC) + timedelta(minutes=1),
        )
        await db.commit()

    race.hold(router, "_remove_linked_statics")
    deleted, pulled = await race.run(net.user_id, delete(address_id), _pull)
    succeeded(deleted)
    # The reservation went with its address; the pull writes nothing to it, and
    # the next pass reads the server again.
    if isinstance(pulled, BaseException):
        assert "StaleDataError" in type(pulled).__name__, repr(pulled)
    assert await _left(engine, [address_id]) == {}
