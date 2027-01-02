"""A lease pull never merges what it read while SpatiumDDI was writing (#7443).

The writer and the pull each have a database session of their own, as two API
pods (or a pod and the worker) do, and the fake server is stopped half way
through a write or a read to make them overlap.
"""

from __future__ import annotations

import asyncio
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.drivers.dhcp.base import ReservationResult
from app.models.dhcp import DHCPPool, DHCPScope, DHCPServer, DHCPStaticAssignment
from app.services.dhcp import pull_leases as pl
from app.services.dhcp import windows_writethrough as wt
from app.services.dhcp.static_ipam import upsert_ipam_for_static
from app.services.dhcp.windows_write_mark import note_writing, read_write_mark, written_since
from tests.test_dhcp_windows_failover_writethrough import _group
from tests.test_dhcp_windows_poolless_7385 import SID, FakeWindows

CIDR = "10.30.0.0/24"


class Server(FakeWindows):
    """A server that can also be read, and stopped half way through either."""

    def __init__(self) -> None:
        super().__init__()
        self.stop_write: asyncio.Event | None = None
        self.stop_read: asyncio.Event | None = None
        self.writing = asyncio.Event()
        self.reading = asyncio.Event()

    async def apply_reservations(self, server: Any, *, items: Any) -> list[ReservationResult]:
        first = await super().apply_reservations(server, items=items[:1])
        if self.stop_write is not None:
            self.writing.set()
            await self.stop_write.wait()
        return first + await super().apply_reservations(server, items=items[1:])

    async def remove_reservation(self, server: Any, *, scope_id: str, mac_address: str) -> None:
        self.scopes[scope_id]["reservations"].pop(mac_address, None)
        if self.stop_write is not None:
            self.writing.set()
            await self.stop_write.wait()

    async def remove_reservations(self, server: Any, *, items: Any) -> list[ReservationResult]:
        return [ReservationResult(ok=True, item=it) for it in items]

    async def probe_scopes(self, server: Any, scope_ids: Any) -> dict[str, Any]:
        absent = {
            "present": False,
            "is_active": None,
            "start_ip": None,
            "end_ip": None,
            "exclusions": [],
        }
        return {
            "scopes": {sid: absent for sid in scope_ids},
            "failover": {"ok": True, "relationships": []},
        }

    async def get_scopes(self, server: Any) -> list[dict[str, Any]]:
        sc = self.scopes.get(SID)
        found = []
        if sc is not None:
            pools = [{"start_ip": sc["start"], "end_ip": sc["end"], "pool_type": "dynamic"}]
            pools += [
                {"start_ip": a, "end_ip": b, "pool_type": "excluded"} for a, b in sc["exclusions"]
            ]
            found = [
                {
                    "scope_id": SID,
                    "subnet_cidr": CIDR,
                    "name": "office",
                    "description": "",
                    "lease_time": 86400,
                    "is_active": sc["active"],
                    "options": {},
                    "pools": pools,
                    "statics": [
                        {"ip_address": ip, "mac_address": mac, "hostname": "", "description": ""}
                        for mac, ip in sc["reservations"].items()
                    ],
                    "pools_ok": True,
                    "statics_ok": True,
                }
            ]
        # What was read is already in hand; the answer is what is slow.
        if self.stop_read is not None:
            self.reading.set()
            await self.stop_read.wait()
        return found

    async def get_leases(self, server: Any) -> list[dict[str, Any]]:
        return []


@pytest.fixture
def win(monkeypatch: pytest.MonkeyPatch) -> Server:
    drv = Server()
    monkeypatch.setattr(wt, "get_driver", lambda _name: drv)
    monkeypatch.setattr(pl, "get_driver", lambda _name: drv)
    return drv


class Rig:
    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.new = async_sessionmaker(db.bind, class_=AsyncSession, expire_on_commit=False)

    async def build(self, win: Server) -> None:
        """A scope with a pool and three reservations, here and on the server."""
        group, _subnet, scope = await _group(self.db, ("dhcp1",))
        self.scope_id = scope.id
        self.db.add(
            DHCPPool(
                scope_id=scope.id,
                start_ip="10.30.0.100",
                end_ip="10.30.0.150",
                pool_type="dynamic",
            )
        )
        for n in (40, 41, 42):
            st = DHCPStaticAssignment(
                scope_id=scope.id, ip_address=f"10.30.0.{n}", mac_address=f"02:00:00:00:00:{n}"
            )
            self.db.add(st)
            await self.db.flush()
            await upsert_ipam_for_static(self.db, scope, st, action="create")
        self.server_id = await self.db.scalar(
            select(DHCPServer.id).where(DHCPServer.server_group_id == group.id)
        )
        await self.db.commit()
        await self.save()

    async def save(self) -> None:
        async with self.new() as db:
            await wt.push_scope_upsert(db, await db.get(DHCPScope, self.scope_id))
            await db.commit()

    async def delete(self, n: int) -> None:
        """Delete one reservation, as the API does it."""
        async with self.new() as db:
            st = await db.scalar(
                select(DHCPStaticAssignment).where(
                    DHCPStaticAssignment.ip_address == f"10.30.0.{n}"
                )
            )
            await wt.push_static_change(db, st, action="delete")
            await db.delete(st)
            await db.commit()

    async def pull(self) -> pl.PullLeasesResult:
        async with self.new() as db:
            result = await pl.pull_leases_from_server(db, await db.get(DHCPServer, self.server_id))
            await db.commit()
            return result

    async def reserved(self) -> dict[str, uuid.UUID]:
        async with self.new() as db:
            rows = await db.scalars(select(DHCPStaticAssignment))
            return {str(st.ip_address): st.id for st in rows}


async def _done(task: asyncio.Task) -> Any:
    return await asyncio.wait_for(task, 30)


ALL = {"10.30.0.40", "10.30.0.41", "10.30.0.42"}


@pytest.mark.asyncio
async def test_a_pull_during_a_save_changes_nothing(db_session, win) -> None:
    """The issue: a Save puts back a scope the server lost, and a sync runs."""
    rig = Rig(db_session)
    await rig.build(win)
    before = await rig.reserved()
    win.scopes.clear()
    win.stop_write = asyncio.Event()

    save = asyncio.create_task(rig.save())
    await asyncio.wait_for(win.writing.wait(), 30)
    result = await asyncio.wait_for(rig.pull(), 30)

    assert result.busy and result.server_written
    assert await rig.reserved() == before, "the same rows, not new ones"
    win.stop_write.set()
    await _done(save)
    result = await rig.pull()
    assert not result.busy and result.statics_removed == 0
    assert await rig.reserved() == before


@pytest.mark.asyncio
async def test_a_write_that_began_and_ended_within_the_read(db_session, win) -> None:
    """#6657: the reservation deleted meanwhile does not come back."""
    rig = Rig(db_session)
    await rig.build(win)
    win.stop_read = asyncio.Event()

    pull = asyncio.create_task(rig.pull())
    await asyncio.wait_for(win.reading.wait(), 30)
    await asyncio.wait_for(rig.delete(41), 30)  # the pull does not hold it up
    win.stop_read.set()
    result = await _done(pull)

    assert result.server_written
    assert set(await rig.reserved()) == ALL - {"10.30.0.41"}
    win.stop_read = None
    result = await rig.pull()
    assert not result.busy and set(await rig.reserved()) == ALL - {"10.30.0.41"}


@pytest.mark.asyncio
async def test_a_write_that_began_before_the_read_and_ended_during_it(db_session, win) -> None:
    rig = Rig(db_session)
    await rig.build(win)
    win.stop_write = asyncio.Event()
    delete = asyncio.create_task(rig.delete(41))
    await asyncio.wait_for(win.writing.wait(), 30)

    win.stop_read = asyncio.Event()
    pull = asyncio.create_task(rig.pull())
    await asyncio.wait_for(win.reading.wait(), 30)
    win.stop_write.set()
    await _done(delete)
    win.stop_read.set()

    assert (await _done(pull)).server_written
    assert set(await rig.reserved()) == ALL - {"10.30.0.41"}


@pytest.mark.asyncio
async def test_a_write_while_the_read_is_merged_takes_the_merge_back(
    db_session, win, monkeypatch
) -> None:
    rig = Rig(db_session)
    await rig.build(win)
    original = pl._upsert_scope

    async def _delete_first(*args: Any, **kwargs: Any) -> None:
        await asyncio.wait_for(rig.delete(41), 30)
        await original(*args, **kwargs)

    monkeypatch.setattr(pl, "_upsert_scope", _delete_first)
    result = await rig.pull()

    assert result.server_written
    assert set(await rig.reserved()) == ALL - {"10.30.0.41"}


@pytest.mark.asyncio
async def test_the_scheduled_pulls_read_is_checked_too(db_session, win) -> None:
    """The task reads every server first and writes afterwards (#5008)."""
    rig = Rig(db_session)
    await rig.build(win)
    tokens: dict[Any, str | None] = {}
    async with rig.new() as db:
        server = await db.get(DHCPServer, rig.server_id)
        mark = await read_write_mark(db, server.id)
        snapshot = await db.scalar(text("SELECT clock_timestamp()"))
        await db.commit()
        wire = await pl.read_wire_bounded(server, snapshot, asyncio.Semaphore(1), tokens, 30, mark)
        await rig.delete(41)
        result = await pl.pull_leases_from_server(
            db,
            server,
            release_txn_for_wire=True,
            prefetched=wire,
            claim_token=tokens.get(server.id),
        )
        await db.commit()
    assert result.server_written
    assert set(await rig.reserved()) == ALL - {"10.30.0.41"}


@pytest.mark.asyncio
async def test_a_writer_that_dies_leaves_nothing_locked(db_session, win) -> None:
    rig = Rig(db_session)
    await rig.build(win)
    writer = rig.new()
    server = await writer.get(DHCPServer, rig.server_id)
    await note_writing(writer, [server])
    pid = await writer.scalar(text("SELECT pg_backend_pid()"))
    assert (await rig.pull()).server_written

    async with rig.new() as db:
        await db.execute(text("SELECT pg_terminate_backend(:pid, 5000)"), {"pid": pid})
        await db.commit()

    assert not (await rig.pull()).busy
    try:
        await writer.close()
    except Exception:  # noqa: BLE001 — its connection is gone
        pass


@pytest.mark.asyncio
async def test_writers_never_wait_for_each_other(db_session) -> None:
    """Shared locks, so any order over two servers is free of deadlocks.
    Several ids, as ``hashtext`` is negative for half of them."""
    new = async_sessionmaker(db_session.bind, class_=AsyncSession, expire_on_commit=False)
    servers = [SimpleNamespace(id=uuid.uuid4()) for _ in range(12)]
    async with new() as one, new() as two, new() as pull:
        await asyncio.wait_for(note_writing(one, servers), 30)
        await asyncio.wait_for(note_writing(two, list(reversed(servers))), 30)
        for server in servers:
            assert (await read_write_mark(pull, server.id)).writing
        await one.commit()
        assert (await read_write_mark(pull, servers[0].id)).writing, "the other one still"
        await two.rollback()
        for server in servers:
            mark = await read_write_mark(pull, server.id)
            assert not mark.writing and not await written_since(pull, mark)


@pytest.mark.parametrize("path", ["scope", "delete_scope", "pool", "reservation", "bulk"])
@pytest.mark.asyncio
async def test_every_write_through_says_so(db_session, win, path: str) -> None:
    rig = Rig(db_session)
    await rig.build(win)
    async with rig.new() as db, rig.new() as pull:
        scope = await db.get(DHCPScope, rig.scope_id)
        statics = list(await db.scalars(select(DHCPStaticAssignment)))
        mark = await read_write_mark(pull, rig.server_id)
        assert not mark.writing
        if path == "scope":
            await wt.push_scope_upsert(db, scope)
        elif path == "delete_scope":
            await wt.push_scope_delete(db, scope)
        elif path == "pool":
            pool = DHCPPool(
                scope_id=scope.id,
                start_ip="10.30.0.110",
                end_ip="10.30.0.119",
                pool_type="excluded",
            )
            await wt.push_pool_change(db, pool, action="create")
        elif path == "reservation":
            await wt.push_static_change(db, statics[0], action="delete")
        else:
            await wt.push_statics_bulk_delete(db, statics)
        assert await written_since(pull, mark)
        assert (await read_write_mark(pull, rig.server_id)).writing, "until the commit"
        await db.rollback()
        assert not (await read_write_mark(pull, rig.server_id)).writing


@pytest.mark.asyncio
async def test_a_half_made_scope_is_not_sent_to_sync(db_session, win, monkeypatch) -> None:
    """The way out that kept everything: delete it on Windows, then Save."""
    rig = Rig(db_session)
    await rig.build(win)
    win.scopes.clear()
    win.refuse_reservations = {"10.30.0.41"}

    async def _no_undo(*_a: Any, **_k: Any) -> None:
        raise RuntimeError("gone")

    monkeypatch.setattr(win, "restore_scope_state", _no_undo)
    with pytest.raises(wt.WindowsPushError) as err:
        await rig.save()
    assert "Delete the scope there on Windows, then click Save" in err.value.detail
    assert "Do not run Sync first" in err.value.detail
    assert "then run Sync" not in err.value.detail


@pytest.mark.asyncio
async def test_a_stuck_change_to_a_scope_it_had(db_session, win, monkeypatch) -> None:
    rig = Rig(db_session)
    await rig.build(win)

    async def _fail(*_a: Any, **_k: Any) -> None:
        raise RuntimeError("gone")

    monkeypatch.setattr(win, "apply_scope", _fail)
    reads = iter([{"present": True, "lease": 1}, {"present": True, "lease": 2}])

    async def _read(*_a: Any, **_k: Any) -> dict[str, Any]:
        return next(reads)

    monkeypatch.setattr(win, "read_scope_state", _read)
    monkeypatch.setattr(win, "restore_scope_state", _fail)
    with pytest.raises(wt.WindowsPushError) as err:
        await rig.save()
    assert "put it right before the next Sync" in err.value.detail
    assert "Delete the scope there" not in err.value.detail
