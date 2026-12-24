"""#6123: the ping sweep must not overflow the node's neighbour table.

``_Table`` behaves as the node's table was measured to (Linux 6.12): the entry
of a silent address cannot be reclaimed for 3 s, one that answered is held for
up to 45 s, and a ping to a new address with the table full is dropped with no
error to the sender. Times are scaled down ten times.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket as real_socket
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.ipam import Subnet
from app.services.ipam import discovery, sweep_budget
from tests.test_ipam_discovery import _make_subnet

LIMIT = 1024
SCALE = 10


class _Table:
    def __init__(self, up: set[str]) -> None:
        self.up = up
        self.held: dict[str, float] = {}  # address -> when it can be reclaimed
        self.peak = 0
        self.asked: list[str] = []

    def ping(self, host: str) -> bool:
        """True when an echo reply will come back."""
        now = asyncio.get_running_loop().time()
        self.held = {a: t for a, t in self.held.items() if t > now}
        if host not in self.held and len(self.held) >= LIMIT:
            return False
        self.asked.append(host)
        self.held[host] = now + (45.0 if host in self.up else 3.0) / SCALE
        self.peak = max(self.peak, len(self.held))
        return host in self.up


class _Socket:
    def __init__(self, table: _Table) -> None:
        self._table = table
        self._read, self._write = real_socket.socketpair()
        self._read.setblocking(False)
        self._replies: list[str] = []

    def sendto(self, _packet: bytes, address: tuple[str, int]) -> None:
        if self._table.ping(address[0]):
            self._replies.append(address[0])
            self._write.send(b"x")

    def recvfrom(self, _size: int) -> tuple[bytes, tuple[str, int]]:
        self._read.recv(1)
        return b"", (self._replies.pop(0), 0)

    def fileno(self) -> int:
        return self._read.fileno()

    def setblocking(self, _flag: bool) -> None:
        pass

    def setsockopt(self, *_args: object) -> None:
        pass

    def close(self) -> None:
        self._read.close()
        self._write.close()


def _wire(monkeypatch: pytest.MonkeyPatch, up: set[str]) -> _Table:
    table = _Table(up)

    class _Module:
        def __getattr__(self, name: str) -> object:
            return getattr(real_socket, name)

        def socket(self, *_args: object) -> _Socket:
            return _Socket(table)

    monkeypatch.setattr(discovery, "socket", _Module())
    monkeypatch.setattr(discovery, "read_arp_table", dict)
    monkeypatch.setattr(discovery, "_ICMP_TIMEOUT_S", 2.0 / SCALE)
    monkeypatch.setattr(discovery, "_STEP_REPLY_S", 1.0 / SCALE, raising=False)
    # Charged longer than the table holds an entry (3 s): the budget counts from
    # the booking and the table from the send, and on a loaded runner the two
    # drift apart by more than the real half second scaled down.
    monkeypatch.setattr(sweep_budget, "SILENT_HOLD_S", 6.0 / SCALE)
    monkeypatch.setattr(sweep_budget, "ANSWERED_HOLD_S", 50.0 / SCALE)
    return table


def _hosts(cidr: str) -> set[str]:
    return {str(h) for h in ipaddress.ip_network(cidr).hosts()}


@pytest.mark.asyncio
async def test_devices_at_the_end_of_an_empty_20_are_found(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    up = {"10.66.16.10", "10.66.24.10", "10.66.31.250"}
    table = _wire(monkeypatch, up)

    result = await discovery.sweep_subnet("10.66.16.0/20")

    assert result is not None
    assert result.ping_alive == up
    assert result.not_probed == set()
    assert set(table.asked) == _hosts("10.66.16.0/20")
    assert table.peak <= sweep_budget.TABLE_SHARE + 100


@pytest.mark.asyncio
async def test_a_22_where_every_address_answers_is_found_whole(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    up = _hosts("10.66.8.0/22")
    table = _wire(monkeypatch, up)

    result = await discovery.sweep_subnet("10.66.8.0/22")

    assert result is not None
    assert result.ping_alive == up
    assert table.peak <= sweep_budget.TABLE_SHARE


@pytest.mark.asyncio
async def test_sweeps_running_at_once_share_one_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    up = {"10.66.11.250", "10.66.31.250"}
    table = _wire(monkeypatch, up)

    first, second = await asyncio.gather(
        discovery.sweep_subnet("10.66.8.0/22"), discovery.sweep_subnet("10.66.16.0/20")
    )

    assert first is not None and second is not None
    assert first.ping_alive | second.ping_alive == up
    assert table.peak <= sweep_budget.TABLE_SHARE + 100


@pytest.mark.asyncio
async def test_a_24_goes_out_in_one_step(monkeypatch: pytest.MonkeyPatch) -> None:
    table = _wire(monkeypatch, set())
    loop = asyncio.get_running_loop()
    started = loop.time()

    await discovery.sweep_subnet("192.0.2.0/24")

    assert len(table.asked) == 254
    # One reply wait, as before: no time spent on the budget.
    assert loop.time() - started < 2.0 / SCALE + 0.2


@pytest.mark.asyncio
async def test_a_sweep_that_would_wait_long_sends_nothing_and_is_queued_again(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.tasks import ipam_discovery as task

    table = _wire(monkeypatch, set())
    budget = sweep_budget.get_budget()
    budget.take(sweep_budget.TABLE_SHARE, 600.0)  # other sweeps hold it all
    subnet = await _make_subnet(db_session)
    await db_session.commit()

    outcome = await task._run_subnet_discovery_async(str(subnet.id))

    assert outcome["status"] == "deferred"
    assert 500 < outcome["wait"] <= 600
    assert table.asked == []
    await db_session.refresh(subnet)
    assert subnet.last_discovery_at is None
    audit = await db_session.scalars(select(AuditLog).where(AuditLog.action == "discover"))
    assert audit.all() == []


def test_the_task_queues_a_deferred_sweep_again(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.tasks import ipam_discovery as task

    async def deferred(*_args: object) -> dict[str, object]:
        return {"status": "deferred", "wait": 41.2}

    class _Again(Exception):
        pass

    asked: list[dict[str, object]] = []

    def retry(**kwargs: object) -> _Again:
        asked.append(kwargs)
        return _Again()

    monkeypatch.setattr(task, "_run_subnet_discovery_async", deferred)
    monkeypatch.setattr(task.run_subnet_discovery, "retry", retry)

    with pytest.raises(_Again):
        task.run_subnet_discovery.run(str(uuid.uuid4()))
    assert asked[0]["countdown"] == 42


@pytest.mark.parametrize("shared", [True, False])
def test_the_budget_charges_answers_longer_than_silence(
    monkeypatch: pytest.MonkeyPatch, shared: bool
) -> None:
    """The same arithmetic in Redis and in the in-process fallback."""
    budget: sweep_budget.LocalBudget | sweep_budget.RedisBudget
    if shared:
        key = f"test:ipam-sweep:{uuid.uuid4().hex}"
        budget = sweep_budget.RedisBudget(key)
    else:
        budget = sweep_budget.LocalBudget()

    first, _ = budget.take(256, 3.5)
    second, _ = budget.take(512, 3.5)
    assert first is not None and first.count == 256
    assert second is not None and second.count == 256  # what was left

    refused, wait = budget.take(256, 3.5)
    assert refused is None and 3.0 < wait <= 3.5

    budget.settle(first, 200)
    budget.settle(second, 0)
    # 56 silent + 256 silent go in 3.5 s; the 200 that answered stay.
    refused, wait = budget.take(456, 3.5)
    assert refused is None
    refused, wait = budget.take(64, 3.5)
    assert refused is None and wait <= 3.5
    if shared:
        assert isinstance(budget, sweep_budget.RedisBudget)
        assert budget._broken is False  # it really was Redis
        budget._client.delete(key)


def test_without_redis_the_budget_is_still_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sweep_budget.settings, "redis_url", "redis://127.0.0.1:1/0")
    budget = sweep_budget.RedisBudget()

    booking, _ = budget.take(sweep_budget.TABLE_SHARE, 60.0)
    refused, wait = budget.take(64, 60.0)

    assert booking is not None
    assert refused is None and wait > 50


# ── Many subnets: the queue, not the slots, holds the backlog ───────


async def _enabled_subnets(db: AsyncSession, count: int) -> list[uuid.UUID]:
    ids = []
    for _ in range(count):
        subnet = await _make_subnet(db)
        subnet.discovery_enabled = True
        ids.append(subnet.id)
    await db.commit()
    return ids


def _record_queued(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    from app.tasks import ipam_discovery as task

    queued: list[str] = []
    monkeypatch.setattr(
        task.run_subnet_discovery, "delay", lambda subnet_id, _at: queued.append(subnet_id)
    )
    return queued


@pytest.mark.asyncio
async def test_the_dispatcher_keeps_only_a_few_sweeps_on_the_queue(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One message per due subnet per minute buried the queue once a sweep
    could take minutes."""
    from app.services.ipam.sweep_queue import SweepQueue
    from app.tasks import ipam_discovery as task

    ids = await _enabled_subnets(db_session, 5)
    oldest = await db_session.get(Subnet, ids[3])
    assert oldest is not None
    for i, subnet_id in enumerate(ids):
        row = await db_session.get(Subnet, subnet_id)
        assert row is not None
        row.last_discovery_at = datetime.now(UTC) - timedelta(days=10 if i == 3 else 1)
    await db_session.commit()
    queued = _record_queued(monkeypatch)

    assert await task._dispatch_due_async() == 2
    assert queued[0] == str(ids[3])  # oldest first
    # The next ticks add nothing while those two are out.
    assert await task._dispatch_due_async() == 0
    assert await task._dispatch_due_async() == 0
    assert len(queued) == 2

    SweepQueue().release(queued[0])
    assert await task._dispatch_due_async() == 1
    assert queued[2] == queued[0]  # still due and oldest: nothing stamped it


@pytest.mark.asyncio
async def test_a_failing_sweep_does_not_keep_its_place(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services.ipam.sweep_queue import SweepQueue
    from app.tasks import ipam_discovery as task

    ids = await _enabled_subnets(db_session, 3)
    queued = _record_queued(monkeypatch)
    await task._dispatch_due_async()
    first_two = list(queued)
    for subnet_id in first_two:
        SweepQueue().release(subnet_id, failed=True)

    await task._dispatch_due_async()

    assert set(queued[2:]) == {str(i) for i in ids} - set(first_two)


def test_a_finished_scheduled_sweep_asks_for_the_next(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.services.ipam.sweep_queue import SweepQueue
    from app.tasks import ipam_discovery as task

    async def done(*_args: object) -> dict[str, object]:
        return {"status": "ok"}

    kicked: list[bool] = []
    monkeypatch.setattr(task, "_run_subnet_discovery_async", done)
    monkeypatch.setattr(task.dispatch_due_subnets, "delay", lambda: kicked.append(True))
    subnet_id = str(uuid.uuid4())
    SweepQueue().claim(subnet_id)

    task.run_subnet_discovery.run(subnet_id, datetime.now(UTC).isoformat())
    assert kicked == [True]
    assert SweepQueue().waiting(subnet_id) is False
    task.run_subnet_discovery.run(subnet_id)  # asked by hand: no part of this
    assert kicked == [True]


@pytest.mark.parametrize("shared", [True, False])
def test_a_sweep_asked_for_by_hand_gets_the_next_room(shared: bool) -> None:
    budget: sweep_budget.LocalBudget | sweep_budget.RedisBudget
    budget = (
        sweep_budget.RedisBudget(f"test:ipam-sweep:{uuid.uuid4().hex}")
        if shared
        else sweep_budget.LocalBudget()
    )
    held, _ = budget.take(sweep_budget.TABLE_SHARE, 0.3)
    assert held is not None

    mine, wait = budget.take(64, 3.5, True)
    assert mine is None and 0 < wait <= 0.3
    time.sleep(0.4)  # room again
    other, _ = budget.take(64, 3.5)
    assert other is None  # the scheduled sweep stands back
    mine, _ = budget.take(64, 3.5, True)
    assert mine is not None
    other, _ = budget.take(64, 3.5)
    assert other is not None  # nobody waiting any more
    if shared:
        assert isinstance(budget, sweep_budget.RedisBudget)
        assert budget._broken is False


def test_the_budget_follows_what_the_node_holds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sweep_budget.settings, "appliance_mode", False)
    monkeypatch.setattr(sweep_budget.settings, "ipam_sweep_neighbour_budget", 0)
    assert sweep_budget.table_share() == 512
    monkeypatch.setattr(sweep_budget.settings, "appliance_mode", True)
    assert sweep_budget.table_share() == 4096
    monkeypatch.setattr(sweep_budget.settings, "ipam_sweep_neighbour_budget", 1500)
    assert sweep_budget.table_share() == 1500


def test_without_redis_each_process_takes_only_a_part(monkeypatch: pytest.MonkeyPatch) -> None:
    """Four worker processes each booking the whole budget would fill the table."""
    monkeypatch.setattr(sweep_budget.settings, "redis_url", "redis://127.0.0.1:1/0")

    booking, _ = sweep_budget.RedisBudget().take(sweep_budget.TABLE_SHARE, 60.0)

    assert booking is not None and booking.count == sweep_budget.TABLE_SHARE // 4


# ── While a sweep runs ──────────────────────────────────────────────


@pytest.mark.parametrize("change", ["do_not_probe", "deleted"])
@pytest.mark.asyncio
async def test_a_sweep_stops_when_the_subnet_is_flagged_or_deleted(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    from app.tasks import ipam_discovery as task

    table = _wire(monkeypatch, set())
    subnet = await _make_subnet(db_session, "10.66.16.0/20")
    subnet_id = subnet.id
    await db_session.commit()
    sweep = asyncio.create_task(task._run_subnet_discovery_async(str(subnet_id)))
    while not table.asked:
        await asyncio.sleep(0.01)

    # A sweep of minutes must not sit in an open transaction.
    held = await db_session.scalar(
        text(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
            "AND pid <> pg_backend_pid() AND state = 'idle in transaction'"
        )
    )
    assert held == 0
    if change == "do_not_probe":
        subnet.do_not_probe = True
    else:
        subnet.deleted_at = datetime.now(UTC)
    await db_session.commit()
    outcome = await asyncio.wait_for(sweep, 10)

    assert outcome["status"] == "skipped"
    assert outcome["reason"] == ("do_not_probe" if change == "do_not_probe" else "subnet_missing")
    assert len(table.asked) < 4094


def test_a_dead_workers_place_is_free_again_soon(monkeypatch: pytest.MonkeyPatch) -> None:
    """A running sweep renews a short lease; nothing renews a dead one's."""
    from app.services.ipam import sweep_queue

    monkeypatch.setattr(sweep_queue, "RUNNING_TTL_S", 0.4)
    monkeypatch.setattr(sweep_queue, "HEARTBEAT_S", 0.1)
    queue = sweep_queue.SweepQueue()
    alive, dead = str(uuid.uuid4()), str(uuid.uuid4())
    assert queue.start(alive) and queue.start(dead)
    assert queue.room() == 0

    with queue.renewing(alive):
        time.sleep(0.8)
        assert queue.room() == 1
        assert queue.waiting(alive) and not queue.waiting(dead)


def test_an_old_backlog_does_not_fill_the_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    """Messages queued by a release that kept no places (one per subnet per
    minute) must not all start."""
    from app.services.ipam.sweep_queue import SweepQueue
    from app.tasks import ipam_discovery as task

    async def never(*_args: object) -> dict[str, object]:
        raise AssertionError("swept without a place")

    monkeypatch.setattr(task, "_run_subnet_discovery_async", never)
    SweepQueue().claim(str(uuid.uuid4()))
    SweepQueue().claim(str(uuid.uuid4()))

    outcome = task.run_subnet_discovery.run(str(uuid.uuid4()), datetime.now(UTC).isoformat())

    assert outcome == {"status": "skipped", "reason": "no_place"}


@pytest.mark.asyncio
async def test_two_dispatchers_at_once_keep_to_the_places(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other dispatcher took the places after this one counted them."""
    from app.services.ipam import sweep_queue
    from app.tasks import ipam_discovery as task

    await _enabled_subnets(db_session, 1)
    queued = _record_queued(monkeypatch)
    queue = sweep_queue.SweepQueue()
    assert queue.take(str(uuid.uuid4())) and queue.take(str(uuid.uuid4()))
    monkeypatch.setattr(sweep_queue.SweepQueue, "room", lambda _self: 2)

    assert await task._dispatch_due_async() == 0
    assert not queued
