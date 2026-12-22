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
import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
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
    monkeypatch.setattr(sweep_budget, "SILENT_HOLD_S", 3.5 / SCALE)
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
