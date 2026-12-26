"""A small worker keeps a process free, and a stopped sweep shows (#6268)."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from celery.signals import celeryd_after_setup
from httpx import AsyncClient
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.celery_app import celery_app
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.ipam import discovery, sweep_queue
from app.services.ipam.discovery import SweepResult, build_reconciliation_report
from app.services.ipam.sweep_queue import SweepQueue
from app.tasks import ipam_discovery as task
from tests.test_probe_policy import _auth, _make_superadmin

SCANS = "nmap-subnet-scan"


@pytest.fixture(autouse=True)
def _pool(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sweep_queue, "_pool_size", None, raising=False)


class _Worker:
    def __init__(self, concurrency: int) -> None:
        self.concurrency = concurrency
        self.max_concurrency = None


def _worker(concurrency: int) -> None:
    celeryd_after_setup.send(
        sender="celery@test", instance=_Worker(concurrency), conf=celery_app.conf
    )


def _scan_queue() -> SweepQueue:
    return SweepQueue(SCANS, places=1)


def _sweeps_taken() -> int:
    queue = SweepQueue()
    return sum(queue.take(str(uuid.uuid4())) for _ in range(5))


@pytest.mark.parametrize("size,places", [(1, 1), (2, 1), (3, 2), (4, 2), (16, 2)])
def test_a_worker_leaves_one_process_free(size: int, places: int) -> None:
    _worker(size)

    assert SweepQueue().room() == places
    assert _sweeps_taken() == places


@pytest.mark.parametrize("size,scan_runs", [(2, False), (3, False), (4, True)])
def test_a_subnet_scan_counts_against_the_same_processes(size: int, scan_runs: bool) -> None:
    _worker(size)
    assert _sweeps_taken() >= 1

    assert _scan_queue().take("scan") is scan_runs


def test_a_waiting_scan_gets_the_place_the_sweep_leaves() -> None:
    _worker(2)
    sweeps = SweepQueue()
    assert sweeps.take("a")
    assert not _scan_queue().take("scan")

    sweeps.release("a")

    # The dispatcher must not refill the place while the scan asks again.
    assert sweeps.room() == 0
    assert not sweeps.take("b")
    assert _scan_queue().take("scan")
    assert not sweeps.take("b")

    _scan_queue().release("scan")
    assert sweeps.take("b")


async def _subnets(db: AsyncSession, *networks: str) -> list[Subnet]:
    space = IPSpace(name=f"s-{uuid.uuid4().hex[:8]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="b")
    db.add(block)
    await db.flush()
    rows = [
        Subnet(
            space_id=space.id,
            block_id=block.id,
            network=n,
            name=n,
            total_ips=254,
            discovery_enabled=True,
        )
        for n in networks
    ]
    db.add_all(rows)
    await db.commit()
    return rows


@pytest.mark.asyncio
async def test_the_dispatcher_of_a_small_worker_gives_every_subnet_its_turn(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _worker(2)
    subnets = await _subnets(db_session, "10.1.0.0/24", "10.2.0.0/24", "10.3.0.0/24")
    queued: list[str] = []
    monkeypatch.setattr(task.run_subnet_discovery, "delay", lambda sid, _at: queued.append(sid))

    for _ in range(3):
        assert await task._dispatch_due_async() == 1
        assert await task._dispatch_due_async() == 0
        row = await db_session.get(Subnet, uuid.UUID(queued[-1]))
        assert row is not None
        row.last_discovery_at = datetime.now(UTC)
        await db_session.commit()
        SweepQueue().release(queued[-1])

    assert set(queued) == {str(s.id) for s in subnets}


# ── A sweep that does not finish ────────────────────────────────────


LAST = datetime.now(UTC) - timedelta(days=3)


async def _swept_subnet(db: AsyncSession, network: str = "10.66.16.0/24") -> Subnet:
    (subnet,) = await _subnets(db, network)
    subnet.last_discovery_at = LAST
    db.add(IPAddress(subnet_id=subnet.id, address="10.66.16.9", status="allocated"))
    await db.commit()
    return subnet


async def _report(db: AsyncSession, subnet_id: uuid.UUID) -> dict[str, Any]:
    db.expire_all()
    subnet = await db.scalar(
        select(Subnet).where(Subnet.id == subnet_id).execution_options(include_deleted=True)
    )
    assert subnet is not None
    return await build_reconciliation_report(db, subnet)


def _held_sweep(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[asyncio.Event, asyncio.Event]:
    """A sweep that books a step, waits to be told, then books another."""
    pinging, go_on = asyncio.Event(), asyncio.Event()

    async def sweep(_network: str, *, still_wanted: Any, **_kw: object) -> SweepResult:
        if not await still_wanted():
            raise discovery.SweepAborted
        pinging.set()
        await go_on.wait()
        if not await still_wanted():
            raise discovery.SweepAborted
        return SweepResult(ping_alive=set(), arp={})

    monkeypatch.setattr(task, "sweep_subnet", sweep)
    return pinging, go_on


@pytest.mark.parametrize(
    "change,reason",
    [
        ("do_not_probe", "do_not_probe"),
        ("disabled", "discovery_disabled"),
        ("deleted", "subnet_missing"),
        ("resized", "subnet_resized"),
    ],
)
@pytest.mark.asyncio
async def test_a_stopped_sweep_shows_and_keeps_the_last_complete_time(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, change: str, reason: str
) -> None:
    subnet = await _swept_subnet(db_session)
    subnet_id = subnet.id
    pinging, go_on = _held_sweep(monkeypatch)
    sweep = asyncio.create_task(
        task._run_subnet_discovery_async(str(subnet_id), datetime.now(UTC).isoformat())
    )
    await asyncio.wait_for(pinging.wait(), 10)

    running = await _report(db_session, subnet_id)
    assert running["unfinished_sweep"]["reason"] == "running"

    subnet = await db_session.get(Subnet, subnet_id)
    assert subnet is not None
    if change == "do_not_probe":
        subnet.do_not_probe = True
    elif change == "disabled":
        subnet.discovery_enabled = False
    elif change == "deleted":
        subnet.deleted_at = datetime.now(UTC)
    else:
        subnet.network = "10.66.16.0/23"
    await db_session.commit()
    go_on.set()
    assert (await asyncio.wait_for(sweep, 10))["status"] == "skipped"

    report = await _report(db_session, subnet_id)
    assert report["unfinished_sweep"]["reason"] == reason
    assert report["last_discovery_at"] == LAST.isoformat()


@pytest.mark.asyncio
async def test_a_killed_sweep_shows_and_a_finished_one_clears_it(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    subnet = await _swept_subnet(db_session)
    subnet_id = subnet.id
    pinging, go_on = _held_sweep(monkeypatch)
    sweep = asyncio.create_task(task._run_subnet_discovery_async(str(subnet_id)))
    await asyncio.wait_for(pinging.wait(), 10)

    sweep.cancel()  # nothing of the sweep's own gets to run, as for a killed worker
    with pytest.raises(asyncio.CancelledError):
        await sweep
    report = await _report(db_session, subnet_id)
    assert report["unfinished_sweep"]["reason"] == "interrupted"
    assert report["last_discovery_at"] == LAST.isoformat()

    go_on.set()
    assert (await task._run_subnet_discovery_async(str(subnet_id)))["status"] == "ok"
    report = await _report(db_session, subnet_id)
    assert report["unfinished_sweep"] is None
    assert report["last_discovery_at"] > LAST.isoformat()


async def _row_read_during_a_sweep(db: AsyncSession, **since: Any) -> Subnet:
    """A subnet read while its sweep ran, and what the row says by now."""
    subnet = await _swept_subnet(db)
    subnet.discovery_unfinished_at = LAST + timedelta(minutes=5)
    subnet.discovery_unfinished_reason = "running"
    await db.flush()
    await db.execute(
        update(Subnet)
        .where(Subnet.id == subnet.id)
        .values(**since)
        .execution_options(synchronize_session=False)
    )
    return subnet


@pytest.mark.asyncio
async def test_a_sweep_that_ends_during_the_report_reads_as_finished(
    db_session: AsyncSession,
) -> None:
    ended = LAST + timedelta(minutes=6)
    subnet = await _row_read_during_a_sweep(
        db_session,
        last_discovery_at=ended,
        discovery_unfinished_at=None,
        discovery_unfinished_reason=None,
    )
    assert subnet.discovery_unfinished_reason == "running"

    report = await build_reconciliation_report(db_session, subnet)

    assert report["unfinished_sweep"] is None
    assert report["last_discovery_at"] == ended.isoformat()


@pytest.mark.asyncio
async def test_a_sweep_that_starts_during_the_report_reads_as_running(
    db_session: AsyncSession,
) -> None:
    started = LAST + timedelta(minutes=7)
    subnet = await _row_read_during_a_sweep(db_session, discovery_unfinished_at=started)

    report = await build_reconciliation_report(db_session, subnet)

    assert report["unfinished_sweep"] == {"at": started.isoformat(), "reason": "running"}


@pytest.mark.asyncio
async def test_the_report_reads_the_addresses_after_the_sweeps_state(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    subnet = await _swept_subnet(db_session)
    state = discovery._sweep_unfinished

    async def finds_one_more(db: AsyncSession, row: Subnet) -> str | None:
        db.add(IPAddress(subnet_id=row.id, address="10.66.16.44", status="discovered"))
        await db.flush()
        return await state(db, row)

    monkeypatch.setattr(discovery, "_sweep_unfinished", finds_one_more)

    report = await build_reconciliation_report(db_session, subnet)

    assert [r["address"] for r in report["discovered_not_allocated"]] == ["10.66.16.44"]


@pytest.mark.asyncio
async def test_a_withheld_sweep_is_not_the_last_sweep(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, token = await _make_superadmin(db_session)
    subnet = await _swept_subnet(db_session)
    subnet.do_not_probe = True
    await db_session.commit()

    subnet_id = subnet.id

    await task._run_subnet_discovery_async(str(subnet_id))

    db_session.expire_all()  # the API here reads through this session
    url = f"/api/v1/ipam/subnets/{subnet_id}/reconciliation"
    resp = await client.get(url, headers=_auth(token))
    assert resp.status_code == 200, resp.text
    assert resp.json()["unfinished_sweep"]["reason"] == "do_not_probe"
    swept = datetime.fromisoformat(resp.json()["last_discovery_at"])
    assert abs(swept - LAST) < timedelta(seconds=1)


@pytest.mark.asyncio
async def test_marking_does_not_count_as_an_edit(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    subnet = await _swept_subnet(db_session)
    subnet_id = subnet.id
    modified = "SELECT modified_at FROM subnet WHERE id = :id"
    before = await db_session.scalar(text(modified), {"id": subnet_id})
    await db_session.commit()
    pinging, _go_on = _held_sweep(monkeypatch)
    sweep = asyncio.create_task(task._run_subnet_discovery_async(str(subnet_id)))
    await asyncio.wait_for(pinging.wait(), 10)

    assert await db_session.scalar(text(modified), {"id": subnet_id}) == before

    sweep.cancel()
    with pytest.raises(asyncio.CancelledError):
        await sweep
