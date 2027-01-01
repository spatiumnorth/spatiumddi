"""#7253: an nmap scan whose job was never sent, or was lost, stayed queued for good.

Four such scans take every profiling place of their subnet: no lease is
profiled there any more, and "Re-profile now" is refused.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from celery.schedules import crontab
from httpx import AsyncClient
from kombu.exceptions import OperationalError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.celery_app import celery_app
from app.db import task_session
from app.models.ai import AIOperationProposal
from app.models.ipam import IPAddress, Subnet
from app.models.nmap import NmapScan
from app.services.ai import operations
from app.services.nmap import runner
from app.services.profiling.auto_profile import (
    MAX_CONCURRENT_PROFILES_PER_SUBNET as CAP,
)
from app.services.profiling.auto_profile import maybe_enqueue_for_lease
from app.tasks import nmap as nmap_tasks
from tests import test_lease_events_trashed_scope_3733 as leases
from tests import test_nmap_sweep_pacing_6130 as sweep
from tests.test_module_gated_tasks_2279 import _profiled_subnet, _run_task
from tests.test_probe_policy import _make_superadmin

# A client whose every request has its own session, as a real one has.
concurrent_client = leases.concurrent_client
# The stand-in nmap of the #6130 tests.
nmap = sweep.nmap

GIVE_UP = "app.tasks.nmap.end_lost_scans"


class _Queue:
    """Stands in for sending a scan's job. ``away`` is a Redis that does not answer."""

    def __init__(self) -> None:
        self.away = False
        self.asked: list[str] = []

    def delay(self, scan_id: str) -> None:
        self.asked.append(scan_id)
        if self.away:
            raise OperationalError("Error 111 connecting to redis:6379. Connection refused.")


@pytest.fixture
def queue(monkeypatch: pytest.MonkeyPatch) -> _Queue:
    stand_in = _Queue()
    monkeypatch.setattr(nmap_tasks.run_scan_task, "delay", stand_in.delay)
    return stand_in


async def _scans(db: AsyncSession) -> list[NmapScan]:
    stmt = select(NmapScan).order_by(NmapScan.created_at).execution_options(populate_existing=True)
    return list((await db.execute(stmt)).scalars().all())


async def _add(
    db: AsyncSession, status: str, asked: timedelta, started: timedelta | None = None, **kw
) -> uuid.UUID:
    now = datetime.now(UTC)
    scan = NmapScan(
        target_ip="192.0.2.9",
        preset="quick",
        status=status,
        created_at=now - asked,
        started_at=None if started is None else now - started,
        **kw,
    )
    db.add(scan)
    await db.commit()
    return scan.id


# ── A lease ──────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_leases_leave_no_scan_behind_while_the_queue_is_away(
    concurrent_client: AsyncClient, db_session: AsyncSession, queue: _Queue
) -> None:
    server, _scope, subnet, _h = await leases._estate(db_session)
    subnet.auto_profile_on_dhcp_lease = True
    await db_session.commit()
    ips = [f"10.31.1.{n}" for n in range(20, 26)]

    queue.away = True
    r = await leases._post(concurrent_client, server, ips)

    assert r.status_code == 200, r.text
    counts = await leases._counts(db_session, server, subnet)
    assert (counts["leases"], counts["mirrors"]) == (len(ips), len(ips))
    assert await _scans(db_session) == []
    # A failed send takes up to ten seconds, and an agent waits sixty for the
    # answer to its batch: the rest of the batch does not ask again.
    assert len(queue.asked) == 1

    queue.away = False
    queue.asked.clear()
    r = await leases._post(concurrent_client, server, ips)

    assert r.status_code == 200, r.text
    scans = await _scans(db_session)
    assert [s.status for s in scans] == ["queued"] * CAP
    assert {str(s.id) for s in scans} == set(queue.asked)


# ── The scan form and the Copilot ────────────────────────────────────


@pytest.mark.asyncio
async def test_the_scan_form_says_that_the_scan_was_not_started(
    client: AsyncClient, db_session: AsyncSession, queue: _Queue
) -> None:
    _, token = await _make_superadmin(db_session)
    queue.away = True

    r = await client.post(
        "/api/v1/nmap/scans",
        headers={"Authorization": f"Bearer {token}"},
        json={"target_ip": "192.0.2.9"},
    )

    assert r.status_code == 503, r.text
    assert "not started" in r.json()["detail"]
    (scan,) = await _scans(db_session)
    assert (scan.status, scan.error_message) == ("failed", r.json()["detail"])
    assert scan.finished_at is not None


@pytest.mark.asyncio
async def test_re_profile_now_says_that_the_scan_was_not_started(
    client: AsyncClient, db_session: AsyncSession, queue: _Queue
) -> None:
    _, token = await _make_superadmin(db_session)
    _subnet, ip = await _profiled_subnet(db_session)
    profile = f"/api/v1/ipam/addresses/{ip.id}/profile"
    await db_session.commit()
    queue.away = True

    r = await client.post(profile, headers={"Authorization": f"Bearer {token}"}, json={})

    assert r.status_code == 503, r.text
    assert "not started" in r.json()["detail"]
    (scan,) = await _scans(db_session)
    assert (scan.status, scan.error_message) == ("failed", r.json()["detail"])

    queue.away = False
    r = await client.post(profile, headers={"Authorization": f"Bearer {token}"}, json={})
    assert r.status_code == 202, r.text
    assert queue.asked[-1] == r.json()["scan_id"]


@pytest.mark.asyncio
async def test_the_copilots_scan_can_be_approved_again(
    client: AsyncClient, db_session: AsyncSession, queue: _Queue
) -> None:
    user, token = await _make_superadmin(db_session)
    proposal = AIOperationProposal(
        user_id=user.id,
        operation="run_nmap_scan",
        args={"target_ip": "192.0.2.9"},
        preview_text="p",
        expires_at=operations.expires_at_default(),
    )
    db_session.add(proposal)
    await db_session.commit()

    async def approve() -> dict:
        r = await client.post(
            f"/api/v1/ai/proposals/{proposal.id}/apply",
            headers={"Authorization": f"Bearer {token}"},
            json={},
        )
        assert r.status_code == 200, r.text
        return r.json()

    queue.away = True
    answer = await approve()

    (scan,) = await _scans(db_session)
    assert answer["ok"] is False
    assert "not started" in answer["detail"]
    assert (scan.status, scan.error_message) == ("failed", answer["detail"])

    queue.away = False
    answer = await approve()

    assert answer["ok"] is True, answer
    again = (await _scans(db_session))[-1]
    assert (again.status, str(again.id)) == ("queued", queue.asked[-1])


@pytest.mark.asyncio
async def test_a_scan_that_a_worker_has_taken_up_is_left_to_it(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The connection can break after the job went out."""

    async def start(scan_id: str) -> None:
        async with task_session() as db:
            await sweep._set_status(db, uuid.UUID(scan_id), "running")
            await db.commit()

    def sent_all_the_same(scan_id: str) -> None:
        asyncio.run(start(scan_id))
        raise OperationalError("Connection closed by server.")

    monkeypatch.setattr(nmap_tasks.run_scan_task, "delay", sent_all_the_same)
    _, token = await _make_superadmin(db_session)

    r = await client.post(
        "/api/v1/nmap/scans",
        headers={"Authorization": f"Bearer {token}"},
        json={"target_ip": "192.0.2.9"},
    )

    assert (r.status_code, r.json()["status"]) == (202, "running"), r.text
    (scan,) = await _scans(db_session)
    assert (scan.status, scan.error_message) == ("running", None)


# ── A job that comes late ────────────────────────────────────────────


@pytest.mark.parametrize("ended", ["before the job came", "while its target was resolved"])
@pytest.mark.asyncio
async def test_a_late_job_leaves_an_ended_scan_alone(
    db_session: AsyncSession, nmap: sweep._Nmap, monkeypatch: pytest.MonkeyPatch, ended: str
) -> None:
    scan_id = await sweep._queue(db_session, "192.0.2.9")

    async def end() -> None:
        await sweep._set_status(db_session, scan_id, "failed")
        await db_session.commit()

    async def resolve(target: str, **_: bool) -> str:
        assert ended == "while its target was resolved", "an ended scan is left at the first look"
        await end()
        return target

    monkeypatch.setattr(runner, "resolve_target", resolve)
    if ended == "before the job came":
        await end()

    await runner.run_scan(scan_id)

    assert (await sweep._scan(db_session, scan_id)).status == "failed"
    assert nmap.data["runs"] == []


# ── A scan that has lost its job ─────────────────────────────────────

_H = timedelta(hours=1)


@pytest.mark.parametrize(
    ("status", "asked", "started"),
    [("queued", 49 * _H, None), ("running", 60 * _H, 49 * _H)],
)
@pytest.mark.asyncio
async def test_a_scan_without_a_result_after_two_days_is_given_up(
    db_session: AsyncSession, status: str, asked: timedelta, started: timedelta | None
) -> None:
    scan_id = await _add(db_session, status, asked, started)

    assert await _run_task(GIVE_UP) == {"ended": 1}

    scan = await sweep._scan(db_session, scan_id)
    assert scan.status == "failed"
    assert "two days" in scan.error_message
    assert scan.finished_at is not None


@pytest.mark.parametrize(
    ("status", "asked", "started"),
    [
        ("queued", 47 * _H, None),
        # Waited behind other subnet scans, and runs at last.
        ("running", 60 * _H, _H),
        ("completed", 900 * _H, 900 * _H),
        ("cancelled", 900 * _H, None),
    ],
)
@pytest.mark.asyncio
async def test_a_scan_that_waits_runs_or_has_ended_is_left_alone(
    db_session: AsyncSession, status: str, asked: timedelta, started: timedelta | None
) -> None:
    scan_id = await _add(db_session, status, asked, started)

    assert await _run_task(GIVE_UP) == {"ended": 0}

    scan = await sweep._scan(db_session, scan_id)
    assert (scan.status, scan.error_message) == (status, None)


@pytest.mark.asyncio
async def test_a_scan_that_somebody_is_cancelling_is_not_waited_for(
    db_session: AsyncSession,
) -> None:
    """The bulk cancel of the Nmap page locks one scan after the other. A task
    that has the one and waits for the other would end in a deadlock with it."""
    lost = [await _add(db_session, "queued", 72 * _H) for _ in range(3)]
    async with task_session() as person:
        row = await person.get(NmapScan, lost[1], with_for_update=True)
        assert row is not None
        task = asyncio.create_task(_run_task(GIVE_UP))
        done, _ = await asyncio.wait({task}, timeout=10)
        row.status = "cancelled"
        await person.commit()
    await task

    assert done and task.result() == {"ended": 2}
    ended = {scan.id: scan.status for scan in await _scans(db_session)}
    assert [ended[i] for i in lost] == ["failed", "cancelled", "failed"]


def test_no_subnet_scan_waits_as_long_for_its_turn() -> None:
    from app.services.nmap.jobs import GIVE_UP_AFTER

    turns = timedelta(seconds=nmap_tasks._MAX_QUEUE_DEFERS * runner.QUEUE_RETRY_SECONDS)
    assert turns * 1.5 < GIVE_UP_AFTER


@pytest.mark.asyncio
async def test_a_subnet_full_of_lost_scans_is_profiled_again(
    db_session: AsyncSession, queue: _Queue
) -> None:
    """What an installation has today is mended by the upgrade alone."""
    subnet, ip = await _profiled_subnet(db_session)
    ids = (subnet.id, ip.id)
    for _ in range(CAP):
        await _add(db_session, "queued", 24 * 30 * _H, ip_address_id=ip.id)

    async def lease() -> NmapScan | None:
        net, row = await db_session.get(Subnet, ids[0]), await db_session.get(IPAddress, ids[1])
        return await maybe_enqueue_for_lease(db_session, subnet=net, ipam_row=row)

    assert await lease() is None
    await db_session.commit()

    await _run_task(GIVE_UP)

    scan = await lease()
    assert scan is not None
    assert queue.asked == [str(scan.id)]


def test_it_is_looked_for_every_hour() -> None:
    (entry,) = [e for e in celery_app.conf.beat_schedule.values() if e["task"] == GIVE_UP]
    assert isinstance(entry["schedule"], crontab)
    assert (len(entry["schedule"].hour), len(entry["schedule"].minute)) == (24, 1)
