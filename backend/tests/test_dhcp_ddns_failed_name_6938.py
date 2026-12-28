"""A name that can not be written costs a lease report that name only (#6938).

A report's names are published in groups, each group in a transaction of its
own and each name in a savepoint of its own, so that one that fails is logged
and skipped. The handler read the address from the row, which the savepoint's
rollback had expired: a load outside an await, whose ``MissingGreenlet`` ended
the group. The report is answered 200 whatever becomes of its names, so the
leases of the whole group stayed without one until they were renewed.

What a second run of the group cures costs no name at all: a deadlock, and a
DNS server that was deleted while the report waited to queue an op for it.
"""

from __future__ import annotations

import asyncio
import contextlib
import uuid
from collections import Counter
from collections.abc import Awaitable, Callable, Iterator
from typing import Any

import pytest
from httpx import Response
from sqlalchemy import delete, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

from app.api.v1.dhcp import agents as dhcp_agents
from app.models.dhcp import DHCPLease
from app.models.dns import DNSRecord, DNSRecordOp, DNSServer, DNSZone
from app.services.dns import ddns
from tests.conftest import _TestSessionLocal
from tests.test_dns_mark_lock_order_6855 import (
    _STEP,
    Estate,
    _until_waiting,
    api,  # noqa: F401 — the fixtures, shared
    estate,  # noqa: F401
)
from tests.test_lease_events_insert_order_3480 import _lease

_HOSTS = (40, 41, 42)
_NAMES = ["host-40", "host-41", "host-42"]
_FAILS = "host-41"


def _report(estate: Estate) -> Awaitable[Response]:  # noqa: F811
    """New leases for three clients, in one report."""
    return estate.api.post(
        "/api/v1/dhcp/agents/lease-events",
        headers={"x-test-server": str(estate.reporter)},
        json={"leases": [_lease(f"10.31.1.{n}", n) for n in _HOSTS]},
    )


@contextlib.contextmanager
def _ddns_log() -> Iterator[list[dict[str, Any]]]:
    """The log lines of the publish that say that something went wrong."""
    said: list[dict[str, Any]] = []
    with capture_logs() as log:
        yield said
    said += [
        {k: v for k, v in entry.items() if k != "server"}
        for entry in log
        if entry["event"].startswith(
            ("dhcp_agent_lease_ddns_failed", "dhcp_agent_lease_ddns_chunk")
        )
    ]


async def _published(estate: Estate) -> list[str]:  # noqa: F811
    """The names of the forward zone. Every one of them has its PTR and is
    queued once for every server of the group, under the serial its zone has.
    A server that is being removed gets none any more."""
    async with _TestSessionLocal() as db:
        records = list(await db.scalars(select(DNSRecord).where(DNSRecord.deleted_at.is_(None))))
        in_group = select(DNSServer.id).where(DNSServer.group_id == estate.group_id)
        servers = set(await db.scalars(in_group.where(DNSServer.removing_at.is_(None))))
        going = set(await db.scalars(in_group.where(DNSServer.removing_at.is_not(None))))
        serials = dict((await db.execute(select(DNSZone.id, DNSZone.last_serial))).tuples().all())
        ops = list(await db.scalars(select(DNSRecordOp).where(DNSRecordOp.op != "delete")))
    names = sorted(r.name for r in records if r.record_type == "A")
    targets = sorted(r.value.split(".")[0] for r in records if r.record_type == "PTR")
    assert targets == names
    queued = Counter(
        (op.server_id, op.zone_id, op.record["name"]) for op in ops if op.server_id not in going
    )
    assert queued == Counter({(s, r.zone_id, r.name): 1 for s in servers for r in records})
    assert all(op.target_serial == serials[op.zone_id] for op in ops)
    return names


async def _servers_in_use(estate: Estate) -> list[uuid.UUID]:  # noqa: F811
    """The group's servers whose row another transaction has."""
    async with _TestSessionLocal() as probe:
        rows = select(DNSServer.id).where(DNSServer.id.in_(estate.ids))
        free = set(await probe.scalars(rows.with_for_update(skip_locked=True)))
        await probe.rollback()
    return [sid for sid in estate.ids if sid not in free]


Fail = Callable[[AsyncSession], Awaitable[None]]


async def _refused(db: AsyncSession) -> None:
    await db.execute(text("SELECT 1 / 0"))


async def _broken(db: AsyncSession) -> None:
    raise RuntimeError("a bug in the write of this name")


async def _no_such_server(db: AsyncSession) -> None:
    """The error of a server that is gone, and it stays: no run cures it."""
    db.add(DNSRecordOp(server_id=uuid.uuid4(), zone_name="z.", op="create", record={}))
    await db.flush()


@pytest.fixture
def runs(monkeypatch: pytest.MonkeyPatch) -> Counter[str]:
    """How often the publish of each client's name was started."""
    count: Counter[str] = Counter()
    real = ddns.apply_ddns_for_lease

    async def counted(db: AsyncSession, **kwargs: Any) -> bool:
        count[kwargs["client_hostname"]] += 1
        return await real(db, **kwargs)

    monkeypatch.setattr(ddns, "apply_ddns_for_lease", counted)
    return count


def _one_fails(monkeypatch: pytest.MonkeyPatch, fail: Fail) -> None:
    """The write of the second name fails, after everything it changes was
    flushed."""
    counted = ddns.apply_ddns_for_lease

    async def write(db: AsyncSession, **kwargs: Any) -> bool:
        done = await counted(db, **kwargs)
        if kwargs["client_hostname"] == _FAILS:
            await db.flush()
            await fail(db)
        return done

    monkeypatch.setattr(ddns, "apply_ddns_for_lease", write)


@pytest.mark.asyncio
async def test_a_report_whose_names_all_go_is_published_in_one_run(
    estate: Estate, runs: Counter[str]  # noqa: F811
) -> None:
    with _ddns_log() as said:
        assert (await _report(estate)).status_code == 200
    assert await _published(estate) == _NAMES
    assert runs == Counter(_NAMES)
    assert said == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("fail", "error"),
    [(_broken, "a bug in the write of this name"), (_refused, "division by zero")],
    ids=["broken", "refused"],
)
async def test_a_name_that_fails_is_logged_and_skipped(
    estate: Estate,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    runs: Counter[str],
    fail: Fail,
    error: str,
) -> None:
    """The names before and after it are published, in one run. The log names
    the address, the client's name and the error, and the lease gets its name
    with the next report of it."""
    with monkeypatch.context() as broken:
        _one_fails(broken, fail)
        with _ddns_log() as said:
            assert (await _report(estate)).status_code == 200
    assert await _published(estate) == ["host-40", "host-42"]
    assert runs == Counter(_NAMES)
    (line,) = said
    assert error in line.pop("error")
    assert line == {
        "event": "dhcp_agent_lease_ddns_failed",
        "log_level": "warning",
        "ip": "10.31.1.41",
        "hostname": _FAILS,
    }
    assert (await _report(estate)).status_code == 200
    async with _TestSessionLocal() as db:
        names = await db.scalars(select(DNSRecord.name).where(DNSRecord.record_type == "A"))
        assert sorted(names) == _NAMES


@pytest.mark.asyncio
async def test_a_name_that_no_run_cures_costs_itself_only(
    estate: Estate, monkeypatch: pytest.MonkeyPatch, runs: Counter[str]  # noqa: F811
) -> None:
    _one_fails(monkeypatch, _no_such_server)
    with _ddns_log() as said:
        assert (await _report(estate)).status_code == 200
    assert await _published(estate) == ["host-40", "host-42"]
    assert runs == Counter({"host-40": 3, _FAILS: 3, "host-42": 1})
    *again, line = said
    assert [entry["event"] for entry in again] == ["dhcp_agent_lease_ddns_chunk_again"] * 2
    assert "violates foreign key constraint" in line.pop("error")
    assert line == {
        "event": "dhcp_agent_lease_ddns_failed",
        "log_level": "warning",
        "ip": "10.31.1.41",
        "hostname": _FAILS,
    }


@pytest.mark.asyncio
async def test_a_group_that_fails_as_a_whole_names_its_addresses(
    estate: Estate, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    """No single name is to blame for an error outside of their savepoints."""

    async def fails(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("no zone could be locked")

    monkeypatch.setattr(dhcp_agents, "lock_zones_for_addresses", fails)
    async with _TestSessionLocal() as db:
        with _ddns_log() as said:
            await dhcp_agents._publish_deferred_ddns(
                db,
                {(uuid.uuid4(), "10.31.1.40"): (None, "host-40")},
                server_id=str(estate.reporter),
            )
    assert said == [
        {
            "event": "dhcp_agent_lease_ddns_chunk_failed",
            "log_level": "warning",
            "ips": ["10.31.1.40"],
            "error": "no zone could be locked",
        }
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("meanwhile", ["nothing", "a lease ended"])
async def test_a_dns_server_deleted_while_a_report_waits_costs_no_name(
    estate: Estate, runs: Counter[str], meanwhile: str  # noqa: F811
) -> None:
    """The report has read the server and waits for its row to queue an op for
    it; then the delete commits, and the op's foreign key fails. The second
    run reads the group again, and it reads the leases again too."""
    async with _TestSessionLocal() as other:
        await other.execute(delete(DNSServer).where(DNSServer.id == estate.held))
        with _ddns_log() as said:
            report = asyncio.ensure_future(_report(estate))
            await _until_waiting(1, [report])
            if meanwhile != "nothing":
                await other.execute(
                    update(DHCPLease)
                    .where(DHCPLease.hostname == "host-42")
                    .values(mac_address="02:00:00:00:00:99", hostname="another")
                )
            await other.commit()
            answer = await asyncio.wait_for(report, _STEP)
    assert answer.status_code == 200, answer.text
    kept = _NAMES if meanwhile == "nothing" else _NAMES[:2]
    assert await _published(estate) == kept
    assert runs == Counter({"host-40": 2, **{name: 1 for name in kept[1:]}})
    assert [line["event"] for line in said] == ["dhcp_agent_lease_ddns_chunk_again"]


@pytest.mark.asyncio
async def test_a_report_that_loses_a_deadlock_to_a_delete_costs_no_name(
    estate: Estate, runs: Counter[str]  # noqa: F811
) -> None:
    """The other transaction deletes a server and then asks for one that the
    report has queued an op for, while the report waits for the first. The
    report is the one that looks for a deadlock, so Postgres cancels it. Then
    the other one takes its time to commit, so the second run waits for a
    server that goes."""
    async with _TestSessionLocal() as other:
        await other.execute(text("SET LOCAL deadlock_timeout = '60s'"))
        await other.execute(delete(DNSServer).where(DNSServer.id == estate.held))
        with _ddns_log() as said:
            report = asyncio.ensure_future(_report(estate))
            await _until_waiting(1, [report])
            has = [s for s in await _servers_in_use(estate) if s != estate.held]
            await asyncio.wait_for(
                other.execute(delete(DNSServer).where(DNSServer.id == has[0])), _STEP
            )
            await _until_waiting(1, [report])
            await other.commit()
            answer = await asyncio.wait_for(report, _STEP)
    assert answer.status_code == 200, answer.text
    assert await _published(estate) == _NAMES
    assert runs == Counter({"host-40": 3, "host-41": 1, "host-42": 1})
    assert [line["event"] for line in said] == ["dhcp_agent_lease_ddns_chunk_again"] * 2
    assert "deadlock detected" in said[0]["error"]
    assert "violates foreign key constraint" in said[1]["error"]


@pytest.mark.asyncio
async def test_an_appliance_with_two_dns_servers_is_deleted_beside_a_report(
    estate: Estate, runs: Counter[str], db_session: AsyncSession  # noqa: F811
) -> None:
    """An appliance has two when its server was renamed and its agent then came
    back with a new id. The report has queued an op for the primary, and waits
    for the next server, when the delete comes to the two rows. A delete that
    needs them ``FOR UPDATE`` and has the other one by then is in a cycle with
    the report. To mark them for the worker needs less (#6943)."""
    for server_id in (estate.low, estate.high):
        # One after the other: a table scan finds the primary last.
        await db_session.execute(
            update(DNSServer)
            .where(DNSServer.id == server_id)
            .values(appliance_id=estate.appliance_id)
        )
        await db_session.commit()
    async with _TestSessionLocal() as slow_commit:
        await slow_commit.execute(
            select(DNSServer.id).where(DNSServer.id == estate.mid).with_for_update()
        )
        report = asyncio.ensure_future(_report(estate))
        await _until_waiting(1, [report])
        gone = asyncio.ensure_future(estate.delete_appliance()())
        await _until_waiting(2, [report, gone])
        await slow_commit.rollback()
        answers = await asyncio.wait_for(asyncio.gather(report, gone), _STEP)
    assert [answer.status_code for answer in answers] == [200, 200]
    assert await _published(estate) == _NAMES
    assert runs == Counter(_NAMES)
