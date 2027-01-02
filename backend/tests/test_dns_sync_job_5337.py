"""The server / group sync is a background job, committed per zone (#5337).

The two sync endpoints walked every zone inside the request, in one
transaction: a 20,003-zone group answered 504 after 60 s and ran on for
1 h 45 min, unseen, its ops invisible until the single commit, and a retry
started a second walk beside the first.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dns import DNSRecord, DNSRecordOp, DNSServer, DNSServerGroup, DNSZone
from app.services.dns import pull_from_server as pfs
from app.services.dns import sync_job as sj
from tests.dns_sync_job_helpers import FakeAsyncRedis, install, run_call
from tests.test_dns_sync_serial_3004 import _Driver, _serve
from tests.test_dns_sync_server_1697 import _admin_headers


class _Abort(BaseException):
    """What a worker killed mid-walk looks like: it is not an ``Exception``."""


async def _group(db: AsyncSession, zones: int = 3) -> tuple[DNSServerGroup, DNSServer]:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    server = DNSServer(
        group_id=group.id,
        name="ns1",
        driver="bind9",
        host="10.0.0.53",
        port=53,
        is_enabled=True,
        is_primary=True,
    )
    db.add(server)
    for i in range(zones):
        zone = DNSZone(
            group_id=group.id, name=f"z{i}.example.com.", zone_type="primary", kind="forward"
        )
        db.add(zone)
        await db.flush()
        db.add(
            DNSRecord(
                zone_id=zone.id,
                name="www",
                fqdn=f"www.z{i}.example.com.",
                record_type="A",
                value="192.0.2.5",
                ttl=300,
            )
        )
    await db.commit()
    return group, server


def _url(group: DNSServerGroup, server: DNSServer | None = None) -> str:
    base = f"/api/v1/dns/groups/{group.id}"
    return f"{base}/servers/{server.id}/sync-from-server" if server else f"{base}/sync-with-servers"


async def _op_count(db: AsyncSession) -> int:
    db.expire_all()
    return int((await db.execute(select(func.count()).select_from(DNSRecordOp))).scalar_one())


def _stored(fake: FakeAsyncRedis, job_id: str) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(fake.store[sj.JOB_PREFIX + job_id])
    return loaded


def _walk_zones(
    monkeypatch: pytest.MonkeyPatch,
    *,
    abort_at: int | None = None,
    fail_at: int | None = None,
    on_zone: Any = None,
) -> list[str]:
    """Wrap the per-zone sync: note each zone, optionally fail the Nth."""
    seen: list[str] = []
    real = pfs.sync_zone_with_server

    async def wrapped(db: Any, zone: Any, **kw: Any) -> Any:
        seen.append(zone.name)
        if on_zone is not None:
            on_zone(len(seen))
        if abort_at is not None and len(seen) == abort_at:
            raise _Abort
        if fail_at is not None and len(seen) == fail_at:
            raise RuntimeError("server refused the zone")
        return await real(db, zone, **kw)

    monkeypatch.setattr(pfs, "sync_zone_with_server", wrapped)
    return seen


async def test_endpoint_answers_202_with_a_job_and_runs_nothing(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    group, server = await _group(db_session)
    headers = await _admin_headers(db_session)
    await db_session.commit()
    _serve(monkeypatch, _Driver(), [])
    fake, calls = install(monkeypatch)

    gid, sid = group.id, server.id
    resp = await client.post(_url(group, server), headers=headers)

    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["status"] == "queued" and body["kind"] == "server"
    assert body["server_id"] == str(sid)
    (call,) = calls
    assert call[0] == body["job_id"]
    assert await _op_count(db_session) == 0  # nothing walked in the request
    assert _stored(fake, body["job_id"])["status"] == "queued"
    # The start is audited, and committed before the response.
    audit = (
        await db_session.execute(
            select(AuditLog).where(AuditLog.action == "dns.server.sync_from_server.start")
        )
    ).scalar_one()
    assert audit.new_value["job_id"] == body["job_id"]

    got = await client.get(f"/api/v1/dns/groups/{gid}/sync-jobs/{body['job_id']}", headers=headers)
    assert got.status_code == 200, got.text
    assert got.json()["status"] == "queued"
    active = await client.get(f"/api/v1/dns/groups/{gid}/sync-job", headers=headers)
    assert active.json()["job_id"] == body["job_id"]


async def test_group_start_is_audited_and_enqueued(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    group, _ = await _group(db_session)
    headers = await _admin_headers(db_session)
    await db_session.commit()
    _fake, calls = install(monkeypatch)

    resp = await client.post(_url(group), headers=headers)

    assert resp.status_code == 202 and resp.json()["kind"] == "group"
    assert calls[0][2] is None  # no server: the whole group
    n = (
        await db_session.execute(
            select(func.count()).where(AuditLog.action == "dns.group.sync_with_servers.start")
        )
    ).scalar_one()
    assert n == 1


async def test_second_start_while_one_runs_is_refused_naming_the_job(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    group, server = await _group(db_session)
    headers = await _admin_headers(db_session)
    await db_session.commit()
    _serve(monkeypatch, _Driver(), [])
    _fake, calls = install(monkeypatch)
    first = (await client.post(_url(group, server), headers=headers)).json()

    for url in (_url(group, server), _url(group)):  # same server, then the group
        again = await client.post(url, headers=headers)
        assert again.status_code == 409, again.text
        assert first["job_id"] in again.json()["detail"]
    assert len(calls) == 1

    await run_call(calls[0])  # it finishes: the group is free again
    third = await client.post(_url(group, server), headers=headers)
    assert third.status_code == 202


async def test_enqueue_failure_frees_the_group(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    group, server = await _group(db_session)
    headers = await _admin_headers(db_session)
    await db_session.commit()
    fake, _calls = install(monkeypatch)

    def _down(*_a: Any) -> None:
        raise ConnectionError("broker down")

    from app.tasks import dns_sync_job

    monkeypatch.setattr(dns_sync_job.run_sync_job, "delay", _down, raising=False)

    resp = await client.post(_url(group, server), headers=headers)

    assert resp.status_code == 503
    assert not any(k.startswith(sj.ACTIVE_PREFIX) for k in fake.store)


async def test_job_commits_per_zone_and_reports_progress(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    group, server = await _group(db_session, zones=3)
    headers = await _admin_headers(db_session)
    await db_session.commit()
    _serve(monkeypatch, _Driver(), [])
    fake, calls = install(monkeypatch)
    job_id = (await client.post(_url(group, server), headers=headers)).json()["job_id"]
    mid_run: list[tuple[int, dict[str, Any]]] = []
    _walk_zones(monkeypatch, on_zone=lambda n: mid_run.append((n, _stored(fake, job_id))))

    final = await run_call(calls[0])

    assert final["status"] == "succeeded"
    assert (final["zones_total"], final["zones_done"], final["zones_failed"]) == (3, 3, 0)
    assert final["total_pushed"] == 3 and final["total_queued"] == 3
    assert final["finished_at"] and final["current_server"] is None
    # While zone 3 was being walked the record said "running", 2 zones done.
    n, snap = mid_run[2]
    assert snap["status"] == "running" and snap["zones_done"] == 2 and snap["current_server"]
    assert await _op_count(db_session) == 3
    (srv,) = final["result"]["servers"]
    assert srv["result"]["total_pushed"] == 3
    # the single-server end audit row is still written by the job
    done = (
        await db_session.execute(
            select(func.count()).where(AuditLog.action == "dns.server.sync_from_server")
        )
    ).scalar_one()
    assert done == 1


async def test_a_killed_walk_keeps_the_zones_it_finished(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    group, server = await _group(db_session, zones=4)
    headers = await _admin_headers(db_session)
    await db_session.commit()
    _serve(monkeypatch, _Driver(), [])
    fake, calls = install(monkeypatch)
    await client.post(_url(group, server), headers=headers)
    _walk_zones(monkeypatch, abort_at=3)

    with pytest.raises(_Abort):
        await run_call(calls[0])

    # Zones 1 and 2 were committed as they were found, zone 3 was not.
    assert await _op_count(db_session) == 2
    assert not any(k.startswith(sj.ACTIVE_PREFIX) for k in fake.store)  # claim released


async def test_a_redelivered_job_does_not_queue_the_same_ops_twice(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    group, server = await _group(db_session, zones=4)
    headers = await _admin_headers(db_session)
    await db_session.commit()
    _serve(monkeypatch, _Driver(), [])
    _fake, calls = install(monkeypatch)
    await client.post(_url(group, server), headers=headers)
    _walk_zones(monkeypatch, abort_at=3)
    with pytest.raises(_Abort):
        await run_call(calls[0])
    assert await _op_count(db_session) == 2

    _walk_zones(monkeypatch)  # the same message, delivered again
    final = await run_call(calls[0])

    assert final["status"] == "succeeded"
    assert await _op_count(db_session) == 4  # one create per zone, none twice
    # And a message for a job that already ended does nothing at all.
    again = await run_call(calls[0])
    assert again["status"] == "succeeded" and await _op_count(db_session) == 4


async def test_a_failing_zone_is_listed_and_the_rest_are_still_synced(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    group, server = await _group(db_session, zones=3)
    headers = await _admin_headers(db_session)
    await db_session.commit()
    _serve(monkeypatch, _Driver(), [])
    _fake, calls = install(monkeypatch)
    await client.post(_url(group), headers=headers)
    _walk_zones(monkeypatch, fail_at=2)

    final = await run_call(calls[0])

    assert final["status"] == "completed_with_errors"
    assert final["zones_failed"] == 1
    (srv,) = final["result"]["servers"]
    (bad,) = srv["result"]["failed_items"]
    assert "refused" in bad["error"]
    assert await _op_count(db_session) == 2
    end = (
        await db_session.execute(
            select(AuditLog).where(AuditLog.action == "dns.group.sync_with_servers")
        )
    ).scalar_one()
    assert end.result == "error" and end.new_value["job_id"] == final["job_id"]


async def test_status_routes_are_scoped_and_superadmin_only(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    group, server = await _group(db_session)
    other, _ = await _group(db_session)
    headers = await _admin_headers(db_session)
    plain = User(
        username=f"p-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Plain",
        hashed_password=hash_password("x"),
        is_superadmin=False,
    )
    db_session.add(plain)
    await db_session.commit()
    plain_headers = {"Authorization": f"Bearer {create_access_token(str(plain.id))}"}
    _fake, calls = install(monkeypatch)
    job_id = (await client.post(_url(group, server), headers=headers)).json()["job_id"]

    assert (await client.post(_url(group, server), headers=plain_headers)).status_code == 403
    assert (await client.post(_url(group), headers=plain_headers)).status_code == 403
    status_url = f"/api/v1/dns/groups/{group.id}/sync-jobs/{job_id}"
    assert (await client.get(status_url, headers=plain_headers)).status_code == 403
    wrong = await client.get(f"/api/v1/dns/groups/{other.id}/sync-jobs/{job_id}", headers=headers)
    assert wrong.status_code == 404
    gone = await client.get(f"/api/v1/dns/groups/{group.id}/sync-jobs/nope", headers=headers)
    assert gone.status_code == 404
    assert len(calls) == 1


# ── Claim lifetime, crash and duplicate delivery (#5337 review) ────────────


async def test_a_run_whose_worker_died_is_reported_failed_not_running(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A worker killed mid-walk leaves the record at ``running``; once its
    claim lapses the status route says it failed, and the group is free."""
    group, server = await _group(db_session)
    headers = await _admin_headers(db_session)
    await db_session.commit()
    gid = group.id
    fake, calls = install(monkeypatch)
    job_id = (await client.post(_url(group, server), headers=headers)).json()["job_id"]
    job = _stored(fake, job_id)
    job["status"] = "running"
    fake.store[sj.JOB_PREFIX + job_id] = json.dumps(job)
    fake.store[sj.ACTIVE_PREFIX + str(gid)] = f"{job_id}:deadbeef"  # live run

    status_url = f"/api/v1/dns/groups/{gid}/sync-jobs/{job_id}"
    assert (await client.get(status_url, headers=headers)).json()["status"] == "running"

    del fake.store[sj.ACTIVE_PREFIX + str(gid)]  # no heartbeat: the claim lapsed
    got = (await client.get(status_url, headers=headers)).json()
    assert got["status"] == "failed" and "stopped" in got["error"]
    again = await client.post(_url(group, server), headers=headers)
    assert again.status_code == 202, again.text


async def test_a_second_delivery_of_a_running_job_does_not_walk_beside_it(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The broker restores a message still running after its visibility
    timeout; the copy must not walk the group alongside the first run."""
    group, server = await _group(db_session, zones=3)
    headers = await _admin_headers(db_session)
    await db_session.commit()
    _serve(monkeypatch, _Driver(), [])
    _fake, calls = install(monkeypatch)
    await client.post(_url(group, server), headers=headers)
    seen: list[str] = []
    second: list[dict[str, Any]] = []
    real = pfs.sync_zone_with_server

    async def wrapped(db: Any, zone: Any, **kw: Any) -> Any:
        seen.append(zone.name)
        if not second:  # mid-walk, the same message is delivered again
            second.append({})
            second[0] = await run_call(calls[0])
        return await real(db, zone, **kw)

    monkeypatch.setattr(pfs, "sync_zone_with_server", wrapped)

    final = await run_call(calls[0])

    assert final["status"] == "succeeded"
    assert len(seen) == 3  # each zone walked once, by the first delivery only
    assert second[0]["status"] == "running"  # the copy left the record alone
    assert await _op_count(db_session) == 3


async def test_a_run_that_lost_its_claim_stops_at_the_next_zone(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The heartbeat keeps the claim alive beside the walk; when it finds
    another job holding it, the walk stops instead of running beside it."""
    import asyncio

    group, server = await _group(db_session, zones=4)
    headers = await _admin_headers(db_session)
    await db_session.commit()
    gid = group.id
    _serve(monkeypatch, _Driver(), [])
    fake, calls = install(monkeypatch)
    job_id = (await client.post(_url(group, server), headers=headers)).json()["job_id"]
    monkeypatch.setattr(sj, "HEARTBEAT_S", 0.01, raising=False)
    key = sj.ACTIVE_PREFIX + str(gid)
    seen: list[str] = []
    real = pfs.sync_zone_with_server

    async def wrapped(db: Any, zone: Any, **kw: Any) -> Any:
        seen.append(zone.name)
        if len(seen) == 2:
            fake.store[key] = "otherjob"  # another start took the lapsed group
            await asyncio.sleep(0.1)  # a slow zone: the heartbeat beats meanwhile
        return await real(db, zone, **kw)

    monkeypatch.setattr(pfs, "sync_zone_with_server", wrapped)

    final = await run_call(calls[0])

    assert final["status"] == "failed" and "claim" in final["error"]
    assert len(seen) == 2  # zones 3 and 4 were not walked
    assert fake.store[key] == "otherjob"  # not released: it is not ours
    end = (
        await db_session.execute(
            select(AuditLog).where(AuditLog.action == "dns.server.sync_from_server")
        )
    ).scalar_one()
    assert end.result == "error" and end.new_value["job_id"] == job_id


async def test_the_heartbeat_keeps_the_claim_through_a_slow_zone(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    group, server = await _group(db_session, zones=1)
    headers = await _admin_headers(db_session)
    await db_session.commit()
    gid = group.id
    _serve(monkeypatch, _Driver(), [])
    fake, calls = install(monkeypatch)
    job_id = (await client.post(_url(group, server), headers=headers)).json()["job_id"]
    monkeypatch.setattr(sj, "HEARTBEAT_S", 0.01, raising=False)
    key = sj.ACTIVE_PREFIX + str(gid)
    beats: list[str | None] = []
    real = pfs.sync_zone_with_server

    async def slow(db: Any, zone: Any, **kw: Any) -> Any:
        fake.ttl[key] = 0  # what is left of the TTL, as far as we can tell
        await asyncio.sleep(0.1)
        beats.append(fake.store.get(key) if fake.ttl[key] == sj.RUNNING_TTL_S else None)
        return await real(db, zone, **kw)

    monkeypatch.setattr(pfs, "sync_zone_with_server", slow)

    final = await run_call(calls[0])

    assert final["status"] == "succeeded"
    assert beats and beats[0] is not None and beats[0].startswith(job_id + ":")


async def test_a_progress_write_failure_does_not_stop_the_walk(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    group, server = await _group(db_session, zones=3)
    headers = await _admin_headers(db_session)
    await db_session.commit()
    _serve(monkeypatch, _Driver(), [])
    fake, calls = install(monkeypatch)
    await client.post(_url(group, server), headers=headers)
    real_set = fake.set
    n = {"saves": 0}

    async def flaky_set(key: str, value: str, **kw: Any) -> bool:
        if key.startswith(sj.JOB_PREFIX):
            n["saves"] += 1
            if n["saves"] in (4, 5):  # the progress writes of zones 1 and 2
                raise ConnectionError("redis blip")
        return await real_set(key, value, **kw)

    monkeypatch.setattr(fake, "set", flaky_set)

    final = await run_call(calls[0])

    assert final["status"] == "succeeded"
    assert await _op_count(db_session) == 3


async def test_enqueue_failure_is_audited(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    group, server = await _group(db_session)
    headers = await _admin_headers(db_session)
    await db_session.commit()
    install(monkeypatch)

    def _down(*_a: Any) -> None:
        raise ConnectionError("broker down")

    from app.tasks import dns_sync_job

    monkeypatch.setattr(dns_sync_job.run_sync_job, "delay", _down, raising=False)

    assert (await client.post(_url(group, server), headers=headers)).status_code == 503
    rows = (
        (
            await db_session.execute(
                select(AuditLog.result).where(
                    AuditLog.action == "dns.server.sync_from_server.start"
                )
            )
        )
        .scalars()
        .all()
    )
    assert sorted(rows) == ["error", "success"]


async def test_the_totals_keep_failed_zones_and_push_errors_apart() -> None:
    """#7614 — past the 100 listed, the window still has to count each kind."""
    from app.api.v1.dns.router import SyncFromServerResponse, ZoneSyncItem
    from app.tasks.dns_sync_job import _server_summary

    def item(i: int, **kind: Any) -> ZoneSyncItem:
        return ZoneSyncItem.model_construct(zone=f"z{i}.example.com.", **kind)

    items = [item(i, error=None, push_errors=["refused"], repaired=0) for i in range(105)]
    items += [item(i, error="down", push_errors=[], repaired=0) for i in range(105, 108)]
    summary = _server_summary(
        SyncFromServerResponse.model_construct(items=items, zones_on_server=[])
    )

    assert len(summary["failed_items"]) == sj.MAX_FAILED_ITEMS
    assert summary["failed_items_total"] == 108
    assert summary["error_items_total"] == 3
