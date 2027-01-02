"""Run a DNS server / group sync in the worker, not in the request (#5337).

``POST /dns/groups/{g}/servers/{s}/sync-from-server`` and
``POST /dns/groups/{g}/sync-with-servers`` compared every zone of the group
with the server inside the request, in one transaction. On a 20,003-zone group
the proxy answered 504 after 60 s while the walk ran on for 1 h 45 min, unseen,
its repair ops invisible until the single commit, and a retry started a second
walk beside the first.

Now the endpoint validates, claims the group (a group runs one sync at a time),
audits, and enqueues this task. The task walks the zones through
``_sync_single_server``, which commits after every zone, so each zone's repair
ops are queued when they are found and no zone row stays locked. Progress and
the end state are written to the job record (``app.services.dns.sync_job``)
after every zone.

Idempotent (non-negotiable #9): a redelivered task re-walks, and a create op
already ``pending`` or ``in_flight`` for the server is skipped by
``_queue_for_agent`` (committed per zone, now), so nothing is queued twice. A
job already finished is not run again, and a delivery that finds another
delivery of the same job holding the group's claim (a broker restore of a
message still running) returns without walking.
"""

from __future__ import annotations

import asyncio
import uuid
from types import SimpleNamespace
from typing import Any, cast

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.celery_app import celery_app
from app.config import settings
from app.core.agent_wake import dns_group_channel, publish_wake
from app.core.task_lock import single_flight
from app.db import task_sessionmaker
from app.models.audit import AuditLog
from app.models.dns import DNSServer, DNSServerGroup
from app.services.dns import sync_job as sj
from app.services.time_bound_grants import load_user_with_grants

logger = structlog.get_logger(__name__)

# Wake the agents' long-poll after this many zones, so ops queued early in a
# long walk are delivered before the walk ends.
_WAKE_EVERY_ZONES = 25


def _server_summary(result: Any) -> dict[str, Any]:
    """The part of one server's result worth keeping on the job.

    A 20,000-zone result carries 20,000 per-zone items; only the ones that
    failed and the ones with repaired records (each capped) are kept, the rest
    are counted.
    """
    summary = result.model_dump(mode="json", exclude={"items", "zones_on_server"})
    summary["zones_on_server_count"] = len(result.zones_on_server)
    failed = [i for i in result.items if i.error or i.push_errors]
    summary["failed_items"] = [i.model_dump(mode="json") for i in failed[: sj.MAX_FAILED_ITEMS]]
    summary["failed_items_total"] = len(failed)
    # #7614 — those among them whose own sync failed; the rest had push errors.
    summary["error_items_total"] = sum(1 for i in failed if i.error)
    notes = [f"{i.zone}: {n}" for i in result.items for n in i.notes]
    summary["notes"] = notes[: sj.MAX_FAILED_ITEMS]
    summary["notes_total"] = len(notes)
    # #7436 — zones that did not fail but had damaged records repaired.
    repaired = [i for i in result.items if i.repaired and not (i.error or i.push_errors)]
    summary["repaired_items"] = [i.model_dump(mode="json") for i in repaired[: sj.MAX_FAILED_ITEMS]]
    summary["repaired_items_total"] = len(repaired)
    return summary


def _had_errors(result: Any) -> bool:
    return bool(
        result.total_push_errors
        or result.zones_push_to_server_errors
        or any(i.error for i in result.items)
    )


async def _load_actor(db: AsyncSession, actor: dict[str, Any]) -> Any:
    user = await load_user_with_grants(db, uuid.UUID(actor["id"])) if actor.get("id") else None
    if user is not None:
        return user
    # The requester was deleted while the job ran; the audit rows still say who.
    return cast(
        Any,
        SimpleNamespace(
            id=None,
            display_name=actor.get("display_name") or "unknown",
            auth_source=actor.get("auth_source") or "local",
        ),
    )


async def run_job(
    factory: async_sessionmaker[AsyncSession],
    store: sj.SyncJobStore,
    *,
    job_id: str,
    group_id: uuid.UUID,
    server_id: uuid.UUID | None,
    import_new_zones: bool,
    actor: dict[str, Any],
) -> dict[str, Any]:
    """Walk one job to its end state and return the job record."""
    # Deferred: keeps the FastAPI router graph out of worker start-up.
    from app.api.v1.dns.router import _sync_single_server  # noqa: PLC0415

    job = await store.load(job_id)
    if job is None:  # the record expired while the message waited
        job = sj.new_job(
            group_id=group_id,
            server_id=server_id,
            import_new_zones=import_new_zones,
            requested_by=actor.get("display_name") or "unknown",
        )
        job["job_id"] = job_id
    if job["status"] in sj.FINISHED_STATES:
        return job  # a redelivery of a job that ended

    # The claim is per delivery: a second delivery of this message while the
    # first is still walking (a broker restore after the visibility timeout)
    # must not walk the same group beside it.
    owner = f"{job_id}:{uuid.uuid4().hex}"
    holder = await store.take(group_id, job_id, owner)
    if holder is not None:
        if sj.claim_job_id(holder) == job_id:
            logger.warning("dns_sync_job_duplicate_delivery", job_id=job_id)
            return job
        job.update(
            status=sj.FAILED,
            finished_at=sj.now_iso(),
            error=f"another sync of this group is running (job {sj.claim_job_id(holder)})",
        )
        await store.save(job)
        return job

    lost = asyncio.Event()
    beat = asyncio.create_task(_heartbeat(store, group_id, owner, lost))
    job.update(status=sj.RUNNING, started_at=job["started_at"] or sj.now_iso(), error=None)
    try:
        await store.save(job)
        await _walk(
            factory,
            store,
            job,
            group_id,
            server_id,
            import_new_zones,
            actor,
            _sync_single_server,
            lost,
        )
    except Exception as exc:  # noqa: BLE001 — the record must end in a final state
        logger.exception("dns_sync_job_failed", job_id=job_id, group_id=str(group_id))
        job.update(status=sj.FAILED, error=str(exc), finished_at=sj.now_iso())
        await _audit_failure(factory, job, group_id, server_id, actor)
        try:
            await store.save(job)
        except sj.SyncJobStoreUnavailable:
            logger.warning("dns_sync_job_final_save_failed", job_id=job_id)
    finally:
        beat.cancel()
        await asyncio.gather(beat, return_exceptions=True)
        await store.release(group_id, owner)
    return job


async def _heartbeat(
    store: sj.SyncJobStore, group_id: uuid.UUID, owner: str, lost: asyncio.Event
) -> None:
    """Keep the group's claim alive while the walk runs; flag it if another
    job holds it (this run then stops at its next zone)."""
    while True:
        await asyncio.sleep(sj.HEARTBEAT_S)
        if await store.extend(group_id, owner) is False:
            lost.set()
            return


async def _audit_failure(
    factory: async_sessionmaker[AsyncSession],
    job: dict[str, Any],
    group_id: uuid.UUID,
    server_id: uuid.UUID | None,
    actor: dict[str, Any],
) -> None:
    """The end row of a job that stopped on an error (best effort)."""
    try:
        async with factory() as db:
            user = await _load_actor(db, actor)
            db.add(
                AuditLog(
                    user_id=user.id,
                    user_display_name=user.display_name,
                    auth_source=user.auth_source,
                    action=(
                        "dns.server.sync_from_server"
                        if server_id is not None
                        else "dns.group.sync_with_servers"
                    ),
                    resource_type="dns_server" if server_id is not None else "dns_server_group",
                    resource_id=str(server_id if server_id is not None else group_id),
                    resource_display=str(server_id if server_id is not None else group_id),
                    result="error",
                    new_value={"job_id": job["job_id"], "error": job.get("error")},
                )
            )
            await db.commit()
    except Exception:  # noqa: BLE001 — the job record still says failed
        logger.exception("dns_sync_job_failure_audit_failed", job_id=job["job_id"])


async def _walk(
    factory: async_sessionmaker[AsyncSession],
    store: sj.SyncJobStore,
    job: dict[str, Any],
    group_id: uuid.UUID,
    server_id: uuid.UUID | None,
    import_new_zones: bool,
    actor: dict[str, Any],
    sync_single_server: Any,
    lost: asyncio.Event,
) -> None:
    async with factory() as db:
        if await db.get(DNSServerGroup, group_id) is None:
            raise RuntimeError("server group no longer exists")
        stmt = select(DNSServer.id, DNSServer.name).where(DNSServer.group_id == group_id)
        if server_id is not None:
            stmt = stmt.where(DNSServer.id == server_id)
        else:
            stmt = stmt.where(DNSServer.is_enabled.is_(True))
        servers = [(r.id, r.name) for r in (await db.execute(stmt.order_by(DNSServer.name))).all()]
        current_user = await _load_actor(db, actor)
        await db.commit()
    job["servers_total"] = len(servers)
    await store.save(job)

    group_items: list[dict[str, Any]] = []
    errored = False
    servers_succeeded = 0
    for sid, sname in servers:
        if lost.is_set():
            raise sj.SyncClaimLost("another sync of this group took its claim")
        job.update(current_server=sname, zones_total=0, zones_done=0, zones_failed=0)

        async def progress(total: int, done: int, failed: int) -> None:
            job.update(zones_total=total, zones_done=done, zones_failed=failed)
            try:
                await store.save(job)
            except sj.SyncJobStoreUnavailable as exc:
                # Progress is advisory: a Redis blip must not stop the walk.
                logger.warning("dns_sync_job_progress_save_failed", error=str(exc))
            if done % _WAKE_EVERY_ZONES == 0:
                await publish_wake(dns_group_channel(group_id))
            if lost.is_set():
                raise sj.SyncClaimLost("another sync of this group took its claim")

        item: dict[str, Any] = {"server_id": str(sid), "server_name": sname}
        try:
            async with factory() as db:
                server = await db.get(DNSServer, sid)
                if server is None:
                    raise RuntimeError("server no longer exists")
                item["driver"] = server.driver
                result = await sync_single_server(
                    db,
                    server,
                    current_user,
                    import_new_zones=import_new_zones,
                    progress=progress,
                )
            item["result"] = _server_summary(result)
            # A server whose every zone failed did not sync (#4604 B6).
            if not (result.items and all(i.error for i in result.items)):
                servers_succeeded += 1
            errored = errored or _had_errors(result)
            job["total_imported"] += result.total_imported
            job["total_pushed"] += result.total_pushed
            job["total_queued"] += result.total_queued
            job["total_push_errors"] += result.total_push_errors
            # ``get``: a job queued before the upgrade has no such key.
            job["total_repaired"] = job.get("total_repaired", 0) + result.total_repaired
        except sj.SyncClaimLost:
            raise
        except Exception as exc:  # noqa: BLE001 — per-server isolation
            errored = True
            item["error"] = str(exc)
            logger.warning(
                "dns.sync_job.server_failed",
                group=str(group_id),
                server=str(sid),
                error=str(exc),
            )
        group_items.append(item)
        job["servers_done"] += 1
        try:
            await store.save(job)
        except sj.SyncJobStoreUnavailable as exc:
            logger.warning("dns_sync_job_progress_save_failed", error=str(exc))
        await publish_wake(dns_group_channel(group_id))

    job["result"] = {"servers_succeeded": servers_succeeded, "servers": group_items}
    if server_id is not None and any("error" in i for i in group_items):
        # The server's walk raised before ``_sync_single_server`` wrote its
        # own end row; the start row must not stand alone.
        job["error"] = group_items[0]["error"]
        await _audit_failure(factory, job, group_id, server_id, actor)
    if server_id is None:
        async with factory() as db:
            db.add(
                AuditLog(
                    user_id=current_user.id,
                    user_display_name=current_user.display_name,
                    auth_source=current_user.auth_source,
                    action="dns.group.sync_with_servers",
                    resource_type="dns_server_group",
                    resource_id=str(group_id),
                    resource_display=str(group_id),
                    result="error" if errored else "success",
                    new_value={
                        "job_id": job["job_id"],
                        "servers_attempted": len(servers),
                        "servers_succeeded": servers_succeeded,
                        "total_imported": job["total_imported"],
                        "total_pushed": job["total_pushed"],
                        "total_push_errors": job["total_push_errors"],
                        "total_repaired": job.get("total_repaired", 0),
                    },
                )
            )
            await db.commit()
    job.update(
        status=sj.COMPLETED_WITH_ERRORS if errored else sj.SUCCEEDED,
        finished_at=sj.now_iso(),
        current_server=None,
    )
    await store.save(job)


async def _run(
    job_id: str,
    group_id: str,
    server_id: str | None,
    import_new_zones: bool,
    actor: dict[str, Any],
) -> dict[str, Any]:
    store = sj.SyncJobStore()
    try:
        async with task_sessionmaker(command_timeout=settings.task_db_long_command_timeout) as f:
            return await run_job(
                f,
                store,
                job_id=job_id,
                group_id=uuid.UUID(group_id),
                server_id=uuid.UUID(server_id) if server_id else None,
                import_new_zones=import_new_zones,
                actor=actor,
            )
    finally:
        await store.aclose()


@celery_app.task(name="app.tasks.dns_sync_job.run_sync_job", bind=True)
@single_flight(lambda job_id, *a, **kw: job_id)
def run_sync_job(
    self: Any,
    job_id: str,
    group_id: str,
    server_id: str | None,
    import_new_zones: bool,
    actor: dict[str, Any],
) -> dict[str, Any]:
    job = asyncio.run(_run(job_id, group_id, server_id, import_new_zones, actor))
    logger.info("dns_sync_job_done", job_id=job_id, status=job.get("status"))
    return {"job_id": job_id, "status": job.get("status")}
