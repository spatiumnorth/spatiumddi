"""Periodic "DHCP MAC block sync" task.

Fires every 60 s from Celery Beat and gates on
``PlatformSettings.dhcp_mac_blocks_sync_interval_seconds`` (#4759). For every agentless DHCP server
whose driver enforces MAC blocks (Windows DHCP today), reconciles the server's deny filter list against
the active MAC blocks on its group. Kea servers don't need this task —
they pick up blocklist changes through the ConfigBundle + DROP class
render, not per-object writes. A FortiGate is not sent any blocks, so it is
left out and never counted as synced (#7468).

A server is skipped, with no WinRM round trip, when no block applies to it
and ``DHCPServer.mac_blocks_pushed`` says nothing was ever pushed. Removing
the last block still syncs once (the flag is still set), which removes
SpatiumDDI's entries and then drops the flag. Entries somebody else added
stay, and are recorded in ``DHCPServer.deny_filter_state`` (#6180).

The task is idempotent: if the deny-list already matches the desired
set, the driver issues zero cmdlets and returns ``(0, 0)``. Runs on
every tick so expiry transitions and toggle changes propagate without
any explicit trigger from the API path.

One sync runs per server at a time (#6281, ``deny_sync_lock``). A run that
finds a server busy does not wait and does not drop it: the running sync may
have read the blocks before the change that queued this run, so the task
queues itself again for the busy servers and reads them afresh then.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.celery_app import celery_app
from app.config import settings
from app.db import task_connect_args
from app.drivers.dhcp import enforces_mac_blocks, is_agentless
from app.drivers.dhcp.base import MACBlockDef, MACSyncError
from app.drivers.dhcp.registry import get_driver
from app.models.dhcp import DHCPMACBlock, DHCPServer
from app.models.settings import PlatformSettings
from app.services.dhcp.deny_filter import deny_state, deny_sync_lock, other_entries_warning
from app.services.feature_modules import is_module_enabled
from app.tasks._interval_gate import interval_skip
from app.tasks.module_gate import module_gated

logger = structlog.get_logger(__name__)

# How soon a run that found a server busy looks again, and how often before it
# leaves that server to the periodic sync (about five minutes in all).
_BUSY_RETRY_SECONDS = 5
_MAX_BUSY_RETRIES = 60


async def _record(
    session_factory: async_sessionmaker[AsyncSession], server: DHCPServer, **values: Any
) -> None:
    async with session_factory() as db:
        # Deleted while the call ran: nothing to record.
        fresh = await db.get(DHCPServer, server.id)
        if fresh is not None:
            for name, value in values.items():
                setattr(fresh, name, value)
            await db.commit()
    for name, value in values.items():
        setattr(server, name, value)


def _takes_mac_sync(driver_name: str) -> bool:
    """Whether this task writes a server's MAC blocks: no agent carries them
    there, and the driver can (#7468)."""
    return is_agentless(driver_name) and enforces_mac_blocks(driver_name)


async def _read_work(
    session_factory: async_sessionmaker[AsyncSession], server_id: uuid.UUID
) -> tuple[DHCPServer, list[MACBlockDef]] | None:
    """One server's row and active blocks, or ``None`` when there is nothing to do.

    Called with the server's lock held, so neither predates the last sync.
    """
    async with session_factory() as db:
        server = await db.get(DHCPServer, server_id)
        if server is None or not _takes_mac_sync(server.driver) or server.server_group_id is None:
            return None
        res = await db.execute(
            select(DHCPMACBlock).where(
                DHCPMACBlock.group_id == server.server_group_id,
                DHCPMACBlock.enabled.is_(True),
                or_(
                    DHCPMACBlock.expires_at.is_(None),
                    DHCPMACBlock.expires_at > datetime.now(UTC),
                ),
            )
        )
        desired = [
            MACBlockDef(
                mac_address=str(r.mac_address).lower(),
                reason=r.reason or "other",
                description=r.description or "",
            )
            for r in res.scalars().all()
        ]
    if not desired and not server.mac_blocks_pushed and not server.deny_legacy_blocks:
        # #4759 — nothing applies and nothing was pushed before: reading the
        # filter list over WinRM would find nothing.
        return None
    return server, desired


async def _run_sync(force: bool = False, server_ids: list[str] | None = None) -> dict[str, Any]:
    """Sync every server that takes this sync, or only ``server_ids`` (a busy run queued again)."""
    engine = create_async_engine(
        settings.database_url, future=True, connect_args=task_connect_args()
    )
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    try:
        # #4775 — read everything the WinRM calls need, then close the session
        # before the first one. A host that answers nothing holds each call for
        # its whole timeout, and an ``idle in transaction`` session keeps
        # AccessShareLock on dhcp_server / dhcp_server_group, which a
        # migration's ALTER TABLE waits behind. Results are written by a fresh
        # session. ``expire_on_commit=False`` leaves the rows readable once
        # the session is closed.
        async with session_factory() as db:
            # #1068 — the DHCP/DNS subsystem can be switched off wholesale;
            # do no work (and open no driver connections) when it is.
            if not await is_module_enabled(db, "core.dhcp"):
                return {"status": "disabled"}
            now = datetime.now(UTC)
            # A run for named servers only is not a pass: it leaves the gate
            # and its stamp alone, so the others keep their schedule.
            ps = await db.get(PlatformSettings, 1) if server_ids is None else None
            if ps is not None:
                interval = timedelta(seconds=max(60, ps.dhcp_mac_blocks_sync_interval_seconds))
                skip = interval_skip(now, ps.dhcp_mac_blocks_sync_last_run_at, interval)
                if skip is not None and not force:
                    return skip
                ps.dhcp_mac_blocks_sync_last_run_at = now
            candidates = [
                s.id
                for s in (await db.execute(select(DHCPServer))).scalars().all()
                if _takes_mac_sync(s.driver)
                and s.server_group_id is not None
                and (server_ids is None or str(s.id) in server_ids)
            ]
            # Stamps the interval (when settings exist) and ends the transaction.
            await db.commit()

        servers_synced = 0
        total_added = 0
        total_removed = 0
        errors: list[str] = []
        busy: list[str] = []

        for server_id in candidates:
            async with deny_sync_lock(engine, server_id) as locked:
                if not locked:
                    logger.info("dhcp_mac_blocks_sync_busy", server=str(server_id))
                    busy.append(str(server_id))
                    continue
                work = await _read_work(session_factory, server_id)
                if work is None:
                    continue
                server, desired = work
                try:
                    driver = get_driver(server.driver)
                except ValueError:
                    continue

                if desired and not server.mac_blocks_pushed:
                    # Recorded before the call: a partly refused change has still
                    # pushed entries that a later unblock must remove (#6180).
                    await _record(session_factory, server, mac_blocks_pushed=True)

                try:
                    outcome = await driver.sync_mac_blocks(server, desired=desired)
                except Exception as exc:  # noqa: BLE001 — one server shouldn't poison the run
                    errors.append(f"{server.name}: {exc}")
                    seen = exc.result if isinstance(exc, MACSyncError) else None
                    changes: dict[str, Any] = {
                        "deny_filter_state": deny_state(server.deny_filter_state, seen, str(exc))
                    }
                    if seen is not None:
                        # The list was read: only what was refused is still open.
                        changes["deny_legacy_blocks"] = list(seen.legacy_pending) or None
                    await _record(session_factory, server, **changes)
                    logger.warning(
                        "dhcp_mac_blocks_sync_failed",
                        server=str(server.id),
                        driver=server.driver,
                        error=str(exc),
                    )
                    continue

                await _record(
                    session_factory,
                    server,
                    mac_blocks_pushed=bool(desired),
                    deny_filter_state=deny_state(server.deny_filter_state, outcome, None),
                    deny_legacy_blocks=list(outcome.legacy_pending) or None,
                )
                warning = other_entries_warning(server.name, outcome)
                if outcome.enabled_now and warning:
                    logger.warning("dhcp_mac_blocks_deny_list_enabled", detail=warning)
                servers_synced += 1
                total_added += outcome.added
                total_removed += outcome.removed

        return {
            "status": "ok",
            "servers_synced": servers_synced,
            "added": total_added,
            "removed": total_removed,
            "errors": errors,
            "busy": busy,
        }
    finally:
        await engine.dispose()


@celery_app.task(
    name="app.tasks.dhcp_mac_blocks.sync_dhcp_mac_blocks",
    bind=True,
    autoretry_for=(Exception,),
    retry_backoff=True,
    max_retries=2,
)
@module_gated("core.dhcp")
def sync_dhcp_mac_blocks(
    self: Any,  # noqa: ARG001
    force: bool = False,
    server_ids: list[str] | None = None,
    busy_retries: int = 0,
) -> dict[str, Any]:
    """Beat-fired entrypoint. Runs the async reconciler under asyncio.

    ``force`` (set by the MAC-block API after a write) bypasses the interval gate.
    ``server_ids`` and ``busy_retries`` are set when a run queues itself again
    for servers another sync held.
    """
    result = asyncio.run(_run_sync(force, server_ids))
    busy = result.get("busy")
    if busy:
        if busy_retries < _MAX_BUSY_RETRIES:
            sync_dhcp_mac_blocks.apply_async(
                kwargs={"force": True, "server_ids": busy, "busy_retries": busy_retries + 1},
                countdown=_BUSY_RETRY_SECONDS,
            )
        else:
            logger.warning("dhcp_mac_blocks_sync_still_busy", servers=busy)
    return result


__all__ = ["sync_dhcp_mac_blocks"]
