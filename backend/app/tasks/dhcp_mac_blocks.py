"""Periodic "DHCP MAC block sync" task.

Fires every 60 s from Celery Beat and gates on
``PlatformSettings.dhcp_mac_blocks_sync_interval_seconds`` (#4759). For every agentless DHCP server
(Windows DHCP today), reconciles the server's deny filter list against
the active MAC blocks on its group. Kea servers don't need this task —
they pick up blocklist changes through the ConfigBundle + DROP class
render, not per-object writes.

A server is skipped, with no WinRM round trip, when no block applies to it
and ``DHCPServer.mac_blocks_pushed`` says nothing was ever pushed. Removing
the last block still syncs once (the flag is still set), which removes
SpatiumDDI's entries and then drops the flag. Entries somebody else added
stay, and are recorded in ``DHCPServer.deny_filter_state`` (#6180).

The task is idempotent: if the deny-list already matches the desired
set, the driver issues zero cmdlets and returns ``(0, 0)``. Runs on
every tick so expiry transitions and toggle changes propagate without
any explicit trigger from the API path.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.celery_app import celery_app
from app.config import settings
from app.db import task_connect_args
from app.drivers.dhcp import is_agentless
from app.drivers.dhcp.base import MACBlockDef, MACSyncError
from app.drivers.dhcp.registry import get_driver
from app.models.dhcp import DHCPMACBlock, DHCPServer
from app.models.settings import PlatformSettings
from app.services.dhcp.deny_filter import deny_state, other_entries_warning
from app.services.feature_modules import is_module_enabled
from app.tasks._interval_gate import interval_skip
from app.tasks.module_gate import module_gated

logger = structlog.get_logger(__name__)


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


async def _run_sync(force: bool = False) -> dict[str, Any]:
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
        work: list[tuple[DHCPServer, list[MACBlockDef]]] = []
        async with session_factory() as db:
            # #1068 — the DHCP/DNS subsystem can be switched off wholesale;
            # do no work (and open no driver connections) when it is.
            if not await is_module_enabled(db, "core.dhcp"):
                return {"status": "disabled"}
            now = datetime.now(UTC)
            ps = await db.get(PlatformSettings, 1)
            if ps is not None:
                interval = timedelta(seconds=max(60, ps.dhcp_mac_blocks_sync_interval_seconds))
                skip = interval_skip(now, ps.dhcp_mac_blocks_sync_last_run_at, interval)
                if skip is not None and not force:
                    return skip
                ps.dhcp_mac_blocks_sync_last_run_at = now
            servers = list((await db.execute(select(DHCPServer))).scalars().all())
            by_group: dict[Any, list[MACBlockDef]] = {}

            for server in servers:
                if not is_agentless(server.driver) or server.server_group_id is None:
                    continue

                # Load the group's active (enabled + not expired) blocks
                # once per group; multiple Windows DHCPs in one group all
                # consume the same set.
                gid = server.server_group_id
                if gid not in by_group:
                    res = await db.execute(
                        select(DHCPMACBlock).where(
                            DHCPMACBlock.group_id == gid,
                            DHCPMACBlock.enabled.is_(True),
                            or_(
                                DHCPMACBlock.expires_at.is_(None),
                                DHCPMACBlock.expires_at > now,
                            ),
                        )
                    )
                    by_group[gid] = [
                        MACBlockDef(
                            mac_address=str(r.mac_address).lower(),
                            reason=r.reason or "other",
                            description=r.description or "",
                        )
                        for r in res.scalars().all()
                    ]

                desired = by_group[gid]
                if not desired and not server.mac_blocks_pushed and not server.deny_legacy_blocks:
                    # #4759 — nothing applies and nothing was pushed before:
                    # reading the filter list over WinRM would find nothing.
                    continue
                work.append((server, desired))
            # Stamps the interval (when settings exist) and ends the transaction.
            await db.commit()

        servers_synced = 0
        total_added = 0
        total_removed = 0
        errors: list[str] = []

        for server, desired in work:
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
def sync_dhcp_mac_blocks(self: Any, force: bool = False) -> dict[str, Any]:  # noqa: ARG001
    """Beat-fired entrypoint. Runs the async reconciler under asyncio.

    ``force`` (set by the MAC-block API after a write) bypasses the interval gate.
    """
    return asyncio.run(_run_sync(force))


__all__ = ["sync_dhcp_mac_blocks"]
