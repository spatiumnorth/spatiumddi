"""Periodic Fortinet FortiGate read-only reconcile (#606).

Mirrors ``panos_sync`` — 30 s beat tick, per-firewall interval gating,
platform-wide kill switch via the ``integrations.fortinet`` feature module (#2196).
Plus a ``sync_firewall_now`` task for the UI's "Sync Now" button.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.celery_app import celery_app
from app.config import settings
from app.db import task_connect_args
from app.models.fortinet import FortinetFirewall
from app.services.feature_modules import is_module_enabled
from app.services.integration_sync_failure import record_sync_crash
from app.tasks.module_gate import module_gated

logger = structlog.get_logger(__name__)


async def _run_sweep() -> dict[str, Any]:
    from app.services.fortinet.reconcile import reconcile_firewall  # noqa: PLC0415

    engine = create_async_engine(
        settings.database_url, future=True, connect_args=task_connect_args()
    )
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with session_factory() as db:
            if not await is_module_enabled(db, "integrations.fortinet"):
                return {"status": "disabled"}

            rows = (
                (
                    await db.execute(
                        select(FortinetFirewall).where(FortinetFirewall.enabled.is_(True))
                    )
                )
                .scalars()
                .all()
            )
            # Snapshot ids and re-fetch inside the loop — a per-firewall
            # rollback expires shared-session ORM objects (Proxmox #333 fix).
            firewall_ids = [r.id for r in rows]

            now = datetime.now(UTC)
            ran = 0
            skipped_interval = 0
            ok_count = 0
            err_count = 0
            errors: list[str] = []

            for firewall_id in firewall_ids:
                # Read again (#7610): the ones before it may have taken a while,
                # and it may be switched off or point somewhere else by now.
                fw = await db.get(FortinetFirewall, firewall_id, populate_existing=True)
                if fw is None or not fw.enabled:
                    continue
                if fw.last_synced_at is not None:
                    elapsed = now - fw.last_synced_at
                    if elapsed < timedelta(seconds=fw.sync_interval_seconds):
                        skipped_interval += 1
                        continue
                fw_name = fw.name  # a failed flush expires fw
                try:
                    summary = await reconcile_firewall(db, fw)
                except Exception as exc:  # noqa: BLE001 — one firewall shouldn't poison the sweep
                    err_count += 1
                    # A crash leaves the shared session in a failed
                    # transaction; roll back so the next firewall still syncs.
                    await db.rollback()
                    crash = await record_sync_crash(
                        db,
                        FortinetFirewall,
                        firewall_id,
                        resource_type="fortinet_firewall",
                        action="fortinet.reconcile",
                        exc=exc,
                    )
                    errors.append(f"{fw_name}: {crash}")
                    logger.warning(
                        "fortinet_reconcile_crash", firewall=str(firewall_id), error=str(exc)
                    )
                    continue
                ran += 1
                if summary.ok:
                    ok_count += 1
                else:
                    err_count += 1
                    if summary.error:
                        errors.append(f"{fw.name}: {summary.error}")

            return {
                "status": "ok",
                "ran": ran,
                "skipped_interval": skipped_interval,
                "ok": ok_count,
                "errors": err_count,
                "error_messages": errors[:20],
            }
    finally:
        await engine.dispose()


async def _run_one(firewall_id: str) -> dict[str, Any]:
    import uuid as _uuid  # noqa: PLC0415

    from app.services.fortinet.reconcile import reconcile_firewall  # noqa: PLC0415

    engine = create_async_engine(
        settings.database_url, future=True, connect_args=task_connect_args()
    )
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with session_factory() as db:
            fw = await db.get(FortinetFirewall, _uuid.UUID(firewall_id))
            if fw is None:
                return {"status": "not_found"}
            row_id = fw.id
            try:
                summary = await reconcile_firewall(db, fw)
            except Exception as exc:  # noqa: BLE001 — record it, don't lose it (#2141)
                await db.rollback()
                crash = await record_sync_crash(
                    db,
                    FortinetFirewall,
                    row_id,
                    resource_type="fortinet_firewall",
                    action="fortinet.reconcile",
                    exc=exc,
                )
                logger.warning("fortinet_sync_now_crash", target=str(row_id), error=crash)
                return {"status": "error", "error": crash}
            return {
                "status": "ok" if summary.ok else "error",
                "error": summary.error,
                # #2577 — what the sync released outside the target's IP space.
                "released": summary.released.as_dict(),
                "sw_version": summary.sw_version,
                "model": summary.model,
                "object_count": summary.object_count,
                "nat_rule_count": summary.nat_rule_count,
                "interface_count": summary.interface_count,
                "lease_count": summary.lease_count,
                "objects_created": summary.objects_created,
                "objects_updated": summary.objects_updated,
                "objects_deleted": summary.objects_deleted,
                "nat_created": summary.nat_created,
                "nat_updated": summary.nat_updated,
                "nat_deleted": summary.nat_deleted,
                "subnets_created": summary.subnets_created,
                "addresses_created": summary.addresses_created,
                "warnings": summary.warnings[:20],
            }
    finally:
        await engine.dispose()


@celery_app.task(name="app.tasks.fortinet_sync.sweep_fortinet_firewalls", bind=True)
@module_gated("integrations.fortinet")
def sweep_fortinet_firewalls(self: Any) -> dict[str, Any]:  # noqa: ARG001
    return asyncio.run(_run_sweep())


@celery_app.task(name="app.tasks.fortinet_sync.sync_firewall_now", bind=True)
def sync_firewall_now(self: Any, firewall_id: str) -> dict[str, Any]:  # noqa: ARG001
    return asyncio.run(_run_one(firewall_id))


__all__ = ["sweep_fortinet_firewalls", "sync_firewall_now"]
