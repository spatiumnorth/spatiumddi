"""Remove a DHCP server in the worker, not in the request that deletes it (#6977).

``DELETE /dhcp/servers/{id}`` and the delete of an appliance used to delete the
row themselves: Postgres then sets ``server_id`` to NULL in every line of the
server's activity log and deletes its leases, in one statement, while the request
holds the audit-chain lock. They mark the row now
(:mod:`app.services.dhcp.server_removal`) and start this task, as for a DNS server
(:mod:`app.tasks.dns_server_removal`). It works in bounded batches, each its own
transaction, and never holds the audit-chain lock for longer than one row:

1. The server's id is taken out of every log forwarding filter (#5219).
2. **The activity log** (``dhcp_log_entry``) is detached, not deleted: it records
   what clients asked, so it outlives the server under the server's name, and the
   retention prune ages it out.
3. **The leases** are torn down with their IPAM mirrors and DNS names
   (``tear_down_server_leases``). After the log, which gives a server whose agent
   still runs some time to come back and to keep its clients' names.
4. **Operational rows** (lease history, metrics, queued ops, the stored bundle) are
   deleted, as the cascade deleted them.
5. The server's row goes last.

Idempotent (non-negotiable #9): every step selects what is *left* for the server,
so a retry resumes where the last run stopped, and a server that is already gone
is a no-op. A task that was never started, or that failed on the way, is started
again by the minute sweep (``app.tasks.dhcp_health.check_all_dhcp_servers_health``).
"""

from __future__ import annotations

import asyncio
import uuid
from collections import Counter
from typing import Any

import structlog
from sqlalchemy import delete, exists, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.celery_app import celery_app
from app.config import settings
from app.db import task_session
from app.models.dhcp import DHCPLease, DHCPServer
from app.services.dhcp.lease_cleanup import tear_down_server_leases
from app.services.log_stream_forward import prune_filter_ids

logger = structlog.get_logger(__name__)

BATCH_SIZE = 5000

# Postgres advisory-lock namespace for a server's removal (two-int form).
_REMOVAL_LOCK_CLASS = 0x44485352  # "DHSR"

# Tables whose rows go with the server. Fixed names, never user input.
OPERATIONAL_TABLES = (
    "dhcp_lease_history",
    "dhcp_metric_sample",
    "dhcp_discover_rate",
    "dhcp_config_op",
    "dhcp_agent_bundle",
    "dhcp_failover_relationship",
    "dhcp_server_scope_state",
)


async def _in_batches(db: AsyncSession, statement: str, batch: int, **values: Any) -> int:
    """Run ``statement`` for ``batch`` rows at a time until none is left."""
    total = 0
    while True:
        res = await db.execute(text(statement), {"n": batch, **values})
        await db.commit()
        n = int(res.rowcount or 0)
        total += n
        if n < batch:
            return total


async def _take_rows_out(
    db: AsyncSession, server_id: uuid.UUID, name: str, batch: int
) -> dict[str, int]:
    """Take out everything that points at the server, and commit each batch."""
    log = await _in_batches(
        db,
        "UPDATE dhcp_log_entry SET server_id = NULL, "
        "server_name = COALESCE(server_name, :name) WHERE ctid IN "
        "(SELECT ctid FROM dhcp_log_entry WHERE server_id = :sid LIMIT :n)",
        batch,
        sid=server_id,
        name=name,
    )
    leases, addresses = await tear_down_server_leases(db, server_id)
    rows = {"dhcp_log_entry": log, "dhcp_lease": leases, "ip_address": addresses}
    for table in OPERATIONAL_TABLES:
        rows[table] = await _in_batches(
            db,
            f"DELETE FROM {table} WHERE ctid IN "  # noqa: S608 - fixed table names
            f"(SELECT ctid FROM {table} WHERE server_id = :sid LIMIT :n)",
            batch,
            sid=server_id,
        )
    return rows


async def remove_server_with_session(
    db: AsyncSession, server_id: uuid.UUID, *, batch_size: int = BATCH_SIZE
) -> dict[str, Any]:
    """Finish a requested server removal against an explicit session."""
    marks = select(DHCPServer.removing_at, DHCPServer.removing_name)
    found = (await db.execute(marks.where(DHCPServer.id == server_id))).one_or_none()
    if found is None:
        return {"status": "gone"}
    if found.removing_at is None:
        # Only a delete marks a server; never remove an unmarked one.
        return {"status": "not_removing"}
    name = found.removing_name
    # Commits before the first batch: it writes an audit row.
    await prune_filter_ids(db, "dhcp_server_ids", [server_id], deleted=name)  # #5219
    await db.commit()
    rows: Counter[str] = Counter()
    while True:
        rows.update(await _take_rows_out(db, server_id, name, batch_size))
        # A report that the server sent before it was marked may still be writing
        # leases. It holds the server's row, so with that row locked they are all
        # there to be seen. They are taken out as well: the cascade would leave
        # their addresses and their names in DNS behind.
        await db.execute(select(DHCPServer.id).where(DHCPServer.id == server_id).with_for_update())
        if not await db.scalar(select(exists().where(DHCPLease.server_id == server_id))):
            break
        await db.rollback()
    await db.execute(delete(DHCPServer).where(DHCPServer.id == server_id))
    await db.commit()
    return {"status": "removed", "rows": dict(rows)}


async def _run(server_id: uuid.UUID) -> dict[str, Any]:
    async with task_session(command_timeout=settings.task_db_long_command_timeout) as db:
        # One run at a time for a server: the sweep starts a removal again that
        # takes long, and so does a second delete. A SESSION-level advisory lock, as
        # for a DNS server: it outlives the commits, and goes with the connection,
        # which ends with the run or with the worker.
        if not await db.scalar(
            text("SELECT pg_try_advisory_lock(:cls, hashtext(:id))"),
            {"cls": _REMOVAL_LOCK_CLASS, "id": str(server_id)},
        ):
            return {"status": "running"}
        return await remove_server_with_session(db, server_id)


@celery_app.task(name="app.tasks.dhcp_server_removal.remove_dhcp_server")
def remove_dhcp_server(server_id: str) -> dict[str, Any]:
    result = asyncio.run(_run(uuid.UUID(server_id)))
    logger.info("dhcp_server_removal", server_id=server_id, **result)
    return result
