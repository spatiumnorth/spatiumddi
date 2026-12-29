"""How a request deletes a DNS server: it marks it, and a worker takes it out
(#4173, #6943).

A ``DELETE`` of a ``dns_server`` row sets ``server_id`` to NULL in every logged
query of that server (``ON DELETE SET NULL``), and a day's query log is millions
of rows. In a request that ran into the 30 s limit of a statement, and whoever
needed a lock the transaction had waited with it.

So a request marks its servers with :func:`mark_removing`, commits, and starts
the worker's task with :func:`start_removals`. The task
(:mod:`app.tasks.dns_server_removal`) detaches the log in batches and deletes the
row last. Meanwhile the DNS page lists the server as "Removing…" and its agent is
refused. The delete of a server on the DNS page and the delete of an appliance
both come through here. The second one kept a ``DELETE`` of its own after #4173,
which is how #6943 came about: a new way to delete a server belongs here too.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection, Iterable
from datetime import UTC, datetime, timedelta

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_wake import collect_wake, dns_group_channel, dns_server_channel
from app.core.celery_dispatch import dispatch
from app.models.dns import DNSServer
from app.services.dns.record_ops import primary_candidate

logger = structlog.get_logger(__name__)

# How long a marked server may stand before the minute sweep starts its task
# again. A removal that is still at work by then is not disturbed: the task takes
# one run at a time for a server.
REMOVAL_OVERDUE_AFTER = timedelta(minutes=5)

# How long the "server unreachable" alert leaves a marked server out. Its agent is
# refused on purpose, and some 100 million logged queries take an hour. A server
# that is still there then is one whose removal fails every time.
REMOVAL_QUIET_FOR = timedelta(hours=1)


async def mark_removing(db: AsyncSession, servers: Collection[DNSServer]) -> list[DNSServer]:
    """Mark ``servers`` for removal, and give each group that loses its primary
    with them another one (#2276). Returns the new primaries.

    The caller adds its audit row, commits, and calls :func:`start_removals`.
    From that commit on no election picks a marked server, no record change is
    queued for it, and its agent is refused. The primary flag goes too: the row
    outlives the request, and a group must not have two. A server that is marked
    already keeps its first mark.

    Everything is read before anything is written, so all of it goes out in the
    caller's one flush, which takes the audit-chain lock before the servers' rows,
    as every other audited change of them does (#6855). A caller that still reads
    before it has added its audit row does so under ``db.no_autoflush``.
    """
    going = [server for server in servers if server.removing_at is None]
    ids = {server.id for server in going}
    successors = []
    for group_id in sorted({server.group_id for server in going if server.is_primary}):
        # Without all of ``going``, not only the primary: an appliance can have two
        # servers in one group, and the second may be next in line.
        successor = await primary_candidate(db, group_id, exclude_ids=ids)
        if successor is not None:
            successors.append(successor)
    now = datetime.now(UTC)
    for server in going:
        server.is_primary = False
        server.removing_at = now
        collect_wake(dns_server_channel(server.id), dns_group_channel(server.group_id))
    for successor in successors:
        successor.is_primary = True
    return successors


async def start_removals(server_ids: Iterable[uuid.UUID]) -> None:
    """Start the worker's task for each marked server, after the commit.

    Never raises. The marks are committed, so there is nothing to take back when
    the broker is away: the minute sweep starts the task later
    (:func:`overdue_removals`), and so does deleting the server on the DNS page
    again."""
    from app.tasks.dns_server_removal import remove_dns_server  # noqa: PLC0415

    for server_id in server_ids:
        try:
            await dispatch(remove_dns_server, str(server_id))
        except Exception:  # noqa: BLE001 - whatever the broker raises
            logger.exception("dns_server_removal_enqueue_failed", server_id=str(server_id))


async def overdue_removals(db: AsyncSession) -> list[uuid.UUID]:
    """The servers whose removal should be over. It takes long, or its task was
    never started, or failed on the way (a database failover) and resumes where it
    stopped."""
    before = datetime.now(UTC) - REMOVAL_OVERDUE_AFTER
    return list(
        await db.scalars(
            select(DNSServer.id)
            .where(DNSServer.removing_at < before)
            .order_by(DNSServer.removing_at)
        )
    )


__all__ = [
    "REMOVAL_OVERDUE_AFTER",
    "REMOVAL_QUIET_FOR",
    "mark_removing",
    "overdue_removals",
    "start_removals",
]
