"""How a request deletes a DHCP server: it marks it, and a worker takes it out
(#6977), as for a DNS server (:mod:`app.services.dns.server_removal`).

A ``DELETE`` of a ``dhcp_server`` row sets ``server_id`` to NULL in every line of
that server's activity log (``ON DELETE SET NULL``) and deletes its leases. In a
request that ran into the 30 s limit of a statement, and every sign-in and every
change waited with it, for the audit-chain lock the transaction had.

So a request marks its servers with :func:`mark_removing`, commits, and starts
the worker's task with :func:`start_removals`. The task
(:mod:`app.tasks.dhcp_server_removal`) detaches the log and tears the leases down
in batches, and deletes the row last. The delete of a server on the DHCP page and
the delete of an appliance both come through here, and a new way to delete a
server belongs here too.

One thing is not as in DNS. There a marked server keeps its group and its name,
and its agent cannot register until the row is gone. A DHCP group must not wait
for that: fifty thousand leases take a worker many minutes. From the mark on its
partner would be without a second server, or, worse, the pair would still be
configured while one of the two is refused. So a marked DHCP server gives its
group, its name and its agent up in the same commit. For everybody but the worker
that is what the ``DELETE`` was: the partner is on its own at once, and the agent
is answered 404. One that still runs after a delete on the DHCP page registers
again and is a new server.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection, Iterable
from datetime import UTC, datetime, timedelta

import structlog
from sqlalchemy import null, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_wake import collect_wake, dhcp_group_channel, dhcp_server_channel
from app.core.celery_dispatch import dispatch
from app.models.dhcp import DHCPServer, DHCPServerGroup
from app.services.audit_chain import lock_audit_chain

logger = structlog.get_logger(__name__)

# How long a marked server may stand before the minute sweep starts its task
# again. A removal that is still at work by then is not disturbed: the task takes
# one run at a time for a server.
REMOVAL_OVERDUE_AFTER = timedelta(minutes=5)

# How long the "server unreachable" alert leaves a marked server out. A hundred
# thousand leases with names in DNS take a worker some three hours. A server that
# is still there then is one whose removal fails every time.
REMOVAL_QUIET_FOR = timedelta(hours=6)


# No token hashes to this, and no agent process has it for its instance. During a
# rolling upgrade a replica of the release before reads a marked row as a server
# without a group, whose config has no scopes. So it answers the agent 401 for its
# token, and ends a poll that waits with a 409, and never hands it that config: the
# agent keeps the one it has and registers again on its next heartbeat.
_NOBODY = "removed"


def _name_while_removing(server: DHCPServer) -> str:
    """A name that no other server has, for a row that gives its own up."""
    mark = f" (removing {str(server.id)[:8]})"
    return server.name[: 255 - len(mark)] + mark


async def mark_removing(db: AsyncSession, servers: Collection[DHCPServer]) -> list[DHCPServer]:
    """Mark ``servers`` for removal. Returns the ones that were not marked yet.

    The caller adds its audit row, commits, and calls :func:`start_removals`. It
    reads the names it reports before this call.

    Whatever looks for a DHCP server looks by its group, its name or its agent, so
    a row that has none of them is out of the pair, out of the bundles and out of
    the way of the next server of that name, without a filter in any of those
    places. The stored credentials go too: nothing contacts the server any more.

    Takes the audit-chain lock before the servers' rows, as every audited change
    of them does (#6717), and reads the rows again under it: another request may
    have moved a server or marked it since the caller read it.
    """
    await lock_audit_chain(db)
    going = list(
        await db.scalars(
            select(DHCPServer)
            .where(
                DHCPServer.id.in_([server.id for server in servers]),
                DHCPServer.removing_at.is_(None),
            )
            .order_by(DHCPServer.id)
            .execution_options(populate_existing=True)
        )
    )
    now = datetime.now(UTC)
    for server in going:
        # Its own poll ends in a 404, its partner's in a config without it.
        collect_wake(dhcp_server_channel(server.id))
        if server.server_group_id is not None:
            collect_wake(dhcp_group_channel(server.server_group_id))
        server.removing_at = now
        server.removing_name = server.name
        server.removing_group_id = server.server_group_id
        server.name = _name_while_removing(server)
        server.server_group_id = None
        server.appliance_id = None
        server.agent_id = None
        server.agent_registered = False
        server.agent_token_hash = server.agent_instance = _NOBODY
        # What the agent said of itself last. The alerts read it.
        server.config_apply_status = server.daemon_status = None
        server.spool_status = null()  # type: ignore[assignment]
        server.duplicate_agent_last_at = None
        server.credentials_encrypted = None
    return going


async def groups_left(db: AsyncSession, servers: Iterable[DHCPServer]) -> list[str | None]:
    """The name of the group that each marked server was in, for the audit row."""
    groups = [
        (
            await db.get(DHCPServerGroup, server.removing_group_id)
            if server.removing_group_id
            else None
        )
        for server in servers
    ]
    return [group.name if group else None for group in groups]


async def start_removals(server_ids: Iterable[uuid.UUID]) -> None:
    """Start the worker's task for each marked server, after the commit.

    Never raises. The marks are committed, so there is nothing to take back when
    the broker is away: the minute sweep starts the task later
    (:func:`overdue_removals`), and so does a second delete of the server."""
    from app.tasks.dhcp_server_removal import remove_dhcp_server  # noqa: PLC0415

    for server_id in server_ids:
        try:
            await dispatch(remove_dhcp_server, str(server_id))
        except Exception:  # noqa: BLE001 - whatever the broker raises
            logger.exception("dhcp_server_removal_enqueue_failed", server_id=str(server_id))


async def overdue_removals(db: AsyncSession) -> list[uuid.UUID]:
    """The servers whose removal should be over. It takes long, or its task was
    never started, or failed on the way (a database failover) and resumes where it
    stopped."""
    before = datetime.now(UTC) - REMOVAL_OVERDUE_AFTER
    return list(
        await db.scalars(
            select(DHCPServer.id)
            .where(DHCPServer.removing_at < before)
            .order_by(DHCPServer.removing_at)
        )
    )


__all__ = [
    "REMOVAL_OVERDUE_AFTER",
    "REMOVAL_QUIET_FOR",
    "groups_left",
    "mark_removing",
    "overdue_removals",
    "start_removals",
]
