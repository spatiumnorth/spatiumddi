"""Write the scopes a DHCP import made to the servers that have no agent (#7576).

An import stores scopes, pools and reservations. A Kea member takes them on its
next sync; a Windows DHCP server or a FortiGate serves only what is written to
it. This runs after the commit, so no row or audit-chain lock is held while a
server is called, and one scope at a time, each in a session of its own.

A scope that could not be written must not read as served: it is switched off
here (unless a server reads as still serving what it had before) and named in
the result, with how to go on.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Awaitable, Callable

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.core.agent_wake import collect_wake, dhcp_group_channel
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPServer
from app.services.dhcp.server_write import direct_servers, holds, read_serving, write_scope

from .commit import CommitResult, CommitScopeResult

logger = structlog.get_logger(__name__)

#: A caller that waits for the answer gets it before a proxy gives up (60 s):
#: no scope is started after this long. A background run has no such limit.
FOREGROUND_SECONDS = 40.0
#: After this many scopes in a row failed to be written, the rest are not tried:
#: each try against a server that is down waits out a connection.
GIVE_UP_AFTER = 3


async def write_imported_scopes(
    bind: AsyncEngine,
    result: CommitResult,
    *,
    user: User,
    skip_windows: bool,
    deadline: float | None,
    on_scope: Callable[[str], Awaitable[object]] | None = None,
) -> None:
    """Write each enabled scope ``result`` made or overwrote, and note on
    ``result`` what could not be written.

    An overwritten scope that is disabled is written too where a server already
    has it, so that no reservation of before stays there. ``skip_windows``: the
    import read these scopes from a Windows server of the target group.
    """
    actor = {
        "user_id": user.id,
        "user_display_name": user.display_name,
        "auth_source": user.auth_source,
    }
    failures = 0
    for outcome in result.scopes:
        if outcome.scope_id is None or outcome.action_taken not in ("created", "overwrote"):
            continue
        async with AsyncSession(bind, expire_on_commit=False) as db:
            scope = await db.get(DHCPScope, uuid.UUID(outcome.scope_id))
            if scope is None:
                continue
            servers = await direct_servers(db, scope.group_id)
            if skip_windows:
                servers = [s for s in servers if s.driver != "windows_dhcp"]
            if not servers:
                return
            overwrote = outcome.action_taken == "overwrote"
            if not scope.is_active and not (
                overwrote and await holds(db, scope, skip_windows=skip_windows)
            ):
                continue
            names = ", ".join(s.name for s in servers)
            if scope.address_family == "ipv6":
                if not await _has_kea(db, scope.group_id):
                    await _report(
                        db,
                        result,
                        outcome,
                        scope,
                        actor,
                        f"not written to {names}: SpatiumDDI writes only DHCPv4 scopes there.",
                        skip_windows=skip_windows,
                        how="Put DHCPv6 scopes in a group with a Kea server.",
                    )
                continue
            reason = None
            if failures >= GIVE_UP_AFTER:
                reason = f"the {GIVE_UP_AFTER} scopes before it could not be written"
            elif deadline is not None and time.monotonic() > deadline:
                reason = "the import had no time left for it"
            if reason is None:
                if on_scope is not None:
                    await on_scope(outcome.subnet_cidr)
                try:
                    await write_scope(
                        db, scope, stale_macs=outcome.stale_macs, skip_windows=skip_windows
                    )
                    await db.commit()
                    failures = 0
                    collect_wake(dhcp_group_channel(scope.group_id))
                    continue
                except Exception as exc:  # noqa: BLE001 — reported per scope
                    failures += 1
                    reason = str(getattr(exc, "detail", None) or exc)[:600]
                    logger.warning(
                        "dhcp_import_scope_not_written", scope=outcome.scope_id, error=reason
                    )
                    await db.rollback()
                    await db.refresh(scope)
            how = "Once the server can take it, switch the scope on in Edit Scope, which writes it."
            if overwrote:
                how += (
                    " Then run this import again with Overwrite, so that the reservations are "
                    "written and the old ones removed. Run no lease sync of that server before."
                )
            await _report(
                db,
                result,
                outcome,
                scope,
                actor,
                f"not written to {names}: {reason.rstrip('.')}.",
                skip_windows=skip_windows,
                how=how,
                read=failures < GIVE_UP_AFTER,
            )


async def _has_kea(db: AsyncSession, group_id: uuid.UUID) -> bool:
    found = await db.scalar(
        select(DHCPServer.id)
        .where(DHCPServer.server_group_id == group_id, DHCPServer.driver == "kea")
        .limit(1)
    )
    return found is not None


async def _report(
    db: AsyncSession,
    result: CommitResult,
    outcome: CommitScopeResult,
    scope: DHCPScope,
    actor: dict,
    what: str,
    *,
    skip_windows: bool,
    how: str,
    read: bool = True,
) -> None:
    """Say on the result that ``scope`` was not written, and switch it off
    unless a server reads as serving it."""
    serving: list[str] = []
    if read and scope.address_family != "ipv6":
        serving = (await read_serving(db, scope, skip_windows=skip_windows)).serving
    if not scope.is_active:
        state = "The scope is switched off here."
    elif serving:
        state = f"{', '.join(serving)} still serves it with what it had before."
        how = (
            "Run this import again with Overwrite once the server takes it; a lease sync of "
            "that server before then puts its reservations back here."
        )
    else:
        scope.is_active = False
        db.add(
            AuditLog(
                **actor,
                action="update",
                resource_type="dhcp_scope",
                resource_id=str(scope.id),
                resource_display=outcome.subnet_cidr,
                result="error",
                new_value={"is_active": False, "reason": f"{what}"},
            )
        )
        await db.commit()
        collect_wake(dhcp_group_channel(scope.group_id))
        state = "The scope was left switched off."
    outcome.is_active = scope.is_active
    outcome.error = f"{what[0].upper()}{what[1:]} {state} {how}"
    result.warnings.append(f"{outcome.subnet_cidr}: {what} {state} {how}")
