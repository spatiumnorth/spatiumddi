"""The switch itself, and its reversal — Phase 3c of the cutover (issue #756).

Everything up to here is reversible bookkeeping. This module is the moment the
migration becomes visible to clients, so it is deliberately the smallest,
least clever code in the package:

* **It re-derives the blocker set before it does anything.** A parity report or
  a readiness check from twenty minutes ago is a claim about the past. The
  blockers are recomputed against live state and a ``severity == "block"``
  entry refuses the switch outright, ``force`` or not. That refusal is the
  whole reason the package exists — the headline hazard is cutting over an
  AD-integrated zone whose dynamic updates are "Secure only", because GSS-TSIG
  is unimplemented (#444) and a domain controller that cannot re-register its
  SRV records turns a DNS migration into a domain outage.
* **DHCP is switched in one order and only that order.** The Windows scope is
  deactivated *first*, then the managed scope is activated. Two DHCP servers
  answering for one subnet hand out conflicting addresses within seconds, so a
  window where both are live is worse than a window where neither is. If the
  managed side then fails to come up, the Windows scope is put back.
* **A server SpatiumDDI writes itself is written, not assumed** (#7574). A
  Windows or FortiGate member of the target group has no agent: the switch and
  the way back write the scope to it (``services.dhcp.server_write``), and the
  old server is switched on again only once the new one reads switched off.
* **The commit is sequenced by this module, not by the caller.** Both DHCP
  paths pair an irreversible WinRM call with a database write, so *where* the
  transaction commits relative to that call decides what a crash leaves behind.
  The router hands in a ``finalize`` callable (write the audit row, commit) and
  this module decides when to invoke it — see ``_cutover_dhcp`` /
  ``_rollback_dhcp``. Committing at the wrong point is how a failed transaction
  ends with both servers answering, which is the one outcome the ordering above
  exists to prevent. Whatever the plan is to keep (stage, time, timeline event)
  is staged *before* a commit: nothing after the last commit is stored (#6986).
* **A failed DHCP switch is recorded, and says who serves.** The router also
  hands in ``on_failure`` (timeline event + audit row, commit); it is called
  once the managed scope and the item describe what is really serving (#7001).
* **DNS is not switched here at all.** There is no server-side flag we own:
  which server answers for a zone is decided by the delegation at the parent
  (or by what the resolvers forward to), and both live outside SpatiumDDI. So
  the DNS path records the transition and returns the instructions. It never
  touches the Windows zone — deleting or disabling the old zone before the
  delegation has actually moved removes the thing that is still serving.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

import structlog
from fastapi import HTTPException
from sqlalchemy import or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_wake import collect_wake, dhcp_group_channel, flush_collected_wakes
from app.drivers._winrm import ps_error_text
from app.drivers.dhcp.windows import WindowsDHCPReadOnlyDriver
from app.models.auth import User
from app.models.cutover import CutoverEvent, CutoverItem, CutoverPlan
from app.models.dhcp import DHCPLease, DHCPScope, DHCPServer
from app.models.dns import DNSZone
from app.services.cutover.canonical import BLOCKER_POOL_CLASS_UNAVAILABLE, Blocker, blocking
from app.services.dhcp.server_write import (
    Serving,
    direct_servers,
    read_serving,
    switch_off,
    write_scope,
)
from app.services.dhcp.windows_write_mark import note_writing, writing_now
from app.services.dhcp.windows_writethrough import WindowsPushError
from app.services.dhcp_import.options import normalise_mac

logger = structlog.get_logger(__name__)

__all__ = ["CutoverBlocked", "CutoverBusy", "execute_cutover", "execute_rollback"]

#: Advisory-lock namespace: one DHCP switch or way back per managed scope.
CUTOVER_SWITCH_NS = 0x43555456

#: ``(summary, detail)`` of a switch that failed; the router stores both.
FailureReport = Callable[[str, dict[str, Any]], Awaitable[None]]


class CutoverBlocked(ValueError):
    """Raised when readiness refuses the switch. The router maps this to 409.

    ``blockers`` carries the offending entries so the response can render them
    verbatim — every :class:`~app.services.cutover.canonical.Blocker` message is
    written to state the fix, and a bare "not ready" would throw that away.
    """

    def __init__(self, message: str, blockers: list[Blocker]) -> None:
        super().__init__(message)
        self.blockers = blockers

    def as_dict(self) -> dict[str, Any]:
        return {"error": str(self), "blockers": [b.as_dict() for b in self.blockers]}


class CutoverBusy(Exception):
    """Another switch or way back of the same scope is still running."""


# ── shared helpers ────────────────────────────────────────────────────


@asynccontextmanager
async def _one_switch_at_a_time(
    db: AsyncSession, *, plan: CutoverPlan, item: CutoverItem
) -> AsyncIterator[None]:
    """Refuse a second switch / way back of one DHCP scope while one runs.

    A switch and a way back interleaved end with both servers answering. The
    lock is held on a session of its own, because the switch commits (more than
    once on the way back) and a transaction lock ends with its transaction.
    It never waits.
    """
    if item.kind != "dhcp_scope" or item.scope_id is None:
        yield
        return
    async with AsyncSession(db.bind) as holder:
        got = await holder.scalar(
            text("SELECT pg_try_advisory_xact_lock(:ns, hashtext(:key))"),
            {"ns": CUTOVER_SWITCH_NS, "key": str(item.scope_id)},
        )
        if not got:
            raise CutoverBusy(
                f"Another switch or way back of {item.source_ref} is still running. "
                "Wait for it to finish, then reload the plan."
            )
        # The rows were read before the lock was held.
        await db.refresh(plan)
        await db.refresh(item)
        yield


def _error_text(exc: Exception) -> str:
    """What the failed call said, fit to show (no script, no credentials)."""
    return (ps_error_text(str(exc), 600) or type(exc).__name__).rstrip(". ")


async def _windows_reports_active(server: DHCPServer, scope_id: str) -> bool | None:
    """The Windows scope's state after a refused or lost state change.

    ``None`` when it cannot be read. An account that may not change the scope
    can usually still read it, and a lost answer does not say whether the
    change was applied.
    """
    from app.services.cutover.readiness import _pull_source_scope  # noqa: PLC0415

    source, _error = await _pull_source_scope(server, scope_id, "")
    return None if source is None else bool(source.get("is_active"))


async def _report_failure(
    on_failure: FailureReport | None, summary: str, detail: dict[str, Any]
) -> None:
    """Store a failed attempt. Never masks the failure it is reporting."""
    if on_failure is None:
        return
    try:
        await on_failure(summary, detail)
    except Exception as exc:  # noqa: BLE001 — report, never mask the original
        logger.error("cutover_failure_not_recorded", summary=summary, error=str(exc))


async def _require_scope(db: AsyncSession, item: CutoverItem) -> DHCPScope:
    if item.scope_id is None:
        raise ValueError(
            f"Cutover item {item.source_ref!r} is not linked to a managed DHCP scope. "
            "Import or create the scope in the plan's target group and run Discover to link "
            "it before cutting over."
        )
    scope = await db.get(DHCPScope, item.scope_id)
    if scope is None:
        raise ValueError(
            f"The managed DHCP scope for {item.source_ref!r} no longer exists. "
            "Create it again in the plan's target group and run Discover."
        )
    return scope


async def _require_zone(db: AsyncSession, item: CutoverItem) -> DNSZone:
    if item.zone_id is None:
        raise ValueError(
            f"Cutover item {item.source_ref!r} is not linked to a managed DNS zone. "
            "Import or create the zone in the plan's target group and run Discover to link "
            "it before cutting over."
        )
    zone = await db.get(DNSZone, item.zone_id)
    if zone is None:
        raise ValueError(
            f"The managed DNS zone for {item.source_ref!r} no longer exists. "
            "Create it again in the plan's target group and run Discover."
        )
    return zone


async def _require_source_dhcp_server(db: AsyncSession, plan: CutoverPlan) -> DHCPServer:
    if plan.source_dhcp_server_id is None:
        raise ValueError(
            "This plan has no source Windows DHCP server set, so there is nothing to deactivate. "
            "Set it on the plan before cutting a DHCP scope over."
        )
    server = await db.get(DHCPServer, plan.source_dhcp_server_id)
    if server is None:
        raise ValueError("The plan's source Windows DHCP server row no longer exists.")
    if server.driver != "windows_dhcp":
        raise ValueError(
            f"Source DHCP server {server.name!r} uses the {server.driver!r} driver. "
            "The cutover switch only drives Windows DHCP."
        )
    return server


def _record_event(
    db: AsyncSession,
    *,
    plan: CutoverPlan,
    item: CutoverItem,
    kind: str,
    summary: str,
    detail: dict[str, Any],
    current_user: User,
) -> CutoverEvent:
    """Append one timeline row. Not committed — the router owns the transaction."""
    event = CutoverEvent(
        plan_id=plan.id,
        item_id=item.id,
        at=datetime.now(UTC),
        kind=kind,
        summary=ps_error_text(summary, 512),
        detail=detail,
        user_id=current_user.id,
        user_display_name=current_user.display_name,
    )
    db.add(event)
    return event


def _dns_switch_instructions(zone: DNSZone) -> list[str]:
    """The operator-side steps that actually move DNS traffic.

    Generated here rather than pulled from :mod:`app.services.cutover.runbook`
    because these are per-item and returned inline with the switch result; the
    runbook renders the whole plan as a document.
    """
    name = zone.name.rstrip(".")
    return [
        f"Repoint the delegation for {name}: update the NS records at the parent zone "
        "(or at the registrar, for a public zone) to the SpatiumDDI-managed name servers.",
        f"If {name} is only resolved internally, update the conditional forwarder / stub zone "
        "on every recursive resolver that currently forwards it to the Windows server.",
        "Update any DHCP option 6 (dns-servers) values that still hand clients the Windows "
        "server's address, and any statically-configured resolvers.",
        f"Leave the Windows zone in place and serving. It is the fallback until the "
        f"{zone.ttl}s TTL has expired everywhere and the new answers are confirmed.",
        "Confirm with the shadow comparison and a spot-check from an external resolver "
        "before ticking the decommission checklist.",
    ]


def _dns_rollback_instructions(zone: DNSZone) -> list[str]:
    name = zone.name.rstrip(".")
    return [
        f"Revert the delegation for {name} to the Windows name servers at the parent zone "
        "(or at the registrar).",
        "Revert the conditional forwarder / stub zone on every recursive resolver you changed.",
        "Revert any DHCP option 6 (dns-servers) values changed for the switch.",
        f"If you lowered the TTLs of {name} on the Windows server, put them back with the "
        "restore script of the runbook, unless you will try the switch again soon.",
    ]


# ── the switch ────────────────────────────────────────────────────────


async def execute_cutover(
    db: AsyncSession,
    *,
    plan: CutoverPlan,
    item: CutoverItem,
    current_user: User,
    force: bool = False,
    #: Called once the module has reached the point where the transaction is
    #: safe to seal — writes the audit row and commits. Sequencing it is this
    #: module's job, not the caller's; see the module docstring.
    finalize: Callable[[], Awaitable[None]] | None = None,
    on_failure: FailureReport | None = None,
) -> dict[str, Any]:
    """Cut one item over from Windows to SpatiumDDI.

    Blockers are **re-evaluated against live state** first (via
    :func:`app.services.cutover.readiness.refresh_blockers`, which also persists
    them onto the item). Any blocker with ``severity == "block"`` raises
    :class:`CutoverBlocked` and the switch does not happen.

    ``force=True`` acknowledges the ``severity == "warn"`` entries and nothing
    else. It can **never** bypass a ``block`` — most importantly not
    ``ad_secure_dynamic_update``, which is refused because GSS-TSIG is
    unimplemented (#444) and cutting such a zone over breaks AD's own dynamic
    registration. There is no flag, anywhere, that turns that refusal off.

    Writes no ``AuditLog`` row and commits only through ``finalize`` — the
    calling router owns the audit trail. A :class:`CutoverEvent` *is* appended
    here, because the timeline entry describes what this function did (including
    a compensating rollback the router cannot see).

    Raises :class:`CutoverBusy` while another switch of the scope runs, and
    ``WindowsPushError`` (502) when Windows does not deactivate its scope.
    """
    async with _one_switch_at_a_time(db, plan=plan, item=item):
        return await _checked_cutover(
            db,
            plan=plan,
            item=item,
            current_user=current_user,
            force=force,
            finalize=finalize,
            on_failure=on_failure,
        )


async def _checked_cutover(
    db: AsyncSession,
    *,
    plan: CutoverPlan,
    item: CutoverItem,
    current_user: User,
    force: bool,
    finalize: Callable[[], Awaitable[None]] | None,
    on_failure: FailureReport | None,
) -> dict[str, Any]:
    from app.services.cutover.readiness import refresh_blockers  # noqa: PLC0415

    blockers = await refresh_blockers(db, plan=plan, item=item)
    hard = blocking(blockers)
    if hard:
        raise CutoverBlocked(
            f"{item.source_ref} is not ready to cut over: "
            + "; ".join(b.message for b in hard[:3]),
            hard,
        )
    warnings = [b for b in blockers if b.severity == "warn"]
    if warnings and not force:
        raise CutoverBlocked(
            f"{item.source_ref} has {len(warnings)} warning(s) that must be acknowledged: "
            + "; ".join(b.message for b in warnings[:3]),
            warnings,
        )

    if item.kind == "dhcp_scope":
        return await _cutover_dhcp(
            db,
            plan=plan,
            item=item,
            current_user=current_user,
            acknowledged=warnings,
            finalize=finalize,
            on_failure=on_failure,
        )
    if item.kind == "dns_zone":
        return await _cutover_dns(
            db,
            plan=plan,
            item=item,
            current_user=current_user,
            acknowledged=warnings,
            finalize=finalize,
        )
    raise ValueError(f"Unsupported cutover item kind {item.kind!r}")


async def _cutover_dhcp(
    db: AsyncSession,
    *,
    plan: CutoverPlan,
    item: CutoverItem,
    current_user: User,
    acknowledged: list[Blocker],
    finalize: Callable[[], Awaitable[None]] | None = None,
    on_failure: FailureReport | None = None,
) -> dict[str, Any]:
    """Deactivate the Windows scope, then activate the managed one.

    The order is the entire point. Between the two steps the subnet has *no*
    DHCP server, which costs renewing clients nothing (they hold their lease
    until half its lifetime elapses) and is measured in the seconds one WinRM
    round-trip takes. The reverse order would leave both servers answering,
    which hands two clients the same address.
    """
    scope = await _require_scope(db, item)
    source_server = await _require_source_dhcp_server(db, plan)
    driver = WindowsDHCPReadOnlyDriver()
    actions: list[str] = []
    # Already on: the switch was made before (a plan switched on 1.1.0 / 1.1.1
    # still shows the stage before, #6986). Nothing to activate, and nothing to
    # give back to Windows if storing it fails.
    managed_was_active = scope.is_active
    before = (item.stage, item.cut_over_at, item.rolled_back_at)
    ref, server_name = item.source_ref, source_server.name
    ids = {"plan_id": str(plan.id), "item_id": str(item.id), "scope_id": ref}

    # #4376 — re-check at the point of no return: the preflight verdict can be
    # stale, and once Windows is down a refusal here would leave the subnet
    # with no DHCP at all.
    from app.api.v1.dhcp.pools import scope_activation_class_problems  # noqa: PLC0415

    problems = [] if managed_was_active else await scope_activation_class_problems(db, scope)
    if problems:
        raise CutoverBlocked(
            f"{item.source_ref} is not ready to cut over: the managed scope cannot be "
            f"activated: {problems[0]}",
            [Blocker(BLOCKER_POOL_CLASS_UNAVAILABLE, "block", msg) for msg in problems],
        )

    # The members of the target group that have to be written (#7574). One that
    # cannot be read now would not take the scope: refused while Windows still
    # serves.
    targets = [s.name for s in await direct_servers(db, scope.group_id)]
    if targets and not managed_was_active:
        before_switch = await read_serving(db, scope)
        if before_switch.unknown:
            state = (
                f"Nothing was changed: {'; '.join(before_switch.unknown)}. The Windows scope "
                "was not deactivated. Run Cut over again once the server can be read."
            )
            await _report_failure(
                on_failure,
                f"Cutover of {ref} failed: a server of the target group could not be read.",
                {"error": state, "state": state},
            )
            raise HTTPException(status_code=502, detail=state)

    await note_writing(db, [source_server])  # #7443, until the commit below
    try:
        await driver.set_scope_state(source_server, ref, active=False)
    except Exception as exc:
        said = f"{server_name}: {_error_text(exc)}."
        windows_active = await _windows_reports_active(source_server, ref)
        if managed_was_active:
            state = "SpatiumDDI's scope was active already and still is."
            if windows_active:
                state += (
                    " The Windows scope reads active too, so both may be answering: "
                    "deactivate one of them."
                )
        elif windows_active:
            state = (
                "The Windows scope is still active and serving; SpatiumDDI's scope was "
                "not activated."
            )
        elif windows_active is None:
            state = (
                "SpatiumDDI's scope was not activated. The Windows scope could not be read "
                "afterwards: check it on the server, then run Cut over again."
            )
        else:
            state = (
                "Windows now reports its scope inactive and SpatiumDDI's scope was not "
                "activated, so neither may be serving: run Cut over again."
            )
        await _report_failure(
            on_failure,
            f"Cutover of {ref} failed: {server_name} did not deactivate the scope. {state}",
            {"error": said, "state": state},
        )
        if isinstance(exc, ValueError):
            raise
        raise WindowsPushError(f"{said} {state}") from exc
    actions.append(f"Deactivated scope {ref} on {server_name}")
    logger.info("cutover_dhcp_source_deactivated", server=server_name, **ids)

    try:
        if not managed_was_active:
            scope.is_active = True
            await db.flush()
            collect_wake(dhcp_group_channel(scope.group_id))
            actions.append(f"Activated the managed scope for {scope.id} in SpatiumDDI")
        else:
            actions.append("The managed scope was already active in SpatiumDDI")
        # Also when it was active already: a switch made before #7574 never
        # reached such a server.
        if written := await write_scope(db, scope):
            actions.append(
                f"Wrote the scope, with its pools and reservations, to {', '.join(written)}"
            )

        now = datetime.now(UTC)
        item.stage = "cut_over"
        item.cut_over_at = now
        item.rolled_back_at = None

        result: dict[str, Any] = {
            "kind": item.kind,
            "source_ref": ref,
            "stage": item.stage,
            "cut_over_at": now.isoformat(),
            "actions": actions,
            "instructions": [
                "Watch the DHCP activity log for the first renewals landing on the managed "
                "server.",
                "Leave the Windows scope deactivated (not deleted) until the longest lease has "
                "expired — deactivated is what makes the rollback a single call.",
            ],
            "recovery_estimate_seconds": scope.lease_time,
            "acknowledged_warnings": [b.as_dict() for b in acknowledged],
        }
        _record_event(
            db,
            plan=plan,
            item=item,
            kind="cutover",
            summary=(
                f"Recorded the cutover of DHCP scope {ref}: already inactive on "
                f"{server_name} and active in SpatiumDDI"
                if managed_was_active
                else f"Cut DHCP scope {ref} over: deactivated on {server_name}, "
                "activated in SpatiumDDI"
            ),
            detail=result,
            current_user=current_user,
        )
        # Commit here, inside the guard, with the stage and the event in it. The
        # Windows scope is already down; if sealing the managed scope's
        # activation fails, the database rolls back to "managed inactive" while
        # the subnet has no DHCP at all — so the compensation below has to cover
        # a failed commit exactly as it covers a failed flush.
        if finalize is not None:
            await finalize()
    except Exception as exc:
        # Compensate: the Windows scope is already down and the managed one did
        # not come up, so the subnet currently has no DHCP at all. Put the old
        # server back before surfacing the failure. Best-effort — if the
        # compensation itself fails there is nothing further we can do from
        # here, and the original error is the one worth reporting.
        restored = False
        left = Serving()
        refs = scope.provider_refs
        if targets:
            # The new server goes off before the old one comes on. The failed
            # transaction goes first; what a FortiGate push claimed is kept.
            nothing_written = bool(getattr(exc, "nothing_written", False))
            try:
                await db.rollback()
                for row in (plan, item, scope, current_user, source_server):
                    await db.refresh(row)
                if not managed_was_active:
                    scope.provider_refs = refs
                    left, _off = await switch_off(db, scope, skip_windows=nothing_written)
                    refs = scope.provider_refs
            except Exception as off_exc:  # noqa: BLE001 — unknown is not off
                left.unknown.append(_error_text(off_exc))
                logger.error("cutover_dhcp_target_off_failed", error=str(off_exc), **ids)
        if not managed_was_active and left.confirmed_off:
            try:
                # #7443 — the transaction that noted the write may have failed.
                async with writing_now(db, [source_server]):
                    await driver.set_scope_state(source_server, ref, active=True)
                restored = True
                logger.warning(
                    "cutover_dhcp_compensated",
                    detail="managed scope activation failed; Windows scope re-activated",
                    **ids,
                )
            except Exception as comp_exc:  # noqa: BLE001 — report, never mask the original
                logger.error(
                    "cutover_dhcp_compensation_failed",
                    error=str(comp_exc),
                    detail="subnet may currently have NO active DHCP server — re-activate by hand",
                    **ids,
                )
        if managed_was_active:
            state = "SpatiumDDI's scope was active already and still is."
            if targets:
                state += (
                    f" It was not written to {', '.join(targets)}: check that the subnet is "
                    "served there, and run Cut over again."
                )
        elif restored:
            state = "The Windows scope was activated again and serves the subnet."
        elif not left.confirmed_off:
            state = (
                f"The Windows scope was left off, because {left.text()}: two servers must not "
                f"answer for one subnet. Check {', '.join(targets)}; with the scope off there, "
                f"activate it on {server_name}."
            )
        else:
            state = (
                "The Windows scope could not be activated again: the subnet may have no "
                "active DHCP server."
            )
        if on_failure is not None:
            try:
                await db.rollback()
                for row in (plan, item, scope, current_user):
                    await db.refresh(row)
                if targets:
                    scope.provider_refs = refs
                # A commit can land and still report failure. Windows serves
                # again, so the managed side must not.
                if restored:
                    if scope.is_active:
                        scope.is_active = False
                        collect_wake(dhcp_group_channel(scope.group_id))
                    item.stage, item.cut_over_at, item.rolled_back_at = before
                await _report_failure(
                    on_failure,
                    (
                        f"Cutover of {ref} failed. {state}"
                        if targets
                        else f"Cutover of {ref} failed while storing it. {state}"
                    ),
                    {"error": _error_text(exc), "state": state},
                )
                await flush_collected_wakes()
            except Exception as record_exc:  # noqa: BLE001 — never mask the original
                logger.error("cutover_failure_not_recorded", error=str(record_exc), **ids)
        if targets and isinstance(exc, HTTPException):
            raise HTTPException(
                status_code=exc.status_code, detail=f"{exc.detail} {state}"
            ) from exc
        raise

    return result


async def _cutover_dns(
    db: AsyncSession,
    *,
    plan: CutoverPlan,
    item: CutoverItem,
    current_user: User,
    acknowledged: list[Blocker],
    finalize: Callable[[], Awaitable[None]] | None = None,
) -> dict[str, Any]:
    """Record the DNS transition and hand back the operator instructions.

    There is no server-side switch to perform: the Windows zone keeps serving
    (on purpose — it is the fallback), the managed zone is already serving, and
    what decides which one clients reach is the delegation at the parent or the
    forwarder on the resolvers. Both are outside SpatiumDDI, so the honest
    action here is to stamp the transition and tell the operator exactly what to
    change.
    """
    zone = await _require_zone(db, item)
    now = datetime.now(UTC)
    item.stage = "cut_over"
    item.cut_over_at = now
    item.rolled_back_at = None

    result: dict[str, Any] = {
        "kind": item.kind,
        "source_ref": item.source_ref,
        "stage": item.stage,
        "cut_over_at": now.isoformat(),
        "actions": [
            f"Recorded the cutover of {zone.name} — the Windows zone was left untouched and "
            "keeps serving as the fallback."
        ],
        "instructions": _dns_switch_instructions(zone),
        # What a rollback costs: once the delegation is reverted, resolvers stop
        # using the SpatiumDDI answers after at most the zone's current TTL —
        # which is what the pre-flight TTL reduction exists to shrink.
        "recovery_estimate_seconds": zone.ttl,
        "ttl_lowered_at": item.ttl_lowered_at.isoformat() if item.ttl_lowered_at else None,
        "acknowledged_warnings": [b.as_dict() for b in acknowledged],
    }
    if item.ttl_lowered_at is None:
        result.setdefault("warnings", []).append(
            "TTLs were never lowered for this zone, so a rollback propagates at the zone's "
            f"full {zone.ttl}s TTL. Run the TTL pre-flight before the next item."
        )
    _record_event(
        db,
        plan=plan,
        item=item,
        kind="cutover",
        summary=f"Cut DNS zone {zone.name} over — delegation change is operator-side",
        detail=result,
        current_user=current_user,
    )
    logger.info(
        "cutover_dns_recorded",
        plan_id=str(plan.id),
        item_id=str(item.id),
        zone=zone.name,
    )
    # No external side effect on the DNS side — the switch is a delegation
    # change the operator makes elsewhere — so the commit point is simply after
    # the DB writes.
    if finalize is not None:
        await finalize()

    return result


# ── the reversal ──────────────────────────────────────────────────────


async def execute_rollback(
    db: AsyncSession,
    *,
    plan: CutoverPlan,
    item: CutoverItem,
    current_user: User,
    #: Called once the module has reached the point where the transaction is
    #: safe to seal — writes the audit row and commits. Sequencing it is this
    #: module's job, not the caller's; see the module docstring.
    finalize: Callable[[], Awaitable[None]] | None = None,
    on_failure: FailureReport | None = None,
) -> dict[str, Any]:
    """Reverse a cutover.

    Deliberately does **not** re-evaluate blockers: a rollback is the escape
    hatch, and gating it on readiness would mean the state that made the switch
    go wrong is also the state that stops you undoing it.

    Writes no ``AuditLog`` row — the router owns it. A :class:`CutoverEvent`
    is appended. With ``finalize``, a DHCP way back commits twice: once before
    Windows is asked and once after it has answered.

    Raises :class:`CutoverBusy` while another switch of the scope runs, and
    ``WindowsPushError`` (502) when Windows does not activate its scope.
    """
    if item.kind == "dhcp_scope":
        async with _one_switch_at_a_time(db, plan=plan, item=item):
            return await _rollback_dhcp(
                db,
                plan=plan,
                item=item,
                current_user=current_user,
                finalize=finalize,
                on_failure=on_failure,
            )
    if item.kind == "dns_zone":
        return await _rollback_dns(
            db, plan=plan, item=item, current_user=current_user, finalize=finalize
        )
    raise ValueError(f"Unsupported cutover item kind {item.kind!r}")


#: A way back answers within this time, counted from its start: the console's
#: proxy gives up after 60 s, and the list of devices would be lost with it.
_WAY_BACK_ANSWER_SECONDS = 45
#: Of that, what switching the scope off on a directly written server gets.
_WAY_BACK_SWITCH_OFF_SECONDS = 20
#: What the lease read gets at the least, however long the switch itself took.
_WAY_BACK_READ_MIN_SECONDS = 5


async def _clients_windows_does_not_know(
    db: AsyncSession,
    driver: WindowsDHCPReadOnlyDriver,
    server: DHCPServer,
    scope: DHCPScope,
    source_ref: str,
    read_seconds: float,
) -> tuple[list[dict[str, str]], bool]:
    """``(clients, windows_was_read)`` for a way back (#7394).

    The clients that hold a lease from SpatiumDDI on an address for which
    Windows has neither a lease nor a reservation of theirs: Windows has that
    address as free and may give it to a second device. Those are the devices
    that came after the switch, and also earlier ones whose Windows lease has
    run out since (the handover's reservations are on the SpatiumDDI scope
    only). When Windows cannot be read, every holder is listed. Never raises
    for the Windows side: it is serving again by now.
    """
    rows = (
        await db.execute(
            select(DHCPLease.ip_address, DHCPLease.mac_address, DHCPLease.hostname)
            .where(
                DHCPLease.scope_id == scope.id,
                DHCPLease.state == "active",
                DHCPLease.mac_address.is_not(None),
                or_(DHCPLease.expires_at.is_(None), DHCPLease.expires_at > datetime.now(UTC)),
            )
            .order_by(DHCPLease.ip_address)
        )
    ).all()
    # Keyed, because both members of an HA pair report the same lease.
    held = {
        (str(ip), normalise_mac(str(mac)) or str(mac)): hostname or "" for ip, mac, hostname in rows
    }
    if not held:
        return [], True

    was_read = True
    try:
        async with asyncio.timeout(read_seconds):
            known = await driver.get_scope_holders(server, source_ref)
    except Exception as exc:  # noqa: BLE001 — the list is then the whole of it
        logger.warning("cutover_rollback_windows_leases_unread", error=str(exc))
        known, was_read = [], False
    on_windows = {
        (str(k.get("ip_address")), normalise_mac(str(k.get("mac_address") or ""))) for k in known
    }
    return [
        {"ip_address": ip, "mac_address": mac, "hostname": name}
        for (ip, mac), name in held.items()
        if (ip, mac) not in on_windows
    ], was_read


def _way_back_client_steps(source_ref: str) -> list[str]:
    return [
        "On each device listed, renew its address so that it asks the Windows server: "
        "'ipconfig /release' then 'ipconfig /renew' on a Windows client, otherwise reconnect "
        "it to the network.",
        "Or let it keep its address: on the Windows server, check with 'Get-DhcpServerv4Lease "
        f"-ScopeId {source_ref}' that no other device has it by now, then run "
        f"'Add-DhcpServerv4Reservation -ScopeId {source_ref} -IPAddress <address> -ClientId "
        "<MAC as aa-bb-cc-dd-ee-ff>'. Windows does not refuse an address that another device "
        "has leased: it replaces that lease without a word.",
        "'Set-DhcpServerSetting -ConflictDetectionAttempts 1' makes the Windows server ping "
        "an address before it offers it. It does not find a device that answers no ping.",
    ]


async def _rollback_dhcp(
    db: AsyncSession,
    *,
    plan: CutoverPlan,
    item: CutoverItem,
    current_user: User,
    finalize: Callable[[], Awaitable[None]] | None = None,
    on_failure: FailureReport | None = None,
) -> dict[str, Any]:
    """Deactivate the managed scope, then re-activate the Windows one.

    Mirror image of the cutover ordering, for the same reason: a gap with no
    DHCP server is survivable, an overlap with two is not.
    """
    started = time.monotonic()
    scope = await _require_scope(db, item)
    source_server = await _require_source_dhcp_server(db, plan)
    driver = WindowsDHCPReadOnlyDriver()
    actions: list[str] = []
    managed_was_active = scope.is_active
    ref, server_name = item.source_ref, source_server.name
    ids = {"plan_id": str(plan.id), "item_id": str(item.id), "scope_id": ref}
    cut_over = item.cut_over_at is not None or item.stage == "cut_over"

    scope.is_active = False
    await db.flush()
    collect_wake(dhcp_group_channel(scope.group_id))
    actions.append(
        "Deactivated the managed scope in SpatiumDDI"
        if managed_was_active
        else "The managed scope was already inactive in SpatiumDDI"
    )

    # #7574 — a server without an agent learns it from a write. Windows is only
    # switched on once that one reads switched off.
    targets = [s.name for s in await direct_servers(db, scope.group_id)]
    off: list[str] = []
    if targets:
        left, off = await switch_off(db, scope, deadline=started + _WAY_BACK_SWITCH_OFF_SECONDS)
        if not left.confirmed_off:
            state = (
                f"The scope of {server_name} was not switched on, because {left.text()}: two "
                "servers must not answer for one subnet. Switch the scope off on that server "
                "and run Roll back again; if the server is gone for good, take it out of the "
                "group first."
            )
            await db.rollback()
            for row in (plan, item, current_user):
                await db.refresh(row)
            await _report_failure(
                on_failure, f"Roll back of {ref} failed. {state}", {"error": state, "state": state}
            )
            raise HTTPException(status_code=502, detail=state)
        if off:
            actions.append(f"Switched the scope off on {', '.join(off)}")

    # Seal the managed-side deactivation BEFORE touching Windows. This ordering
    # is the whole point: if the commit fails now, nothing has been done to
    # Windows and the database rolls back to the cut-over state — consistent. If
    # we committed after the WinRM call instead, a failed commit would leave the
    # database saying "managed active" while Windows had already been brought
    # back up, and both would answer for the subnet. A brief window with no DHCP
    # is survivable; an overlap is not. The item is NOT marked rolled back yet:
    # it says so only once Windows has answered (#7001).
    if finalize is not None:
        try:
            await finalize()
        except Exception:
            if off and managed_was_active:
                # Nothing is stored and Windows is untouched: switch back on
                # what was switched off above.
                try:
                    await db.rollback()
                    await db.refresh(scope)
                    await write_scope(db, scope)
                    await db.commit()
                except Exception as comp_exc:  # noqa: BLE001 — never mask the original
                    logger.error("cutover_rollback_compensation_failed", error=str(comp_exc), **ids)
            raise
        # Now, not at the end of the request: Kea would otherwise go on
        # answering while Windows is switched back on.
        await flush_collected_wakes()

    try:
        # #7443 — the commit above ended the transaction.
        async with writing_now(db, [source_server]):
            await driver.set_scope_state(source_server, ref, active=True)
    except Exception as exc:
        # The managed scope is down and Windows did not come back up. Re-activate
        # the managed side so *something* serves the subnet, then surface the
        # original failure. Best-effort, same reasoning as the cutover path.
        said = f"{server_name}: {_error_text(exc)}."
        windows_active = await _windows_reports_active(source_server, ref)
        # Never on top of a Windows scope that reads active (the change can
        # apply and its answer be lost). And only for a scope that was serving
        # before this request, or whose Windows side reads inactive after a
        # switch that took it over.
        reactivate = windows_active is not True and (
            managed_was_active or (cut_over and windows_active is False)
        )
        # A directly written server answers the moment it is written, so there
        # only a Windows scope read as inactive will do (#7574).
        unread = bool(targets) and windows_active is None
        if unread:
            reactivate = False
        if reactivate:
            state = (
                "SpatiumDDI's scope is active and goes on serving the subnet."
                if managed_was_active
                else "SpatiumDDI's scope was activated again and serves the subnet."
            )
            if windows_active is None:
                state += " The Windows scope could not be read: make sure it is not active too."
            try:
                scope.is_active = True
                await db.flush()
                await write_scope(db, scope)
                # The managed-side deactivation was already committed above, so
                # this correction is a new transaction and needs its own commit —
                # a flush alone would be discarded when the request unwinds.
                await db.commit()
                collect_wake(dhcp_group_channel(scope.group_id))
                await flush_collected_wakes()
                logger.warning(
                    "cutover_rollback_compensated",
                    detail="Windows re-activation failed; managed scope left active",
                    **ids,
                )
            except Exception as comp_exc:  # noqa: BLE001 — report, never mask the original
                state = (
                    "SpatiumDDI's scope could not be activated again: the subnet may have no "
                    "active DHCP server."
                )
                # A failed flush or commit leaves the session unusable until it
                # is rolled back, and the attempt is still to be recorded.
                try:
                    await db.rollback()
                    for row in (plan, item, current_user):
                        await db.refresh(row)
                except Exception as record_exc:  # noqa: BLE001 — never mask the original
                    logger.error("cutover_failure_not_recorded", error=str(record_exc), **ids)
                logger.error(
                    "cutover_rollback_compensation_failed",
                    error=str(comp_exc),
                    detail="subnet may currently have NO active DHCP server — re-activate by hand",
                    **ids,
                )
        else:
            await flush_collected_wakes()
            if unread:
                state = (
                    "The Windows scope could not be read, so SpatiumDDI's scope was left off "
                    f"on {', '.join(targets)}: two servers must not answer for one subnet. "
                    "Check the scope on Windows, and only if it is inactive switch the scope "
                    "on in SpatiumDDI (Edit Scope)."
                )
            elif windows_active:
                state = (
                    "Windows reports its scope active, so SpatiumDDI's scope was left off. "
                    "Run Roll back again to record it."
                )
            else:
                state = "SpatiumDDI's scope was not active before this request and was left off."
                state += (
                    " The Windows scope could not be read, so the subnet may have no active "
                    "DHCP server: check the scope on Windows, and only if it is inactive "
                    "activate the scope in SpatiumDDI."
                    if windows_active is None
                    else " Windows reports its scope inactive, so neither server may be "
                    "serving: activate one of the two scopes."
                )
        await _report_failure(
            on_failure,
            f"Roll back of {ref} failed: {server_name} did not activate the scope. {state}",
            {"error": said, "state": state},
        )
        if isinstance(exc, ValueError):
            raise
        raise WindowsPushError(f"{said} {state}") from exc

    actions.append(f"Re-activated scope {ref} on {server_name}")

    now = datetime.now(UTC)
    item.stage = "rolled_back"
    item.rolled_back_at = now
    # Clear the cutover stamp. ``readiness._is_cut_over`` short-circuits on it to
    # stop a completed item looking permanently unready, so leaving it set on a
    # rolled-back item would suppress the pre-switch blockers for good — most
    # importantly ``managed_scope_active``, the one that refuses a retry while
    # both servers are live on the same subnet. Mirrors the cutover path, which
    # clears ``rolled_back_at`` for the same reason.
    item.cut_over_at = None

    result: dict[str, Any] = {
        "kind": item.kind,
        "source_ref": ref,
        "stage": item.stage,
        "rolled_back_at": now.isoformat(),
        "actions": actions,
        "instructions": [
            "Reservations created by the lease handover are still on the managed scope. They are "
            "stamped import_source=windows_cutover and are harmless while the scope is inactive; "
            "delete them only if you do not intend to retry the cutover.",
        ],
        # A device moves back when it asks again: half a lease for most, a whole
        # one at the most.
        "recovery_estimate_seconds": scope.lease_time,
        "clients_to_check": [],
        "warnings": [],
    }
    _record_event(
        db,
        plan=plan,
        item=item,
        kind="rollback",
        summary=(
            f"Rolled DHCP scope {ref} back: deactivated in SpatiumDDI, "
            f"re-activated on {server_name}"
        ),
        detail=result,
        current_user=current_user,
    )
    # The second commit: without it the stage and the event are lost (#6986).
    # If it fails the item still reads cut over and Roll back can be run again.
    if finalize is not None:
        await db.commit()

    # #7394 — only now: Windows serves again and that is recorded, whatever
    # becomes of the reads below.
    clients, windows_was_read = await _clients_windows_does_not_know(
        db,
        driver,
        source_server,
        scope,
        ref,
        max(_WAY_BACK_READ_MIN_SECONDS, _WAY_BACK_ANSWER_SECONDS - (time.monotonic() - started)),
    )
    warnings: list[str] = []
    if clients:
        warnings.append(
            f"{len(clients)} device(s) hold an address from SpatiumDDI for which "
            f"{server_name} has no lease or reservation of theirs. It has those addresses as "
            "free and may give one to a second device."
            if windows_was_read
            else f"The leases of {server_name} could not be read, so all {len(clients)} "
            "device(s) holding a SpatiumDDI lease are listed. Windows may have their "
            "addresses as free."
        )
        result = {
            **result,
            # From the leases the agents have reported.
            "clients_to_check": clients,
            "warnings": warnings,
            "instructions": [*result["instructions"], *_way_back_client_steps(ref)],
        }
        _record_event(
            db,
            plan=plan,
            item=item,
            kind="rollback",
            summary=f"Way back of DHCP scope {ref}: {len(clients)} device(s) to check",
            detail=result,
            current_user=current_user,
        )
        if finalize is not None:
            await db.commit()
    return result


async def _rollback_dns(
    db: AsyncSession,
    *,
    plan: CutoverPlan,
    item: CutoverItem,
    current_user: User,
    finalize: Callable[[], Awaitable[None]] | None = None,
) -> dict[str, Any]:
    """Restore the pre-flight TTLs and hand back the revert instructions.

    As with the cutover, the traffic-moving step is the delegation and lives
    outside SpatiumDDI. What *is* ours is the TTL snapshot, which is restored
    here so the zone goes back to the values it had before the migration
    lowered them.
    """
    from app.services.cutover.preflight import restore_ttl_preflight  # noqa: PLC0415

    zone = await _require_zone(db, item)
    restored = 0
    had_snapshot = bool(item.ttl_snapshot)
    if had_snapshot:
        restored = await restore_ttl_preflight(db, zone=zone, item=item, current_user=current_user)

    now = datetime.now(UTC)
    item.stage = "rolled_back"
    item.rolled_back_at = now
    # Clear the cutover stamp. ``readiness._is_cut_over`` short-circuits on it to
    # stop a completed item looking permanently unready, so leaving it set on a
    # rolled-back item would suppress the pre-switch blockers for good — most
    # importantly ``managed_scope_active``, the one that refuses a retry while
    # both servers are live on the same subnet. Mirrors the cutover path, which
    # clears ``rolled_back_at`` for the same reason.
    item.cut_over_at = None

    result: dict[str, Any] = {
        "kind": item.kind,
        "source_ref": item.source_ref,
        "stage": item.stage,
        "rolled_back_at": now.isoformat(),
        "actions": (
            [
                f"Restored the pre-flight TTLs on {zone.name}: the zone's own is {zone.ttl} s "
                f"again, and {restored} record(s) have theirs back"
            ]
            if had_snapshot
            else ["No TTLs to restore: this zone has no lowered TTLs on record."]
        ),
        "instructions": _dns_rollback_instructions(zone),
        "records_restored": restored,
        "recovery_estimate_seconds": zone.ttl,
    }
    _record_event(
        db,
        plan=plan,
        item=item,
        kind="rollback",
        summary=(
            f"Rolled DNS zone {zone.name} back — {result['actions'][0]}"
            if had_snapshot
            else f"Rolled DNS zone {zone.name} back"
        ),
        detail=result,
        current_user=current_user,
    )
    logger.info(
        "cutover_dns_rolled_back",
        plan_id=str(plan.id),
        item_id=str(item.id),
        zone=zone.name,
        records_restored=restored,
    )
    # No external side effect on the DNS side — the switch is a delegation
    # change the operator makes elsewhere — so the commit point is simply after
    # the DB writes.
    if finalize is not None:
        await finalize()

    return result
