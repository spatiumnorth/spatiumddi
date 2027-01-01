"""Change-request service — data access + audited state machine (#62).

This module owns the ``change_request`` row lifecycle: create a pending
request, read/list it, and the guarded ``mark_*`` transitions an approver
/ requester / sweep drives. Every mutation writes an ``audit_log`` row
before returning (non-negotiable #4); the caller owns the commit so the
audit row and the state change land atomically.

The gate (``gate.py``) + the approve/reject/cancel API router + the
Celery expiry sweep all call into here. Two-person authorization (approver
!= requester, approver holds ``{approve, change_request}`` AND the
operation's ``required_permission``) is enforced by the API layer *before*
calling :func:`mark_approved` / :func:`mark_executed`; this module owns
the *state-machine* invariants (a request only ever transitions out of
``pending``, and only once, under ``SELECT ... FOR UPDATE``).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import structlog
from fastapi import HTTPException, Request, status
from sqlalchemy import event, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from app.core.agent_wake import collecting_wakes
from app.core.permissions import is_effective_superadmin
from app.core.request_meta import clean_user_agent, client_ip
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.change_request import CHANGE_REQUEST_ORIGINS, ChangeRequest
from app.services.api_token_scopes import enforce_operation_token_scope
from app.services.dhcp import sync_notes
from app.services.time_bound_grants import load_user_with_grants

logger = structlog.get_logger(__name__)

# Audit action strings — PLAIN verbs (#10). The event publisher maps
# resource_type ``change_request`` → namespace ``change_request`` and, for a
# verb outside the create/update/delete trio, passes the action through as
# the verb, yielding ``change_request.<verb>`` (e.g. ``change_request.requested``).
# Using already-namespaced strings here would double the namespace
# (``change_request.change_request.requested``) — so keep these bare verbs.
_ACTION_REQUESTED = "requested"
_ACTION_APPROVED = "approved"
_ACTION_REJECTED = "rejected"
_ACTION_CANCELLED = "cancelled"
_ACTION_EXECUTED = "executed"
_ACTION_FAILED = "failed"
_ACTION_EXPIRED = "expired"

# #8: per-user pending-request cap. Bounds change_request table + expiry-sweep
# growth from a single noisy requester (or a script). A requester at the cap
# must let some of their pending requests resolve (approve / reject / cancel /
# expire) before queuing more. Sized generously — a human operator rarely has
# this many open at once; it's a runaway guard, not a workflow throttle.
_MAX_PENDING_PER_USER = 50


class ChangeRequestStateError(Exception):
    """A transition was attempted from an illegal current state.

    The API layer translates this into a 409 Conflict — e.g. two
    approvers race and the second one finds the row already
    ``approved``/``executed``.
    """


# A code span, kept as its content, or a pair of bold marks. One pass, so a
# ``*`` inside a code span (a wildcard record name) is never read as a mark.
_MARKDOWN_MARKS = re.compile(r"`([^`]*)`|\*\*(.+?)\*\*")


def _plain_text(text: str) -> str:
    """A preview's Markdown as plain words, as the Requests page draws it."""
    return _MARKDOWN_MARKS.sub(lambda m: m.group(1) if m.group(1) is not None else m.group(2), text)


def _audit(
    db: AsyncSession,
    *,
    user: User | None,
    request: Request | None,
    action: str,
    cr: ChangeRequest,
    old_value: dict[str, Any] | None = None,
    new_value: dict[str, Any] | None = None,
    error: str | None = None,
) -> None:
    """Append an ``audit_log`` row for a change-request transition.

    ``error`` marks the transition as failed (#6504).

    ``user`` is the actor (None only for the system-driven expiry sweep,
    which records a synthetic ``system`` actor). ``request`` is None for the
    Celery sweep and the AI apply path: source_ip / user_agent are then left
    unset, so the flush fills them from the request being served (the
    Copilot's Apply) and they stay NULL in the worker (#6076).
    """
    origin: dict[str, Any] = {}
    if request is not None:
        origin = {
            "source_ip": client_ip(request),
            "user_agent": clean_user_agent(request.headers.get("user-agent")),
        }
    from app.services.ai.operations_control import CONTROL_OPERATION_NAMES  # noqa: PLC0415

    if cr.operation in CONTROL_OPERATION_NAMES:
        # A request about the approval controls names only the object ("Approval
        # self-protection lock"); the forwarded message says what is asked (#7250).
        change = _plain_text(cr.preview_text)
        display = _plain_text(cr.resource_display)
        if change == "Delete approval policy":  # already gone: the preview lost the name
            change = f"{change} {display}"
        new_value = {**(new_value or {}), "change": change}
    if action != _ACTION_REQUESTED:
        # Who asked: the forwarded message about the decision names them (#7058).
        new_value = {**(new_value or {}), "requested_by_name": cr.requested_by_display}
    db.add(
        AuditLog(
            user_id=user.id if user is not None else None,
            user_display_name=user.display_name if user is not None else "system",
            auth_source=user.auth_source if user is not None else "system",
            **origin,
            action=action,
            resource_type="change_request",
            resource_id=str(cr.id),
            # Plain words, also for a request stored before (#6504).
            resource_display=_plain_text(cr.resource_display),
            old_value=old_value,
            new_value=new_value,
            result="error" if error else "success",
            error_detail=error,
        )
    )


# ── Create / read ────────────────────────────────────────────────────────


async def create_change_request(
    db: AsyncSession,
    *,
    user: User,
    request: Request,
    operation: str,
    resource_type: str,
    resource_id: str | None,
    resource_display: str,
    args: dict[str, Any],
    preview_text: str,
    risk_reason: str,
    ttl_hours: int,
    origin: str = "gate",
    justification: str | None = None,
    audit_extra: dict[str, Any] | None = None,
) -> ChangeRequest:
    """Persist a new ``pending`` change request + its ``requested`` audit row.

    The caller (the gate) owns the commit. ``ttl_hours`` comes from the
    matched policy; ``expires_at`` is stamped now + ttl. ``audit_extra`` adds
    keys to that audit row only (see :func:`submitted_audit_value`).

    #8: refuses (429) when the requester already holds ``_MAX_PENDING_PER_USER``
    pending requests — a per-user cap that bounds table + sweep growth.
    """
    # #696 — reject an unknown origin rather than persisting a row that would
    # be invisible on BOTH queues (each filters by origin) yet still
    # executable through the spine. Cheap guard; the column has no CHECK
    # because the value is service-assigned, never user-supplied.
    if origin not in CHANGE_REQUEST_ORIGINS:
        raise ValueError(
            f"invalid change_request origin {origin!r}; "
            f"expected one of {sorted(CHANGE_REQUEST_ORIGINS)}"
        )

    # #8: per-user pending quota — fail before persisting anything.
    pending_count = (
        await db.execute(
            select(func.count(ChangeRequest.id)).where(
                ChangeRequest.requested_by_user_id == user.id,
                ChangeRequest.state == "pending",
            )
        )
    ).scalar_one()
    if pending_count >= _MAX_PENDING_PER_USER:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"You already have {pending_count} pending change requests "
                f"(max {_MAX_PENDING_PER_USER}). Resolve or cancel some before "
                "submitting more."
            ),
        )

    now = datetime.now(UTC)
    cr = ChangeRequest(
        operation=operation,
        resource_type=resource_type,
        resource_id=resource_id,
        resource_display=_plain_text(resource_display),
        args=args,
        preview_text=preview_text,
        risk_reason=risk_reason,
        origin=origin,
        justification=justification,
        state="pending",
        requested_by_user_id=user.id,
        requested_by_display=user.display_name,
        expires_at=now + timedelta(hours=ttl_hours),
    )
    db.add(cr)
    # Flush so the row gets its id before the audit row references it.
    await db.flush()
    _audit(
        db,
        user=user,
        request=request,
        action=_ACTION_REQUESTED,
        cr=cr,
        new_value={
            "operation": operation,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "risk_reason": risk_reason,
            "origin": origin,
            "state": "pending",
            **(audit_extra or {}),
        },
    )
    logger.info(
        "change_request.created",
        change_request_id=str(cr.id),
        operation=operation,
        resource_type=resource_type,
        requested_by=str(user.id),
    )
    return cr


AUDIT_KEY_MISSING = object()


async def submitted_audit_value(db: AsyncSession, cr: ChangeRequest, key: str) -> Any:
    """``key`` from the request's ``requested`` audit row (``audit_extra``).

    Answers ``AUDIT_KEY_MISSING`` when the row or the key is absent (a request
    submitted before the key was recorded, or a pruned audit log).
    """
    new_value = (
        await db.execute(
            select(AuditLog.new_value)
            .where(
                AuditLog.resource_type == "change_request",
                AuditLog.resource_id == str(cr.id),
                AuditLog.action == _ACTION_REQUESTED,
            )
            .order_by(AuditLog.timestamp)
            .limit(1)
        )
    ).scalar_one_or_none()
    if not isinstance(new_value, dict) or key not in new_value:
        return AUDIT_KEY_MISSING
    return new_value[key]


async def get_change_request(
    db: AsyncSession, cr_id: UUID, *, for_update: bool = False
) -> ChangeRequest | None:
    """Load one change request. ``for_update`` takes a row-level lock so a
    transition is race-safe against a concurrent approver (#62 concurrency
    edge-case)."""
    stmt = select(ChangeRequest).where(ChangeRequest.id == cr_id)
    if for_update:
        stmt = stmt.with_for_update()
    return (await db.execute(stmt)).scalar_one_or_none()


def _filtered(
    stmt: Any,
    *,
    state: str | None,
    resource_type: str | None,
    requested_by_user_id: UUID | None,
    origin: str | None,
) -> Any:
    if origin is not None:
        stmt = stmt.where(ChangeRequest.origin == origin)
    if state is not None:
        # Several states as a comma list ("executed,rejected"): the admin
        # History reads the decided ones without the pending ones eating its
        # window (#4383).
        states = [x.strip() for x in state.split(",") if x.strip()]
        stmt = stmt.where(
            ChangeRequest.state == states[0]
            if len(states) == 1
            else ChangeRequest.state.in_(states)
        )
    if resource_type is not None:
        stmt = stmt.where(ChangeRequest.resource_type == resource_type)
    if requested_by_user_id is not None:
        stmt = stmt.where(ChangeRequest.requested_by_user_id == requested_by_user_id)
    return stmt


async def count_change_requests(
    db: AsyncSession,
    *,
    state: str | None = None,
    resource_type: str | None = None,
    requested_by_user_id: UUID | None = None,
    origin: str | None = None,
) -> int:
    """How many rows :func:`list_change_requests` would match with no window."""
    stmt = _filtered(
        select(func.count()).select_from(ChangeRequest),
        state=state,
        resource_type=resource_type,
        requested_by_user_id=requested_by_user_id,
        origin=origin,
    )
    return int(await db.scalar(stmt) or 0)


async def list_change_requests(
    db: AsyncSession,
    *,
    state: str | None = None,
    resource_type: str | None = None,
    requested_by_user_id: UUID | None = None,
    origin: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[ChangeRequest]:
    """List change requests newest-first with optional filters.

    ``origin`` splits the #62 gate queue from the #696 portal queue — both
    live in this table, and each surface passes its own value so neither
    ever renders the other's rows.
    """
    stmt = _filtered(
        select(ChangeRequest),
        state=state,
        resource_type=resource_type,
        requested_by_user_id=requested_by_user_id,
        origin=origin,
    )
    # id tiebreak: paging needs a total order (#3937).
    stmt = (
        stmt.order_by(ChangeRequest.created_at.desc(), ChangeRequest.id).limit(limit).offset(offset)
    )
    return list((await db.execute(stmt)).scalars().all())


# ── State transitions (each guarded + audited) ─────────────────────────────


_DECIDED_WORDS = {
    "approved": "approved",
    "executed": "approved and provisioned",
    "failed": "approved, and its provisioning failed",
    "rejected": "rejected",
    "cancelled": "cancelled",
    "expired": "expired",
}


def already_decided_text(cr: ChangeRequest) -> str:
    """Plain words for a decision refused because the request is not pending
    (#3935): what happened, who did it and when, with no id or schema state
    name. The Requests page's own vocabulary (Provisioned, Cancelled, ...)."""
    what = _DECIDED_WORDS.get(cr.state, cr.state)
    who = f" by {cr.decided_by_display}" if cr.decided_by_display else ""
    at = (
        f" at {cr.decided_at.astimezone(UTC).strftime('%Y-%m-%d %H:%M UTC')}"
        if cr.decided_at is not None
        else ""
    )
    if cr.state == "expired":
        return "This request has already expired and can no longer be decided."
    return f"This request was already {what}{who}{at}. Refresh to see its current state."


def _require_state(cr: ChangeRequest, expected: str) -> None:
    if cr.state != expected:
        if expected == "pending":
            raise ChangeRequestStateError(already_decided_text(cr))
        raise ChangeRequestStateError(
            f"change request {cr.id} is {cr.state!r}, expected {expected!r}"
        )


def _stamp_approved(cr: ChangeRequest, *, approver: User, note: str | None) -> None:
    """The ``pending`` → ``approved`` field write, without its audit row."""
    _require_state(cr, "pending")
    cr.state = "approved"
    cr.decided_by_user_id = approver.id
    cr.decided_by_display = approver.display_name
    cr.decision_note = note
    cr.decided_at = datetime.now(UTC)


def _audit_approved(
    db: AsyncSession,
    cr: ChangeRequest,
    *,
    approver: User,
    request: Request | None,
    note: str | None,
) -> None:
    _audit(
        db,
        user=approver,
        request=request,
        action=_ACTION_APPROVED,
        cr=cr,
        old_value={"state": "pending"},
        new_value={"state": "approved", "note": note},
    )


@contextmanager
def _audit_approval_at_commit(
    db: AsyncSession,
    cr: ChangeRequest,
    *,
    approver: User,
    request: Request | None,
    note: str | None,
) -> Iterator[dict[str, bool]]:
    """Audit the approval in the transaction ``apply()`` commits (#3549).

    ``apply()`` runs its own ``db.commit()``. Writing the approval's audit row
    before it took the audit-chain lock ahead of apply()'s ``dns_zone`` row
    locks; writing it after it put the row in a second transaction, so a
    failure between the two (the spine's own commit raising, or the process
    dying) left a committed change and an ``approved`` row with no approval in
    the audit log. A ``before_commit`` hook adds the row as the last write of
    the root transaction apply() commits: after its row locks, in the same
    commit as the change and the stamp. A savepoint release also fires
    ``before_commit`` and is skipped. Yields ``{"written": bool}``; the caller
    audits directly when apply() never committed."""
    state = {"written": False}
    sync = db.sync_session

    def _before_commit(session: Session) -> None:
        if state["written"] or session.in_nested_transaction():
            return
        state["written"] = True
        _audit_approved(db, cr, approver=approver, request=request, note=note)

    event.listen(sync, "before_commit", _before_commit)
    try:
        yield state
    finally:
        event.remove(sync, "before_commit", _before_commit)


async def mark_approved(
    db: AsyncSession,
    cr: ChangeRequest,
    *,
    approver: User,
    request: Request | None,
    note: str | None,
) -> ChangeRequest:
    """``pending`` → ``approved``. Caller must have already loaded ``cr``
    with ``for_update=True`` and enforced two-person RBAC. Records the
    approver + decision time; execution (``apply()``) is a separate
    :func:`mark_executed` / :func:`mark_failed` call by the API layer.

    The approve spine does not call this for an operation it applies: it
    stamps the state before ``apply()`` and audits it in apply()'s commit
    (:func:`_audit_approval_at_commit`, #3549), so the audit-chain lock is
    taken after the operation's row locks."""
    _stamp_approved(cr, approver=approver, note=note)
    _audit_approved(db, cr, approver=approver, request=request, note=note)
    return cr


async def mark_rejected(
    db: AsyncSession,
    cr: ChangeRequest,
    *,
    approver: User,
    request: Request | None,
    note: str | None,
) -> ChangeRequest:
    """``pending`` → ``rejected`` (terminal)."""
    _require_state(cr, "pending")
    cr.state = "rejected"
    cr.decided_by_user_id = approver.id
    cr.decided_by_display = approver.display_name
    cr.decision_note = note
    cr.decided_at = datetime.now(UTC)
    _audit(
        db,
        user=approver,
        request=request,
        action=_ACTION_REJECTED,
        cr=cr,
        old_value={"state": "pending"},
        new_value={"state": "rejected", "note": note},
    )
    return cr


async def mark_cancelled(
    db: AsyncSession,
    cr: ChangeRequest,
    *,
    user: User,
    request: Request | None,
    note: str | None = None,
) -> ChangeRequest:
    """``pending`` → ``cancelled`` (terminal). Driven by the requester (or
    a superadmin); the API layer enforces who may cancel.

    #5: the optional cancellation ``note`` is stamped on the row AND carried
    into the audit ``new_value`` here — previously the router set
    ``cr.decision_note`` only AFTER this wrote the audit row, so the note never
    reached ``audit_log`` (unlike approve/reject)."""
    _require_state(cr, "pending")
    cr.state = "cancelled"
    cr.decided_by_user_id = user.id
    cr.decided_by_display = user.display_name
    cr.decision_note = note
    cr.decided_at = datetime.now(UTC)
    _audit(
        db,
        user=user,
        request=request,
        action=_ACTION_CANCELLED,
        cr=cr,
        old_value={"state": "pending"},
        new_value={"state": "cancelled", "note": note},
    )
    return cr


async def mark_executed(
    db: AsyncSession,
    cr: ChangeRequest,
    *,
    approver: User,
    requester_id: UUID | None,
    request: Request | None,
    result: dict[str, Any],
) -> ChangeRequest:
    """``approved`` → ``executed`` (terminal). The operation's ``apply()``
    ran successfully under the approver's identity. The audit row sets
    ``user_id=approver`` and ``old_value.requested_by=<requester>`` so the
    two-person trail is queryable (#62)."""
    _require_state(cr, "approved")
    cr.state = "executed"
    cr.result = result
    cr.executed_at = datetime.now(UTC)
    _audit(
        db,
        user=approver,
        request=request,
        action=_ACTION_EXECUTED,
        cr=cr,
        old_value={
            "state": "approved",
            "requested_by": str(requester_id) if requester_id is not None else None,
        },
        new_value={"state": "executed", "result": result},
    )
    logger.info(
        "change_request.executed",
        change_request_id=str(cr.id),
        operation=cr.operation,
        approved_by=str(approver.id),
        requested_by=str(requester_id) if requester_id is not None else None,
    )
    return cr


async def mark_failed(
    db: AsyncSession,
    cr: ChangeRequest,
    *,
    approver: User,
    requester_id: UUID | None,
    request: Request | None,
    error: str,
    audit_error: str | None = None,
) -> ChangeRequest:
    """``approved`` → ``failed`` (terminal). ``apply()`` (or its
    re-preview stale-state guard) failed at execution time. Like
    :func:`mark_executed`, the audit row carries the requester→approver
    correlation (#14): ``user_id=approver`` + ``old_value.requested_by``."""
    _require_state(cr, "approved")
    cr.state = "failed"
    cr.error = error
    cr.executed_at = datetime.now(UTC)
    _audit(
        db,
        user=approver,
        request=request,
        action=_ACTION_FAILED,
        cr=cr,
        old_value={
            "state": "approved",
            "requested_by": str(requester_id) if requester_id is not None else None,
        },
        new_value={"state": "failed", "error": audit_error or error},
        error=audit_error or error,
    )
    logger.warning(
        "change_request.failed",
        change_request_id=str(cr.id),
        operation=cr.operation,
        error=error,
    )
    return cr


async def mark_expired(db: AsyncSession, cr: ChangeRequest) -> ChangeRequest:
    """``pending`` → ``expired`` (terminal). System-driven by the Celery
    sweep; no HTTP request / human actor."""
    _require_state(cr, "pending")
    cr.state = "expired"
    cr.decided_at = datetime.now(UTC)
    _audit(
        db,
        user=None,
        request=None,
        action=_ACTION_EXPIRED,
        cr=cr,
        old_value={"state": "pending"},
        new_value={"state": "expired"},
    )
    logger.info("change_request.expired", change_request_id=str(cr.id))
    return cr


# ── Shared approve / reject orchestration (the two-person spine) ───────────
#
# These functions own the full two-person decision flow so the HTTP router
# (api/v1/change_requests/router.py) and the AI propose→apply path
# (services/ai/operations.py: approve_change_request / reject_change_request)
# enforce the *identical* invariants without copy-pasting them. The
# invariants are enforced here, never trusting the caller:
#
#   1. Row loaded ``FOR UPDATE`` + must still be ``pending`` (racing
#      approver loses → ``DecisionConflict``); an expired row flips to
#      ``expired`` and raises ``DecisionConflict``.
#   2. Self-approval blocked — approver != requester (``DecisionForbidden``).
#   3. Approver holds ``{approve, change_request}`` (``DecisionForbidden``).
#   4. Approver holds the underlying op's ``required_permission``
#      (``DecisionForbidden``) — can't rubber-stamp a delete you couldn't do.
#   5. ``preview()`` re-runs (stale-state guard); if it refuses, the op does
#      NOT execute and the row ends ``failed`` with the reason (#2911) —
#      unless the refusal is about the approver (``forbidden_detail``: a
#      target they cannot reach), which is ``DecisionForbidden`` and leaves
#      the row ``pending`` like step 4 (#2934). A
#      gate row whose preview still succeeds but describes a different scope
#      (5b) is ``DecisionConflict`` and stays ``pending``.
#   6. ``apply()`` dispatches under the **approver's** identity; the audit
#      ``executed`` row carries approver as actor + requester in
#      ``old_value.requested_by``.
#
# The error subclasses carry an HTTP-ish ``status_code`` so the two call
# sites translate them uniformly. ``request`` is optional — None on the
# AI propose→apply path (no FastAPI Request there); the audit source_ip /
# user_agent then come from the request being served (#6076).


class DecisionError(Exception):
    """Base for a refused approve/reject decision. ``status_code`` lets the
    caller map it to the right HTTP response."""

    status_code: int = 400


class DecisionNotFound(DecisionError):
    status_code = 404


class DecisionForbidden(DecisionError):
    status_code = 403


class DecisionConflict(DecisionError):
    status_code = 409


class DecisionUnprocessable(DecisionError):
    status_code = 422


_SAFE_KEYS = ("fqdn", "mac_address", "ptr_name", "address")
_SAFE_FALLBACK = "The request conflicts with something that already exists."
# What a requester is told for each collision warning: the name, MAC or
# address they asked for is theirs to read, what it collides with is not.
_SAFE_WARNING_TEXT = {
    "fqdn_collision": "The name {fqdn} is already in use.",
    "mac_collision": "MAC {mac_address} is already assigned to another address.",
    "ptr_collision": "The reverse name {ptr_name} already points to another address.",
    "dynamic_pool": (
        "The address {address} now falls inside a DHCP dynamic pool, so the DHCP"
        " server may hand it to another device."
    ),
}

# What a non-HTTP failure at apply is stored as. ``str(exc)`` of a database
# error is raw driver text (SQL, column names, parameter values); the cause is
# in the server log only (not on the request or its audit row; #3642).
_INTERNAL_FAILURE_TEXT = (
    "The request could not be applied because of an internal error. "
    "An administrator can find the details in the server log."
)


def _exception_text(exc: Exception) -> str:
    """Worded text for an exception that is not an HTTP refusal. A ValueError
    is an operation's own sentence; anything else (a database error above all)
    is not fit to show."""
    if type(exc) is ValueError or hasattr(exc, "requester_text"):
        return str(exc)
    return _INTERNAL_FAILURE_TEXT


def _refusal_text(detail: Any, *, requester_safe: bool = False) -> str:
    """The text an HTTPException's ``detail`` puts on a failed request.

    The requester reads ``error`` on the portal (#2911), so it must be a
    sentence, not a Python ``repr``. Most details are strings. The IPAM
    collision check raises ``{"warnings": [...], "requires_confirmation":
    True}`` — the REST UI's "save anyway" prompt — which has no confirm step
    at approve time, so each warning is spelled out instead (collisions, a
    dynamic DHCP pool, a public-facing zone). Anything else falls back to
    JSON.

    ``requester_safe`` words the same warnings without naming the address,
    subnet or pool bounds they found: the approver may read those, the
    requester who gets the text may not (#3642)."""
    if isinstance(detail, str):
        return detail
    if isinstance(detail, dict) and isinstance(detail.get("warnings"), list):
        parts: list[str] = []
        for w in detail["warnings"]:
            if not isinstance(w, dict):
                parts.append(str(w))
                continue
            kind = w.get("kind")
            if requester_safe and w.get("type") == "public_facing_private_ip":
                # Its own message names the zone and its server group.
                parts.append(
                    "The private address would be published into a DNS zone in a"
                    " public-facing DNS server group."
                )
            elif requester_safe and kind in _SAFE_WARNING_TEXT:
                parts.append(_SAFE_WARNING_TEXT[kind].format(**{k: w.get(k) for k in _SAFE_KEYS}))
            elif requester_safe and not (isinstance(w.get("message"), str) and w["message"]):
                parts.append(_SAFE_FALLBACK)
            elif kind == "fqdn_collision":
                parts.append(
                    f"The name {w.get('fqdn')} is already used by {w.get('existing_ip')}"
                    f" in {w.get('existing_subnet')}."
                )
            elif kind == "mac_collision":
                parts.append(
                    f"MAC {w.get('mac_address')} is already on {w.get('existing_ip')}"
                    f" in {w.get('existing_subnet')}."
                )
            elif kind == "ptr_collision":
                parts.append(
                    f"The reverse name {w.get('ptr_name')} in {w.get('zone')} already"
                    f" points to {w.get('existing_value')}."
                )
            elif kind == "dynamic_pool":
                span = (
                    f" ({w.get('pool_start')} to {w.get('pool_end')})"
                    if w.get("pool_start") and w.get("pool_end")
                    else ""
                )
                parts.append(
                    f"The address {w.get('address')} now falls inside a DHCP dynamic"
                    f" pool{span}, so the DHCP server may hand it to another device."
                )
            elif isinstance(w.get("message"), str) and w["message"]:
                # The public-facing zone warning (keyed "type", not "kind")
                # and any later warning that carries its own sentence.
                parts.append(w["message"])
            else:
                parts.append(json.dumps(w, sort_keys=True, default=str))
        if parts:
            return " ".join(parts)
    if requester_safe:
        return _SAFE_FALLBACK
    return json.dumps(detail, sort_keys=True, default=str)


async def _safe_rollback(db: AsyncSession) -> None:
    """Roll back, swallowing a rollback-time failure (#15).

    If ``apply()`` already rolled back (or the connection is wedged) a second
    rollback can itself raise; letting that propagate would mask the original
    error and could strand the row. Best-effort + log, never re-raise.
    """
    try:
        await db.rollback()
    except Exception as exc:  # noqa: BLE001
        logger.warning("change_request.rollback_failed", error=str(exc))


async def _relock_after_failed_apply(
    db: AsyncSession, cr_id: UUID, *, approver: User
) -> tuple[ChangeRequest, bool]:
    """Re-lock the row after the spine rolled back a failed ``apply()``.

    Returns ``(cr, approval_committed)``. The row is normally ``pending``
    again: the ``approved`` stamp was rolled back with ``apply()``. But
    ``apply()`` runs its own ``db.commit()``, and that commit persists the
    stamp too — so an ``apply()`` that committed and THEN raised leaves the
    row ``approved`` by this approver, never executed. That is this
    approval's own failure, not another actor's decision, and reporting it as
    "changed state mid-apply" would strand the row ``approved``: the expiry
    sweep only touches ``pending`` and nobody can decide it (#2911).

    Any other state means another actor decided the row between the rollback
    (which released our ``FOR UPDATE``) and this re-lock — a concurrent
    reject, cancel, expiry or approve. That is a :class:`DecisionConflict`,
    and the row is left exactly as they left it.
    """
    # The caller's rollback expired every loaded object, the signed-in
    # approver's ``User`` included. Reading ``approver.id`` on an expired
    # instance triggers a synchronous refresh, which raises MissingGreenlet
    # under asyncpg (#2911). Refresh it here, awaited, so the stamp (and the
    # caller's own reference to the user) reads loaded values again. A user
    # not attached to this session was never expired by its rollback.
    if approver in db:
        await db.refresh(approver)
    cr = await get_change_request(db, cr_id, for_update=True)
    if cr is None:
        raise DecisionConflict("Change request vanished mid-apply — investigate")
    if cr.state == "pending":
        return cr, False
    if cr.state == "approved" and cr.decided_by_user_id == approver.id and cr.executed_at is None:
        return cr, True
    raise DecisionConflict(
        f"Change request was decided by someone else while it was being applied "
        f"(state={cr.state!r})"
    )


async def requester_preview_text(
    db: AsyncSession, cr: ChangeRequest, *, zone_free: bool = False
) -> str | None:
    """``cr``'s preview re-rendered now under its requester's own reads, as at
    submit; ``None`` when that cannot be done (requester gone, operation
    unregistered, args no longer valid, the preview refused or raised).
    ``zone_free`` words it without any zone name, as a portal row's stored
    text is (every approver reads it, whatever they can read)."""
    from app.services.ai.operations import (  # noqa: PLC0415 — avoid cycle
        get_operation,
        previewing_for_requester,
    )

    if cr.requested_by_user_id is None:
        return None
    try:
        requester = await load_user_with_grants(db, cr.requested_by_user_id)
        op = get_operation(cr.operation)
        if requester is None or op is None:
            return None
        args = op.args_model.model_validate(cr.args or {})
        with previewing_for_requester(zone_free=zone_free):
            again = await op.preview(db, requester, args)
    except Exception as exc:  # noqa: BLE001 — the caller keeps what it has
        logger.warning("change_request.requester_preview_failed", error=str(exc))
        return None
    return again.preview_text if again.ok and again.preview_text else None


async def _recorded_preview_text(db: AsyncSession, cr: ChangeRequest, fresh: str) -> str:
    """The text to store on ``cr`` once the approval's re-run preview is in.

    ``fresh`` was rendered under the approver's reads, so it may name parents
    (a scope's subnet network) that a portal requester cannot read, and the
    requester reads the stored text back on every read of their own request.
    A portal row is therefore re-rendered under the requester's own reads, as
    at submit; if that cannot be done the text stored at submit stays, never
    ``fresh``. A gate row's requester is an operator who is shown the
    approver-side text."""
    if cr.origin == "gate":
        return fresh
    again = await requester_preview_text(db, cr, zone_free=True)
    return again if again is not None else cr.preview_text


async def _requester_error(
    db: AsyncSession,
    cr: ChangeRequest,
    *,
    error: str,
    detail: Any,
    rerun_preview: bool,
    requester_text: str | None = None,
) -> str:
    """The failure text a portal requester may read (#3642).

    ``error`` names whatever the APPROVER could read. Here: a target the
    requester cannot read is answered as an unknown id, as at submit; a
    refused re-preview is re-run under the requester so it words itself from
    their reads; collision warnings drop what they collided with. A text that
    is a plain sentence about the request itself passes through."""
    from app.services.ai.operations import (  # noqa: PLC0415 — avoid cycle
        get_operation,
        previewing_for_requester,
        unreadable_target_detail,
    )

    requester = None
    if cr.requested_by_user_id is not None:
        requester = await load_user_with_grants(db, cr.requested_by_user_id)
    op = get_operation(cr.operation)
    if requester is None or op is None:
        return _SAFE_FALLBACK
    try:
        args = op.args_model.model_validate(cr.args or {})
        hidden = unreadable_target_detail(requester, op, args)
        if hidden is not None:
            return hidden
        if requester_text is not None:
            # The refusal carried its own wording for the requester
            # (:mod:`app.services.refusal`); ``error`` keeps the full one.
            return requester_text
        if rerun_preview:
            # Stored on the request, so read by every approver: no zone named.
            with previewing_for_requester(zone_free=True):
                again = await op.preview(db, requester, args)
            if not again.ok:
                return again.detail or _SAFE_FALLBACK
            return _SAFE_FALLBACK
    except Exception as exc:  # noqa: BLE001
        logger.warning("change_request.requester_error_failed", error=str(exc))
        return _SAFE_FALLBACK
    if detail is not None:
        return _refusal_text(detail, requester_safe=True)
    return error


async def _stamp_apply_failed(
    db: AsyncSession,
    cr_id: UUID,
    *,
    approver: User,
    request: Request | None,
    note: str | None,
    error: str,
    detail: Any = None,
    rerun_preview: bool = False,
    requester_text: str | None = None,
) -> ChangeRequest:
    """Re-lock the (rolled-back) row and stamp ``pending → approved → failed``.

    Shared by every apply-time refusal except a permission error: a 4xx, a
    5xx and any other exception all end here (#2911). The
    approval transition was rolled back alongside ``apply()``, so replay it
    before ``mark_failed`` — unless ``apply()`` had already committed it, in
    which case only the failure is stamped (one ``approved`` audit row, not
    two). Raises :class:`DecisionConflict` if the row vanished or another
    actor decided it mid-apply.

    ``error`` was composed under the approver's reads, so on a portal request
    the requester-facing ``cr.error`` is re-composed under the requester's own
    (:func:`_requester_error`); the audit row keeps the approver's text
    (#3642)."""
    cr, approval_committed = await _relock_after_failed_apply(db, cr_id, approver=approver)
    requester_id = cr.requested_by_user_id
    if not approval_committed:
        # apply()'s commit carries the stamp and its audit row together
        # (#3549), so a committed approval is already audited.
        await mark_approved(db, cr, approver=approver, request=request, note=note)
    shown = error
    if cr.origin == "portal":
        shown = await _requester_error(
            db,
            cr,
            error=error,
            detail=detail,
            rerun_preview=rerun_preview,
            requester_text=requester_text,
        )
    await mark_failed(
        db,
        cr,
        approver=approver,
        requester_id=requester_id,
        request=request,
        error=shown,
        audit_error=error,
    )
    await db.commit()
    # ``modified_at`` is a server-side onupdate, so the flush expired it; the
    # callers serialise the row, and a sync lazy-load there is MissingGreenlet.
    await db.refresh(cr)
    logger.warning(
        "change_request.apply_failed",
        change_request_id=str(cr.id),
        operation=cr.operation,
        error=error,
    )
    return cr


REQUESTER_GONE_MESSAGE = (
    "The requester's account no longer exists, so this request cannot be "
    "provisioned. Reject it; the requester can submit it again from a current account."
)


SCOPE_CHANGED_MESSAGE = (
    "The change's scope changed since it was requested, so it can no longer be "
    "approved as reviewed. Reject it; the requester can cancel it and submit it "
    "again to capture the new scope."
)


def approval_refusal(approver: User, cr: ChangeRequest) -> DecisionError | None:
    """Why ``approver`` may not approve ``cr``, or ``None`` when they may.

    The identity and permission checks of :func:`approve_change_request`
    (steps 2-4b), in the order it makes them. Shared with the list API's
    per-row ``can_approve`` (#4189) so the queue offers Approve to exactly the
    approvers the server admits. Does not look at the row's state or expiry.
    """
    from app.services.ai import operations  # noqa: PLC0415
    from app.services.ai.operations import OperationPermissionError  # noqa: PLC0415
    from app.services.ai.operations_control import (  # noqa: PLC0415
        CONTROL_OPERATION_NAMES,
    )

    # Fail CLOSED when the requester row is gone (#5). ON DELETE SET NULL
    # nulls ``requested_by_user_id`` if the requester is deleted; the
    # self-approval guard below would then fail OPEN (None != approver.id
    # is always true), letting anyone rubber-stamp an orphaned request and
    # defeating two-person. Refuse instead. The words name what the APPROVER
    # can do (#4242): they cannot cancel (requester / superadmin only), they
    # can reject, and the requester can submit it again.
    if cr.requested_by_user_id is None:
        return DecisionConflict(REQUESTER_GONE_MESSAGE)
    # Self-approval is forbidden — the whole point of two-person.
    if approver.id == cr.requested_by_user_id:
        return DecisionForbidden("You cannot approve your own change request")

    op = operations.get_operation(cr.operation)
    if op is None:
        return DecisionError(f"Operation {cr.operation!r} is not registered")

    # Approver holds the approve capability.
    if not _can_approve(approver):
        return DecisionForbidden("Permission denied: need 'approve' on 'change_request'")

    # Approver holds the underlying operation's own permission.
    try:
        operations.enforce_operation_permission(approver, op)
    except OperationPermissionError as exc:
        return DecisionForbidden(str(exc))

    # A superadmin step inside the operation (a permanent delete, #4790): the
    # apply refuses a non-superadmin with the same error, which leaves the
    # request pending for one who may.
    if op.superadmin_when is not None:
        try:
            step_args = op.args_model.model_validate(cr.args or {})
        except Exception:  # noqa: BLE001 — the approve answers a stale schema itself
            step_args = None
        if step_args is not None and op.superadmin_when(step_args):
            step = operations.superadmin_step_refusal(approver, "This change")
            if step is not None:
                return DecisionForbidden(str(step))

    # Self-governance control ops (#62) are SUPERADMIN-ONLY to approve — IN
    # ADDITION to the checks above. A control op weakens the approval control
    # plane itself, so only a *different* superadmin may sign off. Without
    # this, a plain {approve, change_request} + {admin, approval_control}
    # holder could rubber-stamp turning the whole workflow off.
    if cr.operation in CONTROL_OPERATION_NAMES and not is_effective_superadmin(approver):
        return DecisionForbidden(
            "Approving a control-plane change to the approval workflow requires superadmin"
        )
    return None


async def approval_refusal_at_target(
    db: AsyncSession, approver: User, cr: ChangeRequest
) -> DecisionError | None:
    """:func:`approval_refusal` plus the operation's per-object gate (#4382).

    ``approval_refusal`` asks only the operation's type-wide permission, which
    admits a grant scoped to one subnet for an address request in another. An
    operation that declares ``target_refusal`` has the same function run by its
    ``apply``, so a row's ``can_approve`` matches what the press does. One
    ``db.get`` per row, served from the identity map for a repeated target.
    """
    from app.services.ai import operations  # noqa: PLC0415

    refusal = approval_refusal(approver, cr)
    if refusal is not None:
        return refusal
    op = operations.get_operation(cr.operation)
    if op is None or op.target_refusal is None:
        return None
    try:
        args = op.args_model.model_validate(cr.args or {})
    except Exception:  # noqa: BLE001 — the approve answers a stale schema itself
        return None
    target = await op.target_refusal(db, approver, args)
    return DecisionForbidden(str(target)) if target is not None else None


async def scope_drift_refusal(
    db: AsyncSession, approver: User, cr: ChangeRequest
) -> DecisionError | None:
    """The scope-drift refusal the approve press would answer, read without pressing (#5142).

    The queue's per-row ``can_approve`` asks only who the approver is, so a row
    whose preview no longer matches what was queued read as approvable on every
    reload and for every other approver until a press was refused. This re-runs
    the preview and applies step 5b's rule (gate rows only, an idempotent
    preview is not drift), so the list can say so. A preview that refuses (the
    target is gone, #5657) answers its own detail, as the press would end the
    request ``failed`` with it. Read-only; a preview that raises answers
    ``None`` and leaves the press to decide.
    """
    from app.services.ai import operations  # noqa: PLC0415

    if cr.origin != "gate" or cr.state != "pending":
        return None
    op = operations.get_operation(cr.operation)
    if op is None:
        return None
    try:
        args = op.args_model.model_validate(cr.args or {})
        preview = await op.preview(db, approver, args)
    except Exception:  # noqa: BLE001 — the press answers a failing preview itself
        return None
    if not preview.ok:
        # The target is gone (or the op can no longer be done as queued): the
        # press would end the request ``failed`` (step 5), so say so up front
        # (#5657). A preview forbidden only for THIS approver is not about the
        # row, and stays the press's to answer.
        if preview.forbidden_detail is not None:
            return None
        return DecisionConflict(preview.detail or "The operation can no longer be applied.")
    if preview.idempotent or preview.preview_text == cr.preview_text:
        return None
    return DecisionConflict(SCOPE_CHANGED_MESSAGE)


# Why a control request approved after the lock was lifted changes nothing
# (#7250), and the note such a row carried before it had ``not_made``.
LOCK_LIFTED_REASON = (
    "the approval lock was lifted before the decision, so the request no longer applies"
)
_LOCK_LIFTED_NOTE = "self-protection lock already off; gated change no longer applies"


def not_made_reason(result: dict[str, Any] | None) -> str | None:
    """Why an ``executed`` request's change was not carried out, else ``None``.

    Reads both the ``not_made`` key and the older rows that only carry the note.
    """
    if not result:
        return None
    if result.get("not_made"):
        return str(result["not_made"])
    return LOCK_LIFTED_REASON if result.get("note") == _LOCK_LIFTED_NOTE else None


async def approve_noop_reason(db: AsyncSession, approver: User, cr: ChangeRequest) -> str | None:
    """Why approving this pending request would change nothing, read without pressing (#7424).

    Only approval-control requests can resolve that way: the lock was lifted
    (step 4c) or the change is already in place (step 5a). Read-only; ``None``
    when unsure, which leaves the press to decide.
    """
    from app.services.ai import operations  # noqa: PLC0415
    from app.services.ai.operations_control import (  # noqa: PLC0415
        CONTROL_OPERATION_NAMES,
        is_controls_protected,
    )

    if cr.state != "pending" or cr.operation not in CONTROL_OPERATION_NAMES:
        return None
    op = operations.get_operation(cr.operation)
    if op is None:
        return None
    try:
        args = op.args_model.model_validate(cr.args or {})
        preview = await op.preview(db, approver, args)
    except Exception:  # noqa: BLE001 — the press answers a failing preview itself
        return None
    if preview.idempotent:
        return "the change is already in place"
    if getattr(args, "kind", None) != "unlock" and not await is_controls_protected(db):
        return LOCK_LIFTED_REASON
    return None


async def approve_change_request(
    db: AsyncSession,
    cr_id: UUID,
    *,
    approver: User,
    request: Request | None,
    note: str | None,
) -> ChangeRequest:
    """Approve + execute a pending change request — the two-person spine.

    Loads the row ``FOR UPDATE``, enforces every server-side invariant
    (steps 1–6 above), runs the underlying operation's ``apply()`` under
    ``approver``'s identity, and **commits**. On a successful apply the row
    is ``executed`` (with ``result``); on an apply-time failure the row is
    ``failed`` (with ``error``) and the function returns normally (the
    caller surfaces the terminal row). Raises a :class:`DecisionError`
    subclass for every refused-decision case before any mutation lands.
    """
    # Local import — operations imports this module's siblings, so importing
    # it at module top would risk a cycle.
    from app.services.ai import operations  # noqa: PLC0415
    from app.services.ai.operations import OperationPermissionError  # noqa: PLC0415

    # 1. Row lock + state guard — race-safe against a second approver.
    cr = await get_change_request(db, cr_id, for_update=True)
    if cr is None:
        raise DecisionNotFound(f"Change request {cr_id} not found")
    # 1b. A scoped API token must hold the write scope of the operation's own
    #     family (#3302); the route gate could only ask for "any write scope".
    #     Before the expiry branch, which writes (mark_expired + commit).
    _enforce_token_scope(request, cr.operation)
    if cr.state != "pending":
        raise DecisionConflict(already_decided_text(cr))
    # #10: one expiry convention everywhere — ``expires_at <= now`` means expired
    # (matches the sweep select + recheck), so a request can't be approved in the
    # same instant the sweep would expire it.
    if cr.expires_at <= datetime.now(UTC):
        # #13: route through the audited mark_expired transition (not a raw
        # field poke) so the change_request.expired audit row lands.
        await mark_expired(db, cr)
        await db.commit()
        raise DecisionConflict("Change request has expired")

    # 2-4b. Who may approve this row (requester gone, self-approval, the approve
    #     grant, the operation's own permission, control ops). One helper so the
    #     queue's ``can_approve`` (#4189) asks exactly what this asks.
    refusal = approval_refusal(approver, cr)
    if refusal is not None:
        raise refusal
    op = operations.get_operation(cr.operation)
    assert op is not None  # approval_refusal refused an unregistered operation

    # Re-validate frozen args (guards the rare redeploy-mid-flight schema change).
    # #6: never echo the Pydantic ValidationError back to the client — it
    # interpolates ``input_value`` (the frozen args). Log the detail
    # server-side and surface a generic message.
    try:
        args = op.args_model.model_validate(cr.args or {})
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "change_request.args_revalidation_failed",
            change_request_id=str(cr.id),
            operation=cr.operation,
            error=str(exc),
        )
        raise DecisionUnprocessable("Stored args no longer validate for this operation") from exc

    # 4c. Control-op gate-premise re-assertion (#62, #6). A queued control op
    #     (modify_approval_control) was created BECAUSE the self-protection lock
    #     was on; if the lock is now off (e.g. a concurrent break-glass unlock
    #     landed first), the second-superadmin protection premise has
    #     evaporated. Resolve the request idempotently rather than executing a
    #     weakening change under approver authority whose rationale is gone. The
    #     flag is read FOR UPDATE so this can't race a concurrent flip.
    from app.services.ai.operations_control import (  # noqa: PLC0415
        CONTROL_OPERATION_NAMES,
        ModifyApprovalControlArgs,
        control_gate_premise_lost,
    )

    if cr.operation in CONTROL_OPERATION_NAMES and isinstance(args, ModifyApprovalControlArgs):
        # A change already in place (break-glass got there first) is not one
        # that was "not made": step 5a resolves that (#7250).
        if (
            await control_gate_premise_lost(db, args)
            and not (await op.preview(db, approver, args)).idempotent
        ):
            requester_id = cr.requested_by_user_id
            await mark_approved(db, cr, approver=approver, request=request, note=note)
            await mark_executed(
                db,
                cr,
                approver=approver,
                requester_id=requester_id,
                request=request,
                result={
                    "idempotent": True,
                    "note": _LOCK_LIFTED_NOTE,
                    # The forwarded message and the console give this as the
                    # reason (#7250, #7424).
                    "not_made": LOCK_LIFTED_REASON,
                },
            )
            await db.commit()
            await db.refresh(cr)
            logger.info(
                "change_request.control_premise_lost",
                change_request_id=str(cr.id),
                operation=cr.operation,
                approver=str(approver.id),
            )
            return cr

    # 5. Stale-state re-check — do NOT execute a doomed op. If the re-run
    #    preview REFUSES (raises, or reports ok=False: the target is gone, the
    #    subnet is no longer empty, the address was taken), the operation can
    #    no longer be done as submitted, so the request ends ``failed`` with
    #    the reason, exactly like an apply() refusal (#2911). Contrast 5b: a
    #    preview that still succeeds but DIFFERS from what the approver
    #    reviewed is not a refusal, and stays pending with a 409.
    try:
        preview = await op.preview(db, approver, args)
    except OperationPermissionError as exc:
        # About this approver, as in step 4 — another may still approve.
        await _safe_rollback(db)
        raise DecisionForbidden(str(exc)) from exc
    except HTTPException as exc:
        await _safe_rollback(db)
        return await _stamp_apply_failed(
            db,
            cr_id,
            approver=approver,
            request=request,
            note=note,
            error=_refusal_text(exc.detail),
            detail=exc.detail,
            rerun_preview=True,
        )
    except Exception as exc:  # noqa: BLE001
        await _safe_rollback(db)
        logger.warning(
            "change_request.preview_failed", change_request_id=str(cr_id), error=str(exc)
        )
        return await _stamp_apply_failed(
            db,
            cr_id,
            approver=approver,
            request=request,
            note=note,
            error=_exception_text(exc),
        )
    if not preview.ok and preview.forbidden_detail is not None:
        # The target exists, but THIS approver can neither read nor act on
        # it (the preview answers it like an unknown id). Refuse the approver,
        # as step 4 does, and leave the request pending for one who can — not
        # ``failed`` as if the target were gone (#2934).
        await _safe_rollback(db)
        raise DecisionForbidden(preview.forbidden_detail)
    if not preview.ok:
        logger.info(
            "change_request.stale",
            change_request_id=str(cr.id),
            operation=cr.operation,
            detail=preview.detail,
            approver=str(approver.id),
        )
        # A preview is read-only, but roll back anyway so the stamp below
        # starts from the same state as every other refusal: it re-locks the
        # row and replays the approval before the failure.
        await _safe_rollback(db)
        return await _stamp_apply_failed(
            db,
            cr_id,
            approver=approver,
            request=request,
            note=note,
            error=preview.detail or "The operation can no longer be applied.",
            rerun_preview=True,
        )

    # 5a. Idempotent resolution (#62 concurrent break-glass). When the op's
    #     preview reports the target is ALREADY in the desired end-state
    #     (``idempotent=True``) — e.g. a break-glass deleted the policy / flipped
    #     the lock between request and approval — the effect this request asked
    #     for already happened. Resolve the request as EXECUTED with an
    #     "already in desired state" note WITHOUT re-running apply() (there's
    #     nothing left to do) and WITHOUT the scope-drift guard 409'ing on the
    #     changed preview text. This unwedges a CR whose effect was achieved out
    #     of band, instead of leaving it stuck pending / marking it failed.
    if preview.idempotent:
        requester_id = cr.requested_by_user_id
        cr.preview_text = await _recorded_preview_text(db, cr, preview.preview_text)
        await mark_approved(db, cr, approver=approver, request=request, note=note)
        await mark_executed(
            db,
            cr,
            approver=approver,
            requester_id=requester_id,
            request=request,
            result={
                "idempotent": True,
                "note": "already in desired state",
                "detail": preview.detail,
            },
        )
        await db.commit()
        await db.refresh(cr)
        logger.info(
            "change_request.idempotent",
            change_request_id=str(cr.id),
            operation=cr.operation,
            approver=str(approver.id),
            detail=preview.detail,
        )
        return cr

    # 5b. Scope-drift guard (#3b — TOCTOU). The frozen ``cr.preview_text`` is
    #     what the approver saw rendered when the request was created; each
    #     delete op's preview_text now embeds the CURRENT blast radius (#3a).
    #     If the fresh preview_text differs, the blast radius CHANGED between
    #     request and approval (e.g. the requester added 50 IPs to a subnet
    #     queued for soft-delete) — refuse so the approver never rubber-stamps
    #     a scope larger than the one they reviewed. Treat any drift as stale;
    #     the approver can only reject it (#4381) and the requester cancel and
    #     re-submit to capture the new scope.
    #     This closes the TOCTOU for both soft and permanent paths via one rule.
    #
    #     GATE ROWS ONLY (#696). The rule assumes the preview describes a
    #     blast radius over EXISTING state, which is true for a delete: if it
    #     moved, the approver is being asked to sign off on more than they
    #     read. A self-service provisioning request is the opposite shape —
    #     nothing exists yet, and the preview embeds the answer the allocator
    #     WOULD pick right now (e.g. the lowest free /26 in a block). Any
    #     unrelated carve elsewhere in that block changes that string, so a
    #     byte comparison would make the request permanently un-approvable
    #     through no fault of anyone's — and with a 14-day TTL that is the
    #     common case, not the edge case.
    #
    #     What actually protects a portal row is that its ``args`` are frozen
    #     and re-validated, and its preview is re-run and must still succeed
    #     (step 5a above) — so a request that has become impossible still
    #     fails. The approver is deciding "may this person have a /26 from
    #     this block", not "must it be 10.20.0.0/26"; which one they get is
    #     the same race-safe carve a manual create performs. The fresh text is
    #     written back below so the executed record shows what was really done.
    if cr.origin == "gate" and preview.preview_text != cr.preview_text:
        logger.info(
            "change_request.scope_drift",
            change_request_id=str(cr.id),
            operation=cr.operation,
            approver=str(approver.id),
            frozen_preview=cr.preview_text,
            fresh_preview=preview.preview_text,
        )
        raise DecisionConflict(SCOPE_CHANGED_MESSAGE)

    requester_id = cr.requested_by_user_id

    # #3b transparency: surface the freshly-rendered preview on the returned
    # row, so the executed record reflects exactly what was re-validated at
    # approve time. For a GATE row this equals the frozen text (any drift
    # 409'd above). For a PORTAL row (#696) it may legitimately differ — the
    # drift guard is skipped there — and this write-back is what records the
    # answer the allocator actually chose rather than the one previewed at
    # submit time. A portal row's text is re-rendered under the requester's
    # reads, not the approver's, since the requester reads it back.
    cr.preview_text = await _recorded_preview_text(db, cr, preview.preview_text)

    # Stamp the approval (pending → approved) but do NOT add its audit row
    # yet. apply() commits, so the stamp persists with the change and a retry
    # cannot apply twice; the audit row joins that same commit as its last
    # write (#3549). Adding it here took the audit-chain lock before apply()'s
    # dns_zone / subnet row locks, the reverse of every other path (#3501,
    # #3503), and could deadlock.
    _stamp_approved(cr, approver=approver, note=note)

    # 6. Dispatch apply() under the approver's identity. apply() runs its own
    #    mutation + audit + commit, which carries the approval audit row; on
    #    success the change_request.executed row (carrying both ids) follows.
    try:
        # #2040 — neither /change-requests nor /requests mounts
        # ``wake_publishing``, so open the collector here: an approved op's
        # ``collect_wake`` publishes after apply() commits (dropped on raise)
        # instead of being a silent no-op.
        with _audit_approval_at_commit(
            db, cr, approver=approver, request=request, note=note
        ) as approval_audit:
            async with collecting_wakes():
                # #6120 - the requester reads the result too, and may not read
                # what the approver can: a reservation note names no values.
                made_for = (
                    operations.applying_request(str(cr.id))
                    if cr.origin == "portal"
                    else nullcontext()
                )
                with sync_notes.values_hidden(requester_id != approver.id), made_for:
                    result = await op.apply(db, approver, args)
    except OperationPermissionError as exc:
        await _safe_rollback(db)
        raise DecisionForbidden(str(exc)) from exc
    except HTTPException as exc:
        # Every refusal at approve time is recorded on the request (#2911).
        # A 4xx from apply() used to leave the row pending (#11): the theory
        # was a raced precondition that might clear. In practice nobody is
        # told — the requester sees a pending row with no reason, and which
        # outcome a refusal got depended on whether the operation happened to
        # raise HTTPException or ValueError. So a 4xx ends ``failed`` with its
        # detail, exactly like a 5xx or any other exception; the requester
        # reads why and can re-submit. OperationPermissionError (above) is the
        # one refusal that stays pending: it is about THIS approver, and a
        # different approver may still approve.
        await _safe_rollback(db)
        return await _stamp_apply_failed(
            db,
            cr_id,
            approver=approver,
            request=request,
            note=note,
            error=_refusal_text(exc.detail),
            detail=exc.detail,
            requester_text=getattr(exc, "requester_text", None),
        )
    except Exception as exc:  # noqa: BLE001
        # apply() rolled back its own transaction; reload + lock to stamp the
        # failure (the approval transition was rolled back too).
        await _safe_rollback(db)
        logger.warning("change_request.apply_raised", change_request_id=str(cr_id), error=str(exc))
        return await _stamp_apply_failed(
            db,
            cr_id,
            approver=approver,
            request=request,
            note=note,
            error=_exception_text(exc),
            requester_text=getattr(exc, "requester_text", None),
        )

    if not approval_audit["written"]:
        # apply() did not commit; the spine's commit below carries both.
        _audit_approved(db, cr, approver=approver, request=request, note=note)
    await mark_executed(
        db,
        cr,
        approver=approver,
        requester_id=requester_id,
        request=request,
        result=result,
    )
    await db.commit()
    await db.refresh(cr)
    return cr


async def reject_change_request(
    db: AsyncSession,
    cr_id: UUID,
    *,
    approver: User,
    request: Request | None,
    note: str | None,
) -> ChangeRequest:
    """Decline a pending change request (``pending`` → ``rejected``).

    Needs ``approve,change_request``; like approve, the rejecter may not be
    the requester (a self-reject is a cancel). Commits + returns the terminal
    row, or raises a :class:`DecisionError` subclass for a refused decision.
    """
    if not _can_approve(approver):
        raise DecisionForbidden("Permission denied: need 'approve' on 'change_request'")
    cr = await get_change_request(db, cr_id, for_update=True)
    if cr is None:
        raise DecisionNotFound(f"Change request {cr_id} not found")
    _enforce_token_scope(request, cr.operation)
    if cr.requested_by_user_id is not None and approver.id == cr.requested_by_user_id:
        raise DecisionForbidden("You cannot reject your own request — cancel it instead")
    try:
        await mark_rejected(db, cr, approver=approver, request=request, note=note)
    except ChangeRequestStateError as exc:
        raise DecisionConflict(str(exc)) from exc
    await db.commit()
    await db.refresh(cr)
    return cr


def _enforce_token_scope(request: Request | None, operation: str) -> None:
    """:func:`enforce_operation_token_scope` as a :class:`DecisionForbidden`."""
    if request is None:
        return
    try:
        enforce_operation_token_scope(request, operation)
    except HTTPException as exc:
        raise DecisionForbidden(str(exc.detail)) from exc


def _can_approve(user: User) -> bool:
    """True when ``user`` holds ``{approve, change_request}``. Local import
    of the permission helper avoids an import cycle at module load."""
    from app.core.permissions import (  # noqa: PLC0415
        RESOURCE_TYPE_CHANGE_REQUEST,
        user_has_permission,
    )

    return user_has_permission(user, "approve", RESOURCE_TYPE_CHANGE_REQUEST)


__all__ = [
    "REQUESTER_GONE_MESSAGE",
    "approval_refusal",
    "approval_refusal_at_target",
    "ChangeRequestStateError",
    "DecisionConflict",
    "DecisionError",
    "DecisionForbidden",
    "DecisionNotFound",
    "DecisionUnprocessable",
    "approve_change_request",
    "create_change_request",
    "get_change_request",
    "list_change_requests",
    "mark_approved",
    "mark_cancelled",
    "mark_executed",
    "mark_expired",
    "mark_failed",
    "mark_rejected",
    "reject_change_request",
    "requester_preview_text",
]
