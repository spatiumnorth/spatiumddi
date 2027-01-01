"""Change-request lifecycle API — the two-person approval spine (#62).

This router is the operator-facing surface for the approval queue created
by ``services/approvals/gate.py``. A covered risky handler (delete_subnet,
delete_zone, …) returns ``202`` with a ``change_request`` id; the queue
sits here. A *different* eligible approver drives it to a terminal state:

* ``POST /{id}/approve`` — the two-person spine. Enforced server-side:
  approver != requester, approver holds ``{approve, change_request}``
  **and** the underlying operation's ``required_permission``; a permanent
  delete, a DHCP server group delete, a Trash purge or an approval-workflow
  control change also needs a superadmin approver. On approve
  the operation's ``preview()`` re-runs (stale-state guard); if still
  valid, ``apply()`` dispatches under the **approver's** identity and the
  audit ``executed`` row carries both user ids.
* ``POST /{id}/reject`` — an approver declines.
* ``POST /{id}/cancel`` — the requester (or a superadmin) withdraws.
* ``GET`` list / get — the queue + history.
* ``/policies`` CRUD — operator-tunable :class:`ApprovalPolicy` rows
  (superadmin only for writes).

The whole router is gated behind the ``governance.approvals`` feature
module (NN #14) via the ``require_module`` dependency on the include in
``api/v1/router.py``. Every state transition writes an ``audit_log`` row
before responding (NN #4) — owned by the service layer's ``mark_*``
helpers, committed here. Concurrency is handled with a row-level
``SELECT ... FOR UPDATE`` on the change_request plus the ``pending`` state
guard, so two racing approvers can't both execute (NN: only one wins, the
other sees 409).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.api.deps import DB, CurrentUser, SuperAdmin
from app.core.permissions import (
    RESOURCE_TYPE_CHANGE_REQUEST,
    is_effective_superadmin,
    user_has_permission,
)
from app.core.request_meta import clean_user_agent, client_ip
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.change_request import ApprovalPolicy, ChangeRequest
from app.services.ai.operations_control import (
    coverage_reducing_diffs,
    is_controls_protected,
    maybe_gate_control,
)
from app.services.api_token_scopes import enforce_operation_token_scope
from app.services.approvals.policy import (
    GATEABLE_ACTIONS,
    GATEABLE_RESOURCE_TYPES,
    gateable_pairs,
)
from app.services.approvals.service import (
    ChangeRequestStateError,
    DecisionError,
    approval_refusal,
    approve_change_request,
    approve_noop_reason,
    count_change_requests,
    get_change_request,
    list_change_requests,
    mark_cancelled,
    not_made_reason,
    reject_change_request,
    scope_drift_refusal,
)

router = APIRouter()


# ── Schemas ────────────────────────────────────────────────────────────────


class ChangeRequestResponse(BaseModel):
    id: uuid.UUID
    operation: str
    resource_type: str
    resource_id: str | None
    resource_display: str
    args: dict[str, Any]
    preview_text: str
    risk_reason: str
    state: str
    requested_by_user_id: uuid.UUID | None
    requested_by_display: str
    decided_by_user_id: uuid.UUID | None
    decided_by_display: str | None
    decision_note: str | None
    result: dict[str, Any] | None
    error: str | None
    expires_at: datetime
    decided_at: datetime | None
    executed_at: datetime | None
    created_at: datetime
    modified_at: datetime
    # Whether the CALLER may approve this row, asked of the same check the
    # approve endpoint makes (#4189); the server stays authoritative. False on
    # a row that is no longer pending. ``approve_blocked_reason`` is the
    # server's own refusal text when a pending row is refused.
    can_approve: bool = False
    approve_blocked_reason: str | None = None
    # Why an ``executed`` request's change was not carried out (#7424); null
    # when it was, or when nothing was left to change (``result.idempotent``).
    not_made: str | None = None
    # Why approving this pending row would change nothing (#7424). Only the
    # single GET fills it.
    approve_noop_reason: str | None = None


class DecisionBody(BaseModel):
    decision_note: str | None = Field(default=None, max_length=2000)


class ApprovalPolicyResponse(BaseModel):
    id: uuid.UUID
    name: str
    resource_type: str
    action: str
    min_count: int | None
    enabled: bool
    applies_to_superadmin: bool
    ttl_hours: int
    is_builtin: bool
    created_at: datetime
    modified_at: datetime


# Upper bound on ``min_count`` (#2). ``ge=1`` alone let a superadmin inflate
# the threshold to an astronomical value so an enabled-looking policy gates
# nothing — bound it so an inflated threshold is rejected at the schema layer
# (422) before it can be used as a side-door. Generous: a real op never touches
# this many rows.
_MIN_COUNT_MAX = 1_000_000

# What a threshold does today (#5192). Every gated operation is checked one row
# at a time (``gate_or_execute`` counts it as 1; no caller passes a count), so a
# threshold above 1 matches nothing until a bulk operation passes a real count
# (#717). An API client reads this in the OpenAPI document, the console in the
# dialog hint; both have to say the same thing.
_MIN_COUNT_DESCRIPTION = (
    "Minimum number of rows an operation must touch before it is held. Null "
    "holds every matching operation. Every gated operation is checked one row "
    "at a time, so 1 holds every matching operation and a value above 1 "
    "matches nothing yet: no operation passes a row count above 1."
)


class ApprovalPolicyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    resource_type: str = Field(min_length=1, max_length=100)
    action: str = Field(min_length=1, max_length=50)
    min_count: int | None = Field(
        default=None, ge=1, le=_MIN_COUNT_MAX, description=_MIN_COUNT_DESCRIPTION
    )
    enabled: bool = False
    applies_to_superadmin: bool = True
    ttl_hours: int = Field(default=168, ge=1, le=8760)


class ApprovalPolicyUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    resource_type: str | None = Field(default=None, min_length=1, max_length=100)
    action: str | None = Field(default=None, min_length=1, max_length=50)
    min_count: int | None = Field(
        default=None, ge=1, le=_MIN_COUNT_MAX, description=_MIN_COUNT_DESCRIPTION
    )
    enabled: bool | None = None
    applies_to_superadmin: bool | None = None
    ttl_hours: int | None = Field(default=None, ge=1, le=8760)


# ── Serialisers ──────────────────────────────────────────────────────────────


def _cr_to_response(cr: ChangeRequest, viewer: User) -> ChangeRequestResponse:
    refusal = approval_refusal(viewer, cr) if cr.state == "pending" else None
    return ChangeRequestResponse(
        can_approve=cr.state == "pending" and refusal is None,
        approve_blocked_reason=str(refusal) if refusal is not None else None,
        id=cr.id,
        operation=cr.operation,
        resource_type=cr.resource_type,
        resource_id=cr.resource_id,
        resource_display=cr.resource_display,
        args=cr.args or {},
        preview_text=cr.preview_text,
        risk_reason=cr.risk_reason,
        state=cr.state,
        requested_by_user_id=cr.requested_by_user_id,
        requested_by_display=cr.requested_by_display,
        decided_by_user_id=cr.decided_by_user_id,
        decided_by_display=cr.decided_by_display,
        decision_note=cr.decision_note,
        result=cr.result,
        not_made=not_made_reason(cr.result),
        error=cr.error,
        expires_at=cr.expires_at,
        decided_at=cr.decided_at,
        executed_at=cr.executed_at,
        created_at=cr.created_at,
        modified_at=cr.modified_at,
    )


async def _cr_to_response_with_drift(
    db: DB, cr: ChangeRequest, viewer: User
) -> ChangeRequestResponse:
    """:func:`_cr_to_response`, plus the scope-drift refusal the press would give (#5142)
    and whether it would change nothing (#7424).

    Without it a pending row whose scope drifted since it was queued reads as
    approvable to every approver, and on every reload, until a press is
    refused. The re-run preview is too costly for a list (#5283: 50 approvable
    rows took ~850 ms), so only the single GET uses this; the list stays cheap
    and the Queue asks the single GET per row, lazily.
    """
    item = _cr_to_response(cr, viewer)
    if item.can_approve:
        drift = await scope_drift_refusal(db, viewer, cr)
        if drift is not None:
            item.can_approve = False
            item.approve_blocked_reason = str(drift)
        else:
            item.approve_noop_reason = await approve_noop_reason(db, viewer, cr)
    return item


def _policy_to_response(p: ApprovalPolicy) -> ApprovalPolicyResponse:
    return ApprovalPolicyResponse(
        id=p.id,
        name=p.name,
        resource_type=p.resource_type,
        action=p.action,
        min_count=p.min_count,
        enabled=p.enabled,
        applies_to_superadmin=p.applies_to_superadmin,
        ttl_hours=p.ttl_hours,
        is_builtin=p.is_builtin,
        created_at=p.created_at,
        modified_at=p.modified_at,
    )


def _audit_policy(
    db: DB,
    *,
    user: User,
    request: Request,
    action: str,
    policy_id: str,
    name: str,
    new_value: dict[str, Any] | None = None,
) -> None:
    """Append an ``audit_log`` row for an ``approval_policy`` mutation (NN #4)."""
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            source_ip=client_ip(request),
            user_agent=clean_user_agent(request.headers.get("user-agent")),
            action=action,
            resource_type="approval_policy",
            resource_id=policy_id,
            resource_display=name,
            new_value=new_value,
        )
    )


def _validate_gateable(action: str | None, resource_type: str | None) -> None:
    """Reject a policy whose (action, resource_type) isn't currently wired to
    a registered risky operation (#4 — no enabled-but-inert policies).

    Only validates the fields that are present (so a PUT touching just
    ``enabled`` doesn't re-validate the unchanged action). ``"*"`` wildcard
    resource_types are P2-only (bulk ops) and rejected in P1.
    """
    if action is not None and action not in GATEABLE_ACTIONS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                f"action {action!r} is not gateable yet — supported: " f"{sorted(GATEABLE_ACTIONS)}"
            ),
        )
    if resource_type is not None and resource_type not in GATEABLE_RESOURCE_TYPES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                f"resource_type {resource_type!r} is not gateable yet — supported: "
                f"{sorted(GATEABLE_RESOURCE_TYPES)}"
            ),
        )
    # Both axes may individually be gateable while the PAIR maps to no
    # registered risky operation (e.g. ('admin','subnet')). Such a policy
    # would validate but ``match_policy`` could never select it — an
    # enabled-but-inert fail-open. Reject the pair unless an op declares it.
    if action is not None and resource_type is not None:
        if (action, resource_type) not in gateable_pairs():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    f"no risky operation gates ({action!r}, {resource_type!r}); a policy for "
                    f"this pair would never fire — supported pairs: "
                    f"{sorted(gateable_pairs())}"
                ),
            )


def _can_see_all_change_requests(user: User) -> bool:
    """READ RULE (#1): who may see EVERY change request (not just their own).

    A change request row leaks the frozen args / preview_text / target /
    requester / approver. Only callers who can act on the governance surface
    should see the whole queue:

    * an **effective superadmin** (governance admin); or
    * a holder of ``{approve, change_request}`` (an eligible approver who
      needs the queue to do their job).

    Everyone else — including a plain ``{read, change_request}`` holder — sees
    only the rows they themselves requested (``requested_by_user_id ==
    caller.id``). The list endpoint forces that scope; get/{id} 404s on a row
    the caller may not see (404, not 403, so existence isn't confirmed).

    ``read`` on ``change_request`` is NOT a precondition (#1863): the scope is
    the gate. An editor whose write a policy queued holds no such grant, and
    still has to see — and be able to cancel — the request it made.
    """
    return is_effective_superadmin(user) or user_has_permission(
        user, "approve", RESOURCE_TYPE_CHANGE_REQUEST
    )


# ── Change-request queue ───────────────────────────────────────────────────


@router.get("", response_model=list[ChangeRequestResponse])
async def list_requests(
    current_user: CurrentUser,
    db: DB,
    response: Response,
    state: str | None = None,
    resource_type: str | None = None,
    mine: bool = False,
    limit: int = 100,
    offset: int = 0,
) -> list[ChangeRequestResponse]:
    """List change requests newest-first. ``mine=true`` scopes to the
    caller's own requests; ``state`` / ``resource_type`` filter (``state``
    takes a comma list, e.g. ``executed,rejected``). ``offset`` pages past
    ``limit`` and ``X-Total-Count`` carries the number of requests matching
    the filters *before* the window, so a client can say "200 of 208" rather
    than present a cut list as the whole history (#4383).

    READ RULE (#1): a caller who isn't a superadmin / approve-holder is
    ALWAYS scoped to their own requests regardless of the ``mine`` flag — a
    plain ``{read, change_request}`` holder can never enumerate the platform
    queue (which leaks args / preview / target / requester / approver)."""
    # No ``read`` gate (#1863): the own-rows scope below IS the access rule.
    # A requester whose write a policy queued holds no ``read,change_request``
    # (only Change Approver does), yet must see — and cancel — its own row.
    if _can_see_all_change_requests(current_user):
        scope_user_id = current_user.id if mine else None
    else:
        # Force own-scope — ignore the requested ``mine`` value.
        scope_user_id = current_user.id
    response.headers["X-Total-Count"] = str(
        await count_change_requests(
            db,
            state=state,
            resource_type=resource_type,
            requested_by_user_id=scope_user_id,
            origin="gate",
        )
    )
    rows = await list_change_requests(
        db,
        state=state,
        resource_type=resource_type,
        requested_by_user_id=scope_user_id,
        # #696 — this queue is the GATE's. Self-service portal rows live in
        # the same table under origin='portal' and are served by /requests;
        # without this pin they would leak into the #62 admin page.
        origin="gate",
        limit=max(1, min(limit, 500)),
        offset=max(0, offset),
    )
    # No per-row drift preview here (#5142): the Queue asks GET /{id} lazily.
    return [_cr_to_response(r, current_user) for r in rows]


# ── Approval policies (operator-tunable rules) ─────────────────────────────


class GateablePair(BaseModel):
    action: str
    resource_type: str


@router.get("/policies/gateable", response_model=list[GateablePair])
async def list_gateable_pairs(_admin: SuperAdmin) -> list[GateablePair]:
    """The ``(action, resource_type)`` pairs a policy can be saved for (#4910):
    what ``_validate_gateable`` accepts, so the editor offers only those."""
    return [
        GateablePair(action=a, resource_type=r)
        for a, r in sorted(gateable_pairs())
        if a in GATEABLE_ACTIONS and r in GATEABLE_RESOURCE_TYPES
    ]


@router.get("/policies", response_model=list[ApprovalPolicyResponse])
async def list_policies(_admin: SuperAdmin, db: DB) -> list[ApprovalPolicyResponse]:
    # #2: the policy list exposes which (resource, threshold) pairs are
    # un-gated, plus the ``applies_to_superadmin`` flag — an attacker could use
    # it to learn what to delete to dodge approval. Gate on SuperAdmin, matching
    # the create/update/delete handlers (the frontend already hides the tab from
    # non-superadmins).
    rows = (
        (await db.execute(select(ApprovalPolicy).order_by(ApprovalPolicy.name.asc())))
        .scalars()
        .all()
    )
    return [_policy_to_response(p) for p in rows]


@router.post(
    "/policies",
    response_model=ApprovalPolicyResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_policy(
    body: ApprovalPolicyCreate,
    _admin: SuperAdmin,
    db: DB,
    request: Request,
) -> ApprovalPolicyResponse:
    _validate_gateable(body.action, body.resource_type)
    policy = ApprovalPolicy(
        name=body.name,
        resource_type=body.resource_type,
        action=body.action,
        min_count=body.min_count,
        enabled=body.enabled,
        applies_to_superadmin=body.applies_to_superadmin,
        ttl_hours=body.ttl_hours,
        is_builtin=False,
    )
    db.add(policy)
    await db.flush()
    _audit_policy(
        db,
        user=_admin,
        request=request,
        action="write",
        policy_id=str(policy.id),
        name=policy.name,
        new_value={
            "resource_type": policy.resource_type,
            "action": policy.action,
            "min_count": policy.min_count,
            "enabled": policy.enabled,
        },
    )
    await db.commit()
    await db.refresh(policy)
    return _policy_to_response(policy)


@router.put("/policies/{policy_id}")
async def update_policy(
    policy_id: uuid.UUID,
    body: ApprovalPolicyUpdate,
    _admin: SuperAdmin,
    db: DB,
    request: Request,
):  # noqa: ANN201 — ApprovalPolicyResponse OR a 202 JSONResponse (gated)
    policy = await db.get(ApprovalPolicy, policy_id)
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Approval policy not found"
        )
    changes = body.model_dump(exclude_unset=True)
    # Validate the post-update (action, resource_type) — an operator can't
    # repoint a policy at an action/type that isn't wired yet (#4).
    _validate_gateable(
        changes.get("action", policy.action),
        changes.get("resource_type", policy.resource_type),
    )

    # #62 self-governance lock: detect every COVERAGE-REDUCING transition on
    # this PUT and gate the whole edit behind a second superadmin when the lock
    # is on. Coverage-reducing = enabled true→false, applies_to_superadmin
    # true→false, resource_type changed, action changed, min_count raised, or
    # min_count set NULL→value (NULL is always-gate = strongest). A superadmin
    # used to be able to neuter a policy INLINE by repointing resource_type /
    # action to a non-matching pair or inflating min_count while keeping
    # enabled=true so it LOOKED live but matched nothing — #2's side-door.
    # Strengthening / neutral edits (name, ttl, enabling, raising the superadmin
    # gate, lowering min_count, min_count→NULL) stay inline.
    # ``maybe_gate_control`` short-circuits to None the instant the lock is off,
    # so the inline path below is byte-identical to today. The WHOLE proposed
    # ``changes`` payload rides into the gate so the approved op replays the
    # exact edit (not just the weakening half) under the approver.
    if await is_controls_protected(db) and coverage_reducing_diffs(policy, changes):
        pending = await maybe_gate_control(
            db,
            _admin,
            request,
            kind="update_policy",
            policy_id=policy_id,
            update_payload=changes,
            resource_type="approval_policy",
            resource_id=str(policy_id),
            resource_display=policy.name,
        )
        if pending is not None:
            from fastapi.responses import JSONResponse  # noqa: PLC0415

            return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content=pending.as_dict())

    for field, value in changes.items():
        setattr(policy, field, value)
    _audit_policy(
        db,
        user=_admin,
        request=request,
        action="write",
        policy_id=str(policy.id),
        name=policy.name,
        new_value=changes,
    )
    await db.commit()
    await db.refresh(policy)
    return _policy_to_response(policy)


@router.delete("/policies/{policy_id}")
async def delete_policy(
    policy_id: uuid.UUID,
    _admin: SuperAdmin,
    db: DB,
    request: Request,
):  # noqa: ANN201 — 204 (deleted) OR a 202 JSONResponse (gated)
    policy = await db.get(ApprovalPolicy, policy_id)
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Approval policy not found"
        )
    if policy.is_builtin:
        # Built-in policies are kept for the registry-completeness check;
        # toggle ``enabled`` off instead of deleting them.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Built-in policies cannot be deleted — disable them instead",
        )

    # #62 self-governance lock: deleting a policy is a WEAKENING change →
    # gate behind a second superadmin when the lock is on. Off → inline 204.
    if await is_controls_protected(db):
        pending = await maybe_gate_control(
            db,
            _admin,
            request,
            kind="delete_policy",
            policy_id=policy_id,
            resource_type="approval_policy",
            resource_id=str(policy_id),
            resource_display=policy.name,
        )
        if pending is not None:
            from fastapi.responses import JSONResponse  # noqa: PLC0415

            return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content=pending.as_dict())

    name = policy.name
    await db.delete(policy)
    _audit_policy(
        db,
        user=_admin,
        request=request,
        action="delete",
        policy_id=str(policy_id),
        name=name,
    )
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{cr_id}", response_model=ChangeRequestResponse)
async def get_request(cr_id: uuid.UUID, current_user: CurrentUser, db: DB) -> ChangeRequestResponse:
    # No ``read`` gate (#1863) — the 404 below is the access rule.
    cr = await get_change_request(db, cr_id)
    # READ RULE (#1): 404 (not 403) unless the caller is the requester, holds
    # approve, or is a superadmin — so a non-eligible caller can't even confirm
    # a given change-request id EXISTS, let alone read its contents.
    # #696 — a portal row is not part of this queue; 404 it here so the two
    # surfaces stay disjoint (it is readable via /requests/{id} instead).
    if (
        cr is None
        or cr.origin != "gate"
        or (
            not _can_see_all_change_requests(current_user)
            and cr.requested_by_user_id != current_user.id
        )
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Change request not found"
        )
    return await _cr_to_response_with_drift(db, cr, current_user)


async def _assert_gate_row(db: DB, cr_id: uuid.UUID) -> None:
    """404 unless ``cr_id`` is a GATE row (#696).

    The decision endpoints below drive the shared approve spine, which is
    origin-agnostic by design. Without this check they are a side door into
    the self-service portal: a portal request could be approved — and
    therefore PROVISIONED — through /change-requests even when the
    ``governance.requests`` module that owns it is disabled, bypassing its
    feature gate entirely. The list/get endpoints already pin origin; the
    decision endpoints need the same pin.
    """
    cr = await get_change_request(db, cr_id)
    if cr is None or cr.origin != "gate":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Change request not found"
        )


@router.post("/{cr_id}/approve", response_model=ChangeRequestResponse)
async def approve_request(
    cr_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    request: Request,
    body: DecisionBody | None = None,
) -> ChangeRequestResponse:
    """Approve and execute a pending change request — the two-person spine.

    Thin wrapper over ``services.approvals.service.approve_change_request``,
    which owns every server-side invariant (never trusting the UI) so this
    HTTP path and the AI propose→apply path enforce them identically:

    1. The row is loaded ``FOR UPDATE`` and must still be ``pending`` (a
       racing approver loses with 409); an expired row routes through the
       audited ``mark_expired`` then 409s.
    2. **Self-approval blocked** — ``approver.id != requested_by_user_id``;
       a request whose requester was deleted (``requested_by_user_id`` NULL)
       is refused (409) rather than failing open.
    3. Approver holds ``{approve, change_request}``.
    4. Approver holds the underlying operation's ``required_permission`` —
       they can't rubber-stamp a delete they couldn't perform themselves.
       A permanent delete, a DHCP server group delete, a Trash purge or an
       approval-workflow control change also needs a superadmin approver
       (#4790); anyone else gets 403 and the row stays ``pending``.
    5. The operation's ``preview()`` re-runs under the approver. If it
       refuses (target gone / now non-empty / synthesised), the operation
       does NOT execute and the row ends ``failed`` with the reason (200,
       #2911). A refusal about the approver — a target that exists but
       they cannot reach — answers 403 and the row stays ``pending`` for
       another approver (#2934). If it still succeeds but its scope
       differs from what the approver reviewed, the approve answers 409 and
       the row stays ``pending``: the approver can reject it, and the requester
       can cancel and re-submit.
    6. ``apply()`` dispatches under the **approver's** identity; the audit
       ``executed`` row carries the approver as actor and the requester id
       in ``old_value.requested_by``. If ``apply()`` refuses — a 4xx, a 5xx
       or any other exception — the row is stamped ``approved`` then
       ``failed`` with the reason in ``error`` and the call answers 200
       (#2911), so the requester can read why. The one exception is a
       permission error about this approver: 403, left ``pending``, since a
       different approver may still approve.
    """
    await _assert_gate_row(db, cr_id)
    note = body.decision_note if body is not None else None

    # Delegate to the single two-person spine (services/approvals/service.py)
    # so this HTTP path and the AI propose→apply path enforce the IDENTICAL
    # invariants (#5 fail-closed on a deleted requester, #2911 every apply
    # refusal but a permission error ends failed, #13 expiry routes through
    # the audited mark_expired, #14 mark_failed carries the requester id,
    # #15 guarded rollback). DecisionError subclasses carry the right HTTP status.
    try:
        cr = await approve_change_request(
            db, cr_id, approver=current_user, request=request, note=note
        )
    except DecisionError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return _cr_to_response(cr, current_user)


@router.post("/{cr_id}/reject", response_model=ChangeRequestResponse)
async def reject_request(
    cr_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    request: Request,
    body: DecisionBody | None = None,
) -> ChangeRequestResponse:
    """Decline a pending request. Needs ``approve,change_request``; like
    approve, the rejecter may not be the requester (a self-reject is just a
    cancel — use that)."""
    await _assert_gate_row(db, cr_id)
    note = body.decision_note if body is not None else None
    try:
        cr = await reject_change_request(
            db, cr_id, approver=current_user, request=request, note=note
        )
    except DecisionError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return _cr_to_response(cr, current_user)


@router.post("/{cr_id}/cancel", response_model=ChangeRequestResponse)
async def cancel_request(
    cr_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    request: Request,
    body: DecisionBody | None = None,
) -> ChangeRequestResponse:
    """Withdraw a pending request. Only the original requester or a
    superadmin may cancel."""
    cr = await get_change_request(db, cr_id, for_update=True)
    # #696 — gate rows only; a portal row is cancelled via /requests.
    if cr is None or cr.origin != "gate":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Change request not found"
        )
    enforce_operation_token_scope(request, cr.operation)  # #3302
    is_requester = (
        cr.requested_by_user_id is not None and current_user.id == cr.requested_by_user_id
    )
    if not is_requester and not is_effective_superadmin(current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the requester or a superadmin can cancel this request",
        )
    # #5: pass the optional note INTO mark_cancelled so it lands on both the row
    # and the change_request.cancelled audit row (was set after the audit wrote,
    # so it never reached audit_log).
    note = body.decision_note if body is not None else None
    try:
        await mark_cancelled(db, cr, user=current_user, request=request, note=note)
    except ChangeRequestStateError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    await db.commit()
    await db.refresh(cr)
    return _cr_to_response(cr, current_user)


__all__ = ["router"]
