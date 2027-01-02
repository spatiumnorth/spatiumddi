"""Operator step-up for actions that mint or expose a credential (#1355).

#408 put a step-up on secret reveals so a stolen session cannot simply read
them. That only holds if a session cannot mint itself a fresh credential
without one, so the same step-up guards creating or promoting a superadmin,
resetting a superadmin's password, minting an API token, reading an auth
provider's secrets, the backup actions that hand out or load the whole
install (a backup with secrets, a restore, reading a stored archive, adding or
changing a backup destination), approving an appliance, and the host settings
that let someone onto the appliance hosts or decide what they install.

Every other password check inside a session follows the same attempt limit and
audit rule: :func:`require_local_password` for the routes that take only a
local password (change password, appliance delete, factory reset).

The check is :func:`app.services.reauth.reverify_operator`: a local user's
password, or an external user's TOTP code. Wrong answers spend the
per-account step-up budget (#1241), which fails closed while it cannot be
read. An attempt is claimed before the answer is checked and stays counted
only if it was wrong, so requests sent together cannot pass the limit. An
omitted answer is refused without spending it. Every attempt is
audited with the method used, including one refused because the budget is
already spent.

:func:`stepup_attempt` is the claim-check-settle every check goes through. The
#408 secret reveals reach it through :func:`require_operator_stepup` (#1413);
the MFA endpoints in ``api/v1/auth/router.py`` check more than one factor, so
they use it directly. :func:`refuse_if_stepup_blocked` only reads the budget,
for a request with no answer. Either way the budget logic exists once.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import datetime

from fastapi import HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth_throttle import (
    StepupThrottleBusy,
    StepupThrottleUnavailable,
    claim_stepup_attempt,
    settle_stepup_attempt,
    stepup_block_seconds_left,
    stepup_password_blocked,
)
from app.core.denial_audit import note_denial_audited
from app.models.audit import AuditLog
from app.models.auth import User
from app.services.mfa import UNREADABLE_SECOND_FACTOR
from app.services.reauth import (
    ReauthOutcome,
    local_password_matches,
    reverify_operator,
    uses_local_password,
)
from app.services.superadmin_grant import SuperadminModel, newly_superadmin


def stepup_method(user: User) -> str:
    """What the user proves at a step-up: ``password`` or ``totp``."""
    return "password" if uses_local_password(user) else "totp"


# Set on the 403 for an omitted step-up, so a client can prompt and resubmit.
STEPUP_REQUIRED_HEADER = "X-Stepup-Required"

_UNAVAILABLE_DETAIL = (
    "This needs a password or authenticator check, and the attempt "
    "limiter is unavailable. Try again in a minute."
)


def _unavailable(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=detail,
        headers={"Retry-After": "60"},
    )


async def _spent(user: User) -> HTTPException:
    seconds = await stepup_block_seconds_left(user.id)
    minutes = max(1, -(-seconds // 60))
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail=f"Too many incorrect attempts. Try again in {minutes} minute(s).",
        headers={"Retry-After": str(seconds)},
    )


async def refuse_if_stepup_blocked(
    user: User, *, unavailable_detail: str = _UNAVAILABLE_DETAIL
) -> None:
    """429 once the account has spent its wrong-answer budget (#1241).

    Spends nothing, so it is only for a request that brings no answer to
    check. A check of an answer goes through :func:`stepup_attempt`.

    503 while the budget cannot be read: the throttle fails closed, so a
    Redis outage pauses step-ups rather than lifting the limit. The 429
    carries ``Retry-After`` with the time left on the block (#1413).
    """
    try:
        blocked = await stepup_password_blocked(user.id)
    except StepupThrottleUnavailable:
        raise _unavailable(unavailable_detail) from None
    if blocked:
        raise await _spent(user)


class StepupAttempt:
    """One claimed attempt. It stays counted unless :meth:`passed` is called."""

    wrong = True

    def passed(self) -> None:
        """The answer was right, or no answer was judged."""
        self.wrong = False


@asynccontextmanager
async def stepup_attempt(
    user: User,
    *,
    answered: bool = True,
    on_blocked: Callable[[], Awaitable[None]] | None = None,
    unavailable_detail: str = _UNAVAILABLE_DETAIL,
) -> AsyncIterator[StepupAttempt]:
    """Claim, check, settle: the one way to check an answer inside a session.

    The block holds the check and nothing else, so that an action which fails
    after a right answer costs nothing. Leaving it without
    :meth:`StepupAttempt.passed` counts a wrong answer, an exception or a
    dropped connection included.

    ``answered=False`` is a request that brings no answer: it is refused while
    the budget is spent and costs nothing. ``on_blocked`` runs before a 429,
    for the caller's audit row.
    """
    attempt_id: str | None = None
    try:
        if answered:
            try:
                attempt_id = await claim_stepup_attempt(user.id)
            except StepupThrottleUnavailable:
                raise _unavailable(unavailable_detail) from None
            except StepupThrottleBusy:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Too many checks for this account at once. Try again in a moment.",
                    headers={"Retry-After": "5"},
                ) from None
            if attempt_id is None:
                raise await _spent(user)
        else:
            await refuse_if_stepup_blocked(user, unavailable_detail=unavailable_detail)
    except HTTPException as exc:
        if exc.status_code == status.HTTP_429_TOO_MANY_REQUESTS and on_blocked:
            await on_blocked()
        raise
    attempt = StepupAttempt()
    try:
        yield attempt
    finally:
        if attempt_id is not None:
            # Shielded: a request cancelled here must still close its claim.
            await asyncio.shield(settle_stepup_attempt(user.id, attempt_id, wrong=attempt.wrong))


def denied_stepup_row(
    user: User,
    *,
    action: str,
    resource_type: str,
    resource_id: str,
    resource_display: str,
    reason: str,
    method: str | None = None,
) -> AuditLog:
    note_denial_audited()
    return AuditLog(
        user_id=user.id,
        user_display_name=user.display_name,
        auth_source=user.auth_source,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        resource_display=resource_display,
        result="denied",
        error_detail=reason,
        new_value={"stepup_method": method or stepup_method(user)},
    )


def refuse_api_token_auth(request: Request) -> None:
    """403 when the caller authenticated with an API token (#4738).

    Collecting a rotated successor secret must need an interactive session:
    otherwise a leaked token could renew itself forever. The agent-key
    overlap routes use it for the same reason.
    """
    if getattr(request.state, "api_token_id", None) is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This needs an interactive session, not an API token.",
        )


def audit_blocked_stepup(
    db: AsyncSession,
    user: User,
    *,
    action: str,
    resource_type: str,
    resource_id: str,
    resource_display: str,
    method: str | None = None,
) -> Callable[[], Awaitable[None]]:
    """An ``on_blocked`` for :func:`stepup_attempt` that audits and commits the
    429. A refusal because the budget is spent is still an attempt, and the one
    most worth seeing in the log (#1413). A limiter outage (503) is not an
    attempt at all, so it is not audited."""

    async def _audit() -> None:
        db.add(
            denied_stepup_row(
                user,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                resource_display=resource_display,
                reason="stepup_blocked",
                method=method,
            )
        )
        await db.commit()

    return _audit


async def require_local_password(
    db: AsyncSession,
    user: User,
    password: str,
    *,
    action: str,
    resource_type: str,
    resource_id: str,
    resource_display: str,
    refusal_status: int,
    refusal_detail: str,
    wrong_reason: str = "bad_credential",
    unavailable_detail: str = _UNAVAILABLE_DETAIL,
) -> None:
    """Check the caller's local password or raise, under the shared budget.

    For the routes whose body takes a password and nothing else. The status and
    detail of a refusal are the route's own, which clients read. An account
    with no local password is refused without spending the budget, and so is
    an empty answer. Refusals are audited and committed here."""
    audit = {
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "resource_display": resource_display,
    }
    checkable = bool(password and user.hashed_password)
    async with stepup_attempt(
        user,
        answered=checkable,
        on_blocked=audit_blocked_stepup(db, user, method="password", **audit),
        unavailable_detail=unavailable_detail,
    ) as attempt:
        matched = checkable and local_password_matches(user, password)
        if matched:
            attempt.passed()
    if matched:
        return
    if not user.hashed_password:
        reason = "no_local_password"
    elif not password:
        reason = "stepup_missing"
    else:
        reason = wrong_reason
    db.add(denied_stepup_row(user, reason=reason, method="password", **audit))
    await db.commit()
    raise HTTPException(status_code=refusal_status, detail=refusal_detail)


async def require_operator_stepup(
    db: AsyncSession,
    user: User,
    *,
    password: str | None,
    totp_code: str | None,
    action: str,
    resource_type: str,
    resource_id: str,
    resource_display: str,
    totp_at: datetime | None = None,
) -> str:
    """Re-confirm ``user`` or raise. Returns the method used, for the
    caller's success audit row. A refusal is audited and committed here,
    since the caller's transaction never reaches its own commit.
    ``totp_at``: see :func:`app.services.reauth.reverify_operator`."""
    audit = {
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "resource_display": resource_display,
    }
    # An omitted step-up is not a guess, so it does not spend the budget: a
    # client that predates #1355 (or an empty dialog) would otherwise lock
    # the account out of every step-up, MFA changes included, for 15 min.
    missing = not password and not totp_code
    async with stepup_attempt(
        user, answered=not missing, on_blocked=audit_blocked_stepup(db, user, **audit)
    ) as attempt:
        outcome = reverify_operator(user, password=password, totp_code=totp_code, totp_at=totp_at)
        # Only a wrong answer stays counted against the budget.
        if outcome is not ReauthOutcome.BAD_CREDENTIAL:
            attempt.passed()
    if outcome is ReauthOutcome.OK:
        return stepup_method(user)

    if outcome is ReauthOutcome.MFA_REQUIRED:
        reason = "mfa_required"
    elif outcome is ReauthOutcome.FACTOR_UNREADABLE:
        reason = "factor_unreadable"
    elif missing:
        reason = "stepup_missing"
    else:
        reason = "bad_credential"
    db.add(denied_stepup_row(user, reason=reason, **audit))
    await db.commit()
    if outcome is ReauthOutcome.MFA_REQUIRED:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "This needs re-confirmation with an authenticator code. Your account "
                "has no local password: enrol two-factor (MFA) under Account → Two-factor, "
                "then retry."
            ),
        )
    if outcome is ReauthOutcome.FACTOR_UNREADABLE:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=UNREADABLE_SECOND_FACTOR)
    # 403, not 401: the SPA reads any 401 off a non-login path as an expired
    # token and resubmits, which would spend two attempts on one typo.
    if missing:
        # The header lets a client tell "ask the user for a step-up" from any
        # other 403 without parsing the message. #1412's group and role edits
        # need it: whether they need a step-up depends on server state the
        # dialog cannot see, so it learns from this answer and resubmits.
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "This needs re-confirmation: send your password, or an authenticator "
                "code if your account has no local password."
            ),
            headers={STEPUP_REQUIRED_HEADER: "true"},
        )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Password or authenticator code is incorrect",
    )


async def require_stepup_if_granting_superadmin(
    db: AsyncSession,
    user: User,
    *,
    password: str | None,
    totp_code: str | None,
    change: Callable[[SuperadminModel], None],
    action: str,
    resource_type: str,
    resource_id: str,
    resource_display: str,
) -> tuple[str | None, int]:
    """Step up only when ``change`` would make someone a superadmin (#1412).

    Group and role edits grant superadmin indirectly, through a ``*`` / ``*``
    role, so whether one needs the step-up depends on its effect, not on the
    endpoint. Call this before writing anything. Returns ``(method, count)``:
    the step-up method used (None when none was needed) and how many users
    the change makes superadmins, for the caller's success audit row.
    """
    newly = await newly_superadmin(db, change)
    if not newly:
        return None, 0
    method = await require_operator_stepup(
        db,
        user,
        password=password,
        totp_code=totp_code,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        resource_display=f"{resource_display} (makes {len(newly)} user(s) superadmin)",
    )
    return method, len(newly)
