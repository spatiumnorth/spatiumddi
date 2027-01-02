"""Authentication endpoints: login, refresh, logout, current user,
plus OIDC redirect flow (authorize + callback + provider listing)."""

import asyncio
import secrets as py_secrets
import uuid
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from datetime import UTC, datetime, timedelta
from typing import Literal, NoReturn
from urllib.parse import urlencode

import structlog
from fastapi import APIRouter, Form, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DB, CurrentUser
from app.api.stepup import (
    StepupAttempt,
    audit_blocked_stepup,
    denied_stepup_row,
    refuse_if_stepup_blocked,
    require_local_password,
    stepup_attempt,
)
from app.api.token_binding import honours_token_binding
from app.config import settings
from app.core import jwt_compat
from app.core.auth.ldap import LDAPServiceError, authenticate_ldap
from app.core.auth.oidc import OIDCClockSkewError, OIDCConfig, OIDCServiceError
from app.core.auth.oidc import build_authorize_url as oidc_authorize_url
from app.core.auth.oidc import exchange_code as oidc_exchange_code
from app.core.auth.radius import RADIUSServiceError, authenticate_radius
from app.core.auth.saml import (
    SAMLAutomaticSignInError,
    SAMLConfig,
    SAMLServiceError,
    is_no_authn_context,
    sp_metadata_xml,
)
from app.core.auth.saml import (
    build_authorize_url as saml_authorize_url,
)
from app.core.auth.saml import (
    claim_assertion as saml_claim_assertion,
)
from app.core.auth.saml import (
    consume_assertion as saml_consume_assertion,
)
from app.core.auth.tacacs import TACACSServiceError, authenticate_tacacs
from app.core.auth.user_sync import (
    ExternalAuthResult,
    ExternalSyncRejected,
    sync_external_user,
)
from app.core.auth_throttle import (
    claim_login_attempt,
    login_rate_limited,
    mfa_challenge_consume,
    mfa_challenge_spent,
    record_mfa_challenge_failure,
    refund_login_attempt,
)
from app.core.demo_mode import forbid_in_demo_mode
from app.core.denial_audit import note_denial_audited
from app.core.jwt_compat import JWTError
from app.core.line_text import is_storable
from app.core.mfa_enrol_proof import (
    ProofUnavailable,
    claim_flow,
    grant_proof,
    session_key,
)
from app.core.permissions import effective_grants, is_effective_superadmin
from app.core.request_meta import clean_user_agent, get_trusted_client_ip
from app.core.responses import XmlResponse
from app.core.security import (
    burn_password_check,
    create_access_token,
    create_mfa_challenge_token,
    create_refresh_token,
    decode_mfa_challenge_token,
    hash_password,
    hash_refresh_token,
    verify_password,
)
from app.core.session_idle import get_session_timeout_minutes, is_idle_expired, last_activity
from app.core.session_rotation import (
    ChainOutcome,
    lock_user_rotations,
    request_session_jti,
    resolve_live_session_id,
    revoke_live_sessions,
    revoke_session_chain,
    rotation_successor,
)
from app.core.web_url import is_absolute_web_url
from app.models.audit import AuditLog
from app.models.auth import User, UserSession
from app.models.auth_provider import PASSWORD_PROVIDER_TYPES, AuthProvider
from app.models.settings import PlatformSettings
from app.services.account_lockout import (
    MFA_FAIL_MAX,
    MFA_FAIL_WINDOW_MINUTES,
    LockoutPolicy,
    is_locked,
    lock_for_count,
    mfa_attempts_exhausted,
    mfa_retry_after_seconds,
    register_failure,
    register_mfa_failure,
    register_success,
)
from app.services.api_token_revocation import count_live_api_tokens, revoke_user_api_tokens
from app.services.mfa import (
    PENDING_ENROLMENT_TTL,
    UNREADABLE_SECOND_FACTOR,
    clear_pending_enrolment,
    consume_recovery_code,
    decrypt_secret,
    encrypt_recovery_codes,
    encrypt_secret,
    enrolment_pending,
    generate_recovery_codes,
    generate_secret,
    is_readable,
    otpauth_uri,
    remaining_recovery_codes,
    verify_totp,
)
from app.services.mfa_enrol_stepup import EnrolStepup, resolve_enrol_stepup, verify_enrol_stepup
from app.services.password_policy import (
    PasswordPolicy,
    history_error,
    is_in_history,
    push_history,
)
from app.services.password_policy import (
    is_expired as password_is_expired,
)
from app.services.password_policy import (
    validate as validate_password_policy,
)
from app.services.provider_sign_in import SIGN_IN_ORDER
from app.services.reauth import (
    MFA_ENROL_SIGN_IN_WINDOW,
    ReauthOutcome,
    local_password_matches,
    sign_in_is_recent,
    uses_local_password,
)
from app.services.tenancy import is_tenant_user

logger = structlog.get_logger(__name__)
router = APIRouter()


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    """Internal carrier for a freshly-minted token pair. The raw refresh
    token NEVER leaves the server in a JSON body — callers set it as an
    HttpOnly cookie via ``_set_refresh_cookie`` and return one of the
    refresh-free response models below (#484 / #400 L1)."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    force_password_change: bool = False


class LoginResponse(BaseModel):
    """Login response. Two shapes the caller has to handle:

    1. **MFA not required.** ``access_token`` is set; ``mfa_required`` is
       False; the caller keeps it in memory and proceeds. The refresh
       token is delivered out-of-band as an HttpOnly cookie (#484), never
       in this body.
    2. **MFA required.** ``access_token`` is NOT set; ``mfa_required`` is
       True; ``mfa_token`` carries a 5-minute JWT (claim
       ``type=mfa``) that the caller must POST to
       ``/auth/login/mfa`` along with a TOTP code or a recovery
       code. The challenge token is useless for any other endpoint.
    """

    access_token: str | None = None
    token_type: str = "bearer"
    force_password_change: bool = False
    mfa_required: bool = False
    mfa_token: str | None = None


class RefreshResponse(BaseModel):
    """Response for ``/auth/refresh``. The rotated refresh token is set as
    an HttpOnly cookie on the same response; only the new access token is
    returned in the body (#484). ``access_token`` is null when the request
    carried no refresh cookie at all: "no session", answered as a success so
    a first visit to the sign-in page does not log a failed request (#5204)."""

    access_token: str | None = None
    token_type: str = "bearer"
    force_password_change: bool = False


class MfaLoginRequest(BaseModel):
    mfa_token: str
    # Operator submits exactly one of these. Both empty = 422.
    code: str | None = None
    recovery_code: str | None = None


class UserResponse(BaseModel):
    id: uuid.UUID
    username: str
    email: str
    display_name: str
    is_superadmin: bool
    force_password_change: bool
    auth_source: str
    # True for a tenant user (#4263): the console narrows its navigation to the
    # IPAM surface. Informational only; the API enforces the boundary itself.
    is_tenant_user: bool = False

    model_config = {"from_attributes": True}


class PermissionGrant(BaseModel):
    action: str
    resource_type: str
    resource_id: str | None = None


class MyPermissionsResponse(BaseModel):
    is_superadmin: bool
    grants: list[PermissionGrant]


class ChangePasswordRequest(BaseModel):
    """Self-service password change. Pydantic enforces only non-emptiness
    here so legacy clients keep returning a 422 on obviously-empty input;
    the real policy check runs server-side against ``PlatformSettings``
    and returns 400 with a per-rule error list so the UI can surface them
    all at once."""

    current_password: str
    new_password: str
    # #1359 — opt in to revoking the caller's API tokens with the change. Off
    # by default: tokens are not sessions, and revoking them silently would
    # break the automation that runs on them.
    revoke_api_tokens: bool = False

    @field_validator("new_password")
    @classmethod
    def password_not_empty(cls, v: str) -> str:
        # #1004 — NOT a length policy. This is the "obviously empty" floor
        # that keeps a legacy client getting a 422 instead of reaching the
        # handler; every length verdict belongs to the configured policy,
        # which the handler enforces against PlatformSettings.
        #
        # It used to be 8, which was a SECOND minimum contradicting the
        # operator's setting (12 by default) — and the only source of the
        # number 8 anywhere in the flow. Worse, it fired as a pydantic 422
        # whose detail is an error ARRAY, a shape the change-password screen
        # did not parse, so a 7-character password was reported as "check
        # your current password". A floor of 1 cannot collide with a policy
        # minimum (settings clamp it to 6..128), so the two can never
        # disagree again.
        if not v:
            raise ValueError("Password cannot be empty")
        return v


class ChangePasswordResponse(BaseModel):
    """The password change's effect on the caller's API tokens (#1359)."""

    api_tokens_revoked: int = 0
    api_token_count: int = 0


class PasswordPolicyResponse(BaseModel):
    """Public read of the active policy. Returned unauthenticated so the
    login + change-password forms can render the rule list before the
    user even submits — fewer round-trips on a typo, and the rules are
    not sensitive."""

    min_length: int
    require_uppercase: bool
    require_lowercase: bool
    require_digit: bool
    require_symbol: bool
    history_count: int
    max_age_days: int


def _client_ip(request: Request) -> str | None:
    # Auth-surface source IP: the per-IP login throttle (#4) gates on this,
    # and it also lands in the login audit rows + ``last_login_ip``. The
    # spoofing-resistant value: X-Real-IP only from a trusted proxy peer,
    # otherwise the TCP peer itself (#626, #1221), so neither the throttle
    # nor the audit trail can be evaded or poisoned by a client-supplied
    # header.
    return get_trusted_client_ip(request)


# SECURITY (#484 / #400 L1): the refresh token is delivered ONLY as an
# HttpOnly + Secure + SameSite=Strict cookie, never in a JSON body or URL
# fragment, so an XSS foothold in the SPA cannot read it. The access token
# stays short-lived and lives in JS memory only (see frontend
# ``lib/authToken.ts``). The cookie is path-scoped to ``/api/v1/auth`` so
# it rides only the refresh + logout calls, not every API request.
REFRESH_COOKIE = "spatium_refresh"
_REFRESH_COOKIE = REFRESH_COOKIE
_REFRESH_COOKIE_PATH = "/api/v1/auth"


def _set_refresh_cookie(response: Response, request: Request, raw_refresh: str) -> None:
    response.set_cookie(
        _REFRESH_COOKIE,
        raw_refresh,
        max_age=settings.refresh_token_expire_days * 86400,
        httponly=True,
        samesite="strict",
        # Mirror the OIDC/SAML flow cookies: only mark Secure when the
        # request arrived over HTTPS, so plain-HTTP dev on localhost keeps
        # working while real (TLS-terminated) deployments get the flag.
        secure=request.url.scheme == "https",
        path=_REFRESH_COOKIE_PATH,
    )


def _clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(_REFRESH_COOKIE, path=_REFRESH_COOKIE_PATH)


def _past_absolute_lifetime(session: UserSession, now: datetime) -> bool:
    """True once ``settings.session_absolute_max_days`` have passed since the
    sign-in (#1252). ``created_at`` is the sign-in time, carried across
    rotations, so refreshing never extends this. ``0`` disables it."""
    max_days = settings.session_absolute_max_days
    return max_days > 0 and now >= session.created_at + timedelta(days=max_days)


def _next_expiry(created_at: datetime, now: datetime) -> datetime:
    """``expires_at`` for a session rotated at ``now``: the sliding window,
    clamped to the absolute lifetime (#1252)."""
    expires = now + timedelta(days=settings.refresh_token_expire_days)
    max_days = settings.session_absolute_max_days
    if max_days > 0:
        expires = min(expires, created_at + timedelta(days=max_days))
    return expires


async def _refresh_session_is_live(db: AsyncSession, session: UserSession, now: datetime) -> bool:
    """Not revoked, not past ``expires_at``, and not idle past the configured
    Session Timeout. ``session`` is already resolved through the rotation
    grace (#2941). The refresh cookie outlives the access token, so the idle
    check here is the gate that actually ends an abandoned session."""
    return (
        not session.revoked
        and session.expires_at > now
        and not _past_absolute_lifetime(session, now)
        and not is_idle_expired(session, await get_session_timeout_minutes(db), now)
    )


async def live_refresh_session(db: AsyncSession, raw_refresh: str) -> UserSession | None:
    """The live session a refresh cookie belongs to, or ``None``.

    Read-only — rotation is the caller's business. Used by the API docs'
    spec route (#2935), which reads the cookie WITHOUT rotating it; it
    applies the same liveness rule as ``/auth/refresh``
    (``_refresh_session_is_live``), so the two cannot disagree about what a
    live cookie is. That includes the rotation grace (#2941): a cookie
    another tab rotated within the last few seconds stands for its
    successor, so a docs tab holding it still loads the spec. A cookie
    revoked any other way (logout, force-logout, password change), or one
    whose grace has passed, resolves to ``None``.
    """
    result = await db.execute(
        select(UserSession).where(UserSession.refresh_token_hash == hash_refresh_token(raw_refresh))
    )
    presented = result.scalar_one_or_none()
    if presented is None:
        return None
    now = datetime.now(UTC)
    session = await rotation_successor(db, presented, now)
    if session is None or not await _refresh_session_is_live(db, session, now):
        return None
    return session


async def _issue_tokens(db: DB, request: Request, user: User, auth_source: str) -> TokenResponse:
    """Issue access + refresh tokens, create session, write success audit."""
    # Reset lockout state on every successful login (issue #71). No-op
    # for users who weren't accumulating failures.
    register_success(user)
    raw_refresh, refresh_hash = create_refresh_token(str(user.id))

    # Mint the session row first so we can embed ``session.id`` as the
    # access token's ``jti`` (issue #72). Force-logout works by
    # flipping ``UserSession.revoked`` — the auth dep cross-checks
    # ``jti`` against the session on every request.
    now = datetime.now(UTC)
    session_row = UserSession(
        user_id=user.id,
        refresh_token_hash=refresh_hash,
        source_ip=_client_ip(request),
        user_agent=clean_user_agent(request.headers.get("user-agent")),
        auth_source=auth_source,
        created_at=now,
        last_seen_at=now,
        expires_at=_next_expiry(now, now),
    )
    db.add(session_row)
    await db.flush()  # populate session_row.id before we sign the JWT
    access_token = create_access_token(str(user.id), jti=str(session_row.id))
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=auth_source,
            source_ip=_client_ip(request),
            user_agent=clean_user_agent(request.headers.get("user-agent")),
            action="login",
            resource_type="user",
            resource_id=str(user.id),
            resource_display=user.username,
            result="success",
        )
    )
    user.last_login_at = datetime.now(UTC)
    user.last_login_ip = _client_ip(request)
    await db.commit()

    logger.info(
        "login_success",
        user_id=str(user.id),
        username=user.username,
        auth_source=auth_source,
    )
    return TokenResponse(
        access_token=access_token,
        refresh_token=raw_refresh,
        force_password_change=user.password_change_required,
    )


async def _audit_login_failure(
    db: DB,
    request: Request,
    username: str,
    reason: str,
    auth_source: str = "local",
    user: User | None = None,
    detail: dict[str, object] | None = None,
) -> None:
    """Persist a login-failure audit row and, when the failure was
    against a known local user, bump the lockout counter (issue #71).

    The lockout side-effect runs only for ``auth_source == 'local'``
    + bad-credential reasons — locking against ``account_locked`` /
    ``account_disabled`` failures would just keep extending the lock
    while the attacker pokes a locked account, and external-IdP
    failures don't have a SpatiumDDI-side counter to bump.
    """
    just_locked = False
    if (
        user is not None
        and user.auth_source == "local"
        and reason
        in {
            "bad_password",
            "mfa_code_invalid",
            "mfa_challenge_invalid",
        }
    ):
        settings_row = await db.get(PlatformSettings, 1)
        policy = LockoutPolicy.from_row(settings_row)
        just_locked = register_failure(user, policy)

    db.add(
        AuditLog(
            user_id=user.id if user else None,
            user_display_name=user.display_name if user else (username or "<unknown>"),
            auth_source=auth_source,
            source_ip=_client_ip(request),
            user_agent=clean_user_agent(request.headers.get("user-agent")),
            action="login",
            resource_type="user",
            resource_id=str(user.id) if user else "",
            resource_display=username or "<unknown>",
            result="failure",
            new_value={"reason": reason, **(detail or {})},
        )
    )
    if just_locked and user is not None:
        # Distinct audit row so an admin walking the log can tell
        # "5th failure" from "automatically locked because of those
        # 5 failures" without correlating timestamps by hand.
        db.add(
            AuditLog(
                user_id=user.id,
                user_display_name=user.display_name,
                auth_source=auth_source,
                source_ip=_client_ip(request),
                user_agent=clean_user_agent(request.headers.get("user-agent")),
                action="account.locked",
                resource_type="user",
                resource_id=str(user.id),
                resource_display=user.username,
                result="success",
                new_value={
                    "locked_until": (
                        user.failed_login_locked_until.isoformat()
                        if user.failed_login_locked_until
                        else None
                    ),
                    "failed_count": user.failed_login_count,
                },
            )
        )
    await db.commit()
    logger.warning(
        "login_failed",
        username=username,
        reason=reason,
        auth_source=auth_source,
        source_ip=_client_ip(request),
        just_locked=just_locked,
    )


async def _refuse_locked_login(db: DB, request: Request, username: str, user: User) -> NoReturn:
    await _audit_login_failure(db, request, username, reason="account_locked", user=user)
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Account is temporarily locked due to repeated failed logins.",
    )


# Password-grant dispatch table. Each entry is the sync authenticate function
# (invoked on a worker thread) plus the provider-type-specific ServiceError
# it may raise. All three functions share the shape
#   (provider, username, password) -> ExternalAuthResult | None
_PasswordAuthFn = Callable[[AuthProvider, str, str], ExternalAuthResult | None]
_PASSWORD_AUTH_DISPATCH: dict[str, tuple[_PasswordAuthFn, type[Exception]]] = {
    "ldap": (authenticate_ldap, LDAPServiceError),
    "radius": (authenticate_radius, RADIUSServiceError),
    "tacacs": (authenticate_tacacs, TACACSServiceError),
}


async def _try_external_password_login(
    db: DB, request: Request, username: str, password: str
) -> TokenResponse | None:
    """Iterate every enabled password-flow provider (LDAP / RADIUS / TACACS+)
    by priority. First success wins. Each provider runs in a worker thread
    with a 20s timeout.

    Returns a TokenResponse on success, None if all providers rejected or
    errored (caller is responsible for emitting the final 401 + audit).
    """
    res = await db.execute(
        select(AuthProvider)
        .where(
            AuthProvider.type.in_(PASSWORD_PROVIDER_TYPES),
            AuthProvider.is_enabled.is_(True),
        )
        .order_by(*SIGN_IN_ORDER)
    )
    providers = list(res.unique().scalars().all())
    if not providers:
        return None

    # A provider that authenticated the password but whose subject is not
    # the account holding this username (#1235). That account may belong to
    # a lower-priority provider, which must still get its turn: stopping
    # here would lock out the owner whenever a higher-priority provider also
    # knows the same username and password.
    refused_as_not_owner = False
    for provider in providers:
        dispatch = _PASSWORD_AUTH_DISPATCH.get(provider.type)
        if dispatch is None:
            # Defensive: PROVIDER_TYPES could include a value not wired here yet.
            logger.warning(
                "password_auth_unknown_type",
                provider=provider.name,
                type=provider.type,
            )
            continue
        authenticate_fn, service_exc = dispatch

        try:
            result: ExternalAuthResult | None = await asyncio.wait_for(
                asyncio.to_thread(authenticate_fn, provider, username, password),
                timeout=20,
            )
        except service_exc as exc:
            # Misconfigured / unreachable — log + continue to next provider.
            logger.warning(
                f"{provider.type}_service_error",
                provider=provider.name,
                error=str(exc),
            )
            db.add(
                AuditLog(
                    user_display_name=username,
                    auth_source=provider.name,
                    source_ip=_client_ip(request),
                    user_agent=clean_user_agent(request.headers.get("user-agent")),
                    action="login",
                    resource_type="auth_provider",
                    resource_id=str(provider.id),
                    resource_display=provider.name,
                    result="error",
                    new_value={"reason": "service_error", "detail": str(exc)[:500]},
                )
            )
            await db.commit()
            continue
        except TimeoutError:
            logger.warning(f"{provider.type}_timeout", provider=provider.name)
            db.add(
                AuditLog(
                    user_display_name=username,
                    auth_source=provider.name,
                    source_ip=_client_ip(request),
                    user_agent=clean_user_agent(request.headers.get("user-agent")),
                    action="login",
                    resource_type="auth_provider",
                    resource_id=str(provider.id),
                    resource_display=provider.name,
                    result="error",
                    new_value={"reason": "timeout"},
                )
            )
            await db.commit()
            continue

        if result is None:
            # Credentials rejected by this provider — try the next one.
            continue

        # Successful external auth. Reconcile into local User table.
        try:
            user = await sync_external_user(db, provider, result)
        except ExternalSyncRejected as exc:
            await _audit_login_failure(
                db,
                request,
                username,
                reason=exc.reason,
                auth_source=provider.name,
                user=exc.user,
                detail=exc.audit,
            )
            if exc.reason == "account_disabled":
                # Same answer the local path gives a disabled account. The
                # directory has just accepted the password, so this reveals
                # nothing a wrong password would not.
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN, detail="Account disabled"
                ) from exc
            if exc.reason in {"username_collision", "account_link_required"}:
                refused_as_not_owner = True
                continue
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
            ) from exc

        return await _issue_tokens(db, request, user, auth_source=provider.name)

    if refused_as_not_owner:
        # Already audited per provider above; no generic ``no_match`` row.
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    return None


@router.post("/login", response_model=LoginResponse)
async def login(body: LoginRequest, request: Request, response: Response, db: DB) -> LoginResponse:
    # Per-IP rate limit (#4) — complements the per-account lockout, which
    # only engages once a valid username is hit. Fails open if Redis is
    # down. 429 with a generic message (no account-existence leak).
    if await login_rate_limited(_client_ip(request)):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Try again shortly.",
        )
    # Failed-password ceilings per submitted username and across the install,
    # which no choice of source address escapes. Spent before the password is
    # checked and refunded below on a right one. The refusal is the same for
    # a name with no account behind it, and the audit row carries no user.
    claim = await claim_login_attempt(body.username)
    if not claim.allowed:
        await _audit_login_failure(db, request, body.username, reason="login_throttled")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Try again shortly.",
            headers={"Retry-After": str(claim.retry_after)},
        )

    # A name the database cannot hold belongs to nobody, and looking it up would
    # fail the request without an audit row (#7469). Refused like any other.
    if not is_storable(body.username):
        burn_password_check(body.password)
        await _audit_login_failure(db, request, body.username, reason="no_match")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    result = await db.execute(select(User).where(User.username == body.username))
    user = result.scalar_one_or_none()

    # ── Local-first ─────────────────────────────────────────────────────────
    if user is not None and user.auth_source == "local":
        # Lockout short-circuit (issue #71). Runs BEFORE the password
        # check so an attacker who hits a locked account doesn't get to
        # learn whether the supplied password would have worked. Audit
        # row records ``account_locked`` so an admin walking the log
        # can tell brute-force attempts apart from real failed logins.
        if is_locked(user):
            await _refuse_locked_login(db, request, body.username, user)
        if not user.hashed_password:
            burn_password_check(body.password)
            password_ok = False
        else:
            password_ok = verify_password(body.password, user.hashed_password)
        # With lockout on, the answer is acted on one attempt at a time: the
        # row is locked and re-read after the password check (never across
        # it), and an account locked meanwhile is refused whatever the answer
        # was, so no more answers than the threshold are told apart.
        lockout = LockoutPolicy.from_row(await db.get(PlatformSettings, 1))
        if lockout.enabled:
            await lock_for_count(db, user)
            if is_locked(user):
                await _refuse_locked_login(db, request, body.username, user)
        if not password_ok:
            await _audit_login_failure(db, request, body.username, reason="bad_password", user=user)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
            )
        if not user.is_active:
            await _audit_login_failure(
                db, request, body.username, reason="account_disabled", user=user
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account disabled")
        # Password-policy max-age check (issue #70). If rotation is on
        # and the user's password is older than the threshold we flip
        # ``force_password_change`` so the next session lands on the
        # change-password screen. Doesn't block login — the user still
        # needs to authenticate to reach that screen.
        settings_row = await db.get(PlatformSettings, 1)
        policy = PasswordPolicy.from_row(settings_row)
        if password_is_expired(user, policy) and not user.force_password_change:
            user.force_password_change = True
        # MFA gate (issue #69). Local users only — external providers
        # rely on their own IdP for MFA and don't run TOTP here. We don't
        # write an audit row for the password-success-but-MFA-pending case
        # because a successful login is what crosses the audit boundary;
        # ``/login/mfa`` is what fires the ``login`` action.
        # The password was right: give back the attempt it spent, whether
        # the sign-in finishes here or at the MFA step.
        await refund_login_attempt(body.username, claim)
        if user.totp_enabled and user.totp_secret_encrypted is not None:
            challenge = create_mfa_challenge_token(str(user.id))
            return LoginResponse(mfa_required=True, mfa_token=challenge)
        tokens = await _issue_tokens(db, request, user, auth_source="local")
        _set_refresh_cookie(response, request, tokens.refresh_token)
        return LoginResponse(
            access_token=tokens.access_token,
            force_password_change=tokens.force_password_change,
        )

    # ── External provider fallthrough (LDAP / RADIUS / TACACS+) ─────────────
    external_response = await _try_external_password_login(
        db, request, body.username, body.password
    )
    if external_response is not None:
        await refund_login_attempt(body.username, claim)
        _set_refresh_cookie(response, request, external_response.refresh_token)
        return LoginResponse(
            access_token=external_response.access_token,
            force_password_change=external_response.force_password_change,
        )

    # A refused sign-in for any name that is not a local account (no row, or a
    # directory/SSO row) costs the one password compare a wrong local password
    # costs, on top of the provider chain, so those answers are equally
    # expensive whichever of the two the name is.
    burn_password_check(body.password)

    # Existing-but-external user with no matching provider → fall through to
    # the generic 401 so we don't leak account-existence information.
    await _audit_login_failure(
        db,
        request,
        body.username,
        reason="no_match",
        user=user,
        auth_source=user.auth_source if user else "local",
    )
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")


def _refuse_unreadable_factor(user: User, blob: bytes | None) -> None:
    """409 when the stored second factor cannot be decrypted any more (#7260)."""
    if blob is not None and not is_readable(blob):
        logger.warning("mfa_secret_unreadable", user_id=str(user.id))
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=UNREADABLE_SECOND_FACTOR)


@router.post("/login/mfa", response_model=LoginResponse)
async def login_mfa(
    body: MfaLoginRequest, request: Request, response: Response, db: DB
) -> LoginResponse:
    """Complete a TOTP-gated login. Body carries the challenge token
    minted by ``/login`` plus a 6-digit TOTP code or a one-time recovery
    code. Either is accepted; both = 422.

    Guessing is bounded three ways, checked before the code is:

    * a locked account (#71) is refused exactly as ``/login`` refuses it,
      and wrong codes count towards that lockout;
    * each account has its own wrong-code budget
      (``MFA_FAIL_MAX`` per ``MFA_FAIL_WINDOW_MINUTES``) that applies even
      with lockout disabled and is kept on the user row, so it holds when
      Redis is down;
    * each challenge accepts ``MFA_CHALLENGE_FAIL_MAX`` wrong codes and is
      single-use on success, after which sign-in restarts at the password.

    The user row is read ``FOR UPDATE`` so concurrent attempts are counted
    one at a time.
    """
    # Same per-IP budget as /login (#4) — the MFA step is the other half
    # of the credential surface.
    if await login_rate_limited(_client_ip(request)):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Try again shortly.",
        )

    if (body.code and body.recovery_code) or (not body.code and not body.recovery_code):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Provide exactly one of: code, recovery_code",
        )

    try:
        payload = decode_mfa_challenge_token(body.mfa_token)
        user_id: str = payload["sub"]
    except (JWTError, KeyError) as exc:
        await _audit_login_failure(db, request, "<mfa>", reason="mfa_challenge_invalid")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired MFA challenge",
        ) from exc

    try:
        user_uuid = uuid.UUID(user_id)
    except (ValueError, TypeError, AttributeError) as exc:
        await _audit_login_failure(db, request, "<mfa>", reason="mfa_challenge_invalid")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired MFA challenge",
        ) from exc
    # Row lock: the budget checks below and the counters bumped on a wrong
    # code must be read and written one attempt at a time, or a burst of
    # concurrent guesses all see the same under-budget count.
    user = (
        await db.execute(
            select(User)
            .where(User.id == user_uuid)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired MFA challenge",
        )
    if not user.totp_enabled or user.totp_secret_encrypted is None:
        # Defence in depth — the challenge token says this user has MFA,
        # but the column does not. Could only happen if MFA was disabled
        # between mint + redeem. Fail closed.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="MFA not enabled for this user",
        )

    # ── Refusals that run before the second factor is checked ──────────────
    # A locked account gets the same answer /login gives it, and a correct
    # code here must not get as far as _issue_tokens, which would clear the
    # lock. None of these refusals count as a failure: they check nothing.
    if is_locked(user):
        await _audit_login_failure(db, request, user.username, reason="account_locked", user=user)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is temporarily locked due to repeated failed logins.",
        )
    if mfa_attempts_exhausted(user):
        retry_after = mfa_retry_after_seconds(user)
        await _audit_login_failure(
            db, request, user.username, reason="mfa_attempts_exhausted", user=user
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many incorrect MFA codes. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )
    challenge_jti = payload.get("jti")
    if await mfa_challenge_spent(challenge_jti):
        await _audit_login_failure(
            db, request, user.username, reason="mfa_challenge_spent", user=user
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired MFA challenge",
        )

    # ── Validate the second factor ─────────────────────────────────────────
    # A factor stored under a lost key can match nothing: say so, and count no
    # failure, since no answer was judged (#7260).
    _refuse_unreadable_factor(
        user,
        user.totp_secret_encrypted if body.code is not None else user.recovery_codes_encrypted,
    )
    matched = False
    used_recovery = False
    if body.code is not None:
        matched = verify_totp(decrypt_secret(user.totp_secret_encrypted), body.code)
    elif body.recovery_code is not None:
        if user.recovery_codes_encrypted is None:
            matched = False
        else:
            ok, new_blob = consume_recovery_code(user.recovery_codes_encrypted, body.recovery_code)
            if ok:
                matched = True
                used_recovery = True
                user.recovery_codes_encrypted = new_blob
                db.add(
                    AuditLog(
                        user_id=user.id,
                        user_display_name=user.display_name,
                        auth_source="local",
                        source_ip=_client_ip(request),
                        user_agent=clean_user_agent(request.headers.get("user-agent")),
                        action="mfa.recovery_used",
                        resource_type="user",
                        resource_id=str(user.id),
                        resource_display=user.username,
                        result="success",
                        new_value={
                            "remaining": remaining_recovery_codes(user.recovery_codes_encrypted),
                        },
                    )
                )

    if not matched:
        # Count against the account's own MFA budget (independent of the
        # lockout setting) and the challenge's; _audit_login_failure also
        # counts it towards the lockout and commits all of it.
        budget_spent = register_mfa_failure(user)
        await record_mfa_challenge_failure(challenge_jti)
        if budget_spent:
            db.add(
                AuditLog(
                    user_id=user.id,
                    user_display_name=user.display_name,
                    auth_source="local",
                    source_ip=_client_ip(request),
                    user_agent=clean_user_agent(request.headers.get("user-agent")),
                    action="account.mfa_attempts_exhausted",
                    resource_type="user",
                    resource_id=str(user.id),
                    resource_display=user.username,
                    result="success",
                    new_value={
                        "failed_count": user.mfa_failed_count,
                        "max": MFA_FAIL_MAX,
                        "window_minutes": MFA_FAIL_WINDOW_MINUTES,
                    },
                )
            )
        await _audit_login_failure(db, request, user.username, reason="mfa_code_invalid", user=user)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA code")

    # Single-use guard (#7): claim the challenge jti now that the factor
    # matched. A legit user can retry a fat-fingered code on the same
    # challenge until its wrong-code budget is spent — but once a valid
    # code is accepted, the challenge can't be replayed (the attacker who
    # captured challenge+code loses the race / gets rejected). Fails open
    # if Redis is down (reverts to the prior stateless behavior).
    if not await mfa_challenge_consume(challenge_jti):
        await _audit_login_failure(
            db, request, user.username, reason="mfa_challenge_replayed", user=user
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="MFA challenge already used",
        )

    # ── Success — issue real tokens ────────────────────────────────────────
    tokens = await _issue_tokens(db, request, user, auth_source="local")
    _set_refresh_cookie(response, request, tokens.refresh_token)
    if used_recovery:
        # The audit row was written before _issue_tokens committed; the
        # _issue_tokens commit covers it. No extra commit needed.
        logger.info("mfa_recovery_used", user_id=str(user.id))
    return LoginResponse(
        access_token=tokens.access_token,
        force_password_change=tokens.force_password_change,
    )


async def _revoke_reused_family(db: AsyncSession, request: Request, presented: UserSession) -> None:
    """Refresh-token reuse detected (#1252): revoke the live end of the
    rotation chain ``presented`` belongs to and audit it. When that end cannot
    be found, every live session of the account is revoked: one of them may be
    the copy's. Commits, because the caller answers 401 and the revocation
    must not roll back with it."""
    chain = await revoke_session_chain(db, presented.id)
    revoked = chain.session
    detail: dict[str, object] = {}
    if chain.outcome is ChainOutcome.BROKEN:
        detail["chain_broken"] = True
        detail["sessions_revoked"] = await revoke_live_sessions(
            db, UserSession.user_id == presented.user_id
        )
    family_revoked = chain.outcome is not ChainOutcome.ENDED
    user = await db.get(User, presented.user_id)
    db.add(
        AuditLog(
            user_id=presented.user_id,
            user_display_name=user.display_name if user else "",
            auth_source=presented.auth_source,
            source_ip=_client_ip(request),
            user_agent=clean_user_agent(request.headers.get("user-agent")),
            action="session.refresh_reuse_detected",
            resource_type="user_session",
            resource_id=str(presented.id),
            resource_display=user.username if user else None,
            result="denied",
            new_value={
                "family_revoked": family_revoked,
                "revoked_session_id": str(revoked.id) if revoked is not None else None,
                **detail,
            },
        )
    )
    await db.commit()
    logger.warning(
        "refresh_token_reuse_detected",
        user_id=str(presented.user_id),
        family_revoked=family_revoked,
        **detail,
    )


@router.post("/refresh", response_model=RefreshResponse)
async def refresh_token_endpoint(request: Request, response: Response, db: DB) -> RefreshResponse:
    """Exchange the HttpOnly refresh cookie for a new access token (with
    token rotation). The refresh token is read from the cookie set at login
    — never from the request body — so it stays invisible to JS (#484).

    No cookie is not an error: the console asks on every page load, and a
    browser with no session (first visit, private window) has none to send.
    That answers 200 with a null ``access_token`` — a 401 there is logged by
    the browser as a failed request on the sign-in page (#5204). A cookie that
    is presented but unknown, expired, idle or revoked stays 401."""
    raw_refresh = request.cookies.get(_REFRESH_COOKIE)
    if not raw_refresh:
        return RefreshResponse()
    token_hash = hash_refresh_token(raw_refresh)

    # The grace window is judged by when the request arrived, not by when it
    # got past the lock below.
    arrived = datetime.now(UTC)
    # Before any row lock, so that a revocation of this user's session waits
    # for the refreshes already running and is not outrun by the next one.
    owner_id = (
        await db.execute(
            select(UserSession.user_id).where(UserSession.refresh_token_hash == token_hash)
        )
    ).scalar_one_or_none()
    if owner_id is not None:
        await lock_user_rotations(db, owner_id)

    # Locked, and NOT filtered on ``revoked`` (#2941): two tabs refreshing
    # with the one cookie serialize here, and the second, once the first has
    # committed, must see the row as rotated (a ``revoked`` filter would make
    # Postgres skip the re-checked row) so it can be given the same successor.
    result = await db.execute(
        select(UserSession).where(UserSession.refresh_token_hash == token_hash).with_for_update()
    )
    presented = result.scalar_one_or_none()
    now = datetime.now(UTC)
    # A cookie rotated within the grace window stands for its successor; any
    # other revoked cookie resolves to None. ``session`` is the live session
    # this refresh renews.
    session = None
    if presented is not None:
        # A rotation committed while this request waited counts as age zero.
        graced_at = max(arrived, presented.rotated_at or arrived)
        session = await rotation_successor(db, presented, graced_at)
    in_grace = session is not None and session is not presented
    if session is None and presented is not None and presented.rotated_at is not None:
        # A cookie that was rotated away, presented again after the grace
        # window: the client that rotated it holds the successor, so this is
        # a second holder of the cookie, i.e. a copy (RFC 9700 §4.14). Revoke
        # the live end of the family so neither holder keeps a session, and
        # leave an audit row; then refuse.
        await _revoke_reused_family(db, request, presented)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired refresh token"
        )
    # Expiry and the idle timeout, by the same rule the docs spec route
    # applies (``live_refresh_session``).
    if session is None or not await _refresh_session_is_live(db, session, now):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired refresh token"
        )

    user = await db.get(User, session.user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive"
        )

    if in_grace:
        # Another tab rotated this cookie a moment ago (#2941). Answer with
        # the session that rotation produced rather than minting a third:
        # a new access token for it, and no Set-Cookie, because this browser
        # already holds the successor's cookie from that rotation (only its
        # hash is stored, so it could not be sent again anyway).
        await db.commit()
        logger.info("token_refreshed_in_grace", user_id=str(user.id))
        return RefreshResponse(
            access_token=create_access_token(str(user.id), jti=str(session.id)),
            force_password_change=user.password_change_required,
        )

    # Rotate: revoke old session, issue new tokens. The new session
    # row's UUID becomes the new access token's ``jti`` (issue #72).
    session.revoked = True
    raw_refresh, refresh_hash = create_refresh_token(str(user.id))

    new_session = UserSession(
        user_id=user.id,
        refresh_token_hash=refresh_hash,
        source_ip=session.source_ip,
        user_agent=session.user_agent,
        auth_source=session.auth_source,
        # The SIGN-IN time, carried across rotations rather than restamped
        # (#1241). A refresh is not a sign-in: it proves only possession of
        # the refresh cookie, which is exactly what a hijacked session has.
        # MFA enrolment asks an external user for a recent sign-in, and
        # restamping here would let any stolen session refresh its way into
        # looking recent. It is also what the session viewer means by
        # "created" — when that person signed in.
        created_at=session.created_at,
        # Carried across as well, for the same kind of reason: the console
        # refreshes on its own whenever the access token expires, so a
        # refresh says nothing about whether anyone is at the keyboard.
        # Restamping here would reset the idle timeout every 15 minutes.
        last_seen_at=last_activity(session),
        expires_at=_next_expiry(session.created_at, now),
    )
    db.add(new_session)
    await db.flush()
    # Marks this revocation as a rotation, the only kind with a grace window.
    session.rotated_at = now
    session.rotated_to_id = new_session.id
    access_token = create_access_token(str(user.id), jti=str(new_session.id))
    await db.commit()

    _set_refresh_cookie(response, request, raw_refresh)
    logger.info("token_refreshed", user_id=str(user.id))
    return RefreshResponse(
        access_token=access_token,
        force_password_change=user.password_change_required,
    )


@router.get("/password-policy", response_model=PasswordPolicyResponse)
async def get_password_policy(db: DB) -> PasswordPolicyResponse:
    """Public read of the active password policy. Unauthenticated so the
    login + change-password forms can render the rule list immediately;
    no secrets are exposed."""
    settings_row = await db.get(PlatformSettings, 1)
    policy = PasswordPolicy.from_row(settings_row)
    return PasswordPolicyResponse(
        min_length=policy.min_length,
        require_uppercase=policy.require_uppercase,
        require_lowercase=policy.require_lowercase,
        require_digit=policy.require_digit,
        require_symbol=policy.require_symbol,
        history_count=policy.history_count,
        max_age_days=policy.max_age_days,
    )


def _current_session_jti(request: Request) -> str | None:
    """Best-effort extraction of the access token's ``jti`` from the
    incoming Authorization header, so the self-service change-password
    path can spare the caller's own session when it revokes the rest.

    Returns None for API-token auth, or anything that fails to decode
    (including a token with no ``jti``, #1222) — in which case we simply
    revoke every session, which is the safe direction (the caller just has
    to log in again)."""
    return request_session_jti(request)


@router.post("/change-password", response_model=ChangePasswordResponse)
async def change_password(
    body: ChangePasswordRequest,
    current_user: CurrentUser,
    request: Request,
    db: DB,
) -> ChangePasswordResponse:
    forbid_in_demo_mode("Password change is disabled")
    # The shared step-up limit: a right answer is given back before the new
    # password is judged, so a policy refusal below costs nothing.
    await require_local_password(
        db,
        current_user,
        body.current_password,
        action="change_password",
        resource_type="user",
        resource_id=str(current_user.id),
        resource_display=current_user.username,
        refusal_status=status.HTTP_400_BAD_REQUEST,
        refusal_detail="Current password is incorrect",
        unavailable_detail=(
            "The password can't be changed right now because the attempt limiter "
            "is unavailable. Try again in a minute."
        ),
    )

    settings_row = await db.get(PlatformSettings, 1)
    policy = PasswordPolicy.from_row(settings_row)
    result = validate_password_policy(body.new_password, policy)
    if not result.ok:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"reason": "password_policy", "errors": result.errors},
        )
    if policy.history_count > 0 and is_in_history(
        body.new_password, current_user.password_history_encrypted
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "reason": "password_history",
                "errors": [history_error(policy.history_count)],
            },
        )

    new_hash = hash_password(body.new_password)
    new_history = push_history(
        new_hash, current_user.password_history_encrypted, policy.history_count
    )
    current_user.hashed_password = new_hash
    current_user.force_password_change = False
    current_user.password_changed_at = datetime.now(UTC)
    current_user.password_history_encrypted = new_history
    # #1354 — a started MFA enrolment does not survive a password change: it
    # may have been started by whoever made the change necessary.
    enrolment_dropped = clear_pending_enrolment(current_user)

    # SECURITY (#400 / M3): a password change must revoke every other
    # outstanding session + refresh token for this user. Without this a
    # stolen/leaked session that triggered the rotation (or any old session
    # that existed before the change) keeps working — defeating the whole
    # point of changing the password. Reuses the exact revocation statement
    # ``/auth/logout`` uses; we spare the caller's *current* session so a
    # routine self-service change doesn't immediately log the user out.
    # An access token inside its rotation grace (#2941) names the session
    # its tab's cookie no longer holds: spare the successor it stands for.
    current_jti = await resolve_live_session_id(
        db, _current_session_jti(request), datetime.now(UTC)
    )
    revoke_where = [UserSession.user_id == current_user.id]
    if current_jti is not None:
        revoke_where.append(UserSession.id != current_jti)
    await revoke_live_sessions(db, *revoke_where)
    tokens_revoked = 0
    if body.revoke_api_tokens:
        tokens_revoked = await revoke_user_api_tokens(
            db, current_user, current_user.id, "password_change"
        )

    audit = AuditLog(
        user_id=current_user.id,
        user_display_name=current_user.display_name,
        auth_source=current_user.auth_source,
        action="update",
        resource_type="user",
        resource_id=str(current_user.id),
        resource_display=current_user.username,
        changed_fields=["hashed_password", "force_password_change", "password_changed_at"]
        + (["totp_secret_encrypted", "recovery_codes_encrypted"] if enrolment_dropped else []),
        new_value={"api_tokens_revoked": tokens_revoked} if body.revoke_api_tokens else None,
        result="success",
    )
    db.add(audit)
    await db.commit()
    logger.info("password_changed", user_id=str(current_user.id))
    return ChangePasswordResponse(
        api_tokens_revoked=tokens_revoked,
        api_token_count=await count_live_api_tokens(db, current_user.id),
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(current_user: CurrentUser, response: Response, db: DB) -> None:
    _clear_refresh_cookie(response)
    # #1354 — signing out abandons a started MFA enrolment.
    enrolment_dropped = clear_pending_enrolment(current_user)
    await revoke_live_sessions(db, UserSession.user_id == current_user.id)
    audit = AuditLog(
        user_id=current_user.id,
        user_display_name=current_user.display_name,
        auth_source=current_user.auth_source,
        action="logout",
        resource_type="user",
        resource_id=str(current_user.id),
        resource_display=current_user.username,
        changed_fields=(
            ["totp_secret_encrypted", "recovery_codes_encrypted"] if enrolment_dropped else None
        ),
        result="success",
    )
    db.add(audit)
    await db.commit()


@router.get("/me", response_model=UserResponse)
@honours_token_binding
async def get_me(current_user: CurrentUser) -> UserResponse:
    # #351 — ``is_superadmin`` here reports the *effective* status (the legacy
    # column OR a group → Superadmin-role ``{*, *}`` wildcard), NOT the raw
    # column. OIDC / LDAP / SAML users mapped into a Superadmin-role group have
    # ``is_superadmin=False`` on the row (the column is only set on the seeded
    # ``admin`` account + explicit admin-form flags), so reporting the column
    # locked them out of every frontend superadmin gate (Fleet, Pairing,
    # SNMP / NTP / LLDP, Sessions, Settings, …) even though the backend route
    # gates already admit them via ``is_effective_superadmin``. This aligns what
    # ``/me`` advertises with what those gates actually allow. The literal
    # column stays available to admins via the users endpoint.
    return UserResponse(
        id=current_user.id,
        username=current_user.username,
        email=current_user.email,
        display_name=current_user.display_name,
        is_superadmin=is_effective_superadmin(current_user),
        force_password_change=current_user.password_change_required,
        auth_source=current_user.auth_source,
        is_tenant_user=is_tenant_user(current_user),
    )


@router.get("/me/permissions", response_model=MyPermissionsResponse)
@honours_token_binding
async def get_my_permissions(current_user: CurrentUser) -> MyPermissionsResponse:
    """Return the calling credential's effective permission grants (issue #449).

    Self-only introspection: reads only ``current_user`` (no user-id param, no
    DB query by id), so a caller can never enumerate another user's grants. The
    payload is the *effective* set — static role permissions ∪ live time-bound
    grants (issue #65), then narrowed by the active credential's API-token
    resource grants (issue #374) — assembled by ``effective_grants`` along the
    exact resolution path ``user_has_permission`` enforces. ``is_superadmin``
    reports the *effective* status (legacy column OR RBAC ``{*, *}`` wildcard),
    matching ``/auth/me``; the client short-circuits on it and treats the user
    as omnipotent without inspecting ``grants``.

    Read-only introspection → **no audit row** (consistent with ``/auth/me`` and
    ``/auth/mfa/status``). The grant triples are already stashed on
    ``current_user`` by the auth dependency, so the body performs no DB or
    network IO.

    Explicit non-coverage decisions:

    * **MCP (#13):** no MCP tool is warranted. This is caller-credential-scoped
      self-data with no resource ``find_*`` / ``count_*`` semantics; the MCP
      transport exposes the read-only tool registry, not per-credential
      introspection.
    * **Feature module (#14):** not a new top-level resource family — it is an
      introspection read on the existing ``/auth`` router, so no ``ModuleSpec``
      gating applies.
    """
    return MyPermissionsResponse(
        is_superadmin=is_effective_superadmin(current_user),
        grants=[PermissionGrant(**g) for g in effective_grants(current_user)],
    )


# ── MFA — TOTP enrolment + management (issue #69) ───────────────────────────
#
# Local users only. The flow:
#
#   POST /auth/mfa/enroll/begin   → server generates a candidate secret +
#                                    recovery codes; persists the *secret*
#                                    encrypted on the user row but does NOT
#                                    flip ``totp_enabled``. Returns the
#                                    raw secret + otpauth URI + the 10
#                                    recovery codes.
#   POST /auth/mfa/enroll/verify  → operator submits the first 6-digit code
#                                    from their authenticator. On success
#                                    we persist the encrypted recovery
#                                    codes + flip ``totp_enabled = true``.
#                                    Audit-logged as ``mfa.enabled``.
#   POST /auth/mfa/disable        → password + current code required. Clears
#                                    all three columns. Audit-logged.
#   POST /auth/mfa/recovery-codes/regenerate → password + current code.
#                                    Returns a fresh set + replaces stored
#                                    hashes. Audit-logged.
#
# Recovery-code consumption is folded into ``/auth/login/mfa`` above; the
# endpoint accepts either ``code`` or ``recovery_code``.


class MfaEnrolBeginRequest(BaseModel):
    """The enrolment step-up (#1241). Local users send their current
    password; external-auth users send nothing and must have signed in
    recently instead (see ``reverify_for_mfa_enrolment``)."""

    password: str | None = None


class MfaEnrolBeginResponse(BaseModel):
    secret: str
    otpauth_uri: str
    recovery_codes: list[str]


class MfaRecoveryCodesResponse(BaseModel):
    """Regenerate's answer: the new codes and nothing else. The TOTP secret
    must never be returned after enrolment — one live code plus a session
    would otherwise hand over the second factor for good."""

    recovery_codes: list[str]


class MfaEnrolVerifyRequest(BaseModel):
    code: str


class MfaPasswordCodeRequest(BaseModel):
    """Body shape for disable + recovery-code regen. Local users supply
    their current password AND a current TOTP code (two-factor reauth);
    external-auth users (no local password, #408) supply just the TOTP
    code, so ``password`` is optional."""

    password: str | None = None
    code: str


class MfaStatusResponse(BaseModel):
    enabled: bool
    enrolment_pending: bool
    recovery_codes_remaining: int
    #: What starting an enrolment asks for (#1241, #1354): ``password`` for a
    #: local account; ``provider_password`` for an LDAP / RADIUS / TACACS+ one
    #: (the password, checked at its own provider); ``provider_reauth`` for an
    #: OIDC / SAML one (a forced re-login at its IdP); ``recent_sign_in`` only
    #: for an external account whose provider is gone; ``provider_disabled``
    #: while its provider is turned off, when no enrolment can be started.
    enrol_requires: Literal[
        "password",
        "provider_password",
        "provider_reauth",
        "recent_sign_in",
        "provider_disabled",
    ]
    #: The provider named by ``provider_password`` / ``provider_reauth`` /
    #: ``provider_disabled``.
    enrol_provider_name: str | None = None
    #: For ``recent_sign_in``: whether this session's sign-in is still recent
    #: enough. False means sign out and back in first. Always true for
    #: ``password``, which does not depend on it.
    enrol_sign_in_recent: bool
    #: How recent that sign-in must be, in minutes — so the UI states the
    #: server's window rather than a copy of it.
    enrol_sign_in_window_minutes: int


def _enrol_window_minutes() -> int:
    return int(MFA_ENROL_SIGN_IN_WINDOW.total_seconds() // 60)


@router.get("/mfa/status", response_model=MfaStatusResponse)
async def mfa_status(current_user: CurrentUser, request: Request, db: DB) -> MfaStatusResponse:
    """Surface current MFA state for the Account page (Account → Two-factor authentication). ``enrolment_pending``
    is True when the operator has called ``begin`` but not ``verify`` —
    handy for the UI to render a "Resume enrolment" affordance."""
    kind, provider = await resolve_enrol_stepup(db, current_user)
    return MfaStatusResponse(
        enabled=current_user.totp_enabled,
        enrolment_pending=enrolment_pending(current_user),
        recovery_codes_remaining=remaining_recovery_codes(current_user.recovery_codes_encrypted),
        enrol_requires=kind.value,
        enrol_provider_name=provider.name if provider is not None else None,
        # Only the window fallback depends on it; every other kind is true.
        enrol_sign_in_recent=kind is not EnrolStepup.RECENT_SIGN_IN
        or sign_in_is_recent(getattr(request.state, "signed_in_at", None)),
        enrol_sign_in_window_minutes=_enrol_window_minutes(),
    )


_MFA_LIMITER_UNAVAILABLE = (
    "Two-factor settings can't be changed right now because the "
    "attempt limiter is unavailable. Try again in a minute."
)


def _enrol_provider_off(provider_name: str) -> HTTPException:
    """The refusal of every enrolment step while the account's provider is off."""
    return HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=(
            "Two-factor authentication can't be set up while the sign-in provider "
            f"of your account ({provider_name}) is turned off. Ask an administrator "
            "to turn it on again, then try again."
        ),
    )


async def _refuse_if_stepup_blocked(user: User) -> None:
    """The budget gate (``app.api.stepup``) with the MFA wording for its 503,
    for a step that checks no answer."""
    await refuse_if_stepup_blocked(user, unavailable_detail=_MFA_LIMITER_UNAVAILABLE)


def _mfa_attempt(
    db: AsyncSession, user: User, action: str
) -> AbstractAsyncContextManager[StepupAttempt]:
    """``stepup_attempt`` for an MFA step-up, auditing its 429."""
    return stepup_attempt(
        user,
        on_blocked=audit_blocked_stepup(
            db,
            user,
            action=action,
            resource_type="user",
            resource_id=str(user.id),
            resource_display=user.username,
        ),
        unavailable_detail=_MFA_LIMITER_UNAVAILABLE,
    )


async def _refuse_mfa_answer(db: AsyncSession, user: User, action: str, detail: str) -> NoReturn:
    """Audit and raise a wrong MFA step-up answer. Its attempt stays spent."""
    db.add(
        denied_stepup_row(
            user,
            action=action,
            resource_type="user",
            resource_id=str(user.id),
            resource_display=user.username,
            reason="bad_credential",
        )
    )
    await db.commit()
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=detail)


@router.post("/mfa/enroll/begin", response_model=MfaEnrolBeginResponse)
async def mfa_enroll_begin(
    current_user: CurrentUser,
    request: Request,
    db: DB,
    body: MfaEnrolBeginRequest | None = None,
) -> MfaEnrolBeginResponse:
    """Mint a candidate TOTP secret + recovery codes. Persists the secret
    on the user row encrypted (so /verify can compare without taking it
    over the wire twice) but leaves ``totp_enabled`` false.

    Calling begin a second time before verify replaces the candidate —
    operator scanned a half-broken QR code, fine, just start over.

    #408 — open to every auth source (was local-only). An external-auth
    (OIDC / SAML / LDAP / …) superadmin needs TOTP to re-confirm sensitive
    reveals, since they have no local password.

    #1241 — begin needs a step-up, not just a session: a local user's
    password, or an external user's recent sign-in. It is the step that
    decides whose authenticator the account trusts from then on, and a
    hijacked session used to be enough to make it the attacker's. The gate
    sits on begin because begin is the only place the secret is handed
    out; verify can only complete an enrolment whose secret the caller
    already holds."""
    if current_user.totp_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is already enabled — disable it first to re-enrol",
        )
    try:
        async with _mfa_attempt(db, current_user, "mfa.enrol_begin") as attempt:
            try:
                kind, outcome = await verify_enrol_stepup(
                    db,
                    current_user,
                    password=body.password if body else None,
                    signed_in_at=getattr(request.state, "signed_in_at", None),
                )
            except ProofUnavailable:
                attempt.passed()
                raise
            # Only a wrong answer stays counted against the budget.
            if outcome is not ReauthOutcome.BAD_CREDENTIAL:
                attempt.passed()
    except ProofUnavailable:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "Two-factor settings can't be changed right now because the "
                "re-authentication check is unavailable. Try again in a minute."
            ),
            headers={"Retry-After": "60"},
        ) from None
    if outcome is not ReauthOutcome.OK:
        note_denial_audited()
        db.add(
            AuditLog(
                user_id=current_user.id,
                user_display_name=current_user.display_name,
                auth_source=current_user.auth_source,
                source_ip=_client_ip(request),
                user_agent=clean_user_agent(request.headers.get("user-agent")),
                action="mfa.enrol_begin",
                resource_type="user",
                resource_id=str(current_user.id),
                resource_display=current_user.username,
                result="denied",
                error_detail=outcome.value,
                new_value={"stepup_method": kind.value},
            )
        )
        await db.commit()
        if outcome is ReauthOutcome.PROVIDER_DISABLED:
            _, off = await resolve_enrol_stepup(db, current_user)
            raise _enrol_provider_off(off.name if off is not None else "unknown")
        if outcome is ReauthOutcome.SIGN_IN_TOO_OLD:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Setting up two-factor authentication needs a recent sign-in. "
                    f"Sign out, sign in again, and start within {_enrol_window_minutes()} "
                    "minutes."
                ),
            )
        if outcome is ReauthOutcome.REAUTH_REQUIRED:
            # Not a guess, so it does not spend the budget.
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Setting up two-factor authentication needs you to sign in again at "
                    "your identity provider first. Choose Re-authenticate, then start "
                    "again."
                ),
            )
        if outcome is ReauthOutcome.PROVIDER_UNAVAILABLE:
            # Not the user's fault and not a guess: no budget spent.
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    "Your password could not be checked because the directory did not "
                    "answer. Try again in a minute."
                ),
                headers={"Retry-After": "60"},
            )
        # 403, not 401, like the reveal step-ups: the SPA's axios interceptor
        # reads any 401 off a non-login path as an expired access token, so
        # a mistyped password would rotate the session and resubmit it —
        # two ``denied`` audit rows and two bcrypt checks per typo.
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Incorrect password")
    secret = generate_secret()
    codes = generate_recovery_codes()
    current_user.totp_secret_encrypted = encrypt_secret(secret)
    # Stash the recovery codes on the row right now so the operator can
    # resume verify without losing them. They're only "active" once
    # ``totp_enabled`` flips below.
    current_user.recovery_codes_encrypted = encrypt_recovery_codes(codes)
    await db.commit()
    return MfaEnrolBeginResponse(
        secret=secret,
        otpauth_uri=otpauth_uri(secret, current_user.username),
        recovery_codes=codes,
    )


@router.post("/mfa/enroll/verify", status_code=status.HTTP_204_NO_CONTENT)
async def mfa_enroll_verify(
    body: MfaEnrolVerifyRequest, current_user: CurrentUser, request: Request, db: DB
) -> None:
    """Confirm enrolment by submitting the first 6-digit TOTP code. Until
    this succeeds ``totp_enabled`` stays false and login skips the MFA
    gate. On success we audit-log and the next ``/login`` will MFA-gate.

    #408 — open to every auth source (was local-only).

    #1354 — a wrong code spends the same fail-closed step-up budget as begin,
    disable and regenerate, and an enrolment more than
    ``PENDING_ENROLMENT_TTL`` old is discarded instead of verified. Without
    either, an abandoned enrolment stayed open to unlimited 6-digit guesses
    from any of the user's sessions, and a hit turned MFA on with a secret
    the user never saw. The attempt is claimed atomically before the code is
    checked, so a burst of concurrent guesses cannot all slip past a
    read-then-count budget. A wrong code is 403, not 401: the SPA reads any
    401 as an expired token and resubmits, which would spend two attempts on
    one typo (#1371)."""
    if current_user.totp_enabled:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA already enabled")
    if current_user.totp_secret_encrypted is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No enrolment in progress — call /mfa/enroll/begin first",
        )
    # An enrolment started before the provider was turned off stops here too.
    # It is left pending, so it can be finished if the provider comes back
    # before it expires.
    kind, provider = await resolve_enrol_stepup(db, current_user)
    if kind is EnrolStepup.PROVIDER_DISABLED and provider is not None:
        note_denial_audited()
        db.add(
            AuditLog(
                user_id=current_user.id,
                user_display_name=current_user.display_name,
                auth_source=current_user.auth_source,
                source_ip=_client_ip(request),
                user_agent=clean_user_agent(request.headers.get("user-agent")),
                action="mfa.enrol_verify",
                resource_type="user",
                resource_id=str(current_user.id),
                resource_display=current_user.username,
                result="denied",
                error_detail=ReauthOutcome.PROVIDER_DISABLED.value,
            )
        )
        await db.commit()
        raise _enrol_provider_off(provider.name)
    if not enrolment_pending(current_user):
        clear_pending_enrolment(current_user)
        db.add(
            AuditLog(
                user_id=current_user.id,
                user_display_name=current_user.display_name,
                auth_source=current_user.auth_source,
                source_ip=_client_ip(request),
                user_agent=clean_user_agent(request.headers.get("user-agent")),
                action="mfa.enrol_expired",
                resource_type="user",
                resource_id=str(current_user.id),
                resource_display=current_user.username,
                changed_fields=["totp_secret_encrypted", "recovery_codes_encrypted"],
                result="success",
            )
        )
        await db.commit()
        minutes = int(PENDING_ENROLMENT_TTL.total_seconds() // 60)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"This enrolment expired: it has to be completed within {minutes} "
                "minutes. Start again."
            ),
        )
    # Claimed, not just checked: the attempt is spent before the code is
    # compared and stays counted only if the code was wrong.
    async with stepup_attempt(current_user, unavailable_detail=_MFA_LIMITER_UNAVAILABLE) as attempt:
        matched = verify_totp(decrypt_secret(current_user.totp_secret_encrypted), body.code)
        if matched:
            attempt.passed()
    if not matched:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid TOTP code")
    current_user.totp_enabled = True
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            source_ip=_client_ip(request),
            user_agent=clean_user_agent(request.headers.get("user-agent")),
            action="mfa.enabled",
            resource_type="user",
            resource_id=str(current_user.id),
            resource_display=current_user.username,
            result="success",
        )
    )
    await db.commit()


def _wrong_mfa_answer(user: User, body: MfaPasswordCodeRequest) -> str | None:
    """The refusal for disable / regenerate, or None when both factors pass."""
    if uses_local_password(user) and not local_password_matches(user, body.password):
        return "Invalid credentials"
    assert user.totp_secret_encrypted is not None  # checked by the caller
    if not verify_totp(decrypt_secret(user.totp_secret_encrypted), body.code):
        return "Invalid TOTP code"
    return None


@router.post("/mfa/disable", status_code=status.HTTP_204_NO_CONTENT)
async def mfa_disable(
    body: MfaPasswordCodeRequest, current_user: CurrentUser, request: Request, db: DB
) -> None:
    """Disable MFA. Local users supply the current password AND a current
    TOTP code (neither alone suffices); external-auth users (no local
    password, #408) supply just the current TOTP code. Clears the secret
    and recovery codes.

    A wrong password or code is 403, not 401, as on enrolment: the SPA reads
    any 401 off a non-login path as an expired token, rotates the session and
    resubmits, which spent two step-up attempts on one typo (#1371)."""
    if not current_user.totp_enabled or current_user.totp_secret_encrypted is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is not currently enabled"
        )
    # Refused before an attempt is claimed: no code can match (#7260).
    _refuse_unreadable_factor(current_user, current_user.totp_secret_encrypted)
    # Password is required + checked ONLY for local accounts (which have
    # one). External-auth accounts re-confirm with the TOTP code alone.
    async with _mfa_attempt(db, current_user, "mfa.disable") as attempt:
        wrong = _wrong_mfa_answer(current_user, body)
        if wrong is None:
            attempt.passed()
    if wrong is not None:
        await _refuse_mfa_answer(db, current_user, "mfa.disable", wrong)
    current_user.totp_enabled = False
    current_user.totp_secret_encrypted = None
    current_user.recovery_codes_encrypted = None
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            source_ip=_client_ip(request),
            user_agent=clean_user_agent(request.headers.get("user-agent")),
            action="mfa.disabled",
            resource_type="user",
            resource_id=str(current_user.id),
            resource_display=current_user.username,
            result="success",
        )
    )
    await db.commit()


@router.post(
    "/mfa/recovery-codes/regenerate",
    response_model=MfaRecoveryCodesResponse,
)
async def mfa_regenerate_recovery_codes(
    body: MfaPasswordCodeRequest, current_user: CurrentUser, request: Request, db: DB
) -> MfaRecoveryCodesResponse:
    """Replace the recovery-code list. Same two-factor reauth as
    ``/disable``. Returns the new codes ONCE — operator must record them.
    The existing ``secret`` is kept so the authenticator app entry stays
    valid; only the recovery-code list rotates. Same reauth shape as
    ``/disable``: local users supply password + TOTP, external-auth users
    (no local password, #408) supply just the TOTP code, and a wrong answer
    is 403 for the same reason (#1371)."""
    if not current_user.totp_enabled or current_user.totp_secret_encrypted is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is not currently enabled"
        )
    _refuse_unreadable_factor(current_user, current_user.totp_secret_encrypted)
    async with _mfa_attempt(db, current_user, "mfa.recovery_regenerate") as attempt:
        wrong = _wrong_mfa_answer(current_user, body)
        if wrong is None:
            attempt.passed()
    if wrong is not None:
        await _refuse_mfa_answer(db, current_user, "mfa.recovery_regenerate", wrong)
    codes = generate_recovery_codes()
    current_user.recovery_codes_encrypted = encrypt_recovery_codes(codes)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            source_ip=_client_ip(request),
            user_agent=clean_user_agent(request.headers.get("user-agent")),
            action="mfa.recovery_regenerated",
            resource_type="user",
            resource_id=str(current_user.id),
            resource_display=current_user.username,
            result="success",
        )
    )
    await db.commit()
    return MfaRecoveryCodesResponse(recovery_codes=codes)


# ── OIDC / SAML redirect flow ────────────────────────────────────────────────


class PublicProviderInfo(BaseModel):
    id: uuid.UUID
    name: str
    type: str


@router.get("/providers", response_model=list[PublicProviderInfo])
async def list_public_providers(db: DB) -> list[PublicProviderInfo]:
    """Public (unauthenticated) list of enabled OIDC/SAML providers so the
    login page can render "Sign in with …" buttons. LDAP is excluded — those
    providers authenticate via the ordinary username+password form."""
    res = await db.execute(
        select(AuthProvider)
        .where(AuthProvider.is_enabled.is_(True))
        .where(AuthProvider.type.in_(["oidc", "saml"]))
        .order_by(AuthProvider.priority, AuthProvider.name)
    )
    return [
        PublicProviderInfo(id=p.id, name=p.name, type=p.type) for p in res.unique().scalars().all()
    ]


_OIDC_FLOW_COOKIE = "oidc_flow"
_OIDC_FLOW_TTL = 300  # 5 minutes
_SAML_FLOW_COOKIE = "saml_flow"
_SAML_FLOW_TTL = 300


def _saml_flow_cookie_kwargs(base: str) -> dict:
    """Attributes shared by the set + delete of the SAML flow cookie.

    SECURITY / CORRECTNESS (#873). Unlike OIDC — whose IdP hands the browser
    back with a cross-site *GET* redirect, which SameSite=Lax permits — SAML's
    Web Browser SSO profile returns the assertion as a cross-site **POST** to
    our ACS, and Lax cookies are never sent on a cross-site POST. So a Lax
    flow cookie is simply absent at the ACS for every IdP that does not share
    our registrable domain — i.e. every hosted IdP (Okta / Entra / Google) —
    and the login dies with ``saml_state_missing``. Only ``SameSite=None``
    survives that POST, and browsers honour None only alongside ``Secure``.

    Hence the policy is chosen from the deployment's own scheme rather than
    fixed: over HTTPS we can (and must) set None + Secure; over plain HTTP
    None would be dropped by the browser at *set* time, so Lax is strictly
    better there — it is what a same-site IdP needs, and that is the only
    kind of IdP that can work over HTTP at all. ``saml_callback`` turns the
    remaining cross-site-IdP-on-HTTP case into an actionable
    ``saml_requires_https`` instead of a bare state error.

    ``base`` is the deployment's external URL (see ``_app_base_url``) — the
    origin the SP metadata advertises as the ACS, i.e. the one the browser
    actually posts to — not necessarily the origin of this request.
    """
    https = base.lower().startswith("https://")
    return {
        "httponly": True,
        "samesite": "none" if https else "lax",
        "secure": https,
        "path": "/api/v1/auth/",
    }


_LOGIN_CALLBACK_PATH = "/login/callback"
_LOGIN_ERROR_PATH = "/login"


async def _app_base_url(db: DB, request: Request) -> str:
    """Admin-configured external URL (preferred) or the incoming request base."""
    row = await db.get(PlatformSettings, 1)
    configured = (row.app_base_url if row else "").rstrip("/")
    if configured:
        return configured
    # #1868 — the URL is rebuilt from this request's own Host and scheme. Behind
    # a reverse proxy that is whatever the proxy forwarded (``http://`` if the
    # proxy is not in TRUSTED_PROXY_CIDRS), so the IdP is handed a callback it
    # will reject, and the operator sees only the IdP's error. Say so here, at
    # the one place that knows the fallback was taken.
    fallback = str(request.base_url).rstrip("/")
    logger.warning(
        "sso_external_url_not_set",
        built_url=fallback,
        path=request.url.path,
        hint=(
            "Settings → Application → Branding & URL → External URL is empty, so the OIDC redirect_uri / "
            "SAML ACS is built from the incoming request. Behind a reverse proxy "
            "set it to the public https:// URL (docs/deployment/REVERSE_PROXY.md)."
        ),
    )
    return fallback


def _oidc_callback_url(base: str, provider_id: uuid.UUID) -> str:
    return f"{base}/api/v1/auth/{provider_id}/callback"


def _sign_flow_token(payload: dict) -> str:
    return jwt_compat.encode(payload, settings.secret_key, algorithm="HS256")


def _verify_flow_token(token: str) -> dict:
    try:
        return jwt_compat.decode(token, settings.secret_key, algorithms=["HS256"])
    except JWTError as exc:
        raise ValueError("invalid flow token") from exc


# Closed set of reason codes used in the /login?error=... redirect. Anything
# outside this set gets mapped to "unknown" before the redirect URL is built,
# so IdP-supplied / exception-supplied values never flow into the URL — the
# redirect target is always assembled from a literal in this set. Prevents
# CWE-601 (open-redirect) at the source: if a CodeQL taint trace ever reports
# user input reaching `RedirectResponse` from this helper, the trace is
# wrong.
_LOGIN_ERROR_REASONS = frozenset(
    {
        # OIDC
        "oidc_misconfigured",
        "oidc_discovery_failed",
        "oidc_state_missing",
        "oidc_state_invalid",
        "oidc_state_mismatch",
        "oidc_no_code",
        "oidc_exchange_failed",
        "oidc_clock_skew",
        "oidc_idp_error",
        "oidc_rejected",
        # SAML
        "saml_misconfigured",
        "saml_requires_https",
        "saml_build_failed",
        "saml_state_missing",
        "saml_state_invalid",
        "saml_state_mismatch",
        "saml_assertion_rejected",
        "saml_rejected",
        "saml_idp_refused",
        "saml_response_unreadable",
        # Either redirect flow, for an account an admin disabled (#1242)
        "account_disabled",
        # Fallback
        "unknown",
    }
)


def _login_error_redirect(reason: str) -> RedirectResponse:
    """Redirect to the login page with ``?error=<reason>``.

    ``reason`` MUST be one of the allowlisted values in
    ``_LOGIN_ERROR_REASONS``; anything else is coerced to ``"unknown"``.
    Since the redirect URL is assembled from a literal path plus a value
    selected from a closed set of literals, no user- or provider-supplied
    string ever flows into the URL — CWE-601 sanitization by construction.
    The actual IdP error is preserved in the server log and audit row.
    """
    if reason not in _LOGIN_ERROR_REASONS:
        logger.warning("login_error_redirect_unknown_reason", reason=reason)
        reason = "unknown"
    url = f"{_LOGIN_ERROR_PATH}?{urlencode({'error': reason})}"
    return RedirectResponse(url, status_code=302)


# ── MFA enrolment re-authentication for OIDC / SAML accounts (#1354) ───
#
# An OIDC / SAML account has no password here to re-enter, so starting an MFA
# enrolment sends it back to its own IdP, forced to authenticate again. The
# round trip reuses the provider's ordinary callback URL (so nothing changes
# at the IdP registration) and tells itself apart by ``purpose`` in the signed
# flow token. A callback cannot sign anyone in on this path: it leaves a
# single-use proof (``app.core.mfa_enrol_proof``) that ``enroll/begin`` takes.

_ENROL_FLOW_PURPOSE = "mfa_enrol"
_ACCOUNT_PATH = "/account"


# The IdP cannot sign the user in again with a password, which the SAML step-up
# demands: its own audit reason and Account page text.
_ENROL_NO_PASSWORD_REASON = "password_sign_in_unavailable"
# The IdP signed the user in without their doing anything: its own audit reason
# and Account page text.
_ENROL_AUTOMATIC_REASON = "automatic_sign_in"


def _enrol_reauth_redirect(reason: str | None) -> RedirectResponse:
    """Back to the Account page; ``reason`` is why the step-up failed, or None.
    Every target is a literal: no IdP- or exception-supplied string reaches the
    URL (CWE-601, as ``_login_error_redirect``)."""
    if reason is None:
        outcome = "ok"
    elif reason == _ENROL_NO_PASSWORD_REASON:
        outcome = "no_password"
    elif reason == _ENROL_AUTOMATIC_REASON:
        outcome = "automatic"
    else:
        outcome = "failed"
    return RedirectResponse(f"{_ACCOUNT_PATH}?mfa_reauth={outcome}", status_code=302)


class MfaEnrolReauthResponse(BaseModel):
    authorize_url: str


@router.post("/mfa/enroll/reauth", response_model=MfaEnrolReauthResponse)
async def mfa_enroll_reauth(current_user: CurrentUser, request: Request, db: DB) -> JSONResponse:
    """Start the forced IdP re-authentication an OIDC / SAML account needs
    before ``enroll/begin`` (#1354). Returns the IdP URL for the SPA to
    navigate to; the flow cookie rides this response, so it is set on the
    browser that will come back. The browser returns to ``/account`` once the
    callback has stored the proof."""
    if current_user.totp_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is already enabled — disable it first to re-enrol",
        )
    kind, provider = await resolve_enrol_stepup(db, current_user)
    if kind is EnrolStepup.PROVIDER_DISABLED and provider is not None:
        raise _enrol_provider_off(provider.name)
    if kind is not EnrolStepup.PROVIDER_REAUTH or provider is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This account does not re-authenticate through an identity provider",
        )
    session = session_key(getattr(request.state, "signed_in_at", None))
    if session is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Re-authentication needs a signed-in browser session, not an API token",
        )
    await _refuse_if_stepup_blocked(current_user)
    flow = {
        "purpose": _ENROL_FLOW_PURPOSE,
        "user_id": str(current_user.id),
        "session": session,
        "flow_id": py_secrets.token_urlsafe(16),
        "started": int(datetime.now(UTC).timestamp()),
    }
    if provider.type == "oidc":
        redirect = await _oidc_start(provider, request, db, enrol_flow=flow)
    else:
        redirect = await _saml_start(provider, request, db, enrol_flow=flow)
    cookies = [v for k, v in redirect.raw_headers if k == b"set-cookie"]
    if not cookies:
        # The start helpers answer a misconfigured provider with a redirect to
        # the login page and no cookie; here that is a 502, not a navigation.
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Could not start re-authentication: the identity provider is misconfigured "
            "or unreachable",
        )
    out = JSONResponse({"authorize_url": redirect.headers["location"]})
    for value in cookies:
        out.raw_headers.append((b"set-cookie", value))
    return out


async def _complete_enrol_reauth(
    db: DB,
    request: Request,
    provider: AuthProvider,
    flow: dict,
    *,
    identity: ExternalAuthResult | None,
    failure: str | None,
    authn_context: str | None = None,
) -> RedirectResponse:
    """The tail of an MFA-enrolment round trip: bind the IdP's answer to the
    user and session that started it, and leave the proof.

    ``identity`` is the IdP's verified answer (None when it was refused, with
    ``failure`` saying why). ``authn_context`` is the SAML class that got it
    refused, for the audit row. Nothing here creates a session or touches the
    user's groups: a step-up is not a login."""
    reason = failure
    session_ok = False
    try:
        user_id: uuid.UUID | None = uuid.UUID(str(flow.get("user_id")))
    except ValueError:
        user_id = None
    user = await db.get(User, user_id) if user_id is not None else None
    if reason is None:
        if user is None or not user.is_active:
            reason = "account_unavailable"
        elif not provider.is_enabled:
            # Turned off while the browser was away at the IdP.
            reason = "provider_disabled"
        elif user.auth_provider_id != provider.id or not user.external_id:
            reason = "provider_mismatch"
        elif identity is None or (identity.external_id or "").strip() != user.external_id:
            # Someone else signed in at the IdP: a different subject than the
            # account that asked to enrol.
            reason = "identity_mismatch"
    if reason is None and user is not None:
        try:
            signed_in = datetime.fromisoformat(str(flow.get("session")))
        except ValueError:
            signed_in = None
        if signed_in is not None:
            live = await db.execute(
                select(UserSession.id)
                .where(
                    UserSession.user_id == user.id,
                    UserSession.created_at == signed_in,
                    UserSession.revoked.is_(False),
                    UserSession.expires_at > datetime.now(UTC),
                )
                .limit(1)
            )
            session_ok = live.first() is not None
        if not session_ok:
            reason = "session_ended"
    if reason is None and user is not None:
        try:
            await grant_proof(user.id, str(flow.get("session")))
        except ProofUnavailable:
            reason = "proof_unavailable"
    db.add(
        AuditLog(
            user_id=user.id if user is not None else None,
            user_display_name=(user.display_name if user is not None else "<unknown>"),
            auth_source=provider.name,
            source_ip=_client_ip(request),
            user_agent=clean_user_agent(request.headers.get("user-agent")),
            action="mfa.enrol_reauth",
            resource_type="user",
            resource_id=str(user.id) if user is not None else str(provider.id),
            resource_display=user.username if user is not None else provider.name,
            result="success" if reason is None else "denied",
            error_detail=reason,
            new_value={
                "provider": provider.name,
                "provider_type": provider.type,
                **({"authn_context": authn_context} if authn_context else {}),
            },
        )
    )
    await db.commit()
    if reason is not None:
        logger.warning("mfa_enrol_reauth_refused", provider=provider.name, reason=reason)
    return _enrol_reauth_redirect(reason)


@router.get("/{provider_id}/authorize")
async def authorize(provider_id: uuid.UUID, request: Request, db: DB) -> RedirectResponse:
    provider = await db.get(AuthProvider, provider_id)
    if provider is None or not provider.is_enabled:
        raise HTTPException(status_code=404, detail="Provider not found")
    if provider.type == "oidc":
        return await _oidc_start(provider, request, db)
    if provider.type == "saml":
        return await _saml_start(provider, request, db)
    raise HTTPException(
        status_code=400,
        detail=f"Provider type {provider.type!r} does not use the redirect flow",
    )


async def _oidc_start(
    provider: AuthProvider,
    request: Request,
    db: DB,
    *,
    enrol_flow: dict | None = None,
) -> RedirectResponse:
    """Start the redirect. ``enrol_flow`` turns it into the MFA-enrolment
    re-authentication (#1354): the IdP is told to authenticate again, and the
    flow token carries who and which session asked."""
    try:
        cfg = OIDCConfig.from_provider(provider)
    except OIDCServiceError as exc:
        logger.warning("oidc_authorize_config_error", provider=provider.name, error=str(exc))
        return _login_error_redirect("oidc_misconfigured")

    state = py_secrets.token_urlsafe(32)
    nonce = py_secrets.token_urlsafe(32)
    base = await _app_base_url(db, request)
    redirect_uri = _oidc_callback_url(base, provider.id)

    try:
        authorize_url = await oidc_authorize_url(
            cfg, str(provider.id), state, nonce, redirect_uri, reauth=enrol_flow is not None
        )
    except OIDCServiceError as exc:
        logger.warning("oidc_authorize_build_error", provider=provider.name, error=str(exc))
        return _login_error_redirect("oidc_discovery_failed")

    flow_token = _sign_flow_token(
        {
            "provider_id": str(provider.id),
            "state": state,
            "nonce": nonce,
            "exp": int(datetime.now(UTC).timestamp()) + _OIDC_FLOW_TTL,
            **(enrol_flow or {}),
        }
    )
    response = RedirectResponse(authorize_url, status_code=302)
    response.set_cookie(
        _OIDC_FLOW_COOKIE,
        flow_token,
        max_age=_OIDC_FLOW_TTL,
        httponly=True,
        samesite="lax",
        secure=request.url.scheme == "https",
        path="/api/v1/auth/",
    )
    return response


async def _saml_start(
    provider: AuthProvider,
    request: Request,
    db: DB,
    *,
    enrol_flow: dict | None = None,
) -> RedirectResponse:
    """SAML twin of :func:`_oidc_start`; ``enrol_flow`` sets ``ForceAuthn``."""
    base = await _app_base_url(db, request)
    if not base.lower().startswith("https://"):
        # Not fatal on its own — a same-site IdP still round-trips the Lax
        # cookie this yields — but it is the precondition for the failure
        # ``saml_callback`` reports as ``saml_requires_https`` (#873), so
        # leave the operator a breadcrumb here rather than only at the ACS.
        logger.warning(
            "saml_authorize_insecure_base_url",
            provider=provider.name,
            base_url=base,
        )
    try:
        cfg = SAMLConfig.from_provider(provider, base)
    except SAMLServiceError as exc:
        logger.warning("saml_authorize_config_error", provider=provider.name, error=str(exc))
        return _login_error_redirect("saml_misconfigured")

    relay_state = py_secrets.token_urlsafe(32)
    try:
        authorize_url, request_id = saml_authorize_url(
            cfg, base, relay_state, force_authn=enrol_flow is not None
        )
    except Exception as exc:  # noqa: BLE001 — python3-saml surfaces plain Exception
        logger.warning("saml_authorize_build_error", provider=provider.name, error=str(exc))
        return _login_error_redirect("saml_build_failed")

    flow_token = _sign_flow_token(
        {
            "provider_id": str(provider.id),
            "relay_state": relay_state,
            # The AuthnRequest this flow sent: the Response must answer it (#1335).
            "request_id": request_id,
            "exp": int(datetime.now(UTC).timestamp()) + _SAML_FLOW_TTL,
            **(enrol_flow or {}),
        }
    )
    response = RedirectResponse(authorize_url, status_code=302)
    response.set_cookie(
        _SAML_FLOW_COOKIE,
        flow_token,
        max_age=_SAML_FLOW_TTL,
        **_saml_flow_cookie_kwargs(base),
    )
    return response


async def _spend_enrol_flow(flow: dict) -> str | None:
    """None when this round trip's first callback may proceed, else why not."""
    flow_id = str(flow.get("flow_id") or "")
    if not flow_id or not isinstance(flow.get("started"), int):
        return "flow_invalid"
    try:
        return None if await claim_flow(flow_id) else "flow_replayed"
    except ProofUnavailable:
        return "proof_unavailable"


async def _oidc_enrol_callback(
    provider: AuthProvider,
    request: Request,
    db: DB,
    flow: dict,
    code: str | None,
    error: str | None,
) -> RedirectResponse:
    """OIDC callback for an MFA-enrolment re-authentication (#1354): the ID
    token must carry a fresh ``auth_time`` (the IdP was told ``max_age=0``)."""
    failure = await _spend_enrol_flow(flow)
    if failure is None and error:
        logger.warning("oidc_idp_error", provider=provider.name, error=error)
        failure = "idp_error"
    elif failure is None and not code:
        failure = "no_code"
    result: ExternalAuthResult | None = None
    if failure is None and code:
        try:
            cfg = OIDCConfig.from_provider(provider)
            base = await _app_base_url(db, request)
            result = await oidc_exchange_code(
                cfg,
                str(provider.id),
                code,
                _oidc_callback_url(base, provider.id),
                flow["nonce"],
                fresh_since=flow["started"],
            )
        except OIDCServiceError as exc:
            logger.warning("oidc_enrol_reauth_failed", provider=provider.name, error=str(exc))
            failure = "idp_rejected"
    return await _complete_enrol_reauth(
        db, request, provider, flow, identity=result, failure=failure
    )


@router.get("/{provider_id}/callback")
async def oidc_callback(
    provider_id: uuid.UUID,
    request: Request,
    db: DB,
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
) -> RedirectResponse:
    provider = await db.get(AuthProvider, provider_id)
    if provider is None or provider.type != "oidc":
        raise HTTPException(status_code=404, detail="Provider not found")

    flow_cookie = request.cookies.get(_OIDC_FLOW_COOKIE)
    if not flow_cookie:
        return _login_error_redirect("oidc_state_missing")
    try:
        flow = _verify_flow_token(flow_cookie)
    except ValueError:
        return _login_error_redirect("oidc_state_invalid")
    if flow.get("provider_id") != str(provider_id):
        return _login_error_redirect("oidc_state_mismatch")
    if state != flow.get("state"):
        return _login_error_redirect("oidc_state_mismatch")
    if flow.get("purpose") == _ENROL_FLOW_PURPOSE:
        done = await _oidc_enrol_callback(provider, request, db, flow, code, error)
        done.delete_cookie(_OIDC_FLOW_COOKIE, path="/api/v1/auth/")
        return done
    if error:
        logger.warning("oidc_idp_error", provider=provider.name, error=error)
        return _login_error_redirect("oidc_idp_error")
    if not code:
        return _login_error_redirect("oidc_no_code")

    try:
        cfg = OIDCConfig.from_provider(provider)
        base = await _app_base_url(db, request)
        redirect_uri = _oidc_callback_url(base, provider.id)
        result = await oidc_exchange_code(cfg, str(provider.id), code, redirect_uri, flow["nonce"])
    except OIDCServiceError as exc:
        skewed = isinstance(exc, OIDCClockSkewError)
        logger.warning(
            "oidc_clock_skew" if skewed else "oidc_exchange_failed",
            provider=provider.name,
            error=str(exc),
            **({"hint": "check NTP on this host and the identity provider"} if skewed else {}),
        )
        db.add(
            AuditLog(
                user_display_name="<unknown>",
                auth_source=provider.name,
                source_ip=_client_ip(request),
                user_agent=clean_user_agent(request.headers.get("user-agent")),
                action="login",
                resource_type="auth_provider",
                resource_id=str(provider.id),
                resource_display=provider.name,
                result="error",
                new_value={"reason": "oidc_exchange", "detail": str(exc)[:500]},
            )
        )
        await db.commit()
        return _login_error_redirect("oidc_clock_skew" if skewed else "oidc_exchange_failed")

    try:
        user = await sync_external_user(db, provider, result)
    except ExternalSyncRejected as exc:
        await _audit_login_failure(
            db,
            request,
            result.username or result.external_id,
            reason=exc.reason,
            auth_source=provider.name,
            user=exc.user,
            detail=exc.audit,
        )
        if exc.reason == "account_disabled":
            return _login_error_redirect("account_disabled")
        return _login_error_redirect("oidc_rejected")

    tokens = await _issue_tokens(db, request, user, auth_source=provider.name)

    # Only the short-lived access token rides the URL fragment (invisible to
    # the server, cleared by the callback page on arrival). The refresh token
    # is set as an HttpOnly cookie on this redirect, never exposed to JS (#484).
    frag = urlencode(
        {
            "access_token": tokens.access_token,
            "force_password_change": str(tokens.force_password_change).lower(),
        }
    )
    response = RedirectResponse(f"{_LOGIN_CALLBACK_PATH}#{frag}", status_code=302)
    _set_refresh_cookie(response, request, tokens.refresh_token)
    response.delete_cookie(_OIDC_FLOW_COOKIE, path="/api/v1/auth/")
    return response


async def _saml_enrol_callback(
    provider: AuthProvider,
    request: Request,
    db: DB,
    flow: dict,
    base: str,
    request_id: str,
    saml_response: str,
    relay_state: str | None,
) -> RedirectResponse:
    """SAML ACS for an MFA-enrolment re-authentication (#1354): the Response
    answers this flow's ForceAuthn AuthnRequest, its Assertion is spent once,
    its ``AuthnInstant`` must be recent, and its authentication context must
    not be an automatic sign-in."""
    failure = await _spend_enrol_flow(flow)
    result: ExternalAuthResult | None = None
    authn_context: str | None = None
    if failure is None:
        try:
            cfg = SAMLConfig.from_provider(provider, base)
            consumed = saml_consume_assertion(
                cfg,
                base,
                {"SAMLResponse": saml_response, "RelayState": relay_state},
                request_id=request_id,
                fresh_since=flow["started"],
            )
            if not await saml_claim_assertion(consumed):
                raise SAMLServiceError("assertion has already been used")
            result = consumed.result
        except SAMLServiceError as exc:
            logger.warning(
                "saml_enrol_reauth_failed",
                provider=provider.name,
                error=str(exc),
                idp_status=list(exc.idp_status),
            )
            if isinstance(exc, SAMLAutomaticSignInError):
                failure = _ENROL_AUTOMATIC_REASON
                authn_context = exc.authn_context
            else:
                failure = _ENROL_NO_PASSWORD_REASON if is_no_authn_context(exc) else "idp_rejected"
    return await _complete_enrol_reauth(
        db,
        request,
        provider,
        flow,
        identity=result,
        failure=failure,
        authn_context=authn_context,
    )


@router.post("/{provider_id}/callback")
async def saml_callback(
    provider_id: uuid.UUID,
    request: Request,
    db: DB,
    SAMLResponse: str = Form(...),  # noqa: N803 - SAML spec mandates this casing
    RelayState: str | None = Form(default=None),  # noqa: N803 - SAML spec mandates this casing
) -> RedirectResponse:
    provider = await db.get(AuthProvider, provider_id)
    if provider is None or provider.type != "saml":
        raise HTTPException(status_code=404, detail="Provider not found")

    base = await _app_base_url(db, request)

    flow_cookie = request.cookies.get(_SAML_FLOW_COOKIE)
    if not flow_cookie:
        # Classify the absence (#873). Over plain HTTP the flow cookie can
        # only be Lax (see ``_saml_flow_cookie_kwargs``), which the browser
        # withholds from a *cross-site* POST — so on an HTTP deployment a
        # missing cookie here is the signature of a hosted IdP, and the fix
        # is TLS, not "try again". Over HTTPS the cookie is SameSite=None and
        # should have arrived, so absence means an expired or dropped flow.
        if not base.lower().startswith("https://"):
            logger.warning(
                "saml_callback_requires_https",
                provider=provider.name,
                base_url=base,
            )
            return _login_error_redirect("saml_requires_https")
        return _login_error_redirect("saml_state_missing")
    try:
        flow = _verify_flow_token(flow_cookie)
    except ValueError:
        return _login_error_redirect("saml_state_invalid")
    if flow.get("provider_id") != str(provider_id):
        return _login_error_redirect("saml_state_mismatch")
    if RelayState != flow.get("relay_state"):
        return _login_error_redirect("saml_state_mismatch")
    # A flow that kept no AuthnRequest ID (started before #1335's fix) cannot
    # tell its own Response from another flow's, so it starts again.
    request_id = flow.get("request_id")
    if not request_id:
        return _login_error_redirect("saml_state_invalid")
    if flow.get("purpose") == _ENROL_FLOW_PURPOSE:
        done = await _saml_enrol_callback(
            provider, request, db, flow, base, request_id, SAMLResponse, RelayState
        )
        done.delete_cookie(_SAML_FLOW_COOKIE, **_saml_flow_cookie_kwargs(base))
        return done

    try:
        cfg = SAMLConfig.from_provider(provider, base)
        # The Response must answer this flow's AuthnRequest, and its Assertion
        # signs in once (#1335). Bound to its request, a Response lifted from
        # one browser's sign-in does not sign in through another's; spent on
        # first use, it does not sign in twice through its own.
        consumed = saml_consume_assertion(
            cfg,
            base,
            {"SAMLResponse": SAMLResponse, "RelayState": RelayState},
            request_id=request_id,
        )
        if not await saml_claim_assertion(consumed):
            raise SAMLServiceError(
                f"SAML response rejected: assertion {consumed.assertion_id} has "
                "already been used to sign in"
            )
    except SAMLServiceError as exc:
        logger.warning(
            "saml_assertion_rejected",
            provider=provider.name,
            error=str(exc),
            idp_status=list(exc.idp_status),
        )
        db.add(
            AuditLog(
                user_display_name="<unknown>",
                auth_source=provider.name,
                source_ip=_client_ip(request),
                user_agent=clean_user_agent(request.headers.get("user-agent")),
                action="login",
                resource_type="auth_provider",
                resource_id=str(provider.id),
                resource_display=provider.name,
                result="error",
                new_value={
                    "reason": "saml_rejected",
                    "detail": str(exc)[:500],
                    **({"idp_status": list(exc.idp_status)} if exc.idp_status else {}),
                },
            )
        )
        await db.commit()
        return _login_error_redirect(exc.login_error)

    try:
        user = await sync_external_user(db, provider, consumed.result)
    except ExternalSyncRejected as exc:
        await _audit_login_failure(
            db,
            request,
            consumed.result.username or consumed.result.external_id,
            reason=exc.reason,
            auth_source=provider.name,
            user=exc.user,
            detail=exc.audit,
        )
        if exc.reason == "account_disabled":
            return _login_error_redirect("account_disabled")
        return _login_error_redirect("saml_rejected")

    tokens = await _issue_tokens(db, request, user, auth_source=provider.name)
    # Only the short-lived access token rides the URL fragment; the refresh
    # token is set as an HttpOnly cookie on this redirect (#484).
    frag = urlencode(
        {
            "access_token": tokens.access_token,
            "force_password_change": str(tokens.force_password_change).lower(),
        }
    )
    response = RedirectResponse(f"{_LOGIN_CALLBACK_PATH}#{frag}", status_code=302)
    _set_refresh_cookie(response, request, tokens.refresh_token)
    # Clear with the attributes it was set with. Not strictly required —
    # a cookie is identified by (name, domain, path), so the attributes
    # play no part in matching — but keeping set and clear in one helper
    # stops the pair drifting apart (#873).
    response.delete_cookie(_SAML_FLOW_COOKIE, **_saml_flow_cookie_kwargs(base))
    return response


@router.get(
    "/{provider_id}/metadata",
    # ``response_class`` REPLACES the documented application/json (#921);
    # a ``responses={200: {"content": ...}}`` entry merges with it instead,
    # leaving the route declaring a JSON body it never produces.
    response_class=XmlResponse,
    responses={200: {"description": "SAML SP metadata document"}},
)
async def saml_metadata(provider_id: uuid.UUID, request: Request, db: DB) -> Response:
    """Expose the SP metadata XML so admins can register SpatiumDDI with
    their IdP. Superadmin gate is not required: metadata is not sensitive and
    many IdPs fetch it unauthenticated."""
    provider = await db.get(AuthProvider, provider_id)
    if provider is None or provider.type != "saml":
        raise HTTPException(status_code=404, detail="Provider not found")

    base = await _app_base_url(db, request)
    # A value stored before Settings checked it (#6587): the SAML library
    # would refuse it in words that do not name the setting.
    if not is_absolute_web_url(base):
        raise HTTPException(
            status_code=400,
            detail="The External URL in Settings, Branding & URL is not a full "
            "http:// or https:// address. Correct it, or leave it empty.",
        )
    try:
        cfg = SAMLConfig.from_provider(provider, base)
        xml = sp_metadata_xml(cfg)
    except SAMLServiceError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return Response(content=xml, media_type="application/xml")
