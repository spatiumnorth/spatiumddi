"""Shared FastAPI dependencies injected into route handlers."""

from datetime import UTC, datetime, timedelta
from typing import Annotated

import structlog
from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import set_committed_value

from app.api.tenant_binding import TENANT_REFUSED_DETAIL, route_is_tenant_aware
from app.api.token_binding import route_honours_token_binding
from app.core.denial_audit import remember_caller
from app.core.jwt_compat import JWTError
from app.core.security import decode_access_token, hash_api_token, live_access_session
from app.core.session_idle import (
    activity_write_interval,
    get_session_timeout_minutes,
    request_activity_at,
)
from app.db import AsyncSessionLocal, get_db
from app.models.auth import APIToken, User
from app.services.api_token_scopes import (
    is_read_only_post,
    is_token_outbound,
    scope_matches_request,
)

logger = structlog.get_logger(__name__)

_bearer = HTTPBearer(auto_error=False)

# API tokens issued by SpatiumDDI all carry this prefix so the auth
# middleware can distinguish them from JWTs without an extra DB round-trip
# on every request. See ``app.core.security.generate_api_token``.
_API_TOKEN_PREFIX = "sddi_"

# SECURITY (#400 / M4): when ``User.force_password_change`` is set (a fresh
# account, an admin-forced reset, or a max-age-expired password), the user
# must be barred from every authenticated endpoint EXCEPT the handful needed
# to actually rotate the password and read enough state to do so. Without
# this gate the flag was advisory only — the frontend honoured it, but the
# API happily served every other request to a token minted for a
# must-change-password account. These suffixes are matched against the
# request path so a forced user can still reach the recovery flow.
_FORCE_PW_CHANGE_ALLOWLIST: tuple[str, ...] = (
    "/auth/change-password",
    "/auth/logout",
    "/auth/me",
    "/auth/password-policy",
)


def _path_in_recovery_allowlist(path: str) -> bool:
    """True when ``path`` ends with one of the password-recovery endpoints
    a ``force_password_change`` user is still allowed to reach. Suffix match
    so the API ``/api/v1`` prefix (and any mount-point reverse-proxy rewrite)
    doesn't matter — the allowlisted set is unambiguous on its tail."""
    return any(path.rstrip("/").endswith(suffix) for suffix in _FORCE_PW_CHANGE_ALLOWLIST)


# #1158 — a token's use is written at most once a minute: the cadence
# ``get_current_user`` keeps for a session's ``last_seen_at``.
_TOKEN_LAST_USED_INTERVAL = timedelta(seconds=60)


async def _record_api_token_use(token: APIToken, now: datetime) -> None:
    """Write ``token.last_used_at`` in a transaction of its own (#1158).

    It used to be set on the request's session and left for the handler to
    commit. Read handlers never commit (``get_db`` only closes the session),
    so a token used only for reads, the usual monitoring or export
    integration, showed "Last Used: —" forever. Like the session path's
    ``last_seen_at``, the write is throttled to once a minute and committed
    on its own. It uses a short-lived session rather than the request's:

    - a handler that rolls back cannot undo it;
    - a failed write cannot roll the request's session back.

    That rollback would expire the ``token`` and ``user`` this request has
    already loaded, and the next attribute read on either would need a lazy
    load, which async SQLAlchemy refuses. The session path avoids this only
    because it commits before it loads the User.

    Best-effort: a failure is logged, never a 500.
    """
    last = token.last_used_at
    if last is not None and now - last < _TOKEN_LAST_USED_INTERVAL:
        return
    try:
        async with AsyncSessionLocal() as db:
            await db.execute(
                update(APIToken).where(APIToken.id == token.id).values(last_used_at=now)
            )
            await db.commit()
    except Exception as exc:  # noqa: BLE001 — recording the use is best-effort
        logger.warning("api_token_last_used_write_failed", token_id=str(token.id), error=str(exc))
        return
    # Let this request see its own write without marking the row dirty: a
    # dirty attribute would make a write handler's commit repeat the UPDATE.
    set_committed_value(token, "last_used_at", now)


async def _resolve_api_token(
    db: AsyncSession, raw: str, request: Request, *, record_activity: bool = True
) -> User:
    """Validate an ``sddi_*`` bearer and return the owning user.

    Raises the same 401/403 pattern as JWT auth so callers can't
    distinguish "no token" from "expired token" from "revoked token".
    Successful lookups also bump ``last_used_at`` so operators have a
    single column they can glance at to see which tokens are live
    vs. dead.

    The ``request`` arg lets us enforce ``token.scopes`` BEFORE the
    RBAC check downstream — see ``app.services.api_token_scopes``. A
    "read-only" token can never reach a write handler, even if the
    owner's RBAC would allow it.

    ``record_activity=False`` skips the ``last_used_at`` bump, for a
    re-check of a credential already accepted (a long-lived stream).
    """
    token_hash = hash_api_token(raw)
    token = (
        await db.execute(select(APIToken).where(APIToken.token_hash == token_hash))
    ).scalar_one_or_none()
    if token is None or not token.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked API token",
        )
    now = datetime.now(UTC)
    if token.expires_at is not None and token.expires_at <= now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API token has expired",
        )
    # Coarse-grained scope gate. Empty list = no restriction; the
    # vocabulary check happens at create time so we can trust the
    # stored values here.
    scopes = list(token.scopes or [])
    endpoint = getattr(request.scope.get("route"), "endpoint", None)
    outbound_route = is_token_outbound(endpoint)
    if scopes and not scope_matches_request(
        scopes,
        request.method,
        request.url.path,
        read_only_route=is_read_only_post(endpoint),
        outbound_route=outbound_route,
    ):
        # 403, not 401 (#3223): the credential is valid, it is just not allowed
        # here. A 401 tells a client to re-authenticate or drop the token.
        if outbound_route and "read" in scopes:
            # Say why (#3302): a read-only token would otherwise read this
            # GET as covered and the bare message would look like a bug.
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Token scope insufficient for this request: this endpoint makes "
                    "SpatiumDDI contact another host, which a read-scoped token never "
                    "does. Use a token whose write scope covers this path, or an "
                    "unrestricted token."
                ),
            )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Token scope insufficient for this request",
        )
    # The MCP transport reads this to hide outbound tools from a read-only
    # token (#3302); a session never sets it, so it keeps every tool.
    request.state.api_token_scopes = scopes
    if token.user_id is None:
        # Scope "global" isn't wired through permissions yet — reject
        # until we add a synthetic service-account path. Today's UI
        # only issues user-scoped tokens so this is defensive.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Global-scope API tokens are not yet supported",
        )
    # Record WHICH token authenticated this request. API-token auth resolves
    # to the owning User, so without this a handler cannot tell a PBX's
    # service token from the same person's browser session — and #972's
    # location lookups have to log who asked about which identity, where
    # "a token belonging to Alice" and "Alice at a keyboard" are different
    # answers. Additive: nothing else reads it, and no behaviour changes.
    request.state.api_token_id = token.id

    user = (await db.execute(select(User).where(User.id == token.user_id))).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="User account is disabled"
        )
    # SECURITY (#400 / M4): the must-change-password gate applies to API
    # tokens too — a token minted for an account that later gets a forced
    # reset (or whose password expires) must not be a bypass around the
    # interactive lockout. Same recovery allowlist (the recovery endpoints
    # are session-only, so in practice this just 403s the token).
    if user.password_change_required and not _path_in_recovery_allowlist(request.url.path):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Password change required before continuing",
        )
    # The token and its account are good, so a 403 from here on leaves a
    # ``denied`` row (#3644): the token-binding and tenant refusals below as
    # much as the handler's own (#6316). Those above are not recorded.
    remember_caller(request, user)
    # Record the use in a transaction of its own (#1158): a read handler
    # never commits the request's session, so a bump left on it was lost.
    if record_activity:
        await _record_api_token_use(token, now)
    await _load_time_bound_grants(db, user)
    # Stash this token's resource grants (issue #374) so the permission layer
    # can intersect them with the owner's RBAC. Empty/None = unrestricted.
    user._api_token_resource_grants = list(token.resource_grants or [])
    # A coarse permission gate admits a bound token on a resource TYPE match
    # alone, so only a route that narrows to the bound instances may serve
    # one. Every other route refuses it, rather than answering for the whole
    # estate (``app.api.token_binding``).
    if user._api_token_resource_grants and not route_honours_token_binding(request):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "This API token is restricted to specific subnets or DNS zones, "
                "and this endpoint cannot be limited to them"
            ),
        )
    user._api_token_tenant_id = token.tenant_id
    _apply_tenant_scope(db, request, user)
    return user


def _apply_tenant_scope(db: AsyncSession, request: Request, user: User) -> None:
    """Confine a tenant user's request (#4263, ``app.services.tenancy``).

    Stores the tenant ids on the request's session, which narrows every IPAM
    read and guards every write, and refuses the request outright when the
    matched route has not declared itself tenant-aware, so a route added later
    starts closed for tenants. A non-tenant caller is untouched.
    """
    from app.services.tenancy import set_session_scope, tenant_scope_for

    scope = tenant_scope_for(user)
    set_session_scope(db, scope)
    if scope is None:
        return
    request.state.tenant_scope = scope
    if not route_is_tenant_aware(request):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=TENANT_REFUSED_DETAIL,
        )


async def get_current_user(
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    credentials: Annotated[HTTPAuthorizationCredentials | None, Security(_bearer)],
) -> User:
    """
    Validate a Bearer credential and return the authenticated User.

    Accepts either:
      * a JWT access token issued by ``/auth/login`` (user sessions), or
      * an API token issued by ``/api-tokens`` (machine / script access).

    Raises 401 if missing or invalid; 403 if the user is inactive.
    """
    if credentials is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    return await authenticate_bearer(db, credentials.credentials, request)


async def get_optional_user(
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    credentials: Annotated[HTTPAuthorizationCredentials | None, Security(_bearer)],
) -> User | None:
    """The signed-in user, or ``None`` for an anonymous caller.

    For the few routes that answer everyone but tell a signed-in caller more
    (``/api/v1/version``, ``/health/platform``; #400 L6, #2935). No
    credential is the anonymous caller, and so are a disabled account and one
    that must change its password (the 403s): those resolve to ``None`` and
    get the anonymous answer from an endpoint that is public by design. Any
    other failure falls the same way, towards less.

    A credential the server cannot accept at all (an invalid or expired
    token, a revoked session or API token: the 401s) is refused with that
    401 (#5352). Answering it with the anonymous body hid the expiry from the
    console, whose refresh-and-retry runs only on a 401: a background poll
    after the access token lapsed got the anonymous body with a 200 and drew
    it as if the operator were signed out. The SPA keeps its token in memory
    and sends none once signed out, so an anonymous caller never sends one.
    """
    if credentials is None:
        return None
    try:
        return await authenticate_bearer(db, credentials.credentials, request)
    except HTTPException as exc:
        if exc.status_code == status.HTTP_401_UNAUTHORIZED:
            raise
        return None
    except Exception:  # noqa: BLE001 — any other failure = treat as anonymous
        return None


async def authenticate_bearer(
    db: AsyncSession, raw: str, request: Request, *, record_activity: bool = True
) -> User:
    """Resolve a raw bearer credential (JWT access token or ``sddi_*`` API
    token) to its User, applying every check :func:`get_current_user` does.

    Raises ``HTTPException`` (401 / 403) on any failure. Shared by the auth
    dependency and :mod:`app.api.stream_auth`, which re-runs it periodically
    for a stream that outlives the request that opened it.
    ``record_activity=False`` skips the ``last_seen_at`` / ``last_used_at``
    bumps: a re-check is not the user doing anything.
    """
    # Fast path for API tokens — they carry a distinct prefix so we
    # never try to JWT-decode one (which would just 401 on signature
    # mismatch anyway, but this is cleaner error messaging).
    if raw.startswith(_API_TOKEN_PREFIX):
        return await _resolve_api_token(db, raw, request, record_activity=record_activity)

    try:
        payload = decode_access_token(raw)
        user_id: str = payload["sub"]
    except (JWTError, KeyError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        )

    # Issue #72 — session viewer / force-logout. Every access token carries
    # a ``jti`` claim that maps to a ``UserSession`` row. We reject if that
    # row is revoked or expired, which is the force-logout effect: the
    # superadmin flips ``revoked``, every in-flight access token using that
    # jti starts 401-ing on the next request. A token with no ``jti`` has
    # already been refused by ``decode_access_token`` (#1222); the test
    # suite alone lets one through. The session must also belong to the
    # token's ``sub`` (``live_access_session``).
    try:
        session = await live_access_session(db, payload)
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session revoked or expired",
        )
    if session is not None and record_activity:
        # When this session's user actually signed in — a refresh keeps it
        # (#1241). MFA enrolment reads it to ask an external-auth user, who
        # has no local password to re-enter, for a recent sign-in instead.
        request.state.signed_in_at = session.created_at
        # Bump ``last_seen_at`` no more than once per write interval per
        # session (a minute, shorter under a short Session Timeout) — gives
        # the admin viewer a recent timestamp without a write on every
        # authenticated request. It is also what the idle timeout reads, so
        # it records when the OPERATOR was last active: the console reports
        # its idle time on background polls, and an open page that nobody
        # touches must not keep the session alive (``app.core.session_idle``).
        # Not for a disabled account (#1383): its request is refused below,
        # and the Sessions view must not show it as activity. Read as one
        # column, so the commit still lands before the User is loaded.
        now = datetime.now(UTC)
        activity_at = request_activity_at(request.headers, now)
        interval = activity_write_interval(await get_session_timeout_minutes(db))
        if session.last_seen_at is None or (activity_at - session.last_seen_at) > interval:
            active = (
                await db.execute(select(User.is_active).where(User.id == user_id))
            ).scalar_one_or_none()
            if active:
                session.last_seen_at = activity_at
                try:
                    await db.commit()
                except Exception:  # noqa: BLE001 — last_seen is best-effort
                    await db.rollback()

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="User account is disabled"
        )

    # SECURITY (#400 / M4): enforce the must-change-password gate server-side.
    # ``force_password_change`` is set on fresh accounts, on admin resets, and
    # is flipped on by the login-time max-age check (issue #70), so honouring
    # it here closes both the "must change" and the "password expired" cases.
    # We reject every request EXCEPT the password-recovery allowlist so the
    # user can still rotate their password and log out — anything else 403s.
    if user.password_change_required and not _path_in_recovery_allowlist(request.url.path):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Password change required before continuing",
        )

    # Before the tenant refusal, which is a signed-in caller's 403 and so is
    # recorded like any other (#6316).
    remember_caller(request, user)
    await _load_time_bound_grants(db, user)
    _apply_tenant_scope(db, request, user)
    return user


async def _load_time_bound_grants(db: AsyncSession, user: User) -> None:
    """Stash the caller's live time-bound grants (issue #65) on the User so
    ``app.core.permissions.user_has_permission`` can union them over the
    static role grants. Best-effort — a failure here must never block an
    otherwise-authenticated request, so we log and leave the empty default.

    Lazy import: ``app.services.time_bound_grants`` pulls in
    ``app.core.permissions`` which imports ``CurrentUser`` / ``get_db`` from
    this module at top level, so an eager import would close the circular
    graph at uvicorn startup.
    """
    from app.services.time_bound_grants import load_active_grants_for_groups

    try:
        group_ids = [g.id for g in user.groups]
        user._active_time_bound_grants = await load_active_grants_for_groups(db, group_ids)
    except Exception as exc:  # noqa: BLE001 — grant load must not break auth
        logger.warning("time_bound_grant_load_failed", error=str(exc))
        user._active_time_bound_grants = []


async def require_superadmin(
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> User:
    """FastAPI dependency: 403 unless the user is an *effective* superadmin.

    A refusal writes a ``denied`` audit row through the same recorder the
    ``require_permission`` family uses (#2304), so probing a superadmin-only
    route is as visible as probing an IPAM one. The 403 body is unchanged.

    Delegates to :func:`app.core.permissions.is_effective_superadmin`, which
    admits both:

    * the legacy ``User.is_superadmin=True`` (seeded ``admin`` / anyone
      explicitly flagged), and
    * group → role grants of the ``{action: "*", resource_type: "*"}``
      wildcard permission (built-in ``Superadmin`` role or any clone of it).

    Without the wildcard path, users provisioned via LDAP / OIDC / SAML and
    mapped to a Superadmin-role group pass every ``require_permission`` gate
    but get 403 on ``SuperAdmin``-only endpoints — a split-brain between the
    legacy flag and the RBAC model. The helper unifies them; this dependency
    is just the gate-style wrapper for routes that pre-Depend.

    Handlers must take ``SuperAdmin`` rather than hand-roll an
    ``is_effective_superadmin`` check + 403, or the refusal is not audited.
    """
    # Lazy import: `app.core.permissions` imports ``CurrentUser`` / ``get_db``
    # from this module at top-level, so an eager import here triggers a
    # circular-import crash at uvicorn startup. Local import side-steps it
    # because by the time this function is called the module graph is fully
    # initialised.
    from app.core.permissions import _record_denial, is_effective_superadmin

    if is_effective_superadmin(current_user):
        return current_user
    await _record_denial(db, current_user, request, "access", "superadmin", None)
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Superadmin required")


def ensure_superadmin(user: User) -> None:
    """Imperative superadmin check for code that cannot take ``SuperAdmin``.

    For a check that only applies on one branch of a handler (``?permanent=true``)
    or inside an operation the approval engine applies outside any route. It
    raises the same 403 as :func:`require_superadmin` but writes no row of its
    own, because it has no request to attribute one to. Inside a request the
    central 403 handler still records the refusal (#3644); a call made outside
    any route (the approval engine) leaves no row. Never call
    ``require_superadmin`` directly: it is an async dependency, so a bare call
    returns an un-awaited coroutine and checks nothing.
    """
    from app.core.permissions import is_effective_superadmin

    if not is_effective_superadmin(user):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Superadmin required")


# Type aliases for injection
CurrentUser = Annotated[User, Depends(get_current_user)]
OptionalUser = Annotated[User | None, Depends(get_optional_user)]
SuperAdmin = Annotated[User, Depends(require_superadmin)]
DB = Annotated[AsyncSession, Depends(get_db)]
