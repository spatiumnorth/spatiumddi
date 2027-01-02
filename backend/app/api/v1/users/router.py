"""User management endpoints (superadmin only)."""

import re
import uuid
from datetime import UTC, datetime

import structlog
from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, field_validator, model_validator
from sqlalchemy import or_, select

from app.api.deps import DB, SuperAdmin
from app.api.stepup import require_operator_stepup
from app.core.auth.name_fold import NAME_KEYED_TYPES
from app.core.auth.user_sync import (
    account_with_name,
    lock_account_name,
    name_keyed_accounts,
)
from app.core.demo_mode import forbid_in_demo_mode
from app.core.line_text import is_storable
from app.core.permissions import refuse_and_audit
from app.core.request_meta import clean_user_agent, get_trusted_client_ip
from app.core.security import hash_password
from app.core.session_rotation import revoke_live_sessions
from app.models.audit import AuditLog
from app.models.auth import User, UserSession
from app.models.auth_provider import AuthProvider
from app.models.settings import PlatformSettings
from app.services.account_lockout import (
    is_locked as is_user_locked,
)
from app.services.account_lockout import (
    unlock as unlock_user,
)
from app.services.ai.watch.principal import is_service_account
from app.services.api_token_revocation import (
    count_live_api_tokens,
    count_live_api_tokens_by_user,
    revoke_user_api_tokens,
)
from app.services.api_token_scopes import token_write
from app.services.mfa import clear_pending_enrolment, has_second_factor, reset_second_factor
from app.services.password_policy import (
    PasswordPolicy,
    push_history,
)
from app.services.password_policy import (
    validate as validate_password_policy,
)
from app.services.superadmin_grant import (
    SuperadminModel,
    holds_superadmin,
    leaves_no_active_superadmin,
    loaded_user_holds_superadmin,
)

logger = structlog.get_logger(__name__)
router = APIRouter()

# A built-in service identity (the Copilot Watch principal, #4405) is not a
# person's account: it must stay unable to sign in and must never be a
# superadmin. Disabling it is allowed and is a way to stop what runs as it.
_SERVICE_ACCOUNT_REFUSAL = (
    "'{username}' is a built-in service identity. It cannot be deleted, linked to an "
    "identity provider, given a password or made a superadmin. Disable it to stop "
    "what runs as it."
)


# ── Schemas ───────────────────────────────────────────────────────────────────


class UserResponse(BaseModel):
    id: str
    username: str
    email: str
    display_name: str
    is_active: bool
    is_superadmin: bool
    force_password_change: bool
    # Whether the account has an authenticator on (#7260): the console offers
    # "Reset second factor" for it.
    totp_enabled: bool = False
    auth_source: str
    # The provider an external account belongs to (#1235); null for a local
    # account, and for an external one not attributed to a provider, which
    # cannot sign in until it is linked (POST /users/{id}/link-provider).
    auth_provider_id: str | None = None
    # Real ``datetime``s (#907); see the audit router for why.
    last_login_at: datetime | None = None
    # Lockout state (issue #71). ``locked`` mirrors the live time
    # check so the UI doesn't have to compare timestamps in JS;
    # ``failed_login_count`` + ``failed_login_locked_until`` are
    # surfaced for triage / admin display.
    failed_login_count: int = 0
    failed_login_locked_until: datetime | None = None
    locked: bool = False
    # #1355 — the flag OR a wildcard role. Resetting such an account's
    # password needs the caller's step-up, and the UI reads this to ask for
    # it (the flag alone misses a local user in a Superadmin-role group).
    # Regardless of ``is_active`` (#1412): a disabled role-only superadmin is
    # still one for the reset, and for the Role column.
    is_effective_superadmin: bool = False
    # Live API tokens the account holds (#1359): active and unexpired. Filled
    # by the list and by a single read; null elsewhere (unknown, not zero).
    api_token_count: int | None = None

    model_config = {"from_attributes": True}

    @field_validator("id", mode="before")
    @classmethod
    def coerce_id(cls, v: object) -> str:
        return str(v)

    @field_validator("auth_provider_id", mode="before")
    @classmethod
    def coerce_provider_id(cls, v: object) -> str | None:
        return None if v is None else str(v)

    @model_validator(mode="before")
    @classmethod
    def _compute_locked(cls, data: object) -> object:
        # Fold the ORM ``User`` into a dict so we can attach the
        # computed ``locked`` flag without needing a relationship-side
        # property. Mirrors ``account_lockout.is_locked``.
        if isinstance(data, User):
            cols: dict[str, object] = {
                c.name: getattr(data, c.name) for c in data.__table__.columns
            }
            cols["locked"] = is_user_locked(data)
            # ``groups`` is selectin-loaded; never trigger an async lazy load
            # from this sync validator if a path skipped it.
            cols["is_effective_superadmin"] = loaded_user_holds_superadmin(data)
            # #1359 — set by the list / single read; absent elsewhere.
            cols["api_token_count"] = getattr(data, "api_token_count", None)
            return cols
        return data


# Pragmatic email shape check for local-user create/edit (#14). Not full
# RFC 5322 — just enough to reject the malformed values that confuse
# outbound mail (password reset, alerts): one ``@``, a non-empty local
# part, and a dotted domain with no whitespace. External-auth-synced
# users bypass this surface (they're provisioned by user_sync, not this
# API), so a sloppy LDAP attr can still land — but operator-entered
# locals are validated here.
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _validate_email(v: str) -> str:
    v = v.strip()
    if not _EMAIL_RE.match(v):
        raise ValueError("Invalid email address")
    return v


class CreateUserRequest(BaseModel):
    username: str
    email: str
    display_name: str
    # Required for a local account. Must be omitted for an external one
    # (``auth_provider_id`` set), which signs in through its provider (#1291).
    password: str | None = None
    # #1291 — pre-create an account bound to this provider: no password,
    # ``external_id`` NULL. The user's first sign-in through that provider
    # as this username claims it (``user_sync._find_linked_user``, step 2),
    # which is how a provider with auto-create off admits someone new.
    auth_provider_id: uuid.UUID | None = None
    is_superadmin: bool = False
    force_password_change: bool = True
    # #1355 — the caller's own step-up (password, or authenticator code for
    # an account without one). Required to create or promote a superadmin,
    # or to reset a superadmin's password: each hands out a credential that
    # passes every later step-up.
    stepup_password: str | None = None
    stepup_totp_code: str | None = None

    @field_validator("password")
    @classmethod
    def password_length(cls, v: str | None) -> str | None:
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
        # minimum (settings clamp it to 6..72), so the two can never
        # disagree again.
        if v is not None and not v:
            raise ValueError("Password cannot be empty")
        return v

    @model_validator(mode="after")
    def _password_xor_provider(self) -> "CreateUserRequest":
        if self.auth_provider_id is None and self.password is None:
            raise ValueError("A local account needs a password")
        if self.auth_provider_id is not None and self.password is not None:
            raise ValueError(
                "An account bound to a provider signs in through it and takes no password"
            )
        return self

    @field_validator("username")
    @classmethod
    def username_nonempty(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Username cannot be empty")
        return v

    @field_validator("email")
    @classmethod
    def email_valid(cls, v: str) -> str:
        return _validate_email(v)


class UpdateUserRequest(BaseModel):
    display_name: str | None = None
    email: str | None = None
    is_active: bool | None = None
    is_superadmin: bool | None = None
    force_password_change: bool | None = None
    # #1355 — the caller's own step-up (password, or authenticator code for
    # an account without one). Required to create or promote a superadmin,
    # or to reset a superadmin's password: each hands out a credential that
    # passes every later step-up.
    stepup_password: str | None = None
    stepup_totp_code: str | None = None

    @field_validator("email")
    @classmethod
    def email_valid(cls, v: str | None) -> str | None:
        return None if v is None else _validate_email(v)


class LinkProviderRequest(BaseModel):
    auth_provider_id: uuid.UUID
    # #1359 — opt in to revoking the account's API tokens with the link. Off
    # by default, as on a password reset: tokens are not sessions.
    revoke_api_tokens: bool = False
    # The caller's step-up, needed only for an account that holds superadmin:
    # the link hands the account to whoever the provider says it is.
    stepup_password: str | None = None
    stepup_totp_code: str | None = None


class TokenOutcome(BaseModel):
    """What a password reset / token revocation did to the account's API
    tokens (#1359): how many it revoked, and how many are still live."""

    api_tokens_revoked: int = 0
    api_token_count: int = 0


class ResetPasswordRequest(BaseModel):
    new_password: str
    # #1355 — the caller's own step-up (password, or authenticator code for
    # an account without one). Required to create or promote a superadmin,
    # or to reset a superadmin's password: each hands out a credential that
    # passes every later step-up.
    stepup_password: str | None = None
    stepup_totp_code: str | None = None
    # #1359 — opt in to revoking the account's API tokens with the reset. Off
    # by default: tokens are not sessions, and revoking them silently would
    # break the automation that runs on them.
    revoke_api_tokens: bool = False

    @field_validator("new_password")
    @classmethod
    def password_length(cls, v: str) -> str:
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
        # minimum (settings clamp it to 6..72), so the two can never
        # disagree again.
        if not v:
            raise ValueError("Password cannot be empty")
        return v


class ResetMfaRequest(BaseModel):
    # The caller's own step-up (password, or authenticator code for an account
    # without one), always required.
    stepup_password: str | None = None
    stepup_totp_code: str | None = None


def _audit(actor: User, action: str, resource_id: str, summary: str) -> AuditLog:
    return AuditLog(
        user_id=actor.id,
        user_display_name=actor.display_name,
        auth_source=actor.auth_source,
        action=action,
        resource_type="user",
        resource_id=resource_id,
        resource_display=summary,
    )


async def _refuse_last_superadmin(
    db: DB, actor: User, request: Request, target: User, action: str, detail: str
) -> None:
    await refuse_and_audit(
        db,
        actor,
        request,
        action=action,
        resource_type="user",
        resource_id=str(target.id),
        resource_display=f"{action} user {target.username}",
        reason="would leave no active superadmin",
        status_code=status.HTTP_409_CONFLICT,
        detail=detail,
    )


async def _refuse_taken_name(db: DB, username: str) -> None:
    """409 when an account already has ``username`` in any letter case. Holds
    the name until commit, so no sign-in creates it meanwhile."""
    await lock_account_name(db, username)
    held = await account_with_name(db, username)
    if held is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Username already in use: '{held.username}' exists, and names that differ "
                "only in letter case count as the same."
            ),
        )


async def _refuse_second_link(db: DB, provider: AuthProvider, target: User) -> None:
    """409 when ``provider`` is RADIUS / TACACS+ and linking ``target`` to it
    would give one person there a second account: the name is the person,
    whatever its letter case."""
    if provider.type not in NAME_KEYED_TYPES:
        return
    await lock_account_name(db, target.username)
    accounts = await name_keyed_accounts(
        db, provider, f"{provider.id}:{target.username}", target.username
    )
    for other in accounts:
        if other.id != target.id and other.auth_provider_id == provider.id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"'{other.username}' is already this person at {provider.name}: RADIUS "
                    "and TACACS+ names are the same whatever their letter case. Delete one "
                    "of the two accounts first."
                ),
            )


# ── Routes ────────────────────────────────────────────────────────────────────


@router.get("", response_model=list[UserResponse])
async def list_users(current_user: SuperAdmin, db: DB) -> list[User]:
    result = await db.execute(select(User).order_by(User.username))
    users = list(result.scalars().all())
    counts = await count_live_api_tokens_by_user(db)
    for u in users:
        u.api_token_count = counts.get(u.id, 0)  # type: ignore[attr-defined]
    return users


async def _enforce_policy(db: DB, password: str) -> tuple[PasswordPolicy, str]:
    """Validate the candidate password against the active policy and
    return ``(policy, hash)``. Raises 400 on violation. Reused across
    the create-user + reset-password paths so the rules can't drift."""
    settings_row = await db.get(PlatformSettings, 1)
    policy = PasswordPolicy.from_row(settings_row)
    result = validate_password_policy(password, policy)
    if not result.ok:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"reason": "password_policy", "errors": result.errors},
        )
    return policy, hash_password(password)


@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def create_user(body: CreateUserRequest, current_user: SuperAdmin, db: DB) -> User:
    # Check uniqueness. A name the database cannot hold has no duplicate to find;
    # a missing step-up below still writes its row (#7469).
    taken = User.email == body.email
    if is_storable(body.username):
        taken = or_(taken, User.username == body.username)
    existing = await db.execute(select(User).where(taken))
    # .first(), not scalar_one_or_none(): the username can belong to one row and
    # the email to another, and two matches must still be a 409, not a 500.
    if existing.scalars().first() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email already in use",
        )

    provider: AuthProvider | None = None
    if body.auth_provider_id is not None:
        provider = await db.get(AuthProvider, body.auth_provider_id)
        if provider is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Auth provider not found"
            )

    method = None
    if body.is_superadmin:
        method = await require_operator_stepup(
            db,
            current_user,
            password=body.stepup_password,
            totp_code=body.stepup_totp_code,
            action="create",
            resource_type="user",
            resource_id=body.username,
            resource_display=f"superadmin {body.username}",
        )

    # After the step-up above, which commits and would release the name lock.
    await _refuse_taken_name(db, body.username)

    if provider is not None:
        # #1291 — a pending external account: bound to the provider, no
        # password, ``external_id`` NULL. The first sign-in through this
        # provider as this username claims it and records the subject's id;
        # this administrator action is what authorises that username match,
        # exactly as after ``link-provider``. A sign-in through any OTHER
        # provider with the same name is still refused as a collision.
        user = User(
            username=body.username,
            email=body.email,
            display_name=body.display_name,
            hashed_password=None,
            is_superadmin=body.is_superadmin,
            force_password_change=False,
            auth_source=provider.type,
            auth_provider_id=provider.id,
            external_id=None,
            is_active=True,
        )
        db.add(user)
        await db.flush()
        audit = _audit(
            current_user,
            "create",
            str(user.id),
            f"Created user {body.username} for sign-in through {provider.name}",
        )
        audit.new_value = {
            "auth_source": provider.type,
            "auth_provider_id": str(provider.id),
            "auth_provider": provider.name,
            **({"is_superadmin": True, "stepup_method": method} if method else {}),
        }
        db.add(audit)
        await db.commit()
        await db.refresh(user)
        logger.info(
            "user_created",
            username=body.username,
            provider=provider.name,
            by=current_user.username,
        )
        return user

    assert body.password is not None  # the request validator requires it here
    policy, hashed = await _enforce_policy(db, body.password)
    history = push_history(hashed, None, policy.history_count)
    user = User(
        username=body.username,
        email=body.email,
        display_name=body.display_name,
        hashed_password=hashed,
        is_superadmin=body.is_superadmin,
        force_password_change=body.force_password_change,
        auth_source="local",
        is_active=True,
        password_changed_at=datetime.now(UTC),
        password_history_encrypted=history,
    )
    db.add(user)
    await db.flush()
    audit = _audit(current_user, "create", str(user.id), f"Created user {body.username}")
    if method:
        audit.new_value = {"is_superadmin": True, "stepup_method": method}
    db.add(audit)
    await db.commit()
    await db.refresh(user)
    logger.info("user_created", username=body.username, by=current_user.username)
    return user


@router.get("/{user_id}", response_model=UserResponse)
async def get_user(user_id: uuid.UUID, current_user: SuperAdmin, db: DB) -> User:
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    user.api_token_count = await count_live_api_tokens(db, user.id)  # type: ignore[attr-defined]
    return user


@router.put("/{user_id}", response_model=UserResponse)
async def update_user(
    user_id: uuid.UUID,
    body: UpdateUserRequest,
    request: Request,
    current_user: SuperAdmin,
    db: DB,
) -> User:
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    if is_service_account(user) and (body.is_superadmin or body.force_password_change):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=_SERVICE_ACCOUNT_REFUSAL.format(username=user.username),
        )

    # Prevent removing superadmin from own account
    if user.id == current_user.id and body.is_superadmin is False:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot remove your own superadmin status",
        )

    # #1242 — an external account has no local password, so the flag would
    # lock it out of everything until an admin cleared it again. Clearing it
    # stays allowed, which is how a row set before this check gets tidied
    # up. Refused before any field is touched, so a 400 changes nothing.
    if body.force_password_change and user.auth_source != "local":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"'{user.username}' signs in through {user.auth_source}; its password is "
                "managed by the identity provider, so it cannot be required to change it here."
            ),
        )

    # Disabling the account, or clearing its flag, must not leave the install
    # without an active superadmin — only ``app.core.recover_admin`` on the
    # host could then bring it back. Checked before any field is touched.
    if body.is_active is False or body.is_superadmin is False:
        target_id = user.id

        def _change(model: SuperadminModel) -> None:
            if body.is_active is False:
                model.active.discard(target_id)
            if body.is_superadmin is False:
                model.flagged.discard(target_id)

        if refusal := await leaves_no_active_superadmin(db, _change):
            await _refuse_last_superadmin(db, current_user, request, user, "update", refusal)

    method = None
    if body.is_superadmin and not user.is_superadmin:
        method = await require_operator_stepup(
            db,
            current_user,
            password=body.stepup_password,
            totp_code=body.stepup_totp_code,
            action="update",
            resource_type="user",
            resource_id=str(user.id),
            resource_display=f"promote {user.username} to superadmin",
        )

    changes: dict[str, object] = {}
    # An edit that changes nothing writes no audit row (#4452).
    unchanged = all(
        v is None or v == getattr(user, k)
        for k, v in (
            ("display_name", body.display_name),
            ("email", body.email),
            ("is_active", body.is_active),
            ("is_superadmin", body.is_superadmin),
            ("force_password_change", body.force_password_change),
        )
    )
    if method:
        changes.update(is_superadmin=True, stepup_method=method)
    if body.display_name is not None:
        user.display_name = body.display_name
    if body.email is not None:
        user.email = body.email
    if body.is_active is not None and body.is_active != user.is_active:
        # #1383 — a change of ``is_active`` ends every session the account
        # holds, as an admin password reset does (#400 M3). Disabling is how an
        # administrator contains an account (a leaver, a compromised login),
        # and the sessions only stayed refused for as long as it stayed
        # disabled: re-enabling it brought every one back, an attacker's
        # included, and each refresh extended it. Revoking on re-enable too
        # means a re-enabled account starts with none, even one disabled
        # before this change or in the database; no session can be in honest
        # use while the account is disabled, as login and refresh refuse it.
        changes.update(
            is_active=body.is_active,
            sessions_revoked=(await revoke_live_sessions(db, UserSession.user_id == user.id)),
        )
        # #3432 — and revokes the account's API tokens. A bearer token
        # authenticates as its owner, so one left live would outlast the
        # containment the disable is for and work again on re-enable. As for
        # sessions, a re-enable revokes too, so a token an account held when
        # it was disabled before this change does not come back with it;
        # none can be in honest use while the account is disabled. The owner
        # or an admin mints new ones.
        #
        # The shared revoker locks the account row first (see its docstring)
        # and writes one audit row per token.
        revoked = await revoke_user_api_tokens(
            db, current_user, user.id, "owner_enabled" if body.is_active else "owner_disabled"
        )
        changes["api_tokens_revoked"] = revoked
        user.is_active = body.is_active
    if body.is_superadmin is not None:
        user.is_superadmin = body.is_superadmin
    if body.force_password_change is not None:
        user.force_password_change = body.force_password_change

    if not unchanged or changes:
        audit = _audit(current_user, "update", str(user.id), f"Updated user {user.username}")
        if changes:
            audit.new_value = changes
        db.add(audit)
    await db.commit()
    await db.refresh(user)
    return user


@router.post("/{user_id}/reset-password", response_model=TokenOutcome)
async def reset_password(
    user_id: uuid.UUID,
    body: ResetPasswordRequest,
    current_user: SuperAdmin,
    db: DB,
) -> TokenOutcome:
    forbid_in_demo_mode("Admin password reset is disabled")
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if user.auth_source != "local":
        # #1242 — a local password on an external account is never used to
        # sign in (login goes to the provider), and the reset also sets
        # ``force_password_change``, which would lock the account out.
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"'{user.username}' signs in through {user.auth_source}; reset the password "
                "in the identity provider. To end its sessions here, disable the account or "
                "revoke them from Sessions."
            ),
        )

    # Admin reset bypasses history (an admin reset is by definition out
    # of band — the user's prior choices are not in scope) but still
    # honours the complexity rules so an operator can't side-step the
    # policy via the admin path.
    method = None
    # A superadmin's password passes every step-up, so choosing it for them
    # needs one (#1355). Superadmin by any path: the flag, a ``*`` / ``*``
    # role or a live ``*`` / ``*`` grant, and judged regardless of
    # ``is_active`` (#1412). ``is_effective_superadmin`` answers False for a
    # disabled role-only superadmin, so a stolen session could disable one,
    # reset its password here with no step-up, and re-enable it. No exemption
    # for the caller's own account: a stolen session resetting its own
    # password would end up holding the password every step-up asks for.
    if await holds_superadmin(db, user.id):
        method = await require_operator_stepup(
            db,
            current_user,
            password=body.stepup_password,
            totp_code=body.stepup_totp_code,
            action="reset_password",
            resource_type="user",
            resource_id=str(user.id),
            resource_display=f"reset password for superadmin {user.username}",
        )
    policy, hashed = await _enforce_policy(db, body.new_password)
    user.hashed_password = hashed
    user.force_password_change = True
    user.password_changed_at = datetime.now(UTC)
    user.password_history_encrypted = push_history(
        hashed, user.password_history_encrypted, policy.history_count
    )
    # #1354 — like a self-service change, an admin reset discards a started
    # MFA enrolment: a reset usually means the account was compromised, and
    # the enrolment may have been started by whoever compromised it.
    clear_pending_enrolment(user)
    # SECURITY (#400 / M3): an admin password reset must revoke every
    # outstanding session + refresh token for the target user — the whole
    # reason an admin resets a password is usually that the account is
    # compromised or being handed over, so leaving live sessions running
    # against the old credential defeats the reset. No session is spared
    # here (unlike the self-service path): the admin is acting on someone
    # else's account, so all of the target's sessions die. Same revocation
    # statement ``/auth/logout`` uses.
    await revoke_live_sessions(db, UserSession.user_id == user.id)
    # #1359 — API tokens are NOT sessions and survive a reset unless the
    # caller opts in; the response says how many are still live.
    tokens_revoked = 0
    if body.revoke_api_tokens:
        tokens_revoked = await revoke_user_api_tokens(db, current_user, user.id, "password_reset")
    audit = _audit(
        current_user, "reset_password", str(user.id), f"Reset password for {user.username}"
    )
    new_value: dict = {"api_tokens_revoked": tokens_revoked} if body.revoke_api_tokens else {}
    if method:
        new_value["stepup_method"] = method
    if new_value:
        audit.new_value = new_value
    db.add(audit)
    await db.commit()
    logger.info("password_reset", target=user.username, by=current_user.username)
    return TokenOutcome(
        api_tokens_revoked=tokens_revoked,
        api_token_count=await count_live_api_tokens(db, user.id),
    )


@router.post("/{user_id}/reset-mfa", status_code=status.HTTP_204_NO_CONTENT)
@token_write("Removes a user's second factor and ends their sessions.")
async def reset_mfa(
    user_id: uuid.UUID,
    body: ResetMfaRequest,
    request: Request,
    current_user: SuperAdmin,
    db: DB,
) -> None:
    """Remove another user's second factor, for one who lost their
    authenticator and recovery codes (#7260).

    Superadmin only, behind the caller's step-up, and it ends the user's
    sessions as a password reset does. API tokens are untouched. Not for the
    caller's own account: ``POST /auth/mfa/disable`` asks for a current code,
    and this would let a stolen session and password do without one. Applies to
    external accounts too, whose authenticator is used for step-ups. The
    two-person approval module covers deletes and feature modules only, and
    the Operator Copilot has no tool for this, on purpose.
    """
    forbid_in_demo_mode("Resetting a second factor is disabled")
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if user.id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "You cannot reset your own second factor here. Turn it off under Account, "
                "which asks for a current code, or ask another superadmin."
            ),
        )

    def _nothing_to_reset(name: str) -> HTTPException:
        return HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"'{name}' has no second factor to reset.",
        )

    # Before the step-up, so that asking costs nothing and writes no audit row.
    if not has_second_factor(user):
        raise _nothing_to_reset(user.username)
    method = await require_operator_stepup(
        db,
        current_user,
        password=body.stepup_password,
        totp_code=body.stepup_totp_code,
        action="user.mfa_reset",
        resource_type="user",
        resource_id=str(user.id),
        resource_display=f"reset second factor of {user.username}",
    )
    # Locked, so that a sign-in's second step (which locks the same row) cannot
    # open a session with the old factor after the revocation below.
    await db.refresh(user, with_for_update=True)
    if not has_second_factor(user):
        raise _nothing_to_reset(user.username)
    was_enabled = user.totp_enabled
    reset_second_factor(user)
    sessions = await revoke_live_sessions(db, UserSession.user_id == user.id)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            source_ip=get_trusted_client_ip(request),
            user_agent=clean_user_agent(request.headers.get("user-agent")),
            action="user.mfa_reset",
            resource_type="user",
            resource_id=str(user.id),
            resource_display=user.username,
            result="success",
            changed_fields=["totp_enabled", "totp_secret_encrypted", "recovery_codes_encrypted"],
            new_value={
                "stepup_method": method,
                "sessions_revoked": sessions,
                "was_enabled": was_enabled,
            },
        )
    )
    await db.commit()
    logger.info("mfa_reset", target=user.username, by=current_user.username)


@router.post("/{user_id}/revoke-api-tokens", response_model=TokenOutcome)
@token_write("Revokes every API token a user holds; a credential mutation.")
async def revoke_api_tokens(user_id: uuid.UUID, current_user: SuperAdmin, db: DB) -> TokenOutcome:
    """Revoke every API token the user holds (#1359). The account stays
    active and its sessions are untouched; the user mints new tokens. User
    management is superadmin-only, so this takes the same gate."""
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    revoked = await revoke_user_api_tokens(db, current_user, user.id, "admin_revoke_all")
    audit = _audit(
        current_user,
        "revoke_api_tokens",
        str(user.id),
        f"Revoked {revoked} API token(s) of {user.username}",
    )
    audit.new_value = {"api_tokens_revoked": revoked}
    db.add(audit)
    await db.commit()
    logger.info("api_tokens_revoked", target=user.username, by=current_user.username, n=revoked)
    return TokenOutcome(api_tokens_revoked=revoked, api_token_count=0)


@router.post("/{user_id}/unlock", status_code=status.HTTP_204_NO_CONTENT)
async def unlock_account(
    user_id: uuid.UUID,
    current_user: SuperAdmin,
    db: DB,
) -> None:
    """Clear an account's failed-login counter + locked-until (issue
    #71). Idempotent: if the user wasn't locked, returns 204 without
    writing an audit row."""
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    changed = unlock_user(user)
    if changed:
        db.add(
            AuditLog(
                user_id=current_user.id,
                user_display_name=current_user.display_name,
                auth_source=current_user.auth_source,
                action="account.unlocked",
                resource_type="user",
                resource_id=str(user.id),
                resource_display=user.username,
                result="success",
            )
        )
    await db.commit()
    logger.info("account_unlocked", target=user.username, by=current_user.username)


@router.post("/{user_id}/link-provider", response_model=UserResponse)
async def link_provider(
    user_id: uuid.UUID,
    body: LinkProviderRequest,
    request: Request,
    current_user: SuperAdmin,
    db: DB,
) -> User:
    """Link an external account to the provider it signs in through (#1235).

    External accounts are keyed on their provider. An account that predates
    that, and that cannot be attributed because several providers of its
    type exist, is refused at login until it is linked here; so is a user
    whose identifier at the provider changed (an LDAP DN after an OU move),
    since the account is never adopted by username alone.

    The link clears the stored external id: the next login through this
    provider with the account's username claims it and records the
    provider's id for the subject. Only this administrator action
    authorises that username match. Every session the account holds is
    revoked, so no session opened under the previous identity survives it.
    API tokens are not sessions and survive unless ``revoke_api_tokens`` is
    set (#1359); the response's ``api_token_count`` says how many are live.

    A local account cannot be linked. It has a password, and linking it
    would hand it to whoever holds that username at the provider, which is
    the takeover #1235 closes.
    """
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    provider = await db.get(AuthProvider, body.auth_provider_id)
    if provider is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Auth provider not found"
        )
    if is_service_account(user):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=_SERVICE_ACCOUNT_REFUSAL.format(username=user.username),
        )
    if user.auth_source == "local":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "A local account cannot be linked to an external provider: whoever holds "
                "the same username there would sign in as it."
            ),
        )
    # As a password reset does: the next sign-in under this username at the
    # chosen provider claims the account, superadmin and all. Regardless of
    # ``is_active`` (#1412).
    method: str | None = None
    # Moving an account to a provider that is off, or that no longer maps a
    # superadmin group, can take away the last superadmin sign-in (#7375).
    target_id, provider_id = user.id, provider.id

    def _change(model: SuperadminModel) -> None:
        model.linked[target_id] = provider_id

    if refusal := await leaves_no_active_superadmin(db, _change):
        await _refuse_last_superadmin(db, current_user, request, user, "update", refusal)
    if await holds_superadmin(db, user.id):
        method = await require_operator_stepup(
            db,
            current_user,
            password=body.stepup_password,
            totp_code=body.stepup_totp_code,
            action="user.provider_linked",
            resource_type="user",
            resource_id=str(user.id),
            resource_display=f"link superadmin {user.username} to {provider.name}",
        )
    if user.auth_provider_id != provider.id:
        await _refuse_second_link(db, provider, user)
    old = {
        "auth_source": user.auth_source,
        "auth_provider_id": str(user.auth_provider_id) if user.auth_provider_id else None,
        "external_id": user.external_id,
    }
    user.auth_source = provider.type
    user.auth_provider_id = provider.id
    user.external_id = None
    # The link changes who the account belongs to, and it is how an
    # administrator repairs one a second provider signed in as before #1235.
    # Sessions opened under the old identity must not outlive that, the
    # same reasoning as the admin password reset above (#400).
    await revoke_live_sessions(db, UserSession.user_id == user.id)
    tokens_revoked = 0
    if body.revoke_api_tokens:
        tokens_revoked = await revoke_user_api_tokens(db, current_user, user.id, "provider_linked")
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="user.provider_linked",
            resource_type="user",
            resource_id=str(user.id),
            resource_display=user.username,
            result="success",
            old_value=old,
            new_value={
                "auth_source": provider.type,
                "auth_provider_id": str(provider.id),
                "auth_provider": provider.name,
                **({"api_tokens_revoked": tokens_revoked} if body.revoke_api_tokens else {}),
                **({"stepup_method": method} if method else {}),
            },
        )
    )
    await db.commit()
    await db.refresh(user)
    user.api_token_count = await count_live_api_tokens(db, user.id)  # type: ignore[attr-defined]
    logger.info(
        "user_provider_linked",
        target=user.username,
        provider=provider.name,
        by=current_user.username,
    )
    return user


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user(
    user_id: uuid.UUID, request: Request, current_user: SuperAdmin, db: DB
) -> None:
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    if user.id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete your own account",
        )
    if is_service_account(user):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=_SERVICE_ACCOUNT_REFUSAL.format(username=user.username),
        )

    target_id = user.id

    def _change(model: SuperadminModel) -> None:
        model.active.discard(target_id)
        model.flagged.discard(target_id)
        for members in model.group_members.values():
            members.discard(target_id)

    if refusal := await leaves_no_active_superadmin(db, _change):
        await _refuse_last_superadmin(db, current_user, request, user, "delete", refusal)

    # The user's row goes first: a sign-in counts its wrong answers on that row
    # and audits afterwards, so taking the audit lock first here could deadlock.
    await db.delete(user)
    await db.flush()
    db.add(_audit(current_user, "delete", str(target_id), f"Deleted user {user.username}"))
    await db.commit()
    logger.info("user_deleted", username=user.username, by=current_user.username)
