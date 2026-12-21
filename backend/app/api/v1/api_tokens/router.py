"""API token CRUD endpoints.

Closes out the API-token Phase 1 item. The ``APIToken`` model, the
``generate_api_token`` / ``hash_api_token`` helpers, and the
`get_current_user` middleware branch that consumes these tokens all
live elsewhere — this module is the HTTP surface.

**Scope today.** Only user-scoped tokens. A token inherits the
permissions of its owning ``User`` via the normal RBAC path — we
don't expose ``allowed_paths`` or the per-token ``permissions``
overrides on create / update yet. Both columns exist on the model so
we can add them later without a migration.

**Security shape.**
- Raw token is shown in the ``POST`` response body once. Never
  stored. Never logged.
- The DB stores only ``token_hash`` (sha256) and a short ``prefix``
  for identification in the UI.
- ``last_used_at`` records when the token was last used, reads
  included, to the minute: it is written at most once a minute per
  token, in a transaction of its own
  (``app.api.deps._record_api_token_use``, #1158), so operators can
  tell live tokens from dead ones.
- Revocation is soft (``is_active=False``). Hard delete is allowed
  too — both just reject future calls with 401.
- Re-enabling an inactive token is superadmin-only and needs the
  operator step-up; so does widening a token's scopes. Renaming,
  narrowing scopes and revoking need neither.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, select

from app.api.deps import DB, CurrentUser
from app.api.stepup import refuse_api_token_auth, require_operator_stepup
from app.config import settings
from app.core.permissions import (
    is_effective_superadmin,
    refuse_and_audit,
    user_has_permission,
)
from app.core.security import generate_api_token
from app.models.appliance import ApplianceCertificate
from app.models.audit import AuditLog
from app.models.auth import APIToken, User
from app.models.dns import DNSZone
from app.models.ipam import Subnet
from app.models.tenant import Tenant
from app.services import secret_rotation
from app.services.api_token_revocation import revoke_user_api_tokens
from app.services.api_token_scopes import (
    token_write,
    validate_resource_grant_shape,
    validate_scopes,
)

router = APIRouter()


# ── Schemas ────────────────────────────────────────────────────────────────


class ApiTokenCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    description: str = Field("", max_length=1000)
    # Expiry: either an ISO-8601 timestamp (for precise control from
    # automation) or ``expires_in_days`` (the easier UI affordance).
    # ``None`` on both = never expires (discouraged in the UI copy but
    # allowed because some use cases genuinely need it).
    expires_at: datetime | None = None
    expires_in_days: int | None = Field(None, ge=1, le=3650)
    # Coarse-grained scope vocabulary — see issue #74 +
    # ``app.services.api_token_scopes``. Empty = no restriction.
    scopes: list[str] = Field(default_factory=list)
    # Per-token resource binding (issue #374). Each entry is
    # ``{action, resource_type, resource_id}``; resource_type ∈ {subnet,
    # dns_zone}. Empty = no resource restriction. Validated against the
    # issuing user's RBAC + resource existence in the create handler.
    resource_grants: list[dict] = Field(default_factory=list)
    # Pins the token to one tenant (#4263): every request it makes sees that
    # tenant's IPAM rows only. It can only narrow its owner, never widen.
    tenant_id: uuid.UUID | None = None
    # #1355 — the owner's step-up (password, or authenticator code for an
    # account without one). A token outlives the session that minted it, so a
    # stolen session must not be able to mint itself one.
    stepup_password: str | None = None
    stepup_totp_code: str | None = None

    @field_validator("resource_grants")
    @classmethod
    def _validate_grant_shape(cls, v: list[dict]) -> list[dict]:
        return validate_resource_grant_shape(v)

    @field_validator("expires_in_days")
    @classmethod
    def _either_or(cls, v: int | None, info: object) -> int | None:
        # Pydantic v2 passes `info` with `.data` dict of already-validated
        # fields. If both expires_at and expires_in_days are set we
        # prefer expires_at (more precise) and drop the days field.
        return v

    @field_validator("scopes")
    @classmethod
    def _validate_scopes(cls, v: list[str]) -> list[str]:
        return validate_scopes(v)


TokenStatus = Literal["active", "revoked", "expired", "owner_disabled", "password_change_required"]


class ApiTokenResponse(BaseModel):
    """Safe-to-list representation — no hash, no raw token."""

    id: uuid.UUID
    name: str
    description: str
    prefix: str
    scope: str
    scopes: list[str] = Field(default_factory=list)
    resource_grants: list[dict] = Field(default_factory=list)
    tenant_id: uuid.UUID | None = None
    user_id: uuid.UUID | None
    # Whose token this is (#2443), which a superadmin sees across users.
    # None only for an ownerless token.
    owner_username: str | None = None
    owner_display_name: str | None = None
    # False when the owner account is disabled: auth refuses every call with
    # the token (403) whatever its own is_active says (#3431). None only for
    # an ownerless token, so a client can read None as "no owner", never as
    # "not looked up".
    owner_is_active: bool | None = None
    # True when the owner must change their password: auth refuses every call
    # with the token (403) until they do (#3784).
    owner_password_change_required: bool | None = None
    # The EFFECTIVE state — what the token will actually do at auth, derived
    # at serialisation (no column). "active" | "revoked" | "expired" |
    # "owner_disabled" | "password_change_required"; ``blocked_reason`` is
    # the operator-readable sentence, None when active.
    status: TokenStatus = "active"
    blocked_reason: str | None = None
    expires_at: datetime | None
    last_used_at: datetime | None
    is_active: bool
    created_at: datetime
    # Scheduled rotation (#4738). Dates, ids and flags only.
    rotation_days: int | None = None
    rotation_overlap_days: int = 7
    rotated_at: datetime | None = None
    next_rotation_at: datetime | None = None
    # Set once this token has been rotated: the token that replaced it. The
    # old token keeps working until ``expires_at`` (the overlap cutoff).
    successor_token_id: uuid.UUID | None = None
    # A scheduled rotation issued a successor its owner has not collected;
    # POST /{id}/successor/reveal hands it over once.
    successor_pickup_pending: bool = False

    model_config = {"from_attributes": True}

    @field_validator("resource_grants", mode="before")
    @classmethod
    def _grants_default(cls, v: object) -> list[dict]:
        # The column is nullable; surface NULL as an empty list on the wire.
        return v if isinstance(v, list) else []


_BLOCKED_REASONS = {
    "revoked": "The token was revoked.",
    "expired": "The token has expired.",
    "owner_disabled": "The owner account is disabled.",
    "password_change_required": (
        "The owner must change their password; every call with this token is "
        "refused (403) until they do."
    ),
}


def apply_effective_status(row: ApiTokenResponse) -> ApiTokenResponse:
    """Fill ``status`` / ``blocked_reason`` in the order auth refuses them."""
    exp = row.expires_at
    if exp is not None and exp.tzinfo is None:
        exp = exp.replace(tzinfo=UTC)
    st: TokenStatus
    if not row.is_active:
        st = "revoked"
    elif exp is not None and exp <= datetime.now(UTC):
        st = "expired"
    elif row.owner_is_active is False:
        st = "owner_disabled"
    elif row.owner_password_change_required:
        st = "password_change_required"
    else:
        st = "active"
    row.status = st
    row.blocked_reason = _BLOCKED_REASONS.get(st)
    return row


class ApiTokenCreateResponse(ApiTokenResponse):
    """Create response — contains the raw token **once**."""

    token: str = Field(
        ...,
        description=(
            "The raw token string. Shown exactly once — the caller MUST "
            "record it now; there is no way to retrieve it again."
        ),
    )


class ApiTokenUpdate(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=255)
    description: str | None = Field(None, max_length=1000)
    is_active: bool | None = None
    # Operators can rotate the scope list on an existing token —
    # tighten ("oops, this token shouldn't be writing DNS") without
    # rotating the secret. Empty list explicitly clears restriction.
    # Narrowing is free; widening needs the step-up (see update_token).
    scopes: list[str] | None = None
    # The caller's step-up, needed only when the update re-enables an
    # inactive token or widens its scopes. A token outlives the session that
    # edits it, as at create time (#1355).
    stepup_password: str | None = None
    stepup_totp_code: str | None = None

    @field_validator("scopes")
    @classmethod
    def _validate_scopes(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        return validate_scopes(v)


# ── Helpers ────────────────────────────────────────────────────────────────


_GRANT_RESOURCE_MODELS = {"subnet": Subnet, "dns_zone": DNSZone}


async def _validate_resource_grants(db: DB, current_user: CurrentUser, grants: list[dict]) -> None:
    """Issue #374 create-time checks beyond the shape validator: every grant's
    ``resource_id`` must exist, and the issuing user must already hold the
    grant (you cannot mint a token more powerful than yourself). Raises 422 /
    403 respectively.
    """
    import uuid as _uuid  # noqa: PLC0415

    for g in grants:
        rtype = g["resource_type"]
        rid = g["resource_id"]
        model = _GRANT_RESOURCE_MODELS[rtype]
        try:
            obj = await db.get(model, _uuid.UUID(str(rid)))
        except (ValueError, AttributeError):
            obj = None
        if obj is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"{rtype} {rid} not found",
            )
        if not user_has_permission(current_user, g["action"], rtype, rid):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"You don't hold '{g['action']}' on {rtype} {rid}; a token "
                    "cannot grant more than its creator."
                ),
            )


def scopes_widen(old: list[str] | None, new: list[str]) -> bool:
    """Whether replacing ``old`` with ``new`` lets the token do more.

    An empty list means no scope restriction at all, so clearing a non-empty
    list widens, and a non-empty list that is not a subset of the old one adds
    a scope. Going from unrestricted to any list, or dropping scopes, narrows.
    """
    old_set = set(old or [])
    new_set = set(new)
    if not old_set:
        return False
    if not new_set:
        return True
    return not new_set <= old_set


_STEPUP_FIELDS = ("stepup_password", "stepup_totp_code")


def _resolve_expiry(body: ApiTokenCreate) -> datetime | None:
    if body.expires_at is not None:
        # Normalise naive datetimes to UTC so DB comparisons don't
        # drift by the server's local offset.
        if body.expires_at.tzinfo is None:
            return body.expires_at.replace(tzinfo=UTC)
        return body.expires_at
    if body.expires_in_days is not None:
        return datetime.now(UTC) + timedelta(days=body.expires_in_days)
    return None


class EnrolmentContext(BaseModel):
    """What the web UI needs to build a device-enrolment QR code (#906).

    Only the certificate fingerprint. The connection itself (host / port /
    scheme) deliberately does NOT come from here: behind a reverse proxy,
    split DNS or NAT the server does not know its own externally-reachable
    address, and it would guess wrong on exactly the deployments this feature
    is most useful for. The browser knows the address the operator actually
    reached it on, so the UI starts from ``window.location`` and lets the
    operator correct it — a laptop on a VPN and a handset on wifi routinely
    disagree about how to reach the same server.
    """

    #: SHA-256 of the leaf certificate SpatiumDDI serves, bare lower-case hex,
    #: or ``None`` when the server does not know what it presents.
    tls_fingerprint_sha256: str | None
    #: Where the fingerprint came from, so the UI can say so rather than
    #: asserting a provenance it cannot support. ``None`` when there is none.
    fingerprint_source: str | None
    #: Why there is no fingerprint, for the UI to explain the absence instead
    #: of silently dropping the strongest half of the enrolment code.
    fingerprint_unavailable_reason: str | None


# ── Endpoints ──────────────────────────────────────────────────────────────


@router.get("", response_model=list[ApiTokenResponse])
async def list_tokens(db: DB, current_user: CurrentUser) -> list[ApiTokenResponse]:
    """List tokens owned by the caller. Superadmin sees everyone's, each
    row naming its owner."""
    stmt = (
        select(APIToken, User)
        .outerjoin(User, User.id == APIToken.user_id)
        .order_by(APIToken.created_at.desc())
    )
    if not is_effective_superadmin(current_user):
        stmt = stmt.where(APIToken.user_id == current_user.id)
    out: list[ApiTokenResponse] = []
    for token, owner in (await db.execute(stmt)).all():
        row = ApiTokenResponse.model_validate(token)
        if owner is not None:
            row.owner_username = owner.username
            row.owner_display_name = owner.display_name or None
            row.owner_is_active = owner.is_active
            row.owner_password_change_required = owner.password_change_required
        out.append(apply_effective_status(row))
    return out


@router.post("", response_model=ApiTokenCreateResponse, status_code=201)
async def create_token(
    body: ApiTokenCreate,
    db: DB,
    current_user: CurrentUser,
) -> dict:
    method = await require_operator_stepup(
        db,
        current_user,
        password=body.stepup_password,
        totp_code=body.stepup_totp_code,
        action="create",
        resource_type="api_token",
        resource_id="?",
        resource_display=body.name,
    )
    raw, prefix_, token_hash = generate_api_token()
    # ``prefix`` on the model is 10 chars — ``sddi_`` is 5, so we record
    # ``sddi_`` + the first 5 chars of the random body, giving operators a
    # recognisable "sddi_AbCdE" label in the UI without leaking enough
    # entropy to be useful to an attacker.
    display_prefix = raw[:10]
    expires_at = _resolve_expiry(body)
    if expires_at is not None and expires_at <= datetime.now(UTC):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="expires_at must be in the future",
        )
    # Resource grants (#374): existence + "can't exceed yourself" checks.
    await _validate_resource_grants(db, current_user, body.resource_grants)
    if body.tenant_id is not None and await db.get(Tenant, body.tenant_id) is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Tenant not found"
        )
    # #3432 — disabling an account revokes its tokens under a lock on the
    # account row. Re-read ``is_active`` under a share lock here: the caller
    # was authenticated before that disable may have committed, and a token
    # inserted after the disable read the account's tokens would stay live
    # and work again once the account is re-enabled.
    owner_active = (
        await db.execute(
            select(User.is_active).where(User.id == current_user.id).with_for_update(read=True)
        )
    ).scalar_one_or_none()
    if not owner_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="User account is disabled"
        )
    token = APIToken(
        name=body.name,
        description=body.description,
        token_hash=token_hash,
        prefix=display_prefix,
        scope="user",
        scopes=body.scopes,
        resource_grants=body.resource_grants or None,
        tenant_id=body.tenant_id,
        user_id=current_user.id,
        created_by_user_id=current_user.id,
        expires_at=expires_at,
        is_active=True,
    )
    db.add(token)
    await db.flush()  # column-default id must exist before the audit row reads it (#2006)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="create",
            resource_type="api_token",
            resource_id=str(token.id),
            resource_display=body.name,
            result="success",
            new_value={
                "name": body.name,
                "prefix": display_prefix,
                "expires_at": expires_at.isoformat() if expires_at else None,
                "scopes": body.scopes,
                "resource_grants": body.resource_grants,
                "tenant_id": str(body.tenant_id) if body.tenant_id else None,
                "stepup_method": method,
            },
        )
    )
    await db.commit()
    await db.refresh(token)
    return {
        "id": token.id,
        "name": token.name,
        "description": token.description,
        "prefix": token.prefix,
        "scope": token.scope,
        "scopes": token.scopes,
        "resource_grants": token.resource_grants or [],
        "tenant_id": token.tenant_id,
        "user_id": token.user_id,
        "expires_at": token.expires_at,
        "last_used_at": token.last_used_at,
        "is_active": token.is_active,
        "created_at": token.created_at,
        "owner_username": current_user.username,
        "owner_display_name": current_user.display_name or None,
        "owner_is_active": True,
        "owner_password_change_required": current_user.password_change_required,
        "status": "active",
        "blocked_reason": None,
        "token": raw,
    }


class RevokeAllResponse(BaseModel):
    api_tokens_revoked: int


@router.post("/revoke-all", response_model=RevokeAllResponse)
@token_write("Revokes every API token the caller owns; a credential mutation.")
async def revoke_all_own_tokens(db: DB, current_user: CurrentUser) -> RevokeAllResponse:
    """Revoke every API token the caller owns (#1359). Own tokens only: the
    path takes no user id, so it cannot reach anyone else's (an admin uses
    ``POST /users/{id}/revoke-api-tokens``). Revoking is reversible nowhere
    but by minting anew, and a token calling this revokes itself too."""
    revoked = await revoke_user_api_tokens(db, current_user, current_user.id, "owner_revoke_all")
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="revoke_api_tokens",
            resource_type="user",
            resource_id=str(current_user.id),
            resource_display=current_user.username,
            result="success",
            new_value={"api_tokens_revoked": revoked},
        )
    )
    await db.commit()
    return RevokeAllResponse(api_tokens_revoked=revoked)


@router.get("/enrolment-context", response_model=EnrolmentContext)
async def enrolment_context(db: DB, current_user: CurrentUser) -> EnrolmentContext:
    """Certificate fingerprint for the enrolment QR code (#906).

    Gated on ``CurrentUser`` only, matching ``create_token`` — anyone who can
    mint a token for themselves can build a code for it. That is not a
    weakening: a TLS fingerprint is not a secret, it is what the server hands
    to every client that connects, and anyone able to reach the port can
    compute it without asking.

    **Why the fingerprint is worth carrying.** A self-hosted control plane
    generally presents a certificate from a private CA or the appliance's own
    root, so the client has to ask the operator to confirm it. Comparing 64
    hex characters by eye on a phone is precisely the check people skim. Put
    the fingerprint in the code the operator scans from inside an
    authenticated session and the comparison becomes machine-checked.

    Reported ONLY when SpatiumDDI actually owns the TLS termination — i.e.
    there is an active ``ApplianceCertificate``, which is the row deployed to
    the TLS secret the frontend serves. On a Compose or plain-Kubernetes
    install an external proxy or ingress terminates TLS with a certificate
    this process has never seen, and nothing is deployed: the honest answer
    is ``None``, not a guess. A row there is not evidence — the certificate
    store holds DoT / DoH certs on every install type, and an ACME issue
    marks its cert active wherever it runs (#3061) — so off an appliance the
    row is not consulted at all. A fingerprint that does not match the wire would
    make the client report a mismatch on a correct setup, which trains
    operators to click through the one warning this exists to make meaningful.
    """
    # Route ordering: this is declared BEFORE ``GET /{token_id}`` on purpose.
    # FastAPI matches in registration order, so a later declaration would be
    # shadowed by the UUID path param and 422 on the literal segment.
    del current_user  # auth-only dependency; the answer is not per-user

    row = None
    if settings.appliance_mode:
        row = (
            (
                await db.execute(
                    select(ApplianceCertificate)
                    .where(ApplianceCertificate.is_active.is_(True))
                    .limit(1)
                )
            )
            .scalars()
            .first()
        )

    if row is None or not row.fingerprint_sha256:
        return EnrolmentContext(
            tls_fingerprint_sha256=None,
            fingerprint_source=None,
            fingerprint_unavailable_reason=(
                "SpatiumDDI does not manage the TLS certificate for this "
                "deployment, so it cannot state what clients are served. "
                "Verify the fingerprint out of band."
            ),
        )

    # Normalise to bare lower-case hex. The stored value has carried colons
    # historically depending on which path wrote it, and the enrolment format
    # specifies hex with colons optional — emitting one canonical form keeps
    # the client's comparison a string equality.
    fingerprint = row.fingerprint_sha256.replace(":", "").strip().lower()
    return EnrolmentContext(
        tls_fingerprint_sha256=fingerprint,
        fingerprint_source=row.source,
        fingerprint_unavailable_reason=None,
    )


@router.get("/{token_id}", response_model=ApiTokenResponse)
async def get_token(
    token_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
) -> ApiTokenResponse:
    token = await _require_owned(token_id, db, current_user)
    return await _with_owner(db, token)


@router.patch("/{token_id}", response_model=ApiTokenResponse)
async def update_token(
    token_id: uuid.UUID,
    body: ApiTokenUpdate,
    request: Request,
    db: DB,
    current_user: CurrentUser,
) -> ApiTokenResponse:
    """Rename, describe, revoke, re-enable or re-scope a token.

    Re-enabling an inactive token is superadmin-only and needs the step-up;
    widening its scopes needs the step-up. Everything else needs neither.
    """
    token = await _require_owned(token_id, db, current_user)
    changes = body.model_dump(exclude_none=True, exclude=set(_STEPUP_FIELDS))
    reenables = changes.get("is_active") is True and not token.is_active
    widens = "scopes" in changes and scopes_widen(token.scopes, changes["scopes"])
    # Both checks run before anything is written. An inactive token was
    # revoked by someone; bringing it back is a superadmin decision, and an
    # owner who needs access again mints a new token (which needs the step-up).
    if reenables and not is_effective_superadmin(current_user):
        await refuse_and_audit(
            db,
            current_user,
            request,
            action="update",
            resource_type="api_token",
            resource_id=str(token.id),
            resource_display=token.name,
            reason="reenable_requires_superadmin",
            detail=(
                "Only a superadmin can re-enable an inactive API token. "
                "Create a new token instead."
            ),
        )
    # An expired token stays refused at auth whatever is_active says, so
    # re-enabling it would report success and change nothing (#3120). The
    # update payload carries no expiry, so the only way back is a new token.
    if reenables and token.expires_at is not None and token.expires_at <= datetime.now(UTC):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "This API token has expired, so re-enabling it would not let it "
                "authenticate. Create a new token instead."
            ),
        )
    # A disabled owner's tokens are refused at auth (403) whatever is_active
    # says, so re-enabling would report success and change nothing (#3431).
    if reenables and token.user_id is not None:
        owner_active = (
            await db.execute(select(User.is_active).where(User.id == token.user_id))
        ).scalar_one_or_none()
        if owner_active is False:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "The owner account is disabled, so re-enabling this API token "
                    "would not let it authenticate. Re-enable the owner first, "
                    "then create a new token."
                ),
            )
    stepup_method: str | None = None
    if reenables or widens:
        stepup_method = await require_operator_stepup(
            db,
            current_user,
            password=body.stepup_password,
            totp_code=body.stepup_totp_code,
            action="update",
            resource_type="api_token",
            resource_id=str(token.id),
            resource_display=token.name,
        )
    for k, v in changes.items():
        setattr(token, k, v)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="update",
            resource_type="api_token",
            resource_id=str(token.id),
            resource_display=token.name,
            result="success",
            changed_fields=list(changes.keys()),
            new_value=({**changes, "stepup_method": stepup_method} if stepup_method else changes),
        )
    )
    await db.commit()
    await db.refresh(token)
    return await _with_owner(db, token)


# ── Rotation (#4738) ───────────────────────────────────────────────────────


class RotationPolicyWrite(BaseModel):
    # ``None`` turns scheduled rotation off (the default).
    rotation_days: int | None = Field(
        None, ge=secret_rotation.MIN_ROTATION_DAYS, le=secret_rotation.MAX_ROTATION_DAYS
    )
    overlap_days: int = Field(
        7, ge=secret_rotation.MIN_OVERLAP_DAYS, le=secret_rotation.MAX_OVERLAP_DAYS
    )


class RotateBody(BaseModel):
    overlap_days: int | None = Field(
        None, ge=secret_rotation.MIN_OVERLAP_DAYS, le=secret_rotation.MAX_OVERLAP_DAYS
    )
    stepup_password: str | None = None
    stepup_totp_code: str | None = None


class RevealBody(BaseModel):
    stepup_password: str | None = None
    stepup_totp_code: str | None = None


async def _require_own(token_id: uuid.UUID, db: DB, current_user: CurrentUser) -> APIToken:
    """The caller's OWN token, superadmin or not (#4738).

    Rotate-now and pickup hand back a working raw token. Tokens are only ever
    created for oneself, so letting a superadmin do this on someone else's
    token would mint a credential that acts as that user.
    """
    token = await db.get(APIToken, token_id)
    if token is None or token.user_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Token not found")
    return token


async def _created_response(db: DB, token: APIToken, raw: str) -> dict:
    row = await _with_owner(db, token)
    return {**row.model_dump(), "token": raw}


@router.put("/{token_id}/rotation-policy", response_model=ApiTokenResponse)
async def set_rotation_policy(
    token_id: uuid.UUID, body: RotationPolicyWrite, db: DB, current_user: CurrentUser
) -> ApiTokenResponse:
    """Turn scheduled rotation on / off for one token. Needs no step-up:
    rotating more often only shortens a credential's life."""
    token = await _require_owned(token_id, db, current_user)
    if token.successor_token_id is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This token has already been rotated; set the policy on its successor.",
        )
    old = {
        "rotation_days": token.rotation_days,
        "rotation_overlap_days": token.rotation_overlap_days,
    }
    token.rotation_days = body.rotation_days
    token.rotation_overlap_days = body.overlap_days
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="update",
            resource_type="api_token",
            resource_id=str(token.id),
            resource_display=token.name,
            result="success",
            changed_fields=["rotation_days", "rotation_overlap_days"],
            old_value=old,
            new_value={
                "rotation_days": body.rotation_days,
                "rotation_overlap_days": body.overlap_days,
            },
        )
    )
    await db.commit()
    await db.refresh(token)
    return await _with_owner(db, token)


@router.post("/{token_id}/rotate", response_model=ApiTokenCreateResponse, status_code=201)
@token_write("Mints a successor token and schedules the old one's retirement.")
async def rotate_token_now(
    token_id: uuid.UUID, body: RotateBody, db: DB, current_user: CurrentUser
) -> dict:
    """Issue a successor now. The successor's raw value is in the response,
    once. The old token keeps authenticating until the end of the overlap
    window (its ``expires_at`` moves to then), so a consumer can switch
    without an outage."""
    token = await _require_own(token_id, db, current_user)
    method = await require_operator_stepup(
        db,
        current_user,
        password=body.stepup_password,
        totp_code=body.stepup_totp_code,
        action="rotate",
        resource_type="api_token",
        resource_id=str(token.id),
        resource_display=token.name,
    )
    # Lock the row so two concurrent rotates cannot both issue a successor.
    locked = (
        await db.execute(
            select(APIToken)
            .where(APIToken.id == token.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    try:
        successor, raw = await secret_rotation.rotate_api_token(
            db, locked, overlap_days=body.overlap_days, escrow=False
        )
    except secret_rotation.RotationRefused as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    audit_value = secret_rotation.token_rotation_audit_value(locked, successor, trigger="manual")
    audit_value["stepup_method"] = method
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="rotate",
            resource_type="api_token",
            resource_id=str(locked.id),
            resource_display=locked.name,
            result="success",
            new_value=audit_value,
        )
    )
    await db.commit()
    await db.refresh(successor)
    return await _created_response(db, successor, raw)


@router.post("/{token_id}/successor/reveal", response_model=ApiTokenCreateResponse)
@token_write("Hands over a newly minted secret; API-token callers are refused (403).")
async def reveal_successor(
    request: Request, token_id: uuid.UUID, body: RevealBody, db: DB, current_user: CurrentUser
) -> dict:
    """Collect the successor a scheduled rotation issued — once. Needs the
    owner's step-up, so a stolen (old) token cannot mint its own replacement."""
    refuse_api_token_auth(request)
    token = await _require_own(token_id, db, current_user)
    method = await require_operator_stepup(
        db,
        current_user,
        password=body.stepup_password,
        totp_code=body.stepup_totp_code,
        action="reveal",
        resource_type="api_token",
        resource_id=str(token.id),
        resource_display=token.name,
    )
    locked = (
        await db.execute(
            select(APIToken)
            .where(APIToken.id == token.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    try:
        successor, raw = await secret_rotation.reveal_token_successor(db, locked)
    except secret_rotation.RotationRefused as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="reveal",
            resource_type="api_token",
            resource_id=str(locked.id),
            resource_display=locked.name,
            result="success",
            new_value={
                "successor_id": str(successor.id),
                "successor_prefix": successor.prefix,
                "stepup_method": method,
            },
        )
    )
    await db.commit()
    await db.refresh(successor)
    return await _created_response(db, successor, raw)


@router.delete("/{token_id}", status_code=204)
async def delete_token(
    token_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
) -> None:
    token = await _require_owned(token_id, db, current_user)
    name = token.name
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="delete",
            resource_type="api_token",
            resource_id=str(token.id),
            resource_display=name,
            result="success",
        )
    )
    await db.execute(delete(APIToken).where(APIToken.id == token_id))
    await db.commit()


async def _with_owner(db: DB, token: APIToken) -> ApiTokenResponse:
    """The single-token response with the owner fields the list fills, so a
    GET or PATCH does not read as "owner state unknown" (#3431)."""
    row = ApiTokenResponse.model_validate(token)
    if token.user_id is not None:
        owner = (
            await db.execute(select(User).where(User.id == token.user_id))
        ).scalar_one_or_none()
        if owner is not None:
            row.owner_username = owner.username
            row.owner_display_name = owner.display_name or None
            row.owner_is_active = owner.is_active
            row.owner_password_change_required = owner.password_change_required
    return apply_effective_status(row)


async def _require_owned(token_id: uuid.UUID, db: DB, current_user: CurrentUser) -> APIToken:
    token = await db.get(APIToken, token_id)
    if token is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Token not found")
    # Non-superadmins can only see their own tokens. Raising 404 here
    # rather than 403 so we don't leak "this token exists, just not
    # yours".
    if not is_effective_superadmin(current_user) and token.user_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Token not found")
    return token
