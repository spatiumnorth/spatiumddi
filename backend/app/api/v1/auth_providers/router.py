"""Admin CRUD for external authentication providers (LDAP / OIDC / SAML) and
their external-group → internal-group mappings.

All routes require superadmin. Secrets are stored Fernet-encrypted via
``app.core.crypto`` and are never returned to the client: the response body
exposes a boolean ``has_secrets`` instead. A PUT that omits the ``secrets``
field leaves the stored ciphertext untouched; passing an empty dict clears it.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import structlog
from fastapi import APIRouter, HTTPException, Request, Response, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import selectinload

from app.api.deps import DB, SuperAdmin
from app.api.stepup import require_operator_stepup, stepup_attempt
from app.api.v1.auth.router import _app_base_url
from app.core.auth.backup_list import split_backup_list
from app.core.auth.ldap import test_connection as ldap_test_connection
from app.core.auth.number_config import number_field_errors
from app.core.auth.oidc import invalidate_caches as oidc_invalidate_caches
from app.core.auth.oidc import probe_discovery as oidc_probe_discovery
from app.core.auth.radius import test_connection as radius_test_connection
from app.core.auth.saml import SAMLServiceError, check_saml_settings
from app.core.auth.saml import probe_metadata as saml_probe_metadata
from app.core.auth.tacacs import test_connection as tacacs_test_connection
from app.core.crypto import decrypt_dict, encrypt_dict
from app.core.permissions import refuse_and_audit
from app.core.session_rotation import revoke_live_sessions
from app.core.stored_secret_guard import require_secret_with_destination_change
from app.models.audit import AuditLog
from app.models.auth import APIToken, Group, User, UserSession
from app.models.auth_provider import (
    PASSWORD_PROVIDER_TYPES,
    PROVIDER_TYPES,
    AuthGroupMapping,
    AuthProvider,
)
from app.services.api_token_revocation import count_live_api_tokens, revoke_user_api_tokens
from app.services.provider_sign_in import (
    SIGN_IN_ORDER,
    changes_sign_in_order,
    sign_in_settings,
)
from app.services.superadmin_grant import (
    SuperadminModel,
    leaves_no_active_superadmin,
    load_model,
    lock_superadmin_changes,
    password_sign_in_reaches_superadmin,
    provider_reaches_superadmin,
)

logger = structlog.get_logger(__name__)
router = APIRouter()


# ── Schemas ────────────────────────────────────────────────────────────────────


class ProviderCreate(BaseModel):
    model_config = {"extra": "ignore"}

    name: str
    type: str
    is_enabled: bool = False
    priority: int = 100
    config: dict[str, Any] = Field(default_factory=dict)
    secrets: dict[str, Any] | None = None
    auto_create_users: bool = True
    auto_update_users: bool = True
    # The caller's step-up, needed only for an enabled password-type provider
    # while the directory reaches superadmin.
    stepup_password: str | None = None
    stepup_totp_code: str | None = None

    @field_validator("type")
    @classmethod
    def _type(cls, v: str) -> str:
        if v not in PROVIDER_TYPES:
            raise ValueError(f"type must be one of {PROVIDER_TYPES}")
        return v


class ProviderUpdate(BaseModel):
    model_config = {"extra": "ignore"}

    name: str | None = None
    is_enabled: bool | None = None
    priority: int | None = None
    config: dict[str, Any] | None = None
    # None → leave secrets untouched. {} → clear. Non-empty dict → replace.
    secrets: dict[str, Any] | None = None
    auto_create_users: bool | None = None
    auto_update_users: bool | None = None
    # The caller's step-up, needed only when the edit changes who signs in
    # through a provider that reaches superadmin (``_changes_who_signs_in``),
    # or who is handed a password at sign-in (``_changes_who_gets_passwords``).
    stepup_password: str | None = None
    stepup_totp_code: str | None = None
    # Save anyway a connection or secret change that, if wrong, would leave no
    # superadmin able to sign in (#7375).
    acknowledge_sign_in_risk: bool = False


class ProviderResponse(BaseModel):
    id: uuid.UUID
    name: str
    type: str
    is_enabled: bool
    priority: int
    config: dict[str, Any]
    has_secrets: bool
    auto_create_users: bool
    auto_update_users: bool
    mapping_count: int
    # Live API tokens held by the accounts linked to this provider; filled on
    # the list only, for the delete confirmation (#5809).
    api_token_count: int | None = None
    created_at: datetime
    modified_at: datetime


class MappingCreate(BaseModel):
    model_config = {"extra": "ignore"}

    external_group: str
    internal_group_id: uuid.UUID
    priority: int = 100
    # #1476 — needed only when the internal group grants superadmin.
    stepup_password: str | None = None
    stepup_totp_code: str | None = None


class MappingUpdate(BaseModel):
    model_config = {"extra": "ignore"}

    external_group: str | None = None
    internal_group_id: uuid.UUID | None = None
    priority: int | None = None
    stepup_password: str | None = None
    stepup_totp_code: str | None = None
    # Save anyway a new external group name that, if wrong, would leave no
    # superadmin able to sign in (#7375).
    acknowledge_sign_in_risk: bool = False


class MappingResponse(BaseModel):
    id: uuid.UUID
    provider_id: uuid.UUID
    external_group: str
    internal_group_id: uuid.UUID
    internal_group_name: str
    priority: int
    created_at: datetime
    modified_at: datetime


# ── Helpers ────────────────────────────────────────────────────────────────────


def _to_response(p: AuthProvider, mapping_count: int) -> ProviderResponse:
    return ProviderResponse(
        id=p.id,
        name=p.name,
        type=p.type,
        is_enabled=p.is_enabled,
        priority=p.priority,
        config=p.config or {},
        has_secrets=p.secrets_encrypted is not None,
        auto_create_users=p.auto_create_users,
        auto_update_users=p.auto_update_users,
        mapping_count=mapping_count,
        created_at=p.created_at,
        modified_at=p.modified_at,
    )


async def _mapping_count(db: DB, provider_id: uuid.UUID) -> int:
    res = await db.execute(
        select(func.count())
        .select_from(AuthGroupMapping)
        .where(AuthGroupMapping.provider_id == provider_id)
    )
    return int(res.scalar_one())


def _mapping_to_response(m: AuthGroupMapping, group_name: str) -> MappingResponse:
    return MappingResponse(
        id=m.id,
        provider_id=m.provider_id,
        external_group=m.external_group,
        internal_group_id=m.internal_group_id,
        internal_group_name=group_name,
        priority=m.priority,
        created_at=m.created_at,
        modified_at=m.modified_at,
    )


def _check_saml(
    config: dict[str, Any],
    secrets: dict[str, Any] | None,
    *,
    old_config: dict[str, Any] | None = None,
    old_secrets_encrypted: bytes | None = None,
) -> None:
    try:
        check_saml_settings(
            config,
            secrets,
            old_config=old_config,
            old_secrets_encrypted=old_secrets_encrypted,
        )
    except SAMLServiceError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


async def _get_provider_or_404(db: DB, provider_id: uuid.UUID) -> AuthProvider:
    p = await db.get(AuthProvider, provider_id)
    if p is None:
        raise HTTPException(status_code=404, detail="Auth provider not found")
    return p


def _refuse_bad_numbers(provider_type: str, config: dict[str, Any]) -> None:
    """422 naming each number setting that sign-in could not use (#6302)."""
    errors = number_field_errors(provider_type, config)
    if errors:
        raise HTTPException(status_code=422, detail="; ".join(errors))


# ── Provider endpoints ────────────────────────────────────────────────────────


@router.get("", response_model=list[ProviderResponse])
async def list_providers(db: DB, _: SuperAdmin) -> list[ProviderResponse]:
    res = await db.execute(
        select(AuthProvider).options(selectinload(AuthProvider.mappings)).order_by(*SIGN_IN_ORDER)
    )
    providers = res.unique().scalars().all()
    now = datetime.now(UTC)
    token_rows = await db.execute(
        select(User.auth_provider_id, func.count())
        .select_from(APIToken)
        .join(User, User.id == APIToken.user_id)
        .where(
            User.auth_provider_id.is_not(None),
            APIToken.is_active.is_(True),
            or_(APIToken.expires_at.is_(None), APIToken.expires_at > now),
        )
        .group_by(User.auth_provider_id)
    )
    tokens = {pid: n for pid, n in token_rows.all()}
    out = []
    for p in providers:
        r = _to_response(p, len(p.mappings))
        r.api_token_count = tokens.get(p.id, 0)
        out.append(r)
    return out


@router.post("", response_model=ProviderResponse, status_code=status.HTTP_201_CREATED)
async def create_provider(body: ProviderCreate, db: DB, user: SuperAdmin) -> ProviderResponse:
    existing = await db.execute(select(AuthProvider).where(AuthProvider.name == body.name))
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(status_code=409, detail="A provider with that name already exists")
    if body.type == "saml":
        _check_saml(body.config, body.secrets or {})
    _refuse_bad_numbers(body.type, body.config)

    # An enabled password-type provider is handed what people type at sign-in,
    # wherever it sits in the order. Before anything is written, as on update.
    method: str | None = None
    if body.is_enabled and body.type in PASSWORD_PROVIDER_TYPES:
        await lock_superadmin_changes(db)
        if await password_sign_in_reaches_superadmin(db):
            method = await require_operator_stepup(
                db,
                user,
                password=body.stepup_password,
                totp_code=body.stepup_totp_code,
                action="create",
                resource_type="auth_provider",
                resource_id=body.name.strip(),
                resource_display=f"add sign-in provider {body.name.strip()}",
            )

    provider = AuthProvider(
        name=body.name.strip(),
        type=body.type,
        is_enabled=body.is_enabled,
        priority=body.priority,
        config=body.config or {},
        secrets_encrypted=encrypt_dict(body.secrets) if body.secrets else None,
        auto_create_users=body.auto_create_users,
        auto_update_users=body.auto_update_users,
    )
    db.add(provider)
    await db.flush()

    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="create",
            resource_type="auth_provider",
            resource_id=str(provider.id),
            resource_display=provider.name,
            new_value={
                "type": provider.type,
                "is_enabled": provider.is_enabled,
                "priority": provider.priority,
                **({"stepup_method": method} if method else {}),
            },
            result="success",
        )
    )
    await db.commit()
    await db.refresh(provider)
    logger.info(
        "auth_provider_created", id=str(provider.id), name=provider.name, type=provider.type
    )
    return _to_response(provider, 0)


@router.get("/{provider_id}", response_model=ProviderResponse)
async def get_provider(provider_id: uuid.UUID, db: DB, _: SuperAdmin) -> ProviderResponse:
    p = await _get_provider_or_404(db, provider_id)
    return _to_response(p, await _mapping_count(db, provider_id))


_BACKUP_LIST_KEYS = ("backup_hosts", "backup_servers")


def _destination_value(key: str, value: Any) -> Any:
    """A destination setting as sign-in reads it, for comparing old with new.

    Absent, ``""`` and ``[]`` are one value, and a backup list written as text
    is its entries (#6136). Entry order, letter case, duplicates and a port in
    an entry still count. A value of any other shape is left as it is, so it
    only matches itself and the secret is asked for.
    """
    if key in _BACKUP_LIST_KEYS:
        if value is None:
            return []
        if isinstance(value, str) or (
            isinstance(value, list) and all(isinstance(h, str) for h in value)
        ):
            return split_backup_list(value)
        return value
    if value is None:
        return ""
    return value.strip() if isinstance(value, str) else value


# Config keys that decide where a provider's stored secret is sent.
_SECRET_DESTINATION_KEYS = (
    "host",
    "backup_hosts",
    "server",
    "backup_servers",
    "discovery_url",
)


def _secret_port(provider_type: str, config: dict[str, Any]) -> Any:
    """The port sign-in sends the stored secret to: the configured one, else
    the type's default (as ``core/auth`` reads it). ``None`` for a type whose
    config has no port of its own."""
    defaults = {
        "ldap": 636 if config.get("use_ssl", True) else 389,
        "radius": 1812,
        "tacacs": 49,
    }
    if provider_type not in defaults:
        return None
    raw = config.get("port")
    if raw is None:
        return defaults[provider_type]
    try:
        return int(raw)
    except (TypeError, ValueError):
        return raw


#: The LDAP config keys behind each TLS setting, for the refusal text.
_LDAP_TLS_KEYS = {
    "use_tls": "use_ssl / start_tls",
    "verify_tls": "tls_insecure",
    "ca_bundle_pem": "tls_ca_cert_file",
}


def _ldap_tls(config: dict[str, Any]) -> dict[str, Any]:
    """An LDAP config's TLS settings under the names the guard reads."""
    return {
        "use_tls": bool(config.get("use_ssl", True) or config.get("start_tls", False)),
        "verify_tls": not config.get("tls_insecure", False),
        "ca_bundle_pem": str(config.get("tls_ca_cert_file") or ""),
    }


def _require_secret_for_new_address(
    provider: AuthProvider, config: dict[str, Any], secrets: dict[str, Any] | None
) -> None:
    """422 when ``config`` sends the provider's stored secret somewhere else,
    or over a weaker connection, and ``secrets`` does not give it again.

    For an edit and for a test of unsaved settings alike. The config is taken
    whole: the stored bind password / client secret / shared secret goes with
    the server it was entered for.
    """
    old_cfg = provider.config or {}
    require_secret_with_destination_change(
        SimpleNamespace(
            **{k: _destination_value(k, old_cfg.get(k)) for k in _SECRET_DESTINATION_KEYS}
        ),
        {
            **{k: _destination_value(k, config.get(k)) for k in _SECRET_DESTINATION_KEYS},
            "secrets": secrets,
        },
        destination=_SECRET_DESTINATION_KEYS,
        secrets={"secrets": provider.secrets_encrypted},
    )
    if provider.type == "ldap":
        require_secret_with_destination_change(
            SimpleNamespace(**_ldap_tls(old_cfg)),
            {**_ldap_tls(config), "secrets": secrets},
            destination=(),
            secrets={"secrets": provider.secrets_encrypted},
            labels=_LDAP_TLS_KEYS,
        )
    # After the TLS rule, so turning TLS off is named as that even where it
    # also moves the default port.
    require_secret_with_destination_change(
        SimpleNamespace(port=_secret_port(provider.type, old_cfg)),
        {"port": _secret_port(provider.type, config), "secrets": secrets},
        destination=("port",),
        secrets={"secrets": provider.secrets_encrypted},
    )


def _changes_who_signs_in(provider: AuthProvider, body: ProviderUpdate) -> bool:
    """Whether the edit changes who can sign in through the provider, or what
    groups they get: where and how it authenticates, its secrets, turning it
    on, or letting it create accounts."""
    if body.is_enabled and not provider.is_enabled:
        return True
    if body.auto_create_users and not provider.auto_create_users:
        return True
    return _connects_elsewhere(provider, body)


def _connects_elsewhere(provider: AuthProvider, body: ProviderUpdate) -> bool:
    """Whether the edit changes where or how the provider is asked."""
    if body.config is not None and sign_in_settings(provider.type, body.config) != (
        sign_in_settings(provider.type, provider.config or {})
    ):
        return True
    if body.secrets is None:
        return False
    try:
        stored = decrypt_dict(provider.secrets_encrypted) if provider.secrets_encrypted else {}
    except ValueError:
        return True
    return body.secrets != stored


async def _changes_who_gets_passwords(db: DB, provider: AuthProvider, body: ProviderUpdate) -> bool:
    """Whether the edit changes which providers are handed a password typed at
    sign-in, or in what order: a password-type provider that is on afterwards
    is being turned on, connects somewhere else, or changes places with another
    one that is on. Moving it behind counts, since that moves the other ahead.

    Turning one off (and deleting one) does not: what is left was already
    tried, and a broken directory has to be easy to take out."""
    if provider.type not in PASSWORD_PROVIDER_TYPES:
        return False
    if not (provider.is_enabled if body.is_enabled is None else body.is_enabled):
        return False
    if not provider.is_enabled or _connects_elsewhere(provider, body):
        return True
    renamed = body.name is not None and body.name != provider.name
    return await changes_sign_in_order(
        db,
        provider.id,
        priority=provider.priority if body.priority is None else body.priority,
        name=body.name.strip() if body.name is not None and renamed else provider.name,
    )


async def _refuse_sign_in_loss(
    db: DB,
    user: User,
    request: Request,
    change: Callable[[SuperadminModel], None],
    *,
    action: str,
    resource_type: str,
    resource_id: str,
    resource_display: str,
) -> None:
    """Refuse (409) a change that would leave no superadmin who can sign in
    (#7375). Call it before anything is written."""
    refusal = await leaves_no_active_superadmin(db, change)
    if refusal is None:
        return
    await refuse_and_audit(
        db,
        user,
        request,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        resource_display=resource_display,
        reason="would leave no superadmin who can sign in",
        status_code=status.HTTP_409_CONFLICT,
        detail=refusal,
    )


async def _require_risk_acknowledged(
    db: DB,
    change: Callable[[SuperadminModel], None],
    *,
    acknowledged: bool,
    what: str,
) -> bool:
    """For an edit that may or may not work: when every superadmin who can sign
    in depends on it, ask the caller to say so first (#7375). ``change`` models
    the edit having broken what it touches. Returns True when the caller
    acknowledged a risk that applies.

    Asked before any step-up, so the repeated request can still use the same
    authenticator code."""
    if await leaves_no_active_superadmin(db, change) is None:
        return False
    if acknowledged:
        return True
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail={
            "code": "sign_in_risk",
            "message": (
                f"Every superadmin who can sign in depends on {what}. It cannot be checked "
                "from here: if it is wrong, nobody can sign in as superadmin once the current "
                "sessions end. Make a local account a superadmin first, or repeat the request "
                "with acknowledge_sign_in_risk set to save it anyway."
            ),
        },
    )


@router.put("/{provider_id}", response_model=ProviderResponse)
async def update_provider(
    provider_id: uuid.UUID, body: ProviderUpdate, request: Request, db: DB, user: SuperAdmin
) -> ProviderResponse:
    """Update a provider. ``config`` is replaced whole.

    SAML: changing ``config.nameid_format`` on a provider that has signed
    users in changes the identifier the IdP sends for them. Their accounts no
    longer match and their next sign-in is refused (``username_collision``)
    until an administrator links each account to the provider again (where the
    username is the NameID itself, a second account is created instead). The
    IdP also needs the new SP metadata.
    """
    # Before the row is read: two edits that each leave the order alone can
    # change it together, so each has to see what the other wrote.
    await lock_superadmin_changes(db)
    provider = await _get_provider_or_404(db, provider_id)
    if provider.type == "saml" and (body.config is not None or body.secrets is not None):
        old_config = provider.config or {}
        _check_saml(
            old_config if body.config is None else body.config,
            body.secrets,
            old_config=old_config,
            old_secrets_encrypted=provider.secrets_encrypted,
        )

    if body.config is not None:
        _refuse_bad_numbers(provider.type, body.config)
        _require_secret_for_new_address(provider, body.config, body.secrets)

    def _off(model: SuperadminModel) -> None:
        model.enabled_providers.discard(provider_id)

    if body.is_enabled is False:
        await _refuse_sign_in_loss(
            db,
            user,
            request,
            _off,
            action="update",
            resource_type="auth_provider",
            resource_id=str(provider.id),
            resource_display=f"turn off {provider.name}",
        )
    acknowledged = _connects_elsewhere(provider, body) and await _require_risk_acknowledged(
        db,
        _off,
        acknowledged=body.acknowledge_sign_in_risk,
        what=f"the connection settings of {provider.name}",
    )

    # A session alone must not point a provider that reaches superadmin at a
    # directory of its own, or put another one where a superadmin's password
    # reaches it. Before anything is written: a refused step-up commits its
    # audit row.
    method: str | None = None
    needs_stepup = _changes_who_signs_in(provider, body) and await provider_reaches_superadmin(
        db, provider.id
    )
    if not needs_stepup and await _changes_who_gets_passwords(db, provider, body):
        needs_stepup = await password_sign_in_reaches_superadmin(db)
    if needs_stepup:
        method = await require_operator_stepup(
            db,
            user,
            password=body.stepup_password,
            totp_code=body.stepup_totp_code,
            action="update",
            resource_type="auth_provider",
            resource_id=str(provider.id),
            resource_display=f"change who signs in through {provider.name}",
        )

    changes: dict[str, Any] = {}
    if body.name is not None and body.name != provider.name:
        conflict = await db.execute(
            select(AuthProvider).where(
                AuthProvider.name == body.name, AuthProvider.id != provider_id
            )
        )
        if conflict.scalar_one_or_none() is not None:
            raise HTTPException(status_code=409, detail="A provider with that name already exists")
        provider.name = body.name.strip()
        changes["name"] = provider.name
    if body.is_enabled is not None:
        provider.is_enabled = body.is_enabled
        changes["is_enabled"] = body.is_enabled
    if body.priority is not None:
        provider.priority = body.priority
        changes["priority"] = body.priority
    if body.config is not None:
        provider.config = body.config
        changes["config"] = True  # content is potentially sensitive, audit only the fact it changed
    if body.secrets is not None:
        provider.secrets_encrypted = encrypt_dict(body.secrets) if body.secrets else None
        changes["secrets"] = True
    if body.auto_create_users is not None:
        provider.auto_create_users = body.auto_create_users
        changes["auto_create_users"] = body.auto_create_users
    if body.auto_update_users is not None:
        provider.auto_update_users = body.auto_update_users
        changes["auto_update_users"] = body.auto_update_users

    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="update",
            resource_type="auth_provider",
            resource_id=str(provider.id),
            resource_display=provider.name,
            changed_fields=list(changes.keys()),
            new_value={
                **{k: v for k, v in changes.items() if k not in {"config", "secrets"}},
                **({"stepup_method": method} if method else {}),
                **({"acknowledged_sign_in_risk": True} if acknowledged else {}),
            },
            result="success",
        )
    )
    await db.commit()
    await db.refresh(provider)
    if provider.type == "oidc":
        oidc_invalidate_caches(str(provider.id))
    logger.info("auth_provider_updated", id=str(provider.id), fields=list(changes.keys()))
    return _to_response(provider, await _mapping_count(db, provider.id))


@router.delete("/{provider_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_provider(
    provider_id: uuid.UUID,
    request: Request,
    db: DB,
    user: SuperAdmin,
    response: Response,
    revoke_api_tokens: bool = False,
) -> None:
    """Delete a provider; its accounts are unlinked and their sessions revoked.

    API tokens are not sessions and survive unless ``revoke_api_tokens`` is
    set (#5809, as for #1359's paths); the audit row counts them either way, and
    the 204's ``X-API-Tokens-Revoked`` / ``X-API-Tokens-Live`` headers report them.
    """
    provider = await _get_provider_or_404(db, provider_id)
    if user.auth_provider_id == provider.id:
        # The caller's own account would be unlinked, and refused at its next
        # sign-in until another administrator links it.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Your own account signs in through this provider. Deleting it "
                "would lock you out; have another administrator delete it."
            ),
        )

    def _gone(model: SuperadminModel) -> None:
        model.enabled_providers.discard(provider_id)

    await _refuse_sign_in_loss(
        db,
        user,
        request,
        _gone,
        action="delete",
        resource_type="auth_provider",
        resource_id=str(provider.id),
        resource_display=f"delete {provider.name}",
    )
    # Its accounts lose their provider (the FK is SET NULL) and, with it,
    # their identifier (#1235). An external id means something only at the
    # provider that issued it, and a stale one would make the next provider
    # of this type issuing the same ``sub`` / DN / NameID look like the
    # account's owner to anything matching on ``(auth_source, external_id)``.
    # The accounts are refused at sign-in until an administrator links them
    # to a provider.
    orphaned = (
        await db.execute(
            update(User)
            .where(User.auth_provider_id == provider.id)
            .values(external_id=None)
            .execution_options(synchronize_session=False)
        )
    ).rowcount
    # And their sessions, as a link does: deleting the provider withdraws the
    # authority those sessions were issued on, so none outlives it until its
    # refresh token happens to expire.
    sessions_revoked = await revoke_live_sessions(
        db,
        UserSession.user_id.in_(select(User.id).where(User.auth_provider_id == provider.id)),
    )
    account_ids = (
        (await db.execute(select(User.id).where(User.auth_provider_id == provider.id)))
        .scalars()
        .all()
    )
    tokens_revoked = 0
    tokens_live = 0
    for uid in account_ids:
        if revoke_api_tokens:
            tokens_revoked += await revoke_user_api_tokens(db, user, uid, "provider_deleted")
        else:
            tokens_live += await count_live_api_tokens(db, uid)
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="delete",
            resource_type="auth_provider",
            resource_id=str(provider.id),
            resource_display=provider.name,
            result="success",
            new_value={
                "accounts_unlinked": orphaned,
                "sessions_revoked": sessions_revoked,
                "api_tokens_revoked": tokens_revoked,
                "api_tokens_left_live": tokens_live,
            },
        )
    )
    await db.delete(provider)
    await db.commit()
    response.headers["X-API-Tokens-Revoked"] = str(tokens_revoked)
    response.headers["X-API-Tokens-Live"] = str(tokens_live)
    if provider.type == "oidc":
        oidc_invalidate_caches(str(provider_id))
    logger.info("auth_provider_deleted", id=str(provider_id))


class TestConnectionRequest(BaseModel):
    model_config = {"extra": "ignore"}

    username: str | None = None
    password: str | None = None


class TestUnsavedRequest(BaseModel):
    """Dry-run form for the "Test connection" button BEFORE saving the
    provider, so admins can iterate on config + secrets without creating
    a broken row. Body mirrors ``ProviderCreate`` plus optional probe
    credentials for the LDAP "Test as user" path.

    ``provider_id`` says these are unsaved settings of that saved provider:
    ``secrets`` left empty then means its stored ones, as on save, and
    ``clear_secrets`` none at all ("Clear stored secret" in the dialog)."""

    model_config = {"extra": "ignore"}

    type: str
    config: dict[str, Any] = Field(default_factory=dict)
    secrets: dict[str, Any] = Field(default_factory=dict)
    provider_id: uuid.UUID | None = None
    clear_secrets: bool = False
    username: str | None = None
    password: str | None = None

    @field_validator("type")
    @classmethod
    def _check_type(cls, v: str) -> str:
        if v not in PROVIDER_TYPES:
            raise ValueError(f"invalid provider type: {v!r}")
        return v


class TestConnectionResponse(BaseModel):
    ok: bool
    message: str
    details: dict[str, Any] = Field(default_factory=dict)


async def _run_probe(
    provider: AuthProvider,
    body_username: str | None,
    body_password: str | None,
    db: DB,
    request: Request,
) -> dict[str, Any]:
    """Dispatch a test probe for an in-memory or persisted provider. Returns
    the raw ``{ok, message, details}`` dict from the per-type probe."""
    if provider.type == "ldap":
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(ldap_test_connection, provider, body_username, body_password),
                timeout=20,
            )
        except TimeoutError:
            return {"ok": False, "message": "LDAP probe timed out", "details": {}}
    if provider.type == "oidc":
        try:
            return await asyncio.wait_for(oidc_probe_discovery(provider), timeout=15)
        except TimeoutError:
            return {"ok": False, "message": "OIDC discovery probe timed out", "details": {}}
    if provider.type == "saml":
        # The address sign-in and /metadata use (#6772).
        base_url = await _app_base_url(db, request)
        try:
            return await asyncio.wait_for(
                saml_probe_metadata(provider, base_url),
                timeout=15,
            )
        except TimeoutError:
            return {"ok": False, "message": "SAML metadata probe timed out", "details": {}}
    if provider.type == "radius":
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(radius_test_connection, provider),
                timeout=20,
            )
        except TimeoutError:
            return {"ok": False, "message": "RADIUS probe timed out", "details": {}}
    if provider.type == "tacacs":
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(tacacs_test_connection, provider),
                timeout=20,
            )
        except TimeoutError:
            return {"ok": False, "message": "TACACS+ probe timed out", "details": {}}
    raise HTTPException(
        status_code=400,
        detail=(f"Testing is not yet implemented for provider type {provider.type!r}"),
    )


#: The config keys that say which server a test went to. Nothing else of the
#: form is recorded: an unsaved one may hold anything.
_TESTED_ADDRESS_KEYS = (
    "host",
    "port",
    "backup_hosts",
    "server",
    "backup_servers",
    "discovery_url",
    "idp_metadata_url",
    "idp_sso_url",
    "bind_dn",
)


def _audit_text(value: Any) -> str:
    """``value`` as text the audit row can always store (no NUL, no lone
    surrogate), cut to a sane length."""
    text = str(value).replace("\x00", "\\0")
    return text.encode("utf-8", "backslashreplace").decode("utf-8")[:500]


_HOST_PORT = re.compile(
    r"(?:\[[0-9A-Fa-f:.%\w]+\]|[\w.-]+)(?::\d{1,5})?|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*"
)
_BIND_NAME = re.compile(
    r"(?:cn|uid|ou|dc|o|c|l|st|sn|mail|samaccountname|userprincipalname)\s*=.+"  # a DN
    r"|[\w.+-]+@[\w-]+(?:\.[\w-]+)+"  # user@domain.tld
    r"|[\w.-]+\\[\w.$ -]+",  # DOMAIN\user
    re.IGNORECASE | re.DOTALL,
)
_URL_IN_TEXT = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s'\"<>]+")
_USER_INFO_IN_TEXT = re.compile(r"[^\s'\"<>]+:[^\s'\"<>]*@(?=[\w.\[-])")


def _without_user_info(value: str) -> str:
    """An address as the audit row keeps it: scheme, host, port and path. What
    stands before an ``@``, a query and a fragment go, and so does a value that
    is no address: a form field may hold anything, and the row is permanent."""
    scheme, sep, rest = value.strip().rpartition("://")
    try:
        parts = urlsplit(f"//{rest}")
    except ValueError:
        return "(not an address)"
    host = parts.netloc.rsplit("@", 1)[-1]
    # An "@" further on can be that of a name and password with a "/" in it.
    elsewhere = f"{parts.path}{parts.query}{parts.fragment}"
    if "@" in elsewhere or not _HOST_PORT.fullmatch(host):
        return "(not an address)"
    return f"{scheme}{sep}{host}{parts.path}" if sep else host


def _tested_address(config: dict[str, Any]) -> dict[str, str]:
    address: dict[str, str] = {}
    for key in _TESTED_ADDRESS_KEYS:
        value = config.get(key)
        if value in (None, "", []):
            continue
        if key in ("backup_hosts", "backup_servers"):
            text = ", ".join(_without_user_info(v) for v in split_backup_list(value))
        elif key == "port":
            text = str(value) if str(value).strip().isdecimal() else "(not a port)"
        elif key == "bind_dn":
            text = str(value) if _BIND_NAME.fullmatch(str(value).strip()) else "(not a name)"
        else:
            text = _without_user_info(str(value))
        address[key] = _audit_text(text)
    return address


def _audit_message(message: str) -> str:
    """A probe's sentence without what the addresses it quotes carry."""

    def cleaned(found: re.Match[str]) -> str:
        url = found[0].rstrip(".,:;)")
        return _without_user_info(url) + found[0][len(url) :]

    text = _URL_IN_TEXT.sub(cleaned, message[:2000])
    return _audit_text(_USER_INFO_IN_TEXT.sub("", text))


async def _test_provider(
    db: DB,
    user: User,
    provider: AuthProvider,
    username: str | None,
    password: str | None,
    request: Request,
    *,
    saved: AuthProvider | None,
    form: bool,
) -> TestConnectionResponse:
    """Run one test, under the attempt limit and with its audit row.

    ``saved`` is the stored provider the test is about, if any, and ``form``
    says the settings probed came from the request rather than from it.

    Testing a user name with a password says whether that password is right, so
    at most five wrong ones per 15 minutes are tried. The count is the calling
    administrator's own, shared with every other password check inside their
    session (#6465): a count on the tested name or on the provider would let one
    administrator block another. What several accounts try is in the audit log,
    which names each caller and each tested name, refused attempts included.
    A test that sends no user password is not limited.
    """
    display = saved.name if saved else f"unsaved {provider.type} provider"
    address = _tested_address(provider.config or {})
    # The entry the search matched. The filter comes from the settings tested,
    # so the typed name alone need not say whose password was checked.
    tested_dn: str | None = None

    def audit(result: str, *, message: str | None = None, error: str | None = None) -> None:
        detail: dict[str, Any] = {
            "tested_user": bool(username),
            "tested_username": _audit_text(username) if username else None,
            "tested_dn": tested_dn,
            "provider_type": provider.type,
            "address": address,
            "unsaved_settings": form,
        }
        # A probe's message can quote what an unsaved form held.
        if not form and message is not None:
            detail["message"] = _audit_message(message)
        db.add(
            AuditLog(
                user_id=user.id,
                user_display_name=user.display_name,
                auth_source=user.auth_source,
                action="test",
                resource_type="auth_provider",
                resource_id=str(saved.id) if saved else "unsaved",
                resource_display=display,
                result=result,
                error_detail=error,
                new_value=detail,
            )
        )

    if provider.type == "ldap" and username is not None and password:

        async def refused() -> None:
            audit("denied", error="stepup_blocked")
            await db.commit()

        async with stepup_attempt(user, on_blocked=refused) as attempt:
            report = await _run_probe(provider, username, password, db, request)
            rejected = (report.get("details") or {}).get("user_bind") == "rejected"
            if not rejected:
                attempt.passed()
    else:
        report = await _run_probe(provider, username, password, db, request)
        rejected = False

    dn = (report.get("details") or {}).get("dn")
    tested_dn = _audit_text(dn) if dn else None
    audit(
        "success" if report.get("ok") else "failure",
        message=str(report.get("message", "")),
        error="bad_credential" if rejected else None,
    )
    await db.commit()

    return TestConnectionResponse(
        ok=bool(report.get("ok", False)),
        message=str(report.get("message", "")),
        details=dict(report.get("details") or {}),
    )


@router.post("/test", response_model=TestConnectionResponse)
async def test_unsaved_provider(
    body: TestUnsavedRequest,
    request: Request,
    db: DB,
    user: SuperAdmin,
) -> TestConnectionResponse:
    """Dry-run "Test connection" against settings that are not saved. Builds
    an in-memory ``AuthProvider`` from the request body — **no provider is
    written** and the encrypted-secrets blob is discarded after the probe
    runs. The test itself is audited, without the form's secrets.

    With ``provider_id`` and no ``secrets``, the stored secret is used, but
    only where an edit could keep it: 422 if the address moved or the
    connection is checked less strictly. ``clear_secrets`` tests without one.
    """
    saved = None
    secrets_encrypted = encrypt_dict(body.secrets) if body.secrets else None
    if body.provider_id is not None:
        saved = await _get_provider_or_404(db, body.provider_id)
        if saved.type != body.type:
            raise HTTPException(
                status_code=422,
                detail=f"Provider {saved.name!r} is of type {saved.type!r}, not {body.type!r}",
            )
        if not body.secrets and not body.clear_secrets:
            _require_secret_for_new_address(saved, body.config, None)
            secrets_encrypted = saved.secrets_encrypted
    transient = AuthProvider(
        id=saved.id if saved else None,
        name=saved.name if saved else "__dry_run__",
        type=body.type,
        is_enabled=True,
        priority=0,
        config=body.config,
        secrets_encrypted=secrets_encrypted,
        auto_create_users=False,
        auto_update_users=False,
    )
    return await _test_provider(
        db, user, transient, body.username, body.password, request, saved=saved, form=True
    )


@router.post("/{provider_id}/test", response_model=TestConnectionResponse)
async def test_provider(
    provider_id: uuid.UUID,
    body: TestConnectionRequest,
    request: Request,
    db: DB,
    user: SuperAdmin,
) -> TestConnectionResponse:
    provider = await _get_provider_or_404(db, provider_id)
    return await _test_provider(
        db, user, provider, body.username, body.password, request, saved=provider, form=False
    )


class RevealSecretsRequest(BaseModel):
    """The operator step-up (#408): a local user's password, or an external
    user's authenticator code."""

    password: str | None = None
    totp_code: str | None = None


# Decrypt + return a provider's secrets (the LDAP bind password, the OIDC /
# SAML / RADIUS / TACACS+ secrets). A POST carrying the operator step-up,
# like every other secret reveal (#1355): it was a GET with none, the one
# reveal a stolen session could read outright.
@router.post("/{provider_id}/secrets", response_model=dict[str, Any])
async def reveal_secrets(
    provider_id: uuid.UUID, body: RevealSecretsRequest, db: DB, user: SuperAdmin
) -> dict[str, Any]:
    provider = await _get_provider_or_404(db, provider_id)
    method = await require_operator_stepup(
        db,
        user,
        password=body.password,
        totp_code=body.totp_code,
        action="read",
        resource_type="auth_provider_secret",
        resource_id=str(provider.id),
        resource_display=provider.name,
    )
    if provider.secrets_encrypted is None:
        return {}
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="read",
            resource_type="auth_provider_secret",
            resource_id=str(provider.id),
            resource_display=provider.name,
            result="success",
            new_value={"stepup_method": method},
        )
    )
    await db.commit()
    try:
        return decrypt_dict(provider.secrets_encrypted)
    except ValueError:
        raise HTTPException(
            status_code=500,
            detail=(
                "Stored secret could not be decrypted — credential_encryption_key or "
                "secret_key may have changed since the secret was saved."
            ),
        )


# ── Mapping endpoints ─────────────────────────────────────────────────────────


async def _stepup_if_group_grants_superadmin(
    db: DB,
    user: User,
    group: Group,
    *,
    password: str | None,
    totp_code: str | None,
    action: str,
    resource_id: str,
    resource_display: str,
) -> str | None:
    """Step up when a mapping would route IdP accounts into a group that
    makes its members superadmins (#1476, the path #1412 left open).

    The mapping grants nothing at once: the next sign-in from any account in
    the external group becomes a superadmin. So a stolen session that also
    controls an IdP account would have a step-up-free way in. Who signs in
    is unknown here, so the check is on the target group, not on users.
    The other order, giving ``*`` / ``*`` to a group that already has a
    mapping, is ``superadmin_grant.newly_superadmin``'s; the lock keeps the
    two from passing each other.
    Returns the step-up method, or None when the group grants no superadmin.
    """
    await lock_superadmin_changes(db)
    if not (await load_model(db)).group_grants_superadmin(group.id):
        return None
    return await require_operator_stepup(
        db,
        user,
        password=password,
        totp_code=totp_code,
        action=action,
        resource_type="auth_group_mapping",
        resource_id=resource_id,
        resource_display=f"{resource_display} (into superadmin group {group.name})",
    )


async def _mapping_with_group_name(db: DB, mapping: AuthGroupMapping) -> MappingResponse:
    group = await db.get(Group, mapping.internal_group_id)
    return _mapping_to_response(mapping, group.name if group else "")


@router.get("/{provider_id}/mappings", response_model=list[MappingResponse])
async def list_mappings(provider_id: uuid.UUID, db: DB, _: SuperAdmin) -> list[MappingResponse]:
    await _get_provider_or_404(db, provider_id)
    res = await db.execute(
        select(AuthGroupMapping)
        .where(AuthGroupMapping.provider_id == provider_id)
        .order_by(AuthGroupMapping.priority, AuthGroupMapping.external_group)
    )
    mappings = res.unique().scalars().all()
    out = []
    for m in mappings:
        out.append(await _mapping_with_group_name(db, m))
    return out


@router.post(
    "/{provider_id}/mappings",
    response_model=MappingResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_mapping(
    provider_id: uuid.UUID, body: MappingCreate, db: DB, user: SuperAdmin
) -> MappingResponse:
    provider = await _get_provider_or_404(db, provider_id)

    group = await db.get(Group, body.internal_group_id)
    if group is None:
        raise HTTPException(status_code=404, detail="Internal group not found")

    dup = await db.execute(
        select(AuthGroupMapping).where(
            AuthGroupMapping.provider_id == provider_id,
            AuthGroupMapping.external_group == body.external_group,
        )
    )
    if dup.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=409, detail="A mapping for that external group already exists"
        )

    method = await _stepup_if_group_grants_superadmin(
        db,
        user,
        group,
        password=body.stepup_password,
        totp_code=body.stepup_totp_code,
        action="create",
        resource_id=str(provider_id),
        resource_display=f"{provider.name}: {body.external_group.strip()} → {group.name}",
    )

    mapping = AuthGroupMapping(
        provider_id=provider_id,
        external_group=body.external_group.strip(),
        internal_group_id=body.internal_group_id,
        priority=body.priority,
    )
    db.add(mapping)
    await db.flush()

    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="create",
            resource_type="auth_group_mapping",
            resource_id=str(mapping.id),
            resource_display=f"{provider.name}: {mapping.external_group} → {group.name}",
            new_value={
                "provider_id": str(provider_id),
                "external_group": mapping.external_group,
                "internal_group_id": str(mapping.internal_group_id),
                **({"grants_superadmin": True, "stepup_method": method} if method else {}),
            },
            result="success",
        )
    )
    await db.commit()
    await db.refresh(mapping)
    return _mapping_to_response(mapping, group.name)


@router.put("/{provider_id}/mappings/{mapping_id}", response_model=MappingResponse)
async def update_mapping(
    provider_id: uuid.UUID,
    mapping_id: uuid.UUID,
    body: MappingUpdate,
    request: Request,
    db: DB,
    user: SuperAdmin,
) -> MappingResponse:
    # Before the row is read, as update_provider does.
    await lock_superadmin_changes(db)
    mapping = await db.get(AuthGroupMapping, mapping_id)
    if mapping is None or mapping.provider_id != provider_id:
        raise HTTPException(status_code=404, detail="Mapping not found")

    target_id = body.internal_group_id or mapping.internal_group_id
    target = await db.get(Group, target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Internal group not found")
    new_external = body.external_group.strip() if body.external_group is not None else None

    # Re-pointing the mapping, or renaming the external group of one that
    # points at a superadmin group, changes which IdP accounts land in it.
    # The priority does not: every matching mapping applies on sign-in.
    def _moved(model: SuperadminModel) -> None:
        model.mappings[mapping_id] = (provider_id, target_id)

    await _refuse_sign_in_loss(
        db,
        user,
        request,
        _moved,
        action="update",
        resource_type="auth_group_mapping",
        resource_id=str(mapping.id),
        resource_display=f"point {mapping.external_group} at {target.name}",
    )

    def _unmatched(model: SuperadminModel) -> None:
        model.mappings.pop(mapping_id, None)

    renamed = new_external is not None and new_external != mapping.external_group
    acknowledged = renamed and await _require_risk_acknowledged(
        db,
        _unmatched,
        acknowledged=body.acknowledge_sign_in_risk,
        what=f"the external group name of the mapping {mapping.external_group!r}",
    )

    method: str | None = None
    if (
        body.internal_group_id is not None and body.internal_group_id != mapping.internal_group_id
    ) or (new_external is not None and new_external != mapping.external_group):
        method = await _stepup_if_group_grants_superadmin(
            db,
            user,
            target,
            password=body.stepup_password,
            totp_code=body.stepup_totp_code,
            action="update",
            resource_id=str(mapping.id),
            resource_display=f"{new_external or mapping.external_group} → {target.name}",
        )

    changes: dict[str, Any] = {}
    if new_external is not None:
        mapping.external_group = new_external
        changes["external_group"] = mapping.external_group
    if body.internal_group_id is not None:
        mapping.internal_group_id = body.internal_group_id
        changes["internal_group_id"] = str(body.internal_group_id)
    if body.priority is not None:
        mapping.priority = body.priority
        changes["priority"] = body.priority

    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="update",
            resource_type="auth_group_mapping",
            resource_id=str(mapping.id),
            resource_display=mapping.external_group,
            changed_fields=list(changes.keys()),
            new_value={
                **changes,
                **({"grants_superadmin": True, "stepup_method": method} if method else {}),
                **({"acknowledged_sign_in_risk": True} if acknowledged else {}),
            },
            result="success",
        )
    )
    await db.commit()
    await db.refresh(mapping)
    return await _mapping_with_group_name(db, mapping)


@router.delete("/{provider_id}/mappings/{mapping_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_mapping(
    provider_id: uuid.UUID, mapping_id: uuid.UUID, request: Request, db: DB, user: SuperAdmin
) -> None:
    mapping = await db.get(AuthGroupMapping, mapping_id)
    if mapping is None or mapping.provider_id != provider_id:
        raise HTTPException(status_code=404, detail="Mapping not found")

    def _change(model: SuperadminModel) -> None:
        model.mappings.pop(mapping_id, None)

    await _refuse_sign_in_loss(
        db,
        user,
        request,
        _change,
        action="delete",
        resource_type="auth_group_mapping",
        resource_id=str(mapping.id),
        resource_display=f"delete mapping {mapping.external_group}",
    )
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="delete",
            resource_type="auth_group_mapping",
            resource_id=str(mapping.id),
            resource_display=mapping.external_group,
            result="success",
        )
    )
    await db.delete(mapping)
    await db.commit()
