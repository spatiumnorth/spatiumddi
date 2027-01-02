"""Agent bootstrap key reveal (Phase 6 prerequisite, issue #134).

The control plane carries pre-shared keys (``DNS_AGENT_KEY`` +
``DHCP_AGENT_KEY``) that every distributed agent (DNS or DHCP) needs
to paste in on first boot to register. The keys live in
``/etc/spatiumddi/.env`` on the control-plane host today; without a
UI surface, operators have to SSH into the host and ``cat .env`` to
find them — which contradicts the "manage from the web UI" goal and
makes the role-split appliance installer's "enter your agent key"
prompt useless to anyone who didn't set up the control plane.

This endpoint exposes the keys through a password-confirm reveal
flow:

  POST /api/v1/admin/agent-keys/reveal  {password}
       -> 200 {dns_agent_key, dhcp_agent_key}
       on bad password -> 403
       on non-superadmin -> 403
       audit row emitted on both success + failure

The endpoint deliberately uses POST (not GET) so the password
travels in the request body, not a URL that might end up in nginx /
proxy logs. The reveal action is audited so superadmin-on-superadmin
abuse is at least visible in the audit log.

Changing a key (#4738) is done in the deployment (env var / Secret), never
here. The ``/agent-keys/rotation`` routes open and end the overlap during
which agents still holding the previous key can register, and show which
agents have moved. See :mod:`app.services.agent_psk`.

Applies to every deployment topology — docker-compose, k8s,
appliance — because the keys live in the api's env regardless of
how the api was deployed.
"""

from __future__ import annotations

import uuid
from datetime import datetime

import structlog
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from app.api.deps import DB, CurrentUser, require_superadmin
from app.api.stepup import refuse_api_token_auth, require_operator_stepup
from app.config import settings
from app.core.denial_audit import note_denial_audited
from app.core.permissions import is_effective_superadmin
from app.models.audit import AuditLog
from app.services import agent_psk
from app.services.api_token_scopes import token_write

logger = structlog.get_logger(__name__)

router = APIRouter()


class RevealRequest(BaseModel):
    # #408 — local users supply ``password``; external-auth users (no
    # local password) supply ``totp_code`` (a local user with MFA enrolled
    # may use either). At least one is required; the reauth helper decides.
    password: str | None = None
    totp_code: str | None = None


class RevealResponse(BaseModel):
    dns_agent_key: str
    dhcp_agent_key: str
    # Hint flags so the UI can distinguish "not configured" from
    # "the operator hasn't yet enabled the DNS/DHCP agent profile".
    dns_agent_configured: bool
    dhcp_agent_configured: bool


@router.post(
    "/agent-keys/reveal",
    response_model=RevealResponse,
    summary="Reveal DNS + DHCP agent bootstrap keys (superadmin + password-confirm)",
)
async def reveal_agent_keys(
    body: RevealRequest,
    current_user: CurrentUser,
    db: DB,
) -> RevealResponse:
    """Return the agent bootstrap keys after password re-verification.

    Restricted to superadmin because the keys are operationally
    equivalent to ``sudo`` over the control plane's DNS / DHCP
    surface — anyone who has them can register a rogue agent and
    inject themselves into the agent-config push.
    """
    if not is_effective_superadmin(current_user):
        # Audit even the denied attempts — interesting signal.
        db.add(
            AuditLog(
                user_id=current_user.id,
                user_display_name=current_user.display_name,
                auth_source=current_user.auth_source,
                action="agent_keys_reveal_denied",
                resource_type="platform",
                resource_id="agent-keys",
                resource_display="agent bootstrap keys",
                result="forbidden",
                new_value={"reason": "non_superadmin"},
            )
        )
        note_denial_audited()
        await db.commit()
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Only superadmins can reveal agent bootstrap keys",
        )

    # #408 — re-confirm the operator. Local users with their password OR a
    # TOTP code (if enrolled); external-auth users (LDAP / OIDC / SAML /
    # RADIUS / TACACS+ — no local password) with a TOTP code. MFA enrolment
    # is now open to all auth sources, so an SSO superadmin can enrol + use
    # TOTP here instead of the old hard "log in as a local admin" dead-end.
    # #1413 — through the shared step-up, so a wrong answer spends the
    # per-account budget like every other step-up.
    await require_operator_stepup(
        db,
        current_user,
        password=body.password,
        totp_code=body.totp_code,
        action="agent_keys_reveal_denied",
        resource_type="platform",
        resource_id="agent-keys",
        resource_display="agent bootstrap keys",
    )

    # Success — emit an audit row carrying NOTHING about the key
    # values themselves (audit rows are themselves operator-visible
    # via the audit log surface). Just "this user revealed the
    # bootstrap keys at this time".
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="agent_keys_revealed",
            resource_type="platform",
            resource_id="agent-keys",
            resource_display="agent bootstrap keys",
            result="success",
        )
    )
    await db.commit()
    logger.info(
        "agent_keys_revealed",
        user=current_user.username,
        dns_configured=bool(settings.dns_agent_key),
        dhcp_configured=bool(settings.dhcp_agent_key),
    )

    return RevealResponse(
        dns_agent_key=settings.dns_agent_key or "",
        dhcp_agent_key=settings.dhcp_agent_key or "",
        dns_agent_configured=bool(settings.dns_agent_key),
        dhcp_agent_configured=bool(settings.dhcp_agent_key),
    )


# ── Changing a key: the overlap (#4738) ─────────────────────────────


class AgentKeyStatusRow(BaseModel):
    id: uuid.UUID
    name: str
    #: ``current`` / ``previous`` / ``other`` / ``unknown`` (never reported).
    key_state: agent_psk.KeyState
    last_seen_at: datetime | None


class KindRotationStatus(BaseModel):
    kind: agent_psk.AgentKind
    env_var: str
    configured: bool
    overlap_open: bool
    key_changed: bool
    opened_at: datetime | None
    opened_by: str | None
    agents: list[AgentKeyStatusRow]


class RotationStatusResponse(BaseModel):
    kinds: list[KindRotationStatus]


class EndOverlapRequest(RevealRequest):
    #: End it although some agents have not reported the current key.
    force: bool = False


def _status_model(s: agent_psk.KindStatus) -> KindRotationStatus:
    return KindRotationStatus(
        kind=s.kind,
        env_var=agent_psk.ENV_VARS[s.kind],
        configured=s.configured,
        overlap_open=s.overlap_open,
        key_changed=s.key_changed,
        opened_at=s.opened_at,
        opened_by=s.opened_by,
        agents=[
            AgentKeyStatusRow(
                id=uuid.UUID(a.id),
                name=a.name,
                key_state=a.key_state,
                last_seen_at=a.last_seen_at,
            )
            for a in s.agents
        ],
    )


@router.get(
    "/agent-keys/rotation",
    response_model=RotationStatusResponse,
    summary="Which agents have the current pre-shared key (superadmin)",
    dependencies=[Depends(require_superadmin)],
)
async def get_rotation_status(db: DB) -> RotationStatusResponse:
    await agent_psk.note_configured_keys(db)
    await db.commit()
    return RotationStatusResponse(
        kinds=[_status_model(await agent_psk.kind_status(db, k)) for k in agent_psk.KINDS]
    )


def _audit_overlap(
    db: DB, user: CurrentUser, action: str, kind: str, detail: dict[str, object]
) -> None:
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action=action,
            resource_type="platform",
            resource_id="agent-keys",
            resource_display=agent_psk.ENV_VARS[kind],
            result="success",
            new_value=detail,
        )
    )


@router.post(
    "/agent-keys/rotation/{kind}",
    response_model=KindRotationStatus,
    summary="Open a key overlap, before changing the key (superadmin + step-up)",
    dependencies=[Depends(require_superadmin), Depends(refuse_api_token_auth)],
)
@token_write("Opens an agent key overlap; API tokens are refused by the route itself")
async def open_key_overlap(
    kind: agent_psk.AgentKind, body: RevealRequest, current_user: CurrentUser, db: DB
) -> KindRotationStatus:
    await require_operator_stepup(
        db,
        current_user,
        password=body.password,
        totp_code=body.totp_code,
        action="agent_key_overlap_open_denied",
        resource_type="platform",
        resource_id="agent-keys",
        resource_display=agent_psk.ENV_VARS[kind],
    )
    try:
        await agent_psk.open_overlap(db, kind, current_user.display_name)
    except agent_psk.OverlapRefused as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    _audit_overlap(db, current_user, "agent_key_overlap_opened", kind, {"kind": kind})
    await db.commit()
    return _status_model(await agent_psk.kind_status(db, kind))


@router.post(
    "/agent-keys/rotation/{kind}/end",
    response_model=KindRotationStatus,
    summary="End a key overlap: the previous key stops registering (superadmin + step-up)",
    dependencies=[Depends(require_superadmin), Depends(refuse_api_token_auth)],
)
@token_write("Ends an agent key overlap; API tokens are refused by the route itself")
async def end_key_overlap(
    kind: agent_psk.AgentKind, body: EndOverlapRequest, current_user: CurrentUser, db: DB
) -> KindRotationStatus:
    await require_operator_stepup(
        db,
        current_user,
        password=body.password,
        totp_code=body.totp_code,
        action="agent_key_overlap_end_denied",
        resource_type="platform",
        resource_id="agent-keys",
        resource_display=agent_psk.ENV_VARS[kind],
    )
    try:
        behind = await agent_psk.end_overlap(db, kind, force=body.force)
    except agent_psk.OverlapRefused as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    _audit_overlap(
        db,
        current_user,
        "agent_key_overlap_ended",
        kind,
        {"kind": kind, "forced": body.force, "agents_left_behind": behind},
    )
    await db.commit()
    return _status_model(await agent_psk.kind_status(db, kind))
