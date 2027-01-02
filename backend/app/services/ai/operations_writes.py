"""Copilot write operations — batch #2 (issues #280 / #304).

The original write-operations registry lives in
:mod:`app.services.ai.operations`. This module adds the catch-up set
of ``propose_*`` operations called for by #280 / #304 — conformity,
webhooks, DNSSEC sign/unsign, multicast-domain CRUD, SNMP/NTP host
config, and DNS/DHCP config-import commits. Splitting them into a
second file keeps each registry readable; both register into the same
shared ``_OPERATIONS`` table via :func:`operations.register`.

Every operation follows the established preview/apply contract:

* ``preview(db, user, args) -> PreviewResult`` — read-only validation +
  a human description of the planned change. Never mutates.
* ``apply(db, user, args) -> dict`` — re-validates, performs the write
  through the same service paths the REST handlers use, writes an audit
  row (``via="ai_proposal"``), commits, returns a JSON summary. Raises
  ``ValueError`` on failure (the apply endpoint stamps it on the
  proposal).

The matching ``propose_*`` tool shells live in
:mod:`app.services.ai.tools.proposals`; importing the args models from
here triggers this module's registration as a side effect.

Backup write tools (#304) are intentionally **not** here: restore needs
an uploaded archive + passphrase + a typed confirmation phrase that an
MCP ``apply()`` can't (and shouldn't) supply, and create-and-download
returns a file stream rather than an apply-shaped mutation. The backup
*read* tools stay the supported surface.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationInfo, field_validator, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dhcp._audit import write_audit
from app.api.v1.dns.router import (
    ENCRYPTED_LISTENER_OPTION_FIELDS as _ENCRYPTED_LISTENER_OPTION_FIELDS,
)
from app.api.v1.dns.router import NULLABLE_OPTION_FIELDS as _NULLABLE_OPTION_FIELDS
from app.api.v1.dns.router import ServerOptionsUpdate as _ServerOptionsUpdate
from app.api.v1.dns.router import TrustAnchorCreate as _TrustAnchorCreate
from app.core import maintenance_mode
from app.core.address_text import parse_network
from app.core.config_text import has_control_chars, reject_control_chars
from app.core.json_equality import json_equal
from app.core.permissions import is_effective_superadmin
from app.models.auth import User
from app.services.ai.operations import (
    Operation,
    PreviewResult,
    enforce_operation_permission,
    get_operation,
    register,
)
from app.services.appliance.syslog import validate_syslog_filter, validate_syslog_host
from app.services.dns import dnssec_policy_support, signed_zone_ttl
from app.services.dns.dnssec_signers import UNSIGN_ORDER

# Re-declared here (tiny) rather than imported from the routers, so this
# module doesn't drag the whole router import graph in at load time.
_CONFORMITY_SEVERITIES = frozenset({"info", "warning", "critical"})
_CONFORMITY_TARGET_KINDS = frozenset(
    {"platform", "subnet", "ip_address", "dns_zone", "dhcp_scope", "multicast_group"}
)
_CONFORMITY_BUILTIN_MUTABLE = frozenset(
    {"enabled", "eval_interval_hours", "severity", "fail_alert_rule_id", "description"}
)


def _enforce_declared_gate(user: User, name: str) -> None:
    """Defense in depth: re-check the operation's declared gate inside its
    own apply, so it holds even if the operation is dispatched outside the
    apply endpoint (which enforces the same gate first)."""
    op = get_operation(name)
    if op is None:  # pragma: no cover — every caller names a registered op
        raise ValueError(f"Operation {name!r} is not registered")
    enforce_operation_permission(user, op)


def _clip(text: str, n: int = 80) -> str:
    return text if len(text) <= n else text[: n - 3] + "..."


# ══════════════════════════════════════════════════════════════════════
# Conformity (#105 / #106)
# ══════════════════════════════════════════════════════════════════════


class CreateConformityPolicyArgs(BaseModel):
    name: str = Field(description="Policy name (unique-ish label).")
    target_kind: str = Field(
        description=(
            "One of platform / subnet / ip_address / dns_zone / dhcp_scope / " "multicast_group."
        )
    )
    # Deliberately not an inline list of kinds: this description is
    # LLM-visible prompt text, and the hand-maintained enumeration that
    # used to live here drifted out of date (it named 6 kinds while the
    # registry had grown to 9). Point at the live catalog instead —
    # GET /conformity/checks renders CHECK_CATALOG, which is generated
    # from the same registry that validates this field.
    check_kind: str = Field(
        description=(
            "Check kind, which must be one of the names returned by "
            "GET /api/v1/conformity/checks (the live check catalog). "
            "Call that endpoint first if you are unsure which kinds exist."
        )
    )
    framework: str = Field(default="custom", description="Framework label, e.g. PCI-DSS.")
    severity: str = Field(default="warning", description="info / warning / critical.")
    description: str = ""
    reference: str | None = None
    target_filter: dict[str, Any] = Field(default_factory=dict)
    check_args: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    eval_interval_hours: int = Field(default=24, ge=0, le=8760)


def _validate_conformity_common(args: CreateConformityPolicyArgs) -> str | None:
    from app.services.conformity.checks import CHECK_REGISTRY  # noqa: PLC0415

    if args.severity not in _CONFORMITY_SEVERITIES:
        return f"severity must be one of {sorted(_CONFORMITY_SEVERITIES)}"
    if args.target_kind not in _CONFORMITY_TARGET_KINDS:
        return f"target_kind must be one of {sorted(_CONFORMITY_TARGET_KINDS)}"
    if args.check_kind not in CHECK_REGISTRY:
        return f"check_kind must be one of {sorted(CHECK_REGISTRY)}"
    return None


async def _preview_create_conformity_policy(
    db: AsyncSession, user: User, args: CreateConformityPolicyArgs
) -> PreviewResult:
    err = _validate_conformity_common(args)
    if err:
        return PreviewResult(ok=False, detail=err)
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=(
            f"Create conformity policy {args.name!r} "
            f"[{args.framework}/{args.severity}] — check {args.check_kind} "
            f"against {args.target_kind}; "
            f"{'enabled' if args.enabled else 'disabled'}, "
            f"every {args.eval_interval_hours}h"
        ),
    )


async def _apply_create_conformity_policy(
    db: AsyncSession, user: User, args: CreateConformityPolicyArgs
) -> dict[str, Any]:
    _enforce_declared_gate(user, "create_conformity_policy")
    from app.models.conformity import ConformityPolicy  # noqa: PLC0415

    err = _validate_conformity_common(args)
    if err:
        raise ValueError(err)
    row = ConformityPolicy(
        name=args.name,
        description=args.description,
        framework=args.framework,
        reference=args.reference,
        severity=args.severity,
        target_kind=args.target_kind,
        target_filter=args.target_filter,
        check_kind=args.check_kind,
        check_args=args.check_args,
        enabled=args.enabled,
        eval_interval_hours=args.eval_interval_hours,
        is_builtin=False,
    )
    db.add(row)
    await db.flush()
    write_audit(
        db,
        user=user,
        action="create",
        resource_type="conformity_policy",
        resource_id=str(row.id),
        resource_display=args.name,
        new_value={
            "via": "ai_proposal",
            "framework": args.framework,
            "check_kind": args.check_kind,
            "target_kind": args.target_kind,
        },
    )
    await db.commit()
    await db.refresh(row)
    return {"id": str(row.id), "name": row.name, "framework": row.framework}


class UpdateConformityPolicyArgs(BaseModel):
    policy_id: uuid.UUID
    name: str | None = None
    description: str | None = None
    severity: str | None = None
    enabled: bool | None = None
    eval_interval_hours: int | None = Field(default=None, ge=0, le=8760)
    target_filter: dict[str, Any] | None = None
    check_args: dict[str, Any] | None = None


def _conformity_update_changes(args: UpdateConformityPolicyArgs) -> dict[str, Any]:
    fields = (
        "name",
        "description",
        "severity",
        "enabled",
        "eval_interval_hours",
        "target_filter",
        "check_args",
    )
    return {f: getattr(args, f) for f in fields if getattr(args, f) is not None}


async def _preview_update_conformity_policy(
    db: AsyncSession, user: User, args: UpdateConformityPolicyArgs
) -> PreviewResult:
    from app.models.conformity import ConformityPolicy  # noqa: PLC0415

    p = await db.get(ConformityPolicy, args.policy_id)
    if p is None:
        return PreviewResult(ok=False, detail=f"Conformity policy {args.policy_id} not found")
    changes = _conformity_update_changes(args)
    if not changes:
        return PreviewResult(ok=False, detail="No fields to update")
    if args.severity is not None and args.severity not in _CONFORMITY_SEVERITIES:
        return PreviewResult(
            ok=False, detail=f"severity must be one of {sorted(_CONFORMITY_SEVERITIES)}"
        )
    if p.is_builtin:
        offending = sorted(set(changes) - _CONFORMITY_BUILTIN_MUTABLE)
        if offending:
            return PreviewResult(
                ok=False,
                detail=(
                    f"Built-in policy {p.name!r} only accepts "
                    f"{sorted(_CONFORMITY_BUILTIN_MUTABLE)}; rejected: {offending}"
                ),
            )
    summary = ", ".join(f"{k}={_clip(str(v), 40)}" for k, v in changes.items())
    return PreviewResult(
        ok=True, detail="ready", preview_text=f"Update policy {p.name!r}: {summary}"
    )


async def _apply_update_conformity_policy(
    db: AsyncSession, user: User, args: UpdateConformityPolicyArgs
) -> dict[str, Any]:
    _enforce_declared_gate(user, "update_conformity_policy")
    from app.models.conformity import ConformityPolicy  # noqa: PLC0415

    p = await db.get(ConformityPolicy, args.policy_id)
    if p is None:
        raise ValueError(f"Conformity policy {args.policy_id} not found")
    changes = _conformity_update_changes(args)
    if not changes:
        raise ValueError("No fields to update")
    if args.severity is not None and args.severity not in _CONFORMITY_SEVERITIES:
        raise ValueError(f"severity must be one of {sorted(_CONFORMITY_SEVERITIES)}")
    if p.is_builtin:
        offending = sorted(set(changes) - _CONFORMITY_BUILTIN_MUTABLE)
        if offending:
            raise ValueError(
                f"Built-in policy only accepts {sorted(_CONFORMITY_BUILTIN_MUTABLE)}; "
                f"rejected: {offending}"
            )
    from app.services.conformity.current import retire_pass_if_rescoped  # noqa: PLC0415

    applied: dict[str, Any] = {}
    for key, value in changes.items():
        if not json_equal(getattr(p, key), value):
            setattr(p, key, value)
            applied[key] = value
    if "enabled" in applied and not p.enabled:
        from app.services.conformity.engine import (  # noqa: PLC0415
            RESOLUTION_POLICY_DISABLED,
            resolve_policy_alerts,
        )

        # #2277 — close the alerts a now-disabled policy left open.
        await resolve_policy_alerts(db, p.id, reason=RESOLUTION_POLICY_DISABLED)
    # #2278 — same rule as the REST PATCH: a re-scoped policy's last
    # pass no longer describes it.
    retire_pass_if_rescoped(p, applied)
    write_audit(
        db,
        user=user,
        action="update",
        resource_type="conformity_policy",
        resource_id=str(p.id),
        resource_display=p.name,
        changed_fields=list(applied),
        new_value={
            "via": "ai_proposal",
            **{k: str(v)[:200] for k, v in applied.items()},
        },
    )
    await db.commit()
    await db.refresh(p)
    return {"id": str(p.id), "name": p.name, "updated_fields": list(applied)}


class CloneConformityPolicyArgs(BaseModel):
    policy_id: uuid.UUID = Field(description="The policy to copy (usually a built-in one).")
    name: str | None = Field(
        default=None, min_length=1, max_length=255, description="Name for the copy."
    )


async def _preview_clone_conformity_policy(
    db: AsyncSession, user: User, args: CloneConformityPolicyArgs
) -> PreviewResult:
    from app.models.conformity import ConformityPolicy  # noqa: PLC0415

    p = await db.get(ConformityPolicy, args.policy_id)
    if p is None:
        return PreviewResult(ok=False, detail=f"Conformity policy {args.policy_id} not found")
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=(
            f"Clone policy {p.name!r} into an editable, disabled custom policy "
            f"{args.name or 'Copy of ' + p.name!r}"
        ),
    )


async def _apply_clone_conformity_policy(
    db: AsyncSession, user: User, args: CloneConformityPolicyArgs
) -> dict[str, Any]:
    _enforce_declared_gate(user, "clone_conformity_policy")
    from app.models.conformity import ConformityPolicy  # noqa: PLC0415
    from app.services.conformity.clone import clone_policy_row  # noqa: PLC0415

    src = await db.get(ConformityPolicy, args.policy_id)
    if src is None:
        raise ValueError(f"Conformity policy {args.policy_id} not found")
    row = clone_policy_row(src, args.name)
    db.add(row)
    await db.flush()
    write_audit(
        db,
        user=user,
        action="create",
        resource_type="conformity_policy",
        resource_id=str(row.id),
        resource_display=row.name,
        new_value={
            "via": "ai_proposal",
            "cloned_from": str(src.id),
            "framework": row.framework,
            "check_kind": row.check_kind,
            "target_kind": row.target_kind,
        },
    )
    await db.commit()
    await db.refresh(row)
    return {"id": str(row.id), "name": row.name, "framework": row.framework}


class EvaluateConformityPolicyArgs(BaseModel):
    policy_id: uuid.UUID


async def _preview_evaluate_conformity_policy(
    db: AsyncSession, user: User, args: EvaluateConformityPolicyArgs
) -> PreviewResult:
    from app.models.conformity import ConformityPolicy  # noqa: PLC0415

    p = await db.get(ConformityPolicy, args.policy_id)
    if p is None:
        return PreviewResult(ok=False, detail=f"Conformity policy {args.policy_id} not found")
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=f"Run conformity policy {p.name!r} ({p.check_kind}) now",
    )


async def _apply_evaluate_conformity_policy(
    db: AsyncSession, user: User, args: EvaluateConformityPolicyArgs
) -> dict[str, Any]:
    _enforce_declared_gate(user, "evaluate_conformity_policy")
    from app.models.conformity import ConformityPolicy  # noqa: PLC0415
    from app.services import alerts as alert_service  # noqa: PLC0415
    from app.services.conformity import evaluate_policy  # noqa: PLC0415

    p = await db.get(ConformityPolicy, args.policy_id)
    if p is None:
        raise ValueError(f"Conformity policy {args.policy_id} not found")
    # #2261 — queue any alert this opens; it pages only after the commit below.
    with alert_service.defer_deliveries() as pending:
        summary = await evaluate_policy(db, p)
    write_audit(
        db,
        user=user,
        action="evaluate",
        resource_type="conformity_policy",
        resource_id=str(p.id),
        resource_display=p.name,
        new_value={"via": "ai_proposal", **{k: int(v) for k, v in summary.items()}},
    )
    await db.commit()
    await alert_service.deliver_deferred(db, pending)
    return {"id": str(p.id), "name": p.name, **{k: int(v) for k, v in summary.items()}}


register(
    Operation(
        name="create_conformity_policy",
        description="Create a custom conformity policy.",
        args_model=CreateConformityPolicyArgs,
        preview=_preview_create_conformity_policy,
        apply=_apply_create_conformity_policy,
        category="compliance",
        required_permission=("admin", "conformity"),
    )
)
register(
    Operation(
        name="update_conformity_policy",
        description="Update a conformity policy (built-ins accept only a safe field subset).",
        args_model=UpdateConformityPolicyArgs,
        preview=_preview_update_conformity_policy,
        apply=_apply_update_conformity_policy,
        category="compliance",
        required_permission=("admin", "conformity"),
    )
)
register(
    Operation(
        name="clone_conformity_policy",
        description="Clone a conformity policy into an editable, disabled custom copy.",
        args_model=CloneConformityPolicyArgs,
        preview=_preview_clone_conformity_policy,
        apply=_apply_clone_conformity_policy,
        category="compliance",
        required_permission=("admin", "conformity"),
    )
)
register(
    Operation(
        name="evaluate_conformity_policy",
        description="Run a conformity policy on demand and return the pass/fail rollup.",
        args_model=EvaluateConformityPolicyArgs,
        preview=_preview_evaluate_conformity_policy,
        apply=_apply_evaluate_conformity_policy,
        category="compliance",
        required_permission=("admin", "conformity"),
    )
)


# ══════════════════════════════════════════════════════════════════════
# Webhooks (typed-event subscriptions) — superadmin-gated
# ══════════════════════════════════════════════════════════════════════


def _require_superadmin(user: User) -> None:
    """Apply-time guard — raises so a non-superadmin apply is rejected."""
    if not is_effective_superadmin(user):
        raise ValueError("This operation is restricted to superadmin users")


def _superadmin_preview_block(user: User) -> PreviewResult | None:
    """Preview-time guard — returns a clean rejection (never raises, so
    ``_propose_via`` surfaces it as proposal_rejected rather than an
    error)."""
    if not is_effective_superadmin(user):
        return PreviewResult(ok=False, detail="This operation is restricted to superadmin users")
    return None


class CreateWebhookArgs(BaseModel):
    name: str = Field(description="Subscription name.")
    url: str = Field(description="Delivery URL (http:// or https://).")
    description: str = ""
    enabled: bool = True
    event_types: list[str] | None = Field(
        default=None, description="Event-type filter; null = all events."
    )
    timeout_seconds: int = Field(default=10, ge=1, le=30)
    max_attempts: int = Field(default=8, ge=1, le=20)


def _webhook_write_body(args: CreateWebhookArgs, *, secret: str | None = None) -> Any:
    from app.api.v1.webhooks.router import WebhookSubscriptionWrite  # noqa: PLC0415

    return WebhookSubscriptionWrite(
        name=args.name,
        url=args.url,
        description=args.description,
        enabled=args.enabled,
        secret=secret,
        event_types=args.event_types,
        timeout_seconds=args.timeout_seconds,
        max_attempts=args.max_attempts,
    )


async def _preview_create_webhook(
    db: AsyncSession, user: User, args: CreateWebhookArgs
) -> PreviewResult:
    if (block := _superadmin_preview_block(user)) is not None:
        return block
    try:
        _webhook_write_body(args)
    except Exception as exc:  # noqa: BLE001 — surface pydantic validation
        return PreviewResult(ok=False, detail=str(exc))
    ev = "all events" if not args.event_types else f"{len(args.event_types)} event type(s)"
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=(
            f"Create webhook {args.name!r} → {args.url} ({ev}; a signing secret "
            "is auto-generated and revealed once on apply)"
        ),
    )


async def _apply_create_webhook(
    db: AsyncSession, user: User, args: CreateWebhookArgs
) -> dict[str, Any]:
    _require_superadmin(user)
    from app.api.v1.webhooks.router import _apply_body  # noqa: PLC0415
    from app.core.demo_mode import forbid_in_demo_mode  # noqa: PLC0415
    from app.models.event_subscription import EventSubscription  # noqa: PLC0415

    forbid_in_demo_mode("Webhook subscription creation is disabled")
    sub = EventSubscription()
    plaintext = _apply_body(sub, _webhook_write_body(args), creating=True)
    db.add(sub)
    await db.flush()
    write_audit(
        db,
        user=user,
        action="create",
        resource_type="event_subscription",
        resource_id=str(sub.id),
        resource_display=args.name,
        new_value={
            "via": "ai_proposal",
            "url": args.url,
            "event_types": args.event_types,
        },
    )
    await db.commit()
    await db.refresh(sub)
    return {
        "id": str(sub.id),
        "name": sub.name,
        "url": sub.url,
        "secret_plaintext": plaintext,
    }


class UpdateWebhookArgs(BaseModel):
    subscription_id: uuid.UUID
    name: str | None = None
    url: str | None = None
    description: str | None = None
    enabled: bool | None = None
    event_types: list[str] | None = None
    timeout_seconds: int | None = Field(default=None, ge=1, le=30)
    max_attempts: int | None = Field(default=None, ge=1, le=20)


async def _preview_update_webhook(
    db: AsyncSession, user: User, args: UpdateWebhookArgs
) -> PreviewResult:
    if (block := _superadmin_preview_block(user)) is not None:
        return block
    from app.models.event_subscription import EventSubscription  # noqa: PLC0415

    sub = await db.get(EventSubscription, args.subscription_id)
    if sub is None:
        return PreviewResult(ok=False, detail=f"Webhook {args.subscription_id} not found")
    changed = ("name", "url", "description", "enabled", "timeout_seconds", "max_attempts")
    bits = [f for f in changed if getattr(args, f) is not None]
    # A null filter is a change too: the webhook then gets every event.
    if "event_types" in args.model_fields_set:
        bits.append(f"event_types to {args.event_types or 'all events'}")
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=f"Update webhook {sub.name!r}"
        + (f" — change {', '.join(bits)}" if bits else " (no changes)"),
    )


async def _apply_update_webhook(
    db: AsyncSession, user: User, args: UpdateWebhookArgs
) -> dict[str, Any]:
    _require_superadmin(user)
    from app.api.v1.webhooks.router import (  # noqa: PLC0415
        WebhookSubscriptionWrite,
        _apply_body,
    )
    from app.core.demo_mode import forbid_in_demo_mode  # noqa: PLC0415
    from app.models.event_subscription import EventSubscription  # noqa: PLC0415

    forbid_in_demo_mode("Webhook subscription updates are disabled")
    sub = await db.get(EventSubscription, args.subscription_id)
    if sub is None:
        raise ValueError(f"Webhook {args.subscription_id} not found")
    # _apply_body does a full replace, so merge existing values for any
    # field the operator didn't override. secret=None keeps the existing.
    # event_types is special: ``None`` is a meaningful value ("subscribe
    # to all events"), so "explicitly set (even to None)" and "omitted" are
    # told apart via model_fields_set — otherwise an update could never
    # clear a filter. The stored row keeps the two apart (``null_is_a_value``).
    if "event_types" in args.model_fields_set:
        event_types = args.event_types
    else:
        event_types = sub.event_types
    body = WebhookSubscriptionWrite(
        name=args.name if args.name is not None else sub.name,
        url=args.url if args.url is not None else sub.url,
        description=(args.description if args.description is not None else sub.description),
        enabled=args.enabled if args.enabled is not None else sub.enabled,
        secret=None,
        event_types=event_types,
        timeout_seconds=(
            args.timeout_seconds if args.timeout_seconds is not None else sub.timeout_seconds
        ),
        max_attempts=(args.max_attempts if args.max_attempts is not None else sub.max_attempts),
    )
    _apply_body(sub, body, creating=False)
    write_audit(
        db,
        user=user,
        action="update",
        resource_type="event_subscription",
        resource_id=str(sub.id),
        resource_display=sub.name,
        new_value={"via": "ai_proposal", "url": sub.url, "enabled": sub.enabled},
    )
    await db.commit()
    await db.refresh(sub)
    return {"id": str(sub.id), "name": sub.name, "url": sub.url, "enabled": sub.enabled}


class TestWebhookArgs(BaseModel):
    subscription_id: uuid.UUID


async def _preview_test_webhook(
    db: AsyncSession, user: User, args: TestWebhookArgs
) -> PreviewResult:
    if (block := _superadmin_preview_block(user)) is not None:
        return block
    from app.models.event_subscription import EventSubscription  # noqa: PLC0415

    sub = await db.get(EventSubscription, args.subscription_id)
    if sub is None:
        return PreviewResult(ok=False, detail=f"Webhook {args.subscription_id} not found")
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=f"Send a synthetic test.ping event to webhook {sub.name!r} ({sub.url})",
    )


async def _apply_test_webhook(
    db: AsyncSession, user: User, args: TestWebhookArgs
) -> dict[str, Any]:
    _require_superadmin(user)
    from datetime import UTC, datetime  # noqa: PLC0415

    import httpx as _httpx  # noqa: PLC0415

    from app.core.crypto import decrypt_str  # noqa: PLC0415
    from app.models.event_subscription import (
        EventOutbox,
        EventSubscription,
    )  # noqa: PLC0415
    from app.services import event_delivery  # noqa: PLC0415

    sub = await db.get(EventSubscription, args.subscription_id)
    if sub is None:
        raise ValueError(f"Webhook {args.subscription_id} not found")
    secret = ""
    if sub.secret_encrypted:
        try:
            secret = decrypt_str(sub.secret_encrypted)
        except Exception as exc:  # noqa: BLE001
            raise ValueError(f"secret decrypt failed: {exc}") from exc
    fake_id = uuid.uuid4()
    payload: dict[str, Any] = {
        "event_id": str(fake_id),
        "event_type": "test.ping",
        "occurred_at": datetime.now(UTC).isoformat(),
        "actor": {
            "user_id": str(user.id),
            "display_name": user.display_name,
            "auth_source": getattr(user, "auth_source", "local") or "local",
        },
        "resource": {
            "type": "event_subscription",
            "id": str(sub.id),
            "display": sub.name,
        },
        "action": "test_ping",
        "result": "success",
        "old_value": None,
        "new_value": None,
        "changed_fields": [],
    }
    fake_row = EventOutbox(
        id=fake_id,
        subscription_id=sub.id,
        event_type="test.ping",
        payload=payload,
        state="in_flight",
        attempts=0,
        next_attempt_at=datetime.now(UTC),
    )
    async with _httpx.AsyncClient() as client:
        status_code, error = await event_delivery._deliver_one(  # noqa: SLF001
            client, sub, fake_row, secret, "dev"
        )
    return {
        "subscription_id": str(sub.id),
        "status": "ok" if error is None else "error",
        "status_code": status_code,
        "error": error,
    }


register(
    Operation(
        name="create_webhook",
        description="Create a typed-event webhook subscription (superadmin).",
        args_model=CreateWebhookArgs,
        preview=_preview_create_webhook,
        apply=_apply_create_webhook,
        category="webhooks",
        requires_superadmin=True,
    )
)
register(
    Operation(
        name="update_webhook",
        description="Update a webhook subscription (superadmin).",
        args_model=UpdateWebhookArgs,
        preview=_preview_update_webhook,
        apply=_apply_update_webhook,
        null_is_a_value=("event_types",),
        category="webhooks",
        requires_superadmin=True,
    )
)
register(
    Operation(
        name="test_webhook",
        description="Send a synthetic test event through a webhook's delivery path (superadmin).",
        args_model=TestWebhookArgs,
        preview=_preview_test_webhook,
        apply=_apply_test_webhook,
        category="webhooks",
        requires_superadmin=True,
    )
)


# ══════════════════════════════════════════════════════════════════════
# Multicast domain CRUD (#126)
# ══════════════════════════════════════════════════════════════════════

_PIM_MODES = frozenset({"sparse", "dense", "ssm", "bidir", "none"})
# Modes that need a rendezvous point — mirrors the multicast router's
# ``_validate_rp_for_mode`` so an update can't leave an invalid state.
_PIM_MODES_REQUIRING_RP = frozenset({"sparse", "bidir"})


def _validate_multicast_rp(mode: str, device_id: Any, rp_address: str | None) -> str | None:
    if mode in _PIM_MODES_REQUIRING_RP and device_id is None and not rp_address:
        return (
            f"pim_mode={mode!r} requires a rendezvous point "
            "(rendezvous_point_device_id or rendezvous_point_address)"
        )
    return None


class CreateMulticastDomainArgs(BaseModel):
    name: str
    pim_mode: str = Field(default="sparse", description="sparse / dense / ssm / bidir / none.")
    description: str = ""
    vrf_id: uuid.UUID | None = None
    rendezvous_point_device_id: uuid.UUID | None = None
    rendezvous_point_address: str | None = None
    ssm_range: str | None = None
    notes: str = ""


def _multicast_domain_body(args: CreateMulticastDomainArgs) -> Any:
    from app.api.v1.multicast.router import MulticastDomainCreate  # noqa: PLC0415

    return MulticastDomainCreate(
        name=args.name,
        description=args.description,
        pim_mode=args.pim_mode,
        vrf_id=args.vrf_id,
        rendezvous_point_device_id=args.rendezvous_point_device_id,
        rendezvous_point_address=args.rendezvous_point_address,
        ssm_range=args.ssm_range,
        notes=args.notes,
        tags={},
    )


async def _preview_create_multicast_domain(
    db: AsyncSession, user: User, args: CreateMulticastDomainArgs
) -> PreviewResult:
    if args.pim_mode not in _PIM_MODES:
        return PreviewResult(ok=False, detail=f"pim_mode must be one of {sorted(_PIM_MODES)}")
    try:
        self_body = _multicast_domain_body(args)
    except Exception as exc:  # noqa: BLE001
        return PreviewResult(ok=False, detail=str(exc))
    del self_body
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=f"Create multicast (PIM) domain {args.name!r} mode={args.pim_mode}",
    )


async def _apply_create_multicast_domain(
    db: AsyncSession, user: User, args: CreateMulticastDomainArgs
) -> dict[str, Any]:
    _enforce_declared_gate(user, "create_multicast_domain")
    from app.api.v1.multicast.router import (  # noqa: PLC0415
        _check_device,
        _check_vrf,
        _validate_rp_for_mode,
    )
    from app.models.multicast import MulticastDomain  # noqa: PLC0415

    if args.pim_mode not in _PIM_MODES:
        raise ValueError(f"pim_mode must be one of {sorted(_PIM_MODES)}")
    try:
        await _check_vrf(db, args.vrf_id)
        await _check_device(db, args.rendezvous_point_device_id)
        _validate_rp_for_mode(
            args.pim_mode,
            args.rendezvous_point_device_id,
            args.rendezvous_point_address,
        )
    except Exception as exc:  # noqa: BLE001 — HTTPException / ValueError → operator text
        raise ValueError(getattr(exc, "detail", str(exc))) from exc
    row = MulticastDomain(
        name=args.name,
        description=args.description,
        pim_mode=args.pim_mode,
        vrf_id=args.vrf_id,
        rendezvous_point_device_id=args.rendezvous_point_device_id,
        rendezvous_point_address=args.rendezvous_point_address,
        ssm_range=args.ssm_range,
        notes=args.notes,
        tags={},
    )
    db.add(row)
    await db.flush()
    write_audit(
        db,
        user=user,
        action="create",
        resource_type="multicast_domain",
        resource_id=str(row.id),
        resource_display=row.name,
        new_value={"via": "ai_proposal", "pim_mode": args.pim_mode},
    )
    await db.commit()
    await db.refresh(row)
    return {"id": str(row.id), "name": row.name, "pim_mode": row.pim_mode}


class UpdateMulticastDomainArgs(BaseModel):
    domain_id: uuid.UUID
    name: str | None = None
    description: str | None = None
    pim_mode: str | None = None
    rendezvous_point_address: str | None = None
    ssm_range: str | None = None
    notes: str | None = None


def _multicast_domain_changes(args: UpdateMulticastDomainArgs) -> dict[str, Any]:
    fields = (
        "name",
        "description",
        "pim_mode",
        "rendezvous_point_address",
        "ssm_range",
        "notes",
    )
    return {f: getattr(args, f) for f in fields if getattr(args, f) is not None}


async def _preview_update_multicast_domain(
    db: AsyncSession, user: User, args: UpdateMulticastDomainArgs
) -> PreviewResult:
    from app.models.multicast import MulticastDomain  # noqa: PLC0415

    row = await db.get(MulticastDomain, args.domain_id)
    if row is None:
        return PreviewResult(ok=False, detail=f"Multicast domain {args.domain_id} not found")
    changes = _multicast_domain_changes(args)
    if not changes:
        return PreviewResult(ok=False, detail="No fields to update")
    if args.pim_mode is not None and args.pim_mode not in _PIM_MODES:
        return PreviewResult(ok=False, detail=f"pim_mode must be one of {sorted(_PIM_MODES)}")
    new_mode = args.pim_mode or row.pim_mode
    new_rp = (
        args.rendezvous_point_address
        if args.rendezvous_point_address is not None
        else row.rendezvous_point_address
    )
    rp_err = _validate_multicast_rp(new_mode, row.rendezvous_point_device_id, new_rp)
    if rp_err:
        return PreviewResult(ok=False, detail=rp_err)
    summary = ", ".join(f"{k}={_clip(str(v), 40)}" for k, v in changes.items())
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=f"Update multicast domain {row.name!r}: {summary}",
    )


async def _apply_update_multicast_domain(
    db: AsyncSession, user: User, args: UpdateMulticastDomainArgs
) -> dict[str, Any]:
    _enforce_declared_gate(user, "update_multicast_domain")
    from app.models.multicast import MulticastDomain  # noqa: PLC0415

    row = await db.get(MulticastDomain, args.domain_id)
    if row is None:
        raise ValueError(f"Multicast domain {args.domain_id} not found")
    changes = _multicast_domain_changes(args)
    if not changes:
        raise ValueError("No fields to update")
    if args.pim_mode is not None and args.pim_mode not in _PIM_MODES:
        raise ValueError(f"pim_mode must be one of {sorted(_PIM_MODES)}")
    new_mode = args.pim_mode or row.pim_mode
    new_rp = (
        args.rendezvous_point_address
        if args.rendezvous_point_address is not None
        else row.rendezvous_point_address
    )
    rp_err = _validate_multicast_rp(new_mode, row.rendezvous_point_device_id, new_rp)
    if rp_err:
        raise ValueError(rp_err)
    applied: dict[str, Any] = {}
    for key, value in changes.items():
        if getattr(row, key) != value:
            setattr(row, key, value)
            applied[key] = value
    write_audit(
        db,
        user=user,
        action="update",
        resource_type="multicast_domain",
        resource_id=str(row.id),
        resource_display=row.name,
        changed_fields=list(applied),
        new_value={
            "via": "ai_proposal",
            **{k: str(v)[:200] for k, v in applied.items()},
        },
    )
    await db.commit()
    await db.refresh(row)
    return {"id": str(row.id), "name": row.name, "updated_fields": list(applied)}


class DeleteMulticastDomainArgs(BaseModel):
    domain_id: uuid.UUID


async def _preview_delete_multicast_domain(
    db: AsyncSession, user: User, args: DeleteMulticastDomainArgs
) -> PreviewResult:
    from sqlalchemy import func  # noqa: PLC0415

    from app.models.multicast import MulticastDomain, MulticastGroup  # noqa: PLC0415

    row = await db.get(MulticastDomain, args.domain_id)
    if row is None:
        return PreviewResult(ok=False, detail=f"Multicast domain {args.domain_id} not found")
    n = (
        await db.execute(
            select(func.count(MulticastGroup.id)).where(MulticastGroup.domain_id == row.id)
        )
    ).scalar_one()
    note = (
        f" — {n} group(s) reference it and will have their domain link cleared (SET NULL)"
        if n
        else ""
    )
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=f"Delete multicast domain {row.name!r}{note}",
    )


async def _apply_delete_multicast_domain(
    db: AsyncSession, user: User, args: DeleteMulticastDomainArgs
) -> dict[str, Any]:
    _enforce_declared_gate(user, "delete_multicast_domain")
    from app.models.multicast import MulticastDomain  # noqa: PLC0415

    row = await db.get(MulticastDomain, args.domain_id)
    if row is None:
        raise ValueError(f"Multicast domain {args.domain_id} not found")
    name = row.name
    write_audit(
        db,
        user=user,
        action="delete",
        resource_type="multicast_domain",
        resource_id=str(row.id),
        resource_display=name,
        new_value={"via": "ai_proposal"},
    )
    await db.delete(row)
    await db.commit()
    return {"id": str(args.domain_id), "name": name, "deleted": True}


register(
    Operation(
        name="create_multicast_domain",
        description="Create a multicast PIM domain.",
        args_model=CreateMulticastDomainArgs,
        preview=_preview_create_multicast_domain,
        apply=_apply_create_multicast_domain,
        category="multicast",
        required_permission=("write", "multicast"),
    )
)
register(
    Operation(
        name="update_multicast_domain",
        description="Update a multicast PIM domain.",
        args_model=UpdateMulticastDomainArgs,
        preview=_preview_update_multicast_domain,
        apply=_apply_update_multicast_domain,
        category="multicast",
        required_permission=("write", "multicast"),
    )
)
register(
    Operation(
        name="delete_multicast_domain",
        description="Delete a multicast PIM domain (group links are cleared, not deleted).",
        args_model=DeleteMulticastDomainArgs,
        preview=_preview_delete_multicast_domain,
        apply=_apply_delete_multicast_domain,
        category="multicast",
        required_permission=("delete", "multicast"),
    )
)


# ══════════════════════════════════════════════════════════════════════
# DNSSEC sign / unsign (#49 / #127)
# ══════════════════════════════════════════════════════════════════════


class SignZoneDNSSECArgs(BaseModel):
    group_id: uuid.UUID
    zone_id: uuid.UUID
    policy_id: uuid.UUID | None = Field(
        default=None,
        description="DNSSEC policy to apply; omit to keep the current/default.",
    )


class UnsignZoneDNSSECArgs(BaseModel):
    group_id: uuid.UUID
    zone_id: uuid.UUID


async def _dnssec_lookup(
    db: AsyncSession, user: User, group_id: uuid.UUID, zone_id: uuid.UUID, op: str
) -> Any:
    """Fetch+gate the zone the way the DNS router does, translating its
    HTTPException into an operator-facing ValueError. The DNS router's
    sign/unsign endpoints are superadmin-only, so re-check that here —
    a proposal approval must not bypass the REST authorization.

    The driver gate applies only to the sign direction, matching REST
    (#811 review): unsign is ungated because clearing the flag on a group
    that could never have signed must stay possible — see the router's
    ``_flip_dnssec_off``.
    """
    _require_superadmin(user)
    from fastapi import HTTPException  # noqa: PLC0415

    from app.api.v1.dns import router as dns_router  # noqa: PLC0415

    try:
        zone = await dns_router._require_zone(group_id, zone_id, db)  # noqa: SLF001
        dns_router._reject_if_synthesised_zone(zone, op)  # noqa: SLF001
        if op == "dnssec_sign":
            await dns_router._check_driver_gated_operation(op, group_id, db)  # noqa: SLF001
    except HTTPException as exc:
        raise ValueError(str(exc.detail)) from exc
    return zone


async def _preview_sign_zone_dnssec(
    db: AsyncSession, user: User, args: SignZoneDNSSECArgs
) -> PreviewResult:
    try:
        zone = await _dnssec_lookup(db, user, args.group_id, args.zone_id, "dnssec_sign")
    except ValueError as exc:
        return PreviewResult(ok=False, detail=str(exc))
    pol = ""
    if args.policy_id is not None:
        pol = f" with policy {args.policy_id}"
        # #4623 — the same refusal the REST sign endpoint makes.
        msg = await dnssec_policy_support.set_policy_refusal(
            db, args.group_id, zone, args.policy_id
        )
        if msg:
            return PreviewResult(ok=False, detail=msg)
    # #6541 — the REST sign endpoint's refusal; apply meets it at flush.
    refusal = await signed_zone_ttl.signing_refusal(db, zone)
    if refusal is not None:
        return PreviewResult(ok=False, detail=refusal)
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=f"Enable DNSSEC signing on zone {zone.name}{pol} (propagates to live servers)",
    )


async def _apply_sign_zone_dnssec(
    db: AsyncSession, user: User, args: SignZoneDNSSECArgs
) -> dict[str, Any]:
    from app.core.agent_wake import dns_group_channel, publish_wake  # noqa: PLC0415
    from app.models.dns import DNSSECPolicy  # noqa: PLC0415
    from app.services.dns.record_ops import enqueue_dnssec_op  # noqa: PLC0415

    zone = await _dnssec_lookup(db, user, args.group_id, args.zone_id, "dnssec_sign")
    refusal = await signed_zone_ttl.signing_refusal(db, zone)
    if refusal is not None:
        raise ValueError(refusal)
    if args.policy_id is not None:
        pol = await db.get(DNSSECPolicy, args.policy_id)
        if pol is None:
            raise ValueError("DNSSEC policy not found")
        msg = await dnssec_policy_support.set_policy_refusal(
            db, args.group_id, zone, args.policy_id
        )
        if msg:
            raise ValueError(msg)
        zone.dnssec_policy_id = args.policy_id
    zone.dnssec_enabled = True
    await enqueue_dnssec_op(db, zone, "dnssec_sign")
    write_audit(
        db,
        user=user,
        action="dnssec_sign",
        resource_type="dns_zone",
        resource_id=str(zone.id),
        resource_display=zone.name,
        new_value={
            "via": "ai_proposal",
            "policy_id": str(args.policy_id) if args.policy_id else None,
        },
    )
    await db.commit()
    # The /ai router mounts without wake_publishing, so the buffered wake
    # never flushes here — publish directly, like _apply_create_dns_record.
    await publish_wake(dns_group_channel(zone.group_id))
    await db.refresh(zone)
    return {"id": str(zone.id), "name": zone.name, "dnssec_enabled": True}


async def _preview_unsign_zone_dnssec(
    db: AsyncSession, user: User, args: UnsignZoneDNSSECArgs
) -> PreviewResult:
    try:
        zone = await _dnssec_lookup(db, user, args.group_id, args.zone_id, "dnssec_unsign")
    except ValueError as exc:
        return PreviewResult(ok=False, detail=str(exc))
    ds = "; ".join(str(d) for d in zone.dnssec_ds_records or [])
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=(
            f"Disable DNSSEC on zone {zone.name} — clears keys + DS. {UNSIGN_ORDER} "
            "SpatiumDDI does not look at the parent. "
            + (f"DS records of the zone's keys: {ds}" if ds else "No DS records are reported.")
        ),
    )


async def _apply_unsign_zone_dnssec(
    db: AsyncSession, user: User, args: UnsignZoneDNSSECArgs
) -> dict[str, Any]:
    from app.api.v1.dns import router as dns_router  # noqa: PLC0415
    from app.core.agent_wake import dns_group_channel, publish_wake  # noqa: PLC0415

    zone = await _dnssec_lookup(db, user, args.group_id, args.zone_id, "dnssec_unsign")
    # Flag + DS/key cleanup + conditional enqueue, shared with the REST
    # unsign endpoint and the update-zone flip (#811 review).
    old_value = await dns_router._flip_dnssec_off(db, zone)  # noqa: SLF001
    write_audit(
        db,
        user=user,
        action="dnssec_unsign",
        resource_type="dns_zone",
        resource_id=str(zone.id),
        resource_display=zone.name,
        old_value=old_value,
        new_value={"via": "ai_proposal"},
    )
    await db.commit()
    # See _apply_sign_zone_dnssec — the /ai router has no wake_publishing.
    await publish_wake(dns_group_channel(zone.group_id))
    await db.refresh(zone)
    return {"id": str(zone.id), "name": zone.name, "dnssec_enabled": False}


register(
    Operation(
        name="sign_zone_dnssec",
        description="Enable DNSSEC signing on a DNS zone (BIND9 / PowerDNS).",
        args_model=SignZoneDNSSECArgs,
        preview=_preview_sign_zone_dnssec,
        apply=_apply_sign_zone_dnssec,
        category="dns",
        requires_superadmin=True,
    )
)
register(
    Operation(
        name="unsign_zone_dnssec",
        description="Disable DNSSEC signing on a DNS zone (clears keys + DS).",
        args_model=UnsignZoneDNSSECArgs,
        preview=_preview_unsign_zone_dnssec,
        apply=_apply_unsign_zone_dnssec,
        category="dns",
        requires_superadmin=True,
    )
)


# ── Dynamic-update ACLs (issue #641) ────────────────────────────────────────


class SetZoneUpdateAclEntry(BaseModel):
    match_kind: str = Field(description="'tsig_key' or 'ip'.")
    action: str = Field(
        default="grant",
        description="'grant' or 'deny'. 'deny' is BIND update-policy only (TSIG entries).",
    )
    ip_cidr: str | None = Field(default=None, description="Source IP/CIDR when match_kind='ip'.")
    tsig_key_id: uuid.UUID | None = Field(
        default=None, description="TSIG key UUID when match_kind='tsig_key'."
    )
    name_scope: str | None = Field(
        default=None,
        description=(
            "Fine-grained BIND update-policy ruletype (TSIG entries only): "
            "'zonesub' (whole zone), 'subdomain', 'name', 'wildcard', 'self', 'selfsub' (the key's own name and everything under it), 'selfwild' (everything under the key's own name, not the name itself). "
            "Omit for a coarse grant. Any entry using this forces the zone onto "
            "update-policy, which can't be combined with an ip entry."
        ),
    )
    name_pattern: str | None = Field(
        default=None,
        description="FQDN/subtree the grant applies to; required for subdomain/name/wildcard/self.",
    )
    record_types: list[str] | None = Field(
        default=None,
        description="Restrict the grant to these RR types (e.g. ['A','PTR']); null = all.",
    )


class SetZoneUpdateAclArgs(BaseModel):
    group_id: uuid.UUID
    zone_id: uuid.UUID
    dynamic_update_enabled: bool | None = Field(
        default=None,
        description="Optionally flip whether the zone accepts dynamic updates at all.",
    )
    windows_updates: Literal["allow", "refuse_all"] | None = Field(
        default=None,
        description=(
            "Windows DNS only, and only when the operator asks for it. 'refuse_all' sets "
            "the server's zone to None: the computers and domain controllers of the domain "
            "can no longer register their names in it. 'allow' lets updates in again. "
            "Leave unset otherwise; the server then keeps its own setting when updates "
            "are switched off."
        ),
    )
    entries: list[SetZoneUpdateAclEntry] = Field(
        default_factory=list,
        description="Full ordered ACL to set (replaces the existing one). Empty clears it.",
    )
    expected_version: str | None = Field(
        default=None,
        description=(
            "Leave unset. The proposal pins the ACL version current when it is "
            "proposed, and Approve is refused if the ACL has changed since."
        ),
    )


def _build_acl_replace(args: SetZoneUpdateAclArgs) -> Any:
    """Convert MCP args → the router's validated ZoneUpdateAclReplace.

    Raises ValueError (surfaced to the operator) on malformed entries —
    invalid CIDR, both/neither identity column, bad enum.
    """
    from pydantic import ValidationError  # noqa: PLC0415

    from app.api.v1.dns.router import (  # noqa: PLC0415
        UpdateAclEntryIn,
        ZoneUpdateAclReplace,
    )

    try:
        entries = [UpdateAclEntryIn(**e.model_dump()) for e in args.entries]
    except ValidationError as exc:
        raise ValueError(f"invalid ACL entry: {exc}") from exc
    return ZoneUpdateAclReplace(
        dynamic_update_enabled=args.dynamic_update_enabled,
        windows_updates=args.windows_updates,
        entries=entries,
        expected_version=args.expected_version,
    )


async def _preview_set_zone_update_acl(
    db: AsyncSession, user: User, args: SetZoneUpdateAclArgs
) -> PreviewResult:
    from fastapi import HTTPException  # noqa: PLC0415

    from app.api.v1.dns import router as dns_router  # noqa: PLC0415
    from app.drivers.dns import get_driver  # noqa: PLC0415
    from app.drivers.dns.base import UpdateAclEntry  # noqa: PLC0415

    _require_superadmin(user)
    try:
        zone = await dns_router._require_zone(args.group_id, args.zone_id, db)  # noqa: SLF001
        dns_router._reject_if_synthesised_zone(zone, "edit")  # noqa: SLF001
    except HTTPException as exc:
        return PreviewResult(ok=False, detail=str(exc.detail))
    try:
        body = _build_acl_replace(args)
    except ValueError as exc:
        return PreviewResult(ok=False, detail=str(exc))

    driver_names = await dns_router._group_driver_names(db, args.group_id)  # noqa: SLF001
    neutral = [
        UpdateAclEntry(
            match_kind=e.match_kind,
            action=e.action,
            ip_cidr=e.ip_cidr,
            tsig_key_name=None,
            name_scope=e.name_scope,
            name_pattern=e.name_pattern,
            record_types=tuple(e.record_types) if e.record_types else None,
        )
        for e in body.entries
    ]
    for name in driver_names:
        try:
            get_driver(name).validate_update_acl(zone.name, neutral)
        except ValueError as exc:
            return PreviewResult(ok=False, detail=f"{name}: {exc}")

    # #3381 — pin the ACL this proposal was previewed against. The args are
    # persisted after the preview, so Apply replaces only that ACL and refuses
    # (as the REST PUT answers 409) if anyone changed it in between.
    current = dns_router._acl_version(  # noqa: SLF001
        zone.dynamic_update_enabled,
        await dns_router._load_acl_out(db, zone.id),  # noqa: SLF001
    )
    if args.expected_version is None:
        args.expected_version = current
    elif args.expected_version != current:
        return PreviewResult(
            ok=False,
            detail="The zone's dynamic-update ACL has changed since this was read.",
        )

    flag = ""
    if body.dynamic_update_enabled is not None:
        flag = f", dynamic updates {'ON' if body.dynamic_update_enabled else 'OFF'}"
    if "windows_dns" in driver_names:
        if body.windows_updates == "refuse_all":
            flag += (
                ". The Windows DNS zone will REFUSE ALL dynamic updates: computers and "
                "domain controllers of the domain can no longer register their names in it"
            )
        elif body.dynamic_update_enabled is False:
            flag += " (the Windows DNS server keeps its own setting)"
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=(
            f"Set {len(body.entries)} dynamic-update ACL entr"
            f"{'y' if len(body.entries) == 1 else 'ies'} on zone {zone.name}{flag} "
            f"(driver: {', '.join(driver_names)})"
        ),
    )


async def _apply_set_zone_update_acl(
    db: AsyncSession, user: User, args: SetZoneUpdateAclArgs
) -> dict[str, Any]:
    from fastapi import HTTPException  # noqa: PLC0415

    from app.api.v1.dns import router as dns_router  # noqa: PLC0415
    from app.core.agent_wake import collect_wake, dns_group_channel  # noqa: PLC0415

    _require_superadmin(user)
    body = _build_acl_replace(args)
    # Translate every HTTPException from the DNS-router helpers into a
    # ValueError so the proposal-apply spine surfaces a clean rejection —
    # the zone may have been deleted (404) or turned synthetic (422) between
    # preview and apply.
    try:
        zone = await dns_router._require_zone(args.group_id, args.zone_id, db)  # noqa: SLF001
        dns_router._reject_if_synthesised_zone(zone, "edit")  # noqa: SLF001
        # #3381 — serialised with every other ACL writer, and refused if the
        # ACL moved since the proposal was previewed (its pinned version).
        await dns_router._lock_acl_and_check_version(  # noqa: SLF001
            db, zone, body.expected_version
        )
        was_enabled = zone.dynamic_update_enabled
        had_ip = any(
            e.match_kind == "ip"
            for e in await dns_router._load_acl_out(db, zone.id)  # noqa: SLF001
        )
        _driver_names, warnings = await dns_router._replace_update_acl_rows(  # noqa: SLF001
            db, args.group_id, zone, body
        )
    except HTTPException as exc:
        detail = exc.detail
        if isinstance(detail, dict) and detail.get("code") == "ACL_VERSION_CONFLICT":
            raise ValueError(
                "The zone's dynamic-update ACL has changed since this was proposed. "
                "Propose it again against the current ACL."
            ) from exc
        raise ValueError(str(detail)) from exc
    write_audit(
        db,
        user=user,
        action="update",
        resource_type="dns_zone",
        resource_id=str(zone.id),
        resource_display=f"{zone.name} dynamic-update ACL",
        new_value={
            "via": "ai_proposal",
            "entry_count": len(body.entries),
            **({"windows_updates": body.windows_updates} if body.windows_updates else {}),
        },
    )
    collect_wake(dns_group_channel(args.group_id))
    await db.commit()
    await db.refresh(zone)
    # Windows DNS is agentless — push the coarse zone enum over WinRM (#641).
    win_warnings = await dns_router._push_windows_dynamic_update(  # noqa: SLF001
        db,
        args.group_id,
        zone,
        zone.dynamic_update_enabled,
        any(e.match_kind == "ip" for e in body.entries),
        was_enabled=was_enabled,
        had_ip=had_ip,
        asked=body.windows_updates,
    )
    return {
        "id": str(zone.id),
        "name": zone.name,
        "dynamic_update_enabled": zone.dynamic_update_enabled,
        "entry_count": len(body.entries),
        "warnings": sorted(set(warnings + win_warnings)),
    }


register(
    Operation(
        name="set_zone_update_acl",
        description="Set a DNS zone's dynamic-update (RFC 2136) ACL — full replace.",
        args_model=SetZoneUpdateAclArgs,
        preview=_preview_set_zone_update_acl,
        apply=_apply_set_zone_update_acl,
        category="dns",
        requires_superadmin=True,
    )
)


# ══════════════════════════════════════════════════════════════════════
# DNS server-group options + DNSSEC trust anchors (#4429)
# ══════════════════════════════════════════════════════════════════════
#
# The REST twins are superadmin-only, and every refusal they make (per-driver
# gates, transport sanity, the #3560 / #3609 anchor rules) lives in helpers the
# route and these operations share, so a proposal is refused for what the PUT /
# POST / DELETE refuses and never stores a value the route would not.


def _http_detail(exc: Any) -> str:
    detail = exc.detail
    if isinstance(detail, dict):
        return str(detail.get("message") or detail)
    return str(detail)


class UpdateDnsGroupOptionsArgs(_ServerOptionsUpdate):
    """The REST ``PUT /dns/groups/{id}/options`` body plus the group.

    Only the fields that are set change. A field whose "unset" is a real value
    (the RRL / client limits, the TLS certificate, the upstream TLS hostname)
    goes in ``clear`` to return to its default.
    """

    group_id: uuid.UUID
    clear: list[str] = Field(
        default_factory=list,
        description=(
            "Nullable options to clear back to their default: "
            + ", ".join(_NULLABLE_OPTION_FIELDS)
            + "."
        ),
    )


def _options_body(args: UpdateDnsGroupOptionsArgs) -> Any:
    """The router's validated body. The persisted args hold every field with
    None for unset, so null means "leave alone" here and ``clear`` is the only
    way to ask for a clear, which survives the proposal's round-trip."""
    bad = sorted(set(args.clear) - set(_NULLABLE_OPTION_FIELDS))
    if bad:
        raise ValueError(
            f"cannot clear {', '.join(bad)}; clearable: {list(_NULLABLE_OPTION_FIELDS)}"
        )
    data = args.model_dump(exclude_none=True, exclude={"group_id", "clear"})
    data.update(dict.fromkeys(args.clear))
    return _ServerOptionsUpdate(**data)


async def _preview_update_dns_group_options(
    db: AsyncSession, user: User, args: UpdateDnsGroupOptionsArgs
) -> PreviewResult:
    from fastapi import HTTPException  # noqa: PLC0415

    from app.api.v1.dns import router as dns_router  # noqa: PLC0415

    if (blocked := _superadmin_preview_block(user)) is not None:
        return blocked
    try:
        body = _options_body(args)
    except ValueError as exc:
        return PreviewResult(ok=False, detail=str(exc))
    # Stage inside a savepoint and roll it back: the preview runs the PUT's own
    # checks, including the ones that need the merged row, and keeps nothing.
    nested = await db.begin_nested()
    try:
        _opts, changes, before = await dns_router._stage_options_update(  # noqa: SLF001
            args.group_id, body, db
        )
        summary = ", ".join(f"{k}: {before.get(k)!r} -> {v!r}" for k, v in sorted(changes.items()))
    except HTTPException as exc:
        return PreviewResult(ok=False, detail=_http_detail(exc))
    finally:
        await nested.rollback()
    if not changes:
        return PreviewResult(ok=False, detail="No option is set; nothing to change.")
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=f"Update DNS server-group options for group {args.group_id}: {summary}",
    )


async def _apply_update_dns_group_options(
    db: AsyncSession, user: User, args: UpdateDnsGroupOptionsArgs
) -> dict[str, Any]:
    from fastapi import HTTPException  # noqa: PLC0415

    from app.api.v1.dns import router as dns_router  # noqa: PLC0415
    from app.core.agent_wake import collect_wake, dns_group_channel  # noqa: PLC0415

    _require_superadmin(user)
    body = _options_body(args)
    try:
        opts, changes, _before = await dns_router._stage_options_update(  # noqa: SLF001
            args.group_id, body, db
        )
    except HTTPException as exc:
        raise ValueError(_http_detail(exc)) from exc
    write_audit(
        db,
        user=user,
        action="update",
        resource_type="dns_server_options",
        resource_id=str(opts.id),
        resource_display=f"options for group {args.group_id}",
        new_value={"via": "ai_proposal", "changed_fields": sorted(changes)},
    )
    collect_wake(dns_group_channel(args.group_id))
    if any(f in changes for f in _ENCRYPTED_LISTENER_OPTION_FIELDS):
        await dns_router._collect_appliance_wakes_for_dns_group(db, args.group_id)  # noqa: SLF001
    await db.commit()
    return {"group_id": str(args.group_id), "changed_fields": sorted(changes)}


register(
    Operation(
        name="update_dns_group_options",
        description="Update a DNS server group's options (ACLs, forwarders, transports, RRL).",
        args_model=UpdateDnsGroupOptionsArgs,
        preview=_preview_update_dns_group_options,
        apply=_apply_update_dns_group_options,
        category="dns",
        requires_superadmin=True,
    )
)


class AddDnsTrustAnchorArgs(_TrustAnchorCreate):
    """The REST ``POST /dns/groups/{id}/options/trust-anchors`` body plus the group."""

    group_id: uuid.UUID


async def _preview_add_dns_trust_anchor(
    db: AsyncSession, user: User, args: AddDnsTrustAnchorArgs
) -> PreviewResult:
    from fastapi import HTTPException  # noqa: PLC0415

    from app.api.v1.dns import router as dns_router  # noqa: PLC0415

    if (blocked := _superadmin_preview_block(user)) is not None:
        return blocked
    try:
        await dns_router._check_trust_anchor_add(  # noqa: SLF001
            args.group_id, _TrustAnchorCreate(**args.model_dump(exclude={"group_id"})), db
        )
    except HTTPException as exc:
        return PreviewResult(ok=False, detail=_http_detail(exc))
    kind = "initial-key" if args.is_initial_key else "static-key"
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=(
            f"Add {kind} trust anchor {args.zone_name} (key tag {args.key_tag}, "
            f"algorithm {args.algorithm}) to DNS group {args.group_id}"
        ),
    )


async def _apply_add_dns_trust_anchor(
    db: AsyncSession, user: User, args: AddDnsTrustAnchorArgs
) -> dict[str, Any]:
    from fastapi import HTTPException  # noqa: PLC0415

    from app.api.v1.dns import router as dns_router  # noqa: PLC0415

    _require_superadmin(user)
    try:
        anchor = await dns_router._stage_trust_anchor_add(  # noqa: SLF001
            args.group_id,
            _TrustAnchorCreate(**args.model_dump(exclude={"group_id"})),
            db,
            user,
        )
    except HTTPException as exc:
        raise ValueError(_http_detail(exc)) from exc
    await db.commit()
    return {
        "id": str(anchor.id),
        "group_id": str(args.group_id),
        "zone_name": anchor.zone_name,
        "key_tag": anchor.key_tag,
    }


register(
    Operation(
        name="add_dns_trust_anchor",
        description="Add a DNSSEC trust anchor to a DNS server group (BIND9).",
        args_model=AddDnsTrustAnchorArgs,
        preview=_preview_add_dns_trust_anchor,
        apply=_apply_add_dns_trust_anchor,
        category="dns",
        requires_superadmin=True,
    )
)


class DeleteDnsTrustAnchorArgs(BaseModel):
    group_id: uuid.UUID
    anchor_id: uuid.UUID


async def _preview_delete_dns_trust_anchor(
    db: AsyncSession, user: User, args: DeleteDnsTrustAnchorArgs
) -> PreviewResult:
    from fastapi import HTTPException  # noqa: PLC0415

    from app.api.v1.dns import router as dns_router  # noqa: PLC0415

    if (blocked := _superadmin_preview_block(user)) is not None:
        return blocked
    try:
        anchor = await dns_router._load_deletable_trust_anchor(  # noqa: SLF001
            args.group_id, args.anchor_id, db
        )
    except HTTPException as exc:
        return PreviewResult(ok=False, detail=_http_detail(exc))
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=(
            f"Delete trust anchor {anchor.zone_name} (key tag {anchor.key_tag}) "
            f"from DNS group {args.group_id}"
        ),
    )


async def _apply_delete_dns_trust_anchor(
    db: AsyncSession, user: User, args: DeleteDnsTrustAnchorArgs
) -> dict[str, Any]:
    from fastapi import HTTPException  # noqa: PLC0415

    from app.api.v1.dns import router as dns_router  # noqa: PLC0415

    _require_superadmin(user)
    try:
        anchor = await dns_router._stage_trust_anchor_delete(  # noqa: SLF001
            args.group_id, args.anchor_id, db, user
        )
    except HTTPException as exc:
        raise ValueError(_http_detail(exc)) from exc
    await db.commit()
    return {"id": str(args.anchor_id), "zone_name": anchor.zone_name, "deleted": True}


register(
    Operation(
        name="delete_dns_trust_anchor",
        description="Delete a DNSSEC trust anchor from a DNS server group.",
        args_model=DeleteDnsTrustAnchorArgs,
        preview=_preview_delete_dns_trust_anchor,
        apply=_apply_delete_dns_trust_anchor,
        category="dns",
        requires_superadmin=True,
    )
)


# ══════════════════════════════════════════════════════════════════════
# SNMP / NTP appliance host config (#153 / #154)
# ══════════════════════════════════════════════════════════════════════

_SNMP_VERSIONS = frozenset({"v2c", "v3"})
_NTP_SOURCE_MODES = frozenset({"pool", "servers", "mixed"})
_SYSLOG_PROTOCOLS = frozenset({"udp", "tcp", "tls"})
_SYSLOG_FORMATS = frozenset({"rfc5424", "rfc3164", "json"})


class UpdateSNMPSettingsArgs(BaseModel):
    enabled: bool
    version: str = Field(default="v2c", description="v2c or v3.")
    community: str | None = Field(
        default=None, description="v2c community string (stored Fernet-encrypted)."
    )
    allowed_sources: list[str] | None = Field(
        default=None, description="Source CIDR allow-list for snmpd."
    )
    sys_contact: str | None = None
    sys_location: str | None = None

    # The same checks ``PUT /settings`` applies: every one of these values is
    # written into a line of snmpd.conf, which ends a directive at the
    # newline.
    @field_validator("sys_contact", "sys_location")
    @classmethod
    def _valid_sys_text(cls, v: str | None, info: ValidationInfo) -> str | None:
        if v is None:
            return None
        return reject_control_chars(v, info.field_name or "value")

    @field_validator("community")
    @classmethod
    def _valid_community(cls, v: str | None) -> str | None:
        if v and (has_control_chars(v) or any(c.isspace() for c in v)):
            raise ValueError("community must not contain whitespace or control characters")
        return v

    @field_validator("allowed_sources")
    @classmethod
    def _valid_sources(cls, v: list[str] | None) -> list[str] | None:
        return _canonical_networks(v)


def _canonical_networks(v: list[str] | None) -> list[str] | None:
    """Canonical network strings for a source list; ``ValueError`` on an
    entry that is not a network. Empty entries are dropped."""
    if v is None:
        return None
    out: list[str] = []
    for raw in v:
        s = str(raw).strip()
        if not s:
            continue
        try:
            out.append(str(parse_network(s)))
        except ValueError as exc:
            raise ValueError(f"invalid CIDR or host: {raw!r} ({exc})") from exc
    return out


async def _preview_update_snmp_settings(
    db: AsyncSession, user: User, args: UpdateSNMPSettingsArgs
) -> PreviewResult:
    if (block := _superadmin_preview_block(user)) is not None:
        return block
    if args.version not in _SNMP_VERSIONS:
        return PreviewResult(ok=False, detail=f"version must be one of {sorted(_SNMP_VERSIONS)}")
    bits = [f"enabled={args.enabled}", f"version={args.version}"]
    if args.community is not None:
        bits.append("community=<set>")
    if args.allowed_sources is not None:
        bits.append(f"allowed_sources={args.allowed_sources}")
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text="Update SNMP host config: " + ", ".join(bits),
    )


async def _apply_update_snmp_settings(
    db: AsyncSession, user: User, args: UpdateSNMPSettingsArgs
) -> dict[str, Any]:
    _require_superadmin(user)
    if args.version not in _SNMP_VERSIONS:
        raise ValueError(f"version must be one of {sorted(_SNMP_VERSIONS)}")
    from app.api.v1.settings.router import _get_or_create  # noqa: PLC0415
    from app.core.crypto import encrypt_str  # noqa: PLC0415
    from app.core.demo_mode import forbid_in_demo_mode  # noqa: PLC0415

    forbid_in_demo_mode("Platform settings updates are disabled")
    settings = await _get_or_create(db)
    settings.snmp_enabled = args.enabled
    settings.snmp_version = args.version
    if args.community is not None:
        settings.snmp_community_encrypted = encrypt_str(args.community) if args.community else None
    if args.allowed_sources is not None:
        settings.snmp_allowed_sources = args.allowed_sources
    if args.sys_contact is not None:
        settings.snmp_sys_contact = args.sys_contact
    if args.sys_location is not None:
        settings.snmp_sys_location = args.sys_location
    write_audit(
        db,
        user=user,
        action="update",
        resource_type="platform_settings",
        resource_id="snmp",
        resource_display="SNMP host config",
        new_value={
            "via": "ai_proposal",
            "enabled": args.enabled,
            "version": args.version,
        },
    )
    await db.commit()
    return {"snmp_enabled": args.enabled, "snmp_version": args.version}


class UpdateNTPSettingsArgs(BaseModel):
    source_mode: str = Field(description="pool / servers / mixed.")
    pool_servers: list[str] | None = None
    allow_clients: bool | None = None
    allow_client_networks: list[str] | None = None

    # The same checks ``PUT /settings`` applies: each value is written into
    # a line of chrony.conf.
    @field_validator("pool_servers")
    @classmethod
    def _valid_pool_servers(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        out: list[str] = []
        for raw in v:
            s = str(raw).strip()
            if not s:
                continue
            if has_control_chars(s) or any(c.isspace() for c in s):
                raise ValueError(
                    f"pool hostname may not contain whitespace or control characters: {raw!r}"
                )
            out.append(s)
        return out

    @field_validator("allow_client_networks")
    @classmethod
    def _valid_allow_networks(cls, v: list[str] | None) -> list[str] | None:
        return _canonical_networks(v)


async def _preview_update_ntp_settings(
    db: AsyncSession, user: User, args: UpdateNTPSettingsArgs
) -> PreviewResult:
    if (block := _superadmin_preview_block(user)) is not None:
        return block
    if args.source_mode not in _NTP_SOURCE_MODES:
        return PreviewResult(
            ok=False, detail=f"source_mode must be one of {sorted(_NTP_SOURCE_MODES)}"
        )
    bits = [f"source_mode={args.source_mode}"]
    if args.pool_servers is not None:
        bits.append(f"pool_servers={args.pool_servers}")
    if args.allow_clients is not None:
        bits.append(f"allow_clients={args.allow_clients}")
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text="Update NTP host config: " + ", ".join(bits),
    )


async def _apply_update_ntp_settings(
    db: AsyncSession, user: User, args: UpdateNTPSettingsArgs
) -> dict[str, Any]:
    _require_superadmin(user)
    if args.source_mode not in _NTP_SOURCE_MODES:
        raise ValueError(f"source_mode must be one of {sorted(_NTP_SOURCE_MODES)}")
    from app.api.v1.settings.router import _get_or_create  # noqa: PLC0415
    from app.core.demo_mode import forbid_in_demo_mode  # noqa: PLC0415

    forbid_in_demo_mode("Platform settings updates are disabled")
    settings = await _get_or_create(db)
    settings.ntp_source_mode = args.source_mode
    if args.pool_servers is not None:
        settings.ntp_pool_servers = args.pool_servers
    if args.allow_clients is not None:
        settings.ntp_allow_clients = args.allow_clients
    if args.allow_client_networks is not None:
        settings.ntp_allow_client_networks = args.allow_client_networks
    write_audit(
        db,
        user=user,
        action="update",
        resource_type="platform_settings",
        resource_id="ntp",
        resource_display="NTP host config",
        new_value={"via": "ai_proposal", "source_mode": args.source_mode},
    )
    await db.commit()
    return {"ntp_source_mode": args.source_mode}


register(
    Operation(
        name="update_snmp_settings",
        description="Update appliance SNMP host config (superadmin).",
        args_model=UpdateSNMPSettingsArgs,
        preview=_preview_update_snmp_settings,
        apply=_apply_update_snmp_settings,
        category="admin",
        requires_superadmin=True,
    )
)
register(
    Operation(
        name="update_ntp_settings",
        description="Update appliance NTP / chrony host config (superadmin).",
        args_model=UpdateNTPSettingsArgs,
        preview=_preview_update_ntp_settings,
        apply=_apply_update_ntp_settings,
        category="admin",
        requires_superadmin=True,
    )
)


class SyslogTargetArg(BaseModel):
    host: str
    port: int = 514
    protocol: str = Field(default="udp", description="udp / tcp / tls.")
    format: str = Field(default="rfc5424", description="rfc5424 / rfc3164 / json.")
    ca_cert_pem: str | None = Field(
        default=None,
        description="CA PEM for TLS targets (stored Fernet-encrypted). Required when protocol=tls.",
    )

    @field_validator("host")
    @classmethod
    def _valid_host(cls, v: str) -> str:
        # Strict charset shared with the REST PUT path — the host is
        # interpolated into a quoted RainerScript ``target="..."`` param
        # in the root-owned rsyslog config, so a value with a double-
        # quote / backslash / whitespace / control char must be rejected
        # before it can inject action params.
        return validate_syslog_host(v)


class UpdateSyslogSettingsArgs(BaseModel):
    enabled: bool
    targets: list[SyslogTargetArg] | None = Field(
        default=None, description="Full replacement list of forward destinations."
    )
    filter: str | None = Field(default=None, description="rsyslog selector, e.g. '*.*'.")
    buffer_disk: bool | None = None

    @field_validator("filter")
    @classmethod
    def _valid_filter(cls, v: str | None) -> str | None:
        # Same selector-charset validation the REST PUT applies — the
        # filter is rendered straight into the root-owned conf body, so a
        # newline / directive char would inject without this guard.
        return validate_syslog_filter(v)


def _validate_syslog_targets(targets: list[SyslogTargetArg]) -> str | None:
    """Return an operator-facing error string, or None when valid.

    Note the strict host charset is enforced by ``SyslogTargetArg``'s
    field validator (shared with the REST path) before this ever runs;
    here we re-assert non-emptiness defensively + cover the port /
    protocol / format / TLS-CA rules that aren't field-level."""
    for t in targets:
        try:
            validate_syslog_host(t.host)
        except ValueError as exc:
            return str(exc)
        if not (1 <= t.port <= 65535):
            return f"port {t.port} out of range (1-65535)"
        if t.protocol not in _SYSLOG_PROTOCOLS:
            return f"protocol must be one of {sorted(_SYSLOG_PROTOCOLS)}"
        if t.format not in _SYSLOG_FORMATS:
            return f"format must be one of {sorted(_SYSLOG_FORMATS)}"
        if t.protocol == "tls" and not (t.ca_cert_pem or "").strip():
            return f"target {t.host}:{t.port} uses TLS but has no ca_cert_pem"
    return None


async def _preview_update_syslog_settings(
    db: AsyncSession, user: User, args: UpdateSyslogSettingsArgs
) -> PreviewResult:
    if (block := _superadmin_preview_block(user)) is not None:
        return block
    if args.targets is not None and (err := _validate_syslog_targets(args.targets)) is not None:
        return PreviewResult(ok=False, detail=err)
    bits = [f"enabled={args.enabled}"]
    if args.targets is not None:
        bits.append(
            "targets=[" + ", ".join(f"{t.host}:{t.port}/{t.protocol}" for t in args.targets) + "]"
        )
    if args.filter is not None:
        bits.append(f"filter={args.filter!r}")
    if args.buffer_disk is not None:
        bits.append(f"buffer_disk={args.buffer_disk}")
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text="Update syslog forwarding: " + ", ".join(bits),
    )


async def _apply_update_syslog_settings(
    db: AsyncSession, user: User, args: UpdateSyslogSettingsArgs
) -> dict[str, Any]:
    _require_superadmin(user)
    if args.targets is not None and (err := _validate_syslog_targets(args.targets)) is not None:
        raise ValueError(err)
    from app.api.v1.settings.router import _get_or_create  # noqa: PLC0415
    from app.core.crypto import encrypt_str  # noqa: PLC0415
    from app.core.demo_mode import forbid_in_demo_mode  # noqa: PLC0415

    forbid_in_demo_mode("Platform settings updates are disabled")
    settings = await _get_or_create(db)
    settings.syslog_enabled = args.enabled
    if args.targets is not None:
        # Encrypt each TLS target's CA PEM at rest (URL-safe-base64 string
        # so the JSONB column stays JSON-friendly). Non-TLS targets carry
        # no CA. Full-replacement semantics — the chat can't do the
        # leave-alone merge the REST PUT does, so the model must supply
        # the complete list including any CA PEM it wants kept.
        new_targets: list[dict[str, Any]] = []
        for t in args.targets:
            ca_enc = (
                encrypt_str(t.ca_cert_pem).decode("ascii")
                if t.protocol == "tls" and t.ca_cert_pem
                else None
            )
            new_targets.append(
                {
                    "host": t.host,
                    "port": t.port,
                    "protocol": t.protocol,
                    "format": t.format,
                    "ca_cert_pem": ca_enc,
                }
            )
        settings.syslog_targets = new_targets
    if args.filter is not None:
        settings.syslog_filter = args.filter
    if args.buffer_disk is not None:
        settings.syslog_buffer_disk = args.buffer_disk
    write_audit(
        db,
        user=user,
        action="update",
        resource_type="platform_settings",
        resource_id="syslog",
        resource_display="Syslog forwarding",
        new_value={
            "via": "ai_proposal",
            "enabled": args.enabled,
            "target_count": len(args.targets) if args.targets is not None else None,
        },
    )
    await db.commit()
    return {"syslog_enabled": args.enabled}


register(
    Operation(
        name="update_syslog_settings",
        description="Update appliance rsyslog forwarding host config (superadmin).",
        args_model=UpdateSyslogSettingsArgs,
        preview=_preview_update_syslog_settings,
        apply=_apply_update_syslog_settings,
        category="admin",
        requires_superadmin=True,
    )
)


# ══════════════════════════════════════════════════════════════════════
# Maintenance mode (#57): superadmin only
# ══════════════════════════════════════════════════════════════════════
#
# The Copilot's one way to flip the platform-wide read-only switch (#3415):
# ``propose_set_maintenance_mode`` stages this, and the operator's Apply
# runs it. The apply does what ``PUT /settings`` does for the two
# maintenance fields (``app/api/v1/settings/router.py``): superadmin only,
# the window's start stamped or cleared by the server, an audit row for a
# flip or a reworded banner, and the middleware's cached state dropped once
# the change is committed.


class SetMaintenanceModeArgs(BaseModel):
    enabled: bool = Field(
        description="Desired state: true puts the whole platform read-only, false lifts it."
    )
    message: str | None = Field(
        default=None,
        description=(
            "Optional banner / 503-body message shown to operators while the "
            "window is active. Omit to leave the existing message unchanged. "
            "Max 500 characters."
        ),
    )

    @field_validator("message")
    @classmethod
    def _message_fits(cls, v: str | None) -> str | None:
        # The column is VARCHAR(500); PUT /settings refuses a longer banner too.
        if v is not None and len(v) > 500:
            raise ValueError("message must be 500 characters or fewer")
        return v


async def _preview_set_maintenance_mode(
    db: AsyncSession, user: User, args: SetMaintenanceModeArgs
) -> PreviewResult:
    if (block := _superadmin_preview_block(user)) is not None:
        return block
    enabled, _, _ = await maintenance_mode.get_maintenance_state(db)
    if args.enabled:
        text = (
            "Turn maintenance mode ON: the whole platform goes read-only, and every "
            "mutating request answers 503 except a superadmin's and the exempt "
            "sign-in, settings, health and agent paths."
        )
    else:
        text = "Turn maintenance mode OFF: the platform becomes fully writable again."
    if enabled == args.enabled:
        text += f" It is already {'on' if enabled else 'off'}."
    if args.message is not None:
        text += f" Banner message: {_clip(args.message)!r}."
    return PreviewResult(ok=True, detail="ready", preview_text=text)


async def _apply_set_maintenance_mode(
    db: AsyncSession, user: User, args: SetMaintenanceModeArgs
) -> dict[str, Any]:
    _require_superadmin(user)
    from app.api.v1.settings.router import _get_or_create  # noqa: PLC0415
    from app.core.demo_mode import forbid_in_demo_mode  # noqa: PLC0415

    forbid_in_demo_mode("Platform settings updates are disabled")
    settings = await _get_or_create(db)
    prev_enabled = bool(settings.maintenance_mode_enabled)
    prev_message = settings.maintenance_message or ""
    settings.maintenance_mode_enabled = args.enabled
    if args.message is not None:
        settings.maintenance_message = args.message
    message = settings.maintenance_message or ""
    flipped = args.enabled != prev_enabled
    action: str | None = None
    if flipped:
        settings.maintenance_started_at = datetime.now(UTC) if args.enabled else None
        action = "maintenance_mode.enabled" if args.enabled else "maintenance_mode.disabled"
    elif message != prev_message:
        # A reworded banner is an operator-visible change too (non-negotiable #4).
        action = "maintenance_mode.message_changed"
    if action is not None:
        write_audit(
            db,
            user=user,
            action=action,
            resource_type="platform_settings",
            resource_id="maintenance",
            resource_display="Maintenance mode",
            new_value={"enabled": args.enabled, "message": message, "via": "ai_proposal"},
        )
    started_at = settings.maintenance_started_at
    out = {
        "enabled": args.enabled,
        "message": message,
        "started_at": started_at.isoformat() if started_at else None,
        "changed": flipped,
    }
    await db.commit()
    maintenance_mode.invalidate_cache()
    return out


register(
    Operation(
        name="set_maintenance_mode",
        description="Turn system-wide maintenance mode on or off (superadmin).",
        args_model=SetMaintenanceModeArgs,
        preview=_preview_set_maintenance_mode,
        apply=_apply_set_maintenance_mode,
        category="ops",
        requires_superadmin=True,
    )
)


# ══════════════════════════════════════════════════════════════════════
# DNS / DHCP config import (commit) — live-pull sources only (#128 / #129)
# ══════════════════════════════════════════════════════════════════════
#
# File-upload sources (BIND9 archive, Kea/ISC config) can't be driven
# from chat — you can't paste a tarball — so these tools restrict to the
# live-pull sources (Windows DNS / PowerDNS for DNS; Windows DHCP for
# DHCP). The Operation does the pull + commit in one apply(); the
# preview shows the would-import counts.


class CommitDNSImportArgs(BaseModel):
    source: Literal["windows_dns", "powerdns"] = Field(
        description="Live-pull source. File uploads (bind9) must use the UI."
    )
    target_group_id: uuid.UUID
    server_id: uuid.UUID | None = Field(
        default=None, description="DNS server row (required for windows_dns)."
    )
    api_url: str | None = Field(default=None, description="PowerDNS API URL (powerdns).")
    api_key: str | None = Field(default=None, description="PowerDNS API key (powerdns).")
    server_name: str = "localhost"
    target_view_id: uuid.UUID | None = None
    apex_ns_policy: Literal["keep", "replace"] = Field(
        default="keep",
        description=(
            "'replace' swaps an imported apex NS that names a host outside the "
            "target group (the source server's own name) for the group's own "
            "servers; 'keep' imports it as is. The preview lists the affected "
            "zones under foreign_apex_ns (#1892)."
        ),
    )


async def _dns_import_pull(db: AsyncSession, args: CommitDNSImportArgs) -> Any:
    """Live-pull the source into an ImportPreview + attach conflicts.
    Raises ValueError with operator-facing text on any failure."""
    from app.services.dns_import import (  # noqa: PLC0415
        PowerDNSImportError,
        WindowsDNSImportError,
        detect_conflicts,
        parse_powerdns_server,
        parse_windows_dns_server,
    )

    if args.source == "windows_dns":
        if args.server_id is None:
            raise ValueError("server_id is required for the windows_dns source")
        from app.models.dns import DNSServer  # noqa: PLC0415

        server = (
            await db.execute(select(DNSServer).where(DNSServer.id == args.server_id))
        ).scalar_one_or_none()
        if server is None:
            raise ValueError(f"DNS server {args.server_id} not found")
        if server.driver != "windows_dns":
            raise ValueError(f"Server {server.name!r} is driver {server.driver!r}, not windows_dns")
        if not server.credentials_encrypted:
            raise ValueError(f"Server {server.name!r} has no WinRM credentials configured")
        try:
            preview = await parse_windows_dns_server(server)
        except WindowsDNSImportError as exc:
            raise ValueError(str(exc)) from exc
    else:  # powerdns
        if not args.api_url or not args.api_key:
            raise ValueError("api_url and api_key are required for the powerdns source")
        try:
            preview = await parse_powerdns_server(
                api_url=args.api_url, api_key=args.api_key, server_name=args.server_name
            )
        except PowerDNSImportError as exc:
            raise ValueError(str(exc)) from exc

    zone_names = [(z.name if z.name.endswith(".") else z.name + ".").lower() for z in preview.zones]
    preview.conflicts = await detect_conflicts(
        db,
        zone_names=zone_names,
        target_group_id=args.target_group_id,
        target_view_id=args.target_view_id,
    )
    from app.services.dns_import.apex_ns import annotate_apex_ns  # noqa: PLC0415
    from app.services.dns_import.cname_check import annotate_cname_conflicts  # noqa: PLC0415

    await annotate_apex_ns(db, preview, args.target_group_id)
    annotate_cname_conflicts(preview)
    return preview


def _dns_preview_text(preview: Any, apex_ns_policy: str = "keep") -> str:
    conflicts = len(preview.conflicts)
    foreign = sum(1 for z in preview.zones if z.foreign_apex_ns)
    apex = ""
    if foreign:
        apex = f"; {foreign} zone(s) have an apex NS outside the target group, which will be " + (
            "REPLACED by the group's servers"
            if apex_ns_policy == "replace"
            else "KEPT (the zone stays delegated to the source)"
        )
    from app.services.dns_import.cname_check import count_cname_warnings  # noqa: PLC0415

    # #2089 — records the commit will not store under the CNAME rule.
    unsafe = count_cname_warnings(preview.warnings)
    return (
        f"Import {len(preview.zones)} zone(s) / {preview.total_records} record(s) from "
        f"{preview.source}"
        + (f"; {conflicts} conflict(s) will be SKIPPED" if conflicts else "")
        + apex
        + (
            f"; {unsafe} record(s) will NOT be imported (a CNAME beside other data, "
            "or at the zone apex, or a name BIND check-names refuses)"
            if unsafe
            else ""
        )
    )


async def _preview_commit_dns_import(
    db: AsyncSession, user: User, args: CommitDNSImportArgs
) -> PreviewResult:
    if (block := _superadmin_preview_block(user)) is not None:
        return block
    try:
        preview = await _dns_import_pull(db, args)
    except ValueError as exc:
        return PreviewResult(ok=False, detail=str(exc))
    if not preview.zones:
        return PreviewResult(ok=False, detail="No zones found to import from the source")
    return PreviewResult(
        ok=True, detail="ready", preview_text=_dns_preview_text(preview, args.apex_ns_policy)
    )


async def _apply_commit_dns_import(
    db: AsyncSession, user: User, args: CommitDNSImportArgs
) -> dict[str, Any]:
    _require_superadmin(user)
    from app.services.dns_import import commit_import  # noqa: PLC0415

    preview = await _dns_import_pull(db, args)
    if not preview.zones:
        raise ValueError("No zones found to import from the source")
    result = await commit_import(
        db,
        preview=preview,
        target_group_id=args.target_group_id,
        target_view_id=args.target_view_id,
        conflict_actions={},
        current_user=user,
        apex_ns_policy=args.apex_ns_policy,
    )
    return {
        "zones_created": result.total_zones_created,
        "zones_skipped": result.total_zones_skipped,
        "zones_failed": result.total_zones_failed,
        "records_created": result.total_records_created,
        # #2089 — records dropped rather than stored, each with its reason.
        "records_skipped": sum(len(z.skipped_records) for z in result.zones),
        "warnings": list(result.warnings)[:20],
    }


class CommitDHCPImportArgs(BaseModel):
    source: Literal["windows_dhcp"] = Field(
        description="Live-pull source. File uploads (kea / isc) must use the UI."
    )
    server_id: uuid.UUID = Field(description="DHCP server row to pull from.")
    target_group_id: uuid.UUID
    ipam_space_id: uuid.UUID | None = Field(
        default=None,
        description="IP space for subnet auto-create (with ipam_block_id).",
    )
    ipam_block_id: uuid.UUID | None = None


async def _dhcp_import_pull(db: AsyncSession, args: CommitDHCPImportArgs) -> Any:
    from app.models.dhcp import DHCPServer  # noqa: PLC0415
    from app.services.dhcp_import import (  # noqa: PLC0415
        WindowsDHCPImportError,
        detect_conflicts,
        leave_out_server_options,
        parse_windows_dhcp_server,
    )

    server = (
        await db.execute(select(DHCPServer).where(DHCPServer.id == args.server_id))
    ).scalar_one_or_none()
    if server is None:
        raise ValueError(f"DHCP server {args.server_id} not found")
    if server.driver != "windows_dhcp":
        raise ValueError(f"Server {server.name!r} is driver {server.driver!r}, not windows_dhcp")
    if not server.credentials_encrypted:
        raise ValueError(f"Server {server.name!r} has no Windows credentials configured")
    try:
        preview = await parse_windows_dhcp_server(server)
    except WindowsDHCPImportError as exc:
        raise ValueError(str(exc)) from exc
    preview.conflicts = await detect_conflicts(
        db,
        scope_cidrs=[s.subnet_cidr for s in preview.scopes],
        target_group_id=args.target_group_id,
        ipam_space_id=args.ipam_space_id,
    )
    preview.warnings.extend(
        await leave_out_server_options(db, preview, target_group_id=args.target_group_id)
    )
    return preview


def _dhcp_preview_text(preview: Any, *, keeps_state: bool = False) -> str:
    return (
        f"Import {len(preview.scopes)} scope(s) / {preview.total_pools} pool(s) / "
        f"{preview.total_reservations} reservation(s) from {preview.source}"
        + (
            " into the group this server is in. Each scope is imported enabled or "
            "disabled as Windows has it."
            if keeps_state
            # #6197 — this path does not enable them: Windows is still serving.
            else ". New scopes are imported disabled; an operator enables each one once the "
            "source server has stopped answering for it, or uses the guided Windows cutover."
        )
        # #6987 — what the pull could not read or did not copy is said here too.
        + "".join(f" {warning}" for warning in preview.warnings)
    )


async def _preview_commit_dhcp_import(
    db: AsyncSession, user: User, args: CommitDHCPImportArgs
) -> PreviewResult:
    if (block := _superadmin_preview_block(user)) is not None:
        return block
    try:
        preview = await _dhcp_import_pull(db, args)
    except ValueError as exc:
        return PreviewResult(ok=False, detail=str(exc))
    if not preview.scopes:
        return PreviewResult(ok=False, detail="No scopes found to import from the source")
    from app.services.dhcp_import import windows_group_keeps_state  # noqa: PLC0415

    keeps_state = await windows_group_keeps_state(db, args.target_group_id, args.server_id)
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=_dhcp_preview_text(preview, keeps_state=keeps_state),
    )


async def _apply_commit_dhcp_import(
    db: AsyncSession, user: User, args: CommitDHCPImportArgs
) -> dict[str, Any]:
    _require_superadmin(user)
    from app.services.dhcp_import import commit_import  # noqa: PLC0415

    preview = await _dhcp_import_pull(db, args)
    if not preview.scopes:
        raise ValueError("No scopes found to import from the source")
    result = await commit_import(
        db,
        preview=preview,
        target_group_id=args.target_group_id,
        ipam_space_id=args.ipam_space_id,
        ipam_block_id=args.ipam_block_id,
        conflict_actions={},
        current_user=user,
    )
    # #2040 — same wake the REST commit route stashes; the dispatch site's
    # collector publishes it now that commit_import has committed.
    from app.core.agent_wake import collect_wake, dhcp_group_channel  # noqa: PLC0415

    collect_wake(dhcp_group_channel(args.target_group_id))
    return {
        "scopes_created": result.total_scopes_created,
        "scopes_skipped": result.total_scopes_skipped,
        "scopes_failed": result.total_scopes_failed,
        "subnets_created": result.total_subnets_created,
        "pools_created": result.total_pools_created,
        "reservations_created": result.total_reservations_created,
        # #6197 — carries "imported disabled" where that is so, and the answer
        # then does not read as a server that is now serving.
        "warnings": list(result.warnings)[:20],
    }


register(
    Operation(
        name="commit_dns_import",
        description="Live-pull + import DNS zones from a Windows DNS / PowerDNS server.",
        args_model=CommitDNSImportArgs,
        preview=_preview_commit_dns_import,
        apply=_apply_commit_dns_import,
        category="dns",
        requires_superadmin=True,
    )
)
register(
    Operation(
        name="commit_dhcp_import",
        description="Live-pull + import DHCP scopes from a Windows DHCP server.",
        args_model=CommitDHCPImportArgs,
        preview=_preview_commit_dhcp_import,
        apply=_apply_commit_dhcp_import,
        category="dhcp",
        requires_superadmin=True,
    )
)


# ══════════════════════════════════════════════════════════════════════
# create_dhcp_client_class (#54) — structured option 82 match or a Kea test
# ══════════════════════════════════════════════════════════════════════


class CreateDHCPClientClassArgs(BaseModel):
    """Args for the ``create_dhcp_client_class`` operation.

    Send ``match_spec`` (the option 82 builder) OR ``match_expression`` (a Kea
    test), not both. Created through the REST handler's own validation, so the
    class lands exactly as it would from the DHCP page.
    """

    group_id: str = Field(
        description="UUID of the DHCP server group the class belongs to (classes are group-wide)."
    )
    name: str = Field(description="Class name; unique in the group.")
    description: str = Field(default="", description="Free-form description.")
    address_family: Literal["ipv4", "ipv6", "dual"] = Field(
        default="ipv4", description="Daemons the class renders into. An option 82 match is ipv4."
    )
    match_spec: dict[str, Any] | None = Field(
        default=None,
        description=(
            "Structured option 82 (relay agent information) match: "
            '{"combine": "all"|"any", "conditions": [{"sub_option": 1, '
            '"op": "equals", "encoding": "text"|"hex", "value": "eth0/1"}]}. '
            "sub_option is 1-255 (1 circuit-id, 2 remote-id, 6 subscriber-id, 12 relay-id); "
            "op is one of exists, not_exists, equals, not_equals, starts_with, ends_with, "
            "slice (slice also takes offset). The server compiles it to the Kea test."
        ),
    )
    match_expression: str = Field(
        default="", description="A hand-written Kea test; leave empty when match_spec is set."
    )
    options: dict[str, Any] = Field(
        default_factory=dict, description="DHCP option overrides delivered to matching clients."
    )

    def to_body(self) -> Any:
        from app.api.v1.dhcp.client_classes import ClientClassCreate  # noqa: PLC0415

        return ClientClassCreate(
            name=self.name,
            description=self.description,
            address_family=self.address_family,
            match_spec=self.match_spec,  # type: ignore[arg-type]  # validated by the model
            match_expression=self.match_expression,
            options=self.options,
        )


async def _validated_class_body(db: AsyncSession, args: CreateDHCPClientClassArgs) -> Any:
    """The create body after the REST handler's checks, or a ``ValueError``."""
    from fastapi import HTTPException  # noqa: PLC0415
    from pydantic import ValidationError  # noqa: PLC0415

    from app.api.v1.dhcp.client_classes import validate_new_class  # noqa: PLC0415

    try:
        group_id = uuid.UUID(args.group_id)
    except ValueError as exc:
        raise ValueError(f"group_id {args.group_id!r} is not a UUID.") from exc
    try:
        body = args.to_body()
    except ValidationError as exc:
        first = exc.errors()[0]
        loc = ".".join(str(p) for p in first["loc"])
        raise ValueError(f"{loc}: {first['msg']}") from exc
    try:
        await validate_new_class(db, group_id, body)
    except HTTPException as exc:
        raise ValueError(str(exc.detail)) from exc
    return body


async def _preview_create_dhcp_client_class(
    db: AsyncSession, user: User, args: CreateDHCPClientClassArgs
) -> PreviewResult:
    from app.models.dhcp import DHCPServerGroup  # noqa: PLC0415

    try:
        group = await db.get(DHCPServerGroup, uuid.UUID(args.group_id))
    except ValueError:
        return PreviewResult(ok=False, detail=f"group_id {args.group_id!r} is not a UUID.")
    if group is None:
        return PreviewResult(ok=False, detail=f"DHCP server group {args.group_id} not found.")
    try:
        body = await _validated_class_body(db, args)
    except ValueError as exc:
        return PreviewResult(ok=False, detail=str(exc))
    shown = body.match_expression or "(matches every client)"
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=(
            f"Create DHCP client class '{body.name}' in group '{group.name}' "
            f"({body.address_family}) with test: {shown}"
        ),
    )


async def _apply_create_dhcp_client_class(
    db: AsyncSession, user: User, args: CreateDHCPClientClassArgs
) -> dict[str, Any]:
    from app.api.v1.dhcp.client_classes import create_class  # noqa: PLC0415

    cc = await create_class(uuid.UUID(args.group_id), args.to_body(), db, user)
    return {
        "client_class_id": str(cc.id),
        "name": cc.name,
        "match_expression": cc.match_expression,
    }


register(
    Operation(
        name="create_dhcp_client_class",
        description="Create a DHCP client class (option 82 match_spec or a Kea test expression).",
        args_model=CreateDHCPClientClassArgs,
        preview=_preview_create_dhcp_client_class,
        apply=_apply_create_dhcp_client_class,
        category="dhcp",
        required_permission=("write", "dhcp_client_class"),
    )
)


# ══════════════════════════════════════════════════════════════════════
# NetBox IPAM import (commit) — live-pull one-shot migration (#36)
# ══════════════════════════════════════════════════════════════════════
#
# Sister to the DNS / DHCP config-import commits above. The Operation does
# the off-prem pull + one-shot commit in one apply(); the preview shows the
# would-import counts. NetBox seeds IPAM rows only (spaces / blocks /
# subnets / addresses / VRFs / VLANs / customers / sites), so there's no
# agent config bundle to wake (contrast the DNS / DHCP imports).


# How many of a NetBox or phpIPAM import's warnings a proposal shows.
_IMPORT_WARNINGS = 20


def _with_warnings(text: str, preview: Any) -> str:
    """``text``, and under it what the import renames and what it leaves out (#7157)."""
    lines = [text, *preview.warnings[:_IMPORT_WARNINGS]]
    if len(preview.warnings) > _IMPORT_WARNINGS:
        lines.append(f"And {len(preview.warnings) - _IMPORT_WARNINGS} more warnings.")
    return "\n".join(lines)


class CommitNetboxImportArgs(BaseModel):
    base_url: str = Field(description="NetBox base URL, e.g. https://netbox.example.com")
    token: str = Field(description="NetBox API token (not persisted).")
    verify_tls: bool = True
    space_strategy: Literal["per_vrf", "single"] = Field(
        default="per_vrf",
        description=(
            "'per_vrf' synthesises one IPSpace per VRF + a Global space; "
            "'single' collapses everything into target_space_id."
        ),
    )
    target_space_id: uuid.UUID | None = Field(
        default=None, description="Target IP space when space_strategy='single'."
    )
    # Optional scope filters — kept flat for a clean MCP schema.
    vrf_id: int | None = Field(default=None, description="NetBox VRF id to scope the pull to.")
    tenant_id: int | None = Field(
        default=None, description="NetBox tenant id to scope the pull to."
    )
    status: str | None = Field(default=None, description="NetBox prefix/address status slug.")
    family: Literal[4, 6] | None = Field(default=None, description="Address family filter (4 / 6).")
    within_include: str | None = Field(
        default=None,
        description="Only prefixes and IP addresses within (and including) this CIDR.",
    )


async def _netbox_import_pull(db: AsyncSession, args: CommitNetboxImportArgs) -> Any:
    """Live-pull the NetBox install into an ImportPreview (conflicts are
    attached by the service's own preview orchestrator). Raises ValueError
    with operator-facing text on any failure."""
    from app.services.netbox_import import (  # noqa: PLC0415
        NetBoxClientError,
        preview_netbox_import,
    )

    try:
        preview = await preview_netbox_import(
            db,
            base_url=args.base_url,
            token=args.token,
            verify_tls=args.verify_tls,
            space_strategy=args.space_strategy,
            target_space_id=args.target_space_id,
            filters={
                "vrf_id": args.vrf_id,
                "tenant_id": args.tenant_id,
                "status": args.status,
                "family": args.family,
                "within_include": args.within_include,
            },
        )
    except NetBoxClientError as exc:
        raise ValueError(str(exc)) from exc
    return preview


def _netbox_preview_text(preview: Any) -> str:
    conflicts = len(preview.conflicts)
    return _with_warnings(
        f"Import {len(preview.subnets)} subnet(s) / {len(preview.addresses)} address(es) / "
        f"{len(preview.blocks)} block(s) / {len(preview.vrfs)} VRF(s) from {preview.source}"
        + (f"; {conflicts} conflict(s) will be SKIPPED" if conflicts else ""),
        preview,
    )


async def _preview_commit_netbox_import(
    db: AsyncSession, user: User, args: CommitNetboxImportArgs
) -> PreviewResult:
    if (block := _superadmin_preview_block(user)) is not None:
        return block
    if args.space_strategy == "single" and args.target_space_id is None:
        return PreviewResult(ok=False, detail="space_strategy='single' requires target_space_id")
    try:
        preview = await _netbox_import_pull(db, args)
    except ValueError as exc:
        return PreviewResult(ok=False, detail=str(exc))
    if not (preview.subnets or preview.addresses or preview.blocks):
        why = _with_warnings("No IPAM rows found to import from NetBox", preview)
        return PreviewResult(ok=False, detail=why)
    return PreviewResult(ok=True, detail="ready", preview_text=_netbox_preview_text(preview))


async def _apply_commit_netbox_import(
    db: AsyncSession, user: User, args: CommitNetboxImportArgs
) -> dict[str, Any]:
    _require_superadmin(user)
    from app.services.netbox_import import commit_import  # noqa: PLC0415

    preview = await _netbox_import_pull(db, args)
    if not (preview.subnets or preview.addresses or preview.blocks):
        raise ValueError(_with_warnings("No IPAM rows found to import from NetBox", preview))
    result = await commit_import(
        db,
        preview=preview,
        conflict_actions={},
        space_strategy=args.space_strategy,
        target_space_id=args.target_space_id,
        actor=user,
    )
    return {
        "customers_created": result.customers_created,
        "sites_created": result.sites_created,
        "vrfs_created": result.vrfs_created,
        "spaces_created": result.spaces_created,
        "vlans_created": result.vlans_created,
        "blocks_created": result.blocks_created,
        "subnets_created": result.subnets_created,
        "addresses_created": result.addresses_created,
        "total_skipped": result.total_skipped,
        "total_failed": result.total_failed,
        "warnings": result.warnings[:_IMPORT_WARNINGS],
    }


register(
    Operation(
        name="commit_netbox_import",
        description="Live-pull + one-shot import of NetBox IPAM into native rows.",
        args_model=CommitNetboxImportArgs,
        preview=_preview_commit_netbox_import,
        apply=_apply_commit_netbox_import,
        category="ipam",
        requires_superadmin=True,
    )
)


# ══════════════════════════════════════════════════════════════════════
# phpIPAM IPAM import (commit) — live-pull one-shot migration (#4734)
# ══════════════════════════════════════════════════════════════════════
#
# Sister of the NetBox import above, the same pipeline behind it: the apply
# pulls from the operator-typed phpIPAM URL and commits in one go; the preview
# shows the would-import counts. Seeds IPAM rows only, so no agent wake.


class CommitPhpipamImportArgs(BaseModel):
    base_url: str = Field(description="phpIPAM base URL, e.g. https://ipam.example.com")
    app_id: str = Field(description="The phpIPAM API application id.")
    token: str | None = Field(default=None, description="App code (not persisted).")
    username: str | None = Field(default=None, description="Alternative to token.")
    password: str | None = Field(default=None, description="Alternative to token (not persisted).")
    verify_tls: bool = True
    space_strategy: Literal["per_section", "single"] = Field(
        default="per_section",
        description=(
            "'per_section' makes one IPSpace per phpIPAM section; "
            "'single' collapses everything into target_space_id."
        ),
    )
    target_space_id: uuid.UUID | None = Field(
        default=None, description="Target IP space when space_strategy='single'."
    )
    section_ids: list[int] | None = Field(
        default=None, max_length=1000, description="Only these phpIPAM section ids."
    )
    family: Literal[4, 6] | None = Field(default=None, description="Address family filter.")
    within_include: str | None = Field(
        default=None, max_length=64, description="Only subnets within (and including) this CIDR."
    )

    @model_validator(mode="after")
    def _one_credential(self) -> CommitPhpipamImportArgs:
        if not self.token and not (self.username and self.password):
            raise ValueError("provide an app-code token, or a username and password")
        return self


async def _phpipam_import_pull(db: AsyncSession, args: CommitPhpipamImportArgs) -> Any:
    """Live-pull the phpIPAM install into an ImportPreview (conflicts attached
    by the service's own preview). Raises ValueError with operator-facing text."""
    from app.services.phpipam_import import (  # noqa: PLC0415
        PhpipamClientError,
        preview_phpipam_import,
    )

    try:
        return await preview_phpipam_import(
            db,
            base_url=args.base_url,
            app_id=args.app_id,
            token=args.token,
            username=args.username,
            password=args.password,
            verify_tls=args.verify_tls,
            space_strategy=args.space_strategy,
            target_space_id=args.target_space_id,
            filters={
                "section_ids": args.section_ids,
                "family": args.family,
                "within_include": args.within_include,
            },
        )
    except PhpipamClientError as exc:
        raise ValueError(str(exc)) from exc


async def _preview_commit_phpipam_import(
    db: AsyncSession, user: User, args: CommitPhpipamImportArgs
) -> PreviewResult:
    if (block := _superadmin_preview_block(user)) is not None:
        return block
    if args.space_strategy == "single" and args.target_space_id is None:
        return PreviewResult(ok=False, detail="space_strategy='single' requires target_space_id")
    try:
        preview = await _phpipam_import_pull(db, args)
    except ValueError as exc:
        return PreviewResult(ok=False, detail=str(exc))
    if not (preview.subnets or preview.addresses or preview.blocks):
        why = _with_warnings("No IPAM rows found to import from phpIPAM", preview)
        return PreviewResult(ok=False, detail=why)
    return PreviewResult(ok=True, detail="ready", preview_text=_netbox_preview_text(preview))


async def _apply_commit_phpipam_import(
    db: AsyncSession, user: User, args: CommitPhpipamImportArgs
) -> dict[str, Any]:
    _require_superadmin(user)
    from app.services.netbox_import import commit_import  # noqa: PLC0415

    preview = await _phpipam_import_pull(db, args)
    if not (preview.subnets or preview.addresses or preview.blocks):
        raise ValueError(_with_warnings("No IPAM rows found to import from phpIPAM", preview))
    result = await commit_import(
        db,
        preview=preview,
        conflict_actions={},
        space_strategy=args.space_strategy,
        target_space_id=args.target_space_id,
        default_router_name="Imported VLANs (phpIPAM)",
        actor=user,
    )
    return {
        "custom_fields_created": result.custom_fields_created,
        "vrfs_created": result.vrfs_created,
        "spaces_created": result.spaces_created,
        "vlans_created": result.vlans_created,
        "blocks_created": result.blocks_created,
        "subnets_created": result.subnets_created,
        "addresses_created": result.addresses_created,
        "total_skipped": result.total_skipped,
        "total_failed": result.total_failed,
        "warnings": result.warnings[:_IMPORT_WARNINGS],
    }


register(
    Operation(
        name="commit_phpipam_import",
        description="Live-pull + one-shot import of phpIPAM IPAM into native rows.",
        args_model=CommitPhpipamImportArgs,
        preview=_preview_commit_phpipam_import,
        apply=_apply_commit_phpipam_import,
        category="ipam",
        requires_superadmin=True,
    )
)


# ══════════════════════════════════════════════════════════════════════
# BGP prefix-hijack — allowlist an expected additional origin (#527)
# ══════════════════════════════════════════════════════════════════════


class AllowlistBgpOriginArgs(BaseModel):
    detection_id: uuid.UUID


async def _preview_allowlist_bgp_origin(
    db: AsyncSession, user: User, args: AllowlistBgpOriginArgs
) -> PreviewResult:
    from app.models.bgp_monitor import BGPHijackDetection  # noqa: PLC0415

    row = await db.get(BGPHijackDetection, args.detection_id)
    if row is None:
        return PreviewResult(ok=False, detail="detection not found")
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=(
            f"Allowlist AS{row.observed_origin_asn} as an expected origin for "
            f"tracked prefix {row.tracked_prefix} (observed announcing "
            f"{row.observed_prefix}) and acknowledge this detection. Future "
            f"announcements from AS{row.observed_origin_asn} will no longer fire."
        ),
    )


async def _apply_allowlist_bgp_origin(
    db: AsyncSession, user: User, args: AllowlistBgpOriginArgs
) -> dict[str, Any]:
    from app.models.bgp_monitor import (  # noqa: PLC0415
        BGPHijackDetection,
        BGPTrackedPrefix,
    )

    row = await db.get(BGPHijackDetection, args.detection_id)
    if row is None:
        raise ValueError("detection not found")
    if row.tracked_prefix_id is not None:
        tracked = await db.get(BGPTrackedPrefix, row.tracked_prefix_id)
        if tracked is not None:
            allowed = list(tracked.allowed_origins or [])
            if int(row.observed_origin_asn) not in allowed:
                allowed.append(int(row.observed_origin_asn))
                tracked.allowed_origins = allowed
    row.acknowledged = True
    write_audit(
        db,
        user=user,
        action="allowlist_origin",
        resource_type="bgp_hijack_detection",
        resource_id=str(row.id),
        resource_display=f"{row.observed_prefix} <- AS{row.observed_origin_asn}",
        new_value={
            "via": "ai_proposal",
            "allowlisted_origin": int(row.observed_origin_asn),
        },
    )
    await db.commit()
    return {
        "id": str(row.id),
        "allowlisted_origin": int(row.observed_origin_asn),
        "acknowledged": True,
    }


register(
    Operation(
        name="allowlist_bgp_origin",
        description="Allowlist an expected additional origin AS for a tracked prefix (#527).",
        args_model=AllowlistBgpOriginArgs,
        preview=_preview_allowlist_bgp_origin,
        apply=_apply_allowlist_bgp_origin,
        category="network",
        required_permission=("write", "manage_asns"),
    )
)


# ══════════════════════════════════════════════════════════════════════
# Populate IPAM from existing DNS records (#2251)
# ══════════════════════════════════════════════════════════════════════
# Creates / links IPAM rows only. No DNS record is written, queued or
# re-published, so there is no agent config bundle to wake.


class PopulateIpamFromDnsArgs(BaseModel):
    space_id: uuid.UUID | None = Field(default=None, description="Scope: a whole IP space.")
    block_id: uuid.UUID | None = Field(default=None, description="Scope: a block and its children.")
    subnet_id: uuid.UUID | None = Field(default=None, description="Scope: one subnet.")
    zone_ids: list[uuid.UUID] | None = Field(
        default=None, description="Source DNS zones; omit for every forward zone you can read."
    )
    status: Literal["allocated", "reserved", "deprecated"] = "allocated"
    dynamic_action: Literal["skip", "dhcp", "static"] = Field(
        default="skip",
        description=(
            "Records a DHCP server / client registered dynamically (Windows aging "
            "timestamp): skip them, import as 'dhcp' rows, or as the chosen static status."
        ),
    )
    link_ptr: bool = True


async def populate_ipam_from_dns_plan(db: AsyncSession, user: User, args: PopulateIpamFromDnsArgs):  # type: ignore[no-untyped-def]
    from app.services.ipam.populate_from_dns import (  # noqa: PLC0415
        PopulateOptions,
        build_plan,
        resolve_subnets,
    )

    opts = PopulateOptions(
        zone_ids=args.zone_ids,
        status=args.status,
        dynamic_action=args.dynamic_action,
        link_ptr=args.link_ptr,
    )
    subnets = await resolve_subnets(
        db, space_id=args.space_id, block_id=args.block_id, subnet_id=args.subnet_id
    )
    return await build_plan(db, user, subnets, opts), opts


async def _preview_populate_ipam_from_dns(
    db: AsyncSession, user: User, args: PopulateIpamFromDnsArgs
) -> PreviewResult:
    from app.services.ipam.populate_from_dns import PopulateError  # noqa: PLC0415

    try:
        plan, _ = await populate_ipam_from_dns_plan(db, user, args)
    except PopulateError as exc:
        return PreviewResult(ok=False, detail=exc.detail)
    c = plan.counts()
    todo = c.get("new", 0) + c.get("link", 0)
    if not todo:
        return PreviewResult(ok=False, detail="Nothing to create or link from these zones")
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=(
            f"Create {c.get('new', 0)} and link {c.get('link', 0)} IPAM address(es) from "
            f"existing DNS records as '{args.status}'; {c.get('conflict', 0)} conflict(s) and "
            f"{c.get('dynamic', 0)} dynamic record(s) are left alone. No DNS record is written."
        ),
    )


async def _apply_populate_ipam_from_dns(
    db: AsyncSession, user: User, args: PopulateIpamFromDnsArgs
) -> dict[str, Any]:
    _enforce_declared_gate(user, "populate_ipam_from_dns")
    from app.services.ipam.populate_from_dns import (  # noqa: PLC0415
        PopulateError,
        commit_plan,
    )

    try:
        plan, opts = await populate_ipam_from_dns_plan(db, user, args)
        scope_type, scope_id = (
            ("subnet", args.subnet_id)
            if args.subnet_id
            else ("ip_block", args.block_id) if args.block_id else ("ip_space", args.space_id)
        )
        assert scope_id is not None
        result = await commit_plan(db, user, plan, opts, scope_type=scope_type, scope_id=scope_id)
    except PopulateError as exc:
        raise ValueError(exc.detail) from exc
    await db.commit()
    return result.as_dict()


register(
    Operation(
        name="populate_ipam_from_dns",
        description=(
            "Create IPAM addresses from A / AAAA records that already exist in DNS and "
            "link them to those records, writing no DNS (#2251)."
        ),
        args_model=PopulateIpamFromDnsArgs,
        preview=_preview_populate_ipam_from_dns,
        apply=_apply_populate_ipam_from_dns,
        category="ipam",
        required_permission=("write", "subnet"),
    )
)


# ── decommission_host (#4493) ──────────────────────────────────────────


class DecommissionHostItem(BaseModel):
    kind: str = Field(description="ip_address | dns_record | dhcp_static | dhcp_mac_block")
    id: uuid.UUID
    version: str = Field(description="The row's ``version`` from find_host_footprint.")


class DecommissionHostArgs(BaseModel):
    """Args for ``decommission_host``: the host's anchor plus the footprint rows
    to remove, each pinned to the version the proposer saw."""

    address_id: uuid.UUID | None = None
    ip: str | None = None
    mac: str | None = None
    hostname: str | None = None
    items: list[DecommissionHostItem] = Field(min_length=1, max_length=500)

    @model_validator(mode="after")
    def _has_anchor(self) -> DecommissionHostArgs:
        if self.address_id is None and not (self.ip or self.mac or self.hostname):
            raise ValueError("Give one of address_id, ip, mac or hostname.")
        return self


async def _decommission_footprint(db: AsyncSession, user: User, args: DecommissionHostArgs) -> Any:
    from app.api.v1.ipam.host_footprint import build_footprint  # noqa: PLC0415

    return await build_footprint(
        db, user, address_id=args.address_id, ip=args.ip, mac=args.mac, hostname=args.hostname
    )


async def _preview_decommission_host(
    db: AsyncSession, user: User, args: DecommissionHostArgs
) -> PreviewResult:
    from fastapi import HTTPException  # noqa: PLC0415

    from app.api.v1.ipam.host_footprint import (  # noqa: PLC0415
        DecommissionItemIn,
        DecommissionRequest,  # noqa: PLC0415
        _preflight,
        _refuse_if_approval_required,
    )

    try:
        fp = await _decommission_footprint(db, user, args)
        body = DecommissionRequest(
            address_id=args.address_id,
            ip=args.ip,
            mac=args.mac,
            hostname=args.hostname,
            items=[DecommissionItemIn(kind=i.kind, id=i.id, version=i.version) for i in args.items],
        )
        chosen = _preflight(fp, body)
        await _refuse_if_approval_required(db, user, chosen)
    except ValueError as exc:
        return PreviewResult(ok=False, detail=str(exc))
    except HTTPException as exc:
        return PreviewResult(ok=False, detail=str(exc.detail))
    lines = [f"- {i.kind}: {i.label} ({i.detail})" for i in chosen]
    return PreviewResult(
        ok=True,
        detail="ready",
        preview_text=(
            f"Decommission host: remove {len(chosen)} row(s) through the normal delete paths. "
            "Addresses become orphans and the DNS records they published are removed until the "
            "address is restored; other DNS records go to the Trash; DHCP reservations and MAC "
            "blocks are removed outright.\n" + "\n".join(lines)
        ),
    )


async def _apply_decommission_host(
    db: AsyncSession, user: User, args: DecommissionHostArgs
) -> dict[str, Any]:
    _enforce_declared_gate(user, "decommission_host")
    from fastapi import HTTPException  # noqa: PLC0415

    from app.api.v1.ipam.host_footprint import (  # noqa: PLC0415
        DecommissionItemIn,
        decommission_host,
    )

    try:
        result = await decommission_host(
            db,
            user,
            address_id=args.address_id,
            ip=args.ip,
            mac=args.mac,
            hostname=args.hostname,
            items=[DecommissionItemIn(kind=i.kind, id=i.id, version=i.version) for i in args.items],
        )
    except HTTPException as exc:
        await db.rollback()
        raise ValueError(str(exc.detail)) from exc
    return result.model_dump()


register(
    Operation(
        name="decommission_host",
        description=(
            "Remove a host's whole footprint (addresses, DNS records, DHCP reservations, MAC "
            "blocks) through the normal delete paths (#4493). Always go through "
            "propose_decommission_host — never call this directly."
        ),
        args_model=DecommissionHostArgs,
        preview=_preview_decommission_host,
        apply=_apply_decommission_host,
        category="ipam",
        required_permission=("delete", "subnet"),
    )
)
