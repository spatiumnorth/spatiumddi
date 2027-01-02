"""``/api/v1/webhooks`` — typed-event subscription CRUD + delivery
inspection.

Distinct from the audit-forward surface under ``/settings/audit-
forward-targets``. Audit-forward fires on every audit row in a syslog
/ webhook / SMTP wire format the operator picks; this surface emits
**typed events** (``subnet.created``, ``ip.created``, …) shaped for
downstream automation, with HMAC signing and an outbox-backed
delivery queue.

Endpoints:

* ``GET /webhooks/event-types`` — vocabulary the platform emits.
* ``GET /webhooks`` / ``POST /webhooks`` / ``GET /webhooks/{id}`` /
  ``PUT /webhooks/{id}`` / ``DELETE /webhooks/{id}`` — subscription
  CRUD.
* ``POST /webhooks/{id}/test`` — synthesize a test event and push it
  through the same delivery path the worker uses (with HMAC + retry
  state). Result returned synchronously so the operator sees status
  + body without round-tripping the outbox.
* ``GET /webhooks/{id}/deliveries`` — recent ``EventOutbox`` rows for
  one subscription, including dead-letter rows.
* ``POST /webhooks/deliveries/{id}/retry`` — flip a dead/failed row
  back to ``pending`` so the next worker tick re-tries.
* ``PUT /webhooks/{id}/rotation-policy`` / ``POST /webhooks/{id}/rotate-secret``
  / ``POST /webhooks/{id}/secret/reveal`` — scheduled and on-demand signing
  secret rotation with an overlap window in which deliveries carry both
  signatures (#4738; see ``app.services.secret_rotation``).
"""

from __future__ import annotations

import secrets as _secrets
import uuid
from datetime import UTC, datetime
from typing import Any

import structlog
from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import desc, select

from app.api.deps import DB, CurrentUser, SuperAdmin
from app.api.stepup import refuse_api_token_auth
from app.core.crypto import decrypt_str, encrypt_dict, encrypt_str
from app.core.demo_mode import forbid_in_demo_mode
from app.core.header_credentials import header_credential_problem, header_value_problem
from app.core.stored_secret_guard import require_secret_with_destination_change
from app.models.audit import AuditLog
from app.models.event_subscription import EventOutbox, EventSubscription
from app.services import event_delivery, secret_rotation
from app.services.api_token_scopes import token_write
from app.services.event_publisher import (
    _RESOURCE_NAMESPACE,
    _SPECIAL_EVENT_MAP,
    _VERB_MAP,
    ALERT_EVENT_TYPES,
    subscriptions_cache,
)
from app.services.forward_secrets import url_display

router = APIRouter(tags=["webhooks"])
logger = structlog.get_logger(__name__)


# ── Schemas ────────────────────────────────────────────────────────────────


class WebhookSubscriptionWrite(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    description: str = Field("", max_length=1000)
    enabled: bool = True
    url: str = Field(..., min_length=1, max_length=1024)
    # ``None`` on update means "keep existing", ``""`` means "clear",
    # any other string is encrypted and stored. On create, ``None``
    # auto-generates a 32-byte random secret and returns it ONCE in
    # the response (``secret_plaintext``).
    secret: str | None = None
    event_types: list[str] | None = None
    # Write-only (#1579, mirroring the #1506 contract): on update,
    # ``None`` (or omitted) keeps the stored headers, ``{}`` clears
    # them, any other dict replaces them. Values are Fernet-encrypted
    # at rest and never returned — responses carry header names plus a
    # ``headers_set`` flag only.
    headers: dict[str, str] | None = None
    timeout_seconds: int = Field(default=10, ge=1, le=30)
    max_attempts: int = Field(default=8, ge=1, le=20)

    @field_validator("url")
    @classmethod
    def _v_url(cls, v: str) -> str:
        v = v.strip()
        if not (v.startswith("http://") or v.startswith("https://")):
            raise ValueError("url must start with http:// or https://")
        return v

    @field_validator("headers")
    @classmethod
    def _v_headers(cls, v: dict[str, str] | None) -> dict[str, str] | None:
        """httpx encodes header names and values as ASCII and raises
        UnicodeEncodeError, which no delivery path expected: the Test
        button answered 500 and the worker's outbox drain raised (#1913).
        Surrounding whitespace is dropped, as a pasted value carries it."""
        if not v:
            return v
        out: dict[str, str] = {}
        for raw_name, raw_value in v.items():
            name = raw_name.strip()
            problem = header_credential_problem(name, "header name") if name else None
            if not name:
                problem = "A header name is blank."
            value = raw_value.strip()
            problem = problem or header_value_problem(value, f"value of header {name!r}")
            if problem:
                raise ValueError(problem)
            out[name] = value
        return out


class WebhookSubscriptionUpdate(WebhookSubscriptionWrite):
    """PUT body: only the keys the caller sent are applied (#4236).

    The Edit dialog sends just the fields the operator changed, so a field
    another client stored since the dialog read the subscription is not put
    back. Every plain field is optional here; ``null`` for a field that has
    no "all" meaning is read as not sent. ``event_types: null`` still means
    all events.
    """

    name: str | None = Field(None, min_length=1, max_length=128)  # type: ignore[assignment]
    description: str | None = Field(None, max_length=1000)  # type: ignore[assignment]
    enabled: bool | None = None  # type: ignore[assignment]
    url: str | None = Field(None, min_length=1, max_length=1024)  # type: ignore[assignment]
    timeout_seconds: int | None = Field(default=None, ge=1, le=30)  # type: ignore[assignment]
    max_attempts: int | None = Field(default=None, ge=1, le=20)  # type: ignore[assignment]

    @field_validator("url")
    @classmethod
    def _v_url(cls, v: str | None) -> str | None:  # type: ignore[override]
        if v is None:
            return None
        v = v.strip()
        if not (v.startswith("http://") or v.startswith("https://")):
            raise ValueError("url must start with http:// or https://")
        return v


class WebhookSubscriptionResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    enabled: bool
    url: str
    secret_set: bool
    event_types: list[str] | None
    # Header VALUES are credentials (#1579) and are never returned —
    # only their names, so the operator can still see which headers a
    # subscription sends, plus whether any are stored at all.
    header_names: list[str]
    headers_set: bool
    timeout_seconds: int
    max_attempts: int
    created_at: datetime
    modified_at: datetime
    # Secret rotation (#4738). Dates and flags only — never a secret value.
    secret_rotation_days: int | None = None
    secret_rotation_overlap_days: int = 7
    secret_rotated_at: datetime | None = None
    next_rotation_at: datetime | None = None
    # While open, deliveries carry X-SpatiumDDI-Signature (old secret) AND
    # X-SpatiumDDI-Signature-Next (new secret); None when no overlap is open.
    overlap_ends_at: datetime | None = None
    # A scheduled rotation minted a secret nobody has read yet.
    secret_reveal_pending: bool = False
    # Plaintext secret — populated **only** in the create response.
    # Server never re-exposes it after that. The receiver should grab
    # it from this field and store it; lose it and the operator has to
    # rotate via PUT.
    secret_plaintext: str | None = None

    model_config = {"from_attributes": True}


class WebhookDeliveryResponse(BaseModel):
    id: uuid.UUID
    subscription_id: uuid.UUID
    event_type: str
    state: str
    attempts: int
    next_attempt_at: datetime
    last_error: str | None
    last_status_code: int | None
    delivered_at: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}


# ── Helpers ────────────────────────────────────────────────────────────────


def _header_names(sub: EventSubscription) -> list[str]:
    """Sorted custom-header names for the response — never the values
    (#1579). A value that won't decrypt yields no names rather than an
    error: the list endpoint shouldn't 500 over one bad row, and the
    delivery path reports the decrypt failure on its own."""
    try:
        return sorted(event_delivery.subscription_headers(sub))
    except Exception:  # noqa: BLE001
        return []


def _to_response(
    sub: EventSubscription, *, secret_plaintext: str | None = None
) -> WebhookSubscriptionResponse:
    return WebhookSubscriptionResponse(
        id=sub.id,
        name=sub.name,
        description=sub.description,
        enabled=sub.enabled,
        url=sub.url,
        secret_set=bool(sub.secret_encrypted),
        event_types=list(sub.event_types) if sub.event_types else None,
        header_names=_header_names(sub),
        headers_set=bool(sub.headers_encrypted),
        timeout_seconds=sub.timeout_seconds,
        max_attempts=sub.max_attempts,
        created_at=sub.created_at,
        modified_at=sub.modified_at,
        secret_rotation_days=sub.secret_rotation_days,
        secret_rotation_overlap_days=sub.secret_rotation_overlap_days or 7,
        secret_rotated_at=sub.secret_rotated_at,
        next_rotation_at=secret_rotation.webhook_next_rotation_at(sub),
        overlap_ends_at=(
            sub.previous_secret_expires_at if secret_rotation.webhook_overlap_open(sub) else None
        ),
        secret_reveal_pending=bool(sub.secret_reveal_pending),
        secret_plaintext=secret_plaintext,
    )


def _snapshot(sub: EventSubscription) -> dict[str, Any]:
    """Audit snapshot of a subscription. Never carries the HMAC secret or
    header values (only ``*_set`` flags + header names), and the URL is
    reduced to scheme://host since the path / query / userinfo is where
    incoming-webhook credentials live (same rule as #1502 / PR #1506)."""
    return {
        "name": sub.name,
        "description": sub.description,
        "enabled": sub.enabled,
        "url": url_display(sub.url),
        "secret_set": bool(sub.secret_encrypted),
        "headers_set": bool(sub.headers_encrypted),
        "header_names": _header_names(sub),
        "event_types": list(sub.event_types) if sub.event_types else None,
        "timeout_seconds": sub.timeout_seconds,
        "max_attempts": sub.max_attempts,
        "secret_rotation_days": sub.secret_rotation_days,
        "secret_rotation_overlap_days": sub.secret_rotation_overlap_days,
    }


def _audit(
    db: DB,
    user: Any,
    action: str,
    *,
    resource_type: str,
    resource_id: str,
    display: str,
    old_value: dict[str, Any] | None = None,
    new_value: dict[str, Any] | None = None,
) -> None:
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            resource_display=display,
            result="success",
            old_value=old_value,
            new_value=new_value,
        )
    )


def _apply_body(
    sub: EventSubscription,
    body: WebhookSubscriptionWrite,
    *,
    creating: bool,
) -> str | None:
    """Apply the request body to the row. Returns the cleartext secret
    iff one was newly assigned (so the caller can return it once)."""
    sub.name = body.name
    sub.description = body.description
    sub.enabled = body.enabled
    sub.url = body.url
    sub.event_types = body.event_types or None
    # Headers are write-only (#1579): ``None`` keeps the stored dict on
    # update (on create it simply means "none"), ``{}`` clears it, and
    # a non-empty dict is encrypted and stored.
    if creating:
        sub.headers_encrypted = encrypt_dict(body.headers) if body.headers else None
    elif body.headers is not None:
        sub.headers_encrypted = encrypt_dict(body.headers) if body.headers else None
        # The pre-#1579 plaintext copy must not outlive a clear or a
        # replace: a schema downgrade would bring the old value back. An
        # old pod mid-rolling-upgrade then sends no header for this row,
        # which is what the edit asked for.
        sub.legacy_plaintext_headers = None
    sub.timeout_seconds = body.timeout_seconds
    sub.max_attempts = body.max_attempts

    if creating:
        # Auto-generate a secret if the operator didn't supply one;
        # exposing one strong key-rotation default is friendlier than
        # forcing them to think about entropy at create time.
        plaintext = body.secret if body.secret else _secrets.token_urlsafe(32)
        sub.secret_encrypted = encrypt_str(plaintext) if plaintext else None
        return plaintext
    if body.secret is not None:
        sub.secret_encrypted = encrypt_str(body.secret) if body.secret else None
        # An operator-set secret replaces the value outright: any rotation
        # overlap or pending pickup referred to the old one.
        sub.previous_secret_encrypted = None
        sub.previous_secret_expires_at = None
        sub.secret_reveal_pending = False
        sub.secret_rotated_at = datetime.now(UTC)
        return body.secret if body.secret else None
    return None


# ── CRUD ──────────────────────────────────────────────────────────────────


@router.get("/event-types")
async def list_event_types(_: CurrentUser) -> dict[str, list[str]]:
    """Return the typed-event vocabulary the platform emits.

    Operators use this to populate the multi-select on the
    subscription editor. Generated from the same mapping the publisher
    uses (``_RESOURCE_NAMESPACE`` × ``_VERB_MAP``) so the surface
    stays in lock-step with what's actually fired.
    """
    types: set[str] = set()
    for namespace in set(_RESOURCE_NAMESPACE.values()):
        for verb in _VERB_MAP.values():
            types.add(f"{namespace}.{verb}")
    # Special-cased event names override the synthesised ``ns.verb``
    # for cases like ``system.backup_completed`` that don't fit the
    # create/update/delete trio. Surface them in the catalog so
    # operators can subscribe.
    types.update(_SPECIAL_EVENT_MAP.values())
    types.update(ALERT_EVENT_TYPES)  # #2145 — from alert_event rows, not audit rows
    return {"event_types": sorted(types)}


@router.get("", response_model=list[WebhookSubscriptionResponse])
async def list_subscriptions(_user: SuperAdmin, db: DB) -> list[WebhookSubscriptionResponse]:
    res = await db.execute(select(EventSubscription).order_by(EventSubscription.name))
    return [_to_response(s) for s in res.scalars().all()]


@router.post(
    "",
    response_model=WebhookSubscriptionResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_subscription(
    body: WebhookSubscriptionWrite, user: SuperAdmin, db: DB
) -> WebhookSubscriptionResponse:
    forbid_in_demo_mode("Webhook subscription creation is disabled")
    sub = EventSubscription()
    plaintext = _apply_body(sub, body, creating=True)
    sub.id = sub.id or uuid.uuid4()
    db.add(sub)
    # Flush before the try: a taken name raises its unique violation here, where
    # the application's IntegrityError handler answers 409, instead of the
    # driver's text becoming the response detail (#6979, as #2750).
    await db.flush()
    _audit(
        db,
        user,
        "create",
        resource_type="event_subscription",
        resource_id=str(sub.id),
        display=sub.name,
        new_value=_snapshot(sub),
    )
    try:
        await db.commit()
        subscriptions_cache.invalidate()
    except Exception as exc:  # noqa: BLE001
        await db.rollback()
        logger.warning("webhook_create_failed", error=str(exc))
        raise HTTPException(status_code=400, detail="create failed") from exc
    await db.refresh(sub)
    return _to_response(sub, secret_plaintext=plaintext)


@router.get("/{sub_id}", response_model=WebhookSubscriptionResponse)
async def get_subscription(
    sub_id: uuid.UUID, _user: SuperAdmin, db: DB
) -> WebhookSubscriptionResponse:
    sub = await db.get(EventSubscription, sub_id)
    if sub is None:
        raise HTTPException(status_code=404, detail="Subscription not found")
    return _to_response(sub)


@router.put("/{sub_id}", response_model=WebhookSubscriptionResponse)
async def update_subscription(
    sub_id: uuid.UUID,
    patch: WebhookSubscriptionUpdate,
    user: SuperAdmin,
    db: DB,
) -> WebhookSubscriptionResponse:
    forbid_in_demo_mode("Webhook subscription updates are disabled")
    sub = await db.get(EventSubscription, sub_id)
    if sub is None:
        raise HTTPException(status_code=404, detail="Subscription not found")
    old = _snapshot(sub)
    old_url = sub.url
    # Keys the caller did not send keep their stored value (#4236).
    sent = patch.model_dump(exclude_unset=True)

    def pick(field: str, stored: Any) -> Any:
        return sent[field] if sent.get(field) is not None else stored

    body = WebhookSubscriptionWrite(
        name=pick("name", sub.name),
        description=pick("description", sub.description),
        enabled=pick("enabled", sub.enabled),
        url=pick("url", sub.url),
        event_types=sent["event_types"] if "event_types" in sent else sub.event_types,
        timeout_seconds=pick("timeout_seconds", sub.timeout_seconds),
        max_attempts=pick("max_attempts", sub.max_attempts),
        headers=patch.headers,
        secret=patch.secret,
    )
    require_secret_with_destination_change(
        sub,
        {k: v for k, v in (("url", sent.get("url")), ("headers", patch.headers)) if k in sent},
        destination=("url",),
        secrets={"headers": sub.headers_encrypted},
    )
    plaintext = _apply_body(sub, body, creating=False)
    new = _snapshot(sub)
    # The displayed URL drops the path, so flag a repoint within one host.
    new["url_changed"] = sub.url != old_url
    new["secret_rotated"] = body.secret is not None
    await db.flush()  # a taken name is a 409, as on create (#6979)
    _audit(
        db,
        user,
        "update",
        resource_type="event_subscription",
        resource_id=str(sub.id),
        display=sub.name,
        old_value=old,
        new_value=new,
    )
    try:
        await db.commit()
        subscriptions_cache.invalidate()
    except Exception as exc:  # noqa: BLE001
        await db.rollback()
        logger.warning("webhook_update_failed", error=str(exc))
        raise HTTPException(status_code=400, detail="update failed") from exc
    await db.refresh(sub)
    return _to_response(sub, secret_plaintext=plaintext)


@router.delete("/{sub_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_subscription(sub_id: uuid.UUID, user: SuperAdmin, db: DB) -> None:
    sub = await db.get(EventSubscription, sub_id)
    if sub is None:
        return
    _audit(
        db,
        user,
        "delete",
        resource_type="event_subscription",
        resource_id=str(sub.id),
        display=sub.name,
        old_value=_snapshot(sub),
    )
    await db.delete(sub)
    await db.commit()
    subscriptions_cache.invalidate()


# ── Secret rotation (#4738) ───────────────────────────────────────────────


class RotationPolicyWrite(BaseModel):
    # ``None`` turns scheduled rotation off (the default).
    rotation_days: int | None = Field(
        None, ge=secret_rotation.MIN_ROTATION_DAYS, le=secret_rotation.MAX_ROTATION_DAYS
    )
    overlap_days: int = Field(
        7, ge=secret_rotation.MIN_OVERLAP_DAYS, le=secret_rotation.MAX_OVERLAP_DAYS
    )


class RotateSecretBody(BaseModel):
    overlap_days: int | None = Field(
        None, ge=secret_rotation.MIN_OVERLAP_DAYS, le=secret_rotation.MAX_OVERLAP_DAYS
    )


async def _get_sub(db: DB, sub_id: uuid.UUID, *, lock: bool = False) -> EventSubscription:
    if lock:
        # Rotate and reveal are read-then-write on the secret: lock the row so
        # two concurrent calls cannot both rotate, or both read a reveal-once
        # value (the loser re-reads the committed state and gets a 409).
        sub = (
            await db.execute(
                select(EventSubscription)
                .where(EventSubscription.id == sub_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
    else:
        sub = await db.get(EventSubscription, sub_id)
    if sub is None:
        raise HTTPException(status_code=404, detail="Subscription not found")
    return sub


@router.put("/{sub_id}/rotation-policy", response_model=WebhookSubscriptionResponse)
async def set_rotation_policy(
    sub_id: uuid.UUID, body: RotationPolicyWrite, user: SuperAdmin, db: DB
) -> WebhookSubscriptionResponse:
    """Turn scheduled signing-secret rotation on / off for one subscription."""
    forbid_in_demo_mode("Webhook subscription updates are disabled")
    sub = await _get_sub(db, sub_id)
    if body.rotation_days is not None and not sub.secret_encrypted:
        raise HTTPException(
            status_code=409, detail="This subscription has no signing secret to rotate."
        )
    old = {
        "secret_rotation_days": sub.secret_rotation_days,
        "secret_rotation_overlap_days": sub.secret_rotation_overlap_days,
    }
    sub.secret_rotation_days = body.rotation_days
    sub.secret_rotation_overlap_days = body.overlap_days
    _audit(
        db,
        user,
        "update",
        resource_type="event_subscription",
        resource_id=str(sub.id),
        display=sub.name,
        old_value=old,
        new_value={
            "secret_rotation_days": body.rotation_days,
            "secret_rotation_overlap_days": body.overlap_days,
        },
    )
    await db.commit()
    await db.refresh(sub)
    return _to_response(sub)


@router.post("/{sub_id}/rotate-secret", response_model=WebhookSubscriptionResponse)
@token_write("Replaces the webhook signing secret and returns the new one.")
async def rotate_secret_now(
    sub_id: uuid.UUID, body: RotateSecretBody, user: SuperAdmin, db: DB
) -> WebhookSubscriptionResponse:
    """Rotate the signing secret now. The new secret is returned ONCE in
    ``secret_plaintext``; the old one keeps signing ``X-SpatiumDDI-Signature``
    for the overlap window while ``X-SpatiumDDI-Signature-Next`` carries the
    new one."""
    forbid_in_demo_mode("Webhook subscription updates are disabled")
    sub = await _get_sub(db, sub_id, lock=True)
    try:
        plaintext = secret_rotation.rotate_webhook_secret(
            sub, overlap_days=body.overlap_days, reveal_pending=False
        )
    except secret_rotation.RotationRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _audit(
        db,
        user,
        "rotate",
        resource_type="event_subscription",
        resource_id=str(sub.id),
        display=sub.name,
        new_value={
            "trigger": "manual",
            "overlap_ends_at": (
                sub.previous_secret_expires_at.isoformat()
                if sub.previous_secret_expires_at
                else None
            ),
        },
    )
    await db.commit()
    subscriptions_cache.invalidate()
    await db.refresh(sub)
    return _to_response(sub, secret_plaintext=plaintext)


@router.post("/{sub_id}/secret/reveal", response_model=WebhookSubscriptionResponse)
@token_write("Hands over a newly minted secret; API-token callers are refused (403).")
async def reveal_rotated_secret(
    request: Request, sub_id: uuid.UUID, user: SuperAdmin, db: DB
) -> WebhookSubscriptionResponse:
    """Read the secret a scheduled rotation minted — once. A second call is a
    409: the value is not shown again."""
    refuse_api_token_auth(request)
    sub = await _get_sub(db, sub_id, lock=True)
    try:
        plaintext = secret_rotation.reveal_webhook_secret(sub)
    except secret_rotation.RotationRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _audit(
        db,
        user,
        "reveal",
        resource_type="event_subscription",
        resource_id=str(sub.id),
        display=sub.name,
        new_value={"rotated_secret_revealed": True},
    )
    await db.commit()
    await db.refresh(sub)
    return _to_response(sub, secret_plaintext=plaintext)


# ── Test + delivery inspection ─────────────────────────────────────────────


class TestResult(BaseModel):
    status: str  # "ok" | "error"
    status_code: int | None
    error: str | None


@router.post("/{sub_id}/test", response_model=TestResult)
async def test_subscription(
    sub_id: uuid.UUID, current_user: CurrentUser, _su: SuperAdmin, db: DB
) -> TestResult:
    """Push a synthetic event through the same signing + transport path
    the worker uses. Doesn't write to the outbox — explicit probe
    traffic, not retry-able. Returns the delivery outcome inline so
    the operator sees a 2xx vs error immediately."""
    sub = await db.get(EventSubscription, sub_id)
    if sub is None:
        raise HTTPException(status_code=404, detail="Subscription not found")
    secret = ""
    if sub.secret_encrypted:
        try:
            secret = decrypt_str(sub.secret_encrypted)
        except Exception as exc:  # noqa: BLE001
            return TestResult(
                status="error",
                status_code=None,
                error=f"secret decrypt failed: {exc}",
            )

    fake_id = uuid.uuid4()
    fake_payload: dict[str, Any] = {
        "event_id": str(fake_id),
        "event_type": "test.ping",
        "occurred_at": datetime.now(UTC).isoformat(),
        "actor": {
            "user_id": str(current_user.id),
            "display_name": current_user.display_name,
            "auth_source": "local",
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
    # In-memory EventOutbox stand-in so we can reuse ``_deliver_one``.
    fake_row = EventOutbox(
        id=fake_id,
        subscription_id=sub.id,
        event_type="test.ping",
        payload=fake_payload,
        state="in_flight",
        attempts=0,
        next_attempt_at=datetime.now(UTC),
    )

    import httpx as _httpx

    async with _httpx.AsyncClient() as client:
        status_code, error = await event_delivery._deliver_one(  # noqa: SLF001
            client, sub, fake_row, secret, "dev", event_delivery.overlap_secret(sub)
        )
    return TestResult(
        status="ok" if error is None else "error",
        status_code=status_code,
        error=error,
    )


@router.get("/{sub_id}/deliveries", response_model=list[WebhookDeliveryResponse])
async def list_deliveries(
    sub_id: uuid.UUID, _user: SuperAdmin, db: DB, limit: int = 100
) -> list[WebhookDeliveryResponse]:
    """Latest ``EventOutbox`` rows for one subscription. Includes
    dead-letter rows so the operator can see + retry them."""
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 500")
    res = await db.execute(
        select(EventOutbox)
        .where(EventOutbox.subscription_id == sub_id)
        .order_by(desc(EventOutbox.created_at))
        .limit(limit)
    )
    return [
        WebhookDeliveryResponse.model_validate(r, from_attributes=True) for r in res.scalars().all()
    ]


@router.post(
    "/deliveries/{delivery_id}/retry",
    response_model=WebhookDeliveryResponse,
)
async def retry_delivery(
    delivery_id: uuid.UUID, user: SuperAdmin, db: DB
) -> WebhookDeliveryResponse:
    row = await db.get(EventOutbox, delivery_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Delivery not found")
    if row.state == "delivered":
        raise HTTPException(
            status_code=409,
            detail="Delivery already succeeded — nothing to retry",
        )
    old = {"state": row.state, "attempts": row.attempts, "last_status_code": row.last_status_code}
    await event_delivery.reset_outbox_row(db, row)
    # Payload is deliberately not recorded; id + event type identify it.
    _audit(
        db,
        user,
        "retry",
        resource_type="event_outbox",
        resource_id=str(row.id),
        display=f"{row.event_type} (subscription {row.subscription_id})",
        old_value=old,
        new_value={"state": row.state, "attempts": row.attempts},
    )
    await db.commit()
    subscriptions_cache.invalidate()
    await db.refresh(row)
    return WebhookDeliveryResponse.model_validate(row, from_attributes=True)
