"""Embedded ACME *client* — Let's Encrypt issuance surface (issue #438 Phase 1).

Mounted at ``/api/v1/appliance/acme`` behind the ``security.certificates``
feature module (404 when the module is off). SpatiumDDI acts as an ACME
client against a public CA (Let's Encrypt), driving the RFC 8555 DNS-01
flow over its OWN managed DNS zones to issue a CA-trusted cert for the
appliance Web UI. The issued chain lands in the existing
``ApplianceCertificate`` storage + deploy path with ``source="letsencrypt"``.

Two persistence surfaces:

* ``ACMEClientAccount`` — the operator's ACME account at the CA (account
  key Fernet-encrypted at rest, NEVER returned). One per install in the
  common case; ``GET/PUT/DELETE /account`` manage it.
* ``ACMEOrder`` — one issuance attempt. ``POST /issue`` creates it
  (``pending``) + enqueues the Celery task that drives the flow; reads
  surface its status + ``last_error``.

Gated on the ``certificate_store`` resource type (#3067) — ``read`` for
reads, ``write`` for the account and issuance, ``delete`` for the account
delete — or on the ``appliance`` grant these routes took before (``read`` /
``admin``). An issue with ``activate: true`` (the default, which makes the
new cert the Web UI certificate) also needs ``admin`` on ``appliance``, as
does re-pointing or deleting the account on an appliance whose Web UI
certificate it renews.
Secret material (account key, EAB HMAC) NEVER leaves the server — the
account responses expose only an ``eab_hmac_set`` boolean. Every mutation
is audited (mirrors ``appliance/tls.py``).
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime
from urllib.parse import urlsplit

import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select, update

from app.api.deps import DB, CurrentUser
from app.api.v1.appliance.tls import require_web_ui_activation
from app.config import settings as app_settings
from app.core.celery_dispatch import dispatch
from app.core.crypto import encrypt_str
from app.core.permissions import (
    RESOURCE_TYPE_APPLIANCE,
    refuse_and_audit,
    require_certificate_store,
    user_has_permission,
)
from app.models.acme_client import (
    ACME_CHALLENGE_DNS01,
    ACME_CHALLENGE_HTTP01,
    ACME_CHALLENGE_TLSALPN01,
    ACME_ORDER_INVALID,
    ACME_ORDER_PENDING,
    ACME_ORDER_PROCESSING,
    ACMEClientAccount,
    ACMEOrder,
)
from app.models.appliance import CERT_SOURCE_LETSENCRYPT, ApplianceCertificate
from app.models.audit import AuditLog
from app.models.settings import PlatformSettings
from app.services.acme_client.directory import ON_TRIAL, same_directory
from app.services.api_token_scopes import read_only_post
from app.services.audit_chain import lock_audit_chain
from app.services.nettools.schemas import resolve_checked_target

logger = structlog.get_logger(__name__)

router = APIRouter()


# ── Response shapes ─────────────────────────────────────────────────


class ACMEAccountSummary(BaseModel):
    """ACME account metadata — NEVER the account key or EAB HMAC.

    ``eab_hmac_set`` is the only signal the UI gets about EAB material:
    a boolean, never the secret itself (mirrors the cert ``key`` and
    SNMP-community reveal-gating pattern).
    """

    id: uuid.UUID
    directory_url: str
    account_url: str | None
    email: str | None
    eab_kid: str | None
    eab_hmac_set: bool
    created_at: datetime
    modified_at: datetime


class ACMEOrderSummary(BaseModel):
    id: uuid.UUID
    domains: list[str]
    directory_url: str | None
    challenge_type: str
    dns_provider: str | None
    status: str
    order_url: str | None
    finalize_url: str | None
    certificate_id: uuid.UUID | None
    last_error: str | None
    allow_manual: bool
    # #3067 — whether a successful issue makes the cert the Web UI cert.
    activate: bool
    # While ``processing`` a manual order, the TXT records the operator
    # must add at their own DNS provider: [{fqdn, record_name, txt_value}].
    manual_challenges: list[dict]
    created_at: datetime
    modified_at: datetime


def _account_summary(row: ACMEClientAccount) -> ACMEAccountSummary:
    return ACMEAccountSummary(
        id=row.id,
        directory_url=row.directory_url,
        account_url=row.account_url,
        email=row.email,
        eab_kid=row.eab_kid,
        eab_hmac_set=row.eab_hmac_encrypted is not None,
        created_at=row.created_at,
        modified_at=row.modified_at,
    )


def _order_summary(row: ACMEOrder) -> ACMEOrderSummary:
    return ACMEOrderSummary(
        id=row.id,
        domains=list(row.domains),
        directory_url=row.directory_url,
        challenge_type=row.challenge_type,
        dns_provider=row.dns_provider,
        status=row.status,
        order_url=row.order_url,
        finalize_url=row.finalize_url,
        certificate_id=row.certificate_id,
        last_error=row.last_error,
        allow_manual=row.allow_manual,
        activate=row.activate_on_issue,
        manual_challenges=list(row.manual_challenges or []),
        created_at=row.created_at,
        modified_at=row.modified_at,
    )


# ── Request bodies ──────────────────────────────────────────────────


class ACMEAccountUpsert(BaseModel):
    # The ACME directory URL the account lives at. Validated https://
    # at the handler — http/unschemed is rejected so a misconfigured
    # directory can't smuggle account-key JWS over cleartext.
    directory_url: str = Field(min_length=1, max_length=2000)
    email: str | None = Field(default=None, max_length=255)
    # External Account Binding — only for CAs that require it (ZeroSSL,
    # some private CAs). Both NULL/omitted for Let's Encrypt. The HMAC
    # is write-only: supply it to set/replace, omit to leave unchanged.
    eab_kid: str | None = Field(default=None, max_length=255)
    eab_hmac_b64: str | None = Field(default=None, max_length=2000)


class ACMEIssueRequest(BaseModel):
    domains: list[str] = Field(min_length=1, max_length=100)
    challenge_type: str = Field(default=ACME_CHALLENGE_DNS01)
    # NULL = default path (SpatiumDDI's own managed zones via record_ops,
    # incl. cloud-hosted zones served through the agentless drivers).
    dns_provider: str | None = Field(default=None, max_length=64)
    # Phase 3: allow the manual DNS-01 fallback for domains whose zone
    # SpatiumDDI does NOT manage (operator adds the TXT at their own
    # provider; the order waits, showing the record, until it appears).
    allow_manual: bool = Field(default=False)
    # #3067 — make the issued cert the appliance's Web UI certificate (the
    # behaviour issuance always had, hence the default). That deploys it to
    # nginx, so it needs ``admin`` on ``appliance``; a certificate-store-only
    # caller issuing a DoT / DoH / DoQ cert passes ``false``.
    activate: bool = Field(default=True)
    # #7582 — the CA settings to order with. Leave out to use the current
    # account. Another CA does not become the current account, and renewals do
    # not move to it, until the order succeeds.
    account: ACMEAccountUpsert | None = None


class ACMEDomainResolution(BaseModel):
    """How one requested domain's dns-01 challenge would be solved."""

    domain: str
    challenge_fqdn: str
    managed: bool  # True → SpatiumDDI writes the TXT automatically
    zone_name: str | None  # the managed zone that covers it (if any)
    record_name: str | None  # relative TXT label inside that zone
    driver: str | None  # bind9 / powerdns / cloudflare / route53 / ...
    # Set when the choice is worth a second look, e.g. a more specific
    # internal zone also covers the name and was skipped (#1454).
    note: str | None = None


class ACMEPreviewRequest(BaseModel):
    domains: list[str] = Field(min_length=1, max_length=100)


async def _require_https(directory_url: str) -> str:
    """https only, and not a loopback / link-local / metadata host.

    The host is judged however it is spelled (``localhost``, ``127.1``,
    ``2130706433``, ``0x7f000001``) and, when it is a name, by what it
    resolves to. A name that does not resolve here is accepted: the client
    resolves and checks again on every connection, so the CA may simply not
    be reachable from where the request is made.
    """
    cleaned = directory_url.strip()
    if not cleaned.lower().startswith("https://"):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "directory_url must be an https:// URL",
        )
    host = urlsplit(cleaned).hostname or ""
    blocked = HTTPException(
        status.HTTP_422_UNPROCESSABLE_ENTITY,
        "directory_url must not point at a loopback, link-local or metadata address",
    )
    if not host:
        raise blocked
    try:
        _addr, err = await asyncio.wait_for(resolve_checked_target(host), timeout=5.0)
    except TimeoutError:
        return cleaned
    if err is not None and "blocked range" in err:
        raise blocked
    return cleaned


_same_directory = same_directory


async def _get_account(db: DB) -> ACMEClientAccount | None:
    """Return the single ACME account row (most-recent if duplicates)."""
    return (
        await db.execute(
            select(ACMEClientAccount).order_by(ACMEClientAccount.created_at.desc()).limit(1)
        )
    ).scalar_one_or_none()


# ── Account endpoints ───────────────────────────────────────────────


async def _require_admin_if_account_renews_web_ui(
    db: DB, user: CurrentUser, request: Request, display: str
) -> None:
    """Refuse (403, audited) a store-only caller re-pointing or removing the
    account while it renews the appliance's Web UI certificate (#3067).

    The renewal beat task renews the active Let's Encrypt certificate through
    this one account and the api deploys the result to nginx. Changing the CA
    (directory URL, EAB binding) or deleting the account therefore decides what
    the Web UI serves next, or lets it expire — appliance administration, not
    certificate-store work. Off an appliance nothing serves ``is_active``, and
    with no active Let's Encrypt cert the account renews nothing that nginx
    serves, so ``certificate_store`` alone is enough there.
    """
    if not app_settings.appliance_mode:
        return
    if user_has_permission(user, "admin", RESOURCE_TYPE_APPLIANCE):
        return
    renews_web_ui = (
        await db.execute(
            select(ApplianceCertificate.id)
            .where(
                ApplianceCertificate.is_active.is_(True),
                ApplianceCertificate.source == CERT_SOURCE_LETSENCRYPT,
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if renews_web_ui is None:
        return
    await refuse_and_audit(
        db,
        user,
        request,
        action="update_acme_account",
        resource_type="acme_client_account",
        resource_id="",
        resource_display=display,
        reason="permission denied (admin on appliance)",
        detail=(
            "This ACME account renews the appliance's Web UI certificate. "
            "Changing its CA or EAB binding, or deleting it, needs 'admin' on "
            "'appliance'."
        ),
    )


@router.get(
    "/account",
    response_model=ACMEAccountSummary | None,
    dependencies=[Depends(require_certificate_store("read"))],
    summary="Get the ACME account (no key material)",
)
async def get_account(db: DB) -> ACMEAccountSummary | None:
    row = await _get_account(db)
    return _account_summary(row) if row is not None else None


@router.put(
    "/account",
    response_model=ACMEAccountSummary,
    dependencies=[Depends(require_certificate_store("write"))],
    summary="Create or update the ACME account",
)
async def upsert_account(
    body: ACMEAccountUpsert,
    db: DB,
    user: CurrentUser,
    request: Request,
) -> ACMEAccountSummary:
    """Upsert the install's ACME account.

    A freshly-created account gets a locally-generated EC account key
    (Fernet-encrypted at rest); the CA-side ``account_url`` is left NULL
    and filled lazily by the orchestrator's ``ensure_account`` on the
    first order. Changing ``directory_url`` on an existing row clears the
    cached ``account_url`` so the next order re-registers at the new CA,
    and drops the stored EAB HMAC and the old CA's key ID: both were issued
    by the old CA, and the dialog asks for the new CA's values (or none)
    instead (#5303). A new ``eab_hmac_b64`` sent with the change is kept,
    with whatever ``eab_kid`` came with it. The same directory spelled
    differently (host case, trailing slash) is not a change.
    """
    directory_url = await _require_https(body.directory_url)

    row = await _get_account(db)
    if row is not None and (
        row.directory_url != directory_url or row.eab_kid != body.eab_kid or body.eab_hmac_b64
    ):
        await _require_admin_if_account_renews_web_ui(db, user, request, row.directory_url)

    row = await _save_account(db, user, row, body, directory_url)
    await db.commit()
    await db.refresh(row)
    logger.info(
        "acme_client_account_upserted",
        account_id=str(row.id),
        directory_url=row.directory_url,
    )
    return _account_summary(row)


async def _save_account(
    db: DB,
    user: CurrentUser,
    row: ACMEClientAccount | None,
    body: ACMEAccountUpsert,
    directory_url: str,
    *,
    on_trial: bool = False,
) -> ACMEClientAccount:
    """Write ``body`` onto ``row`` (a new account when None) and audit it.

    The caller has checked the permission, and commits.
    """
    hmac_cleared = False
    kid_cleared = False
    action = "update" if row is not None else "create"

    if row is None:
        # Generate a fresh EC-P256 account key. Done here (not in the
        # orchestrator) so the encrypted key is durable before any CA
        # round-trip — a re-run of the order reuses the same account.
        from app.services.acme_client.engine import generate_account_key_pem  # noqa: PLC0415

        account_key_pem = generate_account_key_pem()
        row = ACMEClientAccount(
            directory_url=directory_url,
            email=body.email,
            account_key_encrypted=encrypt_str(account_key_pem),
            eab_kid=body.eab_kid,
            eab_hmac_encrypted=(encrypt_str(body.eab_hmac_b64) if body.eab_hmac_b64 else None),
        )
        if on_trial:
            row.created_at = ON_TRIAL
        db.add(row)
    else:
        eab_kid = body.eab_kid
        if not _same_directory(row.directory_url, directory_url):
            # Re-pointed at a different CA — force re-registration.
            row.account_url = None
            if not body.eab_hmac_b64:
                hmac_cleared = row.eab_hmac_encrypted is not None
                row.eab_hmac_encrypted = None
                # A client that re-sends what it read keeps the old CA's
                # key ID; without the old HMAC it binds nothing (#5303).
                if eab_kid is not None and eab_kid == row.eab_kid:
                    eab_kid = None
                # The audit row says the old key ID went, whether this Save
                # re-sent it or (as the dialog does) sent it blank.
                kid_cleared = row.eab_kid is not None and eab_kid is None
        row.directory_url = directory_url
        row.email = body.email
        row.eab_kid = eab_kid
        # HMAC is write-only: only replace when a new value is supplied.
        if body.eab_hmac_b64:
            row.eab_hmac_encrypted = encrypt_str(body.eab_hmac_b64)

    # Configuring an ACME account is the operator's explicit opt-in to LE
    # issuance — flip the documented ``acme_enabled`` gate on (issuance is
    # then additionally RBAC- + feature-module-gated). DELETE clears it.
    settings = await db.get(PlatformSettings, 1)
    if settings is not None:
        settings.acme_enabled = True

    await db.flush()
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action=action,
            resource_type="acme_client_account",
            resource_id=str(row.id),
            resource_display=row.directory_url,
            new_value={
                "directory_url": row.directory_url,
                "email": row.email,
                "eab_kid": row.eab_kid,
                "eab_hmac_set": row.eab_hmac_encrypted is not None,
                **({"eab_hmac_cleared": True} if hmac_cleared else {}),
                **({"eab_kid_cleared": True} if kid_cleared else {}),
            },
            result="success",
        )
    )
    return row


async def _account_for_issue(
    db: DB, user: CurrentUser, body: ACMEAccountUpsert, request: Request
) -> ACMEClientAccount:
    """The account a request that brings its own CA settings is ordered with.

    At the current CA that is the current account. At another CA it is an
    account on trial beside it (#7582): the current one, and so the renewals,
    stay as they are unless the order succeeds.
    """
    directory_url = await _require_https(body.directory_url)
    current = await _get_account(db)
    at_current = current is not None and same_directory(current.directory_url, directory_url)
    if current is not None and (
        not at_current or current.eab_kid != body.eab_kid or body.eab_hmac_b64
    ):
        await _require_admin_if_account_renews_web_ui(db, user, request, current.directory_url)
    if current is None or at_current:
        return await _save_account(db, user, current, body, directory_url)
    rows = (
        await db.execute(select(ACMEClientAccount).order_by(ACMEClientAccount.created_at.desc()))
    ).scalars()
    other = next((r for r in rows if same_directory(r.directory_url, directory_url)), None)
    if other is not None and not body.eab_kid and not body.eab_hmac_b64:
        # The form is filled from the current account, not from this one.
        body = body.model_copy(update={"eab_kid": other.eab_kid})
    return await _save_account(db, user, other, body, directory_url, on_trial=True)


@router.delete(
    "/account",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_certificate_store("delete"))],
    summary="Delete the ACME account",
)
async def delete_account(db: DB, user: CurrentUser, request: Request) -> None:
    row = await _get_account(db)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no ACME account configured")
    await _require_admin_if_account_renews_web_ui(db, user, request, row.directory_url)
    account_id = row.id
    directory_url = row.directory_url
    # Removing the account is the operator's opt-out — clear the issuance
    # gate so a stray POST /issue can't drive a CA round-trip afterwards.
    settings = await db.get(PlatformSettings, 1)
    if settings is not None:
        settings.acme_enabled = False
    # Orders FK acme_client_account.id ON DELETE CASCADE — deleting the
    # account sweeps its order history too.
    # With it any account a request at another CA left behind (#7582).
    for other in (await db.execute(select(ACMEClientAccount))).scalars().all():
        await db.delete(other)
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="delete",
            resource_type="acme_client_account",
            resource_id=str(account_id),
            resource_display=directory_url,
            result="success",
        )
    )
    await db.commit()
    logger.info("acme_client_account_deleted", account_id=str(account_id))


# ── Preview ─────────────────────────────────────────────────────────


@router.post(
    "/preview",
    response_model=list[ACMEDomainResolution],
    dependencies=[Depends(require_certificate_store("read"))],
    summary="Preview how each domain's DNS-01 challenge would be solved",
)
@read_only_post
async def preview_domains(body: ACMEPreviewRequest, db: DB) -> list[ACMEDomainResolution]:
    """For each domain, report whether a SpatiumDDI-managed zone covers it
    (auto-solve, incl. cloud-hosted zones via the agentless drivers) or
    whether it needs the manual TXT fallback. Drives the Issue modal's
    per-domain status table. Read-only: nothing is written and no CA or
    DNS provider is contacted."""
    from app.services.acme_client import dns01  # noqa: PLC0415

    out: list[ACMEDomainResolution] = []
    for raw in body.domains:
        domain = raw.strip()
        if not domain:
            continue
        match = await dns01.resolve_managed(db, domain)
        note = None
        if match is not None and match.skipped_zone_name:
            note = (
                f"internal zone {match.skipped_zone_name} also covers this name; "
                f"the TXT goes into the public zone {match.zone_name} instead"
            )
        out.append(
            ACMEDomainResolution(
                domain=domain,
                challenge_fqdn=dns01.challenge_fqdn(domain),
                managed=match is not None,
                zone_name=match.zone_name if match else None,
                record_name=match.record_name if match else None,
                driver=match.driver if match else None,
                note=note,
            )
        )
    return out


# ── Order endpoints ─────────────────────────────────────────────────

# #7150 — the answer when the job of an order cannot be sent, and the order's
# ``last_error``.
_JOB_NOT_SENT = (
    "The certificate was not requested: the job queue (Redis) did not answer. "
    "Request it again in a minute."
)


async def _end_unsent_order(db: DB, user: CurrentUser, order: ACMEOrder) -> bool:
    """End an order whose job could not be sent (#7150). False if it has a job.

    Left ``pending`` it would never run, and it would hold up the renewal of
    every certificate with its names. A send can fail after the job went out:
    an order that a worker has taken up by now is left to it, and a job that
    comes later finds the order ended and leaves it (``run_order``).
    """
    # The audit chain before the order's row, as ``cancel_order`` takes them:
    # the other way round, a cancel of this order could deadlock with it.
    await lock_audit_chain(db)
    ended = await db.execute(
        update(ACMEOrder)
        .where(ACMEOrder.id == order.id, ACMEOrder.status == ACME_ORDER_PENDING)
        .values(status=ACME_ORDER_INVALID, last_error=_JOB_NOT_SENT)
        .returning(ACMEOrder.id)
    )
    if ended.scalar_one_or_none() is None:
        await db.rollback()  # lets the audit chain go
        await db.refresh(order)
        return False
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="acme_issue",
            resource_type="acme_order",
            resource_id=str(order.id),
            resource_display=", ".join(order.domains),
            result="error",
            error_detail=_JOB_NOT_SENT,
        )
    )
    await db.commit()
    return True


@router.post(
    "/issue",
    response_model=ACMEOrderSummary,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_certificate_store("write"))],
    summary="Request a certificate via Let's Encrypt (DNS-01)",
)
async def issue_certificate(
    body: ACMEIssueRequest,
    db: DB,
    user: CurrentUser,
    request: Request,
) -> ACMEOrderSummary:
    """Create a ``pending`` ACME order + enqueue the issuance task.

    Requires an ACME account (``PUT /account``) or ``account`` settings in the
    body, which are written with the order or not at all. The
    Celery task ``app.tasks.acme.run_acme_order`` then drives the full
    DNS-01 flow off the request thread; poll ``GET /orders/{id}`` for
    progress (``processing`` → ``valid`` / ``invalid``). When the task cannot
    be sent, the order ends and the answer is a 503 (#7150).
    """
    if body.activate:
        await require_web_ui_activation(db, user, request, ", ".join(body.domains))
    if body.challenge_type == ACME_CHALLENGE_TLSALPN01:
        # tls-alpn-01 needs a per-challenge ``acme-tls/1`` cert served on
        # :443 — the nginx/k3s appliance terminates TLS itself and can't
        # swap that in, so it's unsupported on this topology (see #438).
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "tls-alpn-01 is not supported on this deployment — use dns-01 or http-01",
        )
    if body.challenge_type not in (ACME_CHALLENGE_DNS01, ACME_CHALLENGE_HTTP01):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"unsupported challenge type {body.challenge_type!r} — use dns-01 or http-01",
        )

    domains = [d.strip() for d in body.domains if d and d.strip()]
    if not domains:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "at least one non-empty domain is required",
        )

    if body.account is not None:
        account = await _account_for_issue(db, user, body.account, request)
    else:
        account = await _get_account(db)
    if account is None:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "no ACME account configured — set one via PUT /api/v1/appliance/acme/account first",
        )

    settings = await db.get(PlatformSettings, 1)
    if settings is None or not settings.acme_enabled:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "ACME issuance is disabled — (re)configure the ACME account "
            "(PUT /api/v1/appliance/acme/account) to enable it",
        )

    order = ACMEOrder(
        account_id=account.id,
        domains=domains,
        directory_url=account.directory_url,  # #5361 — pin the CA at placement
        challenge_type=body.challenge_type,
        dns_provider=body.dns_provider,
        allow_manual=body.allow_manual,
        activate_on_issue=body.activate,
        status=ACME_ORDER_PENDING,
    )
    db.add(order)
    await db.flush()

    # NOTE (#1529): the issuance shape is deliberately NOT recorded on
    # ``platform_settings`` here. These settings used to be written at
    # order *creation*, so a later issue attempt for different domains —
    # even one that failed — changed what the active cert would be
    # renewed for. The shape now lives on the order itself; the
    # orchestrator copies it to settings only when an order SUCCEEDS,
    # and the renewal sweep reads the per-certificate shape from the
    # successful order that produced the cert.

    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="acme_issue",
            resource_type="acme_order",
            resource_id=str(order.id),
            resource_display=", ".join(domains),
            new_value={
                "domains": domains,
                "challenge_type": order.challenge_type,
                "dns_provider": order.dns_provider,
            },
            result="success",
        )
    )
    await db.commit()
    await db.refresh(order)

    # Enqueue by the registered task name (lazy import keeps celery_app
    # out of the request import path; #218 — task is in both the worker
    # include list and task_routes so this dispatch can't silently fail).
    from app.tasks.acme import run_acme_order  # noqa: PLC0415

    try:
        await dispatch(run_acme_order, str(order.id))
    except Exception as exc:  # noqa: BLE001 — whatever the broker raises
        logger.warning("acme_client_order_enqueue_failed", order_id=str(order.id), error=str(exc))
        if await _end_unsent_order(db, user, order):
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, _JOB_NOT_SENT) from exc
    logger.info(
        "acme_client_order_enqueued",
        order_id=str(order.id),
        domains=domains,
    )
    return _order_summary(order)


@router.get(
    "/orders",
    response_model=list[ACMEOrderSummary],
    dependencies=[Depends(require_certificate_store("read"))],
    summary="List ACME orders (newest first)",
)
async def list_orders(db: DB) -> list[ACMEOrderSummary]:
    result = await db.execute(select(ACMEOrder).order_by(ACMEOrder.created_at.desc()))
    return [_order_summary(row) for row in result.scalars().all()]


@router.get(
    "/orders/{order_id:uuid}",
    response_model=ACMEOrderSummary,
    dependencies=[Depends(require_certificate_store("read"))],
    summary="Get one ACME order",
)
async def get_order(order_id: uuid.UUID, db: DB) -> ACMEOrderSummary:
    row = await db.get(ACMEOrder, order_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "order not found")
    return _order_summary(row)


@router.post(
    "/orders/{order_id:uuid}/cancel",
    response_model=ACMEOrderSummary,
    dependencies=[Depends(require_certificate_store("write"))],
    summary="Cancel an in-flight ACME order",
)
async def cancel_order(
    order_id: uuid.UUID,
    db: DB,
    user: CurrentUser,
) -> ACMEOrderSummary:
    """Mark a pending/processing order ``invalid`` so the UI stops polling.

    This is a local bookkeeping cancel — it doesn't recall the CA-side
    order (RFC 8555 has no client-driven order-cancel; orders just
    expire). A valid (already-issued) order can't be cancelled.
    """
    row = await db.get(ACMEOrder, order_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "order not found")
    if row.status not in (ACME_ORDER_PENDING, ACME_ORDER_PROCESSING):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"order is '{row.status}' — only pending/processing orders can be cancelled",
        )

    row.status = ACME_ORDER_INVALID
    row.last_error = "cancelled by operator"
    db.add(
        AuditLog(
            user_id=user.id,
            user_display_name=user.display_name,
            auth_source=user.auth_source,
            action="acme_cancel",
            resource_type="acme_order",
            resource_id=str(row.id),
            resource_display=", ".join(row.domains),
            result="success",
        )
    )
    await db.commit()
    await db.refresh(row)
    logger.info("acme_client_order_cancelled", order_id=str(row.id))
    return _order_summary(row)
