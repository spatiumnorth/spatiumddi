"""``/api/v1/appliance/trusted-proxy`` — the appliance's trusted reverse proxy (#6129).

Superadmin only, read and write: the list decides whose word the audit log
takes for a client's address. Appliance control planes only: a Compose or
Kubernetes install configures its own frontend
(``FRONTEND_TRUSTED_PROXY_CIDRS`` / ``frontend.trustedProxyCidrs``), so GET
reports ``supported: false`` with the reason and PUT is refused.

Deliberately not under the ``appliance.firewall`` module: it is not a firewall
policy, and it must not disappear with that toggle.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator

from app.api.deps import DB, SuperAdmin
from app.config import settings
from app.core.agent_wake import HOSTCONFIG_ALL, publish_wake
from app.core.request_meta import get_trusted_client_ip
from app.models.audit import AuditLog
from app.models.settings import PlatformSettings
from app.services.appliance.trusted_proxy import (
    MAX_ENTRIES,
    broad_reasons,
    cluster_networks,
    node_subnets,
    not_admitted,
    parse_entries,
    usable_entries,
)

router = APIRouter()

UNSUPPORTED_REASON = (
    "This install is not a SpatiumDDI appliance. Set the trusted proxy where you "
    "run the frontend: FRONTEND_TRUSTED_PROXY_CIDRS in .env for Docker Compose, "
    "or frontend.trustedProxyCidrs in the Helm values for Kubernetes."
)


class TrustedProxyNodeSubnet(BaseModel):
    node: str
    network: str


class TrustedProxyResponse(BaseModel):
    #: False on Compose / Kubernetes installs, with the reason below.
    supported: bool
    unsupported_reason: str | None
    cidrs: list[str]
    max_entries: int
    #: The address this request is recorded as coming from. Behind a proxy
    #: that is not yet trusted it is the proxy's address.
    caller_ip: str | None
    node_subnets: list[TrustedProxyNodeSubnet]
    #: Entries that trust more than a proxy (see ``broad_reasons``).
    broad_warnings: list[str]
    #: Trusted proxies the Web UI source restriction does not let through.
    blocked_by_web_ui: list[str]


class SetTrustedProxyRequest(BaseModel):
    cidrs: list[str] = Field(default_factory=list, max_length=MAX_ENTRIES * 4)
    #: Required when an entry trusts more than a proxy: wider than /24 (IPv4)
    #: or /64 (IPv6), or holding a node's or the cluster's own addresses.
    acknowledge_broad: bool = False

    @field_validator("cidrs")
    @classmethod
    def _canonical(cls, v: list[str]) -> list[str]:
        return parse_entries(v)


async def _response(db: DB, cfg: PlatformSettings | None, request: Request) -> TrustedProxyResponse:
    supported = bool(settings.appliance_mode)
    # A row edited by hand must not 500 the page that would let it be fixed.
    cidrs = usable_entries(cfg.trusted_proxy_cidrs) if cfg else []
    subnets = await node_subnets(db) if supported else []
    cluster = await cluster_networks(db) if supported else []
    return TrustedProxyResponse(
        supported=supported,
        unsupported_reason=None if supported else UNSUPPORTED_REASON,
        cidrs=cidrs,
        max_entries=MAX_ENTRIES,
        caller_ip=get_trusted_client_ip(request),
        node_subnets=[TrustedProxyNodeSubnet(node=s.node, network=str(s.network)) for s in subnets],
        broad_warnings=broad_reasons(cidrs, subnets, cluster),
        blocked_by_web_ui=not_admitted(cidrs, cfg.web_ui_allowed_cidrs or []) if cfg else [],
    )


@router.get("/trusted-proxy", response_model=TrustedProxyResponse)
async def get_trusted_proxy(
    request: Request, db: DB, current_user: SuperAdmin
) -> TrustedProxyResponse:
    return await _response(db, await db.get(PlatformSettings, 1), request)


@router.put("/trusted-proxy", response_model=TrustedProxyResponse)
async def set_trusted_proxy(
    body: SetTrustedProxyRequest, request: Request, db: DB, current_user: SuperAdmin
) -> TrustedProxyResponse:
    if not settings.appliance_mode:
        raise HTTPException(status.HTTP_409_CONFLICT, UNSUPPORTED_REASON)
    cfg = await db.get(PlatformSettings, 1)
    old = list(cfg.trusted_proxy_cidrs or []) if cfg else []
    if body.cidrs == old:
        return await _response(db, cfg, request)
    broad = broad_reasons(body.cidrs, await node_subnets(db), await cluster_networks(db))
    if broad and not body.acknowledge_broad:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                " ".join(broad) + " List only the proxy's own address, or pass "
                "acknowledge_broad=true to trust it anyway."
            ),
        )
    if cfg is None:
        cfg = PlatformSettings(id=1)
        db.add(cfg)
        await db.flush()
    cfg.trusted_proxy_cidrs = body.cidrs
    db.add(
        AuditLog(
            action="update",
            resource_type="platform_settings",
            resource_id="1",
            resource_display="trusted reverse proxy",
            user_id=current_user.id,
            user_display_name=current_user.username,
            auth_source=current_user.auth_source,
            source_ip=get_trusted_client_ip(request),
            result="success",
            changed_fields=["trusted_proxy_cidrs"],
            old_value={"trusted_proxy_cidrs": old},
            new_value={
                "trusted_proxy_cidrs": body.cidrs,
                "acknowledge_broad": bool(broad),
            },
        )
    )
    await db.commit()
    # The seed supervisor writes the list into the frontend's release values.
    await publish_wake(HOSTCONFIG_ALL)
    return await _response(db, cfg, request)
