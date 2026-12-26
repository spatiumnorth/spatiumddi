"""Operator Copilot read for the appliance's trusted reverse proxy (#6129).

Superadmin only, like the REST endpoint: the list decides whose word the audit
log takes for a client's address. No write proposal: a wrong value changes
what every audit row records, so it stays a deliberate edit in the UI or API.
Not tagged with a feature module, so it does not vanish with one.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.permissions import is_effective_superadmin
from app.models.auth import User
from app.models.settings import PlatformSettings
from app.services.ai.tools.base import register_tool
from app.services.appliance.trusted_proxy import (
    broad_reasons,
    cluster_networks,
    node_subnets,
    not_admitted,
    usable_entries,
)


class FindTrustedProxyArgs(BaseModel):
    pass


@register_tool(
    name="find_trusted_proxy",
    permission="superadmin",
    description=(
        "Report the appliance's trusted reverse proxy (superadmin only): the "
        "addresses whose X-Forwarded-For the web UI's nginx believes, so the "
        "audit log shows the real client. Includes warnings when an entry is "
        "too broad or when the Web UI source restriction blocks a proxy. Use "
        "for 'why does the audit log show the proxy's address?' or 'which "
        "proxy is trusted?'. Empty = no proxy is trusted."
    ),
    args_model=FindTrustedProxyArgs,
    category="admin",
    default_enabled=True,
)
async def find_trusted_proxy(
    db: AsyncSession, user: User, args: FindTrustedProxyArgs
) -> dict[str, Any]:
    if not is_effective_superadmin(user):
        return {"error": "The trusted reverse proxy is restricted to superadmin users."}
    if not settings.appliance_mode:
        return {
            "supported": False,
            "summary": (
                "Not an appliance: the trusted proxy is set with "
                "FRONTEND_TRUSTED_PROXY_CIDRS (Compose) or "
                "frontend.trustedProxyCidrs (Helm)."
            ),
        }
    cfg = await db.get(PlatformSettings, 1)
    cidrs = usable_entries(cfg.trusted_proxy_cidrs) if cfg else []
    broad = broad_reasons(cidrs, await node_subnets(db), await cluster_networks(db))
    return {
        "supported": True,
        "cidrs": cidrs,
        "broad_warnings": broad,
        "blocked_by_web_ui": not_admitted(cidrs, cfg.web_ui_allowed_cidrs or []) if cfg else [],
        "summary": (
            "No reverse proxy is trusted."
            if not cidrs
            else f"Trusted reverse proxy: {', '.join(cidrs)}."
        ),
    }
