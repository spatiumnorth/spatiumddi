"""Copilot tool for the DNS resolution simulator (#4726)."""

from __future__ import annotations

import uuid
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import User
from app.services.ai.tools.base import register_tool
from app.services.dns.simulate import SimulationError, simulate_query

_NEEDS = ("dns_group", "dns_zone", "dns_record", "dns_blocklist")


class SimulateDNSQueryArgs(BaseModel):
    client_ip: str = Field(description="The client's source IP address.")
    name: str = Field(description="The query name, e.g. www.example.com.")
    record_type: str = Field(default="A", description="Query type: A, AAAA, MX, TXT, ...")
    group_id: str | None = Field(
        default=None,
        description="DNS server group UUID. Optional when there is exactly one group.",
    )
    tsig_key: str | None = Field(
        default=None, description="Name of the TSIG key the client signs with, if any."
    )
    destination_ip: str | None = Field(
        default=None,
        description="The server address the client queried (for views with match-destinations).",
    )


@register_tool(
    name="simulate_dns_query",
    permission=("read", "dns_group"),
    description=(
        "Answer 'what does this client see?' for a DNS name, computed from the "
        "control plane's configuration with no query sent: which view the client "
        "matches (match-clients / match-destinations in order, naming the ACL entry), "
        "the zone that holds the name in that view, any response-policy (blocklist) "
        "rule that acts first (rule, list, action, and the exception that overrode "
        "it), and the resulting answer or NXDOMAIN / REFUSED / forward / recursion. "
        "Each step carries a one-line reason. Read-only."
    ),
    args_model=SimulateDNSQueryArgs,
    category="dns",
    module="core.dns",
)
async def simulate_dns_query(
    db: AsyncSession, user: User, args: SimulateDNSQueryArgs
) -> dict[str, Any]:
    # The REST twin needs every type it reads (see ``_DNS_TOOLS_ROUTE_TYPES``).
    from app.core.permissions import type_level_allows  # noqa: PLC0415

    if not all(type_level_allows(user, "read", t) for t in _NEEDS):
        return {"error": f"permission denied: need 'read' on each of {list(_NEEDS)}"}
    gid: uuid.UUID | None = None
    if args.group_id:
        try:
            gid = uuid.UUID(args.group_id)
        except ValueError:
            return {"error": f"group_id {args.group_id!r} is not a UUID"}
    try:
        result = await simulate_query(
            db,
            group_id=gid,
            client_ip=args.client_ip,
            qname=args.name,
            qtype=args.record_type,
            tsig_key=args.tsig_key,
            destination_ip=args.destination_ip,
        )
    except SimulationError as exc:
        return {"error": str(exc)}
    return result.model_dump(mode="json")
