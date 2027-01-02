"""Operator-Copilot tools for the LoRaWAN registry (#4747, part of #543).

Read-only tools over gateways, NetIDs and DevAddr blocks. All gated on
the ``network.lorawan`` feature module so they leave the registry in
lock-step with the feature surface.

No ``propose_*`` write tools, matching every other #543 vertical
(``bacnet``, ``ot``, ``dicom``): every write here is plain CRUD an
operator performs in the UI, and shipping write proposals for a
brand-new table before anyone has used it would be speculative.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field
from sqlalchemy import ColumnElement, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import User
from app.models.ipam import IPAddress
from app.models.lorawan import LoRaWANDevAddrBlock, LoRaWANGateway, LoRaWANNetID
from app.services.ai.tools.base import register_tool
from app.services.lorawan.registry import eui_search_needle, netid_prefix_range

_MODULE = "network.lorawan"


class FindLoRaWANGatewaysArgs(BaseModel):
    gateway_eui: str | None = Field(
        default=None, description="Exact EUI-64; ``:`` or ``-`` separators allowed."
    )
    subnet_id: UUID | None = Field(default=None, description="Restrict to one subnet.")
    channel_plan: str | None = Field(default=None, description="e.g. EU868, US915.")
    q: str | None = Field(
        default=None, description="Case-insensitive substring on name, vendor, model or EUI."
    )
    limit: int = Field(default=100, ge=1, le=500)


@register_tool(
    name="find_lorawan_gateways",
    permission=("read", "lorawan_gateway"),
    description=(
        "List LoRaWAN gateways with their EUI-64, IP address and channel plan. "
        "Use this to answer 'which gateway holds EUI X', 'what LoRaWAN gear is "
        "on this subnet', or to find a gateway by name or vendor."
    ),
    args_model=FindLoRaWANGatewaysArgs,
    category="network",
    module=_MODULE,
    default_enabled=True,
)
async def find_lorawan_gateways(
    db: AsyncSession, user: User, args: FindLoRaWANGatewaysArgs
) -> list[dict[str, Any]]:
    _ = user
    stmt = select(LoRaWANGateway, IPAddress).outerjoin(
        IPAddress, IPAddress.id == LoRaWANGateway.ip_address_id
    )
    if args.gateway_eui is not None:
        # A malformed EUI matches nothing, so compare what was typed.
        eui = eui_search_needle(args.gateway_eui) or args.gateway_eui
        stmt = stmt.where(LoRaWANGateway.gateway_eui == eui)
    if args.subnet_id is not None:
        stmt = stmt.where(LoRaWANGateway.subnet_id == args.subnet_id)
    if args.channel_plan is not None:
        stmt = stmt.where(LoRaWANGateway.channel_plan == args.channel_plan)
    if args.q:
        needle = f"%{args.q}%"
        clauses: list[ColumnElement[bool]] = [
            LoRaWANGateway.name.ilike(needle),
            LoRaWANGateway.vendor.ilike(needle),
            LoRaWANGateway.model_name.ilike(needle),
            LoRaWANGateway.gateway_eui.ilike(needle),
        ]
        if fragment := eui_search_needle(args.q):
            clauses.append(LoRaWANGateway.gateway_eui.contains(fragment))
        stmt = stmt.where(or_(*clauses))
    stmt = stmt.order_by(LoRaWANGateway.name.asc()).limit(args.limit)

    return [
        {
            "id": str(gw.id),
            "gateway_eui": gw.gateway_eui,
            "name": gw.name,
            "vendor": gw.vendor,
            "model_name": gw.model_name,
            "location": gw.location,
            "address": str(ip.address) if ip is not None else None,
            "subnet_id": str(gw.subnet_id) if gw.subnet_id else None,
            "channel_plan": gw.channel_plan,
            "seen_via": gw.seen_via,
            "last_seen_at": gw.last_seen_at.isoformat() if gw.last_seen_at else None,
        }
        for gw, ip in (await db.execute(stmt)).all()
    ]


class CountLoRaWANGatewaysArgs(BaseModel):
    subnet_id: UUID | None = Field(default=None, description="Restrict to one subnet.")


@register_tool(
    name="count_lorawan_gateways",
    permission=("read", "lorawan_gateway"),
    description=(
        "Count LoRaWAN gateways, with a breakdown of how many have no IPAM "
        "address anchored yet. Quick health rollup for a LoRaWAN deployment."
    ),
    args_model=CountLoRaWANGatewaysArgs,
    category="network",
    module=_MODULE,
    default_enabled=True,
)
async def count_lorawan_gateways(
    db: AsyncSession, user: User, args: CountLoRaWANGatewaysArgs
) -> dict[str, Any]:
    _ = user
    stmt = select(
        func.count(LoRaWANGateway.id),
        func.count(LoRaWANGateway.id).filter(LoRaWANGateway.ip_address_id.is_(None)),
    )
    if args.subnet_id is not None:
        stmt = stmt.where(LoRaWANGateway.subnet_id == args.subnet_id)
    total, unanchored = (await db.execute(stmt)).one()
    return {"total": int(total), "without_ip_address": int(unanchored)}


class FindLoRaWANNetIDsArgs(BaseModel):
    limit: int = Field(default=100, ge=1, le=500)


@register_tool(
    name="find_lorawan_netids",
    permission=("read", "lorawan_gateway"),
    description=(
        "List this install's LoRaWAN NetIDs with their Type and the DevAddr "
        "range each one owns, per LoRa Alliance Backend Interfaces (TS002)."
    ),
    args_model=FindLoRaWANNetIDsArgs,
    category="network",
    module=_MODULE,
    default_enabled=True,
)
async def find_lorawan_netids(
    db: AsyncSession, user: User, args: FindLoRaWANNetIDsArgs
) -> list[dict[str, Any]]:
    _ = user
    rows = (
        (
            await db.execute(
                select(LoRaWANNetID).order_by(LoRaWANNetID.netid_value.asc()).limit(args.limit)
            )
        )
        .scalars()
        .all()
    )
    result = []
    for netid in rows:
        start, end = netid_prefix_range(netid.netid_value)
        result.append(
            {
                "id": str(netid.id),
                "netid_value": f"{netid.netid_value:#08x}",
                "netid_type": netid.netid_type,
                "name": netid.name,
                "prefix_start_devaddr": f"{start:#010x}",
                "prefix_end_devaddr": f"{end:#010x}",
            }
        )
    return result


class FindLoRaWANDevAddrBlocksArgs(BaseModel):
    netid_id: UUID | None = Field(default=None, description="Restrict to one NetID.")
    limit: int = Field(default=100, ge=1, le=500)


@register_tool(
    name="find_lorawan_devaddr_blocks",
    permission=("read", "lorawan_gateway"),
    description=(
        "List DevAddr blocks carved out of this install's NetID(s) — the "
        "tenant/region address-planning sub-ranges."
    ),
    args_model=FindLoRaWANDevAddrBlocksArgs,
    category="network",
    module=_MODULE,
    default_enabled=True,
)
async def find_lorawan_devaddr_blocks(
    db: AsyncSession, user: User, args: FindLoRaWANDevAddrBlocksArgs
) -> list[dict[str, Any]]:
    _ = user
    stmt = select(LoRaWANDevAddrBlock)
    if args.netid_id is not None:
        stmt = stmt.where(LoRaWANDevAddrBlock.netid_id == args.netid_id)
    stmt = stmt.order_by(LoRaWANDevAddrBlock.start_devaddr.asc()).limit(args.limit)
    return [
        {
            "id": str(block.id),
            "netid_id": str(block.netid_id),
            "name": block.name,
            "start_devaddr": f"{block.start_devaddr:#010x}",
            "end_devaddr": f"{block.end_devaddr:#010x}",
        }
        for block in (await db.execute(stmt)).scalars().all()
    ]
