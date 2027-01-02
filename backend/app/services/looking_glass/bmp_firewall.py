"""What the appliance firewall must open for BMP (#4625).

The collector runs with host networking, so its BMP listener is behind the
node's ``input`` chain. It is opened only to the source addresses of the
enabled BMP routers of the collector(s) on that node — BMP has no
authentication, so never to ``any``.

A collector belongs to an appliance by ``appliance_id``, or, because the agent
registers without one, by hostname under the shared ownership rule
(``services/appliance/ownership``): case-blind, and only for an approved
appliance whose hostname no other approved appliance shares.
"""

from __future__ import annotations

import ipaddress
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.models.bgp_looking_glass import BGPLGBMPRouter, LookingGlassCollector
from app.services.appliance.ownership import hostname_is_unambiguous, hostname_sql, norm_host
from app.services.feature_modules import is_module_enabled

# The collector's default listener port (IANA has none assigned for BMP; the
# agent's ``BMP_PORT`` default).
BMP_PORT = 1790


async def collector_appliance_ids(db: AsyncSession, collector_id: uuid.UUID) -> list[uuid.UUID]:
    collector = await db.get(LookingGlassCollector, collector_id)
    if collector is None:
        return []
    if collector.appliance_id is not None:
        return [collector.appliance_id]
    host = norm_host(collector.host or "")
    if not host:
        return []
    return list(
        (
            await db.execute(
                select(Appliance.id).where(
                    Appliance.state == APPLIANCE_STATE_APPROVED,
                    hostname_sql(Appliance.hostname) == host,
                )
            )
        )
        .scalars()
        .all()
    )


async def bmp_firewall_inputs(
    db: AsyncSession, appliance: Appliance
) -> tuple[int | None, list[str]]:
    """``(port, router host CIDRs)`` for this appliance, or ``(None, [])``."""
    if "looking-glass" not in (appliance.assigned_roles or []):
        return None, []
    if not await is_module_enabled(db, "network.looking_glass"):
        return None, []
    claim_by_host = (
        appliance.state == APPLIANCE_STATE_APPROVED
        and bool(appliance.hostname)
        and await hostname_is_unambiguous(db, appliance)
    )
    mine = norm_host(appliance.hostname or "")
    rows = (
        await db.execute(
            select(BGPLGBMPRouter.source_address, LookingGlassCollector)
            .join(LookingGlassCollector)
            .where(BGPLGBMPRouter.enabled.is_(True), LookingGlassCollector.enabled.is_(True))
        )
    ).all()
    cidrs: set[str] = set()
    for address, collector in rows:
        if collector.appliance_id == appliance.id or (
            claim_by_host
            and collector.appliance_id is None
            and norm_host(collector.host or "") == mine
        ):
            addr = ipaddress.ip_address(str(address).split("/")[0])
            cidrs.add(f"{addr}/{addr.max_prefixlen}")
    if not cidrs:
        return None, []
    return BMP_PORT, sorted(cidrs)


__all__ = ["BMP_PORT", "bmp_firewall_inputs", "collector_appliance_ids"]
