"""Say at start-up when an assigned DNS / DHCP role has no agent key (#5111).

With ``DNS_AGENT_KEY`` / ``DHCP_AGENT_KEY`` empty the control plane answers
every agent registration with 503, and the supervisor holds the role back
(#4646). The first sign used to be that quiet 503. Non-fatal: it only reads.
"""

from __future__ import annotations

import asyncio

import structlog
from sqlalchemy import select

from app.config import settings
from app.models.appliance import Appliance
from app.services.appliance.cluster_dns_group import DNS_ROLES

logger = structlog.get_logger(__name__)

_TIMEOUT_SECONDS = 5.0


async def log_agent_key_gaps() -> list[str]:
    """Log one error per empty key whose role some appliance is assigned.

    Returns the env var names logged (for tests)."""
    from app.db import AsyncSessionLocal  # noqa: PLC0415

    gaps: list[str] = []
    try:

        async def _read() -> list[list[str] | None]:
            async with AsyncSessionLocal() as db:
                return list((await db.execute(select(Appliance.assigned_roles))).scalars().all())

        # Bounded: a read-only courtesy must never hold api start-up.
        rows = await asyncio.wait_for(_read(), timeout=_TIMEOUT_SECONDS)
        roles = {r for assigned in rows for r in (assigned or [])}
        for env, empty, wanted in (
            ("DNS_AGENT_KEY", not settings.dns_agent_key, roles & DNS_ROLES),
            ("DHCP_AGENT_KEY", not settings.dhcp_agent_key, roles & {"dhcp"}),
        ):
            if empty and wanted:
                gaps.append(env)
                logger.error(
                    "agent_key_missing_for_assigned_role",
                    env=env,
                    roles=sorted(wanted),
                    impact="agent registration is refused with 503 and the role stays off",
                    fix=(
                        "check that the agent-key Secret exists, then restart the api "
                        "and worker pods so they read it"
                    ),
                )
    except Exception as exc:  # noqa: BLE001
        logger.debug("agent_key_gap_check_skipped", reason=str(exc))
    return gaps
