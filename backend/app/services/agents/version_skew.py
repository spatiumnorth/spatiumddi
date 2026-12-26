"""Which DNS / DHCP agents run another release than the control plane (#5941).

The server lists, the copilot tools and the ``agent_version_skew`` alert all
read the verdict from here, so they cannot disagree. The ordering itself is
``app.core.versions.version_skew``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.versions import canonical_version, version_skew
from app.drivers.dhcp import is_agentless as is_agentless_dhcp
from app.drivers.dns import is_agentless as is_agentless_dns
from app.models.dhcp import DHCPServer
from app.models.dns import DNSServer

VersionSkew = Literal["same", "behind", "ahead", "unknown", "not_applicable"]

# The two verdicts that mean "another release than the control plane".
DIFFERS: frozenset[str] = frozenset({"behind", "ahead"})


def control_plane_version() -> str:
    """The release this api / worker process runs, in its one spelling."""
    return canonical_version(settings.version, settings.app_version)


def _skew(agent_version: str | None, *, agentless: bool) -> VersionSkew:
    if agentless:
        return "not_applicable"
    return version_skew(agent_version, control_plane_version())  # type: ignore[return-value]


def dns_server_skew(driver: str, agent_version: str | None) -> VersionSkew:
    return _skew(agent_version, agentless=is_agentless_dns(driver))


def dhcp_server_skew(driver: str, agent_version: str | None) -> VersionSkew:
    return _skew(agent_version, agentless=is_agentless_dhcp(driver))


async def stamp_version_skew(db: AsyncSession, now: datetime) -> None:
    """Keep ``version_skew_since`` on each server row: set on the first pass
    that finds its agent on another release, cleared once it is not.

    Run by every alert pass, overlapping ones too, whether or not the rule is
    enabled, so that the stamp is never left over from an earlier difference.
    The caller commits.
    ``modified_at`` is kept: nothing an operator set has changed.
    """
    for model, skew_of in ((DNSServer, dns_server_skew), (DHCPServer, dhcp_server_skew)):
        rows = (
            await db.execute(
                select(model.id, model.driver, model.agent_version, model.version_skew_since)
            )
        ).all()
        started = []
        ended = []
        for row in rows:
            differs = skew_of(row.driver, row.agent_version) in DIFFERS
            if differs and row.version_skew_since is None:
                started.append(row.id)
            elif not differs and row.version_skew_since is not None:
                ended.append(row.id)
        for ids, since in ((started, now), (ended, None)):
            if ids:
                await db.execute(
                    update(model)
                    .where(model.id.in_(ids))
                    .values(version_skew_since=since, modified_at=model.modified_at)
                )
