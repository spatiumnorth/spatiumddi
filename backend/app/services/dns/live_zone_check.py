"""Whether a zone SpatiumDDI is about to make is live at a hosted provider (#7266).

Add Zone finds out from the provider create itself, which refuses such a zone
(#7080). A file import creates its zones in the background, after the commit,
so it asks here first, with the same check, and the operator is told in the
preview and by the commit.
"""

from __future__ import annotations

import uuid

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns import get_driver
from app.drivers.dns._cloud_base import CloudDNSDriverBase
from app.models.dns import DNSServer
from app.services.dns import agentless_held, record_ops
from app.services.dns.record_ops import ps_error_text

logger = structlog.get_logger(__name__)


def _key(name: str) -> str:
    return name.rstrip(".").lower()


class LiveZoneCheck:
    """One group's hosted servers, each listed once however many zones are
    asked about."""

    def __init__(
        self, db: AsyncSession, group_id: uuid.UUID, read_from: uuid.UUID | None = None
    ) -> None:
        self._db = db
        self._group_id = group_id
        self._read_from = read_from
        self._servers: list[DNSServer] | None = None
        #: server id -> the zone names it lists, or why it could not be asked.
        self._listed: dict[uuid.UUID, set[str] | str] = {}

    async def _targets(self) -> list[DNSServer]:
        if self._servers is None:
            # A server that is off or paused is not asked: its create is owed to
            # it, and refuses a zone it finds there (#7084).
            self._servers = [
                s
                for s in await record_ops._agentless_zone_targets(self._db, self._group_id)
                if agentless_held.held_reason(s) is None
                and isinstance(get_driver(s.driver), CloudDNSDriverBase)
            ]
        return self._servers

    async def refusal(self, zone_name: str, *, source_name: str | None = None) -> str | None:
        """Why ``zone_name`` must not be made in the group, or None.

        ``source_name``: the name the zone had on the ``read_from`` server.
        Under that name its copy there is the one being brought in."""
        servers = await self._targets()
        same = source_name is not None and _key(source_name) == _key(zone_name)
        source = [s for s in servers if same and s.id == self._read_from]
        for server in servers:
            if server in source:
                continue
            driver = get_driver(server.driver)
            assert isinstance(driver, CloudDNSDriverBase)  # _targets
            try:
                listed = self._listed.get(server.id)
                if listed is None:
                    zones = await driver.pull_zones_from_server(server)
                    listed = self._listed[server.id] = {_key(z["name"]) for z in zones}
                if isinstance(listed, str):
                    return listed
                if _key(zone_name) not in listed:
                    continue
                alike = [s for s in source if s.driver == server.driver]
                if alike and await agentless_held.reaches_the_copy_of(server, alike, zone_name, {}):
                    continue
                refusal = await driver.existing_zone_refusal(server, zone_name)
            except Exception as exc:  # noqa: BLE001 — unreachable is not "not there"
                error = ps_error_text(" ".join(str(exc).split()), 300) or exc.__class__.__name__
                logger.warning(
                    "dns.zone.live_check_failed",
                    server=str(server.id),
                    zone=zone_name,
                    error=error,
                )
                message = f"{server.name}: could not check whether the zone is live there ({error})"
                if server.id not in self._listed:
                    self._listed[server.id] = message
                return message
            if refusal:
                return f"{server.name}: {refusal}"
        return None
