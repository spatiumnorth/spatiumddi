"""What each view of a server is meant to serve, for the two readers that
compare a live zone with the database: the drift report and Sync with Servers
(#6024).

A transfer returns ONE view's copy of a zone, and that copy does not hold every
saved record: a pool member limited to client networks (#530) is served to
those clients alone, a view-scoped record (#24) to its view alone, and a member
scoped to a Site with no subnets to nobody (#2292). Comparing one copy with
every saved row reports those as missing for good, and pushes them again on
every Sync.

The rule is the bundle's own (:func:`~app.services.dns.pool_geo.records_for_view`
over :func:`~app.services.dns.tsig.zone_holding_views`). Records the read view
does not hold are looked for in a view that does, read with that view's own
transfer key, so leaving them out of the first comparison hides nothing.

The first view is read with fallback keys for a server that has no view keys.
On one that has them, a fallback's answer is another view's copy and is not
used (:func:`read_first_view`).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns.base import RecordData, TsigKey
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSZone
from app.services.dns.pool_geo import GeoSteering, build_geo_steering, records_for_view
from app.services.dns.tsig import (
    answered_badkey,
    group_view_descriptors,
    is_view_transfer_key,
    legacy_group_key,
    pull_zone_records_signed,
    server_knows_any_key,
    view_transfer_key,
    zone_holding_views,
)

logger = structlog.get_logger(__name__)


@dataclass
class ViewExpectation:
    """The view placement of one zone. Plain data, so a caller can read the
    other views with no database session open (#4808)."""

    geo: GeoSteering
    #: name -> descriptor of every view holding a copy of the zone.
    views: dict[str, dict[str, Any]] = field(default_factory=dict)
    #: ``(view name, its transfer key)`` to read besides the first transfer.
    other_views: list[tuple[str, TsigKey]] = field(default_factory=list)
    #: The same, when the first view cannot be read at all.
    views_without_first: list[tuple[str, TsigKey]] = field(default_factory=list)
    #: The transfer key of every other view the group renders, those holding
    #: the zone first.
    other_keys: list[TsigKey] = field(default_factory=list)

    def served_somewhere(self, rows: Sequence[DNSRecord]) -> list[DNSRecord]:
        """``rows`` without the members that must answer nobody (#2292)."""
        return [r for r in rows if str(r.pool_member_id) not in self.geo.unreachable_members]

    def held_by(self, rows: Sequence[DNSRecord], view_name: str) -> list[DNSRecord]:
        return records_for_view(list(rows), self.views[view_name], self.geo)

    def view_specific(self, row: DNSRecord) -> bool:
        """Whether some view's copy may lack ``row`` by design."""
        return row.view_id is not None or str(row.pool_member_id) in self.geo.member_view

    def addressed_view(self, server: DNSServer, view_name: str | None) -> str | None:
        """``view_name`` when a transfer addressed to it returned this server's
        rendering of that view; None when which view answered is not known.
        Views are a BIND9 render, so only an agent-managed BIND9 has them."""
        if server.driver != "bind9" or server.agent_id is None:
            return None
        return view_name if view_name in self.views else None


async def view_expectation(
    db: AsyncSession, zone: DNSZone, rows: Sequence[DNSRecord], first_view: str | None
) -> ViewExpectation:
    """The placement of ``zone``, and which views besides ``first_view`` (the
    one the first transfer is addressed to, None when it cannot be) have to be
    read so that every record some view serves is looked for."""
    expect = ViewExpectation(geo=await build_geo_steering(db, zone.group_id))
    expect.views = {str(vd["name"]): vd for vd in await zone_holding_views(db, zone)}
    if first_view not in expect.views:
        return expect
    legacy = legacy_group_key(await db.get(DNSServerGroup, zone.group_id))
    if legacy is None:
        return expect
    live = expect.served_somewhere(rows)

    def cover(covered: set[Any], names: Sequence[str]) -> list[tuple[str, TsigKey]]:
        """The views to read for the records some of ``names`` holds and
        ``covered`` does not."""
        out: list[tuple[str, TsigKey]] = []
        for name in names:
            held = {r.id for r in expect.held_by(live, name)}
            if held - covered:
                out.append((name, view_transfer_key(legacy, name)))
                covered |= held
        return out

    others = [name for name in expect.views if name != first_view]
    expect.other_views = cover({r.id for r in expect.held_by(live, first_view)}, others)
    expect.views_without_first = cover(set(), others)
    others += [
        str(vd["name"])
        for vd in await group_view_descriptors(db, zone.group_id)
        if str(vd["name"]) not in expect.views
    ]
    expect.other_keys = [view_transfer_key(legacy, name) for name in others]
    return expect


async def read_first_view(
    expect: ViewExpectation,
    driver: Any,
    server: DNSServer,
    zone_name: str,
    keys: Sequence[TsigKey | None],
    view_name: str | None,
    *,
    pull: Callable[..., Awaitable[tuple[list[RecordData], TsigKey | None]]] | None = None,
    **pull_kwargs: Any,
) -> tuple[list[RecordData] | None, TsigKey | None]:
    """The first transfer: ``(records, the key that read them)``, or
    ``(None, None)`` when the view ``view_name`` cannot be read.

    That is a server that answers BADKEY to this view's key and knows another
    view's: it has view keys, so whatever a fallback key reads is another
    view's copy. A server that knows none (an agent from before the view keys,
    or one that has rendered no views yet) is read with the fallback as before.
    ``pull`` is the transfer, :func:`~app.services.dns.tsig.pull_zone_records_signed`.
    """
    addressed = expect.addressed_view(server, view_name) is not None

    async def view_is_unread() -> bool:
        return await server_knows_any_key(
            driver, server, zone_name, expect.other_keys, **pull_kwargs
        )

    try:
        records, used = await (pull or pull_zone_records_signed)(
            driver, server, zone_name, keys, view_name=view_name, **pull_kwargs
        )
    except Exception as exc:
        # No fallback key read it either. With another view known to the
        # server the caller still has that one to read and report.
        if not (addressed and answered_badkey(exc) and await view_is_unread()):
            raise
    else:
        if not addressed or is_view_transfer_key(used) or not await view_is_unread():
            return records, used
    logger.warning(
        "dns.view_expectation.first_view_unread",
        zone=zone_name,
        server=str(server.id),
        view=view_name,
    )
    return None, None


async def read_other_views(
    expect: ViewExpectation,
    driver: Any,
    server: DNSServer,
    zone_name: str,
    views: Sequence[tuple[str, TsigKey]] | None = None,
    **pull_kwargs: Any,
) -> tuple[dict[str, list[RecordData]], dict[str, str]]:
    """``(view name -> records, view name -> error)`` for ``views``, which
    defaults to ``expect.other_views``. A view that cannot be read is
    reported, never compared."""
    wires: dict[str, list[RecordData]] = {}
    errors: dict[str, str] = {}
    for name, key in expect.other_views if views is None else views:
        try:
            wires[name], _ = await pull_zone_records_signed(
                driver, server, zone_name, [key], view_name=name, **pull_kwargs
            )
        except Exception as exc:  # noqa: BLE001 — the other views still count
            errors[name] = str(exc) or type(exc).__name__
            logger.warning(
                "dns.view_expectation.pull_failed",
                zone=zone_name,
                server=str(server.id),
                view=name,
                error=errors[name],
            )
    return wires, errors


__all__ = ["ViewExpectation", "read_first_view", "read_other_views", "view_expectation"]
