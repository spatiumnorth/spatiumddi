"""The longest TTL a DNSSEC-signed zone on BIND9 may hold (#6541).

BIND holds a signed zone to its policy's ``max-zone-ttl``: one day in the
built-in ``default`` policy and in every policy that does not name another,
and the agent never names one. named does not load a zone holding a longer
TTL (the SOA minimum and the other SOA timers are not TTLs and do not count).

One rule, two shapes:

* an operator's write is refused in words (:class:`SignedZoneTtlError`, a
  422), by :func:`check_flush`, the ``before_flush`` listener every ORM
  write goes through;
* a record IPAM, DHCP or a mirror writes itself is written at the limit
  instead (:func:`capped_ttl`), so no lease or sync fails over it.

PowerDNS and Technitium have no such limit, so only a group with a BIND9
server is held to it. A zone that breaks it all the same is held back by
the agent.
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import HTTPException
from sqlalchemy import func, inspect, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from app.models.dns import DNSRecord, DNSServer, DNSZone
from app.services.dns.dnssec_signers import UNSIGN_ORDER

#: named's ``max-zone-ttl`` for every policy the agent renders, in seconds.
SIGNED_ZONE_TTL_MAX = 86400

#: ``DNSRecord.import_source`` of a mirror of an RFC 2136 record (#641).
_MIRROR_SOURCE = "ddns_external"


class SignedZoneTtlError(HTTPException, ValueError):
    """An operator's write would give a signed zone a TTL named refuses.

    An ``HTTPException`` so every route and replay reports it as a refusal,
    and a ``ValueError`` so a Copilot apply does too.
    """

    def __init__(self, message: str) -> None:
        super().__init__(status_code=422, detail=message)

    def __str__(self) -> str:
        return str(self.detail)


def _bind9_query(group_id: uuid.UUID) -> Any:
    return (
        select(DNSServer.id)
        .where(DNSServer.group_id == group_id, DNSServer.driver == "bind9")
        .limit(1)
    )


async def limit_applies(db: AsyncSession, group_id: uuid.UUID) -> bool:
    """Whether a signed zone of ``group_id`` is held to the limit."""
    return (await db.execute(_bind9_query(group_id))).first() is not None


def record_refusal_text(zone_name: str, name: str, rtype: str, ttl: int) -> str:
    fqdn = zone_name if name in ("@", "") else f"{name}.{zone_name}"
    return (
        f"The zone {zone_name} is DNSSEC-signed, and BIND9 does not load a signed zone "
        f"that holds a TTL over {SIGNED_ZONE_TTL_MAX} seconds (one day): the {rtype} "
        f"record {fqdn} has a TTL of {ttl}. Give it a TTL of {SIGNED_ZONE_TTL_MAX} or "
        "less, or turn DNSSEC off for the zone first. "
        f"{UNSIGN_ORDER}"
    )


def _zone_refusal_text(zone_name: str, problem: str, remedy: str) -> str:
    return (
        f"BIND9 does not load a DNSSEC-signed zone that holds a TTL over "
        f"{SIGNED_ZONE_TTL_MAX} seconds (one day), and {zone_name} would be signed with "
        f"{problem}. {remedy}"
    )


def _long_records_query(zone_id: uuid.UUID) -> Any:
    return (
        select(
            DNSRecord.name,
            DNSRecord.record_type,
            DNSRecord.ttl,
            func.count().over(),
        )
        .where(DNSRecord.zone_id == zone_id, DNSRecord.ttl > SIGNED_ZONE_TTL_MAX)
        .order_by(DNSRecord.ttl.desc(), DNSRecord.name, DNSRecord.record_type)
        .limit(1)
    )


def _signing_problem(zone_name: str, zone_ttl: int | None, row: Any) -> str | None:
    if zone_ttl is not None and zone_ttl > SIGNED_ZONE_TTL_MAX:
        return _zone_refusal_text(
            zone_name,
            f"a default TTL of {zone_ttl} (its SOA and NS records, and every record "
            "with no TTL of its own, carry it)",
            f"Edit the zone and set its TTL to {SIGNED_ZONE_TTL_MAX} or less first.",
        )
    if row is None:
        return None
    name, rtype, ttl, count = row
    fqdn = zone_name if name in ("@", "") else f"{name}.{zone_name}"
    more = f" ({count - 1} more record(s) of the zone are over it too)" if count > 1 else ""
    return _zone_refusal_text(
        zone_name,
        f"the {rtype} record {fqdn} at a TTL of {ttl}{more}",
        f"Lower the TTL to {SIGNED_ZONE_TTL_MAX} or less first.",
    )


async def signing_refusal(db: AsyncSession, zone: DNSZone) -> str | None:
    """Why ``zone`` cannot be signed with the TTLs it holds, or None."""
    if not await limit_applies(db, zone.group_id):
        return None
    row = (await db.execute(_long_records_query(zone.id))).first()
    return _signing_problem(zone.name, zone.ttl, row)


async def record_refusal(
    db: AsyncSession, zone: DNSZone, name: str, rtype: str, ttl: int | None
) -> str | None:
    """Why a record with ``ttl`` cannot be written to ``zone``, or None. For
    previews and schedules; the write itself is checked at flush."""
    if (
        ttl is None
        or ttl <= SIGNED_ZONE_TTL_MAX
        or not zone.dnssec_enabled
        or not await limit_applies(db, zone.group_id)
    ):
        return None
    return record_refusal_text(zone.name, name, rtype, ttl)


async def capped_ttl(db: AsyncSession, zone: DNSZone | None, ttl: int | None) -> int | None:
    """``ttl`` as a record the control plane writes itself may carry it in
    ``zone``: at most the limit when the zone is signed on BIND9."""
    if (
        zone is None
        or ttl is None
        or ttl <= SIGNED_ZONE_TTL_MAX
        or not zone.dnssec_enabled
        or not await limit_applies(db, zone.group_id)
    ):
        return ttl
    return SIGNED_ZONE_TTL_MAX


async def mirror_ttl_cap(db: AsyncSession, zone: DNSZone) -> int | None:
    """The longest TTL a row copied from a server may be stored with in
    ``zone``, or None for no limit. For a caller that builds the rows without
    awaiting (Sync with Servers), so it asks once, first."""
    if not zone.dnssec_enabled or not await limit_applies(db, zone.group_id):
        return None
    return SIGNED_ZONE_TTL_MAX


# ── The flush check ─────────────────────────────────────────────────────────


def _changed(obj: Any, attr: str) -> bool:
    return bool(inspect(obj).attrs[attr].history.has_changes())


def _restored(obj: Any) -> bool:
    return _changed(obj, "deleted_at") and obj.deleted_at is None


def _turned_on(zone: DNSZone) -> bool:
    history = inspect(zone).attrs.dnssec_enabled.history
    return bool(zone.dnssec_enabled) and True in history.added and True not in history.deleted


def _moved_under_the_limit(session: Session, zone: DNSZone) -> bool:
    """Whether a group move is what first holds ``zone`` to the limit. From a
    group already held to it, a zone over it moves like any other."""
    before = inspect(zone).attrs.group_id.history.deleted
    if not _changed(zone, "group_id"):
        return False
    return not before or session.execute(_bind9_query(before[0])).first() is None


def _check_record(
    session: Session, rec: DNSRecord, *, new: bool, limited: dict[uuid.UUID, bool]
) -> None:
    ttl = rec.ttl
    if ttl is None or ttl <= SIGNED_ZONE_TTL_MAX or rec.deleted_at is not None:
        return
    restored = not new and _restored(rec)
    if not (new or restored or _changed(rec, "ttl")):
        return
    zone = session.get(DNSZone, rec.zone_id) if rec.zone_id else rec.zone
    if zone is None or not zone.dnssec_enabled:
        return
    if zone.group_id not in limited:
        limited[zone.group_id] = session.execute(_bind9_query(zone.group_id)).first() is not None
    if not limited[zone.group_id]:
        return
    machine = bool(rec.auto_generated or rec.pool_member_id or rec.import_source == _MIRROR_SOURCE)
    if machine and (new or restored):
        rec.ttl = SIGNED_ZONE_TTL_MAX
        return
    raise SignedZoneTtlError(record_refusal_text(zone.name, rec.name, rec.record_type, ttl))


def _check_zone(session: Session, zone: DNSZone, *, new: bool) -> None:
    if not zone.dnssec_enabled or zone.deleted_at is not None:
        return
    turned_on = new or _turned_on(zone) or _moved_under_the_limit(session, zone)
    long_default = zone.ttl is not None and zone.ttl > SIGNED_ZONE_TTL_MAX
    if not turned_on and not (long_default and _changed(zone, "ttl")):
        return
    if session.execute(_bind9_query(zone.group_id)).first() is None:
        return
    row = None
    if turned_on and not new:
        row = session.execute(_long_records_query(zone.id)).first()
    problem = _signing_problem(zone.name, zone.ttl, row)
    if problem is not None:
        raise SignedZoneTtlError(problem)


def check_flush(session: Session) -> None:
    """``before_flush``: refuse (or cap) what would leave a signed zone with
    a TTL named does not load. Only rows being written are looked at, so a
    zone already over the limit still takes every unrelated change."""
    # Read once: ``session.new`` builds a new set each time, which made a
    # flush of n records cost n * n.
    pending = session.new
    written = (*pending, *session.dirty)
    zones = [o for o in written if isinstance(o, DNSZone)]
    records = [o for o in written if isinstance(o, DNSRecord)]
    if not zones and not records:
        return
    limited: dict[uuid.UUID, bool] = {}
    with session.no_autoflush:
        for zone in zones:
            _check_zone(session, zone, new=zone in pending)
        for rec in records:
            _check_record(session, rec, new=rec in pending, limited=limited)
