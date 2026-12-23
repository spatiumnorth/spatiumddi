"""Warn about an apex NS record with no address inside its zone (#6242).

BIND will not load such a zone and refuses a dynamic update that would make
one, so the write is accepted here (the address may be the next record added)
and the operator is told. The rule itself is
``zone_apex.ns_target_has_address``; this module only picks the words and
which writes to say them on.
"""

from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSZone
from app.services.dns.zone_apex import served_apex_for_zones, stored_spellings


def _absolute(name: str, origin: str) -> str:
    n = (name or "").strip().lower()
    if n in ("", "@"):
        return origin
    return n if n.endswith(".") else f"{n}.{origin}"


def _bears_on(target: str, name: str, record_type: str, origin: str) -> bool:
    """Whether writing or removing ``name``/``record_type`` can be why
    ``target`` has no address."""
    owner = _absolute(name, origin)
    rtype = record_type.upper()
    if rtype == "NS" and owner == origin:
        return True
    if owner == target or owner.endswith("." + target):
        return True
    if owner.startswith("*."):
        return target.endswith(owner[1:])
    return rtype in ("NS", "DNAME") and target.endswith("." + owner)


def apex_ns_message(zone_name: str, names: Iterable[str]) -> str:
    """The warning for name servers ``names`` of ``zone_name``."""
    listed = list(dict.fromkeys(names))
    several = len(listed) > 1
    return (
        f"Saved, but {', '.join(listed)} {'are name servers' if several else 'is a name server'} "
        f"(NS record at the top of {zone_name}) inside the zone with no A or AAAA record "
        "there (a CNAME does not count), and BIND9 does not accept such a zone: it refuses "
        "the change on a running server, and after a restart or a full configuration apply "
        "it serves the last good copy, or nothing for a zone it never loaded. Add an A or "
        f"AAAA record for {'each of them' if several else listed[0]}; the NS record is then "
        "published without another edit."
    )


async def apex_ns_warning(
    db: AsyncSession,
    zone: DNSZone,
    touched: Iterable[tuple[str, str]] | None = None,
) -> str | None:
    """The warning for ``zone`` as it is now stored (flush first), or None.

    None for a zone no BIND9 server serves. ``touched`` are the ``(name,
    type)`` of the records just written or removed: with it, a write that has
    nothing to do with a name server says nothing."""
    raw = str(zone.name or "").lower()
    origin = raw if raw.endswith(".") else raw + "."
    written = None if touched is None else list(touched)
    if written is not None:
        # Almost every write ends here, after one indexed read: the served
        # apex below reads the zone's rows, too much for every record saved
        # to a large zone.
        values = await db.execute(
            select(DNSRecord.value).where(
                DNSRecord.zone_id == zone.id,
                func.lower(DNSRecord.name).in_(stored_spellings(origin, origin)),
                func.upper(DNSRecord.record_type) == "NS",
                DNSRecord.deleted_at.is_(None),
            )
        )
        targets = [_absolute(v, origin) for v in values.scalars()]
        if not any(
            _bears_on(t, name, rtype, origin)
            for t in targets
            if t.endswith("." + origin) or t == origin
            for name, rtype in written
        ):
            return None
    view = (await served_apex_for_zones(db, [zone])).get(zone.id)
    if view is None or not view.driver_applies:
        return None
    apexes = [a for _, a in view.by_view] or [view.apex]
    names = list(dict.fromkeys(n for a in apexes for n in a.unaddressed_ns))
    if written is not None:
        names = [
            n
            for n in names
            if any(_bears_on(n.lower(), name, rtype, origin) for name, rtype in written)
        ]
    return apex_ns_message(zone.name, names) if names else None
