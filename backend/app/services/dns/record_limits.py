"""``max-records-per-type``: refuse a record write BIND would not load (#3582).

BIND 9.20 refuses to load a zone in which one owner name holds more than
``max-records-per-type`` records of one type (default 100), and the zone then
answers SERVFAIL. ``named-checkzone`` does not apply the limit, so the agent's
pre-apply check cannot catch it: the control plane has to, at write time.

The effective limit is the zone's own ``max_records_per_type`` or BIND's
default. ``0`` is BIND's "no limit".
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord

#: BIND 9.20's built-in ``max-records-per-type``.
BIND_DEFAULT_MAX_RECORDS_PER_TYPE = 100


def effective_max_records_per_type(zone: Any) -> int:
    """The limit named will apply to ``zone``: its own value or BIND's default."""
    value = getattr(zone, "max_records_per_type", None)
    return BIND_DEFAULT_MAX_RECORDS_PER_TYPE if value is None else int(value)


def limit_message(
    zone: Any,
    record_type: str,
    name: str,
    view_id: uuid.UUID | None,
    counts: Mapping[uuid.UUID | None, int],
) -> str | None:
    """A refusal when the per-view ``counts`` of ``record_type`` at ``name``
    (records already stored, plus any being added) put a view past the limit.

    A record with no view is served in every view, so it counts toward each
    view's total; a record in one view counts for that view and for any
    unscoped ones. A new record with no view lands in every view, so the
    fullest one decides.
    """
    limit = effective_max_records_per_type(zone)
    if limit == 0:
        return None
    shared = counts.get(None, 0)
    if view_id is None:
        per_view = max((n for v, n in counts.items() if v is not None), default=0)
    else:
        per_view = counts.get(view_id, 0)
    total = shared + per_view
    if total <= limit:
        return None
    owner = "the zone apex" if name in ("@", "") else f"'{name}'"
    where = "" if view_id is None else " in this view"
    source = (
        "this zone's max_records_per_type"
        if getattr(zone, "max_records_per_type", None) is not None
        else "BIND's default max-records-per-type"
    )
    return (
        f"{owner} would hold {total} {record_type.upper()} records{where}; "
        f"BIND refuses to load a zone with more than {limit} of one type at one "
        f"name ({source}), and the zone would stop being served. Raise "
        "max_records_per_type on the zone, or remove records first."
    )


async def record_limit_error(
    db: AsyncSession,
    zone: Any,
    record_type: str,
    name: str,
    *,
    view_id: uuid.UUID | None = None,
    exclude_id: uuid.UUID | None = None,
) -> str | None:
    """A refusal message when one more ``record_type`` record at ``name`` would
    push a view of the zone past its limit, else ``None``. ``exclude_id``
    leaves out a row being moved or rewritten."""
    if effective_max_records_per_type(zone) == 0:
        return None
    stmt = (
        select(DNSRecord.view_id, func.count())
        .where(
            DNSRecord.zone_id == zone.id,
            func.lower(DNSRecord.name) == name.lower(),
            func.upper(DNSRecord.record_type) == record_type.upper(),
        )
        .group_by(DNSRecord.view_id)
    )
    if exclude_id is not None:
        stmt = stmt.where(DNSRecord.id != exclude_id)
    counts: dict[uuid.UUID | None, int] = {v: n for v, n in (await db.execute(stmt)).all()}
    counts[view_id] = counts.get(view_id, 0) + 1
    return limit_message(zone, record_type, name, view_id, counts)
