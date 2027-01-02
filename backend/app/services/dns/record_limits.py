"""The zone's ``check-names`` and ``max-records-per-type`` against its records (#3582).

BIND 9.20 refuses to load a zone in which one owner name holds more than
``max-records-per-type`` records of one type (default 100), or, with
``check-names fail`` (a primary's default), one that holds a host-record name
that is not a host name; the zone then answers SERVFAIL. The control plane has
to refuse both at write time: a record that would break the zone's settings,
and a settings change (or restore, import, move) that would leave stored
records breaking them. ``named-checkzone`` does not apply the limit at all, and
a settings change alone leaves the zone file as it was, so neither is caught
before named's next start.

The effective limit is the zone's own ``max_records_per_type`` or BIND's
default. ``0`` is BIND's "no limit". Both are applied only where a BIND9
server (or none yet) serves the group: no other driver has them.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterable, Mapping
from typing import Any

from sqlalchemy import func, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dns_names import (
    BIND_HOST_OWNER_TYPES,
    BIND_HOST_TARGET_TYPES,
    BIND_SERVICE_BINDING_TYPES,
    bind_check_names_error,
)
from app.models.dns import DNSRecord, DNSServer

#: BIND 9.20's built-in ``max-records-per-type``.
BIND_DEFAULT_MAX_RECORDS_PER_TYPE = 100

#: ``check-names`` modes under which named loads a name that is not a host name.
_LENIENT_CHECK_NAMES = ("warn", "ignore")

#: Record types ``check-names`` judges, by owner or by target.
_CHECK_NAMES_TYPES = sorted(
    set(BIND_HOST_OWNER_TYPES)
    | set(BIND_HOST_TARGET_TYPES)
    | set(BIND_SERVICE_BINDING_TYPES)
    | {"PTR"}
)

#: How many offending records or names a refusal lists before counting the rest.
_SHOWN = 5

CHECK_NAMES_HINT = (
    " If the name is meant, this zone's check_names setting (warn or ignore, "
    "BIND9 only) accepts it."
)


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
    message = limit_message(zone, record_type, name, view_id, counts)
    if message is None or not await group_applies_zone_options(db, zone.group_id):
        return None
    return message


async def group_applies_zone_options(db: AsyncSession, group_id: uuid.UUID) -> bool:
    """Whether a BIND9 server applies these zone settings in this group. A group
    with no server yet counts: BIND9 is what it gets by default."""
    drivers = set(
        (
            await db.execute(
                select(DNSServer.driver).where(DNSServer.group_id == group_id).distinct()
            )
        )
        .scalars()
        .all()
    )
    return not drivers or "bind9" in drivers


def record_check_names_error(
    record_type: str, name: str, value: str | None, zone_name: str
) -> str | None:
    """Why ``check-names fail`` refuses the stored record ``name`` of the zone."""
    fqdn = zone_name if name in ("@", "") else f"{name}.{zone_name}"
    return bind_check_names_error(record_type or "", fqdn, value, origin=zone_name or "")


def with_check_names_hint(error: str) -> str:
    """A refused host name, with where the zone can accept it."""
    return error + CHECK_NAMES_HINT if "is not a host name" in error else error


def effective_check_names(mode: str | None, zone_type: str | None) -> str:
    """The mode named applies: the zone's own, else ``fail`` for a primary and
    ``warn`` for a secondary or stub."""
    return mode or ("fail" if (zone_type or "primary") == "primary" else "warn")


async def records_refused_by_check_names(
    db: AsyncSession, zone_id: uuid.UUID, zone_name: str
) -> tuple[list[str], int]:
    """``(first few as "name TYPE value", total)`` of the zone's records that
    ``check-names fail`` would refuse."""
    rows = (
        await db.execute(
            select(DNSRecord.name, DNSRecord.record_type, DNSRecord.value)
            .where(
                DNSRecord.zone_id == zone_id,
                func.upper(DNSRecord.record_type).in_(_CHECK_NAMES_TYPES),
            )
            .order_by(DNSRecord.name, DNSRecord.record_type, DNSRecord.value)
        )
    ).all()
    shown: list[str] = []
    total = 0
    for i, (name, record_type, value) in enumerate(rows):
        if i and i % 2000 == 0:
            await asyncio.sleep(0)
        if record_check_names_error(record_type, name, value, zone_name) is None:
            continue
        total += 1
        if len(shown) < _SHOWN:
            shown.append(f"{name} {record_type} {value}")
    return shown, total


async def rrsets_over_limit(
    db: AsyncSession,
    zone_id: uuid.UUID,
    limit: int,
    *,
    keys: Iterable[tuple[str, str]] | None = None,
    view_map: Mapping[uuid.UUID, uuid.UUID | None] | None = None,
) -> list[tuple[str, str, int]]:
    """``(name, TYPE, count)`` for every name of the zone that holds more than
    ``limit`` records of one type in some view, largest first.

    ``keys`` restricts the answer to those ``(name, type)`` pairs, so a write is
    judged on what it grew. ``view_map`` judges the records as they will be
    after their views are remapped (a zone move). ``limit`` 0 means none.
    """
    if limit <= 0:
        return []
    owner = func.lower(DNSRecord.name)
    rtype = func.upper(DNSRecord.record_type)
    # Only a name over the limit across all views together can be over it in one.
    candidates = (
        select(owner, rtype)
        .where(DNSRecord.zone_id == zone_id)
        .group_by(owner, rtype)
        .having(func.count() > limit)
    )
    rows = (
        await db.execute(
            select(owner, rtype, DNSRecord.view_id, func.count())
            .where(DNSRecord.zone_id == zone_id, tuple_(owner, rtype).in_(candidates))
            .group_by(owner, rtype, DNSRecord.view_id)
        )
    ).all()
    wanted = None if keys is None else {(n.lower(), t.upper()) for n, t in keys}
    sets: dict[tuple[str, str], dict[uuid.UUID | None, int]] = {}
    for name, record_type, view_id, count in rows:
        if wanted is not None and (name, record_type) not in wanted:
            continue
        if view_map is not None and view_id is not None:
            view_id = view_map.get(view_id, view_id)
        per_view = sets.setdefault((name, record_type), {})
        per_view[view_id] = per_view.get(view_id, 0) + count
    over = []
    for (name, record_type), per_view in sets.items():
        total = per_view.get(None, 0) + max(
            (n for v, n in per_view.items() if v is not None), default=0
        )
        if total > limit:
            over.append((name, record_type, total))
    return sorted(over, key=lambda o: (-o[2], o[0], o[1]))


def _listed(shown: list[str], total: int) -> str:
    more = f" (and {total - len(shown)} more)" if total > len(shown) else ""
    return "; ".join(shown) + more


def _over_text(over: list[tuple[str, str, int]]) -> str:
    return _listed([f"{n} has {c} {t} records" for n, t, c in over[:_SHOWN]], len(over))


async def zone_settings_refusal(
    db: AsyncSession, zone: Any, changes: Mapping[str, Any]
) -> str | None:
    """A refusal when a zone edit tightens ``check-names`` or
    ``max-records-per-type`` past records the zone already holds.

    Only tightening is judged, so a form that re-sends the stored values, or a
    zone that already breaks a setting, is not blocked on an unrelated edit.
    """
    zone_type = changes.get("zone_type", zone.zone_type) or "primary"
    if zone_type not in ("primary", "secondary"):
        return None
    name = changes.get("name", zone.name)
    old_mode = effective_check_names(zone.check_names, zone.zone_type)
    new_mode = effective_check_names(changes.get("check_names", zone.check_names), zone_type)
    tighten_names = old_mode in _LENIENT_CHECK_NAMES and new_mode == "fail"
    old_limit = effective_max_records_per_type(zone)
    new_value = changes.get("max_records_per_type", zone.max_records_per_type)
    new_limit = BIND_DEFAULT_MAX_RECORDS_PER_TYPE if new_value is None else int(new_value)
    tighten_limit = new_limit != 0 and (old_limit == 0 or new_limit < old_limit)
    if not (tighten_names or tighten_limit):
        return None
    if not await group_applies_zone_options(db, zone.group_id):
        return None
    problems: list[str] = []
    if tighten_names:
        shown, total = await records_refused_by_check_names(db, zone.id, name)
        if total:
            problems.append(
                f"check_names cannot go back to fail: {total} record(s) in this zone are "
                f"not valid host names: {_listed(shown, total)}. Rename or delete them "
                "first, or leave check_names at warn or ignore."
            )
    if tighten_limit:
        over = await rrsets_over_limit(db, zone.id, new_limit)
        if over:
            problems.append(
                f"max_records_per_type cannot be {new_limit}"
                f"{' (the default)' if new_value is None else ''}: {len(over)} name(s) "
                f"already hold more records of one type: {_over_text(over)}. Remove "
                f"records first, or set max_records_per_type to {over[0][2]} or more "
                "(0 for no limit)."
            )
    if not problems:
        return None
    return "BIND would not load the zone with this setting. " + " ".join(problems)


async def written_records_limit_refusal(
    db: AsyncSession, zone: Any, records: Iterable[Any]
) -> str | None:
    """A refusal when the (flushed) ``records`` just written left their name
    over the zone's limit. For writers that add many rows at once."""
    keys = {(r.name, r.record_type) for r in records}
    if not keys:
        return None
    limit = effective_max_records_per_type(zone)
    over = await rrsets_over_limit(db, zone.id, limit, keys=keys)
    if not over or not await group_applies_zone_options(db, zone.group_id):
        return None
    return (
        f"BIND would not load the zone: its max-records-per-type is {limit}, and "
        f"{_over_text(over)}. Raise max_records_per_type on the zone, or write fewer records."
    )
