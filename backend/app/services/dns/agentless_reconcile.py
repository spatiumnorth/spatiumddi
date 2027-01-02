"""Decide at SEND time what a change for an agentless server has to write (#7083).

A queued op says what SpatiumDDI held when it was queued. A hosted provider,
Windows DNS or Technitium API server has no agent, so an op that had to wait (a
provider that could not be reached, a refused token) used to be replayed as it
was, after a newer change of the same name had been applied, and undid it.

So an op that waited, or that has unfinished business beside it, is not
replayed. The name and type it is about is brought to what SpatiumDDI holds
now:

* the values SpatiumDDI lists are written (not when only deletes waited: then
  there is nothing to write, #7474), and
* values that SpatiumDDI itself wrote or was told to replace, and no longer
  lists, are removed one by one. Those are the values named by the changes of
  the name that the provider never confirmed, what they replaced
  (``record["replaces"]``) and what the last confirmed change before them had
  written. A value nobody named that way is never removed by name.

One change that went through for a name therefore covers every older one that
is still waiting, and those end ``superseded``. A change that reaches the
provider while SpatiumDDI already holds something else (two sends at once) is
found by reading the name again after the send, and is sent again.

A change with nothing beside it that reads as SpatiumDDI reads now is sent
exactly as it was queued.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns import get_driver
from app.drivers.dns._caa import caa_key
from app.drivers.dns._txt import txt_strings
from app.drivers.dns.base import RecordChange, RecordData
from app.drivers.dns.windows import _PS_VALUE_PROP
from app.models.dns import DNSRecord, DNSRecordOp, DNSServer, DNSZone
from app.services.dns import record_ops
from app.services.dns.rrset import (
    RRSET_OPS,
    _member,
    _rrset_payload,
    resolve_rrsets,
    rrset_key,
)

# Drivers whose write addresses one value (their ``create`` posts another row
# even when the value is there), so "this value is present" is an ``update``.
_UPSERT_BY_VALUE = frozenset({"digitalocean", "linode", "vultr"})
# Types that hold one value per name: writing the new one replaces the old.
#: Their removal of a TXT also takes a record of the same text in other strings.
_TXT_BY_TEXT = frozenset({"azure_dns", "hetzner"})
_SINGLE_VALUED = frozenset({"CNAME", "DNAME", "ALIAS"})


@dataclass
class Job:
    """One or more claimed ops answered by one list of driver changes."""

    op_ids: list[uuid.UUID]
    zone_name: str
    changes: list[RecordChange]


@dataclass
class KeyState:
    """One ``(name, type)`` of a dispatch, to settle after the send."""

    zone_id: uuid.UUID
    name: str
    rtype: str
    #: What SpatiumDDI held when the changes were decided.
    seen: Any
    #: Claimed ops, oldest first.
    claimed: list[uuid.UUID]
    #: ``pending`` ops this send covers, not claimed by it.
    covered: list[uuid.UUID] = field(default_factory=list)
    #: True when the claimed ops share one job (the name was brought up to date).
    merged: bool = False


@dataclass
class Plan:
    jobs: list[Job]
    keys: list[KeyState]


def _snapshot(payload: dict[str, Any]) -> Any:
    members = sorted(
        tuple(str(m.get(f)) for f in ("value", "priority", "weight", "port"))
        for m in payload.get("members") or []
    )
    return (payload.get("ttl") if members else None, members)


def _loose(rtype: str, member: dict[str, Any]) -> tuple[Any, ...]:
    """A member's identity, forgiving spellings a provider treats as one value.
    Used only to decide NOT to remove something."""
    value = str(member.get("value") or "").strip()
    if rtype in ("A", "AAAA"):
        try:
            value = str(ipaddress.ip_address(value))
        except ValueError:
            pass
    elif rtype != "TXT":
        value = value.lower().rstrip(".")
    return (value, member.get("priority"), member.get("weight"), member.get("port"))


def _address(driver: str, rtype: str, member: dict[str, Any]) -> tuple[Any, ...]:
    """What a server's removal of ``member`` can match. Coarser than the value:
    Windows matches an MX by its host alone, DigitalOcean, Linode and Vultr an
    SRV without its weight and port, and quoted and unquoted text are one TXT
    or CAA record."""
    value, priority, weight, port = _loose(rtype, member)
    if rtype == "TXT":
        strings = txt_strings(value)
        return (tuple([b"".join(strings)] if driver in _TXT_BY_TEXT else strings), priority)
    if rtype == "CAA":
        return (caa_key(value), priority)
    if driver == "windows_dns":
        return (value,)
    if driver in _UPSERT_BY_VALUE:
        return (value, priority)
    return (value, priority, weight, port)


def _removal_reach(driver: str, rtype: str, member: dict[str, Any]) -> set[tuple[Any, ...]]:
    """Every :func:`_address` a removal of ``member`` can take out. A hosted
    provider's driver also removes a TXT as an older release wrote it, which
    may be another record by now."""
    reach = {_address(driver, rtype, member)}
    legacy = getattr(get_driver(driver), "legacy_txt_strings", None) if rtype == "TXT" else None
    if legacy is not None:
        for strings in legacy(str(member.get("value") or "")):
            kept = [b"".join(strings)] if driver in _TXT_BY_TEXT else strings
            reach.add((tuple(kept), member.get("priority")))
    return reach


def _values_of(rtype: str, op: str, record: dict[str, Any]) -> list[dict[str, Any]]:
    """Every value an op names: its own, what it replaced, the set it wrote."""
    out: list[dict[str, Any]] = []
    if record.get("value"):
        out.append(_member(rtype, record["value"], None, record))
    for old in record.get("replaces") or []:
        if old.get("value"):
            out.append(_member(rtype, old["value"], None, old))
    for m in (record.get("rrset") or {}).get("members") or []:
        if m.get("value"):
            out.append(_member(rtype, m["value"], None, m))
    return out


def _after(a: Any, b: Any) -> bool:
    return record_ops.queued_after(a.created_at, a.seq, b.created_at, b.seq)


def _order(o: Any) -> tuple[datetime, int]:
    return (o.created_at, o.seq or 0)


def _contradicts(row: DNSRecordOp, payload: dict[str, Any]) -> bool:
    """Whether the op, sent as queued, would say something SpatiumDDI no longer
    holds."""
    record = row.record or {}
    stamped = record.get("rrset")
    if isinstance(stamped, dict):
        return _snapshot(stamped) != _snapshot(payload)
    rtype = str(record.get("type") or "").upper()
    own = _loose(rtype, _member(rtype, record.get("value") or "", None, record))
    listed = any(_loose(rtype, m) == own for m in payload["members"])
    if row.op == "delete":
        return listed
    return not listed


def _changes(
    server: DNSServer,
    newest: DNSRecordOp,
    payload: dict[str, Any],
    stale: list[dict[str, Any]],
    *,
    only_deletes: bool,
    whole: bool,
    replace: bool,
) -> list[RecordChange]:
    """The driver calls that bring one name and type to ``payload``.

    ``only_deletes``: every change from the oldest unconfirmed one on is a
    delete. ``whole``: the ops concerned wrote whole record sets.
    ``replace``: one of them was an edit, which already replaces whatever the
    name holds.
    """
    record = newest.record or {}
    rtype = str(record["type"]).upper()
    ttl = payload.get("ttl")
    desired = payload["members"]
    rrset = record_ops.rrset_from_payload({"rrset": payload})

    def change(op: str, member: dict[str, Any], **kw: Any) -> RecordChange:
        return RecordChange(
            op=op,  # type: ignore[arg-type]
            zone_name=newest.zone_name,
            record=RecordData(
                name=record["name"],
                record_type=record["type"],
                value=member["value"],
                ttl=ttl if ttl is not None else record.get("ttl"),
                priority=member.get("priority"),
                weight=member.get("weight"),
                port=member.get("port"),
            ),
            target_serial=newest.target_serial or 0,
            **kw,
        )

    # A removal names one value, so one added at the server by hand is left.
    # A write of the set does not: at some providers it takes every other value
    # away (see ``only_deletes`` below).
    # Windows reads a delete without a set as "everything at the name" for the
    # types it cannot match by value; those get the set to keep.
    keep_set = whole and server.driver == "windows_dns" and rtype not in _PS_VALUE_PROP

    def removal(member: dict[str, Any]) -> RecordChange:
        if keep_set:
            return change("delete", member, rrset=rrset)
        return change("delete", member, rrset_action="delete_value")

    # A removal that the server would also match against a value being written
    # goes first: sent after the write, it would take the new record with it.
    written = {_address(server.driver, rtype, m) for m in desired}
    hits = [m for m in stale if _removal_reach(server.driver, rtype, m) & written]
    first = [removal(m) for m in hits]
    deletes = [removal(m) for m in stale if m not in hits]
    if not desired:
        return [*first, *deletes]
    single = rtype in _SINGLE_VALUED
    # #7474 — nothing was added or changed, and no removal touches a value that
    # stays: there is nothing to write.
    if only_deletes and whole and not hits and not single:
        return deletes
    if server.driver in _UPSERT_BY_VALUE:
        writes = [change("update", m, rrset=rrset if whole else None) for m in desired]
        return [*first, *deletes, *writes] if single else [*first, *writes, *deletes]
    if replace or single:
        return [change("update", desired[0], rrset=rrset)]
    if whole:
        writes = [change("create", m, rrset=rrset) for m in desired]
    else:
        # Per-value ops (a DNS pool). Cloudflare's create posts a second copy
        # of a value it has; its per-value update does not.
        verb = "update" if server.driver == "cloudflare" else "create"
        writes = [change(verb, m, rrset_action="add") for m in desired]
    return [*first, *writes, *deletes]


async def _zones_by_name(
    s: AsyncSession, group_id: uuid.UUID, names: set[str]
) -> dict[str, DNSZone]:
    """The one live zone of each name in the group. A name two zones share
    (views) is left out: the provider holds one copy for both, and neither
    zone alone says what it should be."""
    rows = (
        (
            await s.execute(
                select(DNSZone).where(DNSZone.group_id == group_id, DNSZone.name.in_(sorted(names)))
            )
        )
        .scalars()
        .all()
    )
    out: dict[str, list[DNSZone]] = {}
    for zone in rows:
        out.setdefault(zone.name, []).append(zone)
    return {name: zones[0] for name, zones in out.items() if len(zones) == 1}


async def _history(
    s: AsyncSession, server_id: uuid.UUID, keys: list[tuple[str, str, str]]
) -> dict[tuple[str, str, str], list[Any]]:
    """Every op of ``server_id`` for the ``(zone, name, type)`` keys, oldest
    first."""
    name_sql, type_sql = record_ops._op_name_sql(), record_ops._op_type_sql()
    candidates = select(
        DNSRecordOp.id.label("id"),
        DNSRecordOp.zone_name.label("zone_name"),
        name_sql.label("name"),
        type_sql.label("type"),
    ).where(
        DNSRecordOp.server_id == server_id,
        DNSRecordOp.zone_name.in_(sorted({k[0] for k in keys})),
        DNSRecordOp.record.has_key("type"),
    )
    rows = (
        await s.execute(
            select(
                DNSRecordOp.id,
                DNSRecordOp.zone_id,
                DNSRecordOp.zone_name,
                name_sql.label("key_name"),
                type_sql.label("key_type"),
                DNSRecordOp.op,
                DNSRecordOp.state,
                DNSRecordOp.record,
                DNSRecordOp.created_at,
                DNSRecordOp.seq,
            ).where(record_ops.candidates_with_keys(candidates, keys))
        )
    ).all()
    out: dict[tuple[str, str, str], list[Any]] = {}
    for row in sorted(rows, key=_order):
        out.setdefault((row.zone_name, row.key_name, row.key_type), []).append(row)
    return out


async def _ever_held(bind: Any, zone: DNSZone, key: tuple[str, str, str]) -> bool:
    """Whether the zone has any record row at the name, the Trash included."""
    async with AsyncSession(bind) as s:
        found = await s.execute(
            select(DNSRecord.id)
            .where(
                DNSRecord.zone_id == zone.id,
                func.lower(DNSRecord.name) == key[1],
                func.upper(DNSRecord.record_type) == key[2],
            )
            .limit(1)
            .execution_options(include_deleted=True)
        )
        return found.first() is not None


async def plan_dispatch(bind: Any, server: DNSServer, rows: Sequence[DNSRecordOp]) -> Plan:
    """What to send for the claimed ``rows`` (in queue order). Reads only, in a
    session of its own that is closed before any provider call."""
    changes = {r.id: record_ops._change_from_op_row(r) for r in rows}
    keyed: dict[tuple[str, str, str], list[DNSRecordOp]] = {}
    for r in rows:
        pair = rrset_key(r.record or {})
        if changes[r.id] is not None and r.op in RRSET_OPS and pair is not None:
            keyed.setdefault((r.zone_name, *pair), []).append(r)

    states: list[KeyState] = []
    merged: dict[uuid.UUID, Job] = {}
    absorbed: set[uuid.UUID] = set()
    if keyed:
        async with AsyncSession(bind, expire_on_commit=False) as s:
            zones = await _zones_by_name(s, server.group_id, {k[0] for k in keyed})
            usable = {
                key: ops
                for key, ops in keyed.items()
                if (zone := zones.get(key[0])) is not None
                and all(op.zone_id in (None, zone.id) for op in ops)
            }
            wanted: dict[str, set[tuple[str, str]]] = {}
            for zone_name, name, rtype in usable:
                wanted.setdefault(zone_name, set()).add((name, rtype))
            # The queue before the zone: an op seen here is in what is read
            # next, so a send of that covers it.
            history = await _history(s, server.id, list(usable)) if usable else {}
            current: dict[tuple[str, str, str], dict[str, Any]] = {}
            for zone_name, keys in wanted.items():
                zone = zones[zone_name]
                for (name, rtype), members in (await resolve_rrsets(s, zone, keys)).items():
                    current[(zone_name, name, rtype)] = _rrset_payload(members, zone.ttl)

        for key, ops in usable.items():
            zone = zones[key[0]]
            payload = current[key]
            claimed = [op.id for op in ops]
            newest = ops[-1]
            state = KeyState(zone.id, key[1], key[2], _snapshot(payload), claimed)
            states.append(state)
            past = [h for h in history.get(key, []) if h.zone_id in (None, zone.id)]
            applied = [h for h in past if h.state == "applied" and h.id not in claimed]
            last = applied[-1] if applied else None
            # What the provider has not confirmed, beside what is claimed now.
            open_ops = [
                h
                for h in past
                if h.id in claimed
                or h.state in record_ops.QUEUED_OP_STATES
                or (h.state in ("failed", "superseded") and (last is None or _after(h, last)))
            ]
            older = [h for h in open_ops if h.id not in claimed and _after(newest, h)]
            newer = any(h.id not in claimed and _after(h, newest) for h in past)
            waited = any(op.attempts or op.last_error for op in ops)
            if not (
                older
                # Several waiting changes of one name are one write.
                or (waited and len(ops) > 1)
                or (last is not None and any(_after(last, op) for op in ops))
                # A per-value write does not take away what an edit replaced.
                or (
                    waited
                    and server.driver in _UPSERT_BY_VALUE
                    and (newest.record or {}).get("replaces")
                )
                # Out of date: it had to wait, or a newer op exists.
                or ((waited or newer) and _contradicts(newest, payload))
            ):
                continue
            # No record of the name anywhere and no other op for it: nothing
            # says what SpatiumDDI wants instead, so send it as queued.
            if not (payload["members"] or older or newer) and not await _ever_held(bind, zone, key):
                continue

            earliest = min(open_ops, key=_order)
            baseline = next((h for h in reversed(applied) if _after(earliest, h)), None)
            owed: list[dict[str, Any]] = []
            for h in open_ops:
                owed.extend(_values_of(key[2], h.op, h.record or {}))
            if baseline is not None:
                record = baseline.record or {}
                if baseline.op == "delete":
                    record = {"rrset": record.get("rrset")}
                owed.extend(_values_of(key[2], baseline.op, record))
            taken = {_loose(key[2], m) for m in payload["members"]}
            stale: list[dict[str, Any]] = []
            for m in owed:
                if _loose(key[2], m) not in taken:
                    taken.add(_loose(key[2], m))
                    stale.append(m)

            # What is sent is what SpatiumDDI holds now, so it covers every op
            # of the name still waiting, the ones beyond this pass included.
            state.covered = [h.id for h in past if h.state == "pending" and h.id not in claimed]
            state.merged = True
            job = Job(
                op_ids=claimed,
                zone_name=key[0],
                changes=_changes(
                    server,
                    newest,
                    payload,
                    stale,
                    only_deletes=all(h.op == "delete" for h in past if not _after(earliest, h)),
                    whole=any("rrset" in (h.record or {}) for h in open_ops),
                    replace=any(h.op == "update" and "rrset" in (h.record or {}) for h in open_ops),
                ),
            )
            merged[newest.id] = job
            absorbed.update(claimed[:-1])

    jobs: list[Job] = []
    for r in rows:
        change = changes[r.id]
        if r.id in merged:
            jobs.append(merged[r.id])
        elif change is not None and r.id not in absorbed:
            jobs.append(Job(op_ids=[r.id], zone_name=r.zone_name, changes=[change]))
    return Plan(jobs=jobs, keys=states)


async def changed_since(s: AsyncSession, keys: Sequence[KeyState]) -> set[uuid.UUID]:
    """The claimed ops whose name SpatiumDDI no longer holds as it did when the
    changes were decided: what was just sent may have landed over a newer send,
    so they are sent again."""
    by_zone: dict[uuid.UUID, list[KeyState]] = {}
    for state in keys:
        by_zone.setdefault(state.zone_id, []).append(state)
    again: set[uuid.UUID] = set()
    for zone_id, states in by_zone.items():
        zone = await s.get(DNSZone, zone_id, populate_existing=True)
        if zone is None or zone.deleted_at is not None:
            continue
        current = await resolve_rrsets(s, zone, {(k.name, k.rtype) for k in states})
        for state in states:
            payload = _rrset_payload(current[(state.name, state.rtype)], zone.ttl)
            if _snapshot(payload) != state.seen:
                again.update(state.claimed)
    return again
