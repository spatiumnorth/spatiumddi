"""Ingest-back for externally-injected DDNS records (issue #641, Alt.1).

When an operator enables dynamic updates on a zone, a third-party writer
(an AD domain controller, a DHCP server registering A/PTR) can inject
records straight into the running daemon over RFC 2136. Those records live
only in the daemon's journal — the control plane, which treats the DB as
the source of truth, doesn't know about them, so a full re-render (cold
boot, from-scratch re-seed, zone-file path change) would drop them.

The agent closes the loop: it AXFRs each dynamic zone from loopback, diffs
the live records against the set the control plane shipped in the bundle,
and POSTs the *unknown* records here. We persist them as ordinary
``DNSRecord`` rows stamped ``import_source="ddns_external"`` so they become
UI/IPAM-visible and survive a re-render.

Conflict rule: **control-plane-managed names win.** An incoming record
whose ``(name, record_type)`` collides with a control-plane-managed row
(anything not itself an ``ddns_external`` mirror) is skipped — the operator's
declared state is authoritative. External-only names are preserved.

The agent sends the *complete* current external set for the zone each
cycle. Zone-management + DNSSEC RRs (SOA, apex NS, RRSIG, NSEC*, DNSKEY,
CDS/CDNSKEY, private-type 65534) are never ingested — BIND owns them.

**One agent server in the group** (the only case before #2654 was fixed):
the report is the truth. Rows that vanished upstream are removed, new ones
are added. Unchanged since #641.

**Two or more enabled agent servers** (#2654). Each one is an independent
primary with its own journal, and an RFC 2136 writer usually talks to only
one of them (the SOA MNAME). Treating every report as the whole truth made
the mirror flap: ns1 reports ``dc01``, the row is added; ns2 never had it,
reports nothing, the row is deleted; repeat. And the row, added with no
record op, never reached ns2 at all. So the reconcile works on CHANGE, using
each server's previous report (``DNSIngestSnapshot``):

* a record that APPEARED on a server since its last report, with no mirror
  row, is a writer's add: mirror it and queue a ``create`` op to every OTHER
  enabled agent server in the group;
* a record that VANISHED from a server since its last report, with a mirror
  row, is a writer's delete: drop the mirror and queue a ``delete`` op to the
  others. A record missing from a server that never had it is not a delete;
* a server that lacks a mirrored record it never reported, or still holds
  one whose mirror is gone, is behind (it was disabled when the op went out,
  joined the group later, or predates this fix): it alone is sent an op for
  that value, unless one is already queued for it or failed recently;
* a change on a server that one of OUR ops explains (an op for that value
  still queued for it, or applied since its last report) is not acted on
  this cycle, because it is most likely our own write landing rather than
  the writer's, and is looked at again on the next report;
* a mirror whose (name, type) a managed record now owns is dropped, with no
  wire op, as in the one-server path.

Every op this sends is PER VALUE (``rrset_action`` add / delete_value), not
the whole-RRset replace an operator's edit sends: the database only knows the
values that have been reported, and a replace would wipe any other value the
target server holds at that name.

**Deleted records** (#7517). A server can still hold a record that was
deleted here: it was disabled when the delete went out, or its PowerDNS store
is from before an engine switch (a render never sweeps a dynamic zone's absent
RRsets). Taken as a writer's, the record came straight back. So the snapshot
also keeps what the server was seen to hold that the database had too
(``managed_held``, per engine), plus what our record ops applied to it since.
Such a value that the database no longer has is a leftover: it is not mirrored,
and that server is sent a per-value delete. It is forgotten once a report lacks
it, or once a delete of ours has applied, so a client that writes the same value
again is taken as new.

**An engine switch** (#7517). The new engine starts from its cached configuration
or none, so its first report says nothing about what is gone: it adds rows and
takes none away. A writer's value this engine never reported and still lacks
later was not taken over (PowerDNS refuses some types), nobody deleted it: no
peer is sent a delete, this server is sent the record, and every engine's list forgets it, so the way back
mirrors it again. And the engine a server leaves gets what the zone holds at that
moment into its list: its store or cached configuration can have all of it,
reported or not. Engines print one record in different ways (a TXT with or
without its quotes): a reported value is matched to its mirror by what it says.

Where the (name, type) is still managed nothing is sent:
the render replaces that RRset. A snapshot from before this column says nothing,
so the first report after an upgrade deletes nothing.

**Split-horizon.** A zone rendered into several views has one copy per view,
and an RFC 2136 write lands in one of them. The report names the view whose
copy the agent read (the endpoint files it under that view's zone row), and a
new mirror row is stamped with that view (``view_id``), so it renders into
that view's copy only rather than into every view's. A zone rendered into one
view, or a group with no views, keeps mirror rows unscoped as before. The
diff reads only the mirror rows that copy can hold (unscoped, or scoped to
the report's view), so a row learned in another view's copy is never matched,
nor dropped, by this report. A report that names no view (an agent built
before the view field) mirrors exactly as before: every mirror row of the
zone is in play and new rows are unscoped. A learned row's view never moves
the zone itself (``pool_geo.places_zone``).

The server a record came from is never sent an op to add it: it already holds
the record. A disabled server's report is ignored and its snapshot is kept
as it was when it was paused, so on re-enable the changes a writer made on it
meanwhile read as changes. The re-render a re-enable forces (#2281) waits
for that report (``server_resync.resync_after_reenable``), or it would
replace the zone with the database's copy first and the change would be gone.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns import is_agentless
from app.models.dns import DNSIngestSnapshot, DNSRecord, DNSRecordOp, DNSServer, DNSZone
from app.services.dns.pool_geo import EXTERNAL_IMPORT_SOURCE
from app.services.dns.zone_apex import compute_served_apex

logger = structlog.get_logger(__name__)

# A correction that failed permanently (``MAX_OP_ATTEMPTS``) is not queued
# again for this long, so a value one server will not accept is retried a few
# times a day rather than on every 180 s report.
FAILED_OP_BACKOFF = timedelta(hours=6)

# An op applied this long before a server's previous report still counts as
# an explanation for a change in its next one. The agent reads the zone a few
# seconds before it posts, so an op applied in that gap shows up in the NEXT
# report even though it was applied before the previous one was stored. The
# gap is bounded by the agent's 20 s transfer and 20 s POST timeouts; kept
# well under the 180 s sweep so one landed op defers at most one report.
OP_ATTRIBUTION_SLACK = timedelta(seconds=60)

# RR types the daemon manages itself — never ingested as "external writer"
# data even though they show up in an AXFR.
_IGNORED_TYPES = frozenset(
    {
        "SOA",
        "RRSIG",
        "NSEC",
        "NSEC3",
        "NSEC3PARAM",
        "DNSKEY",
        "CDS",
        "CDNSKEY",
        "TYPE65534",  # BIND9 private-type signing marker
    }
)


@dataclass(frozen=True)
class IncomingRecord:
    """One record the agent read back off the live zone (relative name)."""

    name: str  # relative label, "@" = apex
    record_type: str
    value: str
    ttl: int | None = None
    priority: int | None = None
    weight: int | None = None
    port: int | None = None


@dataclass
class IngestResult:
    added: int = 0
    removed: int = 0
    skipped_managed: int = 0
    skipped_ignored: int = 0
    # What was added / removed, as ``{name, fqdn, record_type, value, ttl}``
    # dicts, so the caller can audit the batch by name (#2302). Uncapped here;
    # the audit writer caps what it persists.
    added_records: list[dict[str, object]] = field(default_factory=list)
    removed_records: list[dict[str, object]] = field(default_factory=list)
    # #2654, multi-server groups only.
    mode: str = "single"  # "single" | "multi" | "disabled_reporter"
    peer_ops: int = 0  # record ops queued to the reporter's peers
    corrections: int = 0  # record ops queued to the reporter itself
    deferred: int = 0  # changes left for the next report (explained by our ops)


def _key(name: str, rtype: str, value: str) -> tuple[str, str, str]:
    return (name.lower(), rtype.upper(), value.strip())


def _describe(fqdn: str, name: str, rtype: str, value: str, ttl: int | None) -> dict[str, object]:
    return {"name": name, "fqdn": fqdn, "record_type": rtype, "value": value, "ttl": ttl}


# The glue the BIND9 agent renders beside its placeholder apex NS, for a zone
# that names no name server of its own (#2841). It is the renderer's own
# data, not an external writer's, so it is never mirrored.
_PLACEHOLDER_LABEL = "ns1"
_PLACEHOLDER_ADDRESS = "127.0.0.1"


def _placeholder_glue_in_use(zone: DNSZone, managed: list[DNSRecord]) -> bool:
    """True when the agent's renderer falls back to ``ns1.<zone>`` + glue.

    The rule is ``compute_served_apex``, the control plane's copy of the
    agent's ``_zone_apex``. ``managed`` is every live row that is not an
    external mirror. Mirrors do reach the agent's bundle (#2850), but a mirror
    an earlier build made of the glue itself must not count as the address
    that makes the glue unnecessary, or it would never be swept. A zone whose
    own NS record names ``ns1.<zone>`` also gets the glue, but that is the
    operator's name server and its loopback A is theirs to keep, so only the
    fallback counts.
    """
    apex = compute_served_apex(
        zone.name,
        zone.primary_ns,
        zone.admin_email,
        ((r.name, r.record_type, r.value) for r in managed),
    )
    return apex.source == "placeholder" and apex.placeholder_glue


def _is_placeholder_glue(name: str, rtype: str, value: str) -> bool:
    return (
        name.lower() == _PLACEHOLDER_LABEL
        and rtype.upper() == "A"
        and value.strip() == _PLACEHOLDER_ADDRESS
    )


def _is_apex_ns(name: str, rtype: str) -> bool:
    # The zone's own delegation NS at the apex is zone-management data, not
    # an external writer's record. Sub-label NS (delegations) are kept.
    return rtype.upper() == "NS" and name in ("@", "")


def _nt(k: tuple[str, str, str]) -> tuple[str, str]:
    return (k[0] or "@", k[1])


async def reconcile_external_records(
    db: AsyncSession,
    zone: DNSZone,
    incoming: list[IncomingRecord],
    *,
    server: DNSServer | None = None,
    report_view_id: Any = None,
    stamp_view: bool = False,
) -> IngestResult:
    """Reconcile the ``ddns_external`` mirror rows for one zone.

    Adds newly-seen external records, removes ones that vanished upstream,
    and skips anything shadowed by a control-plane-managed record (managed
    names win) or owned by the daemon (SOA/NS-apex/DNSSEC). Idempotent —
    re-running with the same input is a no-op.

    ``server`` is the agent the report came from. Without it, or when it has
    no enabled agent peers in its group, the report is the whole truth (the
    #641 behaviour). With peers, see the module docstring (#2654).

    ``report_view_id`` is the operator view whose copy of the zone the report
    was read from, or None (no views, a geo view, or an agent that names no
    view). When set, only the mirror rows that copy holds take part in the
    diff: unscoped ones and ones scoped to that view. ``stamp_view`` stamps
    new mirror rows with ``report_view_id``; the caller sets it when the zone
    renders into more than one view.

    The caller is responsible for gating on ``zone.dynamic_update_enabled``
    and for committing the session.
    """
    result = IngestResult()
    if server is not None:
        # Serialise reports for one zone: two servers posting the same new
        # record at once must create ONE mirror, not two.
        await db.execute(select(DNSZone.id).where(DNSZone.id == zone.id).with_for_update())

    # Exclude soft-deleted rows: a soft-deleted managed record must not keep
    # shadowing an incoming external one, and a soft-deleted mirror must not be
    # treated as "already present" (which would strand a still-live external
    # record as permanently invisible).
    existing = (
        (
            await db.execute(
                select(DNSRecord).where(
                    DNSRecord.zone_id == zone.id, DNSRecord.deleted_at.is_(None)
                )
            )
        )
        .scalars()
        .all()
    )
    # (name, type) owned by the control plane — anything that isn't our own
    # external mirror. These win over an incoming external record.
    managed_nt: set[tuple[str, str]] = {
        (r.name.lower(), r.record_type.upper())
        for r in existing
        if r.import_source != EXTERNAL_IMPORT_SOURCE
    }
    # Current external mirror rows, keyed for diff: only those the reported
    # copy holds. A row learned in another view's copy is that copy's to keep
    # or drop, so it is neither matched nor removed here.
    external_by_key: dict[tuple[str, str, str], DNSRecord] = {
        _key(r.name, r.record_type, r.value): r
        for r in existing
        if r.import_source == EXTERNAL_IMPORT_SOURCE
        and (report_view_id is None or r.view_id is None or r.view_id == report_view_id)
    }
    mirror_view_id = report_view_id if stamp_view else None

    # An earlier build mirrored the placeholder glue as an external row. It is
    # simply never "desired" here, so the vanished-row sweep below removes it.
    placeholder_in_use = _placeholder_glue_in_use(
        zone, [r for r in existing if r.import_source != EXTERNAL_IMPORT_SOURCE]
    )

    # What the server holds, after the daemon-owned and managed-name filters.
    desired: dict[tuple[str, str, str], IncomingRecord] = {}
    for rec in incoming:
        rtype = rec.record_type.upper()
        if rtype in _IGNORED_TYPES or _is_apex_ns(rec.name, rtype):
            result.skipped_ignored += 1
            continue
        if placeholder_in_use and _is_placeholder_glue(rec.name, rtype, rec.value):
            result.skipped_ignored += 1
            continue
        if (rec.name.lower(), rtype) in managed_nt:
            result.skipped_managed += 1
            continue
        desired.setdefault(_key(rec.name, rtype, rec.value), rec)
    desired = await _under_mirror_keys(zone, desired, external_by_key)

    if server is None:
        await _full_reconcile(db, zone, desired, external_by_key, result, mirror_view_id)
        return result

    has_peers = bool(await _enabled_agent_peers(db, zone, server))
    if has_peers and not server.is_enabled:
        # A paused server is sent no ops, so what it holds says nothing about
        # what its peers should serve: it does not drive the mirror. Its
        # snapshot is deliberately NOT updated. When it is enabled again its
        # first report is compared against what it held when it was paused,
        # so a writer's add or delete made on it during the pause reads as a
        # change (and is mirrored and fanned out) instead of as drift to
        # correct away.
        result.mode = "disabled_reporter"
        return result

    # #7517 — what this server still holds of records deleted here. Taken out
    # of the report before either path can read it as a writer's record.
    visible = [
        r
        for r in existing
        if report_view_id is None or r.view_id is None or r.view_id == report_view_id
    ]
    held = await _sort_out_deleted(
        db, zone, server, incoming, visible, managed_nt, report_view_id, placeholder_in_use
    )
    for rec in held.leftovers:
        k = _key(rec.name, rec.record_type, rec.value)
        if k in desired and _identity(desired[k], zone) == _identity(rec, zone):
            del desired[k]

    delete_leftovers = bool(held.to_delete) and server.is_enabled
    if delete_leftovers:
        # An engine switch locks the server row, then writes its snapshots. The
        # ops queued below need that row too, so it comes before the snapshot.
        await db.execute(
            select(DNSServer.id)
            .where(DNSServer.id == server.id)
            .with_for_update(read=True, key_share=True)
        )

    if has_peers:
        result.mode = "multi"
        await _transition_reconcile(
            db,
            zone,
            server,
            desired,
            external_by_key,
            managed_nt,
            result,
            mirror_view_id,
            held,
        )
    else:
        behind = await _full_reconcile(
            db, zone, desired, external_by_key, result, mirror_view_id, held, managed_nt
        )
        if behind and server.is_enabled:
            await _send_lacked(db, zone, server, behind, result)
        await _save_snapshot(db, server, zone, set(desired), held.state)

    # A disabled server is sent nothing; it gets the delete on a later report.
    if delete_leftovers:
        await _delete_leftovers(db, zone, server, held.to_delete, result)
    return result


# (name, type, canonical value, priority, weight, port): ``pull_from_server``'s
# record identity, so a stored value and what the server prints for it match.
_Identity = tuple[str, str, str, int | None, int | None, int | None]

# The keys of ``managed_held`` that are not an engine's list.
_STATE_KEYS = ("driver", "view", "retired")

# A large zone's identities take seconds to work out: other requests run in between.
_YIELD_EVERY = 500


def _identity(rec: Any, zone: DNSZone) -> _Identity:
    from app.services.dns.pull_from_server import _key as record_key  # noqa: PLC0415

    # Agent engines read a target with no trailing dot against the zone.
    return record_key(rec, zone.name, relative_targets=True)


@dataclass
class _Held:
    state: dict[str, Any]  # the new ``managed_held``
    leftovers: list[IncomingRecord] = field(default_factory=list)  # never mirrored
    to_delete: list[IncomingRecord] = field(default_factory=list)  # remove from the server
    # This engine's list before this report; None when nothing is known.
    reported: set[_Identity] | None = None
    first: bool = False  # the first report since the server's engine changed


@dataclass(frozen=True)
class _OpEffect:
    present: bool  # whether the op leaves the value on the server
    state: str
    applied_at: datetime | None


async def _under_mirror_keys(
    zone: DNSZone,
    desired: dict[tuple[str, str, str], IncomingRecord],
    external_by_key: dict[tuple[str, str, str], DNSRecord],
) -> dict[tuple[str, str, str], IncomingRecord]:
    """``desired`` with each record under the key of the mirror it is.

    Engines print one record in different ways (BIND9 gives a TXT in quotes,
    PowerDNS without), and the mirror keeps the text of the first report. By the
    text alone, every report of the other engine would drop that mirror and add
    another (#7517)."""
    new = [k for k in desired if k not in external_by_key]
    gone = [k for k in external_by_key if k not in desired]
    if not new or not gone:
        return desired
    mirror: dict[_Identity, tuple[str, str, str]] = {}
    for i, k in enumerate(gone):
        if i % _YIELD_EVERY == 0:
            await asyncio.sleep(0)
        mirror.setdefault(_identity(external_by_key[k], zone), k)
    renamed: dict[tuple[str, str, str], tuple[str, str, str]] = {}
    for i, k in enumerate(new):
        if i % _YIELD_EVERY == 0:
            await asyncio.sleep(0)
        # Each mirror once: a second spelling in one report stays its own.
        if (known := mirror.pop(_identity(desired[k], zone), None)) is not None:
            renamed[k] = known
    return {renamed.get(k, k): rec for k, rec in desired.items()}


async def _sort_out_deleted(
    db: AsyncSession,
    zone: DNSZone,
    server: DNSServer,
    incoming: list[IncomingRecord],
    visible: list[DNSRecord],
    managed_nt: set[tuple[str, str]],
    view_id: Any,
    placeholder_glue: bool,
) -> _Held:
    """Find the reported values that are left over from a delete here (#7517).

    ``visible``: the live rows the reported copy can hold.
    """
    snap = await db.get(DNSIngestSnapshot, (server.id, zone.id))
    old: dict[str, Any] = dict((snap.managed_held if snap else None) or {})
    view = str(view_id or "")
    if old.get("view", view) != view:
        old = {}
    # None: nothing to go by (a snapshot from before the column). No snapshot at
    # all is a server that never reported, so only our own ops can have put a
    # value there.
    baseline = [] if snap is None else old.get(server.driver)
    # Applied ops only say what this engine holds if it also sent the previous
    # report (``forget_reporting_engine`` clears it on a switch).
    same_engine = snap is None or old.get("driver") == server.driver
    since: datetime | None = None
    if snap is None:
        since = datetime.min.replace(tzinfo=UTC)
    elif same_engine:
        since = snap.reported_at - OP_ATTRIBUTION_SLACK

    in_db: dict[_Identity, str] = {}
    for i, row in enumerate(visible):
        if i % _YIELD_EVERY == 0:
            await asyncio.sleep(0)
        kind = "x" if row.import_source == EXTERNAL_IMPORT_SOURCE else "m"
        in_db[_identity(row, zone)] = kind

    evidence: dict[_Identity, str] = {}
    for n, t, v, prio, weight, port, kind in baseline or []:
        evidence[(n, t, v, prio, weight, port)] = kind

    effects: dict[_Identity, _OpEffect] = {}
    if baseline is not None:
        effects = await _op_effects(db, zone, server, since)

    # The times an Enabled on retired deletes without sending them: start, end,
    # start, end, ... since the last report.
    ends = [datetime.fromisoformat(t) for t in old.get("retired") or []]
    unsent = list(zip(ends[::2], ends[1::2], strict=True))

    out = _Held(state={k: v for k, v in old.items() if k not in _STATE_KEYS})
    out.state.update(driver=server.driver, view=view)
    if old:
        out.first = not same_engine
        out.reported = set() if out.first else set(evidence)
    keep: dict[_Identity, str] = {}
    now = datetime.now(UTC)
    for i, rec in enumerate(incoming):
        if i % _YIELD_EVERY == 0:
            await asyncio.sleep(0)
        if rec.record_type.upper() in _IGNORED_TYPES or _is_apex_ns(rec.name, rec.record_type):
            continue
        # The renderer's own glue, never a leftover to delete.
        if placeholder_glue and _is_placeholder_glue(rec.name, rec.record_type, rec.value):
            continue
        ident = _identity(rec, zone)
        if ident in in_db:
            keep[ident] = in_db[ident]
            continue
        op = effects.get(ident)
        kind = evidence.get(ident)
        if kind is None and op is not None and op.present and op.state == "applied":
            kind = "m"  # put there by us since the last report
        if kind is None:
            continue  # a writer's
        managed_name = (ident[0] or "@", ident[1]) in managed_nt
        if managed_name:
            # The render replaces this RRset. A mirror a managed record took
            # the name from is not remembered: it was a writer's value.
            if kind == "m":
                keep[ident] = kind
            continue
        if op is not None and not op.present and op.state == "applied":
            if op.applied_at is not None and any(a <= op.applied_at <= b for a, b in unsent):
                op = None  # never reached the server: send a delete now
            elif op.applied_at is not None and op.applied_at < now - OP_ATTRIBUTION_SLACK:
                continue  # our delete landed and it is back: written again
        keep[ident] = kind
        out.leftovers.append(rec)
        # A delete that is queued, just landed or failed lately is not repeated.
        if op is None or op.present:
            out.to_delete.append(rec)

    out.state[server.driver] = [[*ident, kind] for ident, kind in sorted(keep.items(), key=str)]
    return out


async def _op_effects(
    db: AsyncSession, zone: DNSZone, server: DNSServer, since: datetime | None
) -> dict[_Identity, _OpEffect]:
    """What the newest of ``server``'s record ops does to each value: queued
    ones, ones failed within ``FAILED_OP_BACKOFF`` and, with ``since``, ones
    applied after it."""
    from app.services.dns.record_ops import QUEUED_OP_STATES  # noqa: PLC0415

    conds = [
        DNSRecordOp.state.in_(QUEUED_OP_STATES),
        (DNSRecordOp.state == "failed")
        & (DNSRecordOp.updated_at >= datetime.now(UTC) - FAILED_OP_BACKOFF),
    ]
    if since is not None:
        conds.append((DNSRecordOp.state == "applied") & (DNSRecordOp.applied_at >= since))
    rows = (
        await db.execute(
            select(DNSRecordOp.op, DNSRecordOp.record, DNSRecordOp.state, DNSRecordOp.applied_at)
            .where(
                DNSRecordOp.server_id == server.id,
                DNSRecordOp.zone_id == zone.id,
                or_(*conds),
            )
            .order_by(DNSRecordOp.created_at, DNSRecordOp.seq)
        )
    ).all()

    out: dict[_Identity, _OpEffect] = {}
    # The values seen so far at each (name, type), for a whole-RRset op that
    # removes them.
    seen: dict[tuple[str, str], set[_Identity]] = {}
    for op, record, state, applied_at in rows:
        name, rtype = str(record.get("name") or "@"), str(record.get("type") or "").upper()

        def ident(value: dict[str, Any]) -> _Identity:
            return _identity(
                IncomingRecord(
                    name=name,  # noqa: B023 — called within this iteration
                    record_type=rtype,  # noqa: B023
                    value=str(value.get("value") or ""),
                    priority=value.get("priority"),
                    weight=value.get("weight"),
                    port=value.get("port"),
                ),
                zone,
            )

        own = ident(record)
        touched = {own: op != "delete" and record.get("rrset_action") != "delete_value"}
        rrset = record.get("rrset")
        at_name = seen.setdefault((own[0], rtype), set())
        if rrset is not None:
            members = {ident(m) for m in rrset.get("members") or []}
            touched = {i: i in members for i in at_name | members | {own}}
        at_name.update(touched)
        for i, present in touched.items():
            out[i] = _OpEffect(present, state, applied_at)
    return out


async def _delete_leftovers(
    db: AsyncSession,
    zone: DNSZone,
    server: DNSServer,
    records: list[IncomingRecord],
    result: IngestResult,
) -> None:
    from app.services.dns.record_ops import enqueue_agent_record_ops  # noqa: PLC0415
    from app.services.dns.serial import bump_zone_serial  # noqa: PLC0415

    ops = [learned_record_op("delete", r) for r in records]
    serial = bump_zone_serial(zone)
    for o in ops:
        o["target_serial"] = serial
    await db.flush()
    queued = await enqueue_agent_record_ops(db, zone, ops, only_server_ids={server.id})
    result.corrections += queued
    logger.info(
        "dns_ingest_deleted_record_held",
        zone=zone.name,
        server=str(server.id),
        queued=queued,
        records=[f"{r.name} {r.record_type.upper()} {r.value}" for r in records[:10]],
        detail="the server still holds records deleted here; not taken back, delete sent",
    )


async def note_ops_retired(
    db: AsyncSession, server_id: Any, started: datetime, ended: datetime
) -> None:
    """The server's queued ops were stamped applied between these times without
    being sent: its next report must not take such a delete for one that landed
    and was written over since (#7517)."""
    await db.execute(
        text(
            "UPDATE dns_ingest_snapshot SET managed_held = managed_held || "
            "jsonb_build_object('retired', COALESCE(managed_held -> 'retired', '[]'::jsonb) || "
            "jsonb_build_array(CAST(:started AS text), CAST(:ended AS text))) "
            "WHERE server_id = :sid AND managed_held IS NOT NULL"
        ),
        {"sid": server_id, "started": started.isoformat(), "ended": ended.isoformat()},
    )


async def forget_reporting_engine(db: AsyncSession, server_id: Any) -> None:
    """The server's DNS engine changes: ops applied from here on say nothing
    about what the previous engine's store holds (#7517). Call it while the
    server row still names that engine: its list gets what each zone holds now,
    which is what its store or cached configuration comes back with."""
    engine = await db.scalar(select(DNSServer.driver).where(DNSServer.id == server_id))
    snaps = (
        await db.scalars(
            select(DNSIngestSnapshot)
            .where(
                DNSIngestSnapshot.server_id == server_id,
                DNSIngestSnapshot.managed_held.is_not(None),
            )
            .order_by(DNSIngestSnapshot.zone_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).all()
    for snap in snaps:
        state = {k: v for k, v in (snap.managed_held or {}).items() if k != "driver"}
        zone = await db.get(DNSZone, snap.zone_id)
        if zone is not None and engine:
            known = {tuple(r[:6]): r[6] for r in state.get(engine) or []}
            rows = await db.execute(
                select(
                    DNSRecord.name,
                    DNSRecord.record_type,
                    DNSRecord.value,
                    DNSRecord.priority,
                    DNSRecord.weight,
                    DNSRecord.port,
                    DNSRecord.import_source,
                    DNSRecord.view_id,
                ).where(DNSRecord.zone_id == zone.id, DNSRecord.deleted_at.is_(None))
            )
            view = state.get("view") or ""
            for i, row in enumerate(rows):
                if i % _YIELD_EVERY == 0:
                    await asyncio.sleep(0)
                if view and row.view_id is not None and str(row.view_id) != view:
                    continue
                kind = "x" if row.import_source == EXTERNAL_IMPORT_SOURCE else "m"
                known[_identity(row, zone)] = kind
            state[engine] = [[*i, kind] for i, kind in sorted(known.items(), key=str)]
        snap.managed_held = state
    await db.flush()


async def _full_reconcile(
    db: AsyncSession,
    zone: DNSZone,
    desired: dict[tuple[str, str, str], IncomingRecord],
    external_by_key: dict[tuple[str, str, str], DNSRecord],
    result: IngestResult,
    view_id: Any = None,
    held: _Held | None = None,
    managed_nt: set[tuple[str, str]] | None = None,
) -> list[DNSRecord]:
    """The report is the whole truth: one agent server in the group (#641).

    Returns the mirrors it lacks that were never on the server's engine. Nobody
    deleted those there, so they stay and the server is sent them: dropped, they
    would be gone for good once the engine they came from starts from the
    current configuration (#7517)."""
    for i, (k, rec) in enumerate(desired.items()):
        if i % _YIELD_EVERY == 0:
            await asyncio.sleep(0)
        if k in external_by_key:
            continue  # already mirrored
        _add_mirror(db, zone, rec, result, view_id, held.state if held else None)

    # Remove mirrors that vanished upstream (present in DB, absent from the
    # agent's current external set). Hard-delete — a stale mirror would
    # otherwise re-render a record the writer already withdrew. Not
    # soft-deleted: the row is a cache of what the external writer holds, so
    # "restoring" it would resurrect a record the writer withdrew, and a
    # churning writer would pile up soft-deleted rows. The trail is the audit
    # row the caller writes from ``removed_records`` (#2302).
    behind: list[DNSRecord] = []
    for i, (k, row) in enumerate(external_by_key.items()):
        if i % _YIELD_EVERY == 0:
            await asyncio.sleep(0)
        if k not in desired:
            if held is not None and _nt(k) not in (managed_nt or set()):
                if held.first:
                    continue
                if _never_reported(held, row, zone):
                    behind.append(row)
                    continue
            await _drop_mirror(db, row, result)
    return behind


async def _send_lacked(
    db: AsyncSession,
    zone: DNSZone,
    server: DNSServer,
    rows: list[DNSRecord],
    result: IngestResult,
) -> None:
    """Send ``server`` the mirrors its engine never had, unless an op for one is
    queued or failed lately."""
    from app.services.dns.record_ops import enqueue_agent_record_ops  # noqa: PLC0415
    from app.services.dns.serial import bump_zone_serial  # noqa: PLC0415

    # Only what blocks a correction is asked for, so no applied ops.
    touching = await server_ops_touching(db, zone, server, None)
    ops = [
        learned_record_op("create", r)
        for r in rows
        if not touching.blocks_correction(_key(r.name, r.record_type, r.value))
    ]
    if not ops:
        return
    serial = bump_zone_serial(zone)
    for o in ops:
        o["target_serial"] = serial
    await db.flush()
    result.corrections += await enqueue_agent_record_ops(db, zone, ops, only_server_ids={server.id})


def learned_record_op(op: str, rec: IncomingRecord | DNSRecord) -> dict[str, Any]:
    """A PER-VALUE record op for a learned record (#2654 review).

    ``rrset_action`` makes the agent add or remove exactly this value
    (BIND9 ``update add`` / ``update delete <rdata>``, PowerDNS splice,
    Technitium ``overwrite=false`` / value delete), and keeps
    ``stamp_rrsets_for_ops`` from turning the op into a whole-RRset replace.
    A replace would carry only what the DATABASE holds at that name, and wipe
    every value the target server holds that is not mirrored yet: a writer's
    value on that server that has not been reported, or one whose report was
    deferred.
    """
    rtype = rec.record_type.upper()
    record: dict[str, Any] = {
        "name": rec.name,
        "type": rtype,
        "value": rec.value,
        "ttl": rec.ttl,
        "priority": rec.priority,
        "weight": rec.weight,
        "port": rec.port,
        "rrset_action": "add" if op == "create" else "delete_value",
    }
    if isinstance(rec, DNSRecord) and rec.id is not None:
        record["record_id"] = str(rec.id)
    return {"op": op, "record": record}


async def _transition_reconcile(
    db: AsyncSession,
    zone: DNSZone,
    server: DNSServer,
    desired: dict[tuple[str, str, str], IncomingRecord],
    external_by_key: dict[tuple[str, str, str], DNSRecord],
    managed_nt: set[tuple[str, str]],
    result: IngestResult,
    view_id: Any,
    held: _Held,
) -> None:
    """Several agent servers: act on what changed on ``server`` (#2654)."""
    from app.services.dns.record_ops import (  # noqa: PLC0415 — record_ops imports models heavily
        enqueue_agent_record_ops,
    )
    from app.services.dns.serial import bump_zone_serial  # noqa: PLC0415

    snap = await db.get(DNSIngestSnapshot, (server.id, zone.id))
    previous: set[tuple[str, str, str]] = set()
    since: datetime | None = None
    if snap is not None:
        previous = {(str(a), str(b), str(c)) for a, b, c in snap.record_keys}
        since = snap.reported_at - OP_ATTRIBUTION_SLACK
    ops = await server_ops_touching(db, zone, server, since)

    current = set(desired)
    carried = set(current)  # becomes the stored snapshot
    added_rows: list[DNSRecord] = []
    peer_ops: list[dict[str, Any]] = []
    self_ops: list[dict[str, Any]] = []

    # Appeared on this server since its last report.
    for i, k in enumerate(current - previous):
        if i % _YIELD_EVERY == 0:
            await asyncio.sleep(0)
        if k in external_by_key:
            continue
        if ops.explains(k):
            carried.discard(k)  # look again next report
            result.deferred += 1
            continue
        added_rows.append(_add_mirror(db, zone, desired[k], result, view_id, held.state))

    # The values of this report at each name, for a mirror kept twice.
    here: dict[tuple[str, str], list[IncomingRecord]] = {}
    for k, rec in desired.items():
        here.setdefault(_nt(k), []).append(rec)

    behind: set[tuple[str, str, str]] = set()
    # Vanished from this server since its last report.
    for i, k in enumerate(previous - current):
        if i % _YIELD_EVERY == 0:
            await asyncio.sleep(0)
        row = external_by_key.get(k)
        if row is None or _nt(k) in managed_nt:
            continue  # shadowed mirrors are dropped below
        if ops.explains(k):
            carried.add(k)  # still "held" until the next report decides
            ident = _identity(row, zone)
            if held.reported is None or ident in held.reported:
                # In this engine's list too, or the next report reads as "never
                # here" and the server is sent what a client deleted on it.
                held.state[held.state["driver"]].append([*ident, "x"])
            result.deferred += 1
            continue
        if held.first:
            carried.add(k)
            result.deferred += 1
            continue
        if _never_reported(held, row, zone):
            behind.add(k)  # never here: its peers are right, it is sent the record
            continue
        ident = _identity(row, zone)
        if any(_identity(r, zone) == ident for r in here.get(_nt(k), ())):
            # Only its other spelling went: the record is still served.
            await _drop_mirror(db, row, result)
            del external_by_key[k]
            continue
        peer_ops.append(learned_record_op("delete", row))
        await _drop_mirror(db, row, result)
        del external_by_key[k]

    # A managed record now owns a mirror's (name, type): the operator's
    # declared state wins, exactly as in the single-server path. Drop the row
    # and send nothing: the managed (name, type) is often an import of what
    # the servers really serve (Sync with servers, the scheduled pull), so a
    # wire delete here would remove a writer's live record everywhere.
    for k, row in list(external_by_key.items()):
        if _nt(k) in managed_nt:
            await _drop_mirror(db, row, result)
            del external_by_key[k]

    # This server is behind: corrections to it alone, unless one is queued
    # or recently failed for that value.
    for k, row in external_by_key.items():
        lacked = k not in current and (k not in previous or k in behind)
        if lacked and not ops.blocks_correction(k):
            self_ops.append(learned_record_op("create", row))
    for k in (current & previous) - set(external_by_key):
        if ops.blocks_correction(k):
            continue
        self_ops.append(learned_record_op("delete", desired[k]))

    if added_rows:
        await db.flush()  # ids for the op payloads
        peer_ops.extend(learned_record_op("create", r) for r in added_rows)
    await db.flush()

    if peer_ops or self_ops:
        serial = bump_zone_serial(zone)
        for o in (*peer_ops, *self_ops):
            o["target_serial"] = serial
    if peer_ops:
        result.peer_ops = await enqueue_agent_record_ops(
            db, zone, peer_ops, exclude_server_ids={server.id}
        )
    if self_ops:
        result.corrections = await enqueue_agent_record_ops(
            db, zone, self_ops, only_server_ids={server.id}
        )
    await _save_snapshot(db, server, zone, carried, held.state)
    if result.peer_ops or result.corrections or result.deferred:
        logger.info(
            "dns_ingest_multi_server",
            zone=zone.name,
            server=str(server.id),
            added=result.added,
            removed=result.removed,
            peer_ops=result.peer_ops,
            corrections=result.corrections,
            deferred=result.deferred,
        )


def _add_mirror(
    db: AsyncSession,
    zone: DNSZone,
    rec: IncomingRecord,
    result: IngestResult,
    view_id: Any = None,
    managed_held: dict[str, Any] | None = None,
) -> DNSRecord:
    rtype = rec.record_type.upper()
    zone_name_no_dot = zone.name.rstrip(".")
    fqdn = zone_name_no_dot if rec.name == "@" else f"{rec.name}.{zone_name_no_dot}"
    row = DNSRecord(
        zone_id=zone.id,
        # The view whose copy the write landed in, when the zone renders into
        # several; None renders the row into every copy of the zone.
        view_id=view_id,
        name=rec.name,
        fqdn=fqdn,
        record_type=rtype,
        value=rec.value,
        ttl=rec.ttl,
        priority=rec.priority,
        weight=rec.weight,
        port=rec.port,
        auto_generated=False,
        import_source=EXTERNAL_IMPORT_SOURCE,
    )
    db.add(row)
    if managed_held is not None:
        # Held from this report on: deleted here before the next one, it is a
        # leftover then and not a new write (#7517).
        managed_held[managed_held["driver"]].append([*_identity(rec, zone), "x"])
    result.added += 1
    result.added_records.append(_describe(fqdn, rec.name, rtype, rec.value, rec.ttl))
    return row


def _never_reported(held: _Held, row: DNSRecord, zone: DNSZone) -> bool:
    """Whether a mirror this report lacks was never on this engine, so that
    nobody deleted it there."""
    return held.reported is not None and _identity(row, zone) not in held.reported


async def _drop_mirror(db: AsyncSession, row: DNSRecord, result: IngestResult) -> None:
    result.removed_records.append(
        _describe(row.fqdn, row.name, row.record_type, row.value, row.ttl)
    )
    await db.delete(row)
    result.removed += 1


async def _enabled_agent_peers(
    db: AsyncSession, zone: DNSZone, server: DNSServer
) -> list[DNSServer]:
    """The OTHER enabled, approved agent-based servers in the zone's group."""
    rows = (
        (
            await db.execute(
                select(DNSServer).where(
                    DNSServer.group_id == zone.group_id,
                    DNSServer.is_enabled.is_(True),
                    DNSServer.pending_approval.is_(False),
                    DNSServer.id != server.id,
                )
            )
        )
        .scalars()
        .all()
    )
    return [s for s in rows if not is_agentless(s.driver)]


@dataclass
class ServerOps:
    """What record ops say about one server's RRsets in one zone.

    Keys are ``(name_lower, TYPE)`` for a whole-RRset op (it rewrites every
    value at that name) and ``(name_lower, TYPE, value)`` for a per-value op.
    """

    explained_nt: set[tuple[str, str]] = field(default_factory=set)
    explained_v: set[tuple[str, str, str]] = field(default_factory=set)
    blocked_nt: set[tuple[str, str]] = field(default_factory=set)
    blocked_v: set[tuple[str, str, str]] = field(default_factory=set)
    queued_nt: set[tuple[str, str]] = field(default_factory=set)

    def explains(self, k: tuple[str, str, str]) -> bool:
        """An op queued, or applied since the server's last report, could be
        what changed ``k`` on it."""
        return _nt(k) in self.explained_nt or (_nt(k) + (k[2],)) in self.explained_v

    def blocks_correction(self, k: tuple[str, str, str]) -> bool:
        """An op for ``k`` is queued, or failed recently, so do not queue
        another correction for it."""
        return _nt(k) in self.blocked_nt or (_nt(k) + (k[2],)) in self.blocked_v

    def queued_at(self, name: str, rtype: str) -> bool:
        """Any op (whole-RRset or per-value) for this name and type is still
        pending or in flight to the server."""
        return ((name or "@").lower(), rtype.upper()) in self.queued_nt


async def server_ops_touching(
    db: AsyncSession, zone: DNSZone, server: Any, since: datetime | None
) -> ServerOps:
    """Classify ``server``'s record ops for ``zone`` (#2654).

    ``explains``: the op is still queued, or was applied after ``since`` (the
    previous report, less the slack). ``blocks_correction``: still queued, or
    failed within ``FAILED_OP_BACKOFF``, so a correction that keeps failing is
    not re-queued on every report.
    """
    from app.services.dns.record_ops import (  # noqa: PLC0415
        QUEUED_OP_STATES,
        _op_name_sql,
        _op_type_sql,
    )

    now = datetime.now(UTC)
    conds = [
        DNSRecordOp.state.in_(QUEUED_OP_STATES),
        (DNSRecordOp.state == "failed") & (DNSRecordOp.updated_at >= now - FAILED_OP_BACKOFF),
    ]
    if since is not None:
        conds.append((DNSRecordOp.state == "applied") & (DNSRecordOp.applied_at >= since))
    rows = (
        await db.execute(
            select(
                _op_name_sql(),
                _op_type_sql(),
                DNSRecordOp.record["value"].astext,
                DNSRecordOp.record.has_key("rrset"),
                DNSRecordOp.state,
            ).where(
                DNSRecordOp.server_id == server.id,
                DNSRecordOp.zone_id == zone.id,
                or_(*conds),
            )
        )
    ).all()
    out = ServerOps()
    for name, rtype, value, whole_rrset, state in rows:
        nt = (str(name or "@"), str(rtype or ""))
        vk = (*nt, str(value or "").strip())
        if state != "failed":
            if whole_rrset:
                out.explained_nt.add(nt)
            else:
                out.explained_v.add(vk)
        if state in QUEUED_OP_STATES:
            out.queued_nt.add(nt)
        if state != "applied":
            if whole_rrset:
                out.blocked_nt.add(nt)
            else:
                out.blocked_v.add(vk)
    return out


async def _save_snapshot(
    db: AsyncSession,
    server: DNSServer,
    zone: DNSZone,
    keys: set[tuple[str, str, str]],
    managed_held: dict[str, Any] | None,
) -> None:
    """Replace ``server``'s stored report for ``zone``. The caller holds the
    zone row lock, so two reports for one (server, zone) cannot race."""
    payload = [list(k) for k in sorted(keys)]
    snap = await db.get(DNSIngestSnapshot, (server.id, zone.id))
    if snap is None:
        db.add(
            DNSIngestSnapshot(
                server_id=server.id,
                zone_id=zone.id,
                record_keys=payload,
                managed_held=managed_held,
                reported_at=datetime.now(UTC),
            )
        )
    else:
        snap.record_keys = payload
        snap.managed_held = managed_held
        snap.reported_at = datetime.now(UTC)
    await db.flush()


def to_summary(result: IngestResult) -> dict[str, int]:
    return {
        "added": result.added,
        "removed": result.removed,
        "skipped_managed": result.skipped_managed,
        "skipped_ignored": result.skipped_ignored,
        "peer_ops": result.peer_ops,
        "corrections": result.corrections,
        "deferred": result.deferred,
    }


__all__ = [
    "EXTERNAL_IMPORT_SOURCE",
    "FAILED_OP_BACKOFF",
    "OP_ATTRIBUTION_SLACK",
    "ServerOps",
    "forget_reporting_engine",
    "note_ops_retired",
    "learned_record_op",
    "server_ops_touching",
    "IncomingRecord",
    "IngestResult",
    "reconcile_external_records",
    "to_summary",
]
