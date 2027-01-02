"""Overwrite of a zone that already exists here (#6662).

The zone row stays, with its id: subnets, blocks, spaces and addresses keep
pointing at it, and its DNS pools, dynamic-update grants, scheduled changes,
ACME accounts, DNSSEC signing and keys, view and group stay on it. The import
brings up to date only what it owns: the settings the source states, and the
records an operator (or an earlier import) wrote. Records IPAM, DHCP / DDNS,
a DNS pool, ACME or an integration put there are left alone, as the zone-file
import into an existing zone does (#2167), whose diff this reuses.

:func:`plan_overwrite` only reads, so the preview and the commit state the
same thing; :func:`apply_overwrite` writes what the plan says.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dns_names import canonical_record_fields
from app.drivers.dns import CLOUD_DNS_DRIVERS, get_driver, is_agentless
from app.models.acme import ACMEAccount
from app.models.dns import (
    DNSPool,
    DNSRecord,
    DNSScheduledChange,
    DNSServer,
    DNSView,
    DNSZone,
    DNSZoneUpdateAcl,
    servable_ttl,
)
from app.services.dns import technitium_api_apex
from app.services.dns.record_limits import (
    effective_max_records_per_type,
    group_applies_zone_options,
    limit_message,
)
from app.services.dns.record_ops import (
    enqueue_record_ops_batch,
    record_op_payload,
    resolve_primary_server,
)
from app.services.dns.serial import bump_zone_serial
from app.services.dns.server_move import served_zone_type_refusal
from app.services.dns.zone_apex import apex_name_length_error
from app.services.dns.zone_synthesis import synthesised_zone_error
from app.services.dns_io.diff import RecordChange, ZoneDiff, apply_cname_rule, diff_records
from app.services.dns_io.parser import ParsedRecord
from app.services.dns_io.spreadsheet import managed_by
from app.services.ipam.zone_binding import count_zone_references

from .canonical import REPLICA_ZONE_TYPES, ImportedRecord, ImportedZone, ImportSource

# named holds a DNSSEC-signed zone to its policy's ``max-zone-ttl``, one day
# (#6541), and does not load a zone with a longer TTL.
SIGNED_ZONE_TTL_MAX = 86400

# Sources whose SOA is a placeholder the importer made up, not the zone's own:
# an overwrite keeps the SOA settings the zone has here.
_PLACEHOLDER_SOA_SOURCES = CLOUD_DNS_DRIVERS | {"windows_dns"}

# One note per record not written; a preview of a large estate stays readable.
_MAX_NOTES = 50

_SOA_TIMERS = ("ttl", "refresh", "retry", "expire", "minimum")

_OWNER_LABELS = {
    "ipam": "IPAM",
    "pool": "DNS pool",
    "tailscale": "Tailscale",
    "netbird": "NetBird",
    "kubernetes": "Kubernetes",
    "acme": "ACME",
    "ddns": "dynamic updates",
}

# Types where a second value at a name another owner holds changes what the
# name answers, so a file value that disagrees with the owner is not added.
_HELD_VALUE_TYPES = frozenset({"A", "AAAA", "PTR", "DNAME"})


@dataclass
class OverwriteSummary:
    """What an overwrite does, or did, to one zone. Counts are by record type,
    ``kept`` by the owner that keeps the records."""

    refusal: str | None = None
    added: dict[str, int] = field(default_factory=dict)
    changed: dict[str, int] = field(default_factory=dict)
    removed: dict[str, int] = field(default_factory=dict)
    unchanged: int = 0
    kept: dict[str, int] = field(default_factory=dict)
    # What stays on the zone, in words.
    stays: list[str] = field(default_factory=list)
    # Zone settings the overwrite changes.
    settings: list[str] = field(default_factory=list)
    # File records not written, and anything else to know, with the reason.
    notes: list[str] = field(default_factory=list)


@dataclass
class OverwritePlan:
    summary: OverwriteSummary
    diff: ZoneDiff
    changes: dict[str, Any]
    existing: list[DNSRecord]


def _by_type(rows: list[RecordChange]) -> dict[str, int]:
    return dict(sorted(Counter(r.record_type.upper() for r in rows).items()))


def _member(
    name: str, rtype: str, value: str, port: int | None
) -> tuple[str, str, str, int | None]:
    return (name.lower(), rtype.upper(), value, port)


async def _hanging(db: AsyncSession, zone: DNSZone) -> list[str]:
    """What is attached to ``zone`` besides its records, in words."""
    out: list[str] = []
    refs = await count_zone_references(db, zone.id)
    if refs:
        out.append("bound in IPAM: " + ", ".join(f"{n} {kind}" for kind, n in refs.items()))
    for label, model in (
        ("DNS pool(s)", DNSPool),
        ("dynamic-update grant(s)", DNSZoneUpdateAcl),
        ("scheduled change(s)", DNSScheduledChange),
        ("ACME DNS-01 account(s)", ACMEAccount),
    ):
        count = await db.scalar(
            select(func.count()).select_from(model).where(model.zone_id == zone.id)
        )
        if count:
            out.append(f"{count} {label}")
    if zone.dnssec_enabled:
        out.append("DNSSEC signing and its keys")
    return out


async def _type_refusal(
    db: AsyncSession, zone: DNSZone, new_type: str, hanging: list[str], records: int
) -> str | None:
    old_type = zone.zone_type or "primary"
    if new_type == old_type:
        return None
    drivers = {
        d
        for d in (
            await db.execute(select(DNSServer.driver).where(DNSServer.group_id == zone.group_id))
        )
        .scalars()
        .all()
        if d
    }
    refusal = served_zone_type_refusal(drivers, new_type)
    if refusal is not None:
        return refusal
    if new_type == "primary":
        if not records:
            return (
                f"the zone is a {old_type} zone here and the import carries no records "
                "for it, so as a primary it would be served empty"
            )
        return None
    held = await db.scalar(
        select(func.count())
        .select_from(DNSRecord)
        .where(DNSRecord.zone_id == zone.id)
        .execution_options(include_deleted=True)
    )
    what = ([f"{held} record(s), the Trash included"] if held else []) + hanging
    if not what:
        return None
    return (
        f"the zone is a {old_type} zone here and a {new_type} zone at the source, and a "
        f"{new_type} zone serves none of what this one has ({'; '.join(what)}). Remove "
        "that first, or import it under another name (Rename)"
    )


async def plan_overwrite(
    db: AsyncSession,
    zone: DNSZone,
    parsed: ImportedZone,
    source: ImportSource,
    *,
    refused_records: dict[int, str] | None = None,
) -> OverwritePlan:
    """What overwriting ``zone`` with ``parsed`` would do. Reads only.

    ``refused_records`` maps an index into ``parsed.records`` to why that
    record cannot be stored (the rules a new zone's records meet too). Such a
    row still counts as present in the source, so an identical record here is
    not removed.
    """
    refused = refused_records or {}
    summary = OverwriteSummary()
    empty = OverwritePlan(summary, ZoneDiff(), {}, [])
    if (synthesised := synthesised_zone_error(zone, "import")) is not None:
        summary.refusal = synthesised
        return empty

    signed = bool(zone.dnssec_enabled) and (
        await db.scalar(
            select(DNSServer.id)
            .where(DNSServer.group_id == zone.group_id, DNSServer.driver == "bind9")
            .limit(1)
        )
        is not None
    )

    changes = _setting_changes(zone, parsed, source)
    if signed and changes.get("ttl", 0) > SIGNED_ZONE_TTL_MAX:
        changes["ttl"] = SIGNED_ZONE_TTL_MAX
        summary.notes.append(
            f"the zone is DNSSEC-signed: its default TTL is set to {SIGNED_ZONE_TTL_MAX}, "
            "the longest a signed zone may hold"
        )
        if changes["ttl"] == zone.ttl:
            del changes["ttl"]
    hanging = await _hanging(db, zone)
    summary.stays = [*hanging, "view, server group and the settings the source does not state"]

    existing = list(
        (await db.execute(select(DNSRecord).where(DNSRecord.zone_id == zone.id))).scalars().all()
    )
    new_type = parsed.zone_type
    summary.refusal = await _type_refusal(db, zone, new_type, hanging, len(parsed.records))
    if summary.refusal is None and new_type == "primary":
        summary.refusal = apex_name_length_error(
            zone.name,
            changes.get("primary_ns", zone.primary_ns),
            changes.get("admin_email", zone.admin_email),
            [(r.name, r.record_type, r.value) for r in parsed.records],
        )
    # A secondary / stub zone's data is its primaries', and a forward zone has
    # none: the import writes no record there and takes none away.
    if summary.refusal is not None or new_type != "primary":
        summary.settings = sorted(changes)
        return OverwritePlan(summary, ZoneDiff(), changes, existing)

    records: list[ImportedRecord] = [r for r in parsed.records if r.record_type != "SOA"]
    capped = 0
    file_rows: list[ParsedRecord] = []
    for r in records:
        ttl = servable_ttl(r.ttl)
        if signed and ttl is not None and ttl > SIGNED_ZONE_TTL_MAX:
            ttl = SIGNED_ZONE_TTL_MAX
            capped += 1
        file_rows.append(
            ParsedRecord(
                name=r.name or "@",
                record_type=r.record_type,
                value=r.value,
                ttl=ttl,
                priority=r.priority,
                weight=r.weight,
                port=r.port,
            )
        )
    if capped:
        summary.notes.append(
            f"the zone is DNSSEC-signed: {capped} record TTL(s) above {SIGNED_ZONE_TTL_MAX} "
            "are imported as that, the longest a signed zone may hold"
        )

    diff = diff_records(
        file_rows,
        existing,
        zone_default_ttl=changes.get("ttl", zone.ttl),
        replace=True,
        zone_name=zone.name,
        zone_view_id=zone.view_id,
        srv_port_identity=True,
        view_names={
            row.id: row.name
            for row in await db.execute(
                select(DNSView.id, DNSView.name).where(DNSView.group_id == zone.group_id)
            )
        },
    )
    # The diff's "not deleted" lines are counted in ``kept`` instead.
    diff.skipped = [s for s in diff.skipped if ": not deleted - " not in s]

    # Records the file does not have but the source cannot carry either.
    has_apex_ns = any(r.record_type == "NS" and r.name in ("", "@") for r in records)
    unread = {t.upper() for t in parsed.skipped_record_types}
    left_out = {(x[0].lower(), x[1].upper()) for x in parsed.left_out if len(x) == 2}
    by_id = {str(r.id): r for r in existing}
    deletes: list[RecordChange] = []
    for c in diff.to_delete:
        if c.record_type == "NS" and c.name == "@" and not has_apex_ns:
            summary.kept["apex NS the source does not list"] = (
                summary.kept.get("apex NS the source does not list", 0) + 1
            )
        elif c.record_type.upper() in unread:
            label = "of a type the source did not give in full"
            summary.kept[label] = summary.kept.get(label, 0) + 1
        elif (c.name.lower(), c.record_type.upper()) in left_out:
            label = "at a name the source holds as an alias or could not give"
            summary.kept[label] = summary.kept.get(label, 0) + 1
        else:
            deletes.append(c)
    diff.to_delete = deletes

    # Rows the new zone would refuse are not written here either.
    bad = set()
    for i, why in refused.items():
        r = parsed.records[i]
        bad.add(_member(r.name or "@", r.record_type, r.value, r.port))
        summary.notes.append(f"{r.name or '@'} {r.record_type}: not imported - {why}")
    for attr in ("to_create", "to_update"):
        setattr(
            diff,
            attr,
            [
                c
                for c in getattr(diff, attr)
                if _member(c.name, c.record_type, c.value, c.port) not in bad
            ],
        )

    await _leave_held_names(db, zone, diff, file_rows, existing)
    apply_cname_rule(diff, existing, replace=True)
    await _keep_within_record_limit(db, zone, diff, existing)

    owners = Counter(o for r in existing if (o := managed_by(r)) is not None)
    for owner, count in sorted(owners.items()):
        summary.kept[_OWNER_LABELS[owner]] = count

    if not records and diff.to_delete:
        summary.refusal = (
            "the import carries no records for this zone (its file was not found, or the "
            f"source could not be read), so Overwrite would remove {len(diff.to_delete)} "
            "record(s). Nothing is changed"
        )
        return OverwritePlan(summary, ZoneDiff(), {}, existing)

    summary.added = _by_type(diff.to_create)
    summary.changed = _by_type(diff.to_update)
    summary.removed = _by_type(diff.to_delete)
    summary.unchanged = len([c for c in diff.unchanged if managed_by(by_id[c.existing_id]) is None])
    summary.notes.extend(diff.skipped)
    if len(summary.notes) > _MAX_NOTES:
        more = len(summary.notes) - _MAX_NOTES
        summary.notes[_MAX_NOTES:] = [f"and {more} more like these"]
    summary.settings = sorted(changes)
    return OverwritePlan(summary, diff, changes, existing)


def _setting_changes(zone: DNSZone, parsed: ImportedZone, source: ImportSource) -> dict[str, Any]:
    """The zone columns an overwrite changes: only what the source states."""
    from .commit import _zone_kwargs_from_parsed  # noqa: PLC0415 - cycle

    new = _zone_kwargs_from_parsed(
        parsed,
        name=zone.name,
        target_group_id=zone.group_id,
        target_view_id=zone.view_id,
        source=source,
        now=zone.imported_at or datetime.now(UTC),
    )
    wanted: dict[str, Any] = {"zone_type": parsed.zone_type}
    if parsed.soa is not None and source not in _PLACEHOLDER_SOA_SOURCES:
        wanted.update({k: new[k] for k in _SOA_TIMERS})
        wanted.update({k: new[k] for k in ("primary_ns", "admin_email") if new[k]})
        if parsed.soa.serial > (zone.last_serial or 0):
            wanted["last_serial"] = parsed.soa.serial
    type_changed = parsed.zone_type != zone.zone_type
    if parsed.zone_type == "forward":
        if new["forwarders"]:
            wanted["forwarders"] = new["forwarders"]
        if type_changed:
            wanted.update(forward_only=True, masters=[])
    elif parsed.zone_type in REPLICA_ZONE_TYPES:
        wanted["masters"] = new["masters"]
        if type_changed:
            wanted.update(forward_only=False, forwarders=[])
        if zone.master_options:
            kept = {k: v for k, v in zone.master_options.items() if k in new["masters"]}
            wanted["master_options"] = kept
    elif type_changed:
        wanted.update(forward_only=False, forwarders=[], masters=[])
    return {k: v for k, v in wanted.items() if v != getattr(zone, k)}


async def _leave_held_names(
    db: AsyncSession,
    zone: DNSZone,
    diff: ZoneDiff,
    file_rows: list[ParsedRecord],
    existing: list[DNSRecord],
) -> None:
    """Take out of ``diff.to_create`` the file records that would add to a name
    another owner keeps, and say so."""
    held: dict[tuple[str, str], list[DNSRecord]] = {}
    for r in existing:
        if managed_by(r) not in (None, "acme") and r.record_type.upper() in _HELD_VALUE_TYPES:
            held.setdefault((r.name.lower(), r.record_type.upper()), []).append(r)
    pools = {
        (n.lower(), t.upper())
        for n, t in (
            await db.execute(
                select(DNSPool.record_name, DNSPool.record_type).where(DNSPool.zone_id == zone.id)
            )
        ).all()
    }
    stated: dict[tuple[str, str], set[str]] = {}
    for p in file_rows:
        stated.setdefault((p.name.lower(), p.record_type.upper()), set()).add(
            canonical_record_fields(p.record_type, p.value).value.lower()
        )

    keep: list[RecordChange] = []
    for c in diff.to_create:
        key = (c.name.lower(), c.record_type.upper())
        rows = held.get(key, [])
        if key in pools:
            why = "a DNS pool answers for this name"
        elif rows and not any(
            canonical_record_fields(r.record_type, r.value).value.lower() in stated[key]
            for r in rows
        ):
            owner = _OWNER_LABELS[managed_by(rows[0]) or "ipam"]
            why = f"{owner} keeps {', '.join(sorted(r.value for r in rows))} at this name"
        else:
            keep.append(c)
            continue
        diff.skipped.append(f"{c.name} {c.record_type} {c.value}: not imported - {why}")
    diff.to_create = keep


async def _keep_within_record_limit(
    db: AsyncSession, zone: DNSZone, diff: ZoneDiff, existing: list[DNSRecord]
) -> None:
    """Take out of ``diff.to_create`` what would put a name past the zone's
    ``max-records-per-type`` (#3582), and say so. What the zone keeps at the name
    counts first, whoever owns it; then the file's new records, in its order."""
    limit = effective_max_records_per_type(zone)
    if not limit or not diff.to_create or not await group_applies_zone_options(db, zone.group_id):
        return
    going = {c.existing_id for c in diff.to_delete}
    held: dict[tuple[str, str], Counter[Any]] = {}
    for r in existing:
        if str(r.id) not in going:
            held.setdefault((r.name.lower(), r.record_type.upper()), Counter())[r.view_id] += 1
    keep: list[RecordChange] = []
    for c in diff.to_create:
        counts = held.setdefault((c.name.lower(), c.record_type.upper()), Counter())
        counts[None] += 1
        if limit_message(zone, c.record_type, c.name, None, counts) is None:
            keep.append(c)
            continue
        counts[None] -= 1
        diff.skipped.append(
            f"{c.name} {c.record_type} {c.value}: not imported - BIND refuses a zone with "
            f"more than {limit} records of one type at one name. Raise "
            "max_records_per_type on the zone, then import again"
        )
    diff.to_create = keep


async def apply_overwrite(
    db: AsyncSession,
    zone: DNSZone,
    plan: OverwritePlan,
    *,
    source: ImportSource,
    now: datetime,
    source_server_id: Any = None,
) -> list[Any]:
    """Write ``plan`` onto ``zone`` (row already locked) and queue the record
    ops, as an ordinary edit does. Returns the op rows. The caller audits and
    commits."""
    diff, changes = plan.diff, dict(plan.changes)
    by_id = {str(r.id): r for r in plan.existing}
    serial_floor = changes.pop("last_serial", None)
    for attr, value in changes.items():
        setattr(zone, attr, value)
    zone.import_source = source
    zone.imported_at = now

    deletes: list[dict[str, Any]] = []
    for c in diff.to_delete:
        row = by_id[c.existing_id or ""]
        deletes.append(record_op_payload(row))  # before the row goes (#1230)
        await db.delete(row)
    updates: list[DNSRecord] = []
    for c in diff.to_update:
        row = by_id[c.existing_id or ""]
        row.value = canonical_record_fields(row.record_type, row.value).value
        row.ttl, row.priority, row.weight, row.port = c.ttl, c.priority, c.weight, c.port
        row.import_source, row.imported_at = source, now
        updates.append(row)
    base = zone.name.rstrip(".") + "."
    creates = [
        DNSRecord(
            zone_id=zone.id,
            name=c.name,
            fqdn=(base if c.name == "@" else f"{c.name.rstrip('.')}.{base}").lower(),
            record_type=c.record_type,
            **canonical_record_fields(
                c.record_type, c.value, c.priority, c.weight, c.port
            )._asdict(),
            ttl=c.ttl,
            import_source=source,
            imported_at=now,
        )
        for c in diff.to_create
    ]
    db.add_all(creates)

    if not (changes or serial_floor or deletes or updates or creates):
        return []
    if serial_floor is not None:
        zone.last_serial = serial_floor
    target_serial = bump_zone_serial(zone)
    await db.flush()

    op_rows: list[Any] = []
    pushed_back = False
    if source_server_id is not None:
        # #1456 — the records were just read from the zone's primary.
        primary = await resolve_primary_server(db, zone)
        pushed_back = (
            primary is not None and primary.id == source_server_id and is_agentless(primary.driver)
        )
    if not pushed_back:
        ops = [
            *({"op": "delete", "record": p} for p in deletes),
            *({"op": "update", "record": record_op_payload(r)} for r in updates),
            *({"op": "create", "record": record_op_payload(r)} for r in creates),
        ]
        op_rows = await enqueue_record_ops_batch(
            db, zone, [{**o, "target_serial": target_serial} for o in ops]
        )
        if changes.keys() & {*_SOA_TIMERS, "primary_ns", "admin_email"}:
            # #1774: a technitium_api server never reads the bundle.
            for server in await technitium_api_apex.technitium_api_servers(db, zone.group_id):
                await technitium_api_apex.sync_zone_apex(
                    db, zone, server, get_driver(server.driver)
                )
    return op_rows
