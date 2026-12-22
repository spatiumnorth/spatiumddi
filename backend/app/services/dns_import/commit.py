"""Source-agnostic commit pipeline for the DNS configuration importer.

Takes a parsed :class:`ImportPreview` plus a per-zone strategy map and
writes the canonical IR to the DB stamping ``import_source`` +
``imported_at`` on every row it creates. The :mod:`bind9` /
:mod:`windows_dns` / :mod:`powerdns` source modules each emit the
same IR; this module is the only place that touches the DB so all
three sources share conflict handling, audit logging, and the
per-zone savepoint commit pattern.

Per the issue spec, each zone commits independently — a parse error
on zone N doesn't roll back zones 1..N-1. The commit ledger we
return carries one row per attempted zone so the operator sees the
partial-success state cleanly.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dns_names import contains_control_chars, primary_ns_error, structured_rdata_error
from app.drivers.dns import is_agentless
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSView, DNSZone, servable_ttl
from app.services.dns.named_conf_validation import split_zone_forwarders
from app.services.dns.new_object_defaults import load_dns_defaults
from app.services.dns.powerdns_alias import group_can_resolve_alias
from app.services.dns.record_limits import BIND_DEFAULT_MAX_RECORDS_PER_TYPE
from app.services.dns.record_ops import (
    enqueue_record_ops_bulk,
    provision_zone_at_agentless_servers,
    record_op_payload,
    resolve_primary_server,
)
from app.services.dns.server_move import (
    classless_zone_refusal,
    powerdns_zone_type_refusal,
    views_refusal,
)
from app.services.dns.view_collisions import RenderGuard
from app.services.dns.zone_apex import apex_name_length_error
from app.services.dns_import.soa_mailbox import (
    admin_email_warning,
    importable_admin_email,
    is_admin_email_warning,
)
from app.services.ipam.zone_binding import prune_zone_ids

from . import cname_check
from .apex_ns import ApexNsPolicy, group_names, is_apex_ns_warning, replace_apex_ns
from .canonical import (
    REPLICA_ZONE_TYPES,
    ConflictAction,
    ImportedZone,
    ImportPreview,
    ImportSource,
    ZoneConflict,
)
from .powerdns import ALIAS_DROPPED_WARNING

logger = structlog.get_logger(__name__)


@dataclass
class CommitZoneResult:
    """One zone's outcome from the commit run."""

    zone_name: str
    action_taken: str  # "created" | "overwrote" | "renamed" | "skipped" | "failed"
    zone_id: str | None = None
    records_created: int = 0
    records_deleted: int = 0
    error: str | None = None
    # Records dropped rather than stored, each with its reason (#2089).
    skipped_records: list[str] = field(default_factory=list)


@dataclass
class CommitResult:
    """Return shape from :func:`commit_import`. Mirrored 1:1 by the
    Pydantic ``CommitOut`` the API endpoint returns."""

    target_group_id: uuid.UUID
    zones: list[CommitZoneResult]
    warnings: list[str] = field(default_factory=list)

    @property
    def total_zones_created(self) -> int:
        return sum(1 for z in self.zones if z.action_taken == "created")

    @property
    def total_zones_overwrote(self) -> int:
        return sum(1 for z in self.zones if z.action_taken == "overwrote")

    @property
    def total_zones_renamed(self) -> int:
        return sum(1 for z in self.zones if z.action_taken == "renamed")

    @property
    def total_zones_skipped(self) -> int:
        return sum(1 for z in self.zones if z.action_taken == "skipped")

    @property
    def total_zones_failed(self) -> int:
        return sum(1 for z in self.zones if z.action_taken == "failed")

    @property
    def total_records_created(self) -> int:
        return sum(z.records_created for z in self.zones)


async def detect_conflicts(
    db: AsyncSession,
    *,
    zone_names: list[str],
    target_group_id: uuid.UUID,
    target_view_id: uuid.UUID | None,
) -> list[ZoneConflict]:
    """Look up every zone name from the parsed preview against the
    target group + view and return the matching :class:`ZoneConflict`
    rows. Used by both the preview endpoint (so the UI can render
    the per-zone strategy picker) and the commit endpoint (so a
    stale plan still honours the up-to-date conflict state).

    Match is exact on ``DNSZone.name`` — case-sensitive in DNS spec
    is irrelevant since we always normalise to lowercase + trailing
    dot upstream of this call.
    """

    if not zone_names:
        return []

    stmt = (
        select(
            DNSZone.id,
            DNSZone.name,
            func.count(DNSRecord.id),
        )
        .outerjoin(DNSRecord, DNSRecord.zone_id == DNSZone.id)
        .where(
            DNSZone.group_id == target_group_id,
            DNSZone.name.in_(zone_names),
        )
        .group_by(DNSZone.id, DNSZone.name)
    )
    if target_view_id is None:
        stmt = stmt.where(DNSZone.view_id.is_(None))
    else:
        stmt = stmt.where(DNSZone.view_id == target_view_id)

    rows = (await db.execute(stmt)).all()
    return [
        ZoneConflict(
            zone_name=name,
            existing_zone_id=str(zid),
            existing_record_count=int(count),
        )
        for (zid, name, count) in rows
    ]


def _normalize_fqdn(name: str) -> str:
    return name if name.endswith(".") else name + "."


def _validate_rename(rename_to: str | None) -> str:
    if not rename_to or not rename_to.strip():
        raise ValueError("rename_to is required when action='rename'")
    target = rename_to.strip().lower()
    return _normalize_fqdn(target)


async def _build_records_for_zone(
    db: AsyncSession,
    *,
    zone_id: uuid.UUID,
    zone_fqdn: str,
    parsed: ImportedZone,
    source: ImportSource,
    now: datetime,
    record_limit: int = 0,
) -> tuple[list[DNSRecord], list[str]]:
    """Create the DNSRecord rows for one parsed zone.

    Returns ``(created_rows, skipped_reasons)``. The caller needs the rows
    themselves (not just a count) to enqueue the matching record ops — see
    :func:`_create_zone_at`. Skips the SOA (its
    fields live as columns on the parent zone) and, per issue #597, any
    record whose owner name or rdata carries a control character / newline
    — those can't be safely rendered into a zone-file line, so the row is
    dropped with a reported reason rather than silently imported.
    """

    rows: list[DNSRecord] = []
    skipped: list[str] = []
    rrset_sizes: dict[tuple[str, str], int] = {}
    cname_refused = cname_check.cname_skips(parsed)  # #2089
    # #4155 — a record BIND's check-names refuses would make named-checkzone
    # reject the whole zone; the record API 422s it, so the import skips it.
    names_refused = cname_check.names_skips(parsed)
    for idx, r in enumerate(parsed.records):
        if r.record_type == "SOA":
            continue
        if idx in names_refused:
            skipped.append(cname_check.describe_skip(parsed, idx, names_refused[idx]))
            continue
        if idx in cname_refused:
            skipped.append(cname_check.describe_skip(parsed, idx, cname_refused[idx]))
            continue
        if contains_control_chars(r.name) or contains_control_chars(r.value):
            skipped.append(
                f"{r.name or '@'} {r.record_type}: dropped — control character "
                "in the record name or value"
            )
            continue
        # #2502 — rdata the agent would write verbatim and BIND would refuse
        # is dropped here, not stored: one such row quarantines the server's
        # whole config bundle.
        rdata_err = structured_rdata_error(
            r.record_type,
            r.value,
            priority=r.priority,
            weight=r.weight,
            port=r.port,
            origin=zone_fqdn,
        )
        if rdata_err is not None:
            skipped.append(f"{r.name or '@'} {r.record_type}: dropped — {rdata_err}")
            continue
        # #3582 — past BIND's max-records-per-type the zone would not load.
        key = (r.name.lower(), r.record_type.upper())
        rrset_sizes[key] = rrset_sizes.get(key, 0) + 1
        if record_limit and rrset_sizes[key] > record_limit:
            skipped.append(
                f"{r.name or '@'} {r.record_type} {r.value}: skipped - BIND refuses a zone "
                f"with more than {record_limit} records of one type at one name. Raise "
                "max_records_per_type on the zone, then import the file into it (merge)."
            )
            continue
        # FQDN is "<label>.<zone_fqdn>" with the apex label "@"
        # collapsing to just the zone fqdn.
        rel = r.name
        if rel == "@" or rel == "":
            fqdn = zone_fqdn.rstrip(".") + "."
        else:
            fqdn = rel.rstrip(".") + "." + zone_fqdn.rstrip(".") + "."
        rows.append(
            DNSRecord(
                zone_id=zone_id,
                name=rel,
                fqdn=fqdn.lower(),
                record_type=r.record_type,
                value=r.value,
                # #2073 — a source can carry a TTL no server serves (an
                # uploaded PowerDNS export with -1); it inherits the $TTL.
                ttl=servable_ttl(r.ttl),
                priority=r.priority,
                weight=r.weight,
                port=r.port,
                import_source=source,
                imported_at=now,
            )
        )
    if rows:
        db.add_all(rows)
    return rows, skipped


def _is_master(entry: str) -> bool:
    """``ip`` or ``ip@port``, the shapes the zone API stores."""
    host, sep, port = entry.partition("@")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return not sep or (port.isascii() and port.isdigit() and 1 <= int(port) <= 65535)


def _timer(value: int | None, default: int) -> int:
    servable = servable_ttl(value)
    return default if servable is None else servable


def _zone_kwargs_from_parsed(
    parsed: ImportedZone,
    *,
    name: str,
    target_group_id: uuid.UUID,
    target_view_id: uuid.UUID | None,
    source: ImportSource,
    now: datetime,
    default_ttl: int = 3600,
) -> dict[str, Any]:
    """Translate one parsed zone into kwargs for ``DNSZone(...)``.

    SOA → DB columns: defaults match the model column defaults so a
    forward / stub zone with no SOA still creates with sensible
    values (3600 / 86400 / etc). ``last_serial`` is seeded from the
    parsed SOA serial so the agent's first push doesn't roll the
    zone back to zero.
    """

    soa = parsed.soa
    primary_ns = soa.primary_ns.rstrip(".") if soa and soa.primary_ns else ""
    if primary_ns_error(primary_ns) is not None:
        # #2075 — the source server served this MNAME but BIND's check-names
        # would refuse it here and stop the whole group applying. Leave it
        # unset: the renderer then uses the zone's own NS records.
        primary_ns = ""
    return dict(
        group_id=target_group_id,
        view_id=target_view_id,
        name=name,
        zone_type=parsed.zone_type,
        kind=parsed.kind,
        # #2073 — a value outside 0..2^31-1 (negative, or past int4 in an
        # uploaded export) falls back to the default rather than being
        # stored for BIND to refuse the zone over, or 500ing the commit.
        ttl=_timer(soa.ttl if soa else None, default_ttl),
        refresh=_timer(soa.refresh if soa else None, 86400),
        retry=_timer(soa.retry if soa else None, 7200),
        expire=_timer(soa.expire if soa else None, 3600000),
        minimum=_timer(soa.minimum if soa else None, 3600),
        primary_ns=primary_ns,
        # #3673 — held to Add Zone's rule; the preview warned if it was dropped.
        admin_email=importable_admin_email(soa.admin_email if soa else None)[0],
        last_serial=soa.serial if soa else 0,
        forwarders=parsed.forwarders or [],
        masters=list(parsed.masters) if parsed.zone_type in REPLICA_ZONE_TYPES else [],
        forward_only=parsed.zone_type == "forward",
        import_source=source,
        imported_at=now,
    )


async def _create_zone_at(
    db: AsyncSession,
    *,
    parsed: ImportedZone,
    target_name: str,
    target_group_id: uuid.UUID,
    target_view_id: uuid.UUID | None,
    source: ImportSource,
    current_user: User,
    now: datetime,
    overwrote_records: int,
    audit_action: str,
    audit_extra: dict[str, Any] | None = None,
    source_server_id: uuid.UUID | None = None,
) -> CommitZoneResult:
    """Build the DNSZone + DNSRecord rows + audit log for one parsed
    zone and commit them in one transaction.

    Pre-conditions: the target slot is empty (no zone with this
    name in this group + view). Caller deletes any existing zone
    before invoking. ``audit_action`` is ``create`` for plain creates
    + renames, ``update`` for overwrites — the audit metadata
    distinguishes the case via ``audit_extra``.
    """

    # #4259 — the plan comes back from the client, so the rule the preview
    # applied is applied again: a secondary / stub zone needs masters the zone
    # API would accept, and stores no records (its masters serve them).
    if parsed.zone_type in REPLICA_ZONE_TYPES:
        bad = [m for m in parsed.masters if not _is_master(m)]
        if bad or not parsed.masters:
            raise ValueError(
                f"a {parsed.zone_type} zone requires at least one master "
                "(primary server IP) to transfer from"
                + (f"; not an address: {', '.join(repr(m) for m in bad)}" if bad else "")
            )
        parsed = replace(parsed, records=[])
    zone_kwargs = _zone_kwargs_from_parsed(
        parsed,
        name=target_name,
        target_group_id=target_group_id,
        target_view_id=target_view_id,
        source=source,
        now=now,
        # #3087 — the source's own TTL wins; the stored default fills in
        # only where it carried none (a forward / stub zone, no SOA).
        default_ttl=(await load_dns_defaults(db)).ttl,
    )
    if zone_kwargs["zone_type"] == "primary":
        # #3672 — a zone whose apex names would pass 253 characters is never
        # served; fail this zone only, in words, rather than store it.
        apex_err = apex_name_length_error(
            target_name,
            zone_kwargs["primary_ns"],
            zone_kwargs["admin_email"],
            [(r.name, r.record_type, r.value) for r in parsed.records],
        )
        if apex_err is not None:
            raise ValueError(apex_err)
    group_drivers = {
        d
        for d in (
            await db.execute(select(DNSServer.driver).where(DNSServer.group_id == target_group_id))
        )
        .scalars()
        .all()
        if d
    }
    if "/" in target_name:
        # #4435 — an RFC 2317 classless zone lands only where the group's
        # driver can serve it; fails this zone only, like the checks above.
        refusal = classless_zone_refusal(group_drivers, target_name)
        if refusal is not None:
            raise ValueError(refusal)
    # #4570 — a forward / stub zone is accepted by a PowerDNS group and never
    # served; fails this zone only, not the whole import.
    refusal = powerdns_zone_type_refusal(group_drivers, parsed.zone_type)
    if refusal is not None:
        raise ValueError(refusal)
    # #2275 — the slot being empty is not enough: a zone with no view renders
    # into every view, so it must not land beside a same-name pinned zone (and
    # vice versa). Raising fails this zone only; the caller rolls it back.
    render_guard = await RenderGuard.capture(db, target_group_id, [target_name])
    zone = DNSZone(**zone_kwargs)
    db.add(zone)
    await db.flush()  # populate zone.id for the FK
    await render_guard.check(db, f"import zone {target_name!r}", error=ValueError)
    # #1771 — an agentless group (technitium_api / Windows Path B / cloud) only
    # gets the zone when it is created there; a row alone leaves the record
    # ops below failing "no such zone" or landing in an enclosing zone. Queued
    # for after the commit, ahead of those ops. No-op for agent-managed groups.
    await provision_zone_at_agentless_servers(db, zone)

    record_rows, skipped_records = await _build_records_for_zone(
        db,
        zone_id=zone.id,
        zone_fqdn=target_name,
        parsed=parsed,
        source=source,
        now=now,
        # No driver but BIND9 has the limit (a group with no server gets BIND9).
        record_limit=(
            BIND_DEFAULT_MAX_RECORDS_PER_TYPE
            if not group_drivers or "bind9" in group_drivers
            else 0
        ),
    )
    records_created = len(record_rows)

    # Issue #707 — writing DNSRecord rows is NOT enough to make imported
    # records resolvable. Records are deliberately excluded from the agent
    # bundle's ``structural_etag`` (``agent_config.py`` drops the ``records``
    # key from ``zones_structural`` unless the group has views), so a
    # record-only change never triggers the agent's re-render/reload path.
    # The only route from a committed record to the live daemon is a
    # ``DNSRecordOp`` row, which the agent drains via nsupdate/RFC 2136
    # (BIND9) or the zone API (PowerDNS).
    #
    # This bites hardest on BIND9 overwrites: named already has the zone
    # loaded with a journal (zones render with ``allow-update``), so the
    # re-rendered master file is ignored on ``rndc reload`` and the records
    # stay invisible until an operator edits each one by hand. PowerDNS
    # recovers on the next unrelated structural reload (``_reconcile_zones``
    # PATCHes REPLACE rrsets) but is equally stale until then.
    #
    # ``target_serial`` is the zone's own serial rather than a bump: the
    # importer always creates the zone fresh (overwrites delete + recreate),
    # so ``last_serial`` was just seeded from the parsed SOA and already
    # describes the state these records belong to.
    #
    # #1456 — the exception is a live pull from an agentless server (cloud,
    # Windows DNS) landing in a zone whose primary IS that server: the
    # records were just read from it, so a create op would only push them
    # back (a provider refuses the duplicate at best, stores it at worst).
    # A renamed zone is not on that server under its new name, so it still
    # gets its ops.
    pushed_back_to_source = False
    if (
        record_rows
        and source_server_id is not None
        and target_name == _normalize_fqdn(parsed.name).lower()
    ):
        primary = await resolve_primary_server(db, zone)
        pushed_back_to_source = (
            primary is not None and primary.id == source_server_id and is_agentless(primary.driver)
        )
    if pushed_back_to_source:
        logger.info(
            "dns_import_record_ops_skipped",
            zone=target_name,
            records=records_created,
            reason="records were pulled from the zone's primary",
        )
    elif record_rows:
        await db.flush()  # populate record PKs before snapshotting payloads
        await enqueue_record_ops_bulk(
            db,
            zone,
            [
                {
                    "op": "create",
                    "record": record_op_payload(rec),
                    "target_serial": zone.last_serial or None,
                }
                for rec in record_rows
            ],
        )

    audit_meta: dict[str, Any] = {
        "import_source": source,
        "view_name": parsed.view_name,
        "records_created": records_created,
        "skipped_record_types": parsed.skipped_record_types,
    }
    if parsed.apex_ns_replaced:
        audit_meta["apex_ns_replaced"] = parsed.apex_ns_replaced
    if skipped_records:
        audit_meta["records_skipped_unsafe"] = skipped_records
    if overwrote_records:
        audit_meta["records_deleted_on_overwrite"] = overwrote_records
    if audit_extra:
        audit_meta.update(audit_extra)

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action=audit_action,
            resource_type="dns_zone",
            resource_id=str(zone.id),
            resource_display=target_name,
            result="success",
            new_value=audit_meta,
        )
    )
    await db.commit()
    await db.refresh(zone)

    if overwrote_records:
        action_taken = "overwrote"
    elif audit_extra and "original_zone_name" in audit_extra:
        action_taken = "renamed"
    else:
        action_taken = "created"
    return CommitZoneResult(
        zone_name=parsed.name,
        action_taken=action_taken,
        zone_id=str(zone.id),
        records_created=records_created,
        records_deleted=overwrote_records,
        skipped_records=skipped_records,
    )


async def _existing_zone_at(
    db: AsyncSession,
    *,
    name: str,
    target_group_id: uuid.UUID,
    target_view_id: uuid.UUID | None,
) -> DNSZone | None:
    stmt = select(DNSZone).where(
        DNSZone.group_id == target_group_id,
        DNSZone.name == name,
    )
    if target_view_id is None:
        stmt = stmt.where(DNSZone.view_id.is_(None))
    else:
        stmt = stmt.where(DNSZone.view_id == target_view_id)
    return (await db.execute(stmt)).scalar_one_or_none()


async def _delete_zone(db: AsyncSession, zone: DNSZone) -> int:
    """Soft-CASCADE the records first then delete the zone, returning
    the count of deleted records for audit metadata."""
    n = (
        await db.execute(select(func.count(DNSRecord.id)).where(DNSRecord.zone_id == zone.id))
    ).scalar_one() or 0
    await db.delete(zone)
    await db.flush()
    await prune_zone_ids(db, [zone.id])
    return int(n)


async def _commit_one_zone(
    db: AsyncSession,
    *,
    parsed: ImportedZone,
    target_group_id: uuid.UUID,
    target_view_id: uuid.UUID | None,
    source: ImportSource,
    action: ConflictAction,
    rename_to: str | None,
    has_conflict: bool,
    current_user: User,
    now: datetime,
    source_server_id: uuid.UUID | None = None,
) -> CommitZoneResult:
    """Apply one parsed zone with the operator-supplied action.

    The action vocabulary, as resolved by :func:`commit_import`:

    * ``skip`` — only emitted when there *is* a conflict; never
      called as a create-plainly signal. (Plain creates pass
      ``action='skip'`` *and* ``has_conflict=False`` — we treat that
      as "no conflict, create freely". This is the historic
      collapse path; see the dispatch in commit_import below.)
    * ``overwrite`` — only valid when there's a conflict.
    * ``rename`` — valid in either state; takes ``rename_to`` as the
      new FQDN. If the rename target is itself occupied we fail the
      zone (we don't chain-rename — that's an operator workflow,
      not an importer one).

    Per-zone savepoint: caller wraps in try/except + rollback so a
    failed zone doesn't poison the next one.
    """

    target_name = _normalize_fqdn(parsed.name).lower()
    audit_extra: dict[str, Any] = {}

    if action == "rename":
        try:
            target_name = _validate_rename(rename_to)
        except ValueError as exc:
            return CommitZoneResult(
                zone_name=parsed.name,
                action_taken="failed",
                error=str(exc),
            )
        audit_extra["original_zone_name"] = parsed.name
        # Rename target must be unoccupied — chained renames are out
        # of scope.
        clash = await _existing_zone_at(
            db,
            name=target_name,
            target_group_id=target_group_id,
            target_view_id=target_view_id,
        )
        if clash is not None:
            return CommitZoneResult(
                zone_name=parsed.name,
                action_taken="failed",
                error=f"Rename target {target_name!r} is already occupied",
            )
        return await _create_zone_at(
            db,
            parsed=parsed,
            target_name=target_name,
            target_group_id=target_group_id,
            target_view_id=target_view_id,
            source=source,
            current_user=current_user,
            now=now,
            source_server_id=source_server_id,
            overwrote_records=0,
            audit_action="create",
            audit_extra=audit_extra,
        )

    if action == "overwrite":
        if not has_conflict:
            # Operator picked overwrite but the conflict's gone —
            # treat as a plain create.
            return await _create_zone_at(
                db,
                parsed=parsed,
                target_name=target_name,
                target_group_id=target_group_id,
                target_view_id=target_view_id,
                source=source,
                current_user=current_user,
                now=now,
                source_server_id=source_server_id,
                overwrote_records=0,
                audit_action="create",
            )
        existing = await _existing_zone_at(
            db,
            name=target_name,
            target_group_id=target_group_id,
            target_view_id=target_view_id,
        )
        if existing is None:
            # Race: between detect_conflicts and now somebody else
            # deleted the conflicting zone. Treat as plain create.
            return await _create_zone_at(
                db,
                parsed=parsed,
                target_name=target_name,
                target_group_id=target_group_id,
                target_view_id=target_view_id,
                source=source,
                current_user=current_user,
                now=now,
                source_server_id=source_server_id,
                overwrote_records=0,
                audit_action="create",
            )
        records_deleted = await _delete_zone(db, existing)
        return await _create_zone_at(
            db,
            parsed=parsed,
            target_name=target_name,
            target_group_id=target_group_id,
            target_view_id=target_view_id,
            source=source,
            current_user=current_user,
            now=now,
            source_server_id=source_server_id,
            overwrote_records=records_deleted,
            audit_action="update",
        )

    # action == "skip"
    if has_conflict:
        return CommitZoneResult(zone_name=parsed.name, action_taken="skipped")
    # No conflict + skip = "create plainly" (this is the default
    # path for zones the operator left alone).
    return await _create_zone_at(
        db,
        parsed=parsed,
        target_name=target_name,
        target_group_id=target_group_id,
        target_view_id=target_view_id,
        source=source,
        current_user=current_user,
        now=now,
        source_server_id=source_server_id,
        overwrote_records=0,
        audit_action="create",
    )


async def commit_import(
    db: AsyncSession,
    *,
    preview: ImportPreview,
    target_group_id: uuid.UUID,
    target_view_id: uuid.UUID | None,
    conflict_actions: dict[str, tuple[ConflictAction, str | None]],
    current_user: User,
    apex_ns_policy: ApexNsPolicy = "keep",
) -> CommitResult:
    """Apply ``preview`` to the DB inside per-zone savepoints.

    ``conflict_actions`` is keyed by the zone's *original* name
    (``ImportedZone.name`` as parsed) so the operator's per-row
    decision survives a rename. Zones the operator left untouched
    default to action=skip on conflict, plain-create on no
    conflict.
    """

    grp = (
        await db.execute(select(DNSServerGroup).where(DNSServerGroup.id == target_group_id))
    ).scalar_one_or_none()
    if grp is None:
        raise ValueError(f"Target group {target_group_id} does not exist")
    if target_view_id is not None:
        view = (
            await db.execute(
                select(DNSView).where(
                    DNSView.id == target_view_id,
                    DNSView.group_id == target_group_id,
                )
            )
        ).scalar_one_or_none()
        if view is None:
            raise ValueError(
                f"Target view {target_view_id} does not exist in group {target_group_id}"
            )
        # #4565 — a view-scoped zone lands only where the group's servers
        # can serve views (the zone create API's rule).
        drivers = (
            (
                await db.execute(
                    select(DNSServer.driver).where(DNSServer.group_id == target_group_id)
                )
            )
            .scalars()
            .all()
        )
        refusal = views_refusal(d for d in drivers if d)
        if refusal is not None:
            raise ValueError(refusal)

    # Re-detect conflicts in case the world moved between preview
    # and commit. The set is keyed by FQDN-with-trailing-dot lower-case.
    zone_names = [_normalize_fqdn(z.name).lower() for z in preview.zones]
    fresh_conflicts = await detect_conflicts(
        db,
        zone_names=zone_names,
        target_group_id=target_group_id,
        target_view_id=target_view_id,
    )
    conflicting = {c.zone_name for c in fresh_conflicts}

    # #1357 — a BIND9 group renders a forward zone's forwarders as
    # ``ip[ port n]``; an imported entry it cannot (a hostname, a DoH URL, a
    # ``tls`` clause naming a definition that was not imported) would be
    # dropped at render with only a log line. Drop it here instead and say
    # so in the result. No servers yet reads as BIND9, as the API does.
    drivers = set(
        (
            await db.execute(
                select(DNSServer.driver).where(DNSServer.group_id == target_group_id).distinct()
            )
        )
        .scalars()
        .all()
    )
    bind9_target = not drivers or "bind9" in drivers
    # #4604 — a PowerDNS group with no Do53 forwarders answers nothing for an
    # ALIAS, and the record API refuses one there; the plan is client-supplied,
    # so drop it here too rather than trust the preview.
    drop_alias = drivers == {"powerdns"} and not await group_can_resolve_alias(db, target_group_id)
    # The CNAME-rule warnings are recomputed below from the zones as committed.
    warnings = [w for w in preview.warnings if not cname_check.is_cname_warning(w)]
    # #1892 — "replace" swaps an imported apex NS naming a host outside the
    # group for the group's own servers; "keep" (default) imports it as is.
    apex_names = await group_names(db, target_group_id) if apex_ns_policy == "replace" else None

    now = datetime.now(UTC)
    results: list[CommitZoneResult] = []

    for parsed in preview.zones:
        if drop_alias:
            kept_records = [r for r in parsed.records if r.record_type != "ALIAS"]
            if len(kept_records) != len(parsed.records):
                warnings.append(
                    ALIAS_DROPPED_WARNING.format(count=len(parsed.records) - len(kept_records))
                )
                parsed = replace(parsed, records=kept_records)
        if apex_names is not None:
            parsed, change, apex_warning = replace_apex_ns(parsed, apex_names)
            if apex_warning:
                warnings.append(apex_warning)
            if change is not None:
                # The plan's preview warning said to commit with "replace";
                # done, so it no longer belongs in the result.
                warnings = [w for w in warnings if not is_apex_ns_warning(w, parsed.name)]
        if parsed.soa is not None and parsed.soa.primary_ns:
            mname = parsed.soa.primary_ns.rstrip(".")
            if mname and primary_ns_error(mname) is not None:
                # #2075 — _zone_kwargs_from_parsed leaves it unset; say so.
                warnings.append(
                    f"Zone {parsed.name!r}: SOA primary name {parsed.soa.primary_ns!r} "
                    "is not a fully qualified host name and was not imported; the "
                    "zone's first apex NS record is served as the SOA primary name instead"
                )
        if parsed.soa is not None and parsed.soa.admin_email:
            _, mail_reason = importable_admin_email(parsed.soa.admin_email)
            if mail_reason is not None and not any(
                is_admin_email_warning(w, parsed.name) for w in warnings
            ):
                # #3673 — a plan that did not come through the preview's check.
                warnings.append(
                    admin_email_warning(parsed.name, parsed.soa.admin_email, mail_reason)
                )
        if bind9_target and parsed.forwarders:
            kept, dropped = split_zone_forwarders(parsed.forwarders)
            if dropped:
                warnings.append(
                    f"Zone {parsed.name!r}: dropped forwarder(s) "
                    f"{', '.join(repr(v) for v, _ in dropped)} — a BIND9 group "
                    "forwards to an IP address with an optional port only"
                )
            parsed = replace(parsed, forwarders=kept)
        target_name = _normalize_fqdn(parsed.name).lower()
        # Operator entry keyed by either the parsed name (preferred,
        # what the UI hands back) or the normalized form.
        entry = conflict_actions.get(parsed.name) or conflict_actions.get(target_name)
        if entry is None:
            action: ConflictAction = "skip"
            rename_to: str | None = None
        else:
            action, rename_to = entry
        has_conflict = target_name in conflicting

        # A SAVEPOINT per zone, so a failed zone is undone without a session
        # rollback: that expires every loaded object, ``current_user`` among
        # them, and the next access to it (the next zone's audit row, the
        # route's log line) is lazy IO outside the greenlet, a 500 after the
        # zones before it were committed (#2275 made a refusal here routine).
        # A zone that succeeds commits, which ends the savepoint with the rest.
        zone_sp = await db.begin_nested()
        try:
            result = await _commit_one_zone(
                db,
                parsed=parsed,
                target_group_id=target_group_id,
                target_view_id=target_view_id,
                source=preview.source,
                action=action,
                rename_to=rename_to,
                has_conflict=has_conflict,
                current_user=current_user,
                now=now,
                source_server_id=preview.source_server_id,
            )
            if zone_sp.is_active:  # skipped, or failed without raising
                await zone_sp.commit()
        except Exception as exc:  # noqa: BLE001 — operator-facing error capture
            if zone_sp.is_active:
                await zone_sp.rollback()
            else:
                await db.rollback()
            result = CommitZoneResult(
                zone_name=parsed.name,
                action_taken="failed",
                error=str(exc),
            )
        results.append(result)
        warnings.extend(
            f"Zone {parsed.name!r}: record not imported, {why}" for why in result.skipped_records
        )

    return CommitResult(
        target_group_id=target_group_id,
        zones=results,
        warnings=warnings,
    )
