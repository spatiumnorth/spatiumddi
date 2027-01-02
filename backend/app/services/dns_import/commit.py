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

import uuid
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.address_text import parse_address
from app.core.dns_names import (
    canonical_record_fields,
    contains_control_chars,
    primary_ns_error,
    structured_rdata_error,
)
from app.drivers.dns import is_agentless
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSView, DNSZone, servable_ttl
from app.services.dns.live_zone_check import LiveZoneCheck
from app.services.dns.named_conf_validation import split_zone_forwarders
from app.services.dns.new_object_defaults import load_dns_defaults
from app.services.dns.powerdns_alias import group_can_resolve_alias
from app.services.dns.record_limits import (
    BIND_DEFAULT_MAX_RECORDS_PER_TYPE,
    effective_max_records_per_type,
    group_applies_zone_options,
)
from app.services.dns.record_ops import (
    enqueue_record_ops_bulk,
    note_zones_seen_at_provider,
    provision_zone_at_agentless_servers,
    record_op_payload,
    resolve_primary_server,
)
from app.services.dns.server_move import (
    classless_zone_refusal,
    served_zone_type_refusal,
    views_refusal,
)
from app.services.dns.view_collisions import RenderGuard
from app.services.dns.zone_apex import apex_name_length_error
from app.services.dns_import.soa_mailbox import (
    admin_email_warning,
    importable_admin_email,
    is_admin_email_warning,
)
from app.services.dns_io.parser import OUTSIDE_ZONE_PHRASE

from . import cname_check
from .apex_ns import (
    ApexNsPolicy,
    group_names,
    is_apex_ns_warning,
    is_unaddressed_ns_warning,
    replace_apex_ns,
    unaddressed_ns_warning,
)
from .canonical import (
    REPLICA_ZONE_TYPES,
    ConflictAction,
    ImportedZone,
    ImportPreview,
    ImportSource,
    ZoneConflict,
)
from .overwrite import OverwriteSummary, apply_overwrite, plan_overwrite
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
    # #6662: what an overwrite of an existing zone did; the record ops it
    # queued, for the route to report a provider that refused one.
    records_updated: int = 0
    overwrite: OverwriteSummary | None = None
    op_rows: list[Any] = field(default_factory=list)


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


async def annotate_overwrites(db: AsyncSession, preview: ImportPreview) -> None:
    """#6662 — say on each conflict row what Overwrite would do to that zone."""
    zones = {_normalize_fqdn(z.name).lower(): z for z in preview.zones}
    for conflict in preview.conflicts:
        parsed = zones.get(conflict.zone_name)
        zone = await db.get(DNSZone, uuid.UUID(conflict.existing_zone_id))
        if parsed is None or zone is None:
            continue
        try:
            parsed = _settled(parsed)
        except ValueError as exc:
            conflict.overwrite = OverwriteSummary(refusal=str(exc))
            continue
        plan = await plan_overwrite(
            db,
            zone,
            parsed,
            preview.source,
            refused_records=await _refused_in_zone(db, zone, parsed),
        )
        conflict.overwrite = plan.summary


async def annotate_live_zones(
    db: AsyncSession, preview: ImportPreview, target_group_id: uuid.UUID
) -> None:
    """#7266 — say which new zones the commit would refuse as live at a hosted
    provider of the group. A zone that is here already is not made again."""
    check = LiveZoneCheck(db, target_group_id, preview.source_server_id)
    here = {c.zone_name for c in preview.conflicts}
    for parsed in preview.zones:
        name = _normalize_fqdn(parsed.name).lower()
        if name in here:
            continue
        refusal = await check.refusal(name, source_name=name)
        if refusal is not None:
            preview.provider_refusals[parsed.name] = refusal


def _normalize_fqdn(name: str) -> str:
    return name if name.endswith(".") else name + "."


def _validate_rename(rename_to: str | None) -> str:
    if not rename_to or not rename_to.strip():
        raise ValueError("rename_to is required when action='rename'")
    target = rename_to.strip().lower()
    return _normalize_fqdn(target)


def refused_records(
    parsed: ImportedZone,
    zone_fqdn: str,
    *,
    record_limit: int = 0,
    any_host_name: bool = False,
) -> dict[int, str]:
    """``{index into parsed.records: line}`` for each record that cannot be
    stored whatever else the zone holds.

    ``record_limit``: the zone's ``max-records-per-type`` (#3582), 0 for none.
    ``any_host_name``: the zone's ``check_names`` accepts what is no host name.
    """
    out: dict[int, str] = {}
    rrset_sizes: dict[tuple[str, str], int] = {}
    # #4155 — a record BIND's check-names refuses would make named-checkzone
    # reject the whole zone; the record API 422s it, so the import skips it.
    names_refused = {} if any_host_name else cname_check.names_skips(parsed)
    for idx, r in enumerate(parsed.records):
        if r.record_type == "SOA":
            continue
        if idx in names_refused:
            out[idx] = cname_check.describe_skip(parsed, idx, names_refused[idx])
            continue
        if contains_control_chars(r.name) or contains_control_chars(r.value):
            out[idx] = (
                f"{r.name or '@'} {r.record_type}: dropped — control character "
                "in the record name or value"
            )
            continue
        if r.record_type.upper() in ("A", "AAAA") and "%" in r.value:
            out[idx] = (
                f"{r.name or '@'} {r.record_type}: dropped — an address with a zone " "index (%...)"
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
            out[idx] = f"{r.name or '@'} {r.record_type}: dropped — {rdata_err}"
            continue
        # #3582 — past BIND's max-records-per-type the zone would not load.
        key = (r.name.lower(), r.record_type.upper())
        rrset_sizes[key] = rrset_sizes.get(key, 0) + 1
        if record_limit and rrset_sizes[key] > record_limit:
            out[idx] = (
                f"{r.name or '@'} {r.record_type} {r.value}: skipped - BIND refuses a zone "
                f"with more than {record_limit} records of one type at one name. Raise "
                "max_records_per_type on the zone, then import the file into it (merge)."
            )
    return out


async def _refused_in_zone(db: AsyncSession, zone: DNSZone, parsed: ImportedZone) -> dict[int, str]:
    """:func:`refused_records` under the settings of a zone that is here."""
    applies = await group_applies_zone_options(db, zone.group_id)
    return refused_records(
        parsed,
        zone.name,
        record_limit=effective_max_records_per_type(zone) if applies else 0,
        any_host_name=zone.check_names in ("warn", "ignore"),
    )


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
    refused = refused_records(parsed, zone_fqdn, record_limit=record_limit)
    cname_refused = cname_check.cname_skips(parsed)  # #2089
    for idx, r in enumerate(parsed.records):
        if r.record_type == "SOA":
            continue
        if idx in refused:
            skipped.append(refused[idx])
            continue
        if idx in cname_refused:
            skipped.append(cname_check.describe_skip(parsed, idx, cname_refused[idx]))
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
                **canonical_record_fields(
                    r.record_type, r.value, r.priority, r.weight, r.port
                )._asdict(),
                # #2073 — a source can carry a TTL no server serves (an
                # uploaded PowerDNS export with -1); it inherits the $TTL.
                ttl=servable_ttl(r.ttl),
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
        parse_address(host, zone_ok=True)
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


def _settled(parsed: ImportedZone) -> ImportedZone:
    """#4259 — the plan comes back from the client, so the rule the preview
    applied is applied again: a secondary / stub zone needs masters the zone
    API would accept, and stores no records (its masters serve them)."""
    if parsed.zone_type not in REPLICA_ZONE_TYPES:
        return parsed
    bad = [m for m in parsed.masters if not _is_master(m)]
    if bad or not parsed.masters:
        raise ValueError(
            f"a {parsed.zone_type} zone requires at least one master "
            "(primary server IP) to transfer from"
            + (f"; not an address: {', '.join(repr(m) for m in bad)}" if bad else "")
        )
    return replace(parsed, records=[])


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
    audit_extra: dict[str, Any] | None = None,
    source_server_id: uuid.UUID | None = None,
    live_check: LiveZoneCheck,
) -> CommitZoneResult:
    """Build the DNSZone + DNSRecord rows + audit log for one parsed
    zone and commit them in one transaction.

    Pre-conditions: the target slot is empty (no zone with this
    name in this group + view). An overwrite of a zone that is there
    goes to :func:`_overwrite_zone_at` instead.
    """

    parsed = _settled(parsed)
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
    refusal = served_zone_type_refusal(group_drivers, parsed.zone_type)
    if refusal is not None:
        raise ValueError(refusal)
    # #7266 — a zone that is live at a hosted provider of the group is not
    # written into, as Add Zone does not take it; fails this zone only.
    refusal = await live_check.refusal(
        target_name, source_name=_normalize_fqdn(parsed.name).lower()
    )
    if refusal is not None:
        raise ValueError(f"not imported: {refusal}")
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
    # #7114 — the server the zone was just read from has it already (under the
    # same name), and is not asked to create it.
    await provision_zone_at_agentless_servers(
        db,
        zone,
        imported=True,
        read_from=(
            source_server_id if target_name == _normalize_fqdn(parsed.name).lower() else None
        ),
    )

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
    # ``target_serial`` is the zone's own serial rather than a bump: this
    # creates the zone fresh, so ``last_serial`` was just seeded from the
    # parsed SOA and already describes the state these records belong to.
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
    if audit_extra:
        audit_meta.update(audit_extra)

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="create",
            resource_type="dns_zone",
            resource_id=str(zone.id),
            resource_display=target_name,
            result="success",
            new_value=audit_meta,
        )
    )
    await db.commit()
    await db.refresh(zone)

    if audit_extra and "original_zone_name" in audit_extra:
        action_taken = "renamed"
    else:
        action_taken = "created"
    return CommitZoneResult(
        zone_name=parsed.name,
        action_taken=action_taken,
        zone_id=str(zone.id),
        records_created=records_created,
        skipped_records=skipped_records,
    )


async def _existing_zone_at(
    db: AsyncSession,
    *,
    name: str,
    target_group_id: uuid.UUID,
    target_view_id: uuid.UUID | None,
    lock: bool = False,
) -> DNSZone | None:
    stmt = select(DNSZone).where(
        DNSZone.group_id == target_group_id,
        DNSZone.name == name,
    )
    if target_view_id is None:
        stmt = stmt.where(DNSZone.view_id.is_(None))
    else:
        stmt = stmt.where(DNSZone.view_id == target_view_id)
    if lock:
        # #3535: the zone row first, as every writer of its records takes it.
        locked = (await db.execute(stmt.with_for_update(key_share=True))).scalar_one_or_none()
        if locked is None:
            return None
        stmt = stmt.execution_options(populate_existing=True)
    return (await db.execute(stmt)).scalar_one_or_none()


async def _overwrite_zone_at(
    db: AsyncSession,
    *,
    parsed: ImportedZone,
    zone: DNSZone,
    source: ImportSource,
    current_user: User,
    now: datetime,
    source_server_id: uuid.UUID | None,
) -> CommitZoneResult:
    """#6662 — bring an existing zone up to date in place (same row, same id)
    with what the source states; see :mod:`.overwrite`. Running it again with
    the same plan changes nothing."""
    parsed = _settled(parsed)
    plan = await plan_overwrite(
        db, zone, parsed, source, refused_records=await _refused_in_zone(db, zone, parsed)
    )
    summary = plan.summary
    if summary.refusal is not None:
        raise ValueError(f"not overwritten: {summary.refusal}")
    op_rows = await apply_overwrite(
        db, zone, plan, source=source, now=now, source_server_id=source_server_id
    )
    created = sum(summary.added.values())
    updated = sum(summary.changed.values())
    deleted = sum(summary.removed.values())
    source_server = await db.get(DNSServer, source_server_id) if source_server_id else None
    if (
        source_server is not None
        and source_server.group_id == zone.group_id
        and is_agentless(source_server.driver)
    ):
        # The zone was read from that server, so it uses the copy there. Left
        # waiting for its create, it read as a zone without one, and deleting
        # another zone of the name took the copy (#7237).
        await note_zones_seen_at_provider(db, source_server, [(zone, None, False)])
    # The zone row before the audit row, as every record writer takes them.
    await db.flush()
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="update",
            resource_type="dns_zone",
            resource_id=str(zone.id),
            resource_display=zone.name,
            result="success",
            new_value={
                "import_source": source,
                "overwrite": True,
                "records_created": created,
                "records_updated": updated,
                "records_deleted_on_overwrite": deleted,
                "kept": summary.kept,
                "settings_changed": summary.settings,
                "not_imported": summary.notes[:500],
                "deleted": [
                    {"name": c.name, "type": c.record_type, "value": c.value}
                    for c in plan.diff.to_delete[:500]
                ],
            },
        )
    )
    zone_id = str(zone.id)
    await db.commit()
    return CommitZoneResult(
        zone_name=parsed.name,
        action_taken="overwrote",
        zone_id=zone_id,
        records_created=created,
        records_updated=updated,
        records_deleted=deleted,
        overwrite=summary,
        op_rows=op_rows,
    )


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
    live_check: LiveZoneCheck,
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
            audit_extra=audit_extra,
            live_check=live_check,
        )

    # The zone may be gone since the conflict check, or never have been there:
    # then an overwrite is a plain create.
    if action == "overwrite" and has_conflict:
        existing = await _existing_zone_at(
            db,
            name=target_name,
            target_group_id=target_group_id,
            target_view_id=target_view_id,
            lock=True,
        )
        if existing is not None:
            return await _overwrite_zone_at(
                db,
                parsed=parsed,
                zone=existing,
                source=source,
                current_user=current_user,
                now=now,
                source_server_id=source_server_id,
            )

    if has_conflict and action != "overwrite":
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
        live_check=live_check,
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
    warnings = [
        w
        for w in preview.warnings
        if not cname_check.is_cname_warning(w) and not is_unaddressed_ns_warning(w)
    ]
    # #1892 — "replace" swaps an imported apex NS naming a host outside the
    # group for the group's own servers; "keep" (default) imports it as is.
    apex_names = await group_names(db, target_group_id) if apex_ns_policy == "replace" else None

    now = datetime.now(UTC)
    results: list[CommitZoneResult] = []

    live_check = LiveZoneCheck(db, target_group_id, preview.source_server_id)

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
        # #6242 — judged on the records as committed, like the CNAME rule.
        if bind9_target and (ns_warning := unaddressed_ns_warning(parsed)):
            warnings.append(ns_warning)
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
                live_check=live_check,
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
        # #7404 — the result names what the file's own parse left out, too.
        if result.action_taken not in ("skipped", "failed"):
            warnings.extend(w for w in parsed.parse_warnings if OUTSIDE_ZONE_PHRASE in w)

    return CommitResult(
        target_group_id=target_group_id,
        zones=results,
        warnings=warnings,
    )
