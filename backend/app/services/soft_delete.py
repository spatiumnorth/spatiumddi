"""Shared soft-delete + restore primitives.

Soft-deletable models live in IPAM / DNS / DHCP — see ``TYPE_TO_MODEL``.
The default ORM query filter (``app.db._filter_soft_deleted``) hides any row
with a non-null ``deleted_at`` from every SELECT unless the caller opts in
via ``execution_options(include_deleted=True)``.

Cascading: when soft-deleting a parent (IPSpace / IPBlock / Subnet / DNSZone /
DHCPScope) we walk every descendant in scope and stamp them with the same
``deleted_at`` + ``deletion_batch_id``. ``DNSRecord`` cascades from a parent
DNSZone, stamped set-based rather than walked (``BulkChild``, #1231); ``DHCPPool`` + ``DHCPStaticAssignment`` cascade from a parent
DHCPScope (#617 — a scope used to be treated as a leaf, which left its pools
and reservations as live, un-stamped rows pointing at a hidden parent: still
enforcing group-wide MAC uniqueness and still answering ``GET
/scopes/{id}/statics`` for a scope the operator could no longer see).

Root vs child: ``SOFT_DELETE_RESOURCE_TYPES`` is the set of types the trash UI
*browses* and can restore/purge individually. ``TYPE_TO_MODEL`` is the wider
set that :func:`restore_batch` sweeps — it also carries the cascade-only
children, which are restored with their parent's batch but are never addressed
on their own.

A standalone soft-delete still gets a fresh batch UUID, which keeps the
restore-by-batch lookup uniform on the wire.

This module is import-safe from the ORM layer — it only imports models, no
API routers or tasks.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException
from sqlalchemy import and_, exists, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app.models.dhcp import DHCPPool, DHCPScope, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSView, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.network_service import NetworkService
from app.models.overlay import OverlayNetwork
from app.models.ownership import Customer
from app.services.dns.cname_conflict import describe_cname_conflict
from app.services.dns.record_limits import (
    group_applies_zone_options,
    limit_message,
    record_check_names_error,
    with_check_names_hint,
)
from app.services.ipam.orphan_aliases import (
    orphan_record_owners,
    orphan_record_reason,
    superseded_record_owners,
    superseded_record_reason,
)

# Types the trash UI browses, and that ``restore_row`` /
# ``permanent_delete_from_trash`` accept as an addressable target. Cascade-only
# children (DHCPPool / DHCPStaticAssignment) are deliberately NOT here: they
# ride their parent's batch and would otherwise spam the trash list with one
# row per reservation.
SOFT_DELETE_RESOURCE_TYPES: tuple[str, ...] = (
    "ip_space",
    "ip_block",
    "subnet",
    "dns_zone",
    "dns_record",
    "dhcp_scope",
    # Network → Customers / Overlays / Services (#2738). Leaves: nothing
    # cascades from them, so each is its own batch.
    "customer",
    "overlay_network",
    "network_service",
)


# Map URL-friendly type strings to the ORM class. Used by the trash router
# to look up rows generically. Kept here so the canonical names live in one
# place — anywhere outside this module that needs the mapping should import
# it rather than hand-rolling its own copy.
#
# Superset of SOFT_DELETE_RESOURCE_TYPES: this is what ``restore_batch`` sweeps,
# so it must carry the cascade-only children too or a restore would bring the
# scope back without its pools and reservations.
TYPE_TO_MODEL: dict[str, type] = {
    "ip_space": IPSpace,
    "ip_block": IPBlock,
    "subnet": Subnet,
    "dns_zone": DNSZone,
    "dns_record": DNSRecord,
    "dhcp_scope": DHCPScope,
    "customer": Customer,
    "overlay_network": OverlayNetwork,
    "network_service": NetworkService,
    # Cascade-only children — restored with the batch, never addressed alone.
    "dhcp_pool": DHCPPool,
    "dhcp_static_assignment": DHCPStaticAssignment,
}


@dataclass
class SoftDeleteRow:
    """One soft-deleted row, prepared but not yet stamped with deleted_at.

    Pre-stamping snapshot used for blast-radius preview + audit trail. The
    actual ``deleted_at`` / ``deleted_by_user_id`` / ``deletion_batch_id``
    write happens in :func:`apply_soft_delete`.
    """

    obj: Any
    resource_type: str
    display: str


@dataclass
class BulkChild:
    """Children stamped by one set-based UPDATE instead of being loaded (#1231).

    A zone's records. Loading each one, stamping it through the ORM and
    writing one audit row per record made the default zone delete a single
    transaction proportional to the zone, holding the global audit lock for
    every hash: on a 250k-record zone, minutes. The records are stamped with
    one statement instead, and counted on the parent's own audit row.
    """

    parent: Any
    model: type
    fk_column: str
    resource_type: str
    count: int


@dataclass
class SoftDeleteBatch:
    batch_id: uuid.UUID
    rows: list[SoftDeleteRow] = field(default_factory=list)
    bulk: list[BulkChild] = field(default_factory=list)
    # ``(resource_type, id)`` of every row in ``rows``, kept by ``add_to_batch``
    # so an object reached twice joins the batch once (#3491).
    row_keys: set[tuple[str, Any]] = field(default_factory=set, init=False, repr=False)

    def counts(self) -> dict[str, int]:
        """Rows per resource type, set-based children included."""
        out: dict[str, int] = {}
        for row in self.rows:
            out[row.resource_type] = out.get(row.resource_type, 0) + 1
        for child in self.bulk:
            out[child.resource_type] = out.get(child.resource_type, 0) + child.count
        return out

    def audit_old_value(self, row: SoftDeleteRow) -> dict[str, Any]:
        """The ``old_value`` for ``row``'s soft-delete audit entry.

        A parent whose children were stamped set-based carries their count,
        since they get no audit row of their own (#1231).
        """
        value: dict[str, Any] = {"deletion_batch_id": str(self.batch_id)}
        cascaded = {
            child.resource_type: child.count
            for child in self.bulk
            if child.parent is row.obj and child.count
        }
        if cascaded:
            value["cascaded"] = cascaded
        return value


def _row_display(obj: Any) -> str:
    """Best-effort one-line label for audit + UI."""

    if isinstance(obj, IPSpace):
        return obj.name
    if isinstance(obj, (IPBlock, Subnet)):
        return f"{obj.network}{(' ' + obj.name) if getattr(obj, 'name', '') else ''}".strip()
    if isinstance(obj, DNSZone):
        return obj.name
    if isinstance(obj, DNSRecord):
        return _record_label(obj.fqdn, obj.record_type)
    if isinstance(obj, DHCPScope):
        return obj.name or str(obj.id)
    if isinstance(obj, (Customer, OverlayNetwork, NetworkService)):
        return obj.name
    if isinstance(obj, DHCPPool):
        return f"{obj.pool_type} pool {obj.start_ip}-{obj.end_ip}"
    if isinstance(obj, DHCPStaticAssignment):
        # A DUID-only DHCPv6 reservation (#3900) has no MAC to name it by.
        return f"{obj.mac_address or obj.duid} → {obj.ip_address}"
    return str(getattr(obj, "id", obj))


def _resource_type(obj: Any) -> str:
    if isinstance(obj, IPSpace):
        return "ip_space"
    if isinstance(obj, IPBlock):
        return "ip_block"
    if isinstance(obj, Subnet):
        return "subnet"
    if isinstance(obj, DNSZone):
        return "dns_zone"
    if isinstance(obj, DNSRecord):
        return "dns_record"
    if isinstance(obj, DHCPScope):
        return "dhcp_scope"
    if isinstance(obj, Customer):
        return "customer"
    if isinstance(obj, OverlayNetwork):
        return "overlay_network"
    if isinstance(obj, NetworkService):
        return "network_service"
    if isinstance(obj, DHCPPool):
        return "dhcp_pool"
    if isinstance(obj, DHCPStaticAssignment):
        return "dhcp_static_assignment"
    raise ValueError(f"Not a soft-deletable model: {type(obj).__name__}")


async def _collect_descendants(db: AsyncSession, root: Any) -> list[Any]:
    """Walk descendants of ``root`` that should cascade-soft-delete.

    Order in the returned list is parent-first (root last) so the caller
    can stamp them in any order; restore reverses to root-first if it
    matters. Recursion is bounded by the tree depth, which in practice
    stays under a handful of levels.

    For a space the list can name an object more than once: the walk takes
    every block of the space and the subtree of each, so a nested block's
    subtree comes once per level above it. ``add_to_batch`` keeps one row per
    object (#3491).
    """

    out: list[Any] = []
    if isinstance(root, IPSpace):
        # All blocks + subnets in the space.
        block_res = await db.execute(select(IPBlock).where(IPBlock.space_id == root.id))
        for block in block_res.scalars().all():
            out.extend(await _collect_descendants(db, block))
            out.append(block)
        subnet_res = await db.execute(select(Subnet).where(Subnet.space_id == root.id))
        for subnet in subnet_res.scalars().all():
            # Skip subnets already absorbed via their parent block above
            if any(getattr(x, "id", None) == subnet.id for x in out):
                continue
            out.extend(await _collect_descendants(db, subnet))
            out.append(subnet)
    elif isinstance(root, IPBlock):
        child_res = await db.execute(select(IPBlock).where(IPBlock.parent_block_id == root.id))
        for child in child_res.scalars().all():
            out.extend(await _collect_descendants(db, child))
            out.append(child)
        subnet_res = await db.execute(select(Subnet).where(Subnet.block_id == root.id))
        for subnet in subnet_res.scalars().all():
            out.extend(await _collect_descendants(db, subnet))
            out.append(subnet)
    elif isinstance(root, Subnet):
        scope_res = await db.execute(select(DHCPScope).where(DHCPScope.subnet_id == root.id))
        for scope in scope_res.scalars().all():
            out.extend(await _collect_descendants(db, scope))
            out.append(scope)
    elif isinstance(root, DHCPScope):
        # A scope's pools + reservations are cascade children, not independent
        # rows: the FK is NOT NULL / ON DELETE CASCADE, uniqueness is keyed on
        # the scope, and Kea renders reservations nested inside the scope's
        # subnet4 stanza. They must ride the same batch so a restore brings the
        # scope back whole (#617).
        pool_res = await db.execute(select(DHCPPool).where(DHCPPool.scope_id == root.id))
        out.extend(pool_res.scalars().all())
        static_res = await db.execute(
            select(DHCPStaticAssignment).where(DHCPStaticAssignment.scope_id == root.id)
        )
        out.extend(static_res.scalars().all())
    # A DNSZone's records are not loaded here: they are stamped set-based by
    # ``apply_soft_delete`` (see ``BulkChild`` and ``_attach_bulk``).
    return out


async def _attach_bulk(db: AsyncSession, batch: SoftDeleteBatch, objs: list[Any]) -> None:
    """Register the set-based children of every zone among ``objs`` (#1231)."""
    for obj in objs:
        if isinstance(obj, DNSZone):
            count = (
                await db.execute(
                    select(func.count())
                    .select_from(DNSRecord)
                    .where(DNSRecord.zone_id == obj.id, DNSRecord.deleted_at.is_(None))
                )
            ).scalar_one()
            batch.bulk.append(
                BulkChild(
                    parent=obj,
                    model=DNSRecord,
                    fk_column="zone_id",
                    resource_type="dns_record",
                    count=int(count or 0),
                )
            )


async def collect_soft_delete_batch(db: AsyncSession, root: Any) -> SoftDeleteBatch:
    """Build a fresh batch covering ``root`` + every cascade descendant."""

    batch = SoftDeleteBatch(batch_id=uuid.uuid4())
    await add_to_batch(db, batch, root)
    return batch


async def add_to_batch(db: AsyncSession, batch: SoftDeleteBatch, root: Any) -> None:
    """Append ``root`` and its cascade descendants to an existing batch.

    For a row that must ride ANOTHER root's deletion: a subnet's auto-created
    reverse zone goes into the subnet's batch (spatiumddi#1066) so the trash
    shows one deletion and one restore brings both back, records included.

    Each object joins the batch once (#3491). A space's walk reaches a nested
    block's subtree once per level above it, and a root can be added to a
    batch that already holds it. The batch is stamped, audited and counted
    per row, so a second row for one object is a second ``soft_delete`` audit
    entry and a second count in the approval preview. The first occurrence is
    kept, which keeps the walk's order: descendants before their parent.
    """

    added: list[Any] = []
    for obj in [*await _collect_descendants(db, root), root]:
        resource_type = _resource_type(obj)
        key = (resource_type, obj.id)
        if key in batch.row_keys:
            continue
        batch.row_keys.add(key)
        batch.rows.append(
            SoftDeleteRow(obj=obj, resource_type=resource_type, display=_row_display(obj))
        )
        added.append(obj)
    # Only the rows added here: a zone the batch already holds keeps its one
    # set-based child, and its records are counted once.
    await _attach_bulk(db, batch, added)


async def apply_soft_delete(
    db: AsyncSession, batch: SoftDeleteBatch, user_id: uuid.UUID | None
) -> datetime:
    """Stamp every row in the batch. Caller is responsible for the audit log + commit.

    Set-based children are stamped with one UPDATE per parent. Only rows
    still live are touched, so a record trashed earlier keeps its own batch
    and comes back with that one, not this.
    """

    now = datetime.now(UTC)
    for row in batch.rows:
        row.obj.deleted_at = now
        row.obj.deleted_by_user_id = user_id
        row.obj.deletion_batch_id = batch.batch_id
    for child in batch.bulk:
        fk = getattr(child.model, child.fk_column)
        # "evaluate", not False: it walks only the identity map, never the
        # matched rows, and keeps any record already loaded in this session
        # from reading as live after the stamp.
        result = await db.execute(
            update(child.model)
            .where(fk == child.parent.id, child.model.deleted_at.is_(None))
            .values(
                deleted_at=now,
                deleted_by_user_id=user_id,
                deletion_batch_id=batch.batch_id,
            )
            .execution_options(synchronize_session="evaluate")
        )
        # The rows actually stamped, not the count taken at collect time: a
        # record committed in between rides this batch and must be counted
        # on the parent's audit row.
        if result.rowcount is not None and result.rowcount >= 0:
            child.count = int(result.rowcount)
    # #4830 — a record change scheduled against a zone or record that is now in
    # the Trash must not run, and a restore must not re-arm it.
    zone_ids = [r.obj.id for r in batch.rows if r.resource_type == "dns_zone"]
    record_ids = [r.obj.id for r in batch.rows if r.resource_type == "dns_record"]
    if zone_ids or record_ids:
        from app.services.dns.scheduled_changes import cancel_for_trash  # noqa: PLC0415

        await cancel_for_trash(db, zone_ids=zone_ids, record_ids=record_ids, user_id=user_id)
    return now


async def batch_resource_types(db: AsyncSession, batch_id: uuid.UUID) -> set[str]:
    """Which resource types a deletion batch holds.

    Lets a caller tell a FLAT batch of independent siblings (a #963 bulk
    record delete — every row a ``dns_record``) from a CASCADE batch (a zone
    and its records, a scope and its pools), which is the difference between
    a partial restore being safe and it leaving a dangling child.
    """
    types: set[str] = set()
    for resource_type, model in TYPE_TO_MODEL.items():
        stmt: Any = (
            select(model.id)
            .where(model.deletion_batch_id == batch_id)
            .limit(1)
            .execution_options(include_deleted=True)
        )
        if (await db.execute(stmt)).first() is not None:
            types.add(resource_type)
    return types


@dataclass
class RestoreResult:
    """What :func:`restore_batch` did.

    ``restored`` are the rows un-stamped through the ORM. A restored zone's
    records are not among them: they are un-stamped by one UPDATE per zone
    and counted in ``bulk`` under the zone's id (#1389), mirroring how the
    delete stamped them (#1231).
    """

    restored: list[Any] = field(default_factory=list)
    conflicts: list[dict[str, str]] = field(default_factory=list)
    bulk: dict[uuid.UUID, dict[str, int]] = field(default_factory=dict)
    # IPAM records left in the Trash with their subnet (#2732), one entry per
    # subnet: shaped like a conflict so the caller can report them the same way.
    held_back: list[dict[str, str]] = field(default_factory=list)

    @property
    def total(self) -> int:
        """Every row restored, set-based children included."""
        return len(self.restored) + sum(n for c in self.bulk.values() for n in c.values())

    def audit_new_value(self, obj: Any, batch_id: uuid.UUID) -> dict[str, Any]:
        """The ``new_value`` for ``obj``'s restore audit entry.

        A parent whose children were restored set-based carries their count,
        since they get no audit row of their own.
        """
        value: dict[str, Any] = {"deletion_batch_id": str(batch_id)}
        children = self.bulk.get(getattr(obj, "id", None))  # type: ignore[arg-type]
        if children:
            value["restored"] = dict(children)
        if self.held_back and isinstance(obj, DNSZone):
            value["held_back"] = [h["display"] for h in self.held_back]
        return value


def _record_label(fqdn: str, record_type: str) -> str:
    return f"{fqdn} {record_type}"


def _live_duplicate_select(batch_id: uuid.UUID) -> Any:
    """``SELECT`` the live records with the same identity as the ``DNSRecord`` row.

    The set-based form of the record conflict rule (#1389): a per-record
    ``SELECT`` made restoring a 250k-record zone 250k queries. Identity is the
    one ``find_identical_record`` refuses a duplicate on (#1230), so a restore
    cannot bring back the twins a create would have refused: the view, the
    owner name compared case-insensitively, the type, the value after
    trimming, and the structured fields. Under split-horizon the same record
    in two views is two records, and an MX or SRV with the same target at
    another priority, weight or port is another record, not a clash.

    Postgres turns this into a semi-join; the ``=`` clauses on zone, name,
    type and value are what it can hash on. The inner side is limited to the
    batch's zones so that hash covers them, not every live record installed.
    """
    live = aliased(DNSRecord)
    batch = aliased(DNSRecord)
    batch_zones = select(batch.zone_id).where(batch.deletion_batch_id == batch_id)
    return select(live.id).where(
        live.deleted_at.is_(None),
        live.zone_id.in_(batch_zones),
        live.zone_id == DNSRecord.zone_id,
        func.lower(live.name) == func.lower(DNSRecord.name),
        func.upper(live.record_type) == func.upper(DNSRecord.record_type),
        func.btrim(live.value) == func.btrim(DNSRecord.value),
        live.view_id.is_not_distinct_from(DNSRecord.view_id),
        live.priority.is_not_distinct_from(DNSRecord.priority),
        live.weight.is_not_distinct_from(DNSRecord.weight),
        live.port.is_not_distinct_from(DNSRecord.port),
        live.id != DNSRecord.id,
    )


def _live_duplicate_exists(batch_id: uuid.UUID) -> Any:
    """``EXISTS`` a live record with the same identity as the ``DNSRecord`` row."""
    return _live_duplicate_select(batch_id).exists()


async def _record_conflicts(
    db: AsyncSession, batch_id: uuid.UUID
) -> dict[uuid.UUID, tuple[str, str]]:
    """The batch's records a live record already duplicates.

    Returns ``{record id: (label, reason)}``; the reason names the live twin
    (type, name, value, id) the way the record API's refusal does (#5418).
    One query finds the pairs, one more loads the twins.
    """
    twin_id = _live_duplicate_select(batch_id).limit(1).scalar_subquery()
    stmt: Any = (
        select(DNSRecord.id, DNSRecord.fqdn, DNSRecord.record_type, twin_id)
        .where(DNSRecord.deletion_batch_id == batch_id, _live_duplicate_exists(batch_id))
        .execution_options(include_deleted=True)
    )
    pairs = list((await db.execute(stmt)).tuples())
    twin_ids = {t for *_, t in pairs if t is not None}
    twins: dict[uuid.UUID, DNSRecord] = {}
    if twin_ids:
        twins = {
            r.id: r
            for r in (await db.execute(select(DNSRecord).where(DNSRecord.id.in_(twin_ids))))
            .scalars()
            .all()
        }
    out: dict[uuid.UUID, tuple[str, str]] = {}
    for row_id, fqdn, record_type, tid in pairs:
        twin = twins.get(tid)
        reason = "An identical record already exists in zone"
        if twin is not None:
            reason = (
                f"An identical {twin.record_type} record {twin.fqdn} -> {twin.value} "
                f"already exists (id {twin.id}); delete that record, then restore this one"
            )
        out[row_id] = (_record_label(fqdn, record_type), reason)
    return out


def _live_cname_clash_join() -> tuple[Any, Any, Any]:
    """``(batch row alias, live row alias, join condition)`` for the CNAME rule (#3187).

    The set-based form of ``cname_conflict.find_cname_conflict``, the rule the
    record API applies on create and update: two rows meet at a name when they
    share a zone, the owner name (case-insensitively) and an overlapping view
    (a row with no view renders in every view), and one of them is a CNAME.
    The live side is the table's default-filtered rows, so the Trash blocks
    nothing; the batch side is the rows being restored.
    """
    live = aliased(DNSRecord)
    batch = aliased(DNSRecord)
    cond = and_(
        live.deleted_at.is_(None),
        live.zone_id == batch.zone_id,
        func.lower(live.name) == func.lower(batch.name),
        or_(live.view_id.is_(None), batch.view_id.is_(None), live.view_id == batch.view_id),
        or_(func.upper(live.record_type) == "CNAME", func.upper(batch.record_type) == "CNAME"),
        live.id != batch.id,
    )
    return batch, live, cond


def _live_cname_clash_exists() -> Any:
    """``EXISTS`` a live row the ``DNSRecord`` row cannot share its name with."""
    live = aliased(DNSRecord)
    return (
        select(live.id)
        .where(
            live.deleted_at.is_(None),
            live.zone_id == DNSRecord.zone_id,
            func.lower(live.name) == func.lower(DNSRecord.name),
            or_(
                live.view_id.is_(None),
                DNSRecord.view_id.is_(None),
                live.view_id == DNSRecord.view_id,
            ),
            or_(
                func.upper(live.record_type) == "CNAME",
                func.upper(DNSRecord.record_type) == "CNAME",
            ),
            live.id != DNSRecord.id,
        )
        .exists()
    )


async def _record_cname_conflicts(
    db: AsyncSession, batch_id: uuid.UUID
) -> dict[uuid.UUID, tuple[str, str]]:
    """The batch's records that would put a CNAME beside other data (#3187).

    Restore ran only the identical-twin rule, so a CNAME came back beside an A
    created meanwhile (or an A beside a new CNAME): a state the record API
    refuses with a 409 and that BIND and PowerDNS both refuse to load, which
    holds back every later change to the zone. Returns
    ``{record id: (label, reason)}`` with the create path's own message.
    """
    batch, live, cond = _live_cname_clash_join()
    stmt: Any = (
        select(batch, live)
        .join(live, cond)
        .where(batch.deletion_batch_id == batch_id)
        .order_by(live.created_at)
        .execution_options(include_deleted=True)
    )
    found: dict[uuid.UUID, tuple[str, str]] = {}
    for rec, other in (await db.execute(stmt)).tuples():
        if rec.id not in found:
            found[rec.id] = (
                _record_label(rec.fqdn, rec.record_type),
                describe_cname_conflict(rec.record_type, rec.fqdn, other),
            )
    return found


def _live_alias_name_clash_exists() -> Any:
    """``EXISTS`` a live record at the name and type of an IP alias row (#5417).

    The set-based form of the alias doors' rule (``_alias_record_at`` in the
    IPAM router): zone, owner name (case-insensitively) and type, the value
    ignored and every view counted, since an alias renders into all of them.
    """
    live = aliased(DNSRecord)
    return (
        select(live.id)
        .where(
            live.deleted_at.is_(None),
            live.zone_id == DNSRecord.zone_id,
            func.lower(live.name) == func.lower(DNSRecord.name),
            func.upper(live.record_type) == func.upper(DNSRecord.record_type),
            live.id != DNSRecord.id,
            DNSRecord.ip_alias.is_(True),
        )
        .exists()
    )


async def _record_alias_name_conflicts(
    db: AsyncSession, batch_id: uuid.UUID
) -> dict[uuid.UUID, tuple[str, str]]:
    """The batch's IP aliases whose name a live record took meanwhile (#5417).

    Add alias, Allocate IP and Next available refuse an alias whose zone, name
    and type another record holds (#2122); while an alias sat in the Trash its
    name was free, and Restore ran only the record API's rules (an identical
    twin, a CNAME beside data), so a second A alias at the name came back
    beside the first, unsaid. Returns ``{record id: (label, reason)}`` with the
    alias doors' own message.
    """
    live = aliased(DNSRecord)
    stmt: Any = (
        select(DNSRecord, live)
        .join(
            live,
            and_(
                live.deleted_at.is_(None),
                live.zone_id == DNSRecord.zone_id,
                func.lower(live.name) == func.lower(DNSRecord.name),
                func.upper(live.record_type) == func.upper(DNSRecord.record_type),
                live.id != DNSRecord.id,
            ),
        )
        .where(DNSRecord.deletion_batch_id == batch_id, DNSRecord.ip_alias.is_(True))
        .order_by(live.created_at)
        .execution_options(include_deleted=True)
    )
    found: dict[uuid.UUID, tuple[str, str]] = {}
    for rec, other in (await db.execute(stmt)).tuples():
        if rec.id in found:
            continue
        rtype = rec.record_type.upper()
        article = "an" if rtype.startswith("A") else "a"
        holder = f"{article} {rtype} record"
        if other.ip_address_id is not None:
            held_ip = await db.get(IPAddress, other.ip_address_id)
            if held_ip is not None:
                role = "an alias of" if other.ip_alias else "the host record of"
                holder = f"{article} {rtype} record, {role} address {held_ip.address}"
        found[rec.id] = (
            _record_label(rec.fqdn, rec.record_type),
            f"{rec.fqdn} already holds {holder}, so this {rtype} alias would not be "
            "restored beside it. Remove that record or pick another alias name first.",
        )
    return found


async def _record_view_conflicts(
    db: AsyncSession, batch_id: uuid.UUID
) -> dict[uuid.UUID, tuple[str, str]]:
    """The batch's records scoped to a view their live zone is no longer pinned to (#3920).

    A pinned zone renders into its pin alone, so a record scoped to another
    view is served in no view. The record API refuses writing that state and
    Edit Zone refuses re-pinning into it (#3839), but a record waiting in the
    Trash is counted by neither, so Restore was a door to it. Returns
    ``{record id: (label, reason)}``. A zone in the Trash is
    ``_record_parent_conflicts``'s case, and a record in a restored zone's own
    batch keeps the pin it was deleted under.
    """
    zone = aliased(DNSZone)
    pin = aliased(DNSView)
    own = aliased(DNSView)
    stmt: Any = (
        select(DNSRecord.id, DNSRecord.fqdn, DNSRecord.record_type, own.name, pin.name)
        .join(zone, zone.id == DNSRecord.zone_id)
        .join(own, own.id == DNSRecord.view_id)
        .join(pin, pin.id == zone.view_id)
        .where(
            DNSRecord.deletion_batch_id == batch_id,
            zone.deleted_at.is_(None),
            DNSRecord.view_id != zone.view_id,
        )
        .execution_options(include_deleted=True)
    )
    return {
        row_id: (
            _record_label(fqdn, rtype),
            f"it is scoped to view '{own_name}' but its zone is now pinned to view "
            f"'{pin_name}', so it would be served in no view — move the zone's pin "
            "back, or restore it after changing the zone's view",
        )
        for row_id, fqdn, rtype, own_name, pin_name in (await db.execute(stmt)).tuples()
    }


async def _record_alias_conflicts(
    db: AsyncSession, batch_id: uuid.UUID
) -> dict[uuid.UUID, tuple[str, str]]:
    """The batch's ALIAS records whose PowerDNS group has no Do53 forwarder (#4756).

    The record API refuses an ALIAS in such a group, and the group-options guard
    that keeps forwarders from being cleared under live ALIASes does not count a
    record waiting in the Trash, so Restore was a door to a live ALIAS that
    answers nothing. A record whose zone is in another batch is
    ``_record_parent_conflicts``'s case. Returns ``{record id: (label, reason)}``.
    """
    from app.services.dns.powerdns_alias import (  # noqa: PLC0415
        ALIAS_NO_FORWARDER_MESSAGE,
        groups_without_alias_resolver,
    )

    zone = aliased(DNSZone)
    stmt: Any = (
        select(DNSRecord.id, DNSRecord.fqdn, DNSRecord.record_type, zone.group_id)
        .join(zone, zone.id == DNSRecord.zone_id)
        .where(
            DNSRecord.deletion_batch_id == batch_id,
            DNSRecord.record_type == "ALIAS",
            or_(zone.deleted_at.is_(None), zone.deletion_batch_id == batch_id),
        )
        .execution_options(include_deleted=True)
    )
    rows = (await db.execute(stmt)).tuples().all()
    bad = await groups_without_alias_resolver(db, {r[3] for r in rows})
    return {
        rid: (_record_label(fqdn, rtype), ALIAS_NO_FORWARDER_MESSAGE)
        for rid, fqdn, rtype, gid in rows
        if gid in bad
    }


async def _record_option_conflicts(
    db: AsyncSession, batch_id: uuid.UUID
) -> dict[uuid.UUID, tuple[str, str]]:
    """The batch's records their live zone's ``check-names`` or
    ``max-records-per-type`` would no longer load (#3582).

    A zone's setting can be tightened while a record waits in the Trash, and
    the records at its name can fill up. A record restored with its own zone
    keeps the settings it was deleted under, so it is not judged here. Returns
    ``{record id: (label, reason)}``; of a name that fills up part way, the
    records past the limit are the ones refused.
    """
    zone = aliased(DNSZone)
    in_batch = [
        DNSRecord.deletion_batch_id == batch_id,
        zone.deleted_at.is_(None),
    ]
    rows = (
        await db.execute(
            select(
                DNSRecord.id,
                DNSRecord.fqdn,
                DNSRecord.name,
                DNSRecord.record_type,
                DNSRecord.value,
                DNSRecord.view_id,
                zone,
            )
            .join(zone, zone.id == DNSRecord.zone_id)
            .where(*in_batch)
            .order_by(DNSRecord.created_at, DNSRecord.id)
            .execution_options(include_deleted=True)
        )
    ).all()
    if not rows:
        return {}

    applies: dict[uuid.UUID, bool] = {}
    for *_, z in rows:
        if z.group_id not in applies:
            applies[z.group_id] = await group_applies_zone_options(db, z.group_id)

    # What the batch's names hold now, per view.
    batch = aliased(DNSRecord)
    held = await db.execute(
        select(
            DNSRecord.zone_id,
            func.lower(DNSRecord.name),
            func.upper(DNSRecord.record_type),
            DNSRecord.view_id,
            func.count(),
        )
        .where(
            DNSRecord.deleted_at.is_(None),
            exists().where(
                batch.deletion_batch_id == batch_id,
                batch.zone_id == DNSRecord.zone_id,
                func.lower(batch.name) == func.lower(DNSRecord.name),
                func.upper(batch.record_type) == func.upper(DNSRecord.record_type),
            ),
        )
        .group_by(
            DNSRecord.zone_id,
            func.lower(DNSRecord.name),
            func.upper(DNSRecord.record_type),
            DNSRecord.view_id,
        )
        .execution_options(include_deleted=True)
    )
    counts: dict[tuple[uuid.UUID, str, str], dict[uuid.UUID | None, int]] = {}
    for zone_id, name, rtype, view_id, n in held.all():
        counts.setdefault((zone_id, name, rtype), {})[view_id] = n

    out: dict[uuid.UUID, tuple[str, str]] = {}
    for rid, fqdn, name, rtype, value, view_id, z in rows:
        if z.check_names not in ("warn", "ignore") and z.zone_type == "primary":
            names_err = record_check_names_error(rtype, name, value, z.name)
            if names_err is not None:
                out[rid] = (_record_label(fqdn, rtype), with_check_names_hint(names_err))
                continue
        per_view = counts.setdefault((z.id, name.lower(), rtype.upper()), {})
        per_view[view_id] = per_view.get(view_id, 0) + 1
        limit_err = limit_message(z, rtype, name, view_id, per_view)
        if limit_err is not None and applies[z.group_id]:
            per_view[view_id] -= 1  # refused, so it takes no place
            out[rid] = (_record_label(fqdn, rtype), limit_err)
    return out


async def _record_parent_conflicts(
    db: AsyncSession, batch_id: uuid.UUID
) -> dict[uuid.UUID, tuple[str, str, DNSZone]]:
    """The batch's records whose ZONE is still in the Trash under another batch (#1957).

    A record deleted on its own and then its zone deleted sits in a batch of its
    own (the zone's delete stamps only what was still live). Restoring it alone
    brings back a live record under a zone that answers 404: no zone list shows
    it, no server renders it, and purging the zone later destroys it unannounced.
    A record whose zone is in THIS batch rides the zone's own restore and is not
    a conflict. Returns ``{record id: (label, reason, zone)}``.
    """
    zone = aliased(DNSZone)
    stmt: Any = (
        select(DNSRecord.id, DNSRecord.fqdn, DNSRecord.record_type, zone)
        .join(zone, zone.id == DNSRecord.zone_id)
        .where(
            DNSRecord.deletion_batch_id == batch_id,
            zone.deleted_at.is_not(None),
            zone.deletion_batch_id.is_distinct_from(batch_id),
        )
        .execution_options(include_deleted=True)
    )
    return {
        row_id: (_record_label(fqdn, rtype), _parent_reason("zone", z.name), z)
        for row_id, fqdn, rtype, z in (await db.execute(stmt)).tuples()
    }


async def _hold_records_with_trashed_subnet(
    db: AsyncSession, batch_id: uuid.UUID
) -> tuple[set[uuid.UUID], list[dict[str, str]]]:
    """Move the batch's IPAM records whose subnet is in the Trash into the subnet's batch (#2732).

    A zone deleted BEFORE a subnet whose hosts it published takes those
    auto-generated A / AAAA / PTR records into the ZONE's batch; the subnet's
    later delete only retracts what is still live (#1906), so they never reach
    the subnet's batch. Restoring the zone would then publish records for
    addresses IPAM has in the Trash. They are re-stamped into the subnet's
    batch instead, which is where the subnet-first order puts them: the subnet's
    restore brings them back (and re-pushes them), its purge drops them.

    One UPDATE … FROM, so a zone holding a /16's worth of records is still one
    statement. Returns ``(record ids moved, one held-back entry per subnet)``.
    """
    sn = aliased(Subnet)
    stmt: Any = (
        update(DNSRecord)
        .where(
            DNSRecord.deletion_batch_id == batch_id,
            DNSRecord.auto_generated.is_(True),
            DNSRecord.ip_address_id == IPAddress.id,
            IPAddress.subnet_id == sn.id,
            sn.deleted_at.is_not(None),
            sn.deletion_batch_id.is_not(None),
            sn.deletion_batch_id != batch_id,
        )
        .values(
            deleted_at=sn.deleted_at,
            deleted_by_user_id=sn.deleted_by_user_id,
            deletion_batch_id=sn.deletion_batch_id,
        )
        .returning(DNSRecord.id, sn.id)
        .execution_options(include_deleted=True, synchronize_session=False)
    )
    moved: set[uuid.UUID] = set()
    per_subnet: dict[uuid.UUID, int] = {}
    for record_id, subnet_id in (await db.execute(stmt)).tuples():
        moved.add(record_id)
        per_subnet[subnet_id] = per_subnet.get(subnet_id, 0) + 1
    held: list[dict[str, str]] = []
    for subnet_id, count in per_subnet.items():
        subnet_stmt: Any = (
            select(Subnet).where(Subnet.id == subnet_id).execution_options(include_deleted=True)
        )
        subnet = (await db.execute(subnet_stmt)).scalar_one()
        display = _row_display(subnet)
        held.append(
            {
                "type": "subnet",
                "id": str(subnet_id),
                "display": f"{count} IPAM record{'' if count == 1 else 's'} of {display}",
                "reason": (
                    f"subnet {display} is in the Trash — its records stay there with it "
                    "and come back when it is restored"
                ),
                **parent_ref(subnet),
            }
        )
    return moved, held


def _parent_reason(kind: str, display: str) -> str:
    return (
        f"its {kind} {display} is in the Trash — restore {display} from the Trash "
        "first (that brings back the rows deleted with it)"
    )


async def _trashed_parent(db: AsyncSession, model: type, parent_id: Any, batch_id: Any) -> Any:
    """``parent_id``'s row when it sits in the Trash under a DIFFERENT batch, else None.

    A parent in the same batch is restored by the same call; a live (or purged)
    parent is not a blocker.
    """
    if parent_id is None:
        return None
    stmt: Any = (
        select(model)
        .where(model.id == parent_id)  # type: ignore[attr-defined]
        .execution_options(include_deleted=True)
    )
    parent = (await db.execute(stmt)).scalar_one_or_none()
    if parent is None or parent.deleted_at is None:
        return None
    if parent.deletion_batch_id == batch_id:
        return None
    return parent


_PARENT_RESOURCE_TYPE = {
    IPBlock: "ip_block",
    IPSpace: "ip_space",
    Subnet: "subnet",
    DHCPScope: "dhcp_scope",
    DNSZone: "dns_zone",
    Customer: "customer",
}


async def trashed_parent(db: AsyncSession, obj: Any) -> tuple[str, Any] | None:
    """``(kind, parent row)`` when ``obj`` cannot be restored because an ancestor
    is still in the Trash under another batch (#1957), else None."""
    batch_id = obj.deletion_batch_id
    candidates: list[tuple[str, type, Any]] = []
    if isinstance(obj, Subnet):
        candidates = [("block", IPBlock, obj.block_id), ("IP space", IPSpace, obj.space_id)]
    elif isinstance(obj, IPBlock):
        candidates = [
            ("parent block", IPBlock, obj.parent_block_id),
            ("IP space", IPSpace, obj.space_id),
        ]
    elif isinstance(obj, DHCPScope):
        candidates = [("subnet", Subnet, obj.subnet_id)]
    elif isinstance(obj, (DHCPPool, DHCPStaticAssignment)):
        candidates = [("DHCP scope", DHCPScope, obj.scope_id)]
    elif isinstance(obj, DNSRecord):
        candidates = [("zone", DNSZone, obj.zone_id)]
    elif isinstance(obj, NetworkService):
        candidates = [("customer", Customer, obj.customer_id)]
    elif isinstance(obj, OverlayNetwork):
        candidates = [("customer", Customer, obj.customer_id)]
    for kind, model, parent_id in candidates:
        parent = await _trashed_parent(db, model, parent_id, batch_id)
        if parent is not None:
            return kind, parent
    return None


def parent_ref(parent: Any) -> dict[str, str]:
    """The Trash row a refused restore points at, so the page can offer it (#1957)."""
    return {
        "parent_type": _PARENT_RESOURCE_TYPE[type(parent)],
        "parent_id": str(parent.id),
        "parent_display": _row_display(parent),
    }


async def _trashed_parent_reason(db: AsyncSession, obj: Any) -> str | None:
    """The reason ``obj`` cannot be restored because an ancestor is still trashed (#1957)."""
    found = await trashed_parent(db, obj)
    if found is None:
        return None
    kind, parent = found
    return _parent_reason(kind, _row_display(parent))


async def restore_batch(
    db: AsyncSession,
    batch_id: uuid.UUID,
    *,
    conflict_check: Callable[[Any], Awaitable[str | None]] | None = None,
    skip_conflicts: bool = False,
) -> RestoreResult:
    """Restore every row sharing ``batch_id``.

    By default a non-empty ``conflicts`` means NOTHING was restored and the
    caller should 409 with the list — right for a cascade batch (a zone with a
    hole is worse than a refusal). With ``skip_conflicts`` the conflicting rows
    are left in the trash and every other row is restored — the shape a bulk
    record delete (#963) needs, where the rows are independent siblings and one
    hand-made duplicate must not pin the other N in the trash forever.

    Records are checked set-based by ``_record_conflicts`` and, for the CNAME
    rule, ``_record_cname_conflicts`` (#3187) whenever ``conflict_check`` is
    given, not by ``conflict_check`` itself, and the records of a zone
    restored in the same batch are un-stamped by one UPDATE per zone rather
    than loaded (#1389). Records whose zone is not in the batch
    (a #963 bulk record delete) are still loaded: the caller re-pushes them to
    agentless providers. Every other type keeps the per-row path, where the
    conflict rules are richer and the batches small.
    """

    # #6273 — a restored subnet or block is an insert as far as the overlap
    # rule goes: the spaces' write locks come before the checks and every row
    # lock below.
    from app.services.lock_order import (  # noqa: PLC0415
        lock_dns_group_names,
        lock_ipam_spaces,
    )

    space_ids: set[uuid.UUID] = set()
    for ranged in (Subnet, IPBlock):
        ids = await db.execute(
            select(ranged.space_id)
            .where(ranged.deletion_batch_id == batch_id)
            .distinct()
            .execution_options(include_deleted=True)
        )
        space_ids.update(ids.scalars().all())
    await lock_ipam_spaces(db, space_ids)
    # #7485 — a restored zone brings its ACL / TSIG key citations back, so they
    # are checked (``default_conflict_check``) under the group's names lock.
    zone_groups = await db.execute(
        select(DNSZone.group_id)
        .where(DNSZone.deletion_batch_id == batch_id)
        .distinct()
        .execution_options(include_deleted=True)
    )
    await lock_dns_group_names(db, zone_groups.scalars().all(), exclusive=False)

    result = RestoreResult()
    record_conflicts: dict[uuid.UUID, tuple[str, str]] = {}
    record_parent_conflicts: dict[uuid.UUID, str] = {}
    record_cname_conflicts: dict[uuid.UUID, str] = {}
    record_view_conflicts: dict[uuid.UUID, str] = {}
    record_alias_conflicts: dict[uuid.UUID, str] = {}
    record_alias_name_conflicts: dict[uuid.UUID, str] = {}
    record_option_conflicts: dict[uuid.UUID, str] = {}
    if conflict_check is not None:
        for rid, (label, reason) in (await _record_view_conflicts(db, batch_id)).items():
            record_view_conflicts[rid] = reason
            result.conflicts.append(
                {"type": "dns_record", "id": str(rid), "display": label, "reason": reason}
            )
        for rid, (label, reason) in (await _record_alias_conflicts(db, batch_id)).items():
            record_alias_conflicts[rid] = reason
            result.conflicts.append(
                {"type": "dns_record", "id": str(rid), "display": label, "reason": reason}
            )
        record_conflicts = await _record_conflicts(db, batch_id)
        for rid, (label, reason) in (await _record_alias_name_conflicts(db, batch_id)).items():
            if rid in record_conflicts:
                continue  # already refused as a twin
            record_alias_name_conflicts[rid] = reason
            result.conflicts.append(
                {"type": "dns_record", "id": str(rid), "display": label, "reason": reason}
            )
        for rid, (label, reason) in (await _record_cname_conflicts(db, batch_id)).items():
            if rid in record_conflicts:
                continue  # already refused as a twin
            record_cname_conflicts[rid] = reason
            result.conflicts.append(
                {"type": "dns_record", "id": str(rid), "display": label, "reason": reason}
            )
        result.conflicts.extend(
            {
                "type": "dns_record",
                "id": str(rid),
                "display": label,
                "reason": reason,
            }
            for rid, (label, reason) in record_conflicts.items()
        )
        for rid, (label, reason) in (await _record_option_conflicts(db, batch_id)).items():
            if rid in record_conflicts:
                continue  # already refused as a twin
            record_option_conflicts[rid] = reason
            result.conflicts.append(
                {"type": "dns_record", "id": str(rid), "display": label, "reason": reason}
            )
        for rid, (label, reason, pzone) in (await _record_parent_conflicts(db, batch_id)).items():
            record_parent_conflicts[rid] = reason
            result.conflicts.append(
                {
                    "type": "dns_record",
                    "id": str(rid),
                    "display": label,
                    "reason": reason,
                    **parent_ref(pzone),
                }
            )
        # #3189 — an IPAM record trashed on its own whose address has since
        # been marked as orphan: it would name a host that publishes nothing.
        orphaned = await orphan_record_owners(db, batch_id=batch_id)
        for rid, (fqdn, rtype, address) in orphaned.items():
            if rid in record_conflicts or rid in record_parent_conflicts:
                continue
            record_parent_conflicts[rid] = orphan_record_reason(address)
            result.conflicts.append(
                {
                    "type": "dns_record",
                    "id": str(rid),
                    "display": _record_label(fqdn, rtype),
                    "reason": orphan_record_reason(address),
                }
            )
        # #4361 — and one whose address was renamed (or blanked) meanwhile.
        for rid, (fqdn, rtype, address) in (
            await superseded_record_owners(db, batch_id=batch_id)
        ).items():
            if rid in record_conflicts or rid in record_parent_conflicts:
                continue
            record_parent_conflicts[rid] = superseded_record_reason(address)
            result.conflicts.append(
                {
                    "type": "dns_record",
                    "id": str(rid),
                    "display": _record_label(fqdn, rtype),
                    "reason": superseded_record_reason(address),
                }
            )

    # Look up every row across all in-scope models. Each query opts into
    # include_deleted so it can see soft-deleted rows; without that the
    # global filter hides them.
    zone_ids: list[uuid.UUID] = []
    for resource_type, model in TYPE_TO_MODEL.items():
        if model is DNSRecord:
            continue  # below, once every zone in the batch is known
        stmt: Any = (
            select(model)
            .where(model.deletion_batch_id == batch_id)
            .execution_options(include_deleted=True)
        )
        res = await db.execute(stmt)
        for obj in res.scalars().all():
            if conflict_check is not None:
                reason = await conflict_check(obj)
                if reason:
                    conflict: dict[str, Any] = {
                        "type": resource_type,
                        "id": str(obj.id),
                        "display": _row_display(obj),
                        "reason": reason,
                    }
                    # Name the trashed parent as a row the caller can restore,
                    # so the page can offer "restore it first" (#1957).
                    found = await trashed_parent(db, obj)
                    if found is not None:
                        conflict.update(parent_ref(found[1]))
                    result.conflicts.append(conflict)
                    continue
            result.restored.append(obj)
            if isinstance(obj, DNSZone):
                zone_ids.append(obj.id)

    # Records whose zone is restored with them are left to the UPDATE below;
    # the rest are loaded.
    rec_stmt: Any = select(DNSRecord).where(DNSRecord.deletion_batch_id == batch_id)
    if zone_ids:
        rec_stmt = rec_stmt.where(DNSRecord.zone_id.not_in(zone_ids))
    records = await db.execute(rec_stmt.execution_options(include_deleted=True))
    result.restored.extend(
        r
        for r in records.scalars().all()
        if r.id not in record_conflicts
        and r.id not in record_parent_conflicts
        and r.id not in record_cname_conflicts
        and r.id not in record_view_conflicts
        and r.id not in record_alias_conflicts
        and r.id not in record_alias_name_conflicts
        and r.id not in record_option_conflicts
    )

    if result.conflicts and not skip_conflicts:
        return RestoreResult(conflicts=result.conflicts)

    # #3627: every zone this restore will write, locked in id order BEFORE the
    # first row is un-stamped. The un-stamp of a restored (reverse) zone and the
    # re-push of the records of a zone that stayed otherwise take their zones
    # in whatever order the batch yields them, against a DDNS write that takes
    # forward then reverse by id. Zones are step 3 of the lease / mirror / zone
    # order (``app.services.lock_order``); nothing of steps 1 and 2 is written
    # yet, so the whole order holds.
    from app.services.lock_order import (  # noqa: PLC0415
        lock_zone_rows,
        zone_ids_for_scope_statics,
        zone_ids_for_subnets,
    )

    # #3777: the restored scopes' rows first, ascending id, ``FOR NO KEY
    # UPDATE`` (the lock their un-stamp takes anyway, which a lease-events
    # batch's ``FOR KEY SHARE`` does not block). A scope's lease teardown holds
    # its row ``FOR SHARE`` and then locks the zones of its mirrors, so an
    # un-stamp flushed after the zones below would wait for a batch that waits
    # for those zones. The scope sits before the zones in the order
    # (``app.services.lock_order``).
    restored_scope_ids = sorted(o.id for o in result.restored if isinstance(o, DHCPScope))
    if restored_scope_ids:
        await db.execute(
            select(DHCPScope.id)
            .where(DHCPScope.id.in_(restored_scope_ids))
            .order_by(DHCPScope.id)
            .with_for_update(key_share=True, of=DHCPScope)
            .execution_options(include_deleted=True)
        )

    to_lock: set[Any] = set(zone_ids)
    to_lock.update(o.zone_id for o in result.restored if isinstance(o, DNSRecord))
    to_lock.update(
        await zone_ids_for_subnets(
            db,
            [o.id for o in result.restored if isinstance(o, Subnet)]
            + [o.subnet_id for o in result.restored if isinstance(o, DHCPScope)],
        )
    )
    # A restored scope's reservations are re-mirrored (``remirror_scope_statics``)
    # and publish into zones no record names yet: their forward and reverse
    # zones are taken here too, or the re-mirror asks for the forward zone
    # while holding the reverse one.
    to_lock.update(
        await zone_ids_for_scope_statics(
            db, [o.id for o in result.restored if isinstance(o, DHCPScope)]
        )
    )
    await lock_zone_rows(db, to_lock)

    # #2732 — records whose OTHER owner, their address's subnet, is still in
    # the Trash are not restored with their zone: they move to the subnet's
    # batch before the zone's UPDATE below, which then no longer matches them.
    held_ids, result.held_back = await _hold_records_with_trashed_subnet(db, batch_id)
    if held_ids:
        for obj in result.restored:
            if getattr(obj, "id", None) in held_ids:
                db.expire(obj)  # the UPDATE ran with synchronize_session=False
        result.restored = [o for o in result.restored if getattr(o, "id", None) not in held_ids]

    for zone_id in zone_ids:
        where = [DNSRecord.zone_id == zone_id, DNSRecord.deletion_batch_id == batch_id]
        # "evaluate" walks only the identity map, so a record already loaded
        # in this session does not keep reading as trashed after the UPDATE.
        sync = "evaluate"
        if record_cname_conflicts:
            where.append(~_live_cname_clash_exists())
            sync = "fetch"
        if record_alias_name_conflicts:
            where.append(~_live_alias_name_clash_exists())
            sync = "fetch"
        if record_conflicts:
            # Only with skip_conflicts. The duplicates are excluded by the same
            # predicate that found them, not by a list of ids, which on a large
            # zone would exceed the driver's bind-parameter limit. Python cannot
            # evaluate a correlated EXISTS, hence "fetch".
            where.append(~_live_duplicate_exists(batch_id))
            sync = "fetch"
        updated = await db.execute(
            update(DNSRecord)
            .where(*where)
            .values(deleted_at=None, deleted_by_user_id=None, deletion_batch_id=None)
            .execution_options(synchronize_session=sync)
        )
        # Same guard as the delete side: a driver that cannot report a count
        # answers -1, which must not be added to the total.
        if updated.rowcount is not None and updated.rowcount > 0:
            result.bulk[zone_id] = {"dns_record": int(updated.rowcount)}

    for obj in result.restored:
        obj.deleted_at = None
        obj.deleted_by_user_id = None
        obj.deletion_batch_id = None

    return result


async def default_conflict_check(db: AsyncSession, obj: Any) -> str | None:
    """Reject restore when a current (non-deleted) row would clash.

    The global filter hides soft-deleted rows, so we just look up by the
    same uniqueness key the live tables enforce. Any hit means a live
    row already occupies the slot; the operator must rename / delete it
    first.

    Also refuses a row whose parent is still in the Trash (#1957) and a subnet
    or block that overlaps a live one the create path would have refused
    (#1959): a trashed CIDR is freed for re-use (#490), so an exact-CIDR match
    is not the only way a restore can clash.
    """

    parent_reason = await _trashed_parent_reason(db, obj)
    if parent_reason:
        return parent_reason

    if isinstance(obj, IPSpace):
        existing = (
            await db.execute(
                select(IPSpace)
                .where(
                    IPSpace.name == obj.name,
                    IPSpace.id != obj.id,
                    # Names are unique per tenant (#4263).
                    IPSpace.tenant_id.is_not_distinct_from(obj.tenant_id),
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        if existing is not None:
            return f"An active IP space named {obj.name!r} already exists"

    elif isinstance(obj, IPBlock):
        existing = (
            await db.execute(
                select(IPBlock).where(
                    IPBlock.space_id == obj.space_id,
                    IPBlock.network == obj.network,
                    IPBlock.id != obj.id,
                )
                # An install can already hold two (#6273).
                .limit(1)
            )
        ).scalar_one_or_none()
        if existing is not None:
            return f"An active block with CIDR {obj.network} already exists in this space"
        # The create path's own rule (``_assert_no_block_overlap``), not a copy
        # of it (#1959): any overlap with a live sibling at the same level. Its
        # one leniency, a new strict supernet re-parenting the siblings it
        # covers, is a deliberate act on create; a restore must not do it
        # silently, so a re-parent candidate is a refusal here.
        from app.api.v1.ipam.router import _assert_no_block_overlap  # noqa: PLC0415

        try:
            covered = await _assert_no_block_overlap(
                db,
                obj.space_id,
                str(obj.network),
                obj.parent_block_id,
                exclude_id=obj.id,
                for_restore=True,
            )
        except HTTPException as exc:
            return str(exc.detail)
        if covered:
            inner = (
                await db.execute(select(IPBlock.network).where(IPBlock.id == covered[0]))
            ).scalar_one_or_none()
            return (
                f"Block {obj.network} would contain existing block {inner} at the same "
                "level; a restore does not re-parent live blocks. Move or delete that "
                "block first"
            )

    elif isinstance(obj, Subnet):
        existing = (
            await db.execute(
                select(Subnet).where(
                    Subnet.space_id == obj.space_id,
                    Subnet.network == obj.network,
                    Subnet.id != obj.id,
                )
                # An install can already hold two (#6273).
                .limit(1)
            )
        ).scalar_one_or_none()
        if existing is not None:
            return f"An active subnet with CIDR {obj.network} already exists in this space"
        # The create path's own rule (``_assert_no_overlap``), not a copy of it
        # (#1959): any overlap with a live subnet in the space.
        from app.api.v1.ipam.router import _assert_no_overlap  # noqa: PLC0415

        try:
            await _assert_no_overlap(db, obj.space_id, str(obj.network), exclude_id=obj.id)
        except HTTPException as exc:
            return str(exc.detail)

    # Customers, overlays and services are NOT in the global soft-delete filter
    # (db.py), so a namesake in the Trash must be excluded explicitly (#2738);
    # limit(1) so several Trash namesakes can never raise MultipleResultsFound.
    elif isinstance(obj, Customer):
        existing = (
            await db.execute(
                select(Customer.id)
                .where(
                    Customer.name == obj.name,
                    Customer.id != obj.id,
                    Customer.deleted_at.is_(None),
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        if existing is not None:
            return f"An active customer named {obj.name!r} already exists"

    elif isinstance(obj, OverlayNetwork):
        existing = (
            await db.execute(
                select(OverlayNetwork.id)
                .where(
                    OverlayNetwork.name == obj.name,
                    OverlayNetwork.id != obj.id,
                    OverlayNetwork.deleted_at.is_(None),
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        if existing is not None:
            return f"An active overlay named {obj.name!r} already exists"

    elif isinstance(obj, NetworkService):
        existing = (
            await db.execute(
                select(NetworkService.id)
                .where(
                    NetworkService.customer_id == obj.customer_id,
                    NetworkService.name == obj.name,
                    NetworkService.id != obj.id,
                    NetworkService.deleted_at.is_(None),
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        if existing is not None:
            return f"An active service named {obj.name!r} already exists for this customer"

    elif isinstance(obj, DNSZone):
        existing = (
            await db.execute(
                select(DNSZone)
                .where(
                    DNSZone.group_id == obj.group_id,
                    DNSZone.view_id == obj.view_id,
                    DNSZone.name == obj.name,
                    DNSZone.id != obj.id,
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        if existing is not None:
            return f"An active zone {obj.name!r} already exists in this group/view"
        # #4226 — a zone cites ACLs and TSIG keys by name. The delete guards
        # of those count a zone in the Trash now, but a row trashed before that,
        # or a name removed by another path, leaves a citation the group no
        # longer defines: BIND would refuse the config, and the bundle renders
        # the emptied list as ``none``. The zone API refuses the same value
        # with a 422, so a restore must not write it.
        from app.services.dns.zone_citations import undefined_zone_citations  # noqa: PLC0415

        missing = await undefined_zone_citations(db, obj)
        if missing:
            return (
                f"Zone {obj.name!r} cites {', '.join(missing)}, which its server group no "
                "longer defines. Create it again on the group's ACLs / TSIG keys tab, or "
                "edit the zone's citation, then restore the zone."
            )
        # #4708 — PowerDNS has no forward zone and runs a stub as a full
        # secondary (#4570). A server may join the group while the zone is in
        # the Trash (the join guard counts live zones only, deliberately: a
        # trashed zone is not served), so the restore is where it is refused.
        # The same for a hosted provider and any non-primary zone (#7086).
        # Every restore path (single, bulk, view / zone cascade) runs here.
        from app.models.dns import DNSServer  # noqa: PLC0415
        from app.services.dns.server_move import served_zone_type_refusal  # noqa: PLC0415

        drivers = set(
            (await db.execute(select(DNSServer.driver).where(DNSServer.group_id == obj.group_id)))
            .scalars()
            .all()
        )
        type_refusal = served_zone_type_refusal(drivers, obj.zone_type)
        if type_refusal:
            engine = "PowerDNS" if "powerdns" in drivers else "provider's"
            return (
                f"Zone {obj.name!r} cannot be restored: {type_refusal} "
                f"Move the {engine} server out of the group, then restore the zone."
            )
        # #3855 — the single-signer rule (#1762). A signed zone in the Trash is
        # not counted when a second server joins its group, so the restore must
        # hold it to the same rule the direct sign does, or the group ends up
        # with two servers each signing it with keys of their own. Locks the
        # group like the other write paths: this runs on the committing restore.
        if obj.dnssec_enabled:
            from app.services.dns.dnssec_signers import sign_refusal  # noqa: PLC0415

            refusal = await sign_refusal(db, obj.group_id)
            if refusal:
                return (
                    f"Zone {obj.name!r} is DNSSEC-signed and cannot be restored: "
                    f"{refusal.removeprefix('Refusing to enable DNSSEC: ')} "
                    "Remove the extra server first, then restore the zone."
                )

    # DNSRecord is checked set-based for the whole batch by
    # ``_record_conflicts`` (#1389), which ``restore_batch`` runs itself.

    elif isinstance(obj, DHCPScope):
        existing = (
            await db.execute(
                select(DHCPScope)
                .where(
                    DHCPScope.group_id == obj.group_id,
                    DHCPScope.subnet_id == obj.subnet_id,
                    DHCPScope.id != obj.id,
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        if existing is not None:
            # Name the holder (#5504) so the operator can open it, remove it
            # and retry; an unnamed scope is told by its id. Deactivating it
            # would not help: this check counts inactive scopes too.
            label = f"{existing.name!r}" if existing.name else str(existing.id)
            subnet = await db.get(Subnet, existing.subnet_id)
            where = f" on {subnet.network}" if subnet is not None else ""
            return (
                f"An active DHCP scope already exists for this group + subnet: "
                f"scope {label}{where}. Remove it first, then restore this scope."
            )
        # #844's group-wide prefix guard, the one create and the inactive →
        # active flip run (#2733). A trashed scope frees its prefix in the
        # group, so a scope on the same CIDR of another IP space may have been
        # created meanwhile; restoring this one active would put two scopes on
        # one prefix in the group, and the bundle builder would silently drop
        # the newer, live one. An inactive scope renders nothing and is free to
        # come back, as it could be created.
        if obj.is_active:
            subnet_stmt: Any = (
                select(Subnet)
                .where(Subnet.id == obj.subnet_id)
                .execution_options(include_deleted=True)
            )
            subnet = (await db.execute(subnet_stmt)).scalar_one_or_none()
            if subnet is not None:
                from app.api.v1.dhcp.scopes import (  # noqa: PLC0415
                    _assert_no_overlapping_group_cidr,
                )

                try:
                    await _assert_no_overlapping_group_cidr(
                        db,
                        obj.group_id,
                        subnet,
                        exclude_scope_id=obj.id,
                        restoring=True,
                    )
                except HTTPException as exc:
                    return str(exc.detail)

    elif isinstance(obj, DHCPPool):
        # #4362: a restore brings the pool back with its class restriction, and
        # the class may have stopped being rendered meanwhile (a PXE / phone
        # profile disabled, a class removed). Kea accepts the dangling reference
        # and never matches it, so apply the rule the pool API applies to a new
        # pool rather than restore a pool that serves no client.
        if obj.class_restriction:
            from app.api.v1.dhcp.pools import _check_class_family  # noqa: PLC0415

            pool_scope_stmt: Any = (
                select(DHCPScope)
                .where(DHCPScope.id == obj.scope_id)
                .execution_options(include_deleted=True)
            )
            pool_scope = (await db.execute(pool_scope_stmt)).scalar_one_or_none()
            if pool_scope is not None:
                try:
                    await _check_class_family(db, pool_scope, obj.class_restriction)
                except HTTPException as exc:
                    return (
                        f"Pool {obj.start_ip}-{obj.end_ip} is restricted to a client class "
                        f"that is no longer available: {exc.detail} Clear or change the "
                        "pool's class restriction, or re-enable the class's profile, first."
                    )

        # #6542 — a delegation pool, or an address pool under one, made while
        # this pool sat in the trash: Kea refuses the whole configuration.
        from app.api.v1.dhcp.pools import _check_pool_overlap, pd_overlap  # noqa: PLC0415

        if obj.pool_type == "pd":
            clash = await pd_overlap(db, obj.scope_id, obj.pd_prefix, exclude_id=obj.id)
        elif obj.pool_type == "dynamic" and ":" in str(obj.start_ip):
            clash = await _check_pool_overlap(
                db, obj.scope_id, str(obj.start_ip), str(obj.end_ip), exclude_id=obj.id
            )
        else:
            clash = None
        if clash:
            return clash

    elif isinstance(obj, DHCPStaticAssignment):
        # A reservation's MAC is unique across the whole group, not just the
        # scope (see ``_conflict_check`` on the create path). While the scope
        # sat in the trash, a live scope in the same group may have claimed
        # this MAC — restoring would resurrect a group-wide duplicate that the
        # create path would have refused (#617).
        parent = (
            await db.execute(
                select(DHCPScope)
                .where(DHCPScope.id == obj.scope_id)
                .execution_options(include_deleted=True)
            )
        ).scalar_one_or_none()
        # Only within the reservation's address family, as on the create path
        # (#3900): a dual-stack host's v4 and v6 reservations share its MAC.
        # A DUID-only DHCPv6 reservation has no MAC to clash on.
        # The reservations restored with it are still in the Trash, so the
        # live check below does not see them; a MAC or DUID doubled within
        # one scope breaks its unique index as the rows come back (#6029).
        identity: list[Any] = []
        if obj.mac_address is not None:
            identity.append(DHCPStaticAssignment.mac_address == obj.mac_address)
        if obj.duid:
            identity.append(DHCPStaticAssignment.duid == obj.duid)
        twin = None
        if identity and obj.deletion_batch_id is not None:
            twin = (
                (
                    await db.execute(
                        select(DHCPStaticAssignment)
                        .where(
                            DHCPStaticAssignment.scope_id == obj.scope_id,
                            DHCPStaticAssignment.deletion_batch_id == obj.deletion_batch_id,
                            DHCPStaticAssignment.id != obj.id,
                            or_(*identity),
                        )
                        .execution_options(include_deleted=True)
                    )
                )
                .scalars()
                .first()
            )
        if twin is not None:
            same_duid = bool(obj.duid) and twin.duid == obj.duid
            held = f"DUID {obj.duid}" if same_duid else f"MAC {obj.mac_address}"
            return (
                f"{held} is on both the reservation of {obj.ip_address} and that of "
                f"{twin.ip_address} in this scope; edit whichever of the two addresses is "
                "still in IPAM and change that value there, then restore again"
            )
        if parent is not None and obj.mac_address is not None:
            clash = (
                await db.execute(
                    select(DHCPStaticAssignment)
                    .join(DHCPScope, DHCPStaticAssignment.scope_id == DHCPScope.id)
                    .where(
                        DHCPScope.group_id == parent.group_id,
                        DHCPScope.address_family == parent.address_family,
                        DHCPStaticAssignment.mac_address == obj.mac_address,
                        DHCPStaticAssignment.id != obj.id,
                    )
                )
            ).first()
            if clash is not None:
                held = clash[0]
                return (
                    f"MAC {obj.mac_address} has since been reserved by a live scope in this "
                    f"group (scope {held.scope_id}, {held.ip_address}); remove that "
                    "reservation, then restore this scope"
                )

    return None
