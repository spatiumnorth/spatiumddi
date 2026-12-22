"""Source-agnostic commit pipeline for the DHCP configuration importer.

Takes a parsed :class:`ImportPreview` plus a per-scope strategy map and
writes the canonical IR to the DB, stamping ``import_source`` +
``imported_at`` on every row it creates. The Kea / Windows / ISC source
modules each emit the same IR; this module is the only place that
touches the DB so all three sources share IPAM linkage, conflict
handling, audit logging, and the per-scope savepoint commit pattern.

Per the issue spec, each scope commits independently — a failure on
scope N doesn't roll back scopes 1..N-1. The commit ledger we return
carries one row per attempted scope so the operator sees the
partial-success state cleanly.

IPAM linkage (the DHCP-specific wrinkle the DNS importer doesn't have):
``DHCPScope.subnet_id`` is mandatory, so every imported scope must bind
to an IPAM ``Subnet``. For each scope we either **link** to an existing
subnet whose CIDR matches, or **auto-create** one under the
operator-chosen IPSpace + IPBlock. A scope with no CIDR match and no
chosen block fails with a clear, actionable error.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.exc import StatementError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dns_names import validate_optional_hostname
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dhcp import (
    DHCPClientClass,
    DHCPPool,
    DHCPScope,
    DHCPServerGroup,
    DHCPStaticAssignment,
)
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services.dhcp.class_refs import reserved_name_reason
from app.services.dhcp.normalize import distinct_client_id
from app.services.dhcp.option_spelling import group_raw_codes
from app.services.dhcp.option_validation import (
    canonical_domain_options,
    raw_code_keys,
    rekey_raw_options,
    validate_options,
)
from app.services.dhcp.static_ipam import (
    plan_scope_overwrite,
    remove_ipam_for_scope_statics,
    settle_planned_rows,
)
from app.services.import_savepoint import entity_savepoint
from app.services.ipam.holds import hold_overlap_detail
from app.services.ipam.resize import _total_ips
from app.services.ipam.utilization import recount_subnets_and_blocks

from .canonical import (
    ConflictAction,
    ImportedClientClass,
    ImportedReservation,
    ImportedScope,
    ImportPreview,
    ImportSource,
    ScopeConflict,
    pool_problem,
)

logger = structlog.get_logger(__name__)


@dataclass
class CommitScopeResult:
    """One scope's outcome from the commit run."""

    subnet_cidr: str
    action_taken: str  # "created" | "overwrote" | "skipped" | "failed"
    scope_id: str | None = None
    subnet_id: str | None = None
    subnet_created: bool = False
    pools_created: int = 0
    reservations_created: int = 0
    error: str | None = None
    # #6000 — the old scope's reservation addresses an Overwrite kept, and
    # those it freed with their E911 binding deactivated (#3964).
    addresses_kept: list[str] = field(default_factory=list)
    addresses_freed: list[str] = field(default_factory=list)
    # #6197 — whether the written scope is enabled; None when none was written.
    is_active: bool | None = None


@dataclass
class CommitResult:
    """Return shape from :func:`commit_import`. Mirrored 1:1 by the
    Pydantic ``CommitOut`` the API endpoint returns."""

    target_group_id: uuid.UUID
    scopes: list[CommitScopeResult]
    client_classes_created: int = 0
    warnings: list[str] = field(default_factory=list)

    @property
    def total_scopes_created(self) -> int:
        return sum(1 for s in self.scopes if s.action_taken == "created")

    @property
    def total_scopes_overwrote(self) -> int:
        return sum(1 for s in self.scopes if s.action_taken == "overwrote")

    @property
    def total_scopes_skipped(self) -> int:
        return sum(1 for s in self.scopes if s.action_taken == "skipped")

    @property
    def total_scopes_failed(self) -> int:
        return sum(1 for s in self.scopes if s.action_taken == "failed")

    @property
    def total_subnets_created(self) -> int:
        return sum(1 for s in self.scopes if s.subnet_created)

    @property
    def total_pools_created(self) -> int:
        return sum(s.pools_created for s in self.scopes)

    @property
    def total_reservations_created(self) -> int:
        return sum(s.reservations_created for s in self.scopes)


def drop_unservable_hostnames(scopes: list[ImportedScope]) -> list[str]:
    """Blank every reservation hostname the static form would refuse (#2919).

    A reservation's hostname is mirrored into IPAM and published as a DNS
    owner by its next save, so an imported name must meet the same rule the
    static form holds (``validate_optional_hostname``: letters, digits and
    hyphens). A name that does not is imported with no hostname, and each is
    named in the returned warnings. Runs on the preview and again on the
    commit, which takes the plan the client sends back, not the parser's.
    """
    warnings: list[str] = []
    for scope in scopes:
        for r in scope.reservations:
            if not r.hostname:
                continue
            try:
                cleaned = validate_optional_hostname(r.hostname, preserve_case=True) or ""
            except ValueError as exc:
                # The warning carries the source name whole (the validator's
                # message names only the offending label), so it is not lost.
                warnings.append(
                    f"{scope.subnet_cidr}: reservation {r.ip_address} ({r.mac_address}) "
                    f"imported with no hostname (source hostname {r.hostname!r}): {exc}"
                )
                r.hostname = ""
            else:
                r.hostname = cleaned
    return warnings


def drop_invalid_pools(scopes: list[ImportedScope]) -> list[str]:
    """Remove every pool that is not a range of its scope's subnet (#3037).

    The parsers already drop these with a parse warning; this runs again on
    the commit, which takes the plan the client sends back rather than the
    parser's, and on a source whose parser does not check (Windows). The
    scope is still imported, as with every other per-item drop here, and
    each dropped pool is named in the returned warnings.
    """
    warnings: list[str] = []
    for scope in scopes:
        kept = []
        for pool in scope.pools:
            problem = pool_problem(pool.start_ip, pool.end_ip, scope.subnet_cidr)
            if problem is None:
                kept.append(pool)
            else:
                warnings.append(
                    f"{scope.subnet_cidr}: pool {pool.start_ip!r} - {pool.end_ip!r} "
                    f"not imported: {problem}"
                )
        scope.pools = kept
    return warnings


def _drop_refused_options(options: dict[str, Any], *, address_family: str, owner: str) -> list[str]:
    """Remove each option ``validate_options`` refuses from ``options``.

    Raw-code keys (``code:NN`` / ``opt-NN``) are left to ``rekey_raw_options``,
    which re-spells them for the target group at commit. Returns one warning
    per removed option, naming it and the reason.
    """
    warnings: list[str] = []
    raw = set(raw_code_keys(options))
    for key in list(options):
        if str(key) in raw:
            continue
        try:
            validate_options({key: options[key]}, address_family=address_family)
        except ValueError as exc:
            warnings.append(f"{owner}: option {str(key)!r} not imported: {exc}")
            del options[key]
    return warnings


def drop_invalid_options(
    scopes: list[ImportedScope], client_classes: list[ImportedClientClass]
) -> list[str]:
    """Remove every option the scope / static / client-class API would refuse.

    The importers kept an ``option-data`` / ``option`` name as the source wrote
    it, so an option the save-time check (``validate_options``) refuses — a
    name the platform does not map (``dhcp-renewal-time``), or a value Kea
    cannot load (``routers`` ``10.250.4.999``) — was stored and reached the
    rendered Kea config, whose load then fails for the whole server group
    (#3730). Same contract as the other ``drop_*`` checks: runs on the preview
    and again on the commit, the scope / reservation / class is still
    imported, and each dropped option is named in the returned warnings.
    """
    warnings: list[str] = []
    for scope in scopes:
        warnings.extend(
            _drop_refused_options(
                scope.options, address_family=scope.address_family, owner=scope.subnet_cidr
            )
        )
        for r in scope.reservations:
            warnings.extend(
                _drop_refused_options(
                    r.options,
                    address_family=scope.address_family,
                    owner=f"{scope.subnet_cidr}: reservation {r.ip_address}",
                )
            )
    for cc in client_classes:
        if not cc.supported:
            continue
        warnings.extend(
            _drop_refused_options(
                cc.options,
                address_family=cc.address_family or "ipv4",
                owner=f"client class {cc.name!r}",
            )
        )
    return warnings


def reservation_problem(ip: str, subnet_cidr: str) -> str | None:
    """Why ``ip`` cannot be a reservation of ``subnet_cidr``, or None (#3335).

    The static form's rule (``static_conflicts``: the address must sit inside
    the subnet its scope serves) plus the two things the form's typed field
    already guarantees: it is an address, of the subnet's family. Kea rejects
    its whole config at load for one out-of-range host, so none is stored.
    """
    try:
        net = ipaddress.ip_network(subnet_cidr, strict=False)
    except ValueError:
        return f"its scope's subnet {subnet_cidr!r} is not a valid CIDR"
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return "not an IP address"
    if addr.version != net.version:
        return "address family does not match the subnet"
    if addr not in net:
        return f"outside {net}"
    return None


def drop_invalid_reservations(scopes: list[ImportedScope]) -> list[str]:
    """Remove every reservation whose address is not in its scope's subnet (#3335).

    Same contract as ``drop_invalid_pools``: runs on the preview and again on
    the commit (which takes the plan the client sends back), the scope is
    still imported, and each dropped reservation is named in the warnings.
    A kept address is rewritten in its canonical spelling, so the commit's
    same-IP de-duplication sees ``fd00::0:1`` and ``fd00::1`` as one address.
    Only the subnet is tested: an address inside a pool, or outside the
    pools but inside the subnet, is a valid reservation on every driver.
    """
    warnings: list[str] = []
    for scope in scopes:
        kept = []
        for r in scope.reservations:
            problem = reservation_problem(r.ip_address, scope.subnet_cidr)
            if problem is None:
                r.ip_address = str(ipaddress.ip_address(str(r.ip_address).strip()))
                kept.append(r)
            else:
                warnings.append(
                    f"{scope.subnet_cidr}: reservation {r.ip_address!r} ({r.mac_address}) "
                    f"not imported: {problem}"
                )
        scope.reservations = kept
    return warnings


def _canonical_cidr(raw: str) -> str:
    return str(ipaddress.ip_network(raw, strict=False))


def _scope_error(exc: Exception) -> str:
    """Operator-facing reason a scope failed. A statement error's own text
    (a driver error, or a bind value SQLAlchemy could not process) carries
    the SQL statement and bound values, so it never goes out."""
    if isinstance(exc, StatementError):
        logger.warning("dhcp_import_scope_db_error", error=str(exc.orig))
        return (
            "the database refused this scope's data (a value is not valid for its "
            "column); check the scope's pools, reservations and options"
        )
    return str(exc)


async def _find_subnet(db: AsyncSession, cidr: str, space_id: uuid.UUID | None) -> Subnet | None:
    stmt = select(Subnet).where(Subnet.network == cidr, Subnet.deleted_at.is_(None))
    if space_id is not None:
        stmt = stmt.where(Subnet.space_id == space_id)
    return (await db.execute(stmt.limit(1))).scalars().first()


async def _existing_scope(
    db: AsyncSession,
    group_id: uuid.UUID,
    subnet_id: uuid.UUID,
    *,
    include_deleted: bool = False,
) -> DHCPScope | None:
    """Find the scope on ``(group_id, subnet_id)``.

    ``include_deleted=True`` bypasses the global soft-delete filter so
    the importer also catches a *soft-deleted* scope — it still occupies
    the ``uq_dhcp_scope_group_subnet`` unique slot, so a blind create
    would raise IntegrityError. Surfacing it lets the commit refuse an
    overwrite of it (#5815) instead of purging the Trash entry."""
    stmt = select(DHCPScope).where(
        DHCPScope.group_id == group_id,
        DHCPScope.subnet_id == subnet_id,
    )
    if include_deleted:
        # Disable the global ``deleted_at IS NULL`` filter for this query.
        stmt = stmt.execution_options(include_deleted=True)
    return (await db.execute(stmt)).scalars().first()


async def detect_conflicts(
    db: AsyncSession,
    *,
    scope_cidrs: list[str],
    target_group_id: uuid.UUID,
    ipam_space_id: uuid.UUID | None,
) -> list[ScopeConflict]:
    """For each parsed scope CIDR, report whether an IPAM subnet already
    matches (drives link-vs-create) and whether the target group already
    serves a scope on it (the blocking conflict — skip / overwrite).

    Used by both the preview endpoints (so the UI's per-scope strategy
    picker has accurate data) and the commit endpoint (so a stale plan
    still honours the up-to-date conflict state)."""
    out: list[ScopeConflict] = []
    for raw in scope_cidrs:
        try:
            cidr = _canonical_cidr(raw)
        except ValueError:
            continue
        subnet = await _find_subnet(db, cidr, ipam_space_id)
        existing_scope_id: str | None = None
        pool_count = res_count = 0
        soft_deleted = False
        if subnet is not None:
            scope = await _existing_scope(db, target_group_id, subnet.id, include_deleted=True)
            if scope is not None:
                existing_scope_id = str(scope.id)
                soft_deleted = scope.deleted_at is not None
                # Safe on a trashed scope: ``_existing_scope`` opted in with
                # include_deleted, and that propagates to the selectin child
                # loads — so these counts are the real blast radius the operator
                # is about to hard-delete with ``overwrite`` (see DHCPScope.pools).
                pool_count = len(scope.pools)
                res_count = len(scope.statics)
        # Emit a row when there's anything to tell the operator: an
        # existing scope (blocking) or an existing subnet (link vs
        # create). Pure-new scopes don't generate a row.
        if existing_scope_id is not None or subnet is not None:
            out.append(
                ScopeConflict(
                    subnet_cidr=cidr,
                    existing_scope_id=existing_scope_id,
                    existing_subnet_id=str(subnet.id) if subnet else None,
                    existing_subnet_name=(subnet.name or cidr) if subnet else None,
                    existing_pool_count=pool_count,
                    existing_reservation_count=res_count,
                    soft_deleted=soft_deleted,
                )
            )
    return out


def _stored_reservations(scope: ImportedScope) -> list[ImportedReservation]:
    """The reservations the commit stores: the first of each MAC and of each
    address. The preview asks the same, so it never counts a dropped one as
    reserving an address an Overwrite keeps (#6000)."""
    seen_mac: set[str] = set()
    seen_ip: set[str] = set()
    out: list[ImportedReservation] = []
    for r in scope.reservations:
        if r.mac_address in seen_mac or r.ip_address in seen_ip:
            continue
        seen_mac.add(r.mac_address)
        seen_ip.add(r.ip_address)
        out.append(r)
    return out


async def describe_overwrites(db: AsyncSession, preview: ImportPreview) -> None:
    """Fill each live conflict with what an Overwrite of it would do to the
    addresses of the scope's reservations (#6000). The preview's account only:
    the commit plans again on the state it finds. Call after the ``drop_*``
    checks, so only reservations the commit will store count as re-reserving.

    Both import routes and this take a superadmin, who reads every subnet."""
    reserved: dict[str, set[str]] = {}
    for scope in preview.scopes:
        try:
            cidr = _canonical_cidr(scope.subnet_cidr)
        except ValueError:
            continue
        reserved.setdefault(cidr, set()).update(r.ip_address for r in _stored_reservations(scope))
    for c in preview.conflicts:
        if c.existing_scope_id is None or c.soft_deleted:
            continue
        plan = await plan_scope_overwrite(
            db, uuid.UUID(c.existing_scope_id), reserved.get(c.subnet_cidr, set())
        )
        c.overwrite_removes = [str(p.row.address) for p in plan if p.fate == "remove"]
        c.overwrite_keeps = [str(p.row.address) for p in plan if p.fate not in ("remove", "free")]
        c.overwrite_frees = [str(p.row.address) for p in plan if p.fate == "free"]


async def _create_subnet(
    db: AsyncSession,
    *,
    cidr: str,
    space_id: uuid.UUID,
    block_id: uuid.UUID,
    now: datetime,
) -> Subnet:
    """Auto-create an IPAM subnet for an imported scope under the
    operator-chosen space + block. Validates containment + no overlap;
    skips the network/broadcast/gateway placeholder rows the manual
    create path adds (the imported pools + reservations are the real
    occupancy)."""
    block = await db.get(IPBlock, block_id)
    if block is None or block.space_id != space_id or block.deleted_at is not None:
        raise ValueError("chosen IPAM block is not in the chosen IP space")

    net = ipaddress.ip_network(cidr, strict=False)
    block_net = ipaddress.ip_network(str(block.network), strict=False)
    if isinstance(net, ipaddress.IPv4Network) and isinstance(block_net, ipaddress.IPv4Network):
        contained = net.subnet_of(block_net)
    elif isinstance(net, ipaddress.IPv6Network) and isinstance(block_net, ipaddress.IPv6Network):
        contained = net.subnet_of(block_net)
    else:
        contained = False
    if not contained:
        raise ValueError(f"scope {cidr} is not contained by block {block.network}")

    # Overlap guard — any non-identical subnet in this space whose range
    # intersects ours blocks the create (operator should link, not
    # duplicate). An exact match would have been resolved as a link
    # upstream, so reaching here with an overlap means a partial overlap.
    existing = (
        (
            await db.execute(
                select(Subnet).where(Subnet.space_id == space_id, Subnet.deleted_at.is_(None))
            )
        )
        .scalars()
        .all()
    )
    for other in existing:
        try:
            other_net = ipaddress.ip_network(str(other.network), strict=False)
        except ValueError:
            continue
        if other_net.version != net.version:
            continue
        if net.overlaps(other_net):
            raise ValueError(
                f"scope {cidr} overlaps existing subnet {other.network} in the chosen space — "
                "link to it or resolve the overlap first"
            )

    # An active hold keeps its CIDR for a future project (#5831).
    hold_detail = await hold_overlap_detail(db, space_id, cidr)
    if hold_detail is not None:
        raise ValueError(f"scope {cidr}: {hold_detail}")

    if isinstance(net, ipaddress.IPv6Network):
        is_multicast = net.subnet_of(ipaddress.IPv6Network("ff00::/8"))
    else:
        is_multicast = net.subnet_of(ipaddress.IPv4Network("224.0.0.0/4"))

    subnet = Subnet(
        space_id=space_id,
        block_id=block_id,
        network=cidr,
        name="",
        kind="multicast" if is_multicast else "unicast",
        total_ips=_total_ips(net),
        utilization_percent=0.0,
        allocated_ips=0,
    )
    db.add(subnet)
    await db.flush()
    return subnet


def _scope_kwargs(
    parsed: ImportedScope,
    *,
    group_id: uuid.UUID,
    subnet_id: uuid.UUID,
    source: ImportSource,
    now: datetime,
    is_active: bool,
) -> dict[str, Any]:
    return dict(
        group_id=group_id,
        subnet_id=subnet_id,
        is_active=is_active,
        name=parsed.name or "",
        description=parsed.description or "",
        address_family=parsed.address_family,
        v6_address_mode=parsed.v6_address_mode or "stateful",
        lease_time=parsed.lease_time,
        min_lease_time=parsed.min_lease_time,
        max_lease_time=parsed.max_lease_time,
        options=canonical_domain_options(parsed.options),
        ddns_enabled=parsed.ddns_enabled,
        ddns_hostname_policy=parsed.ddns_hostname_policy or "client",
        import_source=source,
        imported_at=now,
    )


async def _commit_one_scope(
    db: AsyncSession,
    *,
    parsed: ImportedScope,
    target_group_id: uuid.UUID,
    ipam_space_id: uuid.UUID | None,
    ipam_block_id: uuid.UUID | None,
    source: ImportSource,
    action: ConflictAction,
    current_user: User,
    now: datetime,
    touched_subnets: set[uuid.UUID],
    enable: bool,
) -> CommitScopeResult:
    """Apply one parsed scope: resolve its IPAM subnet, honour the
    operator's skip/overwrite choice on an existing scope, then create
    the scope + pools + reservations. Caller wraps in try/except +
    rollback so a failed scope doesn't poison the next one."""
    cidr = _canonical_cidr(parsed.subnet_cidr)

    subnet = await _find_subnet(db, cidr, ipam_space_id)
    subnet_created = False
    if subnet is None:
        if ipam_space_id is None or ipam_block_id is None:
            return CommitScopeResult(
                subnet_cidr=cidr,
                action_taken="failed",
                error=(
                    f"No IPAM subnet matches {cidr}. Pick an IP space + block to auto-create the "
                    "subnet, or create it first and re-run."
                ),
            )
        subnet = await _create_subnet(
            db, cidr=cidr, space_id=ipam_space_id, block_id=ipam_block_id, now=now
        )
        subnet_created = True

    # include_deleted so a soft-deleted scope (still holding the unique
    # slot) is handled via skip/overwrite rather than blowing up on the
    # constraint at flush time.
    existing = await _existing_scope(db, target_group_id, subnet.id, include_deleted=True)
    overwrote = False
    plan = []
    # #6197 — asked to enable, a scope takes the source's state. Otherwise a
    # new one is created disabled, and an overwritten one keeps the state it
    # has here: a re-import never takes a serving scope out of service.
    is_active = parsed.is_active if enable else False
    if existing is not None:
        if action == "skip":
            return CommitScopeResult(
                subnet_cidr=cidr,
                action_taken="skipped",
                subnet_id=str(subnet.id),
                subnet_created=subnet_created,
            )
        if existing.deleted_at is not None:
            # A trashed scope is still restorable, and its reservations kept
            # their IPAM addresses; overwrite would purge both for good (#5815).
            return CommitScopeResult(
                subnet_cidr=cidr,
                action_taken="failed",
                subnet_id=str(subnet.id),
                subnet_created=subnet_created,
                error=(
                    f"The scope for {cidr} is in the Trash. Overwrite would delete it, its "
                    "pools, its reservations and their IP addresses for good. Restore it "
                    "from Trash (or empty it there) and re-run, or choose skip."
                ),
            )
        # overwrite — hard-delete the existing (live) scope (cascades pools +
        # statics), freeing the unique slot before the recreate flush.
        #
        # The reservations go via FK CASCADE, which runs no Python, so their
        # IPAM mirrors have to be removed here or the addresses are stranded at
        # ``status="static_dhcp"`` pointing at rows Postgres has dropped (#618).
        # Delete the mirror rows (not just free them) so the IPs fold back into
        # free gaps in the subnet view. A row something hangs off is kept, as
        # Delete Scope keeps it (#6000), and settled once the new scope exists.
        plan = await plan_scope_overwrite(
            db, existing.id, {r.ip_address for r in _stored_reservations(parsed)}
        )
        await remove_ipam_for_scope_statics(
            db,
            existing.id,
            touched_subnets=touched_subnets,
            keep_bound=True,
            user=current_user,
        )
        if not enable:
            is_active = existing.is_active
        await db.delete(existing)
        await db.flush()
        overwrote = True

    scope = DHCPScope(
        **_scope_kwargs(
            parsed,
            group_id=target_group_id,
            subnet_id=subnet.id,
            source=source,
            now=now,
            is_active=is_active,
        )
    )
    db.add(scope)
    await db.flush()

    # Link the subnet to the group so IPAM reflects DHCP ownership.
    subnet.dhcp_server_group_id = target_group_id

    pools_created = 0
    for p in parsed.pools:
        db.add(
            DHCPPool(
                scope_id=scope.id,
                name=p.name or "",
                start_ip=p.start_ip,
                end_ip=p.end_ip,
                pool_type=p.pool_type or "dynamic",
                class_restriction=p.class_restriction,
                import_source=source,
                imported_at=now,
            )
        )
        pools_created += 1

    statics: list[DHCPStaticAssignment] = []
    for r in _stored_reservations(parsed):
        st = DHCPStaticAssignment(
            scope_id=scope.id,
            ip_address=r.ip_address,
            mac_address=r.mac_address,
            hostname=r.hostname or "",
            client_id=distinct_client_id(r.mac_address, r.client_id),
            options_override=canonical_domain_options(r.options) if r.options else None,
            import_source=source,
            imported_at=now,
        )
        db.add(st)
        statics.append(st)
    res_created = len(statics)

    addresses_kept: list[str] = []
    addresses_freed: list[str] = []
    if plan:
        await db.flush()
        addresses_kept, addresses_freed = await settle_planned_rows(
            db, plan, scope, statics, touched_subnets=touched_subnets, user=current_user
        )

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="update" if overwrote else "create",
            resource_type="dhcp_scope",
            resource_id=str(scope.id),
            resource_display=cidr,
            result="success",
            new_value={
                "import_source": source,
                "subnet_cidr": cidr,
                "subnet_created": subnet_created,
                "pools_created": pools_created,
                "reservations_created": res_created,
                "overwrote_existing": overwrote,
                "is_active": is_active,
                "addresses_kept": addresses_kept,
                "addresses_freed": addresses_freed,
            },
        )
    )
    await db.commit()
    await db.refresh(scope)

    return CommitScopeResult(
        subnet_cidr=cidr,
        action_taken="overwrote" if overwrote else "created",
        scope_id=str(scope.id),
        subnet_id=str(subnet.id),
        subnet_created=subnet_created,
        is_active=is_active,
        pools_created=pools_created,
        reservations_created=res_created,
        addresses_kept=addresses_kept,
        addresses_freed=addresses_freed,
    )


async def _commit_client_classes(
    db: AsyncSession,
    *,
    preview: ImportPreview,
    target_group_id: uuid.UUID,
    source: ImportSource,
    now: datetime,
    current_user: User,
    warnings: list[str],
) -> int:
    """Create the supported client classes group-wide, skipping any that
    already exist by name and any flagged unsupported (manual review).
    Each class commits in its own savepoint.

    A class whose name is reserved (``reserved_name_reason``: Kea built-ins
    such as ``DROP``, Kea's own prefixes, and names SpatiumDDI generates) is
    never created, and the skip is reported in ``warnings``. The check sits
    here rather than only in the parsers because the commit takes the
    preview from the request body.
    """
    created = 0
    for cc in preview.client_classes:
        if not cc.supported:
            continue
        if (reason := reserved_name_reason(cc.name)) is not None:
            warnings.append(f"Client class '{cc.name}' was not imported: {reason}.")
            continue
        try:
            async with entity_savepoint(db):
                existing = (
                    (
                        await db.execute(
                            select(DHCPClientClass).where(
                                DHCPClientClass.group_id == target_group_id,
                                DHCPClientClass.name == cc.name,
                            )
                        )
                    )
                    .scalars()
                    .first()
                )
                if existing is not None:
                    continue
                row = DHCPClientClass(
                    group_id=target_group_id,
                    name=cc.name,
                    match_expression=cc.match_expression or "",
                    description=cc.description or "",
                    address_family=cc.address_family or "ipv4",
                    options=canonical_domain_options(cc.options),
                    import_source=source,
                    imported_at=now,
                )
                db.add(row)
                await db.flush()
                db.add(
                    AuditLog(
                        user_id=current_user.id,
                        user_display_name=current_user.display_name,
                        auth_source=current_user.auth_source,
                        action="create",
                        resource_type="dhcp_client_class",
                        resource_id=str(row.id),
                        resource_display=cc.name,
                        result="success",
                        new_value={"import_source": source},
                    )
                )
                await db.commit()
                created += 1
        except Exception:  # noqa: BLE001 — one bad class shouldn't poison the rest
            logger.warning("dhcp_import.client_class_failed", name=cc.name, exc_info=True)
    return created


async def commit_import(
    db: AsyncSession,
    *,
    preview: ImportPreview,
    target_group_id: uuid.UUID,
    ipam_space_id: uuid.UUID | None,
    ipam_block_id: uuid.UUID | None,
    conflict_actions: dict[str, ConflictAction],
    current_user: User,
    enable_scopes: bool | None = None,
) -> CommitResult:
    """Apply ``preview`` to the DB inside per-scope savepoints.

    ``conflict_actions`` is keyed by the scope's canonical CIDR.
    Scopes the operator left untouched default to ``skip`` on conflict
    (don't trample an existing scope) and plain-create otherwise.

    ``enable_scopes`` (#6197): whether imported scopes are enabled as the
    source has them. None picks by source: a Windows DHCP server is read
    live and is still serving, so its scopes are created disabled; a Kea or
    ISC file keeps each scope's own state."""
    grp = (
        await db.execute(select(DHCPServerGroup).where(DHCPServerGroup.id == target_group_id))
    ).scalar_one_or_none()
    if grp is None:
        raise ValueError(f"Target DHCP server group {target_group_id} does not exist")

    if ipam_space_id is not None:
        space = await db.get(IPSpace, ipam_space_id)
        if space is None:
            raise ValueError(f"IP space {ipam_space_id} does not exist")
    if ipam_block_id is not None:
        if ipam_space_id is None:
            raise ValueError("ipam_block_id requires ipam_space_id")
        block = await db.get(IPBlock, ipam_block_id)
        if block is None or block.space_id != ipam_space_id:
            raise ValueError("IPAM block does not exist in the chosen IP space")

    now = datetime.now(UTC)
    results: list[CommitScopeResult] = []
    warnings = list(preview.warnings)
    # Reservations first, so a dropped one is not also named for its hostname.
    warnings.extend(drop_invalid_reservations(preview.scopes))
    warnings.extend(drop_unservable_hostnames(preview.scopes))
    warnings.extend(drop_invalid_pools(preview.scopes))
    warnings.extend(drop_invalid_options(preview.scopes, preview.client_classes))

    # #1347 — options arrive in the SOURCE server's raw spelling (the Windows
    # importer keeps an unmapped option as ``opt-NN``), whatever the target
    # group's servers read. Stored as-is, a Kea group dropped every one of
    # them at render, and the only signal was an import warning. Re-key them
    # to the target's spelling, and drop (and say so) the ones no server in
    # the group can serve.
    raw_codes = await group_raw_codes(db, target_group_id)
    for parsed in preview.scopes:
        if not parsed.options:
            continue
        rekeyed, dropped = rekey_raw_options(
            parsed.options, raw_codes=raw_codes, address_family=parsed.address_family
        )
        parsed.options = rekeyed
        if dropped:
            warnings.append(
                f"{parsed.subnet_cidr}: dropped raw option(s) {', '.join(dropped)}, which "
                "no server in the target group can serve; set them again as named "
                "options if they are needed"
            )

    # #3730 — the same re-spell + value check for the raw codes on reservations
    # and client classes; ``drop_invalid_options`` leaves every raw key to here.
    for parsed in preview.scopes:
        for res in parsed.reservations:
            if not res.options:
                continue
            res.options, dropped = rekey_raw_options(
                res.options, raw_codes=raw_codes, address_family=parsed.address_family
            )
            if dropped:
                warnings.append(
                    f"{parsed.subnet_cidr}: reservation {res.ip_address}: dropped raw "
                    f"option(s) {', '.join(dropped)}, which no server in the target group "
                    "can serve"
                )
    for cc in preview.client_classes:
        if not cc.supported or not cc.options:
            continue
        cc.options, dropped = rekey_raw_options(
            cc.options, raw_codes=raw_codes, address_family=cc.address_family or "ipv4"
        )
        if dropped:
            warnings.append(
                f"client class {cc.name!r}: dropped raw option(s) {', '.join(dropped)}, "
                "which no server in the target group can serve"
            )

    # Subnets whose reservation mirrors an overwrite removed; recounted once
    # after every scope, not per scope (#3354). A scope whose savepoint rolled
    # back may leave its subnet here: recounting an unchanged subnet is a no-op.
    touched_subnets: set[uuid.UUID] = set()
    enable = preview.source != "windows_dhcp" if enable_scopes is None else enable_scopes
    held_back = 0
    for parsed in preview.scopes:
        try:
            cidr = _canonical_cidr(parsed.subnet_cidr)
        except ValueError:
            results.append(
                CommitScopeResult(
                    subnet_cidr=parsed.subnet_cidr,
                    action_taken="failed",
                    error="unparseable subnet CIDR",
                )
            )
            continue
        action: ConflictAction = conflict_actions.get(cidr, "skip")
        try:
            async with entity_savepoint(db):
                result = await _commit_one_scope(
                    db,
                    parsed=parsed,
                    target_group_id=target_group_id,
                    ipam_space_id=ipam_space_id,
                    ipam_block_id=ipam_block_id,
                    source=preview.source,
                    action=action,
                    current_user=current_user,
                    now=now,
                    touched_subnets=touched_subnets,
                    enable=enable,
                )
        except Exception as exc:  # noqa: BLE001 — operator-facing error capture
            result = CommitScopeResult(
                subnet_cidr=cidr,
                action_taken="failed",
                error=_scope_error(exc),
            )
        results.append(result)
        if result.is_active is False and parsed.is_active:
            held_back += 1
    if held_back:
        warnings.append(
            f"{held_back} scope(s) were imported disabled, so SpatiumDDI does not serve "
            "them yet. Enable each one once the source server has stopped answering for "
            "it, or move it with the guided Windows cutover, which does both."
        )
    await recount_subnets_and_blocks(db, touched_subnets)
    # Every scope above has already committed, so this commits only the recount.
    # It must not ride on _commit_client_classes' commit: that one runs only
    # when a class is created, and an import without one would otherwise close
    # the session with the corrected counters rolled back.
    await db.commit()

    classes_created = await _commit_client_classes(
        db,
        preview=preview,
        target_group_id=target_group_id,
        source=preview.source,
        now=now,
        current_user=current_user,
        warnings=warnings,
    )

    return CommitResult(
        target_group_id=target_group_id,
        scopes=results,
        client_classes_created=classes_created,
        warnings=warnings,
    )
