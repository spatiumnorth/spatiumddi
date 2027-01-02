"""Source-agnostic commit pipeline for the DHCP configuration importer.

Takes a parsed :class:`ImportPreview` plus a per-scope strategy map and
writes the canonical IR to the DB, stamping ``import_source`` +
``imported_at`` on every row it creates. The Kea / Windows / ISC source
modules each emit the same IR; this module is the only place that
touches the DB so all three sources share IPAM linkage, conflict
handling, audit logging, and the per-scope savepoint commit pattern.

Each reservation also gets the IPAM address the static form would give it
(``upsert_ipam_for_static``, #6078). Unlike the form, the import does not
take over an address IPAM already records as something else: that row is
left as it is and named in the warnings (``_row_refusal``).

Per the issue spec, each scope commits independently — a failure on
scope N doesn't roll back scopes 1..N-1. A caller that follows a long commit
passes ``progress`` (#6152). The commit ledger we return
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

import bisect
import ipaddress
import uuid
from collections import Counter
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, Protocol

import structlog
from fastapi import HTTPException
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError, PendingRollbackError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.address_text import parse_address
from app.core.dns_names import validate_optional_hostname
from app.core.integrity_errors import unique_violation_constraint
from app.core.mac import canonicalize_mac
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dhcp import (
    DHCPClientClass,
    DHCPMACBlock,
    DHCPPhoneProfile,
    DHCPPhoneProfileScope,
    DHCPPool,
    DHCPPXEProfile,
    DHCPScope,
    DHCPServer,
    DHCPServerGroup,
    DHCPStaticAssignment,
)
from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.dhcp.class_refs import reserved_name_reason
from app.services.dhcp.kea_limits import order_client_classes
from app.services.dhcp.normalize import canonical_duid, distinct_client_id, norm_duid, norm_mac
from app.services.dhcp.option_spelling import group_drivers, group_raw_codes
from app.services.dhcp.option_validation import (
    canonical_domain_options,
    raw_code_keys,
    rekey_raw_options,
    validate_options,
)
from app.services.dhcp.static_ipam import (
    PlannedRow,
    keep_takeover_record,
    lock_reservation_rows,
    plan_scope_overwrite,
    remove_ipam_for_scope_statics,
    row_given_back,
    settle_planned_rows,
    takeover_record,
    upsert_ipam_for_static,
)
from app.services.dhcp.subnet_choice import choose_group_subnet
from app.services.import_savepoint import entity_savepoint
from app.services.integration_ownership import owning_integration
from app.services.ipam.address_create_rules import boundary_address_refusal
from app.services.ipam.holds import hold_overlap_detail
from app.services.ipam.resize import _total_ips
from app.services.ipam.subnet_placeholders import (
    GATEWAY_STATUS,
    add_boundary_rows,
    create_placeholder_rows,
    has_boundary_rows,
    subnet_kind_for,
)
from app.services.ipam.utilization import recount_subnets_and_blocks
from app.services.lock_order import lock_ipam_spaces, lock_reservation_gate, share_ipam_hold

from .canonical import (
    MAX_LEASE_SECONDS,
    SERVER_OPTIONS_NOTE,
    ConflictAction,
    ImportedClientClass,
    ImportedPool,
    ImportedReservation,
    ImportedScope,
    ImportPreview,
    ImportSource,
    ScopeConflict,
    bounded_lines,
    pd_problem,
    pool_problem,
)

logger = structlog.get_logger(__name__)

# Starts each preview line that says what a commit will do to IPAM. The commit
# gets the preview's warnings back with the plan and drops these: it reports
# what it did instead.
_FORECAST_PREFIX = "On commit: "
# Addresses named per scope before the rest are only counted.
_MAX_NAMED = 50
# Row statuses a reservation may take over, once its name and MAC agree.
_TAKEABLE_STATUSES = frozenset({"allocated", "static_dhcp", "dhcp", "discovered"})
# Reservations written between two progress reports.
_PROGRESS_EVERY = 100
# From this many reservations on, the preview says the scope will take long.
_LARGE_SCOPE = 500
# What recording a reservation may change on its address row (#6120).
_MIRRORED_FIELDS = frozenset({"status", "MAC", "DUID", "host name"})


class ImportProgress(Protocol):
    """What a commit tells whoever follows it (#6152)."""

    async def scope_started(self, index: int, cidr: str) -> None: ...

    async def holding(self, subnet_id: uuid.UUID, zone_ids: set[Any]) -> None:
        """The rows the scope being written may lock until it commits."""

    async def reservations_written(self, done: int) -> None: ...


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
    # #6152 — what the Overwrite deleted: the addresses (with their DNS
    # records) and the old scope's pools and reservations.
    addresses_removed: list[str] = field(default_factory=list)
    # Gone back to what they were before the reservation (#6786).
    addresses_returned: list[str] = field(default_factory=list)
    pools_removed: int = 0
    reservations_removed: int = 0
    addresses_freed: list[str] = field(default_factory=list)
    # #6197 — whether the written scope is enabled; None when none was written.
    is_active: bool | None = None
    # #7576 — MACs whose reservation an Overwrite removed or moved: taken off a
    # server SpatiumDDI writes itself.
    stale_macs: list[str] = field(default_factory=list)
    # What happened to the scope's IPAM addresses; joins the result's warnings.
    warnings: list[str] = field(default_factory=list)


@dataclass
class CommitResult:
    """Return shape from :func:`commit_import`. Mirrored 1:1 by the
    Pydantic ``CommitOut`` the API endpoint returns."""

    target_group_id: uuid.UUID
    scopes: list[CommitScopeResult]
    client_classes_created: int = 0
    mac_blocks_created: int = 0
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
    def total_addresses_removed(self) -> int:
        return sum(len(s.addresses_removed) for s in self.scopes)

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
                    f"{scope.subnet_cidr}: reservation {r.ip_address} "
                    f"({r.mac_address or r.duid}) imported with no hostname (source hostname {r.hostname!r}): {exc}"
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

    An address pool that overlaps an earlier one, and a delegated prefix that
    holds addresses of an address pool, are dropped too: Kea refuses the whole
    configuration of the server for either.
    """
    warnings: list[str] = []
    overlaps: list[str] = []
    for scope in scopes:
        kept: list[ImportedPool] = []
        # The address ranges kept so far, in order of their first address.
        ranges: list[tuple[int, int]] = []
        # The delegated prefixes kept so far, and every prefix that holds one:
        # two prefixes overlap only when one holds the other, and Kea refuses
        # the whole configuration for two pd-pools that do.
        prefixes: set[ipaddress.IPv6Network] = set()
        holders: set[ipaddress.IPv6Network] = set()
        for pool in scope.pools:
            if pool.pool_type == "pd":
                problem = pd_problem(pool.pd_prefix, pool.delegated_length, pool.excluded_prefix)
                if problem is None and scope.address_family != "ipv6":
                    problem = "address family does not match the subnet"
                if problem is None:
                    # As the pool form stores one.
                    net = ipaddress.IPv6Network(str(pool.pd_prefix))
                    above = [net.supernet(new_prefix=n) for n in range(net.prefixlen + 1)]
                    if net in holders or any(a in prefixes for a in above):
                        warnings.append(
                            f"{scope.subnet_cidr}: prefix delegation pool {pool.pd_prefix} "
                            "not imported: it overlaps another one of the scope"
                        )
                        continue
                    prefixes.add(net)
                    holders.update(above)
                    pool.start_ip = pool.end_ip = str(net.network_address)
                    kept.append(pool)
                    continue
                warnings.append(
                    f"{scope.subnet_cidr}: prefix delegation pool {pool.pd_prefix!r} "
                    f"not imported: {problem}"
                )
                continue
            pool.pd_prefix = pool.delegated_length = pool.excluded_prefix = None
            problem = pool_problem(pool.start_ip, pool.end_ip, scope.subnet_cidr)
            if problem is None:
                if pool.pool_type == "dynamic":
                    low = int(ipaddress.ip_address(pool.start_ip))
                    high = int(ipaddress.ip_address(pool.end_ip))
                    at = bisect.bisect_left(ranges, (low, high))
                    if (at and ranges[at - 1][1] >= low) or (
                        at < len(ranges) and ranges[at][0] <= high
                    ):
                        overlaps.append(
                            f"{scope.subnet_cidr}: pool {pool.start_ip} - {pool.end_ip} not "
                            "imported: it overlaps another pool of the scope."
                        )
                        continue
                    ranges.insert(at, (low, high))
                kept.append(pool)
            else:
                warnings.append(
                    f"{scope.subnet_cidr}: pool {pool.start_ip!r} - {pool.end_ip!r} "
                    f"not imported: {problem}"
                )
        scope.pools = []
        for pool in kept:
            if pool.pool_type == "pd":
                net = ipaddress.IPv6Network(str(pool.pd_prefix))
                first, last = int(net.network_address), int(net.broadcast_address)
                at = bisect.bisect_right(ranges, (last, last))
                if at and ranges[at - 1][1] >= first:
                    overlaps.append(
                        f"{scope.subnet_cidr}: prefix delegation pool {pool.pd_prefix} not "
                        "imported: it holds addresses of an address pool of the scope."
                    )
                    continue
            scope.pools.append(pool)
    return warnings + bounded_lines(overlaps)


async def leave_out_server_options(
    db: AsyncSession, preview: ImportPreview, *, target_group_id: uuid.UUID
) -> list[str]:
    """Take the source server's own options back out of the scopes when the
    target group is served by Windows only (#6987).

    A Windows server hands its own options to every scope itself. A copy on the
    scope would be written back to Windows as a scope option by the next save,
    and the sync, which reads scope options only, would remove it again. Runs on
    the preview and again on the commit; returns the line to show, once.
    """
    if await group_drivers(db, target_group_id) != {"windows_dhcp"}:
        return []
    left_out: set[str] = set()
    for scope in preview.scopes:
        for name in scope.server_options:
            scope.options.pop(name, None)
            left_out.add(name)
        scope.server_options = []
        scope.parse_warnings = [
            w for w in scope.parse_warnings if not w.startswith(SERVER_OPTIONS_NOTE)
        ]
    if not left_out:
        return []
    return [
        f"Not copied to the scopes, because the target group is served by Windows: "
        f"{', '.join(sorted(left_out))}. These are set in the source server's own options "
        "(Server Options), which Windows gives to every scope itself. If the target group's "
        "server is another one, set them in its Server Options."
    ]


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
        for p in scope.pools:
            warnings.extend(
                _drop_refused_options(
                    p.options,
                    address_family=scope.address_family,
                    owner=f"{scope.subnet_cidr}: pool {p.pd_prefix or p.start_ip}",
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


def _identity_problem(r: ImportedReservation, address_family: str) -> str | None:
    """Why the reservation names no client at all, or a DUID nobody has, else None.
    Spells the DUID as the form stores it (#3900)."""
    if address_family != "ipv6":
        r.duid = None  # identifies only a DHCPv6 client
    elif r.duid:
        try:
            r.duid = canonical_duid(r.duid)
        except ValueError:
            return "its DUID is not valid"
    if not r.mac_address:
        r.mac_address = None  # "" is not a MACADDR
        if not r.duid:
            return "it has no MAC address or DUID"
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
            problem = reservation_problem(r.ip_address, scope.subnet_cidr) or _identity_problem(
                r, scope.address_family
            )
            if problem is None:
                r.ip_address = str(ipaddress.ip_address(str(r.ip_address).strip()))
                kept.append(r)
            else:
                warnings.append(
                    f"{scope.subnet_cidr}: reservation {r.ip_address!r} "
                    f"({r.mac_address or r.duid}) not imported: {problem}"
                )
        scope.reservations = kept
    return warnings


def _client_key(mac: Any, duid: str | None) -> str:
    """One spelling of who a reservation is for: its DUID when it has one (what
    Kea matches it on), else its MAC."""
    return f"duid:{norm_duid(duid)}" if duid else norm_mac(str(mac))


def drop_duplicate_reservations(scopes: list[ImportedScope]) -> list[str]:
    """Keep the first reservation of each MAC and of each address (#6672).

    A scope holds one reservation per MAC and per IP, while ``dhcpd`` and Kea
    both take a second card on one address. Same contract as the other
    ``drop_*`` checks, and each one left out is named with what it collides
    with. Run after ``drop_invalid_reservations``, which spells each address
    one way.
    """
    warnings: list[str] = []
    for scope in scopes:
        by_client: dict[str, ImportedReservation] = {}
        by_ip: dict[str, ImportedReservation] = {}
        kept = []
        for r in scope.reservations:
            client = _client_key(r.mac_address, r.duid)
            named = f" ({r.hostname})" if r.hostname else ""
            if first := by_ip.get(r.ip_address):
                other = f" ({first.hostname})" if first.hostname else ""
                why = (
                    f"{r.ip_address} is already reserved for "
                    f"{first.mac_address or first.duid}{other}"
                )
            elif first := by_client.get(client):
                why = f"{r.mac_address or r.duid} already has the reservation {first.ip_address}"
            else:
                by_client[client] = by_ip[r.ip_address] = r
                kept.append(r)
                continue
            warnings.append(
                f"{scope.subnet_cidr}: reservation {r.ip_address} for "
                f"{r.mac_address or r.duid}{named} not imported: {why}, and a scope holds one "
                "reservation per MAC address (or DUID) and per IP address."
            )
        scope.reservations = kept
    return warnings


def drop_invalid_relays(scopes: list[ImportedScope]) -> list[str]:
    """Spell each relay address as the scope form stores it, and leave out what
    is not an address of the scope's family: Kea refuses its whole
    configuration for one. Same contract as the other ``drop_*`` checks."""
    warnings: list[str] = []
    for scope in scopes:
        version = 6 if scope.address_family == "ipv6" else 4
        kept: dict[str, None] = {}
        for raw in scope.relay_addresses:
            try:
                address = parse_address(str(raw).strip())
            except ValueError:
                address = None
            if address is None or address.version != version:
                warnings.append(
                    f"{scope.subnet_cidr}: relay address {str(raw)[:80]!r} not imported: "
                    f"not an IPv{version} address."
                )
            else:
                kept[str(address)] = None
        scope.relay_addresses = list(kept)
    return bounded_lines(warnings)


def fix_lease_times(scopes: list[ImportedScope]) -> list[str]:
    """Bring each scope's lease times into ``min <= lease <= max`` (#6674).

    The scope form refuses any other set, because Kea refuses its whole
    configuration for one. ``dhcpd`` takes it and holds the lease between the
    two limits, so that is what is stored: the lease capped by the maximum,
    then raised to the minimum. A value no column can hold, or a lease without
    end, becomes the importer's 86400 seconds (the lease) or no limit.
    """
    warnings: list[str] = []
    for scope in scopes:
        before = (scope.lease_time, scope.min_lease_time, scope.max_lease_time)
        lease, low, high = before
        if not 0 < lease <= MAX_LEASE_SECONDS:
            lease = 86400
        if low is not None and not 0 <= low <= MAX_LEASE_SECONDS:
            low = None
        if high is not None and not 0 < high <= MAX_LEASE_SECONDS:
            high = None
        if high is not None:
            lease = min(lease, high)
        if low is not None:
            lease = max(lease, low)
            if high is not None:
                high = max(high, low)
        if (lease, low, high) == before:
            continue
        scope.lease_time, scope.min_lease_time, scope.max_lease_time = lease, low, high
        warnings.append(
            f"{scope.subnet_cidr}: {_lease_text(*before)} cannot be stored (Kea refuses its "
            "whole configuration for lease times that are out of order or without end): "
            f"imported with {_lease_text(lease, low, high)}."
        )
    return warnings


def _for_what_was_written(warnings: list[str], results: list[CommitScopeResult]) -> list[str]:
    """The preview's lines as the result can say them: nothing was imported for
    a scope that was skipped or failed."""
    unwritten = tuple(
        f"{r.subnet_cidr}: " for r in results if r.action_taken in ("skipped", "failed")
    )
    if not unwritten:
        return warnings
    return [
        w.replace(": imported with a lease time of ", ": a scope this import writes gets ")
        for w in warnings
        if not (w.startswith(unwritten) and " imported with " in w)
    ]


def _lease_text(lease: int, low: int | None, high: int | None) -> str:
    parts = [f"lease {lease} s"]
    if low is not None:
        parts.append(f"minimum {low} s")
    if high is not None:
        parts.append(f"maximum {high} s")
    return ", ".join(parts)


# ── The scope's router (#6663) ───────────────────────────────────────

_OTHER_ROUTER_DESCRIPTION = "Router named by the imported DHCP scope"


def _routers(
    cidr: str, address_family: str, options: dict[str, Any]
) -> tuple[list[str], list[str]]:
    """The addresses the scope hands out as router, split into those IPAM can
    hold in the subnet and, per other one, why it cannot."""
    value = options.get("routers")
    if address_family != "ipv4" or not value:
        return [], []
    net = ipaddress.ip_network(cidr, strict=False)
    if subnet_kind_for(net) == "multicast":
        return [], []
    held: list[str] = []
    refused: list[str] = []
    for item in value if isinstance(value, list) else str(value).split(","):
        try:
            address = ipaddress.ip_address(str(item).strip())
        except ValueError:
            continue
        if address.version != net.version or address not in net:
            refused.append(f"{address} is outside {net}")
        elif has_boundary_rows(net) and address == net.network_address:
            refused.append(f"{address} is the subnet's network address")
        elif has_boundary_rows(net) and address == net.broadcast_address:
            refused.append(f"{address} is the subnet's broadcast address")
        elif str(address) not in held:
            held.append(str(address))
    return held, refused


async def _router_notes(
    db: AsyncSession,
    scope: ImportedScope,
    cidr: str,
    options: dict[str, Any],
    existing: Subnet | None,
) -> list[str]:
    """What the operator has to know about the scope's router. ``existing`` is
    the subnet the import links to and so does not change; None for one the
    import makes, which reserves the router itself."""
    held, refused = _routers(cidr, scope.address_family, options)
    notes = [
        f"{cidr}: the scope's router {why}, so IPAM records no gateway for it." for why in refused
    ]
    for address in held:
        ip = int(ipaddress.ip_address(address))
        for pool in scope.pools:
            if pool.pool_type == "dynamic" and (
                int(ipaddress.ip_address(pool.start_ip))
                <= ip
                <= int(ipaddress.ip_address(pool.end_ip))
            ):
                notes.append(
                    f"{cidr}: the scope's router {address} is inside the pool "
                    f"{pool.start_ip} - {pool.end_ip}, so the DHCP server can give it to a "
                    "client. Take the router out of the pool."
                )
    if existing is None or not held:
        return notes
    gateway = str(existing.gateway) if existing.gateway is not None else None
    reserved = {r.ip_address for r in scope.reservations}
    rows = {
        str(row.address): row.status
        for row in await db.scalars(
            select(IPAddress).where(IPAddress.subnet_id == existing.id, IPAddress.address.in_(held))
        )
    }
    free = [
        address
        for address in held
        if address != gateway
        and address not in reserved
        and rows.get(address, "available") == "available"
    ]
    if gateway in held and not free:
        return notes
    has = f"has the gateway {gateway}" if gateway else "has no gateway"
    note = (
        f"{cidr}: the scope hands out {', '.join(held)} as router, and the IPAM subnet "
        f"{has}. The import does not change an existing subnet."
    )
    if free:
        note += (
            f" IPAM has {', '.join(free)} as free, so Next available can give it to a host: "
            "set it as the subnet's gateway, or record it as reserved."
        )
    return [*notes, note]


async def describe_routers(
    db: AsyncSession,
    preview: ImportPreview,
    *,
    target_group_id: uuid.UUID,
    ipam_space_id: uuid.UUID | None,
) -> list[str]:
    """``_router_notes`` of each scope, as preview warnings. Read-only."""
    raw_codes = await group_raw_codes(db, target_group_id)
    out: list[str] = []
    for scope in preview.scopes:
        try:
            cidr = _canonical_cidr(scope.subnet_cidr)
        except ValueError:
            continue
        options, _ = rekey_raw_options(
            scope.options, raw_codes=raw_codes, address_family=scope.address_family
        )
        if not options.get("routers"):
            continue
        try:
            subnet = await _find_subnet(db, cidr, ipam_space_id, target_group_id)
        except _AmbiguousSubnet:
            continue
        out.extend(
            _FORECAST_PREFIX + note
            for note in await _router_notes(db, scope, cidr, options, subnet)
        )
    return out


# ── Client classes the group already has (#6672) ─────────────────────


def _same_rule(row: DHCPClientClass, cc: ImportedClientClass, raw_codes: Any) -> bool:
    family = cc.address_family or "ipv4"
    options, _ = rekey_raw_options(cc.options, raw_codes=raw_codes, address_family=family)
    return (
        (row.match_expression or "").strip() == (cc.match_expression or "").strip()
        and row.address_family == family
        and canonical_domain_options(row.options or {}) == canonical_domain_options(options)
    )


def _kept_class_warning(
    preview: ImportPreview, row: DHCPClientClass, cc: ImportedClientClass, same: bool
) -> str:
    if same:
        return (
            f"Client class '{cc.name}' was not imported: the server group already has "
            "it, with the same rule."
        )
    text = (
        f"Client class '{cc.name}' was not imported: the server group already has a class "
        "of that name with a different rule (match expression, address family or "
        f"options), and keeps it. Kept: {row.match_expression or '(none)'!s}. In the "
        f"file: {cc.match_expression or '(none)'!s}."
    )
    limited = [
        f"{pool.start_ip} - {pool.end_ip}"
        for scope in preview.scopes
        for pool in scope.pools
        if pool.class_restriction == cc.name
    ]
    if limited:
        more = f" and {len(limited) - _MAX_NAMED} more" if len(limited) > _MAX_NAMED else ""
        text += (
            f" Pools in this import that are limited to it follow the kept rule: "
            f"{', '.join(limited[:_MAX_NAMED])}{more}."
        )
    return text


async def _classes_by_name(
    db: AsyncSession, group_id: uuid.UUID, names: list[str]
) -> dict[str, DHCPClientClass]:
    if not names:
        return {}
    rows = await db.scalars(
        select(DHCPClientClass).where(
            DHCPClientClass.group_id == group_id, DHCPClientClass.name.in_(names)
        )
    )
    return {row.name: row for row in rows}


async def describe_client_classes(
    db: AsyncSession, preview: ImportPreview, *, target_group_id: uuid.UUID
) -> list[str]:
    """Mark each class whose name the target group already has, and name it in
    the preview's warnings (#6672). Read-only."""
    have = await _classes_by_name(
        db, target_group_id, [c.name for c in preview.client_classes if c.supported]
    )
    if not have:
        return []
    raw_codes = await group_raw_codes(db, target_group_id)
    out: list[str] = []
    for cc in preview.client_classes:
        row = have.get(cc.name) if cc.supported else None
        if row is None:
            continue
        same = _same_rule(row, cc, raw_codes)
        cc.existing = "same" if same else "different"
        out.append(_FORECAST_PREFIX + _kept_class_warning(preview, row, cc, same))
    return out


# ── Options the target group cannot serve (#6671) ────────────────────


async def describe_raw_options(
    db: AsyncSession, preview: ImportPreview, *, target_group_id: uuid.UUID
) -> list[str]:
    """Name, before the commit, each option of a Kea file or a Windows server
    that only its code names and that the target group's servers cannot be
    given. The commit drops them (``rekey_raw_options``). Read-only.

    A Windows server's own options (#6987) often hold such codes (44 and 46,
    WINS), and the preview shows them on each scope."""
    if preview.source not in ("kea", "windows_dhcp"):
        return []
    owners: list[tuple[str, str, dict[str, Any]]] = []
    for scope in preview.scopes:
        family = scope.address_family
        owners.append((scope.subnet_cidr, family, scope.options))
        owners.extend(
            (f"{scope.subnet_cidr}: pool {p.pd_prefix or p.start_ip}", family, p.options)
            for p in scope.pools
        )
        owners.extend(
            (f"{scope.subnet_cidr}: reservation {r.ip_address}", family, r.options)
            for r in scope.reservations
        )
    owners.extend(
        (f"client class {c.name!r}", c.address_family or "ipv4", c.options)
        for c in preview.client_classes
        if c.supported
    )
    if not any(raw_code_keys(options) for _, _, options in owners):
        return []
    raw_codes = await group_raw_codes(db, target_group_id)
    lines: list[str] = []
    for owner, family, options in owners:
        _, dropped = rekey_raw_options(options, raw_codes=raw_codes, address_family=family)
        if dropped:
            lines.append(
                f"{_FORECAST_PREFIX}{owner}: option(s) {_listed(dropped)} are not stored: no "
                "server in the target group can be given them by code."
            )
    return bounded_lines(lines)


# ── What an Overwrite does to the scope itself (#6677) ───────────────


def _overwrite_values(
    existing: DHCPScope,
    parsed: ImportedScope,
    options: dict[str, Any],
    *,
    source: ImportSource,
    take_state: bool,
) -> dict[str, Any]:
    """The columns an Overwrite writes: those the source states. Every other
    one keeps what the scope has, its phone profiles with it. The preview and
    the commit both ask here."""
    values: dict[str, Any] = {
        "address_family": parsed.address_family,
        "lease_time": parsed.lease_time,
        "options": canonical_domain_options(options),
    }
    if parsed.name:
        values["name"] = parsed.name
    if parsed.description:
        values["description"] = parsed.description
    if source == "windows_dhcp":
        # Windows has no minimum or maximum: they stay, unless the new lease
        # falls outside one, which Kea would refuse (#6674).
        if existing.min_lease_time is not None and existing.min_lease_time > parsed.lease_time:
            values["min_lease_time"] = None
        if existing.max_lease_time is not None and existing.max_lease_time < parsed.lease_time:
            values["max_lease_time"] = None
    else:
        values["min_lease_time"] = parsed.min_lease_time
        values["max_lease_time"] = parsed.max_lease_time
    if parsed.ddns_enabled is not None:
        values["ddns_enabled"] = parsed.ddns_enabled
    if parsed.relay_addresses:
        values["relay_addresses"] = list(parsed.relay_addresses)
    # A dhcpd.conf or Kea file has no word for a disabled scope.
    if take_state:
        values["is_active"] = parsed.is_active
    return values


def _listed(items: list[str]) -> str:
    more = f" and {len(items) - 10} more" if len(items) > 10 else ""
    return ", ".join(items[:10]) + more


def _option_text(value: Any) -> str:
    return ", ".join(str(v) for v in value) if isinstance(value, list) else str(value)


def _pool_key(pool: DHCPPool | ImportedPool) -> tuple[str, str, str, str]:
    """One spelling per range: the database compresses an IPv6 address, a file
    need not. A delegated-prefix pool is told apart by its prefix."""
    delegated = ""
    if pool.pool_type == "pd" and pool.pd_prefix:
        delegated = f"{ipaddress.ip_network(pool.pd_prefix)} by /{pool.delegated_length}"
    return (
        str(ipaddress.ip_address(str(pool.start_ip))),
        str(ipaddress.ip_address(str(pool.end_ip))),
        pool.pool_type or "dynamic",
        delegated,
    )


def _pool_text(pool: DHCPPool | ImportedPool) -> str:
    start, end, pool_type, delegated = _pool_key(pool)
    extra = [] if pool_type == "dynamic" else [pool_type]
    if pool.class_restriction:
        extra.append(f"class {pool.class_restriction}")
    text = delegated or f"{start} - {end}"
    return text + (f" ({', '.join(extra)})" if extra else "")


def _overwrite_changes(
    existing: DHCPScope, parsed: ImportedScope, values: dict[str, Any]
) -> list[str]:
    out: list[str] = []
    if values.get("is_active", existing.is_active) != existing.is_active:
        theirs = "enabled" if values["is_active"] else "disabled"
        out.append(f"The scope becomes {theirs}, as on the Windows server.")
    for column, label in (
        ("name", "Name"),
        ("description", "Description"),
        ("lease_time", "Lease time"),
        ("min_lease_time", "Minimum lease time"),
        ("max_lease_time", "Maximum lease time"),
        ("ddns_enabled", "DDNS flag"),
    ):
        old = getattr(existing, column)
        if column in values and values[column] != old:
            new = values[column]
            out.append(
                f"{label}: {'none' if old in (None, '') else old} becomes "
                f"{'none' if new in (None, '') else new}."
            )
    relays = values.get("relay_addresses")
    if relays is not None and relays != list(existing.relay_addresses or []):
        had = ", ".join(existing.relay_addresses or []) or "none"
        out.append(f"Relay agents: {had} becomes {', '.join(relays)}.")
    old_options = canonical_domain_options(existing.options or {})
    new_options = values["options"]
    removed = sorted(set(old_options) - set(new_options))
    added = sorted(set(new_options) - set(old_options))
    changed = sorted(
        key
        for key in set(old_options) & set(new_options)
        if _option_text(old_options[key]) != _option_text(new_options[key])
    )
    for label, keys in (("removed", removed), ("added", added), ("changed", changed)):
        if keys:
            out.append(f"Options {label}: {_listed(keys)}.")
    old_pools = {_pool_text(p) for p in existing.pools}
    new_pools = {_pool_text(p) for p in parsed.pools}
    if gone := sorted(old_pools - new_pools):
        out.append(f"Pools removed: {_listed(gone)}.")
    if new := sorted(new_pools - old_pools):
        out.append(f"Pools added: {_listed(new)}.")
    file_options = {_pool_key(p): p.options for p in parsed.pools if p.options}
    if reoptioned := sorted(
        _pool_text(p)
        for p in existing.pools
        if (options := file_options.get(_pool_key(p))) is not None
        and canonical_domain_options(p.options_override or {}) != canonical_domain_options(options)
    ):
        out.append(f"Pool options changed: {_listed(reoptioned)}.")
    old_res = {
        _reservation_key(st.ip_address, st.mac_address, st.duid): str(st.ip_address)
        for st in existing.statics
    }
    new_res = {
        _reservation_key(r.ip_address, r.mac_address, r.duid): r.ip_address
        for r in parsed.reservations
    }
    if gone := [ip for key, ip in old_res.items() if key not in new_res]:
        out.append(f"Reservations removed: {_listed(sorted(gone))}.")
    if new := [ip for key, ip in new_res.items() if key not in old_res]:
        out.append(f"Reservations added: {_listed(sorted(new))}.")
    in_file = {
        _reservation_key(r.ip_address, r.mac_address, r.duid): r for r in parsed.reservations
    }
    differs: list[str] = []
    for st in existing.statics:
        r = in_file.get(_reservation_key(st.ip_address, st.mac_address, st.duid))
        if r is None:
            continue
        what = [
            label
            for label, is_changed in (
                ("host name", (st.hostname or "") != (r.hostname or "")),
                (
                    "options",
                    canonical_domain_options(st.options_override or {})
                    != canonical_domain_options(r.options or {}),
                ),
            )
            if is_changed
        ]
        if what:
            differs.append(f"{r.ip_address} ({', '.join(what)})")
    if differs:
        out.append(f"Reservations changed: {_listed(sorted(differs))}.")
    return out


async def _overwrite_settings_kept(
    db: AsyncSession,
    existing: DHCPScope,
    parsed: ImportedScope,
    source: ImportSource,
    *,
    take_state: bool,
) -> list[str]:
    """The settings of the scope, away from their defaults, that stay."""
    out: list[str] = []
    state = "enabled" if existing.is_active else "disabled"
    if source == "windows_dhcp" and existing.is_active != parsed.is_active:
        # With ``take_state`` it is a change, and listed as one.
        if not take_state:
            theirs = "enabled" if parsed.is_active else "disabled"
            out.append(
                f"The scope stays {state}, unless 'Enable the imported scopes on commit' is "
                f"ticked: it is then {theirs}, as on the Windows server."
            )
    elif not existing.is_active:
        out.append("The scope stays disabled.")
    elif not parsed.is_active:
        out.append(
            "The scope stays enabled, although the file refuses its clients. Disable it if "
            "they should not be answered."
        )
    if existing.relay_addresses and not parsed.relay_addresses:
        out.append(f"Relay agents stay: {', '.join(existing.relay_addresses)}.")
    profiles = list(
        await db.scalars(
            select(DHCPPhoneProfile.name)
            .join(DHCPPhoneProfileScope, DHCPPhoneProfileScope.profile_id == DHCPPhoneProfile.id)
            .where(DHCPPhoneProfileScope.scope_id == existing.id)
            .order_by(DHCPPhoneProfile.name)
        )
    )
    if profiles:
        out.append(f"Phone profiles stay attached: {', '.join(profiles)}.")
    if existing.pxe_profile_id is not None:
        profile = await db.get(DHCPPXEProfile, existing.pxe_profile_id)
        if profile is not None:
            out.append(f"PXE profile stays: {profile.name}.")
    also = [
        label
        for label, is_set in (
            ("DDNS flag", existing.ddns_enabled and parsed.ddns_enabled is None),
            ("name", bool(existing.name) and not parsed.name),
            ("description", bool(existing.description) and not parsed.description),
            ("tags", bool(existing.tags)),
            ("router advertisements", existing.ra_enabled or existing.ra_mo_override),
            (
                "IPv6 address mode",
                existing.address_family == "ipv6" and existing.v6_address_mode != "stateful",
            ),
            (
                "lease cache",
                existing.lease_cache_threshold is not None
                or existing.lease_cache_max_age is not None,
            ),
            ("host name sync to IPAM", existing.hostname_to_ipam_sync != "on_lease"),
            ("dynamic-lease DNS drift tracking", not existing.dns_track_dynamic_leases),
        )
        if is_set
    ]
    if also:
        out.append(f"Also stay: {', '.join(also)}.")
    pools_again = {_pool_key(p): p.options for p in parsed.pools}
    if any(
        (
            p.name
            or p.lease_time_override is not None
            or (p.options_override and not pools_again.get(_pool_key(p)))
        )
        and _pool_key(p) in pools_again
        for p in existing.pools
    ):
        out.append("Pools the file states again keep their name, lease time and options.")
    reserved_again = {
        _reservation_key(r.ip_address, r.mac_address, r.duid) for r in parsed.reservations
    }
    if any(
        (st.description or st.tags)
        and _reservation_key(st.ip_address, st.mac_address, st.duid) in reserved_again
        for st in existing.statics
    ):
        out.append("Reservations the file states again keep their description and tags.")
    return out


def _canonical_cidr(raw: str) -> str:
    return str(ipaddress.ip_network(raw, strict=False))


def _is_deadlock(exc: BaseException) -> bool:
    """Whether ``exc`` comes of a deadlock (40P01). A step that swallowed it
    leaves a ``PendingRollbackError``, which carries no SQLSTATE: its cause is
    in its chain, or only named in its text."""
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if getattr(getattr(cur, "orig", None), "sqlstate", None) == "40P01":
            return True
        if isinstance(cur, PendingRollbackError) and "DeadlockDetectedError" in str(cur):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def _scope_error(exc: Exception) -> str:
    """Operator-facing reason a scope failed. A database error's own text
    (a driver error, a bind value SQLAlchemy could not process, or a session
    left to roll back) carries the SQL statement and bound values, so it never
    goes out."""
    if isinstance(exc, HTTPException):
        return str(exc.detail)
    if isinstance(exc, TimeoutError):
        # asyncpg's command timeout: its own text is empty.
        logger.warning("dhcp_import_scope_timeout")
        return (
            "the database did not answer in time: another change, such as a second "
            "import, was holding rows this scope writes. Nothing was written for this "
            "scope. Run the preview again to see what is there now."
        )
    if isinstance(exc, IntegrityError) and getattr(exc.orig, "sqlstate", None) == "23505":
        constraint = unique_violation_constraint(exc)
        logger.warning("dhcp_import_scope_unique", constraint=constraint)
        if constraint == "uq_dhcp_scope_group_subnet":
            return (
                "this server group already has a scope for this subnet: it was created "
                "while this import ran. Nothing was written for this scope. Run the "
                "preview again, then choose skip or overwrite."
            )
        return (
            "a row this scope writes already exists: it was created while this import "
            "ran. Nothing was written for this scope. Run the preview again."
        )
    if isinstance(exc, SQLAlchemyError):
        logger.warning("dhcp_import_scope_db_error", error=str(getattr(exc, "orig", exc)))
        if _is_deadlock(exc):
            return (
                "another change to the same data ran at the same moment; nothing was "
                "imported for this scope, run the import again"
            )
        return (
            "the database refused this scope's data (a value is not valid for its "
            "column); check the scope's pools, reservations and options"
        )
    return str(exc)


class _AmbiguousSubnet(Exception):
    """Several IP spaces hold the network and none is the target group's."""


async def _find_subnet(
    db: AsyncSession, cidr: str, space_id: uuid.UUID | None, group_id: uuid.UUID
) -> Subnet | None:
    """The IPAM subnet for ``cidr``. With no space picked and the network in
    several, the group's own (#6200); raises rather than guess."""
    stmt = select(Subnet).where(Subnet.network == cidr, Subnet.deleted_at.is_(None))
    if space_id is not None:
        stmt = stmt.where(Subnet.space_id == space_id)
    found = list((await db.execute(stmt)).scalars().all())
    if len(found) < 2:
        return found[0] if found else None
    scoped = set(
        (await db.execute(select(DHCPScope.subnet_id).where(DHCPScope.group_id == group_id)))
        .scalars()
        .all()
    )
    chosen = await choose_group_subnet(db, group_id, found, scoped)
    if chosen is None:
        raise _AmbiguousSubnet(
            f"{cidr} is in more than one IP space and none of them is this server group's. "
            "Pick an IP space, or assign the right subnet to the group."
        )
    return chosen


async def _hold_subnet(
    db: AsyncSession, cidr: str, space_id: uuid.UUID | None, group_id: uuid.UUID
) -> Subnet | None:
    """The subnet for ``cidr``, held to the end of this scope's transaction
    (#6396): a delete, split, merge or resize of it waits, then finds the scope
    that was written. ``None`` when there is none to hold.

    Raises ValueError when the subnet found was gone by the time it was held,
    so the scope is not written somewhere else without saying so."""
    if space_id is not None:
        await share_ipam_hold(db, [space_id])
        return await _find_subnet(db, cidr, space_id, group_id)
    found = await _find_subnet(db, cidr, None, group_id)
    if found is None:
        return None
    await share_ipam_hold(db, [found.space_id])
    held = await _find_subnet(db, cidr, found.space_id, group_id)
    if held is None or held.id != found.id:
        raise ValueError(
            f"the subnet {cidr} was deleted, merged, split or resized while the import ran. "
            "Nothing was imported for this scope; run the import again."
        )
    return held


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
        try:
            subnet = await _find_subnet(db, cidr, ipam_space_id, target_group_id)
        except _AmbiguousSubnet:
            continue  # nothing to show for it; the commit refuses the scope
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
                # is about to lose with ``overwrite`` (see DHCPScope.pools).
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


def _reservation_key(address: Any, mac: Any, duid: str | None = None) -> tuple[str, str]:
    return str(address), _client_key(mac, duid)


def _kept_statics(
    reservations: list[ImportedReservation], old: list[DHCPStaticAssignment]
) -> dict[tuple[str, str], uuid.UUID]:
    """The reservations of a scope being overwritten that the file makes again
    (same address and MAC). Their IPAM rows stay, so what hangs off them
    (aliases, descriptors, custom fields, links) survives the Overwrite."""
    again = {_reservation_key(r.ip_address, r.mac_address, r.duid) for r in reservations}
    return {
        key: st.id
        for st in old
        if (st.mac_address or st.duid)
        and (key := _reservation_key(st.ip_address, st.mac_address, st.duid)) in again
    }


@dataclass
class _OverwritePlan:
    """What an Overwrite does with each IPAM row of the old reservations.

    A row is in exactly one of: ``taken`` (the file's reservation takes it
    over), ``to_settle`` (the file has no reservation for it, and something
    hangs off it or another scope reserves the address,
    ``settle_planned_rows``) or neither (deleted, or given back where its
    reservation had taken it over). ``given_back`` are those of the last two
    that go back to what they were (#6786).
    """

    kept_statics: dict[tuple[str, str], uuid.UUID]
    plan: list[PlannedRow]
    # Row id -> (address, MAC) of the reservation in the file that takes it.
    taken: dict[uuid.UUID, tuple[str, str]]

    @property
    def to_settle(self) -> list[PlannedRow]:
        return [p for p in self.plan if p.fate != "remove" and p.row.id not in self.taken]

    @property
    def removed(self) -> list[PlannedRow]:
        return [
            p
            for p in self.plan
            if p.fate == "remove" and p.back is None and p.row.id not in self.taken
        ]

    @property
    def given_back(self) -> list[PlannedRow]:
        return [p for p in self.plan if p.back is not None and p.row.id not in self.taken]


async def _plan_overwrite(
    db: AsyncSession,
    scope_id: uuid.UUID,
    subnet_id: uuid.UUID,
    reservations: list[ImportedReservation],
    *,
    static_ids: Collection[uuid.UUID] | None = None,
) -> _OverwritePlan:
    """Decide it for the preview and the commit alike, each on the state it
    finds. Read-only. ``static_ids``, when given, are the old reservations to
    decide for.

    The file's reservation takes a row over when it makes the old reservation
    again (same address and MAC, #6078), or, under another MAC, when something
    hangs off the address (#6000), or the old reservation had taken it over or
    it is the gateway's (#6488, #6489): giving it back would have the import
    leave the address alone.
    """
    old = list(
        await db.scalars(
            select(DHCPStaticAssignment)
            .where(DHCPStaticAssignment.scope_id == scope_id)
            .execution_options(populate_existing=True)
        )
    )
    if static_ids is not None:
        old = [st for st in old if st.id in static_ids]
    kept_statics = _kept_statics(reservations, old)
    plan = await plan_scope_overwrite(
        db, scope_id, {r.ip_address for r in reservations}, static_ids=static_ids
    )
    again = {str(old_id): key for key, old_id in kept_statics.items()}
    by_ip = {
        r.ip_address: _reservation_key(r.ip_address, r.mac_address, r.duid) for r in reservations
    }
    taken: dict[uuid.UUID, tuple[str, str]] = {}
    for p in plan:
        key = again.get(p.row.static_assignment_id or "")
        if key is None and p.row.subnet_id == subnet_id:
            if p.fate == "reserve" or (p.fate == "remove" and p.back is not None):
                key = by_ip.get(str(p.row.address))
        if key is not None:
            taken[p.row.id] = key
    return _OverwritePlan(kept_statics, plan, taken)


async def _lock_overwrite(
    db: AsyncSession,
    subnet: Subnet,
    overwrite: _OverwritePlan,
    reservations: list[ImportedReservation],
) -> None:
    """Lock, before an Overwrite writes anything, its old address rows and then
    every zone its removals, imported addresses, settled rows and the rows it
    gives back may write. The caller has locked the rows before planning
    (``lock_reservation_rows``); a row linked since is locked here.

    Each of the three locks its own zones as it goes, which is not id order
    between them (``app.services.lock_order``)."""
    from app.services.lock_order import (  # noqa: PLC0415
        lock_address_rows,
        lock_zones_for_addresses,
    )

    rows = [p.row for p in overwrite.plan]
    await lock_address_rows(db, [row.id for row in rows])
    # Never added to the session: built only to be read.
    names = [(r.ip_address, r.hostname) for r in reservations]
    names += [(str(p.other[1].ip_address), p.other[1].hostname) for p in overwrite.plan if p.other]
    coming = [
        IPAddress(subnet_id=subnet.id, address=address, hostname=name or "", extra_zone_ids=[])
        for address, name in names
    ]
    coming += [row_given_back(p.row, p.back) for p in overwrite.given_back if p.back is not None]
    await lock_zones_for_addresses(
        db, publishing=[(subnet, row) for row in rows + coming], retracting=rows
    )


async def describe_overwrites(
    db: AsyncSession, preview: ImportPreview, *, keeps_state: bool = False
) -> None:
    """Fill each live conflict with what an Overwrite of it would do: to the
    addresses of the scope's reservations (#6000) and to the scope (#6677).
    The preview's account only: the commit plans again on the state it finds.
    Call after the ``drop_*`` checks, so only reservations the commit will
    store count as re-reserving. ``keeps_state``: the target group takes the
    source's enabled state (:func:`windows_group_keeps_state`).

    Both import routes and this take a superadmin, who reads every subnet."""
    reserved: dict[str, list[ImportedReservation]] = {}
    parsed_by_cidr: dict[str, ImportedScope] = {}
    for scope in preview.scopes:
        try:
            cidr = _canonical_cidr(scope.subnet_cidr)
        except ValueError:
            continue
        reserved.setdefault(cidr, []).extend(scope.reservations)
        parsed_by_cidr.setdefault(cidr, scope)
    for c in preview.conflicts:
        if c.existing_scope_id is None or c.existing_subnet_id is None or c.soft_deleted:
            continue
        overwrite = await _plan_overwrite(
            db,
            uuid.UUID(c.existing_scope_id),
            uuid.UUID(c.existing_subnet_id),
            reserved.get(c.subnet_cidr, []),
        )
        removed = {p.row.id for p in overwrite.removed}
        returned = {p.row.id for p in overwrite.given_back}
        freed = {p.row.id for p in overwrite.to_settle if p.fate == "free"} - returned
        c.overwrite_returns = [str(p.row.address) for p in overwrite.given_back]
        c.overwrite_removes = [str(p.row.address) for p in overwrite.plan if p.row.id in removed]
        c.overwrite_frees = [str(p.row.address) for p in overwrite.plan if p.row.id in freed]
        c.overwrite_keeps = [
            str(p.row.address) for p in overwrite.plan if p.row.id not in removed | freed | returned
        ]
        existing = await db.get(DHCPScope, uuid.UUID(c.existing_scope_id))
        parsed = parsed_by_cidr.get(c.subnet_cidr)
        if existing is None or parsed is None:
            continue
        options, _ = rekey_raw_options(
            parsed.options,
            raw_codes=await group_raw_codes(db, existing.group_id),
            address_family=parsed.address_family,
        )
        values = _overwrite_values(
            existing, parsed, options, source=preview.source, take_state=keeps_state
        )
        c.overwrite_changes = _overwrite_changes(existing, parsed, values)
        c.overwrite_settings_kept = await _overwrite_settings_kept(
            db, existing, parsed, preview.source, take_state=keeps_state
        )


def _row_refusal(
    subnet: Subnet,
    row: IPAddress | None,
    address: str,
    mac: str | None,
    hostname: str,
    duid: str | None = None,
) -> str | None:
    """Why the import leaves the IPAM address of a reservation alone, or None.

    ``upsert_ipam_for_static`` writes the reservation's name, MAC and status
    over whatever row is there. That is what an operator asks for when making
    one reservation, but not when importing a file, so a row that says
    something else about the address is kept.
    """
    boundary = boundary_address_refusal(subnet, address)
    if boundary is not None:
        return "it is the subnet's network or broadcast address"
    if row is None or (row.status == "available" and not row.static_assignment_id):
        return None
    owner = owning_integration(row)
    if owner is not None:
        return f"the {owner} integration manages it"
    # A lease mirror nobody has edited holds what a server reported.
    machine_written = row.user_modified_at is None
    if row.auto_from_lease and machine_written:
        return None
    if row.status not in _TAKEABLE_STATUSES:
        return f"IPAM records it with status {row.status!r}"
    if row.duid and norm_duid(row.duid) != norm_duid(duid or ""):
        return "IPAM records a DHCPv6 DUID on it"
    if row.mac_address and norm_mac(str(row.mac_address)) != norm_mac(mac or ""):
        return f"IPAM records MAC {row.mac_address} on it"
    name = (row.hostname or "").strip().rstrip(".")
    if name and name.lower() != hostname.lower():
        # A discovery sweep's name is what it read off the wire.
        if not (row.status == "discovered" and machine_written and hostname):
            return f"IPAM records host name {name!r} on it"
    return None


async def _rows_by_address(db: AsyncSession, subnet_id: uuid.UUID) -> dict[str, IPAddress]:
    res = await db.execute(select(IPAddress).where(IPAddress.subnet_id == subnet_id))
    return {str(row.address): row for row in res.scalars().all()}


def _mac_of(st: DHCPStaticAssignment) -> str | None:
    return str(st.mac_address) if st.mac_address else None


def _left_warnings(cidr: str, left: list[tuple[str, str]], *, prefix: str = "") -> list[str]:
    """Name each ``(address, reason)`` the import does not record in IPAM."""
    out = [
        f"{prefix}{cidr}: {address}: {reason}, so the IPAM address is left as it is. The "
        "reservation is imported and holds the address; editing the reservation makes "
        "IPAM follow it."
        for address, reason in left[:_MAX_NAMED]
    ]
    if len(left) > _MAX_NAMED:
        out.append(
            f"{prefix}{cidr}: {len(left) - _MAX_NAMED} more IPAM addresses are left as they are."
        )
    return out


def _duplicate_name_warnings(cidr: str, hostnames: list[str], *, prefix: str = "") -> list[str]:
    counts = Counter(h.lower() for h in hostnames if h)
    return [
        f"{prefix}{cidr}: host name {name!r} is on {n} reservations; each address gets "
        "a DNS record under that one name."
        for name, n in counts.most_common(_MAX_NAMED)
        if n > 1
    ]


async def describe_mirrors(
    db: AsyncSession,
    preview: ImportPreview,
    *,
    target_group_id: uuid.UUID,
    ipam_space_id: uuid.UUID | None,
) -> list[str]:
    """What a commit of ``preview`` will do to IPAM and DNS, one scope at a
    time, as preview warnings (#6078). Read-only. Call after the ``drop_*``
    checks, so only reservations the commit stores are counted."""
    from app.api.v1.ipam.router import _resolve_effective_zone  # noqa: PLC0415

    out: list[str] = []
    for scope in preview.scopes:
        reservations = scope.reservations
        if not reservations:
            continue
        try:
            cidr = _canonical_cidr(scope.subnet_cidr)
        except ValueError:
            continue
        try:
            subnet = await _find_subnet(db, cidr, ipam_space_id, target_group_id)
        except _AmbiguousSubnet as exc:
            out.append(f"{exc} Until then this scope is not imported.")
            continue
        rows: dict[str, IPAddress] = {}
        replaces = False
        taken: set[uuid.UUID] = set()
        zone_name: str | None = None
        if subnet is not None:
            rows = await _rows_by_address(db, subnet.id)
            existing = await _existing_scope(db, target_group_id, subnet.id, include_deleted=True)
            if existing is not None and existing.deleted_at is not None:
                continue  # the commit refuses to write over a scope in the Trash
            if existing is not None:
                # Overwrite removes some of the old reservations' rows before
                # it writes, and hands others to the new ones.
                replaces = True
                overwrite = await _plan_overwrite(db, existing.id, subnet.id, reservations)
                removed = {p.row.id for p in overwrite.removed}
                taken = set(overwrite.taken)
                rows = {a: r for a, r in rows.items() if r.id not in removed}
            zone_id = await _resolve_effective_zone(db, subnet)
            zone = await db.get(DNSZone, zone_id) if zone_id else None
            if zone is not None and zone.deleted_at is None:
                zone_name = zone.name.rstrip(".")
        probe = subnet or Subnet(network=cidr, kind="unicast")
        new = present = named = 0
        left: list[tuple[str, str]] = []
        for r in reservations:
            row = rows.get(r.ip_address)
            if row is not None and row.id in taken:
                reason = None  # handed to this reservation
            else:
                reason = _row_refusal(probe, row, r.ip_address, r.mac_address, r.hostname, r.duid)
            if reason is not None:
                left.append((r.ip_address, reason))
                continue
            new += row is None
            present += row is not None
            named += bool(r.hostname)
        if zone_name:
            dns = f"DNS records are published in {zone_name} for the {named} with a host name"
        elif subnet is None:
            dns = (
                f"DNS records are published for the {named} with a host name if the new "
                "subnet gets a DNS zone"
            )
        else:
            dns = "the subnet has no DNS zone, so no DNS records are published"
        line = (
            f"{_FORECAST_PREFIX}{cidr}: {new + present} reservation address(es) recorded in "
            f"IPAM ({new} new, {present} already there), {len(left)} left as they are; {dns}."
        )
        if replaces:
            line += " This applies only if you overwrite the existing scope."
        out.append(line)
        if new + present >= _LARGE_SCOPE:
            out.append(
                f"{_FORECAST_PREFIX}{cidr}: this is a large scope, so the commit can run "
                "for several minutes. Until it is written, changes in its subnet and its "
                "DNS zone, and in other subnets that use that zone, wait and are refused."
            )
        out.extend(_left_warnings(cidr, left, prefix=_FORECAST_PREFIX))
        out.extend(
            _duplicate_name_warnings(
                cidr, [r.hostname for r in reservations], prefix=_FORECAST_PREFIX
            )
        )
    return out


async def _mirror_statics(
    db: AsyncSession,
    scope: DHCPScope,
    subnet: Subnet,
    statics: list[DHCPStaticAssignment],
    *,
    cidr: str,
    user: User,
    audits: list[AuditLog],
    progress: ImportProgress | None = None,
    done_before: int = 0,
) -> tuple[dict[str, int], list[str]]:
    """Give the imported reservations their IPAM addresses, as the static form
    does (#6078). Returns the counts and the warnings that say what was done."""
    from app.api.v1.ipam.router import (  # noqa: PLC0415
        _batched_dns_ops,
        _resolve_effective_zone,
    )
    from app.services.dns.reverse_zone import (  # noqa: PLC0415
        ensure_reverse_zones_for_subnet,
    )
    from app.services.lock_order import (  # noqa: PLC0415
        lock_zone_rows,
        zone_ids_for_scope_statics,
    )

    counts = {"ipam_created": 0, "ipam_updated": 0, "ipam_left": 0, "dns_records": 0}
    if not statics:
        return counts, []
    rows = await _rows_by_address(db, subnet.id)
    left: list[tuple[str, str]] = []
    written: list[DHCPStaticAssignment] = []
    warnings: list[str] = []
    # The first publish would create a missing reverse zone, and that zone's
    # audit row would hold the chain lock for the rest of the scope. Create it
    # here and add its row with the others. A subnet spanning several reverse
    # zones takes the lock here all the same: each zone's flush writes the last row.
    if any(st.hostname for st in statics) and await _resolve_effective_zone(db, subnet):
        # The zones that exist are locked first: rows before the chain lock
        # (app.services.lock_order), whichever way the reverse zones go.
        await lock_zone_rows(db, await zone_ids_for_scope_statics(db, [statics[0].scope_id]))
        with db.no_autoflush:
            await ensure_reverse_zones_for_subnet(db, subnet, None)
        for pending in [o for o in db.new if isinstance(o, AuditLog)]:
            db.expunge(pending)
            audits.append(pending)
    # One op batch per zone, not one per address (#341).
    async with _batched_dns_ops(db):
        for index, st in enumerate(statics):
            if progress is not None and index and index % _PROGRESS_EVERY == 0:
                await progress.reservations_written(done_before + index)
            address = str(st.ip_address)
            row = rows.get(address)

            def _guard(
                found: IPAddress, st: DHCPStaticAssignment = st, address: str = address
            ) -> str | None:
                if found.static_assignment_id == str(st.id):
                    return None  # an Overwrite handed this row to the reservation
                return _row_refusal(subnet, found, address, _mac_of(st), st.hostname or "", st.duid)

            # The boundary rule needs no row; the rest is judged on the row as it
            # is now, which may be newer than ``rows``: a host recorded while a
            # long import ran is left alone like any other.
            reason = _row_refusal(subnet, None, address, _mac_of(st), st.hostname or "", st.duid)
            if reason is None:
                reason = await upsert_ipam_for_static(
                    db,
                    scope,
                    st,
                    # A reservation the import makes is a new one, also on an
                    # address that was already there: its DNS is published, as
                    # the preview says (#6421). Only a row an Overwrite handed
                    # to it is the old reservation's own.
                    action="create",
                    user=user,
                    warnings=warnings,
                    # The summary below counts these; a note per address would be
                    # thousands of lines on a large import.
                    asked=_MIRRORED_FIELDS,
                    audits=audits,
                    guard=_guard,
                )
            if reason is not None:
                left.append((address, reason))
                continue
            counts["ipam_created" if row is None else "ipam_updated"] += 1
            written.append(st)
    counts["ipam_left"] = len(left)
    if written:
        await db.flush()
        counts["dns_records"] = (
            await db.scalar(
                select(func.count())
                .select_from(DNSRecord)
                .where(
                    DNSRecord.ip_address_id.in_([st.ip_address_id for st in written]),
                    DNSRecord.auto_generated.is_(True),
                )
            )
            or 0
        )
    summary = (
        f"{cidr}: {len(written)} reservation address(es) recorded in IPAM "
        f"({counts['ipam_created']} new, {counts['ipam_updated']} already there), "
        f"{len(left)} left as they are; {counts['dns_records']} DNS record(s) published."
    )
    warnings = [
        summary,
        *warnings,
        *_left_warnings(cidr, left),
        *_duplicate_name_warnings(cidr, [st.hostname or "" for st in statics]),
    ]
    return counts, warnings


async def _create_subnet(
    db: AsyncSession,
    *,
    cidr: str,
    space_id: uuid.UUID,
    block_id: uuid.UUID,
    now: datetime,
    routers: Sequence[str] = (),
    reserved: Collection[str] = (),
    user_id: uuid.UUID | None = None,
) -> tuple[Subnet, IPAddress | None]:
    """Auto-create an IPAM subnet for an imported scope under the
    operator-chosen space + block. Validates containment + no overlap, and
    gives it the rows New Subnet does (#6663): network and broadcast, and the
    scope's first router as its gateway, reserved. A further router gets a
    reserved row too. An address the file reserves (``reserved``) gets none
    here: the reservation's row holds it. Without a router there is no
    gateway: none is made up.

    Returns the subnet and the new gateway row, whose PTR the caller publishes.
    """
    await lock_ipam_spaces(db, [space_id])  # #6273
    # Read again, not from the identity map: it may have been trashed or moved
    # while this waited for the lock.
    block = await db.get(IPBlock, block_id, populate_existing=True)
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

    gateway = routers[0] if routers else None
    gateway_row: IPAddress | None = None
    if gateway is not None and gateway not in reserved:
        _, gateway_row = await create_placeholder_rows(
            db, subnet, net, gateway=gateway, created_by_user_id=user_id
        )
    else:
        add_boundary_rows(db, subnet, net, created_by_user_id=user_id)
        subnet.gateway = gateway
    for address in routers[1:]:
        if address not in reserved:
            db.add(
                IPAddress(
                    subnet_id=subnet.id,
                    address=address,
                    status=GATEWAY_STATUS,
                    description=_OTHER_ROUTER_DESCRIPTION,
                    created_by_user_id=user_id,
                )
            )
    await db.flush()
    return subnet, gateway_row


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
        ddns_enabled=bool(parsed.ddns_enabled),
        ddns_hostname_policy=parsed.ddns_hostname_policy or "client",
        relay_addresses=list(parsed.relay_addresses),
        import_source=source,
        imported_at=now,
    )


async def _report_holding(
    db: AsyncSession,
    progress: ImportProgress,
    subnet: Subnet,
    scope_id: uuid.UUID | None,
) -> None:
    """Name the subnet, and the zones its names and ``scope_id``'s reservations
    are published in, to whoever follows the commit. Read-only."""
    from app.api.v1.ipam.router import _resolve_effective_zone  # noqa: PLC0415
    from app.services.lock_order import zone_ids_for_scope_statics  # noqa: PLC0415

    zones: set[Any] = set()
    if zone_id := await _resolve_effective_zone(db, subnet):
        zones.add(uuid.UUID(str(zone_id)))
    if scope_id is not None:
        zones |= await zone_ids_for_scope_statics(db, [scope_id])
    await progress.holding(subnet.id, zones)


async def _added_meanwhile(
    db: AsyncSession,
    scope: DHCPScope,
    cidr: str,
    statics: list[DHCPStaticAssignment],
    pools: list[DHCPPool],
) -> list[str]:
    """Name what was added to an overwritten scope while the commit ran, and is
    kept beside the file's ``statics`` and ``pools`` (#6829).

    Raises ValueError for a pool added so that overlaps one of the file's: no
    server takes that configuration."""
    from app.api.v1.dhcp.pools import _check_pool_overlap  # noqa: PLC0415

    added_pools = list(
        await db.scalars(
            select(DHCPPool).where(
                DHCPPool.scope_id == scope.id, DHCPPool.id.not_in([p.id for p in pools])
            )
        )
    )
    for pool in added_pools:
        if pool.pool_type != "pd" and await _check_pool_overlap(
            db,
            scope.id,
            str(pool.start_ip),
            str(pool.end_ip),
            exclude_id=pool.id,
            pool_type=pool.pool_type,
        ):
            raise ValueError(
                f"the pool {pool.start_ip}-{pool.end_ip} was added to this scope while this "
                "import ran, and it overlaps a pool of the file. Nothing was written for "
                "this scope. Run the preview again."
            )
    added = list(
        await db.scalars(
            select(DHCPStaticAssignment)
            .where(
                DHCPStaticAssignment.scope_id == scope.id,
                DHCPStaticAssignment.id.not_in([st.id for st in statics]),
            )
            .order_by(DHCPStaticAssignment.ip_address)
        )
    )
    names = [f"reservation {st.ip_address}" for st in added]
    names += [f"pool {p.start_ip}-{p.end_ip}" for p in added_pools]
    if not names:
        return []
    more = f" and {len(names) - _MAX_NAMED} more" if len(names) > _MAX_NAMED else ""
    return [
        f"{cidr}: added while this import ran, not from the file, and kept: "
        f"{', '.join(names[:_MAX_NAMED])}{more}."
    ]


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
    enable: bool,
    progress: ImportProgress | None = None,
    done_before: int = 0,
) -> CommitScopeResult:
    """Apply one parsed scope: resolve its IPAM subnet, honour the
    operator's skip/overwrite choice on an existing scope, then create
    the scope + pools + reservations. Caller wraps in try/except +
    rollback so a failed scope doesn't poison the next one."""
    cidr = _canonical_cidr(parsed.subnet_cidr)
    # #6208 — no pull of the group beside it, which would import a reservation
    # not committed yet. Shared: one added by hand meanwhile is kept and named
    # (#6829, ``lock_order``).
    await lock_reservation_gate(db, target_group_id, exclusive=False)

    try:
        subnet = await _hold_subnet(db, cidr, ipam_space_id, target_group_id)
    except _AmbiguousSubnet as exc:
        return CommitScopeResult(subnet_cidr=cidr, action_taken="failed", error=str(exc))
    subnet_created = False
    gateway_row: IPAddress | None = None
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
        subnet, gateway_row = await _create_subnet(
            db,
            cidr=cidr,
            space_id=ipam_space_id,
            block_id=ipam_block_id,
            now=now,
            routers=_routers(cidr, parsed.address_family, parsed.options)[0],
            reserved={r.ip_address for r in parsed.reservations},
            user_id=current_user.id,
        )
        subnet_created = True

    if progress is not None:
        await _report_holding(db, progress, subnet, None)

    # include_deleted so a soft-deleted scope (still holding the unique
    # slot) is handled via skip/overwrite rather than blowing up on the
    # constraint at flush time.
    existing = await _existing_scope(db, target_group_id, subnet.id, include_deleted=True)
    overwrote = False
    # #6197 — asked to enable, a scope takes the source's state. Otherwise a
    # new one is created disabled, and an overwritten one keeps the state it
    # has here: a re-import never takes a serving scope out of service.
    is_active = parsed.is_active if enable else False
    overwrite: _OverwritePlan | None = None
    records: dict[tuple[str, str], dict[str, Any]] = {}
    addresses_removed: list[str] = []
    addresses_returned: list[str] = []
    pools_removed = reservations_removed = 0
    stale_macs: list[str] = []
    # Subnets whose counters this scope moves (#3354).
    touched_subnets: set[uuid.UUID] = set()
    # The ``ip_address`` audit rows, added once every address is written:
    # adding one takes the platform-wide audit-chain lock until commit, and
    # every other audited write would wait out a large import.
    ip_audits: list[AuditLog] = []
    if existing is not None:
        if action == "skip":
            return CommitScopeResult(
                subnet_cidr=cidr,
                action_taken="skipped",
                subnet_id=str(subnet.id),
                subnet_created=subnet_created,
            )
        # Held to commit, and read again under the lock: the scope row stays,
        # so a second Overwrite of it that did not wait here would delete only
        # the pools it saw and add its own next to the first one's.
        existing = (
            await db.execute(
                select(DHCPScope)
                .where(DHCPScope.id == existing.id)
                .with_for_update(key_share=True)
                .execution_options(include_deleted=True, populate_existing=True)
            )
        ).scalar_one()
        if existing.deleted_at is not None:
            # A trashed scope is still restorable, and its reservations kept
            # their IPAM addresses; overwrite would purge both for good (#5815).
            return CommitScopeResult(
                subnet_cidr=cidr,
                action_taken="failed",
                subnet_id=str(subnet.id),
                subnet_created=subnet_created,
                error=(
                    f"The scope for {cidr} is in the Trash. Overwrite would delete its "
                    "pools, its reservations and their IP addresses for good. Restore it "
                    "from Trash (or empty it there) and re-run, or choose skip."
                ),
            )
        # overwrite — the (live) scope row stays; its pools + statics are
        # hard-deleted below and replaced by the file's.
        #
        # That delete is a bulk one, which runs no Python, so the reservations'
        # IPAM mirrors have to be removed here or the addresses are stranded at
        # ``status="static_dhcp"`` pointing at rows Postgres has dropped (#618).
        # Delete the mirror rows (not just free them) so the IPs fold back into
        # free gaps in the subnet view. The rows the new reservations take over, and
        # those something hangs off, stay (``_plan_overwrite``).
        reservations = parsed.reservations
        if progress is not None:
            await _report_holding(db, progress, subnet, existing.id)
        # Locked, then planned: a reservation deleted by hand in between gave
        # its address back, and the plan must read that (#6787).
        await lock_reservation_rows(
            db,
            list(
                await db.scalars(
                    select(DHCPStaticAssignment.id).where(
                        DHCPStaticAssignment.scope_id == existing.id
                    )
                )
            ),
            subnet.id,
            [r.ip_address for r in reservations],
        )
        # #6829 — the reservations this Overwrite replaces, read once and held:
        # the plan, the removals and the delete below are of these alone, so
        # one added since is kept and named. An edit of one of them waits
        # (#6828).
        old_static_ids = set(
            await db.scalars(
                select(DHCPStaticAssignment.id)
                .where(DHCPStaticAssignment.scope_id == existing.id)
                .order_by(DHCPStaticAssignment.id)
                .with_for_update()
                .execution_options(include_deleted=True)
            )
        )
        overwrite = await _plan_overwrite(
            db, existing.id, subnet.id, reservations, static_ids=old_static_ids
        )
        # Both collections as they are now, not as read before the lock.
        await db.refresh(existing, ["pools", "statics"])
        replaced_pools = list(existing.pools)
        replaced_statics = [st for st in existing.statics if st.id in old_static_ids]
        again = {_reservation_key(r.ip_address, r.mac_address, r.duid) for r in reservations}
        stale_macs = [
            str(st.mac_address)
            for st in replaced_statics
            if st.mac_address
            and _reservation_key(st.ip_address, st.mac_address, st.duid) not in again
        ]
        addresses_removed = [str(p.row.address) for p in overwrite.removed]
        pools_removed, reservations_removed = len(replaced_pools), len(replaced_statics)
        await _lock_overwrite(db, subnet, overwrite, reservations)
        await remove_ipam_for_scope_statics(
            db,
            existing.id,
            touched_subnets=touched_subnets,
            keep_bound=True,
            user=current_user,
            audits=ip_audits,
            only=old_static_ids,
            keep=set(overwrite.kept_statics.values()),
            # Another scope's reservation takes these: settled below (#6079).
            # The file's reservation takes the others, under whatever MAC.
            keep_rows={p.row.id for p in overwrite.plan if p.fate == "hand_over"}
            | set(overwrite.taken),
            hand_over=False,
        )
        # What the old reservations had taken over passes with the address
        # (#6488): read while they are still there.
        for planned in overwrite.plan:
            row_id = planned.row.id
            if row_id in overwrite.taken and (record := await takeover_record(db, planned.row)):
                records[overwrite.taken[row_id]] = record
        overwrote = True
    else:
        # #6208 — the addresses that already have a row, in id order and before
        # the reservations, as an address delete takes them (``lock_order``).
        await lock_reservation_rows(db, [], subnet.id, [r.ip_address for r in parsed.reservations])

    # What a pool or reservation the file states again had and no source has a
    # word for (#6677). Read before the rows go.
    old_pools: dict[tuple[str, str, str, str], DHCPPool] = {}
    old_statics: dict[tuple[str, str], DHCPStaticAssignment] = {}

    if overwrite is not None and existing is not None:
        old_pools = {_pool_key(p): p for p in replaced_pools}
        old_statics = {
            _reservation_key(st.ip_address, st.mac_address, st.duid): st for st in replaced_statics
        }
        # The scope row stays, so everything the source has no word for stays
        # with it: relay agents, phone and PXE profiles, a disabled state
        # (#6677). Its pools and reservations are the file's.
        values = _overwrite_values(
            existing,
            parsed,
            parsed.options,
            source=source,
            # ``enable`` is only true for Windows when the operator asked, or
            # the target is the Windows server's own group.
            take_state=source == "windows_dhcp" and enable,
        )
        await db.execute(delete(DHCPPool).where(DHCPPool.id.in_([p.id for p in replaced_pools])))
        await db.execute(
            delete(DHCPStaticAssignment).where(DHCPStaticAssignment.id.in_(old_static_ids))
        )
        await db.refresh(existing, ["pools", "statics"])
        for column, value in values.items():
            setattr(existing, column, value)
        existing.import_source = source
        existing.imported_at = now
        scope = existing
        is_active = scope.is_active
    else:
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

    pools_created = 0
    imported_pools: list[DHCPPool] = []
    for p in parsed.pools:
        was = old_pools.get(_pool_key(p))
        imported_pools.append(
            DHCPPool(
                scope_id=scope.id,
                name=p.name or (was.name if was else ""),
                lease_time_override=was.lease_time_override if was else None,
                options_override=(
                    canonical_domain_options(p.options)
                    if p.options
                    else (was.options_override if was else None)
                ),
                pd_prefix=p.pd_prefix,
                delegated_length=p.delegated_length,
                excluded_prefix=p.excluded_prefix,
                start_ip=p.start_ip,
                end_ip=p.end_ip,
                pool_type=p.pool_type or "dynamic",
                class_restriction=p.class_restriction,
                import_source=source,
                imported_at=now,
            )
        )
        pools_created += 1
    db.add_all(imported_pools)

    statics = [
        DHCPStaticAssignment(
            scope_id=scope.id,
            ip_address=r.ip_address,
            mac_address=r.mac_address,
            duid=r.duid,
            hostname=r.hostname or "",
            client_id=distinct_client_id(r.mac_address, r.client_id),
            options_override=canonical_domain_options(r.options) if r.options else None,
            import_source=source,
            imported_at=now,
        )
        for r in parsed.reservations
    ]
    for st in statics:
        if had := old_statics.get(_reservation_key(st.ip_address, st.mac_address, st.duid)):
            st.description, st.tags = had.description, dict(had.tags or {})
    db.add_all(statics)
    res_created = len(statics)
    await db.flush()
    # Rows the Overwrite hands to the new reservations: linked here, written
    # (and counted) with the rest by ``_mirror_statics``.
    if overwrite is not None:
        by_key = {_reservation_key(st.ip_address, st.mac_address, st.duid): st for st in statics}
        for ip_id, key in overwrite.taken.items():
            row = await db.get(IPAddress, ip_id)
            if row is not None:
                row.static_assignment_id = str(by_key[key].id)
                keep_takeover_record(by_key[key], records.get(key))
    if progress is not None:
        await _report_holding(db, progress, subnet, scope.id)
    if gateway_row is not None and statics:
        # The gateway's PTR and the reservations' names: their zones are
        # locked in one pass (``app.services.lock_order``).
        from app.services.lock_order import lock_zones_for_addresses  # noqa: PLC0415

        # Never added to the session: built only to be read.
        coming = [
            IPAddress(
                subnet_id=subnet.id,
                address=str(st.ip_address),
                hostname=st.hostname or "",
                extra_zone_ids=[],
            )
            for st in statics
        ]
        await lock_zones_for_addresses(
            db, publishing=[(subnet, row) for row in [gateway_row, *coming]]
        )
    ipam_counts, ipam_warnings = await _mirror_statics(
        db,
        scope,
        subnet,
        statics,
        cidr=cidr,
        user=current_user,
        audits=ip_audits,
        progress=progress,
        done_before=done_before,
    )
    if gateway_row is not None:
        # As New Subnet does (#1150), once the reverse zone the reservations
        # may have needed exists.
        from app.api.v1.ipam.router import _sync_dns_record  # noqa: PLC0415

        with db.no_autoflush:
            await _sync_dns_record(db, gateway_row, subnet, backfill_reverse_zone=False)
    router_notes = await _router_notes(
        db, parsed, cidr, parsed.options, None if subnet_created else subnet
    )
    addresses_kept: list[str] = []
    addresses_freed: list[str] = []
    if overwrite is not None:
        # After the imported addresses, so the scope's reverse zones exist
        # before this writes DNS; before the audit rows are added.
        settled, addresses_freed = await settle_planned_rows(
            db,
            overwrite.to_settle,
            scope,
            touched_subnets=touched_subnets,
            user=current_user,
            audits=ip_audits,
        )
        addresses_returned = [str(p.row.address) for p in overwrite.given_back]
        kept = set(settled) - set(addresses_returned)
        addresses_kept = [
            str(p.row.address)
            for p in overwrite.plan
            if p.row.id in overwrite.taken or str(p.row.address) in kept
        ]
    added_warnings = (
        await _added_meanwhile(db, scope, cidr, statics, imported_pools) if overwrote else []
    )
    db.add_all(ip_audits)
    # Link the subnet to the group so IPAM reflects DHCP ownership. Written
    # with the audit rows, so the chain lock is taken before the subnet row:
    # the order every recount takes (#3345).
    subnet.dhcp_server_group_id = target_group_id
    touched_subnets.add(subnet.id)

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
                "gateway": str(subnet.gateway) if subnet.gateway else None,
                "pools_created": pools_created,
                "reservations_created": res_created,
                "overwrote_existing": overwrote,
                "is_active": is_active,
                "addresses_kept": addresses_kept,
                "addresses_freed": addresses_freed,
                "addresses_removed": addresses_removed,
                "addresses_returned": addresses_returned,
                "pools_removed": pools_removed,
                "reservations_removed": reservations_removed,
                **ipam_counts,
            },
        )
    )
    # Recounted here, not after the commit: an allocation waiting on the subnet
    # takes its row the moment this commits, and a second transaction locking
    # it after the audit chain then deadlocks with that allocation.
    await recount_subnets_and_blocks(db, touched_subnets)
    await db.commit()
    await db.refresh(scope)

    return CommitScopeResult(
        subnet_cidr=cidr,
        action_taken="overwrote" if overwrote else "created",
        scope_id=str(scope.id),
        subnet_id=str(subnet.id),
        subnet_created=subnet_created,
        is_active=is_active,
        stale_macs=stale_macs,
        pools_created=pools_created,
        reservations_created=res_created,
        addresses_kept=addresses_kept,
        addresses_freed=addresses_freed,
        addresses_removed=addresses_removed,
        addresses_returned=addresses_returned,
        pools_removed=pools_removed,
        reservations_removed=reservations_removed,
        warnings=[*added_warnings, *router_notes, *ipam_warnings],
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
    raw_codes: Any,
) -> int:
    """Create the supported client classes group-wide, skipping any that
    already exist by name and any flagged unsupported (manual review). Each
    one skipped is named in ``warnings`` (#6672). Each class commits in its
    own savepoint.

    A class whose name is reserved (``reserved_name_reason``: Kea built-ins
    such as ``DROP``, Kea's own prefixes, and names SpatiumDDI generates) is
    never created, and the skip is reported in ``warnings``. The check sits
    here rather than only in the parsers because the commit takes the
    preview from the request body.
    """
    created = 0
    # #6543 / #6544 — the same rules the class API applies: a name, a test Kea
    # can parse, and ``member()`` calls that resolve without a circle.
    have = (
        await db.execute(
            select(
                DHCPClientClass.id,
                DHCPClientClass.name,
                DHCPClientClass.match_expression,
                DHCPClientClass.address_family,
                DHCPClientClass.created_at,
            ).where(DHCPClientClass.group_id == target_group_id)
        )
    ).all()
    taken = {row.name for row in have}
    incoming = [
        SimpleNamespace(
            id=i,
            name=cc.name,
            match_expression=cc.match_expression,
            address_family=cc.address_family,
            created_at=f"9999-{i:06d}",
        )
        for i, cc in enumerate(preview.client_classes)
        if cc.supported and cc.name not in taken and reserved_name_reason(cc.name) is None
    ]
    unloadable = dict(order_client_classes([*have, *incoming])[1])
    for cc in preview.client_classes:
        if not cc.supported:
            warnings.append(
                f"Client class '{cc.name}' was not imported. {cc.warning or ''}".strip()
            )
            continue
        if (reason := reserved_name_reason(cc.name)) is not None:
            warnings.append(f"Client class '{cc.name}' was not imported: {reason}.")
            continue
        if cc.name not in taken and (why := unloadable.get(cc.name)) is not None:
            warnings.append(
                f"Client class '{cc.name}' was not imported, because Kea would refuse the "
                f"whole configuration: {why.rstrip('.')}."
            )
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
                    same = _same_rule(existing, cc, raw_codes)
                    warnings.append(_kept_class_warning(preview, existing, cc, same))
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
            warnings.append(
                f"Client class '{cc.name}' was not imported: it could not be written "
                "(see the api log)."
            )
    return created


def _block_off(row: DHCPMACBlock) -> bool:
    """Whether a block is switched off or expired, so blocks nothing."""
    return not row.enabled or (row.expires_at is not None and row.expires_at <= datetime.now(UTC))


def _block_kept_warning(row: DHCPMACBlock) -> str:
    mac = str(row.mac_address)
    if _block_off(row):
        return (
            f"MAC block {mac} was not imported: the server group has a block for it that is "
            "switched off or expired, and keeps it, so this client is answered. Enable it under "
            "the group's MAC blocks."
        )
    return f"MAC block {mac} was not imported: the server group already blocks it."


async def describe_mac_blocks(
    db: AsyncSession, preview: ImportPreview, *, target_group_id: uuid.UUID
) -> list[str]:
    """Name each block the target group already has. Changes nothing in the
    database; a client whose block is off is marked on the preview, and the
    notes that say it will be blocked are corrected."""
    wanted = []
    for block in preview.mac_blocks:
        try:
            wanted.append(canonicalize_mac(block.mac_address))
        except ValueError:
            continue
    if not wanted:
        return []
    rows = await db.scalars(
        select(DHCPMACBlock).where(
            DHCPMACBlock.group_id == target_group_id, DHCPMACBlock.mac_address.in_(wanted)
        )
    )
    found = list(rows)
    off = {str(row.mac_address) for row in found if _block_off(row)}
    if off:
        _say_not_blocked(preview, off)
    return [_FORECAST_PREFIX + _block_kept_warning(row) for row in found]


# What the parsers write of a client they ask a MAC block for.
_SAYS_BLOCKED = (
    "server group's MAC blocklist",
    "imported as a MAC block",
    "imported as MAC blocks",
)


def _say_not_blocked(preview: ImportPreview, off: set[str]) -> None:
    """Mark the blocks in ``off``, and end each note that promises a block with
    the clients it does not hold for."""
    for block in preview.mac_blocks:
        try:
            block.kept_off = canonicalize_mac(block.mac_address) in off
        except ValueError:
            continue
    exception = (
        f" Not for {_listed(sorted(off))}: the group's block is switched off or expired and "
        "is kept, so that client is answered."
    )

    def fixed(line: str) -> str:
        if not any(words in line for words in _SAYS_BLOCKED):
            return line
        # A note about one client only: say it again, or leave it alone.
        first = line.split(" ", 1)[0]
        if "is refused by a reservation" in line and first != "...":
            if first not in off:
                return line
            return (
                f"{first} is refused by a reservation, but the group's block for it is "
                "switched off or expired and is kept, so that client is answered."
            )
        return line.rstrip(".") + "." + exception

    preview.warnings[:] = [fixed(line) for line in preview.warnings]
    for scope in preview.scopes:
        scope.parse_warnings[:] = [fixed(line) for line in scope.parse_warnings]
    for cc in preview.client_classes:
        if cc.warning:
            cc.warning = fixed(cc.warning)


async def _commit_mac_blocks(
    db: AsyncSession,
    *,
    preview: ImportPreview,
    target_group_id: uuid.UUID,
    current_user: User,
    warnings: list[str],
) -> int:
    """Block, group-wide, the clients the source refuses to answer. One the
    group has keeps its row and is named. Each commits in its own savepoint."""
    created = 0
    for block in preview.mac_blocks:
        try:
            mac = canonicalize_mac(block.mac_address)
        except ValueError:
            warnings.append(
                f"MAC block {block.mac_address!r} was not imported: it is not a MAC address."
            )
            continue
        try:
            async with entity_savepoint(db):
                existing = await db.scalar(
                    select(DHCPMACBlock).where(
                        DHCPMACBlock.group_id == target_group_id, DHCPMACBlock.mac_address == mac
                    )
                )
                if existing is not None:
                    warnings.append(_block_kept_warning(existing))
                    continue
                row = DHCPMACBlock(
                    group_id=target_group_id,
                    mac_address=mac,
                    reason="policy",
                    description=block.description or "",
                    enabled=True,
                    created_by_user_id=current_user.id,
                    updated_by_user_id=current_user.id,
                )
                db.add(row)
                await db.flush()
                db.add(
                    AuditLog(
                        user_id=current_user.id,
                        user_display_name=current_user.display_name,
                        auth_source=current_user.auth_source,
                        action="create",
                        resource_type="dhcp_mac_block",
                        resource_id=str(row.id),
                        resource_display=mac,
                        result="success",
                        new_value={"import_source": preview.source},
                    )
                )
                await db.commit()
                created += 1
        except Exception:  # noqa: BLE001 — one bad block shouldn't poison the rest
            logger.warning("dhcp_import.mac_block_failed", mac=mac, exc_info=True)
            warnings.append(
                f"MAC block {mac} was not imported: it could not be written (see the api log)."
            )
    return created


async def windows_group_keeps_state(
    db: AsyncSession, target_group_id: uuid.UUID, source_server_id: uuid.UUID | None
) -> bool:
    """Whether a Windows import into this group must keep each scope's state.

    In the group the source server is in, the stored state is what the next
    save of the scope writes to that server. Stored disabled while Windows
    serves it, a change of the lease time would switch the scope off there.

    Any other group is not that case, one of Windows servers included: there
    the next save creates the scope on a second server, and enabled it would
    hand out the addresses the source still does. A plan that does not name its
    source is taken as the group's own when the group has Windows servers only.
    """
    rows = (
        await db.execute(
            select(DHCPServer.id, DHCPServer.driver).where(
                DHCPServer.server_group_id == target_group_id
            )
        )
    ).all()
    windows = {server_id for server_id, driver in rows if driver == "windows_dhcp"}
    if source_server_id is not None:
        return source_server_id in windows
    return bool(windows) and len(windows) == len(rows)


async def commit_import(
    db: AsyncSession,
    *,
    preview: ImportPreview,
    target_group_id: uuid.UUID,
    ipam_space_id: uuid.UUID | None,
    ipam_block_id: uuid.UUID | None,
    conflict_actions: dict[str, ConflictAction],
    current_user: User,
    progress: ImportProgress | None = None,
    enable_scopes: bool | None = None,
) -> CommitResult:
    """Apply ``preview`` to the DB inside per-scope savepoints.

    ``conflict_actions`` is keyed by the scope's canonical CIDR.
    Scopes the operator left untouched default to ``skip`` on conflict
    (don't trample an existing scope) and plain-create otherwise.

    ``enable_scopes`` (#6197): whether imported scopes are enabled as the
    source has them. An overwritten scope keeps its state unless this is true
    and the source is Windows, which alone has one (#6677). None picks by
    source: a Windows DHCP server is read live and is still serving, so its
    scopes are created disabled; a Kea or ISC file keeps each scope's own
    state. A Windows server imported into its own group keeps the state Windows
    has, whatever is asked (:func:`windows_group_keeps_state`)."""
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
    warnings = [w for w in preview.warnings if not w.startswith(_FORECAST_PREFIX)]
    warnings.extend(await leave_out_server_options(db, preview, target_group_id=target_group_id))
    # Reservations first, so a dropped one is not also named for its hostname.
    warnings.extend(drop_invalid_reservations(preview.scopes))
    warnings.extend(drop_duplicate_reservations(preview.scopes))
    warnings.extend(drop_unservable_hostnames(preview.scopes))
    warnings.extend(drop_invalid_pools(preview.scopes))
    warnings.extend(fix_lease_times(preview.scopes))
    warnings.extend(drop_invalid_relays(preview.scopes))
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
        for pool in parsed.pools:
            if not pool.options:
                continue
            pool.options, dropped = rekey_raw_options(
                pool.options, raw_codes=raw_codes, address_family=parsed.address_family
            )
            if dropped:
                warnings.append(
                    f"{parsed.subnet_cidr}: pool {pool.pd_prefix or pool.start_ip}: dropped "
                    f"raw option(s) {', '.join(dropped)}, which no server in the target group "
                    "can serve"
                )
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

    enable = preview.source != "windows_dhcp" if enable_scopes is None else enable_scopes
    if (
        not enable
        and preview.source == "windows_dhcp"
        and await windows_group_keeps_state(db, target_group_id, preview.source_server_id)
    ):
        enable = True
        if enable_scopes is False:
            warnings.append(
                "The target group holds the Windows DHCP server, so each scope was imported "
                "enabled or disabled as Windows has it. Stored as disabled, the next change "
                "of a scope would switch it off on Windows."
            )
    held_back = 0
    done = 0
    for index, parsed in enumerate(preview.scopes):
        done_before = done
        done += len(parsed.reservations)
        if progress is not None:
            await progress.reservations_written(done_before)
            await progress.scope_started(index, parsed.subnet_cidr)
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
                    progress=progress,
                    done_before=done_before,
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
        warnings.extend(result.warnings)
    if progress is not None:
        await progress.reservations_written(done)
    warnings = _for_what_was_written(warnings, results)
    if held_back:
        # The guided cutover takes Windows servers only.
        cutover = (
            ", or move it with the guided Windows cutover, which does both"
            if preview.source == "windows_dhcp"
            else ""
        )
        warnings.append(
            f"{held_back} scope(s) were imported disabled, so SpatiumDDI does not serve "
            "them yet. Enable each one once the source server has stopped answering for "
            f"it{cutover}."
        )
    classes_created = await _commit_client_classes(
        db,
        preview=preview,
        target_group_id=target_group_id,
        source=preview.source,
        now=now,
        current_user=current_user,
        warnings=warnings,
        raw_codes=raw_codes,
    )

    blocks_created = await _commit_mac_blocks(
        db,
        preview=preview,
        target_group_id=target_group_id,
        current_user=current_user,
        warnings=warnings,
    )

    return CommitResult(
        target_group_id=target_group_id,
        scopes=results,
        client_classes_created=classes_created,
        mac_blocks_created=blocks_created,
        warnings=warnings,
    )
