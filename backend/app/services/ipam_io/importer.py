"""Import preview + commit for IPAM resources.

The importer accepts a :class:`ParsedPayload` (see :mod:`.parser`) plus a
target IP space (either by id or name). Subnets are matched to existing
rows by ``(space_id, network)`` — where the network is canonicalised via
``ipaddress.ip_network(..., strict=False)``.

Conflict resolution strategies:

- ``skip``       — ignore rows that already exist; still create new ones
- ``overwrite``  — update existing rows in place
- ``fail``       — raise 409 if any conflict is detected (default)

Parent block detection: for each subnet, if the row did not specify
``block`` / ``block_network``, the importer picks the smallest existing
block in the space whose CIDR contains the subnet. If none is found and
the strategy is not ``fail``, a block matching the subnet's own CIDR is
auto-created as a parent (because subnets require ``block_id``).
"""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from bisect import bisect_left, bisect_right, insort
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

import structlog
from fastapi import HTTPException, status
from sqlalchemy import select, tuple_
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_wake import collect_wake
from app.core.dns_names import same_dns_name, validate_fqdn, validate_hostname
from app.models.audit import AuditLog
from app.models.dns import DNSZone
from app.models.ipam import (
    IP_STATUSES,
    CustomFieldDefinition,
    IPAddress,
    IPBlock,
    IPSpace,
    Subnet,
)
from app.services.audit_chain import lock_audit_chain
from app.services.dhcp.agent_wake_targets import dhcp_group_channels_for_subnets
from app.services.dhcp.normalize import canonical_duid
from app.services.dhcp.sync_notes import AddressState, address_state
from app.services.icons import validate_icon
from app.services.import_savepoint import entity_savepoint
from app.services.integration_ownership import MIRROR_STATUSES
from app.services.ipam.address_create_rules import (
    assert_subnet_takes_addresses,
    boundary_address_refusal,
)
from app.services.ipam.holds import hold_overlap_detail
from app.services.ipam.name_collisions import PlannedName, planned_name_warnings
from app.services.ipam.operator_edit import (
    edit_snapshot,
    freed_while_mirrored,
    stamp_operator_edit,
)
from app.services.ipam.resize import _total_ips
from app.services.ipam.subnet_placeholders import (
    add_gateway_row,
    address_delete_audit,
    boundary_rows,
    create_placeholder_rows,
    find_untouched_gateway_row,
    gateway_target_problem,
    has_boundary_rows,
    holds_placeholder_rows,
    lock_if_still_there,
    subnet_kind_for,
    untouched_gateway_row,
)
from app.services.ipam_io.parser import ParsedPayload
from app.services.lock_order import (
    lock_address_rows,
    lock_ipam_spaces,
    lock_zones_for_addresses,
    require_live_target,
)
from app.services.tenancy import find_space_by_name, session_scope

logger = structlog.get_logger(__name__)

Strategy = Literal["skip", "overwrite", "fail"]


# ── Data classes ───────────────────────────────────────────────────────────────


@dataclass
class DiffRow:
    kind: str  # "subnet" | "block" | "address"
    action: str  # "create" | "update" | "conflict" | "skip"
    network: str
    name: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    reason: str | None = None


@dataclass
class ImportPreview:
    space_id: str
    space_name: str
    creates: list[DiffRow] = field(default_factory=list)
    updates: list[DiffRow] = field(default_factory=list)
    conflicts: list[DiffRow] = field(default_factory=list)
    errors: list[DiffRow] = field(default_factory=list)
    # Exporter-computed columns present in the upload and ignored (#4289).
    skipped_columns: list[str] = field(default_factory=list)
    # #6229 — address rows whose name another address, or another row of the
    # file, already has. A warning only: the commit writes them.
    name_warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "space_id": self.space_id,
            "skipped_columns": self.skipped_columns,
            "name_warnings": self.name_warnings,
            "space_name": self.space_name,
            "summary": {
                "creates": len(self.creates),
                "updates": len(self.updates),
                "conflicts": len(self.conflicts),
                "errors": len(self.errors),
            },
            "creates": [row.__dict__ for row in self.creates],
            "updates": [row.__dict__ for row in self.updates],
            "conflicts": [row.__dict__ for row in self.conflicts],
            "errors": [row.__dict__ for row in self.errors],
        }


@dataclass
class ImportResult:
    space_id: str
    created_subnets: int = 0
    updated_subnets: int = 0
    skipped: int = 0
    auto_created_blocks: int = 0
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__


# ── Helpers ────────────────────────────────────────────────────────────────────


def _refuse_duplicate_headers(payload: ParsedPayload) -> None:
    """422 a file whose header names a column twice (#5617): the second silently
    won, so the commit would write something the file does not say. The previews
    report the same text as an error row."""
    if payload.duplicate_headers:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="; ".join(payload.duplicate_headers),
        )


def _duplicate_header_errors(payload: ParsedPayload, kind: str) -> list[DiffRow]:
    return [
        DiffRow(kind=kind, action="error", network="", reason=msg)
        for msg in payload.duplicate_headers
    ]


def _subnet_tags(row: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """A subnet row's tags as a dict, or the row error for a cell that is not a
    JSON object. The one check the preview and the commit share (#5616)."""
    tags = row.get("tags")
    if tags is None:
        return {}, None
    if not isinstance(tags, dict):
        return {}, "tags must be a JSON object"
    return tags, None


# The statuses Subnet create / edit accept over REST (#5832).
_VALID_SUBNET_STATUSES = frozenset({"active", "deprecated", "reserved", "quarantine"})


def _subnet_status_domain(row: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
    """A subnet row's ``(status, domain_name, error)``. A blank or missing cell is
    ``None`` (keep the default / current value); both are validated as the API
    does. The one check the preview and the commit share (#5832)."""
    raw_status = row.get("status")
    status_val = str(raw_status).strip().lower() if raw_status not in (None, "") else None
    if status_val is not None and status_val not in _VALID_SUBNET_STATUSES:
        return (
            None,
            None,
            f"status must be one of: {', '.join(sorted(_VALID_SUBNET_STATUSES))}",
        )
    raw_domain = row.get("domain_name")
    domain = str(raw_domain).strip() if raw_domain not in (None, "") else None
    if domain:
        try:
            domain = validate_fqdn(domain, field="domain_name")
        except ValueError as exc:
            return None, None, str(exc)
    return status_val, domain or None, None


def _subnet_dns_servers(row: dict[str, Any]) -> tuple[list[str] | None, str | None]:
    """A subnet row's ``(dns_servers, error)``: a list (JSON) or comma-separated
    text (CSV / XLSX). A blank or missing cell is ``None`` (keep the current
    value). Held to what the API holds them to, no more, so that whatever a
    subnet stores comes back from its export (#7218)."""
    raw = row.get("dns_servers")
    if raw in (None, "", []):
        return None, None
    items = raw if isinstance(raw, list) else re.split(r"[,;\s]+", str(raw))
    servers = [text for item in items if (text := str(item).strip())]
    for text in servers:
        # These reach router advertisements as written.
        if "%" in text:
            return None, f"dns_servers: {text!r}: a zone index (%...) is not accepted here"
    return servers or None, None


def _canon_network(value: str) -> str:
    return str(ipaddress.ip_network(value, strict=False))


async def _resolve_space(
    db: AsyncSession,
    space_id: uuid.UUID | None,
    space_name: str | None,
) -> IPSpace:
    if space_id:
        space = await db.get(IPSpace, space_id)
        if space is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Target IP space not found",
            )
        return space
    if space_name:
        space = await find_space_by_name(db, space_name)
        if space is not None:
            return space
    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        detail="Import requires a target space_id (or an existing space_name)",
    )


async def _load_existing_blocks(db: AsyncSession, space_id: uuid.UUID) -> list[IPBlock]:
    result = await db.execute(select(IPBlock).where(IPBlock.space_id == space_id))
    return list(result.scalars().all())


async def _load_existing_subnets(db: AsyncSession, space_id: uuid.UUID) -> dict[str, Subnet]:
    result = await db.execute(select(Subnet).where(Subnet.space_id == space_id))
    return {str(s.network): s for s in result.scalars().all()}


_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class _NetworkIndex:
    """A space's subnets or blocks, looked up by range instead of walked (#6313).

    Built once per run and added to as the file is read, so a row costs the
    same however many rows the space holds. The answers are those of a walk in
    the order the networks were added.
    """

    def __init__(self, entries: Iterable[tuple[_Network, Any]] = ()) -> None:
        self._nets: list[_Network] = []
        self._items: list[Any] = []
        # (version, first address, prefix length) -> the first position holding it.
        self._exact: dict[tuple[int, int, int], int] = {}
        # Per version, (first address, prefix length, position), sorted.
        self._starts: dict[int, list[tuple[int, int, int]]] = {4: [], 6: []}
        for net, item in entries:
            self._remember(net, item)
        for starts in self._starts.values():
            starts.sort()

    def _remember(self, net: _Network, item: Any) -> tuple[int, int, int] | None:
        first = int(net.network_address)
        key = (net.version, first, net.prefixlen)
        if key in self._exact:
            return None
        pos = self._exact[key] = len(self._nets)
        self._nets.append(net)
        self._items.append(item)
        entry = (first, net.prefixlen, pos)
        self._starts[net.version].append(entry)
        return entry

    def add(self, net: _Network, item: Any = None) -> None:
        if self._remember(net, item) is not None:
            starts = self._starts[net.version]
            insort(starts, starts.pop())

    def _containing(self, net: _Network, longest: int) -> Iterator[int]:
        """Positions of the networks holding ``net`` with a prefix of at most
        ``longest``, most specific first."""
        first, bits = int(net.network_address), net.max_prefixlen
        for prefixlen in range(longest, -1, -1):
            host = bits - prefixlen
            pos = self._exact.get((net.version, first >> host << host, prefixlen))
            if pos is not None:
                yield pos

    def first_overlap(self, net: _Network) -> _Network | None:
        """The first network added that overlaps ``net`` but is not identical.

        The importer keys existing subnets/blocks by exact canonical CIDR, so
        exact matches are handled separately (skip/overwrite/fail). This catches
        the *partial/containment* overlaps that the exact-match dict misses —
        e.g. importing 10.0.0.0/23 into a space that already holds 10.0.0.0/24,
        which the subnet model has no DB constraint to reject (#495).
        """
        found = list(self._containing(net, net.prefixlen - 1))
        starts = self._starts[net.version]
        low = bisect_left(starts, (int(net.network_address),))
        high = bisect_right(starts, (int(net.broadcast_address), net.max_prefixlen + 1))
        found.extend(pos for _first, plen, pos in starts[low:high] if plen > net.prefixlen)
        return self._nets[min(found)] if found else None

    def parent(self, net: _Network) -> Any:
        """The item of the most specific network containing ``net``, or None."""
        pos = next(self._containing(net, net.prefixlen), None)
        return None if pos is None else self._items[pos]


def _subnet_index(networks: Iterable[str]) -> _NetworkIndex:
    return _NetworkIndex((ipaddress.ip_network(n, strict=False), None) for n in networks)


def _block_index(blocks: list[IPBlock]) -> _NetworkIndex:
    return _NetworkIndex((ipaddress.ip_network(str(b.network), strict=False), b) for b in blocks)


def _subnet_gateway(
    canonical: str, gateway: Any, net: ipaddress.IPv4Network | ipaddress.IPv6Network, kind: str
) -> tuple[str | None, str | None]:
    """``(normalised gateway, error)`` for an imported subnet's gateway, by the
    rule New Subnet applies. Shared by preview and commit so the preview names
    the row commit refuses (#495). The gateway must be an address inside the
    subnet (#504), and not the network / broadcast address the subnet's own
    rows hold (#2979), which a gateway row would collide with."""
    if gateway is None:
        return None, None
    try:
        gw_addr = ipaddress.ip_address(str(gateway).strip())
    except ValueError:
        return None, f"{canonical}: invalid gateway {gateway!r}"
    if gw_addr not in net:
        return None, f"{canonical}: gateway {gateway} is not within the subnet"
    if gw_addr in {ipaddress.ip_address(a) for a, _s, _d in boundary_rows(net, kind)}:
        return None, f"{canonical}: gateway {gateway} is the subnet's network or broadcast address"
    return str(gw_addr), None


def _gateway_moves(existing: Subnet, gateway: str | None) -> bool:
    """``overwrite`` changes ``existing``'s stored gateway (a blank cell keeps it)."""
    if not gateway:
        return False
    if existing.gateway is None:
        return True
    return ipaddress.ip_address(str(existing.gateway)) != ipaddress.ip_address(gateway)


async def _overwrite_gateway_problem(
    db: AsyncSession, existing: Subnet, canonical: str, gateway: str | None
) -> str | None:
    """Why ``overwrite`` cannot move ``existing``'s gateway onto ``gateway``, as
    Edit Subnet refuses it (#3317): a host, a lease or a discovered row already
    holds the address. Shared by preview and commit (#495)."""
    if gateway is None or not _gateway_moves(existing, gateway):
        return None
    if not await holds_placeholder_rows(db, existing):
        return None
    problem = await gateway_target_problem(db, existing, gateway)
    return f"{canonical}: {problem}" if problem else None


# ── Preview ────────────────────────────────────────────────────────────────────


async def _coerce_multi_select_cells(db: AsyncSession, payload: ParsedPayload) -> None:
    """Read a ``multi_select`` custom field's cell back into a list (#4282).

    The exporter writes a list custom field to CSV / XLSX as compact JSON text.
    The importer does not otherwise validate custom fields against their
    definitions (an undefined key is stored as given, text stays text), so only
    a field whose definition is ``multi_select`` has a text cell starting with
    ``[`` parsed back; a ``text`` field holding ``[1,2]`` stays that string.
    JSON input rows already carry structured values and are untouched.
    """
    for resource_type, rows in (("subnet", payload.subnets), ("ip_address", payload.addresses)):
        if not rows:
            continue
        names = set(
            (
                await db.execute(
                    select(CustomFieldDefinition.name).where(
                        CustomFieldDefinition.resource_type == resource_type,
                        CustomFieldDefinition.field_type == "multi_select",
                    )
                )
            )
            .scalars()
            .all()
        )
        if not names:
            continue
        for row in rows:
            cf = row.get("custom_fields")
            if not isinstance(cf, dict):
                continue
            for k in names & cf.keys():
                v = cf[k]
                if isinstance(v, str) and v.startswith("["):
                    try:
                        parsed = json.loads(v)
                    except ValueError:
                        continue
                    if isinstance(parsed, list):
                        cf[k] = parsed


async def preview_import(
    db: AsyncSession,
    payload: ParsedPayload,
    *,
    space_id: uuid.UUID | None = None,
    space_name: str | None = None,
    strategy: Strategy = "fail",
) -> ImportPreview:
    await _coerce_multi_select_cells(db, payload)
    space = await _resolve_space(db, space_id, space_name)
    preview = ImportPreview(space_id=str(space.id), space_name=space.name)
    preview.skipped_columns = sorted(payload.skipped_columns)
    preview.errors.extend(_duplicate_header_errors(payload, "subnet"))

    existing_subnets = await _load_existing_subnets(db, space.id)
    existing_blocks = await _load_existing_blocks(db, space.id)
    existing_block_nets = {str(b.network) for b in existing_blocks}
    block_index = _block_index(existing_blocks)

    # Track auto-created blocks in this preview so the summary is consistent.
    planned_block_nets: set[str] = set()
    # The space's subnets, plus those queued to be created by this payload — so
    # an intra-payload overlap is caught in preview the way commit catches it
    # (#495).
    subnet_index = _subnet_index(existing_subnets)

    seen_networks: set[str] = set()
    for row in payload.subnets:
        raw_network = row.get("network")
        if not raw_network or not isinstance(raw_network, str):
            preview.errors.append(
                DiffRow(
                    kind="subnet",
                    action="error",
                    network=str(raw_network) if raw_network else "",
                    reason="Missing 'network' field",
                    details=row,
                )
            )
            continue
        try:
            canonical = _canon_network(raw_network.strip())
        except ValueError as exc:
            preview.errors.append(
                DiffRow(
                    kind="subnet",
                    action="error",
                    network=raw_network,
                    reason=f"Invalid CIDR: {exc}",
                    details=row,
                )
            )
            continue
        if canonical in seen_networks:
            preview.errors.append(
                DiffRow(
                    kind="subnet",
                    action="error",
                    network=canonical,
                    reason="Duplicate row in import payload",
                )
            )
            continue
        seen_networks.add(canonical)

        subnet_net = ipaddress.ip_network(canonical, strict=False)
        subnet_kind = subnet_kind_for(subnet_net)
        name = str(row.get("name") or "")
        _gw, gw_error = _subnet_gateway(
            canonical, row.get("gateway") or None, subnet_net, subnet_kind
        )
        if gw_error is not None:
            preview.errors.append(
                DiffRow(
                    kind="subnet", action="error", network=canonical, reason=gw_error, details=row
                )
            )
            continue
        _tags, tags_error = _subnet_tags(row)
        if tags_error is not None:
            preview.errors.append(
                DiffRow(
                    kind="subnet",
                    action="error",
                    network=canonical,
                    reason=tags_error,
                    details=row,
                )
            )
            continue

        _status, _domain, sd_error = _subnet_status_domain(row)
        sd_error = sd_error or _subnet_dns_servers(row)[1]
        if sd_error is not None:
            preview.errors.append(
                DiffRow(
                    kind="subnet",
                    action="error",
                    network=canonical,
                    reason=sd_error,
                    details=row,
                )
            )
            continue

        # Parent block detection
        parent = block_index.parent(subnet_net)
        parent_network = str(parent.network) if parent else None
        if parent_network is None and canonical not in planned_block_nets:
            planned_block_nets.add(canonical)
            if canonical not in existing_block_nets:
                preview.creates.append(
                    DiffRow(
                        kind="block",
                        action="create",
                        network=canonical,
                        name=f"auto-parent for {canonical}",
                        reason="No containing block found; auto-parent will be created",
                    )
                )

        existing = existing_subnets.get(canonical)
        if existing is None:
            # Flag non-exact overlaps here so the preview matches what commit
            # will reject — otherwise the operator sees a clean "create" for a
            # row commit turns into an error (#495).
            clash = subnet_index.first_overlap(subnet_net)
            if clash is not None:
                preview.errors.append(
                    DiffRow(
                        kind="subnet",
                        action="error",
                        network=canonical,
                        reason=f"Overlaps existing subnet {clash}",
                        details=row,
                    )
                )
                continue
            hold_detail = await hold_overlap_detail(db, space.id, canonical)
            if hold_detail is not None:
                preview.errors.append(
                    DiffRow(
                        kind="subnet",
                        action="error",
                        network=canonical,
                        reason=hold_detail,
                        details=row,
                    )
                )
                continue
            subnet_index.add(subnet_net)
            preview.creates.append(
                DiffRow(
                    kind="subnet",
                    action="create",
                    network=canonical,
                    name=name,
                    details={**row, "network": canonical, "parent_block": parent_network},
                )
            )
            continue

        # Subnet exists — decide based on strategy
        old_snapshot = {
            "name": existing.name,
            "description": existing.description,
            "vlan_id": existing.vlan_id,
            "vxlan_id": existing.vxlan_id,
            "gateway": str(existing.gateway) if existing.gateway else None,
            "status": existing.status,
            "domain_name": existing.domain_name,
            "dns_servers": [str(a) for a in existing.dns_servers or []],
        }
        diff_details = {"old": old_snapshot, "new": {**row, "network": canonical}}
        if strategy == "overwrite":
            gw_target_error = await _overwrite_gateway_problem(db, existing, canonical, _gw)
            if gw_target_error is not None:
                preview.errors.append(
                    DiffRow(
                        kind="subnet",
                        action="error",
                        network=canonical,
                        reason=gw_target_error,
                        details=row,
                    )
                )
                continue
            preview.updates.append(
                DiffRow(
                    kind="subnet",
                    action="update",
                    network=canonical,
                    name=name or existing.name,
                    details=diff_details,
                )
            )
        elif strategy == "skip":
            preview.conflicts.append(
                DiffRow(
                    kind="subnet",
                    action="skip",
                    network=canonical,
                    name=existing.name,
                    reason="Already exists; strategy=skip",
                    details=diff_details,
                )
            )
        else:  # fail
            preview.conflicts.append(
                DiffRow(
                    kind="subnet",
                    action="conflict",
                    network=canonical,
                    name=existing.name,
                    reason="Already exists; commit will fail unless strategy is set",
                    details=diff_details,
                )
            )

    return preview


# ── Commit ─────────────────────────────────────────────────────────────────────


def _audit_entry(
    user: Any, action: str, resource_id: str, display: str, new_value: dict
) -> AuditLog:
    return AuditLog(
        user_id=user.id,
        user_display_name=user.display_name,
        auth_source=user.auth_source,
        action=action,
        resource_type="subnet",
        resource_id=resource_id,
        resource_display=display,
        new_value=new_value,
        result="success",
    )


def _add_audit(db: AsyncSession, entry: AuditLog) -> None:
    """Add a row held back to the end of the run, stamped as it is written.

    The compliance-change alert reads the log by ``timestamp`` past a
    watermark, so a row dated when its file line was read would be skipped by
    a scan that ran during the import. One stamp per row keeps the Audit page
    in file order."""
    entry.timestamp = datetime.now(UTC)
    db.add(entry)


@dataclass
class _Overwrite:
    """A file row that rewrites a subnet, applied after the creates (#6312)."""

    existing: Subnet
    canonical: str
    name: str
    description: str
    vlan_id: Any
    vxlan_id: Any
    gateway: str | None
    status: str | None
    domain_name: str | None
    dns_servers: list[str] | None
    custom_fields: dict[str, Any]
    tags: dict[str, Any]


async def _lock_gateway_writes(db: AsyncSession, overwrites: Iterable[_Overwrite]) -> None:
    """Lock the address and zone rows the overwrites' gateway moves write, before
    the audit-chain lock (``app.services.lock_order``)."""
    wanted = [item for item in overwrites if item.gateway]
    # Read the stored gateways again: one changed since the run started decides
    # whether this line moves it.
    for i in range(0, len(wanted), 1000):
        ids = [item.existing.id for item in wanted[i : i + 1000]]
        await db.scalars(
            select(Subnet).where(Subnet.id.in_(ids)).execution_options(populate_existing=True)
        )
    moves = [
        (item.existing.id, item.gateway)
        for item in wanted
        if item.gateway and _gateway_moves(item.existing, item.gateway)
    ]
    rows: list[IPAddress] = []
    for i in range(0, len(moves), 1000):
        chunk = moves[i : i + 1000]
        # The placeholder a move retires.
        old_rows = await db.scalars(
            select(IPAddress)
            .join(Subnet, Subnet.id == IPAddress.subnet_id)
            .where(IPAddress.subnet_id.in_([sid for sid, _ in chunk]), untouched_gateway_row())
        )
        rows.extend(old_rows.all())
        # A row already on the new gateway: an ``available`` one is taken over,
        # and what it published is retracted.
        targets = await db.scalars(
            select(IPAddress).where(tuple_(IPAddress.subnet_id, IPAddress.address).in_(chunk))
        )
        rows.extend(targets.all())
    if rows:
        await lock_address_rows(db, [row.id for row in rows])
        await lock_zones_for_addresses(db, retracting=rows)


async def _require_still_live(
    db: AsyncSession,
    space_id: uuid.UUID,
    block_ids: set[uuid.UUID],
    overwrites: Iterable[_Overwrite],
) -> None:
    """Refuse the run if something it writes was deleted, or moved to another
    space, while it ran, and re-read the subnets it overwrites so an edit made
    meanwhile is kept.

    Call it holding the audit-chain lock: every delete, move and edit is
    audited, so none can commit from here to the end of the transaction
    (#6312)."""
    await require_live_target(db, space_id)
    wanted: tuple[tuple[type[IPBlock] | type[Subnet], list[uuid.UUID]], ...] = (
        (IPBlock, list(block_ids)),
        (Subnet, list({item.existing.id for item in overwrites})),
    )
    for model, ids in wanted:
        for i in range(0, len(ids), 1000):
            chunk = ids[i : i + 1000]
            found = await db.scalars(
                select(model)
                .where(
                    model.id.in_(chunk),
                    model.space_id == space_id,
                    model.deleted_at.is_(None),
                )
                .execution_options(populate_existing=True)
            )
            if len(found.all()) != len(chunk):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        "A block or subnet this import writes into was deleted or moved "
                        "while it ran. Nothing was imported; run the import again."
                    ),
                )


async def commit_import(
    db: AsyncSession,
    payload: ParsedPayload,
    *,
    current_user: Any,
    space_id: uuid.UUID | None = None,
    space_name: str | None = None,
    strategy: Strategy = "fail",
) -> ImportResult:
    """Apply the import. All changes happen inside the caller's transaction —
    the caller (the route handler) owns the commit.
    """
    try:
        return await _commit_import(
            db,
            payload,
            current_user=current_user,
            space_id=space_id,
            space_name=space_name,
            strategy=strategy,
        )
    except DBAPIError as exc:
        # A delete or move that wrote its rows before the import took the
        # audit-chain lock now waits for that lock, while the import's last
        # step waits for those rows. Postgres ends one of the two, as a rule
        # the import: say so, instead of a bare 500.
        if getattr(exc.orig, "sqlstate", None) != "40P01":
            raise
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Another change to the same blocks or subnets ran while this import was "
                "finishing. Nothing was imported; run the import again."
            ),
        ) from exc


async def _commit_import(
    db: AsyncSession,
    payload: ParsedPayload,
    *,
    current_user: Any,
    space_id: uuid.UUID | None,
    space_name: str | None,
    strategy: Strategy,
) -> ImportResult:
    _refuse_duplicate_headers(payload)
    await _coerce_multi_select_cells(db, payload)
    space = await _resolve_space(db, space_id, space_name)
    result_obj = ImportResult(space_id=str(space.id))
    if payload.subnets:
        # #6273 — held to the caller's commit, so a create or a second import
        # cannot add a range this run has already checked.
        await lock_ipam_spaces(db, [space.id])
        await require_live_target(db, space.id)

    existing_blocks = await _load_existing_blocks(db, space.id)
    existing_subnets = await _load_existing_subnets(db, space.id)
    block_index = _block_index(existing_blocks)
    subnet_index = _subnet_index(existing_subnets)
    # The audit rows and the rewrites of existing subnets wait, by file row, for
    # the end of the run: the flush of an audit row takes the audit-chain lock,
    # which every other write and login then waits for until the commit
    # (#6312), and the lock order puts it after the rows and zones a rewrite
    # writes.
    audits: dict[int, list[AuditLog]] = {}
    overwrites: dict[int, _Overwrite] = {}
    row_errors: dict[int, str] = {}
    # Subnets created and the blocks they sit in, recounted once at the end
    # in batches (#2981), not per row.
    created_subnet_ids: list[uuid.UUID] = []
    # Existing subnets whose gateway row ``overwrite`` moved (#3317).
    recount_subnet_ids: list[uuid.UUID] = []
    touched_blocks: set[uuid.UUID] = set()
    from app.api.v1.ipam.router import (  # local import — avoid cycle
        _sync_dns_record,
        _update_blocks_utilization,
        _update_subnets_utilization,
    )

    # Pre-flight: if fail-strategy and any subnet conflicts, bail out early —
    # BEFORE the mutation loop runs any side effects. Catches both pre-existing
    # rows and intra-payload duplicates; without the latter, the second copy of
    # a duplicated row hit the in-loop 409 only after the first was created and
    # its DNS records pushed live (#504).
    if strategy == "fail":
        conflicts: list[str] = []
        seen_canon: set[str] = set()
        for row in payload.subnets:
            net = row.get("network")
            if not isinstance(net, str):
                continue
            canon = _safe_canon(net)
            if canon in existing_subnets:
                conflicts.append(net)
            elif canon in seen_canon:
                conflicts.append(net)
            else:
                seen_canon.add(canon)
        if conflicts:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"{len(conflicts)} subnet(s) conflict (already exist or duplicated "
                "in the file); re-run with strategy='skip' or 'overwrite'",
            )

    for index, row in enumerate(payload.subnets):
        raw_network = row.get("network")
        if not isinstance(raw_network, str):
            row_errors[index] = "Row missing 'network'"
            continue
        try:
            canonical = _canon_network(raw_network.strip())
        except ValueError as exc:
            row_errors[index] = f"{raw_network}: {exc}"
            continue

        subnet_net = ipaddress.ip_network(canonical, strict=False)
        subnet_kind = subnet_kind_for(subnet_net)
        name = str(row.get("name") or "")
        description = str(row.get("description") or "")
        vlan_id = row.get("vlan_id")
        vxlan_id = row.get("vxlan_id")
        # Validate the gateway before it reaches the INET column — a malformed
        # literal would otherwise raise a DataError → 500 mid-commit (#504).
        gateway, gw_error = _subnet_gateway(
            canonical, row.get("gateway") or None, subnet_net, subnet_kind
        )
        if gw_error is not None:
            row_errors[index] = gw_error
            continue
        custom_fields = row.get("custom_fields") or {}
        tags, tags_error = _subnet_tags(row)
        if tags_error is not None:
            row_errors[index] = f"{raw_network}: {tags_error}"
            continue

        subnet_status, domain_name, sd_error = _subnet_status_domain(row)
        dns_servers, dns_error = _subnet_dns_servers(row)
        sd_error = sd_error or dns_error
        if sd_error is not None:
            row_errors[index] = f"{raw_network}: {sd_error}"
            continue

        existing = existing_subnets.get(canonical)
        if existing is not None:
            if strategy == "skip":
                result_obj.skipped += 1
                continue
            if strategy == "overwrite":
                overwrites[index] = _Overwrite(
                    existing=existing,
                    canonical=canonical,
                    name=name,
                    description=description,
                    vlan_id=vlan_id,
                    vxlan_id=vxlan_id,
                    gateway=gateway,
                    status=subnet_status,
                    domain_name=domain_name,
                    dns_servers=dns_servers,
                    custom_fields=custom_fields,
                    tags=tags,
                )
                continue
            # strategy == "fail" handled above, but guard anyway
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Subnet {canonical} already exists",
            )

        # Reject a non-exact overlap with an existing (or already-imported)
        # subnet rather than silently creating an overlapping row — the model
        # has no DB overlap constraint, so this is the only guard (#495).
        clash = subnet_index.first_overlap(subnet_net)
        if clash is not None:
            row_errors[index] = f"{canonical}: overlaps existing subnet {clash}"
            continue

        # An active hold keeps its CIDR for a future project (#5831).
        hold_detail = await hold_overlap_detail(db, space.id, canonical)
        if hold_detail is not None:
            row_errors[index] = f"{canonical}: {hold_detail}"
            continue

        # Find or auto-create the parent block
        parent = block_index.parent(subnet_net)
        if parent is None:
            # No *containing* block; before carving a new top-level block at
            # this CIDR, make sure it doesn't partially overlap (or swallow) an
            # existing block (#495).
            block_clash = block_index.first_overlap(subnet_net)
            if block_clash is not None:
                row_errors[index] = (
                    f"{canonical}: auto-parent block would overlap existing block {block_clash}"
                )
                continue
            parent = IPBlock(
                space_id=space.id,
                parent_block_id=None,
                network=canonical,
                name=f"auto:{canonical}",
                description=f"Auto-created parent block for imported subnet {canonical}",
            )
            db.add(parent)
            await db.flush()
            block_index.add(subnet_net, parent)
            result_obj.auto_created_blocks += 1
            audits.setdefault(index, []).append(
                AuditLog(
                    user_id=current_user.id,
                    user_display_name=current_user.display_name,
                    auth_source=current_user.auth_source,
                    action="create",
                    resource_type="ip_block",
                    resource_id=str(parent.id),
                    resource_display=f"{canonical} (auto:{canonical})",
                    new_value={"network": canonical, "auto": True},
                    result="success",
                )
            )

        # Use the shared clamped helper (mirrors the router / resize paths):
        # a raw ``num_addresses`` for an IPv6 /64 is 2**64, which overflows the
        # BIGINT column and 500s the whole commit (#503).
        total = _total_ips(subnet_net)
        subnet = Subnet(
            space_id=space.id,
            block_id=parent.id,
            network=canonical,
            name=name,
            description=description,
            vlan_id=vlan_id,
            vxlan_id=vxlan_id,
            gateway=gateway,
            status=subnet_status or "active",
            domain_name=domain_name,
            dns_servers=dns_servers,
            kind=subnet_kind,
            total_ips=total,
            allocated_ips=0,
            utilization_percent=0.0,
            custom_fields=custom_fields,
            tags=tags,
        )
        db.add(subnet)
        await db.flush()
        existing_subnets[canonical] = subnet
        subnet_index.add(subnet_net)
        # The rows New Subnet makes (network, broadcast, gateway), so the
        # counters and Next available never depend on which path created the
        # subnet (#2979).
        if has_boundary_rows(subnet_net, subnet_kind):
            await create_placeholder_rows(
                db,
                subnet,
                subnet_net,
                gateway=gateway,
                created_by_user_id=current_user.id,
            )
        created_subnet_ids.append(subnet.id)
        touched_blocks.add(parent.id)
        audits.setdefault(index, []).append(
            _audit_entry(
                current_user,
                "create",
                str(subnet.id),
                f"{canonical} ({name})",
                {
                    "network": canonical,
                    "name": name,
                    "description": description,
                    "vlan_id": vlan_id,
                    "gateway": gateway,
                    "status": subnet.status,
                    "domain_name": domain_name,
                    "dns_servers": dns_servers,
                    "import": True,
                },
            )
        )
        result_obj.created_subnets += 1

    await db.flush()
    # The new subnets are this transaction's own rows until it commits, so their
    # recount needs no audit-chain lock ahead of it.
    await _update_subnets_utilization(db, created_subnet_ids, audit_lock=False)

    if audits or overwrites:
        await _lock_gateway_writes(db, overwrites.values())
        # From here to the commit, every other audited write waits (#6312).
        await lock_audit_chain(db)
        await _require_still_live(db, space.id, touched_blocks, overwrites.values())

    # File order, which is the order of the audit chain.
    for index in sorted(audits.keys() | overwrites.keys()):
        item = overwrites.get(index)
        if item is None:
            for entry in audits[index]:
                _add_audit(db, entry)
            continue
        existing, canonical, gateway = item.existing, item.canonical, item.gateway
        gw_target_error = await _overwrite_gateway_problem(db, existing, canonical, gateway)
        if gw_target_error is not None:
            row_errors[index] = gw_target_error
            continue
        # A moved gateway takes New Subnet's reserved row and the old
        # untouched placeholder goes, as on Edit Subnet (#3317).
        moves_gateway_row = _gateway_moves(existing, gateway) and await holds_placeholder_rows(
            db, existing
        )
        old_gateway_row = (
            await find_untouched_gateway_row(db, existing) if moves_gateway_row else None
        )
        old = {
            "name": existing.name,
            "description": existing.description,
            "vlan_id": existing.vlan_id,
            "vxlan_id": existing.vxlan_id,
            "gateway": str(existing.gateway) if existing.gateway else None,
            "status": existing.status,
            "domain_name": existing.domain_name,
            "dns_servers": [str(a) for a in existing.dns_servers or []],
        }
        existing.name = item.name or existing.name
        if item.status is not None:
            existing.status = item.status
        if item.domain_name is not None:
            if item.domain_name != existing.domain_name:
                # The DHCP bundle reads the domain name (DNSSL / option 15);
                # Edit Subnet wakes the serving groups, so the import does.
                collect_wake(*await dhcp_group_channels_for_subnets(db, [existing.id]))
            existing.domain_name = item.domain_name
        if item.dns_servers is not None:
            if item.dns_servers != [str(a) for a in existing.dns_servers or []]:
                # Router advertisements carry the IPv6 ones (RDNSS).
                collect_wake(*await dhcp_group_channels_for_subnets(db, [existing.id]))
            existing.dns_servers = item.dns_servers
        existing.description = item.description or existing.description
        if item.vlan_id is not None:
            existing.vlan_id = item.vlan_id
        if item.vxlan_id is not None:
            existing.vxlan_id = item.vxlan_id
        gateway_delete: AuditLog | None = None  # #6149
        if old_gateway_row is not None and await lock_if_still_there(db, old_gateway_row):
            await _sync_dns_record(db, old_gateway_row, existing, action="delete")
            gateway_delete = address_delete_audit(current_user, old_gateway_row)
            await db.delete(old_gateway_row)
            await db.flush()
        if gateway:
            existing.gateway = gateway
        if moves_gateway_row and gateway:
            await add_gateway_row(
                db, existing, gateway, created_by_user_id=current_user.id, user=current_user
            )
            recount_subnet_ids.append(existing.id)
            touched_blocks.add(existing.block_id)
        if item.custom_fields:
            merged = dict(existing.custom_fields or {})
            merged.update(item.custom_fields)
            existing.custom_fields = merged
        if item.tags:
            existing.tags = {**(existing.tags or {}), **item.tags}
        if gateway_delete is not None:
            _add_audit(db, gateway_delete)
        _add_audit(
            db,
            AuditLog(
                user_id=current_user.id,
                user_display_name=current_user.display_name,
                auth_source=current_user.auth_source,
                action="update",
                resource_type="subnet",
                resource_id=str(existing.id),
                resource_display=f"{canonical} ({existing.name})",
                old_value=old,
                new_value={
                    "name": existing.name,
                    "description": existing.description,
                    "vlan_id": existing.vlan_id,
                    "vxlan_id": existing.vxlan_id,
                    "gateway": gateway,
                    "status": existing.status,
                    "domain_name": existing.domain_name,
                    "dns_servers": [str(a) for a in existing.dns_servers or []],
                    "import": True,
                },
                result="success",
            ),
        )
        result_obj.updated_subnets += 1

    result_obj.errors = [row_errors[i] for i in sorted(row_errors)]

    # The counters follow the rows just made (#2412 / #2981): one grouped
    # recount of the subnets, then every block on their chains once.
    await db.flush()
    await _update_subnets_utilization(db, recount_subnet_ids)
    await db.flush()
    await _update_blocks_utilization(db, touched_blocks)

    logger.info(
        "ipam_import_committed",
        space_id=str(space.id),
        created=result_obj.created_subnets,
        updated=result_obj.updated_subnets,
        skipped=result_obj.skipped,
        auto_blocks=result_obj.auto_created_blocks,
    )
    return result_obj


def _safe_canon(value: str) -> str:
    try:
        return _canon_network(value.strip())
    except ValueError:
        return value


# ══ Address importer (subnet-scoped) ══════════════════════════════════════════
#
# Layered on top of the same preview/commit shape as the subnet importer so the
# frontend can reuse the diff table widget. Matching key is ``(subnet_id,
# address)``. Rows whose IP doesn't fall inside the subnet's CIDR are rejected
# as errors rather than silently routed elsewhere — migrations from another
# DDI tool almost always come as per-subnet dumps, and routing cross-subnet
# hides user mistakes.


# Accept every status the exporter can emit so a subnet's own export
# round-trips cleanly (#504): operator-settable + integration-owned (via
# IP_STATUSES), what only a mirror writes (#6942) and the network/broadcast
# placeholders. Rows match on (subnet, address), so re-importing an
# integration/placeholder row updates the existing row rather than creating a
# bogus duplicate.
_VALID_ADDRESS_STATUSES = IP_STATUSES | MIRROR_STATUSES | frozenset({"network", "broadcast"})

# Statuses the API never sets by hand (``unifi-client``, ``kubernetes-pod``):
# the import takes them only on a row that already has them.
_SYNC_ONLY_STATUSES = MIRROR_STATUSES - IP_STATUSES

# Common MAC notations Postgres MACADDR accepts: 6 hex pairs (``:``/``-``/bare)
# or 3 hex quads (Cisco ``aabb.ccdd.eeff``). Validate before flush so a
# malformed value is an error row, not a DataError → 500 (#504).
_MAC_RE = re.compile(
    r"^[0-9A-Fa-f]{2}([:-]?[0-9A-Fa-f]{2}){5}$|^[0-9A-Fa-f]{4}(\.[0-9A-Fa-f]{4}){2}$"
)


@dataclass
class AddressImportResult:
    subnet_id: str
    created: int = 0
    updated: int = 0
    skipped: int = 0
    # Rows skipped because the caller has no write permission on the IP
    # (subnet-wide nor any covering address set) — #103 delegation.
    skipped_no_perm: int = 0
    dns_synced: int = 0
    # #1628 — rows whose DHCP reservation the server-side sync created or
    # updated, and the rows it could not mirror (no scope, several
    # candidate scopes, or a conflicting reservation). Mirrors the
    # router's per-row ``dhcp_static_warning`` so an import reports the
    # same outcome a UI/API create would. The same list carries what a row's
    # sync changed on a reservation beyond what the file asked for (#6120).
    dhcp_synced: int = 0
    dhcp_warnings: list[str] = field(default_factory=list)
    # #6229 — rows imported under a name that is shared, as the preview lists.
    name_warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__


def _canon_ip(value: str) -> str:
    """Canonicalise a single IP (strip /prefix if the user pasted a host route)."""
    raw = value.strip()
    if "/" in raw:
        raw = raw.split("/", 1)[0]
    return str(ipaddress.ip_address(raw))


async def _load_subnet(db: AsyncSession, subnet_id: uuid.UUID) -> Subnet:
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target subnet not found")
    return subnet


async def _load_existing_addresses(db: AsyncSession, subnet_id: uuid.UUID) -> dict[str, IPAddress]:
    result = await db.execute(select(IPAddress).where(IPAddress.subnet_id == subnet_id))
    return {str(a.address): a for a in result.scalars().all()}


async def _leave_out_the_syncs_values(
    db: AsyncSession, row: IPAddress, fields: dict[str, Any]
) -> bool:
    """Take out of ``fields`` what an integration's sync wrote, on a reserved row.

    A status only a mirror writes was exported while the sync had the row, so
    neither it nor the text beside it is the caller's choice. Applied, the
    status ended the reservation and the text went onto it (#6934). A host name
    or MAC goes too when it is the one the sync had written. Answers whether
    that kept anything from changing.
    """
    if not row.static_assignment_id or fields.get("status") not in MIRROR_STATUSES:
        return False
    from app.services.dhcp.static_ipam import takeover_record  # noqa: PLC0415

    record = await takeover_record(db, row) or {}
    leave = {"status", "description"} & fields.keys()
    for key in ("hostname", "mac_address"):
        value, synced = str(fields.get(key) or ""), str(record.get(key) or "")
        if value and value.lower() == synced.lower():
            leave.add(key)
    left = {key: fields.pop(key) for key in leave}
    return any(str(value or "") != str(getattr(row, key) or "") for key, value in left.items())


def _sync_only_refusal(
    canonical: str, fields: dict[str, Any], existing: IPAddress | None
) -> str | None:
    """Why this row may not take a status only an integration's sync writes.

    A row that already has it round-trips unchanged; on a reserved row
    :func:`_leave_out_the_syncs_values` drops it. Anything else would make or
    mark a row as the sync's (#6942).
    """
    ip_status = fields.get("status")
    if ip_status not in _SYNC_ONLY_STATUSES:
        return None
    if existing is not None and (existing.status == ip_status or existing.static_assignment_id):
        return None
    return (
        f"{canonical}: status {ip_status!r} is set by the integration's sync only; "
        "clear the status cell to import this row"
    )


def _row_address_fields(
    row: dict[str, Any],
) -> tuple[str | None, dict[str, Any], str | None]:
    """Extract ``(canonical_ip, normalized_fields, error_reason)`` from a row.

    ``normalized_fields`` only includes keys the caller intends to write —
    omitted / blank values are left out so ``overwrite`` doesn't clobber an
    existing value with ``None`` (e.g. a hostname the user set via the UI).
    """
    raw_addr = row.get("address")
    if not raw_addr or not isinstance(raw_addr, str):
        return None, {}, "Missing 'address' / 'ip' column"
    try:
        canonical = _canon_ip(raw_addr)
    except ValueError as exc:
        return None, {}, f"Invalid IP address {raw_addr!r}: {exc}"

    fields: dict[str, Any] = {}
    if (s := row.get("status")) is not None:
        s = str(s).strip()
        if s and s not in _VALID_ADDRESS_STATUSES:
            return (
                None,
                {},
                (
                    f"status must be one of: {', '.join(sorted(_VALID_ADDRESS_STATUSES))} "
                    f"(got {s!r})"
                ),
            )
        if s:
            fields["status"] = s
    if (h := row.get("hostname")) is not None:
        h = str(h).strip() or None
        if h:
            # Validate as an RFC 1123 host name (issue #597). A malformed
            # hostname skips just this row with a clear reason, matching the
            # per-row error contract above (import never hard-fails a batch).
            try:
                fields["hostname"] = validate_hostname(h, preserve_case=True)
            except ValueError as exc:
                return None, {}, str(exc)
    if (m := row.get("mac_address")) is not None:
        m = str(m).strip() or None
        if m:
            if not _MAC_RE.match(m):
                return None, {}, f"Invalid MAC address {m!r}"
            fields["mac_address"] = m
    if (du := row.get("duid")) is not None:
        du = str(du).strip() or None
        if du:
            # DHCPv6 DUID (#3900): identifies a static_dhcp IPv6 address.
            if ipaddress.ip_address(canonical).version != 6:
                return None, {}, f"DUID {du!r} is only valid on an IPv6 address"
            try:
                fields["duid"] = canonical_duid(du)
            except ValueError as exc:
                return None, {}, f"Invalid DUID {du!r}: {exc}"
    if (d := row.get("description")) is not None:
        d = str(d).strip()
        fields["description"] = d
    if (ic := row.get("icon")) is not None:
        # #5022 — blank leaves the row's icon alone; a name outside the
        # built-in catalog skips the row with a reason, like a bad hostname.
        if isinstance(ic, str) and ic.strip():
            try:
                fields["icon"] = validate_icon(ic)
            except ValueError as exc:
                return None, {}, str(exc)
    if (t := row.get("tags")) is not None:
        if not isinstance(t, dict):
            return None, {}, "tags must be a JSON object"
        fields["tags"] = t
    if (cf := row.get("custom_fields")) is not None and isinstance(cf, dict):
        fields["custom_fields"] = cf
    return canonical, fields, None


async def _subnet_zone_names(db: AsyncSession, subnet: Subnet) -> dict[str, uuid.UUID]:
    """Lower-cased name -> id of every forward zone the subnet may publish into.

    The effective primary zone and the additional zones (#5671): the zones an
    address allocated by hand on this subnet can be named in.
    """
    from app.api.v1.ipam.router import _resolve_effective_dns

    _, zone_id, extra = await _resolve_effective_dns(db, subnet)
    ids: list[uuid.UUID] = []
    for raw in [zone_id, *extra]:
        if raw:
            try:
                ids.append(uuid.UUID(str(raw)))
            except ValueError:
                continue
    out: dict[str, uuid.UUID] = {}
    if ids:
        result = await db.execute(
            select(DNSZone).where(DNSZone.id.in_(ids), DNSZone.deleted_at.is_(None))
        )
        for z in result.scalars().all():
            out[z.name.rstrip(".").lower()] = z.id
    return out


def _fqdn_zone(
    row: dict[str, Any], hostname: str | None, zones: dict[str, uuid.UUID]
) -> tuple[uuid.UUID | None, str | None]:
    """Zone the row's ``fqdn`` column names, as ``(zone_id, refusal)`` (#5671).

    The export writes ``fqdn``; reading it back lets a row the import creates
    return to the additional zone it lived in instead of the subnet's primary.
    A file without the column, a blank cell, or an fqdn that is not
    ``<hostname>.<zone>`` leaves the zone to the subnet. A zone the subnet does
    not offer refuses the row.
    """
    fqdn = row.get("fqdn")
    if not hostname or not isinstance(fqdn, str) or not fqdn.strip():
        return None, None
    prefix = hostname.strip().lower() + "."
    name = fqdn.strip().rstrip(".").lower()
    if not name.startswith(prefix) or len(name) == len(prefix):
        return None, None
    zone_name = name[len(prefix) :]
    zone_id = zones.get(zone_name)
    if zone_id is None:
        return None, (
            f"fqdn {fqdn.strip()!r} is in zone {zone_name!r}, which is not a DNS zone "
            "this subnet publishes into (its primary or an additional zone)"
        )
    return zone_id, None


async def _import_name_warnings(
    db: AsyncSession,
    payload: ParsedPayload,
    *,
    subnet: Subnet,
    existing: dict[str, IPAddress],
    zone_names: dict[str, uuid.UUID],
    strategy: Strategy,
    current_user: Any,
    can_write_ip: Callable[[str], bool] | None,
) -> list[str]:
    """The rows that would give an address a name already in use (#6229).

    Read from the database as it is before the import writes: the rows the
    commit creates, and the ones an overwrite renames. The number of queries
    does not grow with the number of rows.
    """
    from app.api.v1.ipam.router import _may_be_told_address, _resolve_effective_zone
    from app.core.permissions import user_has_permission
    from app.services.dns.sync_check import NO_DNS_STATUSES

    subnet_net = ipaddress.ip_network(str(subnet.network), strict=False)
    default_zone = await _resolve_effective_zone(db, subnet)
    own_ids = {ip.forward_zone_id for ip in existing.values() if ip.forward_zone_id}
    live_zones: set[uuid.UUID] = set()
    if own_ids:
        live_zones = set(
            (
                await db.execute(
                    select(DNSZone.id).where(DNSZone.id.in_(own_ids), DNSZone.deleted_at.is_(None))
                )
            )
            .scalars()
            .all()
        )

    planned: list[PlannedName] = []
    seen: set[str] = set()
    for row in payload.addresses:
        canonical, fields, err = _row_address_fields(row)
        if err or canonical is None or canonical in seen:
            continue
        seen.add(canonical)
        if ipaddress.ip_address(canonical) not in subnet_net:
            continue
        if can_write_ip is not None and not can_write_ip(canonical):
            continue
        hostname = (fields.get("hostname") or "").strip()
        # The default gateway placeholder publishes no forward record.
        if not hostname or hostname == "gateway":
            continue
        ip = existing.get(canonical)
        if ip is not None and (
            strategy != "overwrite" or (ip.hostname or "").lower() == hostname.lower()
        ):
            continue
        # A row the commit refuses, or writes without DNS (#6621), shares nothing.
        if _sync_only_refusal(canonical, fields, ip) is not None:
            continue
        if (fields.get("status") or (ip.status if ip else None)) in NO_DNS_STATUSES:
            continue
        if ip is None:
            if _boundary_host_refusal(subnet, canonical, fields) is not None:
                continue
            row_zone, zone_err = _fqdn_zone(row, fields.get("hostname"), zone_names)
            if zone_err is not None:
                continue
            if await _other_tenant_name(db, subnet, fields, None, row_zone) is not None:
                continue
            zone_id = row_zone or default_zone
        else:
            if await _other_tenant_name(db, subnet, fields, ip, None) is not None:
                continue
            zone_id = ip.forward_zone_id if ip.forward_zone_id in live_zones else default_zone
        if zone_id is not None:
            planned.append(PlannedName(canonical, zone_id, hostname, ip.id if ip else None))

    cache: dict[Any, Any] = {}

    async def _can_see(ip: IPAddress) -> bool:
        return current_user is None or await _may_be_told_address(db, current_user, ip, cache)

    return await planned_name_warnings(
        db,
        planned,
        can_see=_can_see,
        can_read_zone=lambda z: current_user is None
        or user_has_permission(current_user, "read", "dns_zone", str(z)),
        batch="in this file",
    )


async def _other_tenant_name(
    db: AsyncSession,
    subnet: Subnet,
    fields: dict[str, Any],
    existing_ip: IPAddress | None,
    row_zone_id: uuid.UUID | None,
) -> str | None:
    """The refusal for a tenant user's row that would publish a name another
    tenant holds, or None. The rule of ``POST /ipam/addresses``, so it is asked
    before the row writes anything."""
    from app.api.v1.ipam.router import _resolve_effective_zone, other_tenant_name_refusal
    from app.services.dns.sync_check import (
        NO_DNS_STATUSES,
        address_own_forward_zone_id,
        forward_zone_ids_in_order,
    )

    if session_scope(db) is None:
        return None
    hostname = fields.get("hostname") or (existing_ip.hostname if existing_ip else None)
    ip_status = fields.get("status") or (existing_ip.status if existing_ip else None)
    # An ``orphan`` row publishes nothing now but holds its name for Restore.
    if not hostname or (ip_status in NO_DNS_STATUSES and ip_status != "orphan"):
        return None
    zone_id = row_zone_id
    extras: list[str] = []
    if existing_ip is not None:
        # An overwrite publishes a name it is given, or one of a row that held none.
        if "hostname" not in fields and existing_ip.status not in ("orphan", "available"):
            return None
        zone_id = await address_own_forward_zone_id(db, existing_ip)
        extras = existing_ip.extra_zone_ids or []
    zone_id = zone_id or await _resolve_effective_zone(db, subnet)
    return await other_tenant_name_refusal(
        db, hostname, forward_zone_ids_in_order(zone_id, extras), ip=existing_ip
    )


async def preview_address_import(
    db: AsyncSession,
    payload: ParsedPayload,
    *,
    subnet_id: uuid.UUID,
    strategy: Strategy = "fail",
    current_user: Any = None,
    can_write_ip: Callable[[str], bool] | None = None,
) -> ImportPreview:
    """Dry-run of :func:`commit_address_import`.

    ``can_write_ip`` is the same #103 per-address gate the commit takes: a row
    it refuses is reported as an error (the commit skips it as
    ``skipped_no_perm``) and the existing row at that address is not shown.
    """
    await _coerce_multi_select_cells(db, payload)
    subnet = await _load_subnet(db, subnet_id)
    preview = ImportPreview(space_id=str(subnet.id), space_name=str(subnet.network))
    preview.skipped_columns = sorted(payload.skipped_columns)
    preview.errors.extend(_duplicate_header_errors(payload, "address"))

    # #5376 — the REST address create refuses a multicast subnet; the import
    # applies the same rule (reused, not copied) and reports every row as an
    # error so the preview promises no write the commit will refuse.
    try:
        assert_subnet_takes_addresses(subnet)
    except HTTPException as refusal:
        for row in payload.addresses:
            preview.errors.append(
                DiffRow(
                    kind="address",
                    action="error",
                    network=str(row.get("address") or row.get("ip") or ""),
                    reason=str(refusal.detail),
                    details=dict(row),
                )
            )
        return preview

    subnet_net = ipaddress.ip_network(str(subnet.network), strict=False)
    existing = await _load_existing_addresses(db, subnet.id)

    # #1628 — flag rows that will (or will not) get a DHCP reservation
    # from the server-side sync at commit, so the preview matches what
    # commit does: a ``static_dhcp`` row with a MAC syncs only when the
    # subnet has exactly one matching-family scope. Candidate scopes are
    # per (subnet, family), so cache them across rows.
    from app.services.dhcp.static_ipam import (
        _linked_static_for_row,
        candidate_scopes_for_ipam_row,
    )
    from app.services.dns.sync_check import NO_DNS_STATUSES

    scopes_by_family: dict[str, list] = {}

    async def _dhcp_flag(
        canonical: str, fields: dict[str, Any], existing_ip: IPAddress | None
    ) -> dict[str, Any]:
        status = fields.get("status") or (existing_ip.status if existing_ip else None)
        mac = fields.get("mac_address") or (
            str(existing_ip.mac_address)
            if existing_ip is not None and existing_ip.mac_address
            else None
        )
        duid = fields.get("duid") or (existing_ip.duid if existing_ip is not None else None)
        if status != "static_dhcp" or not (mac or duid):
            return {}
        # #1629 (GHSA-44ph) — the commit-side sync gates on the acting
        # user's ``dhcp_static`` grant; preview the same outcome when
        # the caller is known, or an IPAM-only importer's preview would
        # promise a reservation commit will refuse.
        if current_user is not None:
            from app.core.permissions import user_has_permission  # noqa: PLC0415

            if not user_has_permission(current_user, "write", "dhcp_static"):
                return {
                    "dhcp_static_warning": (
                        "No 'write' permission on DHCP reservations "
                        "(dhcp_static) — no reservation will be created."
                    )
                }
        # #1629 walk — preview must match commit for a *linked* row:
        # commit updates the linked reservation in place whatever the
        # candidate-scope count is (the sync's linked branch never
        # consults candidate scopes), so a two-scope subnet must not
        # preview "no reservation will be created" for such a row.
        if existing_ip is not None and await _linked_static_for_row(db, existing_ip) is not None:
            return {"dhcp_static_sync": True}
        family = "ipv6" if ipaddress.ip_address(canonical).version == 6 else "ipv4"
        if family not in scopes_by_family:
            probe = IPAddress(subnet_id=subnet.id, address=canonical)
            scopes_by_family[family] = await candidate_scopes_for_ipam_row(db, probe)
        scopes = scopes_by_family[family]
        if len(scopes) == 1:
            return {"dhcp_static_sync": True}
        if not scopes:
            return {
                "dhcp_static_warning": (
                    f"No DHCP scope serves {canonical} — no reservation will be "
                    "created. Create a scope for this subnet to pin the reservation."
                )
            }
        return {
            "dhcp_static_warning": (
                f"{len(scopes)} DHCP scopes serve this subnet — not guessing which "
                f"one should hold the reservation for {canonical}; no reservation "
                "will be created."
            )
        }

    async def _dhcp_removal_flag(
        canonical: str, fields: dict[str, Any], existing_ip: IPAddress
    ) -> dict[str, Any]:
        """#7396 — say on the row that the commit deletes its reservation."""
        new_status = fields.get("status")
        if not new_status or new_status in ("static_dhcp", existing_ip.status):
            return {}
        if current_user is not None:
            from app.core.permissions import user_has_permission  # noqa: PLC0415

            if not user_has_permission(current_user, "delete", "dhcp_static"):
                return {}
        if await _linked_static_for_row(db, existing_ip, include_deleted=True) is None:
            return {}
        return {
            "dhcp_static_removes": (
                f"Deletes the DHCP reservation of {canonical}: the file sets the "
                f"status to '{new_status}'."
            )
        }

    def _dns_flag(fields: dict[str, Any], existing_ip: IPAddress | None) -> dict[str, Any]:
        """#6621 — say on the row that the commit writes it without DNS."""
        status = fields.get("status") or (existing_ip.status if existing_ip else None)
        hostname = fields.get("hostname") or (existing_ip.hostname if existing_ip else None)
        if status not in NO_DNS_STATUSES or not hostname:
            return {}
        return {"dns_warning": f"Status {status}: written without DNS records."}

    zone_names = await _subnet_zone_names(db, subnet)
    preview.name_warnings = await _import_name_warnings(
        db,
        payload,
        subnet=subnet,
        existing=existing,
        zone_names=zone_names,
        strategy=strategy,
        current_user=current_user,
        can_write_ip=can_write_ip,
    )
    seen: set[str] = set()
    for row in payload.addresses:
        canonical, fields, err = _row_address_fields(row)
        if err or canonical is None:
            preview.errors.append(
                DiffRow(
                    kind="address",
                    action="error",
                    network=str(row.get("address") or row.get("ip") or ""),
                    reason=err or "Invalid row",
                    details=dict(row),
                )
            )
            continue
        try:
            if ipaddress.ip_address(canonical) not in subnet_net:
                preview.errors.append(
                    DiffRow(
                        kind="address",
                        action="error",
                        network=canonical,
                        reason=f"IP is outside subnet {subnet_net}",
                    )
                )
                continue
        except ValueError:
            preview.errors.append(
                DiffRow(
                    kind="address",
                    action="error",
                    network=canonical,
                    reason="Invalid IP for subnet membership check",
                )
            )
            continue
        if canonical in seen:
            preview.errors.append(
                DiffRow(
                    kind="address",
                    action="error",
                    network=canonical,
                    reason="Duplicate row in import payload",
                )
            )
            continue
        seen.add(canonical)

        if can_write_ip is not None and not can_write_ip(canonical):
            preview.errors.append(
                DiffRow(
                    kind="address",
                    action="error",
                    network=canonical,
                    reason="No write permission on this address; commit will skip it",
                )
            )
            continue

        row_hostname = fields.get("hostname") or ""
        existing_ip = existing.get(canonical)
        sync_only = _sync_only_refusal(canonical, fields, existing_ip)
        if sync_only is not None and (existing_ip is None or strategy == "overwrite"):
            preview.errors.append(
                DiffRow(kind="address", action="error", network=canonical, reason=sync_only)
            )
            continue
        if existing_ip is None:
            boundary = _boundary_host_refusal(subnet, canonical, fields)
            if boundary is not None:
                preview.errors.append(
                    DiffRow(kind="address", action="error", network=canonical, reason=boundary)
                )
                continue
            row_zone_id, zone_err = _fqdn_zone(row, fields.get("hostname"), zone_names)
            if zone_err is None:
                zone_err = await _other_tenant_name(db, subnet, fields, None, row_zone_id)
            if zone_err is not None:
                preview.errors.append(
                    DiffRow(kind="address", action="error", network=canonical, reason=zone_err)
                )
                continue
            create_details: dict[str, Any] = {"fields": fields}
            create_details.update(await _dhcp_flag(canonical, fields, None))
            create_details.update(_dns_flag(fields, None))
            preview.creates.append(
                DiffRow(
                    kind="address",
                    action="create",
                    network=canonical,
                    name=row_hostname,
                    details=create_details,
                )
            )
            continue

        old = {
            "hostname": existing_ip.hostname,
            "status": existing_ip.status,
            "mac_address": (str(existing_ip.mac_address) if existing_ip.mac_address else None),
            "description": existing_ip.description,
        }
        diff_details = {"old": old, "new": fields}
        if strategy == "overwrite":
            taken = await _other_tenant_name(db, subnet, fields, existing_ip, None)
            if taken is not None:
                preview.errors.append(
                    DiffRow(kind="address", action="error", network=canonical, reason=taken)
                )
                continue
            diff_details.update(await _dhcp_flag(canonical, fields, existing_ip))
            diff_details.update(await _dhcp_removal_flag(canonical, fields, existing_ip))
            diff_details.update(_dns_flag(fields, existing_ip))
        if strategy == "overwrite":
            preview.updates.append(
                DiffRow(
                    kind="address",
                    action="update",
                    network=canonical,
                    name=row_hostname or (existing_ip.hostname or ""),
                    details=diff_details,
                )
            )
        elif strategy == "skip":
            preview.conflicts.append(
                DiffRow(
                    kind="address",
                    action="skip",
                    network=canonical,
                    name=existing_ip.hostname or "",
                    reason="Already exists; strategy=skip",
                    details=diff_details,
                )
            )
        else:  # fail
            preview.conflicts.append(
                DiffRow(
                    kind="address",
                    action="conflict",
                    network=canonical,
                    name=existing_ip.hostname or "",
                    reason="Already exists; commit will fail unless strategy is set",
                    details=diff_details,
                )
            )
    return preview


def _boundary_host_refusal(subnet: Any, canonical: str, fields: dict[str, Any]) -> str | None:
    """A new imported host on an IPv4 network / broadcast address is refused,
    as the REST create refuses it (#3321). The ``network`` / ``broadcast``
    placeholder rows themselves are what belongs there, so they import."""
    if (fields.get("status") or "allocated") in ("network", "broadcast"):
        return None
    return boundary_address_refusal(subnet, canonical)


def _audit_stored_status(entry: AuditLog, ip: Any, was: str | None) -> None:
    """Make an import's audit row carry the status that was stored (#6696).

    A refused or failed reservation settles the status after the row was built.
    """
    new_value = entry.new_value or {}
    if new_value.get("status", was) != ip.status:
        entry.new_value = {**new_value, "status": ip.status}


def _count_dns_sync(result_obj: Any, canonical: str, ip: Any, published: bool) -> None:
    """Count a row in ``dns_synced`` only when its DNS sync published something.

    ``_sync_dns_record`` returns False when there is no zone to publish into
    or the name was skipped (over 253 characters in its zone, or an owner
    BIND's check-names refuses). Those rows are not "DNS records published"
    (#2921); a name skipped for a reason an operator can act on is reported in
    ``errors``, as a sync that raised is. A subnet with no zone is the normal
    case and says nothing.
    """
    if published:
        result_obj.dns_synced += 1
        # #6090 — published, but an additional zone kept the old name.
        held = getattr(ip, "_dns_cname_hold", None)
        if held:
            result_obj.errors.append(f"{canonical}: {held}")
        return
    reason = getattr(ip, "_dns_skip_reason", None)
    if reason:
        result_obj.errors.append(f"{canonical}: DNS record not published: {reason}")


async def commit_address_import(
    db: AsyncSession,
    payload: ParsedPayload,
    *,
    current_user: Any,
    subnet_id: uuid.UUID,
    strategy: Strategy = "fail",
    can_write_ip: Callable[[str], bool] | None = None,
) -> AddressImportResult:
    """Apply the address import in the caller's transaction.

    Matching key: ``(subnet_id, address)``. After each create/update, we
    call the IPAM router's ``_sync_dns_record`` so imported rows with a
    hostname get an A + PTR record published via the same RFC 2136 path
    that the interactive UI uses. A row whose status is one IPAM publishes
    no DNS for (:data:`~app.services.dns.sync_check.NO_DNS_STATUSES`) is
    written without records, and one the file turns into ``orphan`` or back
    loses or regains them as Delete and Restore do (#6621). The import is equivalent to N calls to
    ``POST /ipam/addresses`` / ``PUT /ipam/addresses/{id}`` — same audit
    log, same DNS side-effects, and (since #1628) the same server-side
    DHCP reservation sync for ``static_dhcp`` rows.

    ``can_write_ip`` is the optional #103 address-set write-delegation gate
    (a closure over the caller's writable ranges). Rows the caller can't
    write are skipped and counted in ``skipped_no_perm`` rather than
    mutated. ``None`` means "no per-IP gate" (caller already proved
    subnet-wide write).
    """
    from app.api.v1.ipam.router import (
        _aliases_to_restore,
        _has_host_records,
        _resolve_effective_zone,
        _restore_aliases_after_orphan,
        _sync_dns_record,
        _update_blocks_utilization,
        _update_utilization,
        _withdraw_aliases,
    )
    from app.services.dhcp.static_ipam import (
        address_has_reservation,
        sync_static_for_ipam_row,
    )
    from app.services.dns.sync_check import NO_DNS_STATUSES, address_own_forward_zone_id
    from app.services.lock_order import lock_zones_for_sync

    _refuse_duplicate_headers(payload)
    await _coerce_multi_select_cells(db, payload)
    subnet = await _load_subnet(db, subnet_id)
    # #5376 — same refusal as POST /ipam/addresses: a multicast subnet holds
    # stream identities, so nothing is written (422, as the create path).
    assert_subnet_takes_addresses(subnet)
    result_obj = AddressImportResult(subnet_id=str(subnet.id))

    async def _restore_refused(ip_row: IPAddress, previous: dict[str, Any] | None) -> None:
        """Give a row whose reservation was refused its earlier status and identity.

        A new row becomes ``allocated``. So does one that already read
        ``static_dhcp`` with no reservation at its address.
        """
        kept = previous or {"status": "allocated"}
        for key in ("status", "mac_address", "duid"):
            if key in kept:
                setattr(ip_row, key, kept[key])
        if ip_row.status == "static_dhcp" and not await address_has_reservation(db, ip_row):
            ip_row.status = "allocated"
        await db.flush()

    async def _sync_dhcp(
        ip_row: IPAddress,
        canonical: str,
        previous: dict[str, Any] | None = None,
        was: AddressState | None = None,
    ) -> None:
        """Mirror the router's server-side DHCP reservation sync (#1628).

        Runs for every row the import wrote, so a row flipped away from
        ``static_dhcp`` also drops its reservation, exactly like a UI
        edit. A warning (no scope / ambiguous scope / conflict) is
        collected, not raised; a driver push failure is appended to the
        per-row errors — the import never hard-fails a batch.

        #6177 — a failed push also undoes the reservation row, and the address
        goes back to the status and identity it had (``previous``; a new row
        becomes ``allocated``). Left as ``static_dhcp`` with no reservation on
        the server, nothing would ever correct it. #6482 — the same holds for a
        row refused because another reservation holds its address or device.
        """
        try:
            async with entity_savepoint(db):
                sync = await sync_static_for_ipam_row(
                    db, ip_row, created_by_user_id=current_user.id, user=current_user, was=was
                )
        except Exception as exc:  # noqa: BLE001
            # The savepoint rollback expired what the sync had changed.
            await db.refresh(ip_row)
            refused = ip_row.status == "static_dhcp"
            await _restore_refused(ip_row, previous)
            stored = f"; the address is stored as {ip_row.status}" if refused else ""
            result_obj.errors.append(f"{canonical}: DHCP reservation sync failed: {exc}{stored}")
            return
        if sync.warning:
            warning = sync.warning
            # #6482 — a row refused for a conflict has no reservation either.
            if sync.conflict and ip_row.status == "static_dhcp":
                await _restore_refused(ip_row, previous)
                if ip_row.status != "static_dhcp":
                    warning = f"{warning} The address is stored as {ip_row.status}."
            result_obj.dhcp_warnings.append(f"{canonical}: {warning}")
        elif sync.action:
            result_obj.dhcp_synced += 1
        if sync.notice:
            result_obj.dhcp_warnings.append(f"{canonical}: {sync.notice}")

    async def _follow_restored_status(ip_row: IPAddress) -> None:
        """Take DNS out, or put it back, for a row whose status was restored."""
        if ip_row.status == "orphan":
            await lock_zones_for_sync(db, ip_row, subnet, action="delete")
            await _withdraw_aliases(db, current_user, ip_row)
            await _sync_dns_record(db, ip_row, subnet, action="delete", marking_orphan=True)
            return
        aliases = await _aliases_to_restore(db, ip_row, subnet, user=current_user)
        await _sync_dns_record(
            db,
            ip_row,
            subnet,
            zone_id=await address_own_forward_zone_id(db, ip_row),
            action="create",
            refusal_user=current_user,
        )
        await _restore_aliases_after_orphan(db, current_user, ip_row, aliases)

    subnet_net = ipaddress.ip_network(str(subnet.network), strict=False)
    existing = await _load_existing_addresses(db, subnet.id)
    zone_names = await _subnet_zone_names(db, subnet)

    # Pre-flight: fail-strategy bails out before mutating anything. A
    # permission-blocked row (#103 delegation gate) is skipped from the
    # duplicate check — we don't 409 a caller on a row they can't write
    # anyway — but it is NOT silent: it's counted below so a fully
    # permission-blocked import can't masquerade as a generic 0-created
    # success (#7).
    if strategy == "fail":
        seen_addr: set[str] = set()
        for row in payload.addresses:
            canonical, _, err = _row_address_fields(row)
            if err or canonical is None:
                continue
            if can_write_ip is not None and not can_write_ip(canonical):
                continue
            # Reject pre-existing AND intra-payload duplicates up front, before
            # the mutation loop runs any create + DNS side effect (#504).
            if canonical in existing or canonical in seen_addr:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        f"{canonical} already exists in {subnet.network} or is duplicated "
                        "in the file; re-run with strategy='skip' or 'overwrite'"
                    ),
                )
            seen_addr.add(canonical)

    # #6229 — read before anything is written; the import still goes ahead.
    result_obj.name_warnings = await _import_name_warnings(
        db,
        payload,
        subnet=subnet,
        existing=existing,
        zone_names=zone_names,
        strategy=strategy,
        current_user=current_user,
        can_write_ip=can_write_ip,
    )

    # #3503: added after the loop, before the recount. A row's audit row
    # flushed ahead of a later row's DNS sync takes the audit-chain lock before
    # that sync bumps a zone serial, which deadlocks against a record create
    # holding the zone.
    audit_rows: list[AuditLog] = []
    # #6621 — named rows written that IPAM publishes no DNS for.
    without_dns = 0
    for row in payload.addresses:
        canonical, fields, err = _row_address_fields(row)
        if err or canonical is None:
            result_obj.errors.append(err or "invalid row")
            continue
        try:
            if ipaddress.ip_address(canonical) not in subnet_net:
                result_obj.errors.append(f"{canonical}: outside {subnet_net}")
                continue
        except ValueError:
            result_obj.errors.append(f"{canonical}: invalid IP")
            continue

        # Address-set write delegation (#103): skip rows outside the caller's
        # writable ranges.
        if can_write_ip is not None and not can_write_ip(canonical):
            result_obj.skipped_no_perm += 1
            continue

        existing_ip = existing.get(canonical)

        if existing_ip is not None:
            if strategy == "skip":
                result_obj.skipped += 1
                continue
            if strategy == "overwrite":
                sync_only = _sync_only_refusal(canonical, fields, existing_ip)
                if sync_only is not None:
                    result_obj.errors.append(sync_only)
                    continue
                taken = await _other_tenant_name(db, subnet, fields, existing_ip, None)
                if taken is not None:
                    result_obj.errors.append(f"{canonical}: {taken}")
                    continue
                old_snapshot = {
                    "hostname": existing_ip.hostname,
                    "status": existing_ip.status,
                    "mac_address": (
                        str(existing_ip.mac_address) if existing_ip.mac_address else None
                    ),
                    "duid": existing_ip.duid,
                    "description": existing_ip.description,
                    "icon": existing_ip.icon,
                }
                had_hostname = bool(existing_ip.hostname)
                was = address_state(existing_ip)
                if await _leave_out_the_syncs_values(db, existing_ip, fields):
                    result_obj.dhcp_warnings.append(
                        f"{canonical}: this address has a DHCP reservation. What the file has "
                        "from the integration's sync (its status, description and the like) "
                        "was not applied."
                    )
                before_edit = edit_snapshot(existing_ip)
                for k, v in fields.items():
                    if k == "custom_fields":
                        merged = dict(existing_ip.custom_fields or {})
                        merged.update(v)
                        existing_ip.custom_fields = merged
                    elif k == "tags":
                        merged_tags = dict(existing_ip.tags or {})
                        merged_tags.update(v)
                        existing_ip.tags = merged_tags
                    else:
                        setattr(existing_ip, k, v)
                stamp_operator_edit(existing_ip, before_edit)  # #6870
                audit_rows.append(
                    AuditLog(
                        user_id=current_user.id,
                        user_display_name=current_user.display_name,
                        auth_source=current_user.auth_source,
                        action="update",
                        resource_type="ip_address",
                        resource_id=str(existing_ip.id),
                        resource_display=f"{canonical} ({existing_ip.hostname or ''})",
                        old_value=old_snapshot,
                        new_value={
                            **fields,
                            **freed_while_mirrored(existing_ip, str(old_snapshot["status"])),
                            "import": True,
                        },
                        result="success",
                    )
                )
                await db.flush()
                was_orphan = old_snapshot["status"] == "orphan"
                aliases_back: list[Any] = []
                if was_orphan and existing_ip.status not in NO_DNS_STATUSES:
                    try:
                        aliases_back = await _aliases_to_restore(
                            db, existing_ip, subnet, user=current_user
                        )
                    except HTTPException as exc:
                        result_obj.errors.append(f"{canonical}: aliases not restored: {exc.detail}")
                if aliases_back:
                    # The host's zones and the aliases' together, in id order.
                    await lock_zones_for_sync(
                        db,
                        existing_ip,
                        subnet,
                        zone_id=await address_own_forward_zone_id(db, existing_ip),
                    )
                if existing_ip.status in NO_DNS_STATUSES:
                    without_dns += bool(existing_ip.hostname)
                    if existing_ip.status == "orphan" and not was_orphan:
                        # As Delete does: aliases withdrawn for Restore, then
                        # the host record and PTR.
                        try:
                            # Every zone of the address in id order first (#3503).
                            await lock_zones_for_sync(db, existing_ip, subnet, action="delete")
                            await _withdraw_aliases(db, current_user, existing_ip)
                            await _sync_dns_record(
                                db, existing_ip, subnet, action="delete", marking_orphan=True
                            )
                        except Exception as exc:  # noqa: BLE001
                            result_obj.errors.append(f"{canonical}: DNS sync failed: {exc}")
                elif existing_ip.hostname and not had_hostname:
                    # Hostname was just assigned — publish new DNS record.
                    try:
                        _count_dns_sync(
                            result_obj,
                            canonical,
                            existing_ip,
                            await _sync_dns_record(
                                db,
                                existing_ip,
                                subnet,
                                zone_id=await address_own_forward_zone_id(db, existing_ip),
                                action="create",
                                refusal_user=current_user,
                            ),
                        )
                    except Exception as exc:  # noqa: BLE001
                        result_obj.errors.append(f"{canonical}: DNS sync failed: {exc}")
                elif had_hostname and (
                    # #6421 — an address that is out of DNS stays out of it
                    # unless the file renames it or names its zone.
                    (
                        "hostname" in fields
                        and not (
                            same_dns_name(old_snapshot["hostname"], existing_ip.hostname)
                            and existing_ip.forward_zone_id is None
                            and not existing_ip.extra_zone_ids
                            and not await _has_host_records(db, existing_ip)
                            and _fqdn_zone(row, existing_ip.hostname, zone_names)[0] is None
                        )
                    )
                    # Back from orphan: only into a remembered zone, as Restore.
                    # The gateway placeholder has a PTR and no forward zone.
                    or (
                        was_orphan
                        and (
                            existing_ip.forward_zone_id is not None
                            or existing_ip.hostname == "gateway"
                        )
                    )
                ):
                    # Hostname changed — republish (sync handles update via re-create).
                    try:
                        _count_dns_sync(
                            result_obj,
                            canonical,
                            existing_ip,
                            await _sync_dns_record(
                                db,
                                existing_ip,
                                subnet,
                                zone_id=await address_own_forward_zone_id(db, existing_ip),
                                action="create",
                                refusal_user=current_user,
                            ),
                        )
                    except Exception as exc:  # noqa: BLE001
                        result_obj.errors.append(f"{canonical}: DNS sync failed: {exc}")
                if aliases_back:
                    await _restore_aliases_after_orphan(db, current_user, existing_ip, aliases_back)
                published_as = existing_ip.status
                await _sync_dhcp(existing_ip, canonical, old_snapshot, was)
                _audit_stored_status(audit_rows[-1], existing_ip, old_snapshot["status"])
                if (existing_ip.status == "orphan") != (published_as == "orphan"):
                    # A failed push put the old status back (#6177) after DNS
                    # was written for the new one.
                    try:
                        await _follow_restored_status(existing_ip)
                    except Exception as exc:  # noqa: BLE001
                        result_obj.errors.append(f"{canonical}: DNS sync failed: {exc}")
                result_obj.updated += 1
                continue
            # strategy == "fail" already raised above; unreachable.
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"{canonical} already exists",
            )

        # New row
        sync_only = _sync_only_refusal(canonical, fields, None)
        if sync_only is not None:
            result_obj.errors.append(sync_only)
            continue
        boundary = _boundary_host_refusal(subnet, canonical, fields)
        if boundary is not None:
            result_obj.errors.append(boundary)
            continue
        row_zone_id, zone_err = _fqdn_zone(row, fields.get("hostname"), zone_names)
        if zone_err is None:
            zone_err = await _other_tenant_name(db, subnet, fields, None, row_zone_id)
        if zone_err is not None:
            result_obj.errors.append(f"{canonical}: {zone_err}")
            continue
        ip_status = fields.get("status") or "allocated"
        new_ip = IPAddress(
            subnet_id=subnet.id,
            address=canonical,
            status=ip_status,
            hostname=fields.get("hostname"),
            mac_address=fields.get("mac_address"),
            duid=fields.get("duid"),
            description=fields.get("description") or "",
            icon=fields.get("icon"),
            tags=fields.get("tags") or {},
            custom_fields=fields.get("custom_fields") or {},
        )
        db.add(new_ip)
        await db.flush()
        existing[canonical] = new_ip
        audit_rows.append(
            AuditLog(
                user_id=current_user.id,
                user_display_name=current_user.display_name,
                auth_source=current_user.auth_source,
                action="create",
                resource_type="ip_address",
                resource_id=str(new_ip.id),
                resource_display=f"{canonical} ({new_ip.hostname or ''})",
                new_value={**fields, "address": canonical, "import": True},
                result="success",
            )
        )
        if new_ip.hostname and ip_status in NO_DNS_STATUSES:
            without_dns += 1
            if ip_status == "orphan":
                # A deleted address keeps the zone it was in, so that
                # Restore publishes it there.
                new_ip.forward_zone_id = row_zone_id or await _resolve_effective_zone(db, subnet)
        elif new_ip.hostname:
            try:
                _count_dns_sync(
                    result_obj,
                    canonical,
                    new_ip,
                    await _sync_dns_record(
                        db,
                        new_ip,
                        subnet,
                        zone_id=row_zone_id,
                        action="create",
                        refusal_user=current_user,
                    ),
                )
            except Exception as exc:  # noqa: BLE001
                # Don't fail the whole import — user can re-run DNS Sync after.
                result_obj.errors.append(f"{canonical}: DNS sync failed: {exc}")
        if ip_status == "static_dhcp" and (new_ip.mac_address or new_ip.duid):
            entry = audit_rows[-1]
            await _sync_dhcp(new_ip, canonical)
            _audit_stored_status(entry, new_ip, ip_status)
        result_obj.created += 1

    # #7: surface a permission-blocked batch distinctly. ``skipped_no_perm``
    # already carries the per-row count, but a fully RBAC-blocked import would
    # otherwise return created=0 / updated=0 with no ``errors`` entry — which
    # reads as a benign no-op rather than the authorization failure it is. When
    # nothing landed AND at least one row was permission-blocked, add a clear
    # error so the caller can tell "blocked" apart from "already exists" / empty.
    if result_obj.skipped_no_perm and not result_obj.created and not result_obj.updated:
        result_obj.errors.append(
            f"Permission denied: {result_obj.skipped_no_perm} row(s) fall outside "
            "the subnet or any address set you can write — nothing was imported."
        )

    if without_dns:
        result_obj.errors.append(
            f"{without_dns} address(es) written without DNS records: IPAM publishes "
            "none for a deleted (orphan), network or broadcast address."
        )

    # Recount from the rows with the product's own rule (#2411), then roll the
    # change up every block on the chain (#2981). A created ``available`` row is
    # free and an overwritten status can move a row in or out of the count, so
    # a running delta is not the answer.
    db.add_all(audit_rows)
    if result_obj.created or result_obj.updated:
        await db.flush()
        await _update_utilization(db, subnet.id)
        await db.flush()
        await _update_blocks_utilization(db, [subnet.block_id])

    logger.info(
        "ipam_address_import_committed",
        subnet_id=str(subnet.id),
        created=result_obj.created,
        updated=result_obj.updated,
        skipped=result_obj.skipped,
        skipped_no_perm=result_obj.skipped_no_perm,
        dns_synced=result_obj.dns_synced,
        errors=len(result_obj.errors),
    )
    return result_obj
