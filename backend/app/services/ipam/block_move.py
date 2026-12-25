"""Block-move — relocate an ``IPBlock`` and everything under it into a
different ``IPSpace`` (issue #27).

Mirrors the resize service's preview / commit shape:

* ``preview_move`` — pure read; assembles a ``MovePlan`` describing
  every row that will move + every integration-blocker that would
  refuse the commit. UI renders this for typed-CIDR confirmation.
* ``commit_move`` — single-transaction rewrite. Takes a per-block
  advisory xact-lock to serialise concurrent move attempts on the
  same block, re-runs the plan-assembly to catch races (overlap
  appeared, integration row appeared between preview and commit),
  then rewrites ``space_id`` on the moved block + all descendant
  blocks + all descendant subnets + the active subnet holds inside the
  moved block, in one go.

Why a separate service module instead of folding into
``services.ipam.resize``? Resize and move share infra (advisory
lock + descendant walk) but the operator-facing semantics are
different. Keeping them separate keeps each module's contract
narrow and lets the audit-log surface a clean ``block.moved``
action distinct from ``block.resized``.
"""

from __future__ import annotations

import ipaddress
import uuid
import zlib
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import or_, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.subnet_hold import SubnetHold
from app.models.tenant import Tenant
from app.services.integration_ownership import INTEGRATION_OWNERSHIP, owning_integration
from app.services.lock_order import lock_ipam_spaces, lock_subnet_allocation

# Advisory-lock namespace for block-move. Distinct from the resize
# namespaces so a move and a resize on the *same* block don't
# accidentally serialise against each other (they target different
# columns; either should serialise against itself but they're
# disjoint).
_LOCK_NS_BLOCK_MOVE = 0x49504D33  # "IPM3"


class BlockMoveError(Exception):
    """Service-layer exception with an HTTP status code attached."""

    def __init__(self, message: str, *, status_code: int = 422) -> None:
        super().__init__(message)
        self.status_code = status_code


# ── Plan dataclasses ────────────────────────────────────────────────────────


@dataclass
class IntegrationBlocker:
    """A descendant row that the reconciler would re-create after a move,
    so the move would be a silent no-op or a desync. Surface in preview;
    refuse on commit."""

    kind: str  # "block" | "subnet" | "ip_address"
    resource_id: str  # uuid as str
    network: str  # CIDR or IP for human display
    integration: str  # an ``INTEGRATION_OWNERSHIP`` name, e.g. "unifi"


@dataclass
class MovePlan:
    block_id: str
    block_network: str
    source_space_id: str
    target_space_id: str
    target_parent_id: str | None
    descendant_block_ids: list[str]
    descendant_subnet_ids: list[str]
    descendant_ip_count: int
    reparent_chain_block_ids: list[str] = field(default_factory=list)
    integration_blockers: list[IntegrationBlocker] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    # Subnets in the Trash under the moved subtree. They move with it (#3436),
    # but the counts and the integration blockers cover live subnets only.
    trashed_subnet_ids: list[str] = field(default_factory=list)
    # Active holds that move with the block to another space (#5997).
    hold_ids: list[str] = field(default_factory=list)


@dataclass
class MoveResult:
    block_id: str
    source_space_id: str
    target_space_id: str
    target_parent_id: str | None
    blocks_moved: int  # incl. the moved block itself
    subnets_moved: int
    addresses_in_moved_subtree: int
    reparented_block_ids: list[str]
    holds_moved: int = 0


# ── Helpers ─────────────────────────────────────────────────────────────────


def _advisory_lock_key(resource_id: uuid.UUID) -> tuple[int, int]:
    key = zlib.crc32(str(resource_id).encode("utf-8"))
    if key >= 2**31:
        key -= 2**32
    return (_LOCK_NS_BLOCK_MOVE, key)


async def _try_advisory_lock(db: AsyncSession, resource_id: uuid.UUID) -> bool:
    ns, key = _advisory_lock_key(resource_id)
    row = (
        await db.execute(
            text("SELECT pg_try_advisory_xact_lock(:ns, :key)"),
            {"ns": ns, "key": key},
        )
    ).scalar_one()
    return bool(row)


async def _collect_descendants(
    db: AsyncSession, root_block_id: uuid.UUID
) -> tuple[list[str], list[str], list[str], int]:
    """Return ``(descendant_block_ids, descendant_subnet_ids,
    trashed_subnet_ids, address_count)`` rooted at ``root_block_id``
    (exclusive of the root). Descendant subnet IDs cover every live
    subnet under any descendant block; address count is a SUM across
    those subnets.

    ``trashed_subnet_ids`` are the subnets in the Trash under the same
    blocks. Their space follows the block too, as the trashed descendant
    blocks' does, so a restore brings them back beside their block
    (#3436). They stay out of the counts and the integration blockers.
    """
    blocks = (
        await db.execute(
            text("""
                WITH RECURSIVE descendants AS (
                    SELECT id FROM ip_block WHERE parent_block_id = CAST(:root AS uuid)
                    UNION ALL
                    SELECT b.id FROM ip_block b
                    INNER JOIN descendants d ON b.parent_block_id = d.id
                )
                SELECT id FROM descendants
                """),
            {"root": str(root_block_id)},
        )
    ).fetchall()
    descendant_block_ids = [str(r[0]) for r in blocks]
    # Subnets are direct children of blocks (block_id FK); collect
    # under the moved block AND every descendant block, the Trash
    # included, and keep the two apart.
    block_filter = [str(root_block_id), *descendant_block_ids]
    subnets = (
        await db.execute(
            text(
                "SELECT id, deleted_at IS NOT NULL FROM subnet "
                "WHERE block_id = ANY(CAST(:ids AS uuid[]))"
            ),
            {"ids": block_filter},
        )
    ).fetchall()
    descendant_subnet_ids = [str(r[0]) for r in subnets if not r[1]]
    trashed_subnet_ids = [str(r[0]) for r in subnets if r[1]]
    address_count = 0
    if descendant_subnet_ids:
        address_count = int(
            (
                await db.execute(
                    text(
                        "SELECT COUNT(*) FROM ip_address "
                        "WHERE subnet_id = ANY(CAST(:ids AS uuid[]))"
                    ),
                    {"ids": descendant_subnet_ids},
                )
            ).scalar_one()
        )
    return descendant_block_ids, descendant_subnet_ids, trashed_subnet_ids, address_count


def _owned_by_any(model: Any) -> Any:
    """SQL: some integration owns this row."""
    return or_(*(getattr(model, fk).is_not(None) for fk in INTEGRATION_OWNERSHIP))


def _with_owners(*columns: Any, model: Any) -> Any:
    """SELECT ``columns`` plus every ownership FK, so the result rows can go
    straight to ``owning_integration``."""
    return select(*columns, *(getattr(model, fk) for fk in INTEGRATION_OWNERSHIP))


async def _collect_integration_blockers(
    db: AsyncSession,
    moved_block_id: uuid.UUID,
    descendant_block_ids: list[str],
    descendant_subnet_ids: list[str],
) -> list[IntegrationBlocker]:
    """Find every block / subnet / IP under the moved subtree that's
    owned by an integration reconciler. Moving such rows would cause
    the reconciler to immediately re-create them in the original
    space on its next sweep, leaving the move as a silent no-op
    that desynchronises provenance. Refuse the commit instead.

    Every integration ownership FK counts (``app.services.
    integration_ownership``). Until #1135 this checked four of them, so a
    block holding UniFi / OPNsense / Cloud / NetBird / firewall-owned rows
    moved, and the reconciler re-created them in the source space.
    ``include_deleted`` keeps the old raw SQL's behaviour: soft-deleted
    rows move with the block, so they block it too. The subnets checked
    are the live ones, as they always were: the trashed subnets move as
    well (#3436), but they do not refuse the move.
    """
    block_ids = [uuid.UUID(i) for i in (str(moved_block_id), *descendant_block_ids)]
    subnet_ids = [uuid.UUID(i) for i in descendant_subnet_ids]
    queries: list[tuple[str, Any]] = [
        (
            "block",
            _with_owners(IPBlock.id, IPBlock.network, model=IPBlock).where(
                IPBlock.id.in_(block_ids), _owned_by_any(IPBlock)
            ),
        )
    ]
    if subnet_ids:
        queries.append(
            (
                "subnet",
                _with_owners(Subnet.id, Subnet.network, model=Subnet).where(
                    Subnet.id.in_(subnet_ids), _owned_by_any(Subnet)
                ),
            )
        )
        # Also surface integration-owned IPAddress rows under the moved
        # subtree. Same blast radius — IP rows owned by an integration
        # would get re-created in the source space on the next sweep.
        queries.append(
            (
                "ip_address",
                _with_owners(IPAddress.id, IPAddress.address, model=IPAddress)
                .where(IPAddress.subnet_id.in_(subnet_ids), _owned_by_any(IPAddress))
                .limit(50),
            )
        )

    blockers: list[IntegrationBlocker] = []
    for kind, stmt in queries:
        rows = (await db.execute(stmt.execution_options(include_deleted=True))).all()
        for row in rows:
            integration = owning_integration(row)
            assert integration is not None  # the WHERE requires an owner
            blockers.append(
                IntegrationBlocker(
                    kind=kind,
                    resource_id=str(row[0]),
                    network=str(row[1]),
                    integration=integration,
                )
            )
    return blockers


async def _check_overlap_in_target(
    db: AsyncSession,
    moved_block: IPBlock,
    target_space_id: uuid.UUID,
    target_parent_id: uuid.UUID | None,
) -> list[str]:
    """Re-run the same overlap rule ``create_block`` uses, against the
    target space's blocks at the destination level. Returns the list
    of block IDs that the moved block will SUPERNET (those reparent
    under it at commit). Raises ``BlockMoveError`` on any partial
    overlap or strict-subset where the target parent isn't already
    set right.
    """
    moved_net = ipaddress.ip_network(str(moved_block.network), strict=False)

    # deleted_at IS NULL: raw SQL bypasses the ORM soft-delete filter. A trashed
    # block frees its CIDR for a move as it does for a create (#490), and stays
    # off the reparent chain, so a move never rewrites a row in the Trash (#3418).
    if target_parent_id is None:
        sql = (
            "SELECT id, network::text FROM ip_block "
            "WHERE space_id = CAST(:space AS uuid) "
            "AND parent_block_id IS NULL "
            "AND network && CAST(:net AS cidr) "
            "AND id != CAST(:self AS uuid) "
            "AND deleted_at IS NULL"
        )
        params: dict[str, Any] = {
            "space": str(target_space_id),
            "net": str(moved_net),
            "self": str(moved_block.id),
        }
    else:
        sql = (
            "SELECT id, network::text FROM ip_block "
            "WHERE space_id = CAST(:space AS uuid) "
            "AND parent_block_id = CAST(:parent AS uuid) "
            "AND network && CAST(:net AS cidr) "
            "AND id != CAST(:self AS uuid) "
            "AND deleted_at IS NULL"
        )
        params = {
            "space": str(target_space_id),
            "parent": str(target_parent_id),
            "net": str(moved_net),
            "self": str(moved_block.id),
        }

    rows = (await db.execute(text(sql), params)).fetchall()
    reparent: list[str] = []
    for row in rows:
        sibling_id = str(row[0])
        sibling_net = ipaddress.ip_network(str(row[1]), strict=False)
        if sibling_net == moved_net:
            raise BlockMoveError(
                f"Target space already has a block {moved_net} at this level",
                status_code=409,
            )
        if sibling_net.subnet_of(moved_net):  # type: ignore[arg-type]
            reparent.append(sibling_id)
            continue
        if moved_net.subnet_of(sibling_net):  # type: ignore[arg-type]
            raise BlockMoveError(
                f"Target space contains an existing block {sibling_net} that "
                f"would supernet the moved block {moved_net}; pick that block "
                f"as the target parent instead.",
                status_code=409,
            )
        raise BlockMoveError(
            f"Block {moved_net} overlaps with an existing block {sibling_net} "
            f"in the target space.",
            status_code=409,
        )
    return reparent


async def _check_subnet_overlap_in_target(
    db: AsyncSession,
    moved_block: IPBlock,
    target_space_id: uuid.UUID,
    descendant_subnet_ids: list[str],
    descendant_block_ids: list[str],
    reparent_chain: list[str],
) -> None:
    """Refuse a move that would leave two overlapping live subnets in the target
    space, the rule ``create_subnet`` and the Trash restore enforce (#3923).

    Subnets carry their own ``space_id``, so the block-level check above never
    sees them. Only a cross-space move can introduce an overlap. Also refuses a
    moved child block that would sit at the same level as, and overlap, a
    target block being re-parented under the moved block.
    """
    if descendant_subnet_ids and moved_block.space_id != target_space_id:
        row = (
            await db.execute(
                text(
                    "SELECT m.network::text, t.network::text FROM subnet m "
                    "JOIN subnet t ON t.space_id = CAST(:space AS uuid) "
                    "AND t.network && m.network "
                    "WHERE m.id = ANY(CAST(:ids AS uuid[])) "
                    "AND t.id != m.id AND t.deleted_at IS NULL "
                    "AND NOT (t.id = ANY(CAST(:ids AS uuid[]))) "
                    "ORDER BY m.network LIMIT 1"
                ),
                {"space": str(target_space_id), "ids": descendant_subnet_ids},
            )
        ).first()
        if row:
            raise BlockMoveError(
                f"Subnet {row[0]} in the moved block overlaps with existing subnet "
                f"{row[1]} in the target space.",
                status_code=409,
            )
    if reparent_chain:
        row = (
            await db.execute(
                text(
                    "SELECT c.network::text, r.network::text FROM ip_block c "
                    "JOIN ip_block r ON r.network && c.network "
                    "WHERE c.parent_block_id = CAST(:moved AS uuid) "
                    "AND c.deleted_at IS NULL "
                    "AND r.id = ANY(CAST(:reparent AS uuid[])) AND r.deleted_at IS NULL "
                    "LIMIT 1"
                ),
                {"moved": str(moved_block.id), "reparent": reparent_chain},
            )
        ).first()
        if row:
            raise BlockMoveError(
                f"Child block {row[0]} of the moved block overlaps with block {row[1]} "
                f"in the target space that would be re-parented under it.",
                status_code=409,
            )


async def _collect_holds(
    db: AsyncSession,
    moved_block: IPBlock,
    descendant_block_ids: list[str],
) -> tuple[list[str], list[str]]:
    """Return ``(moving_hold_ids, wider_hold_networks)`` for a cross-space move.

    A hold claims a CIDR of a space, so every active hold inside the moved
    block's network goes with it (#5997), whichever block its ``block_id``
    names: it may still name the parent (the hold predates the moved child) or
    nothing (its block was deleted). A hold naming a block of the moved
    subtree goes too. A hold wider than the moved block cannot be split: it
    stays, and is returned so the preview can say so. Released and converted
    holds claim nothing and stay as history.
    """
    block_ids = [str(moved_block.id), *descendant_block_ids]
    rows = (
        await db.execute(
            text(
                "SELECT id, network::text, "
                "network <<= CAST(:net AS cidr) "
                "OR COALESCE(block_id = ANY(CAST(:ids AS uuid[])), false) "
                "FROM subnet_hold "
                "WHERE space_id = CAST(:space AS uuid) AND status = 'active' "
                "AND network && CAST(:net AS cidr) ORDER BY network"
            ),
            {
                "space": str(moved_block.space_id),
                "net": str(moved_block.network),
                "ids": block_ids,
            },
        )
    ).fetchall()
    return [str(r[0]) for r in rows if r[2]], [str(r[1]) for r in rows if not r[2]]


async def _check_holds_in_target(
    db: AsyncSession,
    target_space_id: uuid.UUID,
    descendant_subnet_ids: list[str],
    hold_ids: list[str],
) -> None:
    """Refuse a cross-space move that would put a subnet and an active hold, or
    two active holds, on the same addresses of the target space (#5997)."""
    params = {"space": str(target_space_id), "subnets": descendant_subnet_ids, "holds": hold_ids}
    checks = (
        (
            "SELECT m.network::text, h.network::text FROM subnet m "
            "JOIN subnet_hold h ON h.network && m.network "
            "WHERE m.id = ANY(CAST(:subnets AS uuid[])) "
            "AND h.space_id = CAST(:space AS uuid) AND h.status = 'active' "
            "ORDER BY m.network LIMIT 1",
            "Subnet {0} in the moved block overlaps a hold on {1} in the target space; "
            "release or convert the hold first.",
        ),
        (
            "SELECT m.network::text, h.network::text FROM subnet_hold m "
            "JOIN subnet_hold h ON h.network && m.network "
            "WHERE m.id = ANY(CAST(:holds AS uuid[])) "
            "AND h.space_id = CAST(:space AS uuid) AND h.status = 'active' "
            "ORDER BY m.network LIMIT 1",
            "The hold on {0} in the moved block overlaps a hold on {1} in the target "
            "space; release one of them first.",
        ),
        (
            "SELECT m.network::text, t.network::text FROM subnet_hold m "
            "JOIN subnet t ON t.network && m.network "
            "WHERE m.id = ANY(CAST(:holds AS uuid[])) "
            "AND t.space_id = CAST(:space AS uuid) AND t.deleted_at IS NULL "
            "AND NOT (t.id = ANY(CAST(:subnets AS uuid[]))) "
            "ORDER BY m.network LIMIT 1",
            "The hold on {0} in the moved block overlaps existing subnet {1} in the "
            "target space; release the hold first.",
        ),
    )
    for sql, message in checks:
        row = (await db.execute(text(sql), params)).first()
        if row:
            raise BlockMoveError(message.format(row[0], row[1]), status_code=409)


async def _validate_target_parent(
    db: AsyncSession,
    moved_block: IPBlock,
    target_space_id: uuid.UUID,
    target_parent_id: uuid.UUID,
) -> None:
    parent = await db.get(IPBlock, target_parent_id)
    if parent is None:
        raise BlockMoveError("Target parent block not found", status_code=404)
    if parent.space_id != target_space_id:
        raise BlockMoveError(
            "Target parent block does not belong to the target space",
            status_code=422,
        )
    if parent.id == moved_block.id:
        raise BlockMoveError("Target parent cannot be the moved block itself", status_code=422)
    parent_net = ipaddress.ip_network(str(parent.network), strict=False)
    moved_net = ipaddress.ip_network(str(moved_block.network), strict=False)
    if not moved_net.subnet_of(parent_net):  # type: ignore[arg-type]
        raise BlockMoveError(
            f"Moved block {moved_net} is not contained in target parent {parent_net}",
            status_code=422,
        )
    if moved_net == parent_net:
        raise BlockMoveError(
            "Moved block and target parent are the same CIDR; pick the parent's "
            "parent or remove the target_parent_id to land at top level.",
            status_code=422,
        )


# ── Plan assembly ───────────────────────────────────────────────────────────


async def assemble_move_plan(
    db: AsyncSession,
    moved_block: IPBlock,
    target_space_id: uuid.UUID,
    target_parent_id: uuid.UUID | None,
    *,
    name_tenants: bool = False,
) -> MovePlan:
    """Pure read — gather everything the operator needs to see in
    preview, plus everything the commit path needs to verify before
    writes. Both ``preview_move`` and ``commit_move`` call this; the
    commit path re-runs it under an advisory lock to detect races.
    """
    target_space = await db.get(IPSpace, target_space_id)
    if target_space is None:
        raise BlockMoveError("Target IP space not found", status_code=404)
    if target_space.id == moved_block.space_id and target_parent_id is None:
        raise BlockMoveError(
            "Block is already at top level of this space — nothing to do.",
            status_code=422,
        )

    if target_parent_id is not None:
        await _validate_target_parent(db, moved_block, target_space_id, target_parent_id)

    (
        descendant_block_ids,
        descendant_subnet_ids,
        trashed_subnet_ids,
        ip_count,
    ) = await _collect_descendants(db, moved_block.id)

    blockers = await _collect_integration_blockers(
        db, moved_block.id, descendant_block_ids, descendant_subnet_ids
    )

    reparent_chain = await _check_overlap_in_target(
        db, moved_block, target_space_id, target_parent_id
    )
    await _check_subnet_overlap_in_target(
        db,
        moved_block,
        target_space_id,
        descendant_subnet_ids,
        descendant_block_ids,
        reparent_chain,
    )

    # Holds are keyed by space, so only a cross-space move touches them.
    hold_ids: list[str] = []
    wider_holds: list[str] = []
    if moved_block.space_id != target_space_id:
        hold_ids, wider_holds = await _collect_holds(db, moved_block, descendant_block_ids)
        await _check_holds_in_target(db, target_space_id, descendant_subnet_ids, hold_ids)

    # Soft warnings — non-blocking, surfaced in preview.
    warnings: list[str] = [
        f"The hold on {network} covers more than the moved block. It stays in the "
        "source space, so the moved addresses are not held in the target space."
        for network in wider_holds
    ]
    src_space = await db.get(IPSpace, moved_block.space_id)
    if (
        src_space
        and target_space
        and src_space.vrf_id is not None
        and target_space.vrf_id is not None
        and src_space.vrf_id != target_space.vrf_id
    ):
        warnings.append(
            "Source and target spaces have different VRFs — moved block will "
            "inherit the target space's VRF unless it overrides via vrf_id."
        )
    if src_space and target_space.tenant_id != src_space.tenant_id:
        # The tenant boundary (#4263): a move across it changes who can see
        # the block, and two spaces can share a name across tenants, so the
        # preview names both sides (#5922).
        # Tenant names are superadmin-only (the tenants router refuses
        # everyone else), so any other caller gets the warning unnamed.
        async def _tenant_label(tenant_id: uuid.UUID | None) -> str:
            if tenant_id is None:
                return "no tenant (install-wide)"
            if not name_tenants:
                return "a tenant"
            tenant = await db.get(Tenant, tenant_id)
            return f"tenant {tenant.name!r}" if tenant else "a tenant"

        if name_tenants:
            warnings.append(
                f"Target space {target_space.name!r} belongs to "
                f"{await _tenant_label(target_space.tenant_id)}, but the block's "
                f"current space {src_space.name!r} belongs to "
                f"{await _tenant_label(src_space.tenant_id)}. Moving it changes "
                "which tenant owns the block and everything under it."
            )
        else:
            warnings.append(
                f"Target space {target_space.name!r} belongs to a different tenant "
                f"than the block's current space {src_space.name!r}. Moving it "
                "changes which tenant owns the block and everything under it."
            )
    if owning_integration(moved_block) is not None:
        # Caught by integration-blocker collection above too; this
        # warning is the heads-up version surfaced even when the
        # operator hasn't drilled into the blocker list.
        warnings.append(
            "The moved block itself is owned by an integration reconciler — "
            "the move will be refused unless the integration is detached first."
        )

    return MovePlan(
        block_id=str(moved_block.id),
        block_network=str(moved_block.network),
        source_space_id=str(moved_block.space_id),
        target_space_id=str(target_space_id),
        target_parent_id=str(target_parent_id) if target_parent_id else None,
        descendant_block_ids=descendant_block_ids,
        descendant_subnet_ids=descendant_subnet_ids,
        descendant_ip_count=ip_count,
        reparent_chain_block_ids=reparent_chain,
        integration_blockers=blockers,
        warnings=warnings,
        trashed_subnet_ids=trashed_subnet_ids,
        hold_ids=hold_ids,
    )


# ── Public API ──────────────────────────────────────────────────────────────


async def preview_move(
    db: AsyncSession,
    moved_block: IPBlock,
    target_space_id: uuid.UUID,
    target_parent_id: uuid.UUID | None,
    *,
    name_tenants: bool = False,
) -> MovePlan:
    return await assemble_move_plan(
        db, moved_block, target_space_id, target_parent_id, name_tenants=name_tenants
    )


async def commit_move(
    db: AsyncSession,
    moved_block: IPBlock,
    target_space_id: uuid.UUID,
    target_parent_id: uuid.UUID | None,
    confirmation_cidr: str,
) -> MoveResult:
    """Commit the move under an advisory xact-lock. Re-runs the full
    plan inside the lock to catch concurrent overlap insertions,
    integration row creation, etc.

    The caller is responsible for committing the transaction — we
    only ``flush`` so the audit-log row written by the router lands
    in the same transaction.
    """
    if confirmation_cidr.strip() != str(moved_block.network):
        raise BlockMoveError(
            f"Confirmation CIDR '{confirmation_cidr}' does not match block "
            f"network '{moved_block.network}'.",
            status_code=422,
        )

    if not await _try_advisory_lock(db, moved_block.id):
        raise BlockMoveError(
            "Another move is in progress for this block. Try again shortly.",
            status_code=423,
        )

    plan = await assemble_move_plan(db, moved_block, target_space_id, target_parent_id)

    # #6334 — a bulk allocate holds the audit-chain lock when it writes its
    # subnet's counters, and this writes the subnet rows before it takes that
    # lock: take each subnet's allocation gate before the first row lock. The
    # wait can be long (a split is another holder), so read the plan again.
    await lock_subnet_allocation(
        db, *(uuid.UUID(s) for s in (*plan.descendant_subnet_ids, *plan.trashed_subnet_ids))
    )
    # #6273 — creates in the target space wait until the move has committed.
    # After the gates: a resize takes a gate, then its space's lock.
    await lock_ipam_spaces(db, [target_space_id])
    plan = await assemble_move_plan(db, moved_block, target_space_id, target_parent_id)

    if plan.integration_blockers:
        # Race-window catch: someone added an integration-owned row
        # between preview and commit. Refuse.
        raise BlockMoveError(
            f"{len(plan.integration_blockers)} integration-owned descendant "
            f"row(s) found — refuse to move. Detach the integration first.",
            status_code=409,
        )

    # ── Apply the rewrite ──────────────────────────────────────────────────
    old_parent_id = moved_block.parent_block_id
    # 1. Moved block itself.
    moved_block.space_id = uuid.UUID(plan.target_space_id)
    moved_block.parent_block_id = (
        uuid.UUID(plan.target_parent_id) if plan.target_parent_id else None
    )

    # 2. Descendant blocks — keep parent FKs intact, just bump space_id.
    if plan.descendant_block_ids:
        await db.execute(
            update(IPBlock)
            .where(IPBlock.id.in_([uuid.UUID(b) for b in plan.descendant_block_ids]))
            .values(space_id=uuid.UUID(plan.target_space_id))
        )

    # 3. Descendant subnets: Subnet has its own space_id column. The ones in
    # the Trash move too, as the trashed descendant blocks do in step 2, so a
    # restore brings them back beside their block (#3436).
    subnet_ids = [*plan.descendant_subnet_ids, *plan.trashed_subnet_ids]
    if subnet_ids:
        await db.execute(
            update(Subnet)
            .where(Subnet.id.in_([uuid.UUID(s) for s in subnet_ids]))
            .values(space_id=uuid.UUID(plan.target_space_id))
        )

    # Holds have their own space_id too (#5997). One naming a block that stays
    # behind, or none, takes the most specific moved block that contains it.
    if plan.hold_ids:
        hold_ids = [uuid.UUID(h) for h in plan.hold_ids]
        await db.execute(
            update(SubnetHold)
            .where(SubnetHold.id.in_(hold_ids))
            .values(space_id=uuid.UUID(plan.target_space_id))
        )
        await db.execute(
            text(
                "UPDATE subnet_hold h SET block_id = ("
                "SELECT b.id FROM ip_block b WHERE b.id = ANY(CAST(:blocks AS uuid[])) "
                "AND b.deleted_at IS NULL AND b.network >>= h.network "
                "ORDER BY masklen(b.network) DESC LIMIT 1) "
                "WHERE h.id = ANY(CAST(:holds AS uuid[])) "
                "AND (h.block_id IS NULL OR NOT (h.block_id = ANY(CAST(:blocks AS uuid[]))))"
            ),
            {"holds": plan.hold_ids, "blocks": [plan.block_id, *plan.descendant_block_ids]},
        )

    # 4. IPAddress rows live under Subnet (no space_id column) — nothing
    # to rewrite here. ``ip_count`` in the plan is a reporting field.

    # 5. Reparent-chain — top-level target-space siblings that the moved
    # block now supernets get rehomed under it.
    if plan.reparent_chain_block_ids:
        await db.execute(
            update(IPBlock)
            .where(IPBlock.id.in_([uuid.UUID(b) for b in plan.reparent_chain_block_ids]))
            .values(parent_block_id=moved_block.id)
        )

    await db.flush()

    # The subtree left its old parent chain and joined the new one: both
    # rollups (and the moved block's own) are stale until recomputed (#2412).
    # Lazy import: the router imports this module.
    from app.api.v1.ipam.router import _update_block_utilization  # noqa: PLC0415

    if old_parent_id is not None:
        await _update_block_utilization(db, old_parent_id)
    await _update_block_utilization(db, moved_block.id)

    return MoveResult(
        block_id=plan.block_id,
        source_space_id=plan.source_space_id,
        target_space_id=plan.target_space_id,
        target_parent_id=plan.target_parent_id,
        blocks_moved=1 + len(plan.descendant_block_ids),
        subnets_moved=len(plan.descendant_subnet_ids),
        addresses_in_moved_subtree=plan.descendant_ip_count,
        reparented_block_ids=list(plan.reparent_chain_block_ids),
        holds_moved=len(plan.hold_ids),
    )


__all__ = [
    "BlockMoveError",
    "IntegrationBlocker",
    "MovePlan",
    "MoveResult",
    "preview_move",
    "commit_move",
    "assemble_move_plan",
]
