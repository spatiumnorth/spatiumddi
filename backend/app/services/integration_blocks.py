"""The blocks that integrations add to an IP space by themselves (#7324).

Two live blocks at the same level never overlap: New Block moves the blocks inside a
new, larger one under it, and every other way through the API refuses such a pair. A
mirror adds its rows without the API, so it has to keep to that rule by itself:

* :func:`add_private_blocks`, in the mirror's subnet step, adds a private block only
  for a network that no block of the space holds.
* :func:`nest_blocks`, after the mirror's commit, moves a top-level block that stands
  inside another one under it. That also puts a space right that an older release left
  with such a pair.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from itertools import batched
from typing import Any

import structlog
from fastapi import HTTPException
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.ipam import IPBlock
from app.services.audit_chain import lock_audit_chain
from app.services.integration_ownership import INTEGRATION_OWNERSHIP, owning_integration
from app.services.lock_order import IPAM_SPACE_LOCK_TIMEOUT, lock_ipam_restructure

logger = structlog.get_logger(__name__)

# Keeps the tree tidy: a 172.20.0.0/16 bridge lands under 172.16.0.0/12 instead of in a
# top-level block of its own. RFC 1918, and RFC 6598 CGNAT (100.64/10), which isn't
# strictly private but shows up in container networks often enough (Tailscale, the k3s
# service CIDR on some distros) to be treated the same.
PRIVATE_SUPERNETS = tuple(
    ipaddress.IPv4Network(cidr)
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
)


def _private_supernet_of(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> str | None:
    """The private range that ``net`` is a part of. Only IPv4: IPv6 ULA (fc00::/7) is a
    future extension."""
    if isinstance(net, ipaddress.IPv4Network):
        for supernet in PRIVATE_SUPERNETS:
            if net.subnet_of(supernet) and net != supernet:
                return str(supernet)
    return None


async def add_private_blocks(
    db: AsyncSession,
    own_fk: str,
    target_id: Any,
    space_id: Any,
    blocks: list[IPBlock],
    networks: Iterable[str],
) -> int:
    """Add a private block, such as 10.0.0.0/8, for each of ``networks`` that none of
    ``blocks``, the live ones of the space, holds. They join ``blocks``; returns how many.

    The target's own blocks do not count, since its subnets move out of those. No
    integration owns a private block: it outlives the target, and other integrations
    and people share it.

    Pass only what this sync mirrors: a network that is left out for now needs no block.
    """
    there = {str(block.network) for block in blocks}
    holders = [
        ipaddress.ip_network(str(block.network))
        for block in blocks
        if getattr(block, own_fk) != target_id
    ]
    added = 0
    for network in networks:
        try:
            net = ipaddress.ip_network(network, strict=False)
        except ValueError:
            continue  # the sync reports it
        supernet = _private_supernet_of(net)
        if supernet is None or supernet in there:
            continue
        if any(net.version == h.version and net.subnet_of(h) for h in holders):  # type: ignore[arg-type]
            continue
        block = IPBlock(
            space_id=space_id,
            network=supernet,
            name=f"Private {supernet}",
            description=f"Auto-created as the private-address parent for {network}",
        )
        db.add(block)
        await db.flush()
        blocks.append(block)
        there.add(supernet)
        added += 1
    return added


def _hands_down(block: IPBlock) -> bool:
    """Whether what is under ``block`` gets a setting from it."""
    return bool(
        not (
            block.dns_inherit_settings
            and block.dhcp_inherit_settings
            and block.ddns_inherit_settings
        )
        or block.do_not_probe
        or block.vrf_id
        or block.asn_id
        or block.custom_fields
        or block.tags
    )


def _to_nest(blocks: Iterable[IPBlock]) -> list[tuple[IPBlock, list[IPBlock]]]:
    """Each of ``blocks`` that has to move, with the live blocks around it, the smallest
    last: it belongs under that one. ``blocks`` are all those of a space, the ones in the
    Trash as well, each after the blocks that contain it.

    Those are the top-level blocks inside a live one. In the Trash as well, or their
    Restore would be refused. And each block that somebody put past such a one, straight
    into the larger one, or the two would overlap at the same level: they move together,
    or none of them does.

    A block stays when the move would give it a setting of a block around it: nothing that
    a person set may change its effect. Also when the smallest block around it belongs to an
    integration: that one goes when its network does, unless there is a block in it.
    """
    misplaced: dict[Any, tuple[IPBlock, list[IPBlock]]] = {}
    moving: set[Any] = set()
    together: list[set[Any]] = []
    stray: set[Any] = set()
    around: list[tuple[Any, IPBlock]] = []
    for block in blocks:
        net = ipaddress.ip_network(str(block.network))
        while around and not (
            net.version == around[-1][0].version and net.subnet_of(around[-1][0])
        ):
            around.pop()
        if around and around[-1][0] == net and block.deleted_at is None:
            stray |= {block.id, around[-1][1].id}  # two with the same CIDR (#6273)
        holders = [holder for outer, holder in around if outer != net]
        levels = [None, *(holder.id for holder in holders)]
        if block.parent_block_id not in levels:
            stray.add(block.id)  # its parent is in the Trash, or does not contain it
        elif block.parent_block_id != levels[-1]:
            misplaced[block.id] = block, holders
            between = holders[levels.index(block.parent_block_id) :]
            if owning_integration(holders[-1]) is None and not any(
                holder.id in stray or _hands_down(holder) for holder in between
            ):
                moving.add(block.id)
            if block.parent_block_id:
                together.append({block.id, *(b.id for b in between if b.id in misplaced)})
        if block.deleted_at is None:
            around.append((net, block))
    moving -= stray
    while apart := [group for group in together if group & moving and not group <= moving]:
        moving.difference_update(*apart)
    return [misplaced[block_id] for block_id in misplaced if block_id in moving]


async def _any_beside(db: AsyncSession, space_id: Any) -> bool:
    """Whether a top-level block of the space, or one in the Trash, is inside a live one."""
    in_order = (IPBlock.network, IPBlock.deleted_at.is_(None))
    top = (
        select(
            IPBlock.network,
            func.lag(IPBlock.network).over(order_by=in_order).label("before"),
            func.lag(IPBlock.deleted_at).over(order_by=in_order).label("before_deleted_at"),
        )
        .where(IPBlock.space_id == space_id, IPBlock.parent_block_id.is_(None))
        .subquery()
    )
    # In this order the first block inside a live one comes right after it.
    beside = (
        select(top.c.network)
        .where(top.c.before.op(">>")(top.c.network), top.c.before_deleted_at.is_(None))
        .limit(1)
        .execution_options(include_deleted=True)
    )
    return await db.scalar(beside) is not None


async def _blocks_of(db: AsyncSession, space_id: Any) -> Iterable[IPBlock]:
    """Every block of the space, in the Trash as well, each after the ones that contain it."""
    rows = await db.execute(
        select(IPBlock)
        .where(IPBlock.space_id == space_id)
        .order_by(IPBlock.network, IPBlock.id)
        .execution_options(include_deleted=True, populate_existing=True)
    )
    return rows.scalars()


async def nest_blocks(db: AsyncSession, own_fk: str, target_id: Any, space_id: Any) -> None:
    """Move every top-level block of the space that stands inside another block under the
    smallest one that holds it, as New Block does. Call it after the sync's commit.

    A transaction of its own, because the move takes the locks of a restructure, and
    those come before any row lock: a sync that waited for them with its rows written
    would stop everybody else, or deadlock. When there is nothing to move it asks once and
    takes no lock. When the space is being changed it moves nothing, and the next sync does.

    The sync is done by now, so nothing that goes wrong here fails it.
    """
    try:
        if await _any_beside(db, space_id) and _to_nest(await _blocks_of(db, space_id)):
            async with db.begin_nested():
                await _nest(db, own_fk, target_id, space_id)
    except Exception as exc:  # noqa: BLE001
        busy = isinstance(exc, HTTPException) or (
            isinstance(exc, DBAPIError) and getattr(exc.orig, "sqlstate", None) == "55P03"
        )
        if busy:
            logger.info("ip_blocks_not_nested_yet", space_id=str(space_id), reason=str(exc))
        else:
            logger.warning("ip_blocks_not_nested", space_id=str(space_id), exc_info=True)
    await db.commit()


async def _nest(db: AsyncSession, own_fk: str, target_id: Any, space_id: Any) -> None:
    # The router imports this package's callers.
    from app.api.v1.ipam.router import _update_blocks_utilization  # noqa: PLC0415

    # No wait without an end: the sync is done, and its worker has others to run.
    await db.execute(
        text("SELECT set_config('lock_timeout', :value, true)"), {"value": IPAM_SPACE_LOCK_TIMEOUT}
    )
    await lock_ipam_restructure(db, space_ids=[space_id], hold=False, write_lock=True)
    moves = _to_nest(await _blocks_of(db, space_id))  # again: now nobody else moves one
    if not moves:
        return
    # A recount's order: the audit chain, then the rows. Never waiting for a row, as its
    # holder may be waiting for the audit chain.
    await lock_audit_chain(db)
    ids = sorted({b.id for block, around in moves for b in (block, *around)})
    for chunk in batched(ids, 10_000):  # one statement takes 32,767 values at most
        await db.execute(
            select(IPBlock.id)
            .where(IPBlock.id.in_(chunk))
            .order_by(IPBlock.id)
            .with_for_update(nowait=True, key_share=True)
            .execution_options(include_deleted=True)
        )
    for block, around in moves:
        was, holder = block.parent_block_id, around[-1]
        block.parent_block_id = holder.id
        db.add(
            AuditLog(
                user_display_name="system",
                auth_source="system",
                action="update",
                resource_type="ip_block",
                resource_id=str(block.id),
                resource_display=f"{block.network} ({block.name})",
                changed_fields=["parent_block_id"],
                old_value={"parent_block_id": was and str(was)},
                new_value={
                    "parent_block_id": str(holder.id),
                    "integration": INTEGRATION_OWNERSHIP[own_fk],
                    "target_id": str(target_id),
                    "reason": f"block {holder.network} is the smallest one that contains it",
                },
                result="success",
            )
        )
    await db.flush()
    await _update_blocks_utilization(db, {around[-1].id for _, around in moves})
    logger.info(
        "ip_blocks_nested",
        space_id=str(space_id),
        moved={str(block.network): str(around[-1].network) for block, around in moves},
    )


__all__ = ["add_private_blocks", "nest_blocks"]
