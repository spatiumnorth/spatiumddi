"""Which integration owns an IPAM row (#1135).

Every read-only integration mirror stamps its own provenance FK on the
``IPAddress`` / ``Subnet`` / ``IPBlock`` rows it creates or claims, and must
never claim a row that another integration already owns. The FKs live here
and nowhere else.

Before #1135 each of the seven older reconcilers kept its own hand-written
``row.x_id is not None or …`` chain, and every one had fallen behind as
integrations were added after it. A mirror that misses another's FK claims
that row and stamps ``user_modified_at``, which freezes it for both
integrations and keeps it alive after both let go.

``tests/test_integration_ownership.py`` derives the FK set from the models,
so a new integration's column fails CI until it is added here. It also fails
on any hand-written chain of these columns elsewhere in ``app/``.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple

import structlog
from fastapi import HTTPException
from sqlalchemy import (
    Select,
    String,
    and_,
    cast,
    event,
    exists,
    func,
    not_,
    or_,
    select,
    update,
)
from sqlalchemy.dialects.postgresql import CIDR
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session, SessionTransaction, aliased

from app.core.agent_wake import collecting_wakes
from app.db import exists_including_deleted
from app.models.audit import AuditLog
from app.models.ipam import (
    IP_STATUSES_INTEGRATION_OWNED,
    IPAddress,
    IPBlock,
    IPSpace,
    Subnet,
)

logger = structlog.get_logger(__name__)

#: How many ids or addresses one statement gets. PostgreSQL takes 32,767.
ID_CHUNK = 5000

# Ownership FK → the integration's name, as block-sync targets and the
# block-move blockers report it.
INTEGRATION_OWNERSHIP: dict[str, str] = {
    "kubernetes_cluster_id": "kubernetes",
    "docker_host_id": "docker",
    "proxmox_node_id": "proxmox",
    "tailscale_tenant_id": "tailscale",
    "unifi_controller_id": "unifi",
    "cloud_endpoint_id": "cloud",
    "opnsense_router_id": "opnsense",
    "netbird_instance_id": "netbird",
    "panos_firewall_id": "paloalto",
    "fortinet_firewall_id": "fortinet",
    "meraki_org_id": "meraki",
    "vsphere_target_id": "vsphere",
}

INTEGRATION_OWNERSHIP_FKS: frozenset[str] = frozenset(INTEGRATION_OWNERSHIP)

# The address statuses that only a mirror writes. Not ``dhcp`` (a lease's, and a
# person may set it) nor ``discovered`` (the discovery sweep's). A mirror also
# writes ``reserved``, which says nothing about who did.
MIRROR_STATUSES: frozenset[str] = (IP_STATUSES_INTEGRATION_OWNED - {"dhcp", "discovered"}) | {
    "unifi-client",
    "kubernetes-pod",
}

# #2577 — the audit action of the row ``release_outside_space`` writes for each
# release, one per target per sync that released anything. #3532: also the row
# ``retire_vanished_subnet`` writes when it keeps a subnet whose source network
# is gone. #6830: and the row ``follow_resized_networks`` writes when a changed
# network is left alone. The Integrations dashboard lists these as reconciler
# warnings.
RELEASE_AUDIT_ACTION = "integration.release_outside_space"

# #2577 — the sync error of a target whose IP space is in Trash. The sync
# stops before it fetches or writes anything, so it cannot rebuild blocks,
# subnets and addresses inside a space the operator deleted.
SPACE_IN_TRASH_ERROR = (
    "its IP space is in Trash: nothing was synced. Restore the space, or point "
    "this integration at another IP space (#2577)"
)


def ownership_resource_type(own_fk: str) -> str:
    """The audit ``resource_type`` of the target ``own_fk`` points at —
    ``kubernetes_cluster`` for ``kubernetes_cluster_id``, … — the same string
    each reconciler stamps on its own sync audit row."""
    if own_fk not in INTEGRATION_OWNERSHIP:
        raise ValueError(f"not an integration ownership FK: {own_fk!r}")
    return own_fk.removesuffix("_id")


def owning_integration(row: object) -> str | None:
    """The name of the integration that owns ``row``, or None if none does.

    A row should have at most one owner. If a pre-#1135 cross-claim left it
    with two, this names one of them.
    """
    for fk, name in INTEGRATION_OWNERSHIP.items():
        if getattr(row, fk) is not None:
            return name
    return None


def owned_by_other_integration(row: object, own_fk: str) -> bool:
    """True if an integration other than the one whose FK is ``own_fk`` owns
    ``row``. Another target of the SAME integration is the caller's check:
    each reconciler words that warning for its own kind of target."""
    if own_fk not in INTEGRATION_OWNERSHIP:
        raise ValueError(f"not an integration ownership FK: {own_fk!r}")
    return any(getattr(row, fk) is not None for fk in INTEGRATION_OWNERSHIP if fk != own_fk)


async def subnet_has_surviving_addresses(
    db: AsyncSession, subnet_id: uuid.UUID, own_fk: str
) -> bool:
    """Whether deleting the subnet would cascade-delete addresses that are
    not purely the caller's own (#1558).

    ``IPAddress.subnet_id`` is ON DELETE CASCADE, so deleting a mirrored
    ``Subnet`` takes every address in it with it — including operator
    allocations, rows another integration owns, and the caller's own rows
    an operator edited (``user_modified_at`` set), which the address pass
    would otherwise un-claim and keep. It is the address half of
    :func:`subnet_operator_state`, the full keep test a mirror's vanished
    subnet (:func:`retire_vanished_subnet`) and a target delete both use;
    on its own it misses a DHCP scope on the subnet (#3532).

    The subnet's untouched gateway placeholder (#3347: the UniFi and
    firewall-family mirrors keep one, unowned, as New Subnet does) is not a
    survivor: the system wrote it and nobody has made it theirs, so it goes
    with the subnet rather than keeping a mirror's subnet forever.
    """
    from app.services.integration_claim import kept_content  # noqa: PLC0415
    from app.services.ipam.subnet_placeholders import untouched_gateway_row  # noqa: PLC0415

    if own_fk not in INTEGRATION_OWNERSHIP:
        raise ValueError(f"not an integration ownership FK: {own_fk!r}")
    survivor = or_(
        IPAddress.user_modified_at.is_not(None),
        kept_content(own_fk),
        getattr(IPAddress, own_fk).is_(None),
        *(getattr(IPAddress, fk).is_not(None) for fk in INTEGRATION_OWNERSHIP if fk != own_fk),
    )
    count = await db.scalar(
        select(func.count())
        .select_from(IPAddress)
        .join(Subnet, Subnet.id == IPAddress.subnet_id)
        .where(IPAddress.subnet_id == subnet_id)
        .where(survivor)
        .where(not_(untouched_gateway_row()))
    )
    return bool(count)


def address_registry_ref(address_id: Any) -> Any:
    """An operator registry row points at this address (#2334, #2577).

    OT devices, BACnet devices, E911 bindings and multicast memberships all
    reference ``ip_address`` with ``ON DELETE CASCADE``: deleting the address
    deletes the operator's registry row with it. So an address one of them
    points at is operator content, however purely mirrored it otherwise is.
    ``address_id`` is a column (correlated) or a value."""
    from app.models.bacnet import BACnetDevice  # noqa: PLC0415
    from app.models.e911 import ERLBinding  # noqa: PLC0415
    from app.models.multicast import MulticastMembership  # noqa: PLC0415
    from app.models.ot import OTDevice  # noqa: PLC0415

    return or_(
        exists().where(OTDevice.ip_address_id == address_id),
        exists().where(BACnetDevice.ip_address_id == address_id),
        exists().where(ERLBinding.ip_address_id == address_id),
        exists().where(MulticastMembership.ip_address_id == address_id),
    )


def address_operator_ref(address_id: Any) -> Any:
    """Anything operator-made hangs off this address: a registry row
    (:func:`address_registry_ref`), a DNS record or a DHCP static
    reservation. The one test both :func:`release_integration_rows` (target
    delete) and :func:`release_outside_space` (re-target) use to decide that
    an address must be un-claimed rather than deleted, so the two cannot
    drift."""
    from app.models.dhcp import DHCPStaticAssignment  # noqa: PLC0415
    from app.models.dns import DNSRecord  # noqa: PLC0415

    # A record or reservation in the Trash still points here, and deleting the
    # address would null its link for good; it counts (#3492).
    return or_(
        exists_including_deleted(DNSRecord.ip_address_id == address_id),
        exists_including_deleted(DHCPStaticAssignment.ip_address_id == address_id),
        address_registry_ref(address_id),
    )


def subnet_registry_ref(subnet_id: Any) -> Any:
    """An operator registry row hangs off this subnet with ``ON DELETE
    CASCADE``: an OT zone, an E911 binding or an address set (#2334, #2577)."""
    from app.models.address_set import AddressSet  # noqa: PLC0415
    from app.models.e911 import ERLBinding  # noqa: PLC0415
    from app.models.ot import OTZone  # noqa: PLC0415

    return or_(
        exists().where(OTZone.subnet_id == subnet_id),
        exists().where(ERLBinding.subnet_id == subnet_id),
        exists().where(AddressSet.subnet_id == subnet_id),
    )


def subnet_operator_ref(subnet_id: Any) -> Any:
    """:func:`subnet_registry_ref` plus a subnet-domain link: what makes a
    subnet operator content regardless of the addresses in it."""
    from app.models.ipam import SubnetDomain  # noqa: PLC0415

    return or_(
        subnet_registry_ref(subnet_id),
        exists().where(SubnetDomain.subnet_id == subnet_id),
    )


def _jsonb_nonempty(col: Any) -> Any:
    """SQL twin of ``bool(row.tags)`` / ``bool(row.custom_fields)``."""
    return and_(col.is_not(None), cast(col, String).not_in(("{}", "[]", "null")))


# #3532 / #3503 — the audit rows ``retire_vanished_subnet`` writes, held on the
# session until its commit. A reconciler retires its vanished subnets early in
# a sync and goes on to retract DNS records (its address absence-delete, the
# next subnet's retraction), which bumps zone serials. An audit row added in
# between is flushed by the next query's autoflush, which takes the audit-chain
# lock, so every zone row written after it is written under the lock: the
# order that deadlocks against a record create holding that zone (#3389,
# #3503). Added at commit, they are flushed after every zone write.
_DEFERRED_AUDIT_KEY = "integration_ownership_deferred_audit"


def defer_audit(db: AsyncSession, row: AuditLog) -> None:
    db.info.setdefault(_DEFERRED_AUDIT_KEY, []).append(row)


@event.listens_for(Session, "before_commit")
def _add_deferred_audit(session: Session) -> None:
    rows = session.info.pop(_DEFERRED_AUDIT_KEY, None)
    if rows:
        session.add_all(rows)


@event.listens_for(Session, "after_transaction_end")
def _drop_deferred_audit(session: Session, transaction: SessionTransaction) -> None:
    # A rolled-back sync wrote nothing, so neither do its audit rows.
    if transaction.parent is None:
        session.info.pop(_DEFERRED_AUDIT_KEY, None)
        session.info.pop(_IN_TRASH_KEY, None)


async def subnet_operator_state(db: AsyncSession, subnet: Subnet, own_fk: str) -> list[str]:
    """What keeps a mirrored subnet from being deleted with its source (#3532).

    The one keep test for a subnet an integration owns: a target delete
    (:func:`release_integration_rows`, #2287) and every reconciler whose
    upstream network left the desired set (:func:`retire_vanished_subnet`)
    both ask it, so the two cannot drift again. Before #3532 the vanished
    path asked only :func:`subnet_has_surviving_addresses`, so a DHCP scope
    on the subnet — live or in the Trash — went with it through the
    ``dhcp_scope.subnet_id`` cascade, pools and reservations included.

    Returns the reasons, empty when the subnet is purely mirrored:

    * ``tags`` / ``custom_fields`` set on it;
    * ``addresses`` — an address that is not purely the caller's own
      survives (:func:`subnet_has_surviving_addresses`), or one an operator
      registry row points at (:func:`address_registry_ref`);
    * ``registry`` / ``domain_link`` — an OT zone, E911 binding, address
      set or subnet-domain link hangs off it (:func:`subnet_operator_ref`);
    * ``dhcp_scope`` — a DHCP scope on it, live or in the Trash;
    * ``operator_edit`` — a person edited it (a user-written audit row).
    """
    from app.models.dhcp import DHCPScope  # noqa: PLC0415
    from app.models.ipam import SubnetDomain  # noqa: PLC0415

    if own_fk not in INTEGRATION_OWNERSHIP:
        raise ValueError(f"not an integration ownership FK: {own_fk!r}")
    reasons: list[str] = []
    if subnet.tags:
        reasons.append("tags")
    if subnet.custom_fields:
        reasons.append("custom_fields")
    if await subnet_has_surviving_addresses(db, subnet.id, own_fk) or await db.scalar(
        select(exists().where(IPAddress.subnet_id == subnet.id, address_registry_ref(IPAddress.id)))
    ):
        reasons.append("addresses")
    if await db.scalar(select(subnet_registry_ref(subnet.id))):
        reasons.append("registry")
    if await db.scalar(
        select(func.count()).select_from(SubnetDomain).where(SubnetDomain.subnet_id == subnet.id)
    ):
        reasons.append("domain_link")
    # include_deleted: a scope in the Trash is the operator's too, and the
    # cascade would take it out of the Trash for good.
    if await db.scalar(
        select(func.count())
        .select_from(DHCPScope)
        .where(DHCPScope.subnet_id == subnet.id)
        .execution_options(include_deleted=True)
    ):
        reasons.append("dhcp_scope")
    if await db.scalar(select(_operator_touched("subnet", str(subnet.id)))):
        reasons.append("operator_edit")
    return reasons


async def drop_wrapper_block(
    db: AsyncSession, wrapper: IPBlock, own_fk: str, *, warnings: list[str] | None = None
) -> bool:
    """Delete an integration's wrapper block that backs no mirrored subnet (#3556).

    Every mirror's wrapper-block pass calls this in place of its own
    soft-delete-filtered "any subnet left?" check. That check misses a subnet
    in the Trash, and the block delete then fails on the ``subnet.block_id``
    ``RESTRICT`` foreign key, failing the whole sync on every tick. A child
    block (live or trashed) is counted too: ``ip_block.parent_block_id`` is
    ``CASCADE``, so the delete would destroy it with the wrapper (#3492's
    rule, as :func:`release_outside_space` applies it). Returns True when the
    block was deleted (the caller counts it).

    Anything still under it keeps the block, still owned by the caller, and
    changes nothing. Kept owned rather than released, so a network that
    reappears is mirrored back into this same wrapper (it is the caller's
    wrapper at that CIDR) once the Trash entry is restored or purged (#6963),
    and the block goes on the first tick after it is purged, instead of being
    left behind as an orphaned "Auto-created for …" block nothing will ever
    remove. A subnet in the Trash still restores into it. ``warnings`` gets a
    line while a trashed subnet is what holds it, which the Trash's own
    retention bounds.
    """
    if own_fk not in INTEGRATION_OWNERSHIP:
        raise ValueError(f"not an integration ownership FK: {own_fk!r}")
    child = aliased(IPBlock)
    any_subnet, any_child = (
        await db.execute(
            select(
                exists_including_deleted(Subnet.block_id == wrapper.id),
                exists_including_deleted(child.parent_block_id == wrapper.id),
            )
        )
    ).one()
    if not (any_subnet or any_child):
        await db.delete(wrapper)
        return True
    live_subnet = await db.scalar(
        select(func.count()).select_from(Subnet).where(Subnet.block_id == wrapper.id)
    )
    if any_subnet and not live_subnet and warnings is not None:
        warnings.append(
            f"wrapper block {wrapper.network} of {INTEGRATION_OWNERSHIP[own_fk]} was kept: "
            "a subnet in the Trash still sits under it (#3556)"
        )
    return False


async def retire_vanished_subnet(
    db: AsyncSession, subnet: Subnet, own_fk: str, *, warnings: list[str] | None = None
) -> bool:
    """Retire a subnet the caller owns whose upstream network is gone (#3532).

    Every mirror's subnet pass calls this for each owned subnet no longer in
    the desired set, in place of its own delete. When
    :func:`subnet_operator_state` finds anything operator-made on it, the
    subnet is un-claimed (the caller's FK cleared, everything on it kept,
    as #1558 did for addresses) and True is returned; the reconciler counts
    it as updated. Otherwise its addresses' auto DNS records are retracted
    and it is deleted; False, counted as deleted.

    Either way one system audit row names the subnet, the integration and
    the outcome, so a sync never removes or abandons a subnet silently, and
    a released subnet carries the record that its source network is gone.
    The row is added at the session's commit, after the sync's DNS
    retractions, so it never takes the audit-chain lock ahead of a zone
    write (#3503). ``warnings`` (the sync summary's list) gets a line for a release. A
    released subnet is no longer owned, so the next sync does not see it
    again: idempotent.
    """
    from app.services.dns.record_ops import retract_address_dns  # noqa: PLC0415

    reasons = await subnet_operator_state(db, subnet, own_fk)
    target_id = getattr(subnet, own_fk)
    integration = INTEGRATION_OWNERSHIP[own_fk]
    detail = {
        "integration": integration,
        "target_id": str(target_id) if target_id is not None else None,
        "network": str(subnet.network),
        "reason": "source network gone",
    }
    if reasons:
        setattr(subnet, own_fk, None)
        defer_audit(
            db,
            AuditLog(
                user_display_name="system",
                auth_source="system",
                action="update",
                resource_type="subnet",
                resource_id=str(subnet.id),
                resource_display=str(subnet.network),
                changed_fields=[own_fk],
                old_value={own_fk: detail["target_id"]},
                new_value={**detail, own_fk: None, "outcome": "released", "kept_for": reasons},
                result="success",
            ),
        )
        message = (
            f"subnet {subnet.network} left {integration} but was kept and released "
            f"for its operator content ({', '.join(reasons)}) (#3532)"
        )
        if warnings is not None:
            warnings.append(message)
        # ``summary.warnings`` is read by no surface for most mirrors, so the
        # operator would never see it. The Integrations dashboard lists these
        # rows as reconciler warnings (and as the target's sync warning), the
        # same as a release outside the target's IP space.
        target_model = ownership_target_model(own_fk)
        target_name = (
            await db.execute(select(target_model.name).where(target_model.id == target_id))
        ).scalar_one_or_none()
        defer_audit(
            db,
            AuditLog(
                user_display_name="system",
                auth_source="system",
                action=RELEASE_AUDIT_ACTION,
                resource_type=ownership_resource_type(own_fk),
                resource_id=str(target_id),
                resource_display=str(target_name) if target_name is not None else str(target_id),
                result="success",
                new_value={
                    "subnet_id": str(subnet.id),
                    "network": str(subnet.network),
                    "kept_for": reasons,
                    "message": message,
                },
            ),
        )
        return True
    await retract_address_dns(db, subnet_ids=[subnet.id])
    defer_audit(
        db,
        AuditLog(
            user_display_name="system",
            auth_source="system",
            action="delete",
            resource_type="subnet",
            resource_id=str(subnet.id),
            resource_display=str(subnet.network),
            old_value=detail,
            new_value={"outcome": "deleted"},
            result="success",
        ),
    )
    await db.delete(subnet)
    return False


@dataclass
class ReleaseSummary:
    """What :func:`release_integration_rows` did, for the audit row."""

    addresses_released: int = 0
    addresses_removed: int = 0
    subnets_released: int = 0
    subnets_removed: int = 0
    blocks_released: int = 0
    blocks_removed: int = 0

    def as_dict(self) -> dict[str, int]:
        return dict(self.__dict__)


async def release_integration_rows(
    db: AsyncSession,
    *,
    own_fk: str,
    target_id: uuid.UUID,
    user: Any = None,
    target_name: str = "",
) -> ReleaseSummary:
    """Hand back everything operator-made before an integration target is
    deleted (#2287).

    Every ownership FK is ``ON DELETE CASCADE``, and ``IPAddress.subnet_id`` /
    ``DHCPScope.subnet_id`` cascade from the subnet, so a bare ``db.delete``
    of the target destroyed operator addresses, DHCP scopes, pools and
    reservations inside mirrored subnets (the reconcilers got the guard in
    #1558; target deletion did not). Call this in every target delete
    handler, in the same transaction, immediately before ``db.delete``.

    * Addresses the target owns that an operator touched
      (``user_modified_at``), that were claimed with content on them
      (``integration_claim.kept_content``), another integration owns, or
      that carry a DNS record / static reservation are un-claimed (FK cleared,
      row kept).
    * A subnet is un-claimed when :func:`subnet_operator_state` finds
      operator content on it: an address in it survives, a DHCP scope (live
      or in Trash), a registry row or a subnet-domain link hangs off it, it
      carries tags / custom fields, or a person edited it (#3532). Otherwise
      it is purely mirrored and removed.
    * A block is un-claimed when it carries tags / custom fields or still
      has a child block or subnet that is not being removed.
    * Soft-deleted (Trash) rows are un-claimed so the cascade cannot
      hard-delete them.

    Purely mirrored rows are removed the way the reconcilers remove them.
    """
    if own_fk not in INTEGRATION_OWNERSHIP:
        raise ValueError(f"not an integration ownership FK: {own_fk!r}")
    from app.models.ipam import IPBlock, Subnet  # noqa: PLC0415
    from app.services.integration_claim import kept_content  # noqa: PLC0415

    summary = ReleaseSummary()
    fk_addr = getattr(IPAddress, own_fk)

    # 1. Addresses. A purely mirrored one is left for the FK cascade.
    survivor = or_(
        IPAddress.user_modified_at.is_not(None),
        kept_content(own_fk),
        *(getattr(IPAddress, fk).is_not(None) for fk in INTEGRATION_OWNERSHIP if fk != own_fk),
        address_operator_ref(IPAddress.id),
    )
    summary.addresses_removed = (
        await db.scalar(
            select(func.count()).select_from(IPAddress).where(fk_addr == target_id).where(~survivor)
        )
        or 0
    )
    res = await db.execute(
        update(IPAddress)
        .where(fk_addr == target_id)
        .where(survivor)
        .values({own_fk: None, "user_modified_at": None})
        .execution_options(synchronize_session=False)
    )
    summary.addresses_released = res.rowcount or 0

    # 2. Subnets.
    opts = {"include_deleted": True}
    subnets = (
        (
            await db.execute(
                select(Subnet).where(getattr(Subnet, own_fk) == target_id).execution_options(**opts)
            )
        )
        .scalars()
        .all()
    )
    removed_subnets: list[Subnet] = []
    for sn in subnets:
        keep = sn.deleted_at is not None or bool(await subnet_operator_state(db, sn, own_fk))
        if keep:
            setattr(sn, own_fk, None)
            summary.subnets_released += 1
        else:
            removed_subnets.append(sn)
    removed_subnet_ids = {sn.id for sn in removed_subnets}

    # 3. Blocks, to a fixpoint: a block holding anything that stays stays.
    blocks = (
        (
            await db.execute(
                select(IPBlock)
                .where(getattr(IPBlock, own_fk) == target_id)
                .execution_options(**opts)
            )
        )
        .scalars()
        .all()
    )
    candidates = {
        b.id: b for b in blocks if b.deleted_at is None and not b.tags and not b.custom_fields
    }
    changed = True
    while changed:
        changed = False
        for bid in list(candidates):
            child_blocks = (
                await db.execute(
                    select(IPBlock.id)
                    .where(IPBlock.parent_block_id == bid)
                    .execution_options(**opts)
                )
            ).scalars()
            child_subnets = (
                await db.execute(
                    select(Subnet.id).where(Subnet.block_id == bid).execution_options(**opts)
                )
            ).scalars()
            if any(c not in candidates for c in child_blocks) or any(
                c not in removed_subnet_ids for c in child_subnets
            ):
                del candidates[bid]
                changed = True
    for b in blocks:
        if b.id not in candidates:
            setattr(b, own_fk, None)
            summary.blocks_released += 1

    # Removal: subnets, then blocks deepest-first, flushing between so
    # RESTRICT / self-referential cascades never see a half-ordered batch.
    await db.flush()
    for sn in removed_subnets:
        await db.delete(sn)
        summary.subnets_removed += 1
    await db.flush()
    for b in sorted(candidates.values(), key=lambda x: _prefixlen(str(x.network)), reverse=True):
        await db.delete(b)
        summary.blocks_removed += 1
        await db.flush()

    # The mirrored rows go without per-row audit (they are regenerable
    # provenance), so record what was kept and what was dropped.
    from app.models.audit import AuditLog  # noqa: PLC0415

    defer_audit(
        db,
        AuditLog(
            user_id=user.id if user else None,
            user_display_name=user.display_name if user else "system",
            auth_source=user.auth_source if user else "system",
            action="update",
            resource_type="integration_mirror_release",
            resource_id=str(target_id),
            resource_display=target_name or INTEGRATION_OWNERSHIP[own_fk],
            changed_fields=["integration_owner"],
            new_value={"integration": INTEGRATION_OWNERSHIP[own_fk], **summary.as_dict()},
        ),
    )
    return summary


def _prefixlen(network: str) -> int:
    try:
        return int(network.rsplit("/", 1)[1])
    except (IndexError, ValueError):
        return 0


# Ownership FKs stamped on ``DNSRecord`` rows by a non-IPAM owner: the
# three integration mirrors plus the DNS pool health-check pipeline.
# IPAM's DNS drift sweep must never treat these rows as its own stale
# output (#1554).
DNS_RECORD_OWNER_FKS: tuple[str, ...] = (
    "kubernetes_cluster_id",
    "tailscale_tenant_id",
    "netbird_instance_id",
    "pool_member_id",
)

# ``DNSRecord.tags`` key marking a record as an ACME challenge TXT
# (acme-dns provider or the DNS-01 client). ACME records are not IPAM
# sync output — they have their own writers and janitor (#1554).
ACME_RECORD_TAG = "acme_challenge"


def dns_record_owned_elsewhere(record: object) -> bool:
    """True if a ``DNSRecord`` belongs to something other than IPAM DNS
    sync (#1554): an integration mirror's FK, the DNS pool pipeline, or
    the ACME challenge marker. Such rows carry no ``ip_address_id``, so
    the drift sweep's orphan query would otherwise report (and, with
    auto-delete on, delete) them as stale IPAM output."""
    if any(getattr(record, fk, None) is not None for fk in DNS_RECORD_OWNER_FKS):
        return True
    tags = getattr(record, "tags", None) or {}
    return bool(tags.get(ACME_RECORD_TAG))


async def address_taken(
    db: AsyncSession, subnet_id: Any, address: str, *, exclude_id: Any = None
) -> bool:
    """True if a row already holds ``address`` in ``subnet_id``.

    A mirror checks this before it inserts a row or moves one of its own
    rows into ``subnet_id``. After its claim pass, a row still sitting
    there belongs to another integration or another target of the same
    one; writing next to it would hit ``uq_ip_address_subnet_address``
    and roll back the whole sync (#1622, #1677).
    """
    stmt = select(IPAddress.id).where(
        IPAddress.subnet_id == subnet_id, IPAddress.address == address
    )
    if exclude_id is not None:
        stmt = stmt.where(IPAddress.id != exclude_id)
    return (await db.execute(stmt.limit(1))).scalar_one_or_none() is not None


# ── Space scoping (#2577) ─────────────────────────────────────────────────
#
# IP spaces are independent: the same address, MAC and hostname may exist in
# two of them and mean two different hosts. Every integration mirror targets
# exactly one space (``<target>.ipam_space_id``; a Cloud endpoint may add a
# ``public_space_id``), and must never look at, adopt, move, dedupe or delete
# an ``IPAddress`` row outside it.
#
# Before #2577 seven of the eight reconcilers looked rows up by bare address
# across EVERY space, adopted any operator row they found, re-parented it into
# their own space and could then delete it — so enabling an integration on an
# overlapping range silently stole operator rows (and, by the
# ``ondelete=SET NULL`` on ``DNSRecord.ip_address_id``, orphaned their DNS
# records). OPNsense alone had been fixed, by hand, in its own file. These
# helpers are the only way a reconciler loads ``IPAddress`` rows (and the
# ``Subnet`` rows it owns), so an eighth reconciler gets the scoping — and the
# release of whatever it owns outside its space — for free;
# ``tests/test_integration_space_scoping.py`` fails any reconciler query that
# bypasses them.


def _space_id_list(space_ids: Any | Iterable[Any]) -> list[Any]:
    if isinstance(space_ids, Collection) and not isinstance(space_ids, (str, bytes)):
        return [s for s in space_ids if s is not None]
    return [space_ids] if space_ids is not None else []


def scope_addresses_to_space(stmt: Select[Any], space_ids: Any | Iterable[Any]) -> Select[Any]:
    """Restrict an ``IPAddress`` select to rows whose subnet sits in one of
    ``space_ids``. A statement narrowed this way can never return a row from
    another space, whatever else it filters on. An empty / ``None`` space
    list matches nothing — a target with no space owns no rows."""
    ids = _space_id_list(space_ids)
    return stmt.join(Subnet, IPAddress.subnet_id == Subnet.id).where(Subnet.space_id.in_(ids))


async def addresses_in_space(
    db: AsyncSession, space_ids: Any | Iterable[Any], addresses: Iterable[str]
) -> list[IPAddress]:
    """Every row at one of ``addresses`` inside ``space_ids`` — the adoption
    candidates for a reconciler. Rows at the same address in any OTHER space
    are not returned, so they cannot be claimed, moved or deleted."""
    addrs = list(dict.fromkeys(addresses))
    rows: list[IPAddress] = []
    for start in range(0, len(addrs), ID_CHUNK):
        stmt = scope_addresses_to_space(select(IPAddress), space_ids).where(
            IPAddress.address.in_(addrs[start : start + ID_CHUNK])
        )
        rows.extend((await db.execute(stmt)).scalars())
    return rows


def ownership_target_model(own_fk: str) -> Any:
    """The integration target model ``own_fk`` points at (``DockerHost`` for
    ``docker_host_id``, …), read off the column's foreign key so a new
    integration is covered without a second list."""
    if own_fk not in INTEGRATION_OWNERSHIP:
        raise ValueError(f"not an integration ownership FK: {own_fk!r}")
    import app.models  # noqa: F401, PLC0415  — registers every mapper
    from app.models.base import Base  # noqa: PLC0415

    (ref,) = IPAddress.__table__.c[own_fk].foreign_keys
    table = ref.column.table.name
    for mapper in Base.registry.mappers:
        if getattr(mapper.class_, "__tablename__", None) == table:
            return mapper.class_
    raise LookupError(f"no model for table {table!r}")  # pragma: no cover


@dataclass
class SpaceRelease:
    """What ``release_outside_space`` did with a target's rows that sat
    outside its IP space (#2577)."""

    addresses_deleted: int = 0
    addresses_unclaimed: int = 0
    subnets_deleted: int = 0
    subnets_unclaimed: int = 0
    blocks_deleted: int = 0
    blocks_unclaimed: int = 0

    @property
    def total(self) -> int:
        return (
            self.addresses_deleted
            + self.addresses_unclaimed
            + self.subnets_deleted
            + self.subnets_unclaimed
            + self.blocks_deleted
            + self.blocks_unclaimed
        )

    def add(self, other: SpaceRelease) -> None:
        self.addresses_deleted += other.addresses_deleted
        self.addresses_unclaimed += other.addresses_unclaimed
        self.subnets_deleted += other.subnets_deleted
        self.subnets_unclaimed += other.subnets_unclaimed
        self.blocks_deleted += other.blocks_deleted
        self.blocks_unclaimed += other.blocks_unclaimed

    def as_dict(self) -> dict[str, int]:
        """The counts, for a sync's audit row, log line and task result."""
        return {
            "addresses_deleted": self.addresses_deleted,
            "addresses_unclaimed": self.addresses_unclaimed,
            "subnets_deleted": self.subnets_deleted,
            "subnets_unclaimed": self.subnets_unclaimed,
            "blocks_deleted": self.blocks_deleted,
            "blocks_unclaimed": self.blocks_unclaimed,
        }

    def log_fields(self) -> dict[str, int]:
        """``as_dict`` with a ``released_`` prefix, for a structlog line."""
        return {f"released_{k}": v for k, v in self.as_dict().items()}

    def describe(self) -> str:
        parts = []
        for noun, deleted, unclaimed in (
            ("address row(s)", self.addresses_deleted, self.addresses_unclaimed),
            ("subnet(s)", self.subnets_deleted, self.subnets_unclaimed),
            ("block(s)", self.blocks_deleted, self.blocks_unclaimed),
        ):
            if deleted or unclaimed:
                parts.append(
                    f"{deleted + unclaimed} {noun} ({deleted} deleted as pure mirror rows, "
                    f"{unclaimed} un-claimed and left in place)"
                )
        return (
            "released what this target owned outside its IP space: "
            + "; ".join(parts)
            + ". Nothing was moved between spaces (#2577)"
        )


def _operator_touched(resource_type: str, id_col: Any) -> Any:
    """An audit row written by a user (not the system) about this row: an
    IPAM create, an edit, a profile scan — any of them means a person has
    had a hand in it, so it is not a pure mirror row."""
    return exists().where(
        AuditLog.resource_type == resource_type,
        AuditLog.resource_id == cast(id_col, String),
        AuditLog.user_id.is_not(None),
    )


def _no_other_owner(model: Any, own_fk: str) -> list[Any]:
    return [
        getattr(model, fk).is_(None)
        for fk in INTEGRATION_OWNERSHIP
        if fk != own_fk and hasattr(model, fk)
    ]


async def release_outside_space(
    db: AsyncSession,
    own_fk: str,
    target_id: Any,
    space_ids: Any | Iterable[Any],
    *,
    summary: Any = None,
    warnings: list[str] | None = None,
) -> SpaceRelease:
    """Release every ``IPAddress`` / ``Subnet`` / ``IPBlock`` the target owns
    outside ``space_ids`` (#2577).

    Such rows are what a change of the target's ``ipam_space_id`` leaves
    behind in the old space, or an operator row a pre-#2577 build claimed
    and never managed to move. (A row a pre-#2577 build DID move sits in the
    target's space, so it is not outside and is not touched here; the audit
    report finds those.) Each is released, never moved across spaces:

    * a **pure mirror row** — created by the integration and never touched
      by a person — is deleted; the integration re-creates its rows in its
      current space;
    * anything else is **un-claimed in place**: the ownership FK is cleared,
      the row stays in its space, ``user_modified_at`` stays as it is.

    "Pure mirror" needs positive evidence on every count and fails towards
    un-claiming: no audit row written by a user (create, edit, anything), no
    other integration's FK, and created after the target itself (an
    integration cannot have created a row older than itself). An address
    also needs no ``user_modified_at``, no ``created_by_user_id``, no import
    provenance, and nothing operator-made hanging off it — no DNS record, DHCP
    reservation, OT / BACnet device, E911 binding or multicast membership
    (:func:`address_operator_ref`, the same test a target delete uses). A
    subnet or block must hold nothing — no addresses, DHCP scopes, subnets or
    child blocks — and carry no tags or custom fields to be deleted; a subnet
    also no address set, OT zone, E911 binding or domain link
    (:func:`subnet_operator_ref`).

    An empty space list releases nothing: a target always has a space, and
    treating "unknown" as "everything is outside" would release it all.

    A release is reported three ways, so it is never silent: a system audit
    row (``RELEASE_AUDIT_ACTION``, with the counts) that the Integrations
    dashboard lists as a warning; and, when the sync's ``summary`` is passed,
    its counts folded into the summary — ``summary.released`` (a
    ``SpaceRelease``), the summary's own ``addresses_deleted`` /
    ``subnets_deleted`` / ``blocks_deleted`` where it has them, so the sync's
    audit row, log line and task result count what was deleted — and the
    description appended to ``summary.warnings``. ``warnings`` alone (no
    summary) only appends the description.
    """
    if own_fk not in INTEGRATION_OWNERSHIP:
        raise ValueError(f"not an integration ownership FK: {own_fk!r}")
    from app.models.dhcp import DHCPScope  # noqa: PLC0415

    out = SpaceRelease()
    ids = _space_id_list(space_ids)
    if not ids:
        return out
    target_model = ownership_target_model(own_fk)
    target_created = (
        select(target_model.created_at).where(target_model.id == target_id).scalar_subquery()
    )

    # Addresses first, so a subnet left empty by them can go too.
    from app.services.integration_claim import kept_content  # noqa: PLC0415

    addr_fk = getattr(IPAddress, own_fk)
    addr_pure = and_(
        IPAddress.user_modified_at.is_(None),
        IPAddress.created_by_user_id.is_(None),
        IPAddress.import_source.is_(None),
        IPAddress.static_assignment_id.is_(None),
        IPAddress.created_at >= target_created,
        not_(_operator_touched("ip_address", IPAddress.id)),
        # An operator registry row, DNS record or reservation on it (#2334's
        # test, shared): deleting the address would cascade into them.
        not_(address_operator_ref(IPAddress.id)),
        # A row claimed with content on it (#6908).
        not_(kept_content(own_fk)),
        *_no_other_owner(IPAddress, own_fk),
    )
    rows = (
        await db.execute(
            select(IPAddress, addr_pure.label("pure"))
            .join(Subnet, IPAddress.subnet_id == Subnet.id)
            .where(addr_fk == target_id, Subnet.space_id.not_in(ids))
        )
    ).all()
    for row, pure in rows:
        if pure:
            await db.delete(row)
            out.addresses_deleted += 1
        else:
            setattr(row, own_fk, None)
            out.addresses_unclaimed += 1
    if rows:
        await db.flush()

    if hasattr(Subnet, own_fk):
        subnet_pure = and_(
            Subnet.created_at >= target_created,
            not_(_operator_touched("subnet", Subnet.id)),
            not_(exists().where(IPAddress.subnet_id == Subnet.id)),
            # A scope in the Trash counts: ``ON DELETE CASCADE`` would
            # destroy it with the subnet (#3492).
            not_(exists_including_deleted(DHCPScope.subnet_id == Subnet.id)),
            not_(subnet_operator_ref(Subnet.id)),
            not_(_jsonb_nonempty(Subnet.tags)),
            not_(_jsonb_nonempty(Subnet.custom_fields)),
            *_no_other_owner(Subnet, own_fk),
        )
        subnets = (
            await db.execute(
                select(Subnet, subnet_pure.label("pure")).where(
                    getattr(Subnet, own_fk) == target_id, Subnet.space_id.not_in(ids)
                )
            )
        ).all()
        for subnet, pure in subnets:
            if pure:
                await db.delete(subnet)
                out.subnets_deleted += 1
            else:
                setattr(subnet, own_fk, None)
                out.subnets_unclaimed += 1
        if subnets:
            await db.flush()

    if hasattr(IPBlock, own_fk):
        child = aliased(IPBlock)
        block_pure = and_(
            IPBlock.created_at >= target_created,
            not_(_operator_touched("ip_block", IPBlock.id)),
            # Trashed children count: a subnet's ``RESTRICT`` FK would fail
            # the delete, a child block's ``CASCADE`` would destroy it (#3492).
            not_(exists_including_deleted(Subnet.block_id == IPBlock.id)),
            not_(exists_including_deleted(child.parent_block_id == IPBlock.id)),
            not_(_jsonb_nonempty(IPBlock.tags)),
            not_(_jsonb_nonempty(IPBlock.custom_fields)),
            *_no_other_owner(IPBlock, own_fk),
        )
        blocks = (
            await db.execute(
                select(IPBlock, block_pure.label("pure")).where(
                    getattr(IPBlock, own_fk) == target_id, IPBlock.space_id.not_in(ids)
                )
            )
        ).all()
        for block, pure in blocks:
            if pure:
                await db.delete(block)
                out.blocks_deleted += 1
            else:
                setattr(block, own_fk, None)
                out.blocks_unclaimed += 1
        if blocks:
            await db.flush()

    if out.total:
        await _report_release(db, own_fk, target_id, ids, out)
        if summary is not None:
            fold_release(summary, out)
        elif warnings is not None:
            warnings.append(out.describe())
    return out


def fold_release(summary: Any, out: SpaceRelease) -> None:
    """Fold one release into a reconciler's sync summary (#2577): its
    ``released`` total, its own deleted counters where it has them, and its
    warnings. Rows a release deletes are rows the sync deleted — a sync that
    released 11 mirror rows must not report 0 deleted."""
    released = getattr(summary, "released", None)
    if isinstance(released, SpaceRelease):
        released.add(out)
    for attr, n in (
        ("addresses_deleted", out.addresses_deleted),
        ("subnets_deleted", out.subnets_deleted),
        ("blocks_deleted", out.blocks_deleted),
    ):
        if n and isinstance(getattr(summary, attr, None), int):
            setattr(summary, attr, getattr(summary, attr) + n)
    summary_warnings = getattr(summary, "warnings", None)
    if isinstance(summary_warnings, list):
        summary_warnings.append(out.describe())


async def _report_release(
    db: AsyncSession, own_fk: str, target_id: Any, space_ids: list[Any], out: SpaceRelease
) -> None:
    """The audit row of one release: a system row on the target, with the
    counts and the space(s) the target was bound to, that the Integrations
    dashboard lists among its reconciler warnings."""
    target_model = ownership_target_model(own_fk)
    name = (
        await db.execute(select(target_model.name).where(target_model.id == target_id))
    ).scalar_one_or_none()
    # Deferred to the commit like retire_vanished_subnet's rows: this runs
    # mid-sync, and an audit row added here would be autoflushed (taking the
    # audit-chain lock) before the sync's later DNS zone writes (#3556, #3503).
    defer_audit(
        db,
        AuditLog(
            user_display_name="system",
            auth_source="system",
            action=RELEASE_AUDIT_ACTION,
            resource_type=ownership_resource_type(own_fk),
            resource_id=str(target_id),
            resource_display=str(name) if name is not None else str(target_id),
            result="success",
            new_value={
                "released": out.as_dict(),
                "space_ids": [str(i) for i in space_ids],
                "message": out.describe(),
            },
        ),
    )


async def target_space_in_trash(db: AsyncSession, space_ids: Any | Iterable[Any]) -> bool:
    """Whether any of a target's IP spaces is soft-deleted (in Trash), or gone.

    A reconciler checks this before it fetches or writes anything: a space in
    Trash hides its rows from every ORM read, so a sync left running would
    rebuild its block, subnets and addresses as live rows inside the trashed
    space (#2577). Reads with ``include_deleted`` — the plain read would see a
    trashed space as missing."""
    ids = [i for i in _space_id_list(space_ids) if i is not None]
    if not ids:
        return False
    rows = (
        await db.execute(
            select(IPSpace.id, IPSpace.deleted_at)
            .where(IPSpace.id.in_(ids))
            .execution_options(include_deleted=True)
        )
    ).all()
    found = {r[0] for r in rows}
    return any(r[1] is not None for r in rows) or any(i not in found for i in ids)


async def refuse_sync_into_trashed_space(
    db: AsyncSession, target: Any, summary: Any, space_ids: Any | Iterable[Any] = None
) -> bool:
    """Stop a sync whose target's IP space is in Trash (#2577).

    Sets ``SPACE_IN_TRASH_ERROR`` as the sync error on the summary and the
    target, stamps ``last_synced_at`` and commits — nothing else is written.
    Returns True when the sync must stop. ``space_ids`` defaults to the
    target's ``ipam_space_id``."""
    if space_ids is None:
        space_ids = target.ipam_space_id
    if not await target_space_in_trash(db, space_ids):
        return False
    summary.error = SPACE_IN_TRASH_ERROR
    target.last_sync_error = SPACE_IN_TRASH_ERROR
    target.last_synced_at = datetime.now(UTC)
    await db.commit()
    logger.warning(
        "integration_sync_space_in_trash",
        target_type=type(target).__name__,
        target=str(target.id),
        space_ids=[str(i) for i in _space_id_list(space_ids)],
    )
    return True


async def owned_addresses_in_space(
    db: AsyncSession,
    own_fk: str,
    target_id: Any,
    space_ids: Any | Iterable[Any],
    *,
    summary: Any = None,
    warnings: list[str] | None = None,
) -> list[IPAddress]:
    """The rows the target owns (``own_fk == target_id``) inside ``space_ids``.

    This is a reconciler's "current" set: the rows it may update, move,
    dedupe and absence-delete. Whatever the target owns OUTSIDE its space —
    left behind when the target's space was changed, or an operator row a
    pre-#2577 build claimed in its home space — is released first by
    ``release_outside_space`` (pure mirror rows deleted, everything else
    un-claimed in place, nothing moved across spaces), so every reconciler
    gets the same treatment.

    Pass the sync ``summary`` to have what was released counted and reported
    on it (see ``release_outside_space``)."""
    if own_fk not in INTEGRATION_OWNERSHIP:
        raise ValueError(f"not an integration ownership FK: {own_fk!r}")
    await release_outside_space(
        db, own_fk, target_id, space_ids, summary=summary, warnings=warnings
    )
    owned = getattr(IPAddress, own_fk) == target_id
    stmt = scope_addresses_to_space(select(IPAddress), space_ids).where(owned)
    return list((await db.execute(stmt)).scalars().all())


async def owned_subnets_in_space(
    db: AsyncSession,
    own_fk: str,
    target_id: Any,
    space_ids: Any | Iterable[Any],
    *,
    summary: Any = None,
    warnings: list[str] | None = None,
) -> list[Subnet]:
    """The subnets the target owns inside ``space_ids`` — a reconciler's
    current subnet set. Owned subnets (and addresses and blocks) outside the
    space are released first, exactly as ``owned_addresses_in_space`` does,
    so a subnet left in a target's old space is never updated, re-parented
    under a block of the new space, or cascade-deleted with what it holds."""
    if own_fk not in INTEGRATION_OWNERSHIP:
        raise ValueError(f"not an integration ownership FK: {own_fk!r}")
    await release_outside_space(
        db, own_fk, target_id, space_ids, summary=summary, warnings=warnings
    )
    stmt = select(Subnet).where(
        getattr(Subnet, own_fk) == target_id, Subnet.space_id.in_(_space_id_list(space_ids))
    )
    return list((await db.execute(stmt)).scalars().all())


def move_stays_in_space(current_subnet_id: Any, space_subnet_ids: Collection[Any]) -> bool:
    """Whether a reconciler may re-parent a row it owns, given the ids of
    every subnet in its target space. A row whose CURRENT subnet is outside
    that set lives in another space and is never moved: re-parenting it is
    exactly how #2577 made operator rows vanish from their own space.
    ``owned_addresses_in_space`` already keeps such rows out of a
    reconciler's current set; this is the guard at the write itself."""
    return current_subnet_id in space_subnet_ids


# ── Kept subnets and address placement (#2601, #2790) ─────────────────────
#
# A mirror's subnet is kept with no owner when its network leaves the desired
# set while an address in it survives (#1558), and when its target is deleted
# while it holds operator content (#2287). A sync that wants that CIDR again
# must reuse the kept subnet rather than put a second one with the same CIDR
# beside it, and its address pass must not choose between two rows at one
# CIDR by the order the database returned them in. The mirrors that create
# their own subnets (Docker, Kubernetes, UniFi, Tailscale, NetBird) share
# these two helpers.


async def unowned_subnets_at(
    db: AsyncSession, space_id: Any, networks: Iterable[str]
) -> dict[str, Subnet]:
    """The subnet that no integration owns at exactly each of ``networks`` in
    ``space_id``, keyed by the network as given (#2601, #2790).

    A mirror reuses such a subnet as it stands instead of creating a second
    one at that CIDR: it neither claims nor renames it, as the Proxmox
    (#177), Cloud and OPNsense reconcilers treat an operator's subnet.
    Nothing on the row says whether #1558 or #2287 handed it back or an
    operator made it, and claiming it would put an operator's subnet under
    the mirror's lifecycle (renamed on sync, deleted with its network).
    A network that does not parse is skipped. Where two un-owned subnets sit
    at one CIDR, the one with the lowest id is returned."""
    wanted: dict[str, list[str]] = {}
    for given in networks:
        try:
            canonical = str(ipaddress.ip_network(given, strict=False))
        except (ValueError, TypeError):
            continue
        wanted.setdefault(canonical, []).append(given)
    if not wanted:
        return {}
    res = await db.execute(
        select(Subnet).where(
            Subnet.space_id == space_id,
            Subnet.network.in_(list(wanted)),
            *(getattr(Subnet, fk).is_(None) for fk in INTEGRATION_OWNERSHIP),
        )
    )
    out: dict[str, Subnet] = {}
    for subnet in sorted(res.scalars().all(), key=lambda s: str(s.id)):
        for given in wanted.get(str(subnet.network), []):
            out.setdefault(given, subnet)
    return out


def subnet_for_address(
    subnets: Iterable[Subnet],
    address: str,
    own_fk: str,
    target_id: Any,
    *,
    held: IPAddress | None = None,
) -> Subnet | None:
    """The subnet, among ``subnets`` (the target space's), that a mirror puts
    or keeps its row for ``address`` in (#2601, #2790).

    ``held`` is the target's current row at ``address``, if any. When an
    operator has edited it (``user_modified_at``), it stays in its subnet,
    as its status, hostname and description do. Otherwise the target's own
    subnets come first, then the longest prefix. On a tie (two rows at one
    CIDR) an un-owned subnet beats one another target or integration owns,
    then the lowest id wins, so the choice never follows the order the
    database returned the rows in."""
    if own_fk not in INTEGRATION_OWNERSHIP:
        raise ValueError(f"not an integration ownership FK: {own_fk!r}")
    keep = held.subnet_id if held is not None and held.user_modified_at is not None else None
    try:
        addr: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(address)
    except ValueError:
        addr = None
    best: Subnet | None = None
    best_key: tuple[bool, int, bool, str] | None = None
    for subnet in subnets:
        if keep is not None and subnet.id == keep:
            return subnet
        if addr is None:
            continue
        try:
            net = ipaddress.ip_network(str(subnet.network), strict=False)
        except (ValueError, TypeError):
            continue
        if addr not in net:
            continue
        own = target_id is not None and getattr(subnet, own_fk) == target_id
        owned_elsewhere = not own and owning_integration(subnet) is not None
        key = (not own, -net.prefixlen, owned_elsewhere, str(subnet.id))
        if best_key is None or key < best_key:
            best, best_key = subnet, key
    return best


# ── A source network that changed its size (#6830) ────────────────────────
#
# A mirror knows a network by its CIDR, so one that was made larger or smaller
# at the source is "one gone and one new". The retire pass keeps the old subnet
# when an operator wrote something into it (#3532), and the create pass then put
# the new one over it: two live subnets over one range, each offering addresses
# the other had in use. Every mirror with a retire and a create pass calls
# ``follow_resized_networks`` first and honours the ``ResizePlan`` it returns.

# A kept pair is reported on every sync's summary, and as an audit row (which
# the Integrations dashboard shows as the target's warning) once in this long.
_RESIZE_WARNING_REPEAT = timedelta(hours=24)


@dataclass
class ResizePlan:
    """What a mirror pass must leave alone (#6830)."""

    #: Subnets the retire pass keeps, still owned by the target.
    hold: set[uuid.UUID] = field(default_factory=set)
    #: Desired CIDRs, spelled as the mirror gave them, not to be created.
    skip: set[str] = field(default_factory=set)


async def follow_resized_networks(
    db: AsyncSession,
    own_fk: str,
    target_id: Any,
    space_id: Any,
    wanted: Iterable[str],
    *,
    summary: Any,
    resize: bool = True,
    unsure: Collection[str] = (),
) -> ResizePlan:
    """Keep a sync from making a subnet over the one it keeps (#6830).

    ``wanted`` is every CIDR the source reports now (plus any subnet the mirror
    keeps for reasons of its own). Only a wanted CIDR with no subnet yet is
    looked at, against the live subnets of the space that are *not* wanted:
    nested ranges the source itself has are left as they are, and a sync of an
    unchanged source reads the subnet list and stops there. A subnet of this
    target that holds nothing of an operator's does not count as kept, since
    the retire pass deletes it.

    Where one subnet of this target that has to stay meets one new, larger
    CIDR, it is resized as Tools → Resize does, keeping its id and everything
    in it, and that is committed at once: call this before the pass has written
    anything, so the resize takes its locks in the order a hand-made one does
    (``app.services.lock_order``). Everything else in which a subnet of this
    target is kept (a smaller network, a split, a join, a resize that is
    refused, another subnet in the way as well) is left alone: the plan says
    which subnets to keep and which CIDRs not to create, and the warning says
    what the operator can do. A new CIDR that overlaps only subnets the target
    does not own (made by hand, another integration's, or one released by an
    earlier version) is created as ever, with a warning.

    ``resize=False`` (a partial fetch, where "gone" proves nothing and the
    retire pass does not run) only plans. ``unsure`` are CIDRs that are a
    guess: nothing is resized to one.
    """
    plan = ResizePlan()
    spelled: dict[str, ipaddress.IPv4Network | ipaddress.IPv6Network] = {}
    for given in wanted:
        try:
            spelled[given] = ipaddress.ip_network(given, strict=False)
        except (ValueError, TypeError):
            continue  # the pass reports it
    if not spelled:
        return plan
    # Columns only: a space can hold many thousands of subnets.
    have = {
        ipaddress.ip_network(str(n), strict=False)
        for n in await db.scalars(select(Subnet.network).where(Subnet.space_id == space_id))
    }
    new_cidrs = {given: net for given, net in spelled.items() if net not in have}
    if not new_cidrs:
        return plan
    rows = (
        await db.execute(
            select(Subnet.id, Subnet.network, getattr(Subnet, own_fk)).where(
                Subnet.space_id == space_id,
                or_(*[Subnet.network.op("&&")(cast(str(n), CIDR)) for n in new_cidrs.values()]),
            )
        )
    ).all()
    nets = {row[0]: ipaddress.ip_network(str(row[1]), strict=False) for row in rows}
    desired = set(spelled.values())
    stale = {row[0]: row[2] for row in rows if nets[row[0]] not in desired}
    over: dict[str, list[uuid.UUID]] = {}
    for given, net in new_cidrs.items():
        hits = [i for i in stale if _overlapping(nets[i], net)]
        if hits:
            over[given] = hits
    if not over:
        return plan

    mine = {i for hits in over.values() for i in hits if stale[i] == target_id}
    #: Subnets of this target that the retire pass will delete.
    gone: set[uuid.UUID] = set()
    for subnet_id in mine if resize else ():
        subnet = await db.get(Subnet, subnet_id)
        if subnet is not None and not await subnet_operator_state(db, subnet, own_fk):
            gone.add(subnet_id)
    cidr = {i: str(nets[i]) for i in stale}
    blocked: dict[str, list[uuid.UUID]] = {}
    changed = True
    while changed:
        # A subnet held for one new CIDR stays, so it blocks the others too.
        changed = False
        for given, ids in over.items():
            if given in blocked or not any(i in mine and i not in gone for i in ids):
                continue
            blocked[given] = ids
            plan.hold |= {i for i in ids if i in mine}
            gone -= plan.hold
            changed = True

    # One old subnet, one new CIDR, the new one larger: the same network.
    refused: dict[str, str] = {}
    resized: list[tuple[str, str]] = []
    for given, ids in list(blocked.items()):
        subnet_id = ids[0]
        if len(ids) != 1 or subnet_id not in mine:
            continue
        if [g for g, other in over.items() if subnet_id in other] != [given]:
            continue
        old, new = ipaddress.ip_network(cidr[subnet_id]), spelled[given]
        if new.prefixlen >= old.prefixlen:
            continue
        if not resize:
            refused[given] = "this sync could not read all of the source"
            continue
        if given in unsure:
            refused[given] = "the new size is only a guess from the addresses in use"
            continue
        # A sync runs in a worker, where nothing else publishes the wakes of
        # the DHCP and DNS agents that the resize collects.
        async with collecting_wakes():
            reason = await _grow_mirrored_subnet(db, own_fk, target_id, subnet_id, old, new)
        if reason is None or reason == _ALREADY_RESIZED:
            del blocked[given]
            plan.hold.discard(subnet_id)
            if reason is None:
                resized.append((str(old), given))
                summary.subnets_updated += 1
        else:
            refused[given] = reason

    plan.skip = set(blocked)
    created = {
        given: [cidr[i] for i in ids if i not in mine]
        for given, ids in over.items()
        if given not in blocked and any(i not in mine for i in ids)
    }
    await _report_resizes(
        db,
        own_fk,
        target_id,
        {given: [(cidr[i], i in mine) for i in ids] for given, ids in blocked.items()},
        spelled,
        refused,
        resized,
        created,
        summary,
    )
    return plan


_ALREADY_RESIZED = "already resized"


def _overlapping(a: Any, b: Any) -> bool:
    return a.version == b.version and a.overlaps(b)


async def _grow_mirrored_subnet(
    db: AsyncSession,
    own_fk: str,
    target_id: Any,
    subnet_id: uuid.UUID,
    old: Any,
    new: Any,
) -> str | None:
    """Resize the target's subnet ``old`` to ``new`` and commit. Returns why
    not, when it cannot be done; nothing is changed then.
    :data:`_ALREADY_RESIZED` when it has that size by the time the locks are
    held: somebody else resized it, and this sync reports nothing."""
    from app.services.ipam.resize import (  # noqa: PLC0415
        ResizeError,
        _load_boundary_placeholders,
        commit_subnet_resize,
    )
    from app.services.lock_order import lock_ipam_restructure  # noqa: PLC0415

    try:
        async with db.begin_nested():
            await lock_ipam_restructure(db, subnet_ids=[subnet_id], write_lock=True)
            subnet = await db.get(Subnet, subnet_id, populate_existing=True)
            if subnet is not None and str(subnet.network) == str(new):
                return _ALREADY_RESIZED
            if (
                subnet is None
                or str(subnet.network) != str(old)
                or getattr(subnet, own_fk) != target_id
            ):
                raise ResizeError("the subnet was changed while the sync ran", status_code=409)
            await _make_room_in_block(db, subnet, own_fk, old, new)
            # A mirror makes no network / broadcast rows; keep it that way
            # unless the subnet has them.
            placeholders, _renamed = await _load_boundary_placeholders(db, subnet.id, old)
            gateway = str(subnet.gateway) if subnet.gateway else None
            await commit_subnet_resize(
                db, subnet, str(new), replace_default_placeholders=bool(placeholders)
            )
            defer_audit(
                db,
                AuditLog(
                    user_display_name="system",
                    auth_source="system",
                    action="resize",
                    resource_type="subnet",
                    resource_id=str(subnet.id),
                    resource_display=f"{old} → {new}",
                    old_value={"network": str(old), "gateway": gateway},
                    new_value={
                        "network": str(new),
                        "integration": INTEGRATION_OWNERSHIP[own_fk],
                        "target_id": str(target_id),
                        "reason": "source network resized",
                    },
                    result="success",
                ),
            )
    except ResizeError as exc:
        return str(exc)
    except HTTPException as exc:  # the locks were not free
        return str(exc.detail)
    await db.commit()
    return None


async def _make_room_in_block(
    db: AsyncSession, subnet: Subnet, own_fk: str, old: Any, new: Any
) -> None:
    """A mirror's wrapper block is exactly its subnet's size, so it cannot hold
    a larger one: move the subnet to the tightest other block that does, or
    widen the wrapper. An operator's block is left to the resize to refuse."""
    parent = await db.get(IPBlock, subnet.block_id)
    if parent is None or getattr(parent, own_fk) != getattr(subnet, own_fk):
        return
    if ipaddress.ip_network(str(parent.network)) != old:
        return
    others = (
        await db.execute(
            select(IPBlock).where(IPBlock.space_id == subnet.space_id, IPBlock.id != parent.id)
        )
    ).scalars()
    fits = [
        (net.prefixlen, str(b.id), b)
        for b in others
        if (net := ipaddress.ip_network(str(b.network))).version == new.version
        and new.subnet_of(net)  # type: ignore[arg-type]
    ]
    holder = max(fits)[2] if fits else None
    # With another block to hold it, the emptied wrapper goes; with none, the
    # wrapper itself becomes the new size.
    if holder is not None:
        subnet.block_id = holder.id
        await db.flush()
        await drop_wrapper_block(db, parent, own_fk)
    else:
        parent.network = str(new)
        parent.name = parent.name.replace(str(old), str(new))
        parent.parent_block_id = None
    await db.flush()


def _listed(cidrs: Collection[str], limit: int = 8) -> str:
    """``cidrs`` for a warning, shortened when there are very many."""
    shown = list(cidrs)[:limit]
    more = len(cidrs) - len(shown)
    return ", ".join(shown) + (f" and {more} more" if more else "")


async def _report_resizes(
    db: AsyncSession,
    own_fk: str,
    target_id: Any,
    blocked: dict[str, list[tuple[str, bool]]],
    spelled: dict[str, Any],
    refused: dict[str, str],
    resized: list[tuple[str, str]],
    created: dict[str, list[str]],
    summary: Any,
) -> None:
    """Say what was resized, what was created over another subnet, and, per set
    of subnets in the way, what was left alone and what to do about it.
    ``blocked`` maps each CIDR not created to the subnets in its way, as
    ``(cidr, owned by this target)``; ``created`` each CIDR created anyway to
    the subnets it overlaps."""
    if not (blocked or resized or created):
        return
    integration = INTEGRATION_OWNERSHIP[own_fk]
    messages: list[tuple[str, dict[str, Any]]] = []
    for old, new in resized:
        messages.append(
            (
                f"{integration}: subnet {old} was resized to {new}: the source reports "
                f"{new} and no longer {old}. Everything in it was kept.",
                {"resized_from": old, "resized_to": new},
            )
        )
    # One message per set of subnets overlapped: a source with many networks
    # inside one hand-made range says so once.
    overlapped: dict[tuple[str, ...], list[str]] = {}
    for given, others in created.items():
        overlapped.setdefault(tuple(sorted(others)), []).append(given)
    for others_key, givens in sorted(overlapped.items()):
        givens.sort()
        messages.append(
            (
                f"{integration}: {_listed(givens)} overlaps subnet(s) {_listed(others_key)}, "
                "which the source does not report. It is mirrored all the same, so an "
                "address may be offered twice until one of them is deleted or resized.",
                {"created": givens, "overlaps": list(others_key)},
            )
        )
    groups: dict[tuple[tuple[str, bool], ...], list[str]] = {}
    for given, hits in blocked.items():
        groups.setdefault(tuple(sorted(hits)), []).append(given)
    for hits, givens in sorted(groups.items()):
        old_cidrs = [c for c, _ in hits]
        new_cidrs = _listed(sorted(givens))
        if len(hits) == 1 and len(givens) == 1 and hits[0][1]:
            old = old_cidrs[0]
            differs = f"{integration}: the source reports subnet {old} as {new_cidrs} now."
            if spelled[givens[0]].prefixlen < ipaddress.ip_network(old).prefixlen:  # larger
                advice = (
                    f"It was not resized: {refused[givens[0]].rstrip('.')}. Fix that and the "
                    f"next sync follows the source; addresses outside {old} are not mirrored "
                    "until then."
                )
            else:
                advice = (
                    f"It was kept and {new_cidrs} was not created: IPAM does not make a "
                    "subnet smaller by itself. Split it (Tools, Split), or note what you "
                    "wrote in it and delete it; the next sync then follows the source."
                )
            message = f"{differs} {advice}"
        else:
            message = (
                f"{integration}: {new_cidrs} was not created: it overlaps subnet(s) "
                f"{_listed(old_cidrs)}, which stay. Delete, split or resize what is in the "
                "way, after noting what you wrote in it; the next sync then follows the "
                "source. Addresses that fit no subnet are not mirrored until then."
            )
        messages.append((message, {"kept": old_cidrs, "not_created": sorted(givens)}))

    target_model = ownership_target_model(own_fk)
    name = await db.scalar(select(target_model.name).where(target_model.id == target_id))
    since = datetime.now(UTC) - _RESIZE_WARNING_REPEAT
    for message, detail in messages:
        summary.warnings.append(message)
        seen = await db.scalar(
            select(func.count())
            .select_from(AuditLog)
            .where(
                AuditLog.action == RELEASE_AUDIT_ACTION,
                AuditLog.resource_type == ownership_resource_type(own_fk),
                AuditLog.resource_id == str(target_id),
                AuditLog.timestamp >= since,
                AuditLog.new_value["message"].astext == message,
            )
        )
        if not seen:
            defer_audit(
                db,
                AuditLog(
                    user_display_name="system",
                    auth_source="system",
                    action=RELEASE_AUDIT_ACTION,
                    resource_type=ownership_resource_type(own_fk),
                    resource_id=str(target_id),
                    resource_display=str(name) if name is not None else str(target_id),
                    result="success",
                    new_value={**detail, "message": message},
                ),
            )


# ── A network whose subnet is in the Trash (#6963) ────────────────────────
#
# A Restore is refused while a live subnet has the CIDR or overlaps it. The
# mirrors looked at live subnets only, so the sync after somebody had deleted a
# mirrored subnet made a bare one for the same network, and the real one, with the
# DHCP scope, the addresses and the notes in it, could not be restored any more.
# A block is the same: a new one in its range stops its Restore, and with it that
# of every subnet that went to the Trash with it.

_IN_TRASH_KEY = "mirror_networks_in_trash"


class _Trashed(NamedTuple):
    """The row in the Trash that a network waits for."""

    network: str
    name: str
    subnet_id: uuid.UUID | None = None  # None for a block


async def networks_to_mirror[T](
    db: AsyncSession,
    own_fk: str,
    target_id: Any,
    space_id: Any,
    desired: Sequence[T],
    cidr_of: Callable[[T], str],
    warnings: list[str],
    hold: set[uuid.UUID] | None = None,
) -> list[T]:
    """The networks of ``desired`` that a mirror pass writes. Every mirror that
    makes subnets calls this before it reads the space's blocks and subnets.

    Left out is a network whose subnet is in the Trash, whoever made it, so that
    it can be restored. So is one that overlaps such a subnet or a subnet of this
    target there, most often the same network before it changed its size at the
    source: after the Restore the next sync follows it (#6830). One that a live
    subnet of the target has grown to is not. And so is a new network for which the
    pass would make a block in the range of one in the Trash, as long as a subnet in
    that one can be restored. Nothing of a network left out is written, its addresses
    included, until the subnet or the block is restored or deleted for good.
    ``warnings`` says so, and so does the target's page
    (:func:`_say_what_is_in_the_trash`).

    The subnets waited for are added to ``hold``, which the pass must not retire
    (:class:`ResizePlan`): one that is restored while it runs is live by then, and
    its network is not among those returned.

    New networks also wait for the next pass while the space is being changed
    (``claim_mirror_subnets``, #6273)."""
    from app.services.lock_order import claim_mirror_subnets  # noqa: PLC0415

    nets: dict[str, Any] = {}
    for given in map(cidr_of, desired):
        try:
            nets[given] = ipaddress.ip_network(given, strict=False)
        except (ValueError, TypeError):
            continue  # the pass reports it
    # First, so that a network left out for weeks does not take the space's write
    # lock on every sync.
    waiting = await _networks_in_trash(db, own_fk, target_id, space_id, nets)
    rest = {given: net for given, net in nets.items() if given not in waiting}
    waiting |= await _new_networks_waiting(db, own_fk, target_id, space_id, rest)
    if waiting:
        if hold is not None:
            hold.update(row.subnet_id for row in waiting.values() if row.subnet_id)
        warnings.append(_in_trash_message(waiting))
        target = await db.get(ownership_target_model(own_fk), target_id)
        if not hasattr(target, "last_sync_warning"):  # its page shows ``warnings``
            db.info.setdefault(_IN_TRASH_KEY, {}).setdefault(target, {}).update(waiting)
    return await claim_mirror_subnets(
        db, space_id, [item for item in desired if cidr_of(item) not in waiting], cidr_of, warnings
    )


def _restorable(subnet: Any) -> Any:
    """In the Trash, with no live subnet over it. One that has cannot be restored
    anyway, so it keeps nothing out."""
    live = aliased(Subnet)
    return and_(
        subnet.deleted_at.is_not(None),
        not_(
            exists_including_deleted(
                live.space_id == subnet.space_id,
                live.deleted_at.is_(None),
                live.network.op("&&")(subnet.network),
            )
        ),
    )


async def _networks_in_trash(
    db: AsyncSession, own_fk: str, target_id: Any, space_id: Any, nets: dict[str, Any]
) -> dict[str, _Trashed]:
    """The CIDRs of ``nets`` that wait for a subnet in the Trash, each with that subnet."""
    rows = await db.execute(
        select(Subnet.network, Subnet.name, Subnet.id)
        .where(
            Subnet.space_id == space_id,
            or_(
                getattr(Subnet, own_fk) == target_id,
                Subnet.network.in_({str(net) for net in nets.values()}),
            ),
            _restorable(Subnet),
        )
        .order_by(Subnet.deleted_at)
        .execution_options(include_deleted=True)
    )
    # Of two at one CIDR the one deleted last.
    trashed = {
        ipaddress.ip_network(str(network)): _Trashed(str(network), name, subnet_id)
        for network, name, subnet_id in rows
    }
    found: dict[str, _Trashed] = {}
    overlapping = _around(nets.values(), trashed)
    for old, around in _around(trashed, set(nets.values())).items():
        for net in around:
            overlapping.setdefault(net, []).append(old)
    for given, net in nets.items():
        if net in trashed:
            found[given] = trashed[net]
            continue
        over = overlapping.get(net, [])
        if over and await _has_outgrown(db, own_fk, target_id, net, nets.values()):
            continue
        for old in over:
            if not await _asked_to_delete(db, own_fk, target_id, str(old), given):
                found[given] = trashed[old]
                break
    return found


async def _new_networks_waiting(
    db: AsyncSession,
    own_fk: str,
    target_id: Any,
    space_id: Any,
    nets: dict[str, Any],
) -> dict[str, _Trashed]:
    """The CIDRs of ``nets`` that wait for a block in the Trash, each with that block. One
    that a live subnet of the target has grown to does not (:func:`_has_outgrown`)."""
    waiting = await blocks_waited_for(db, space_id, nets.values())
    if not waiting:
        return {}
    mine = await db.scalars(select(Subnet.network).where(getattr(Subnet, own_fk) == target_id))
    replaced = {ipaddress.ip_network(str(network)) for network in mine}.difference(nets.values())
    grown = {net for around in _around(replaced, waiting).values() for net in around}
    return {
        given: waiting[net] for given, net in nets.items() if net in waiting and net not in grown
    }


async def blocks_waited_for(
    db: AsyncSession, space_id: Any, nets: Collection[Any]
) -> dict[Any, _Trashed]:
    """Which of ``nets`` have no block to go into but one in the Trash, each with that one.
    A new block in its range would stop its Restore, and that of the subnets that went
    with it. One with no subnet in it that can still be restored keeps nothing out (#6963)."""
    if not nets:
        return {}
    blocks = select(IPBlock.network, IPBlock.name, IPBlock.id).where(IPBlock.space_id == space_id)
    rows = await db.execute(
        blocks.where(IPBlock.deleted_at.is_not(None))
        .order_by(IPBlock.deleted_at)
        .execution_options(include_deleted=True)
    )
    trashed = {ipaddress.ip_network(str(row.network)): row for row in rows}
    found = _around(nets, trashed)
    if not found:
        return {}
    live = {ipaddress.ip_network(str(row.network)) for row in await db.execute(blocks)}
    for net in _around(found, live):
        del found[net]
    held, its_block = aliased(Subnet), aliased(IPBlock)
    full = await db.scalars(
        select(IPBlock.network)
        .where(
            IPBlock.id.in_({trashed[block].id for around in found.values() for block in around}),
            exists_including_deleted(
                held.space_id == space_id,
                held.network.op("<<=")(IPBlock.network),
                _restorable(held),
                # Not one that was deleted alone, out of a block that is live.
                exists_including_deleted(
                    its_block.id == held.block_id, its_block.deleted_at.is_not(None)
                ),
            ),
        )
        .execution_options(include_deleted=True)
    )
    keep = {ipaddress.ip_network(str(network)) for network in full}
    return {
        net: _Trashed(str(block), trashed[block].name)
        for net, around in found.items()
        if (block := next((b for b in around if b in keep), None)) is not None
    }


def _around(nets: Iterable[Any], networks: Collection[Any]) -> dict[Any, list[Any]]:
    """Those of ``nets`` that lie in one of ``networks``, or are one, each with all of
    these, the smallest first."""
    lengths = sorted({network.prefixlen for network in networks}, reverse=True)
    found = {}
    for net in nets:
        wider = (net.supernet(new_prefix=n) for n in lengths if n <= net.prefixlen)
        if around := [network for network in wider if network in networks]:
            found[net] = around
    return found


async def _has_outgrown(
    db: AsyncSession, own_fk: str, target_id: Any, net: Any, wanted: Collection[Any]
) -> bool:
    """Whether ``net`` is the new size of a live subnet of this target, one that the
    pass replaces since it holds nothing of an operator's. (Any other has that size
    by now, :func:`follow_resized_networks`.) It must not go without ``net``."""
    inside = await db.scalars(
        select(Subnet.network).where(
            getattr(Subnet, own_fk) == target_id,
            Subnet.network.op("<<")(cast(str(net), CIDR)),
        )
    )
    return any(ipaddress.ip_network(str(network)) not in wanted for network in inside)


async def _asked_to_delete(
    db: AsyncSession, own_fk: str, target_id: Any, old: str, new: str
) -> bool:
    """Whether a sync had asked for the delete of ``old``, so that it can make
    ``new`` (:func:`_report_resizes`)."""
    asked = exists().where(
        AuditLog.action == RELEASE_AUDIT_ACTION,
        AuditLog.resource_type == ownership_resource_type(own_fk),
        AuditLog.resource_id == str(target_id),
        AuditLog.new_value["kept"].contains([old]),
        AuditLog.new_value["not_created"].contains([new]),
    )
    return bool(await db.scalar(select(asked)))


def _in_trash_message(waiting: dict[str, _Trashed]) -> str:
    said = []
    for blocks in (False, True):
        rows = {given: row for given, row in waiting.items() if (row.subnet_id is None) == blocks}
        if not rows:
            continue
        shown = [
            f'{row.network} ("{row.name}")' if row.name else row.network
            for row in dict.fromkeys(rows.values())
        ]
        one = len(shown) == 1
        if blocks:
            nets = f"the new network{'' if len(rows) == 1 else 's'} {_listed(list(rows), 3)}"
            left, first = f"{nets} out, which would go into {'it' if one else 'them'}", "Block "
            what, then = "block", "makes the network there"
        else:
            others = [given for given, row in rows.items() if given != row.network]
            also = f", and {_listed(others, 3)} over the same range" if others else ""
            left, first = f"{'that network' if one else 'those networks'} out{also}", ""
            what, then = "subnet", "uses it again"
        said.append(
            f"{first}{_listed(shown, 3)} {'is' if one else 'are'} in the Trash, so this sync "
            f"leaves {left}. Restore {'the' if one else 'each'} {what} (Administration, Trash) "
            f"and the next sync {then}, or delete it there for good and the next sync makes a "
            "new one (#6963)."
        )
    return " ".join(said)


@event.listens_for(Session, "before_commit")
def _say_what_is_in_the_trash(session: Session) -> None:
    # On the target's page, as its ``last_sync_error``. Every mirror clears that
    # as its last step, so this waits for the commit. A savepoint is not it.
    if session.in_nested_transaction():
        return
    for target, waiting in session.info.pop(_IN_TRASH_KEY, {}).items():
        said = (target.last_sync_error, _in_trash_message(waiting))
        target.last_sync_error = " ".join(text for text in said if text)


__all__ = [
    "ACME_RECORD_TAG",
    "RELEASE_AUDIT_ACTION",
    "SPACE_IN_TRASH_ERROR",
    "fold_release",
    "ownership_resource_type",
    "refuse_sync_into_trashed_space",
    "target_space_in_trash",
    "DNS_RECORD_OWNER_FKS",
    "INTEGRATION_OWNERSHIP",
    "INTEGRATION_OWNERSHIP_FKS",
    "address_operator_ref",
    "address_registry_ref",
    "address_taken",
    "addresses_in_space",
    "dns_record_owned_elsewhere",
    "move_stays_in_space",
    "owned_addresses_in_space",
    "owned_subnets_in_space",
    "ownership_target_model",
    "drop_wrapper_block",
    "blocks_waited_for",
    "follow_resized_networks",
    "networks_to_mirror",
    "ResizePlan",
    "gateway_changed",
    "release_outside_space",
    "retire_vanished_subnet",
    "SpaceRelease",
    "owned_by_other_integration",
    "ReleaseSummary",
    "owning_integration",
    "release_integration_rows",
    "scope_addresses_to_space",
    "subnet_for_address",
    "subnet_has_surviving_addresses",
    "subnet_operator_ref",
    "subnet_operator_state",
    "subnet_registry_ref",
    "unowned_subnets_at",
]


def gateway_changed(stored: Any, wanted: str | None) -> bool:
    """True when a mirrored subnet's stored gateway differs from ``wanted``.

    ``Subnet.gateway`` is an INET column, so the stored value loads as an
    ``ipaddress`` object while the integration's value is a string; a bare
    ``!=`` is then always true and every sync rewrote (and counted) every
    subnet carrying a gateway (#3596). Compare as addresses. ``wanted`` of
    ``None`` / empty means "the integration knows none" and never counts as a
    change — callers do not clear a gateway on a sync.
    """
    if not wanted:
        return False
    if stored is None:
        return True
    try:
        return ipaddress.ip_address(str(stored)) != ipaddress.ip_address(str(wanted))
    except ValueError:
        return str(stored) != str(wanted)
