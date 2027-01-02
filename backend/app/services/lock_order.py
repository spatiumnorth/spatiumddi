"""The row-lock order across DHCP leases, IPAM mirrors and DNS zones (#3617).

The lease path writes three kinds of shared row, and several transactions
write them at once: an agent's lease-events batch, the expiry sweep, the
agentless lease pull, a subnet / scope / server delete, and any IPAM edit that
publishes DNS. Two of them that take the same rows in different orders
deadlock (40P01), and Postgres answers one of them with a 500. So every one of
them takes its locks in ONE order:

1. ``dhcp_lease`` rows, ascending ``id``;
2. ``ip_address`` rows (the lease mirrors and any other address the work
   touches), ascending ``id``. A writer of a reservation takes its address
   rows here, before it writes the reservation row
   (``static_ipam.lock_reservation_rows``, #6208), as an address delete does;
3. ``dns_zone`` rows, ascending ``id``, forward and reverse alike. A DNS
   write bumps its zone's serial, an UPDATE that holds the zone row until
   commit, so "locking a zone" and "writing a record into it" are the same
   event as far as other writers are concerned;
4. the audit-chain advisory lock, at commit (#3389, #3503 — see
   ``app.services.audit_chain.LOCKED_BEFORE_AUDIT_TABLES``);
5. ``dhcp_server`` rows. They come last: a commit that changes anything an
   agent bundle reads bumps every agent server's row, in id order
   (``services.dhcp.agent_bundle``, #4980), after its audit row is written. So
   no transaction may hold a server row and then wait for anything above: a
   lease pull writes its server's columns as its last statements, and a writer
   of an agent server's row that also audits takes the chain lock first
   (#6480).

A reservation row (``dhcp_static_assignment``) has no step of its own: it is
written by whoever holds its address rows (step 2), since an address delete
takes them and then, through the ``ip_address_id`` foreign key, the
reservation.

The **reservation gate** of a server group (#6208,
:func:`lock_reservation_gate`) is step 0 too: shared for a create or an edit
of one reservation (held over the push to the server) and for each scope of a
DHCP import, exclusive for the Windows lease pull. The writers that share it
run beside each other (#6829). A pull that reads a reservation off the server
before its create has committed waits here, holding no row, instead of inserting a twin and waiting on the unique index with rows
the create wants. It comes before the scope gates (below), which a create or
an edit takes next, and the Windows pull takes them shared for the scopes it
may write: a delete of a scope holds the scope row before the address rows,
and the pull writes that row with the addresses in hand. The per-server pull
lock and the MAC block sync lock (#6281) are only ever tried, never waited
for, so they are in no order.

A permanent delete of many addresses also marks its zones, before it locks
their rows (``services.dns.zone_delete_hold``): a shared advisory lock that
nothing takes exclusively, so it makes no one wait and has no place in the
order. It is read after a timeout, to answer 423.

A zone's **sync gate** (#3724, :func:`lock_zone_gate`) comes before all four:
a transaction-scoped advisory lock per zone, shared by a long writer that
commits in batches (the IPAM -> DNS auto-sync) and exclusive for a permanent
zone delete. A taker holds no row lock when it takes the gate, and takes
several gates in ascending key order, so it can never be waited on by a
transaction that holds a row and wants a gate. Its purpose is fairness, not
exclusion: Postgres queues a new shared request behind a waiting exclusive
one, so a delete waiting for one batch's rows is not overtaken by the next
batch at the commit boundary (which had it wait a second whole batch).
Any new taker must take the gate before its first row lock, or it creates a
cycle; so a writer that deletes several zones one after another in one
transaction (the trash sweep, a subnet purge's reverse zones) takes none.

Why this order: it is the one the hottest writer already had. A lease-events
batch upserts its lease rows first (one flush, which writes the rows of one
mapper in primary-key order), then locks the mirror rows ``FOR UPDATE`` by id
(#2580, #3601), then publishes DDNS, and takes the chain lock at commit. The
expiry sweep was brought to the same order in #3605. What was left (#3617):

* the agentless lease pull interleaved lease, mirror and DDNS work per lease,
  in wire order — it now locks the server's lease rows by id, then the mirror
  rows by id, then the zones, before any of them is written;
* a subnet soft-delete revoked and deleted the mirrors before it purged the
  scope's leases — it now locks the leases first;
* a DDNS revoke retracts the PTR before the forward record (#1800), so it
  took the reverse zone first, while a DDNS publish took the forward zone
  first: two DDNS writes on different addresses of one forward / reverse zone
  pair deadlocked. ``_sync_dns_record`` now locks every zone it may write, in
  id order, before it writes any (:func:`lock_zones_for_sync`), and a writer
  that syncs many addresses in one transaction locks the union of their zones
  up front (:func:`lock_zones_for_addresses`), since locking per address
  would still take them out of id order across addresses.

Each step is one ``SELECT ... ORDER BY id FOR [NO KEY] UPDATE`` (chunked for a
big set, the chunks ascending), so two transactions that lock overlapping rows
of one table cannot each hold a row the other wants, and a transaction never
waits for a table earlier in the list while it holds a later one. A row
already held is locked again for free. Zone rows are taken ``FOR NO KEY
UPDATE``, the lock the serial-bump UPDATE takes anyway: a concurrent record
insert's foreign-key check (``FOR KEY SHARE`` on its zone) is not blocked by
it.

An IP space's **write lock** (#6273, :func:`lock_ipam_spaces`) is also step 0:
a transaction-scoped advisory lock per space, held over "does this range
overlap a live subnet, block or hold?" and the insert that follows, so two
requests cannot both pass the check. Every writer that adds or widens a range
takes it (create, resize, block move, holds, planner, templates, imports, Trash
restore, multicast auto-block), and so does the delete of a block or space: it
reads what is under it, so a create or import that commits after the read would
otherwise stay live under a block in the Trash (#6383). Split and merge do not,
since their results lie inside rows that stay committed until they commit. The permanent delete of a
block or space takes it too (#6312): its "is it empty?" check cannot see rows a
create or an import has not committed. A writer that *waits* for
it must hold no row lock. An integration mirror reaches its subnet step with
rows already written, so it only tries the lock (:func:`claim_mirror_subnets`)
and leaves a new subnet to its next pass when the lock is busy.

Two more per-space advisory locks keep a request that **restructures** IPAM
(deletes, splits, merges, resizes or moves a subnet or block, or deletes a
space) apart from the ones it would deadlock with or silently undo. All are
taken before the transaction's first row lock, in this order:

* the **structure hold** (:func:`share_ipam_hold`): shared by a DHCP import
  writing a scope into a subnet, exclusive for a restructure, so the subnet
  cannot be deleted, merged or split under the import (#6396);
* the space write lock above, taken by every restructure that also needs it
  (a block or space delete, a resize, a block move, a block create that takes
  others under it);
* the **tree gate** (:func:`share_ipam_tree`): shared by a request that creates
  or deletes addresses, exclusive for a restructure and for a subnet edit of
  the gateway or the automatic rows. Those write ``subnet`` / ``ip_block`` rows
  before their audit row,
  while a create or delete takes the audit-chain lock first and then recounts
  those same rows: two orders, one deadlock (#6448).

:func:`lock_ipam_restructure` takes the three in that order. One of these, or
the allocation gate below, that is not free
within ``IPAM_SPACE_LOCK_TIMEOUT`` answers 423. After the tree gate comes
the subnet's **allocation gate** (:func:`lock_subnet_allocation`): a request
that creates, edits or deletes addresses takes it shared
(:func:`share_address_write`), and "Next available" and the bulk allocate take
it exclusively. "Next available" holds the subnet row ``FOR UPDATE``, and a
delete holds the audit-chain lock and then recounts that row: without the gate
each could wait on the other (#6448). The bulk allocate holds the row
``FOR KEY SHARE`` only (#6334): it writes its audit rows last, and writers that
take no gate (a lease mirror, a reservation) recount the subnet under the
audit-chain lock while it is still working. A subnet edit, and the resize,
split, merge, block move and deletes after their own locks, take the gate
exclusively too, before their first row lock.

A server group's **names lock** (#7485, :func:`lock_dns_group_names`) keeps
apart the two halves of "DNS objects cite an ACL or a TSIG key by name": a
request that stores a citation (a zone, a view, the group's options, a zone
moving in or coming back from the Trash) takes it shared, and one that takes a
name away or changes the ACL graph (an ACL create, edit or delete, a TSIG key
rename or delete) takes it exclusively. Both take it BEFORE they read what they
check, as the transaction's first lock: no row lock and no gate above is held
while waiting for it, except the IP space write locks of a Trash restore, and
no holder of the names lock ever takes one of those. A lock not free within
``IPAM_SPACE_LOCK_TIMEOUT`` answers 423.

A scope's **gate** (#3748, :func:`lock_scope_gates`) sits beside it at step 0,
ahead of the zone gate: shared for a lease-events batch, for a create or edit
of a reservation and for the Windows lease pull, exclusive for every
delete that takes scope rows ``FOR UPDATE`` or deletes them — the scope delete,
and the subnet, block and space deletes, for every live scope their cascade
reaches (soft: before ``_lock_scope_batch_rows``; a permanent subnet delete:
before its lease rows). It exists because Postgres lets a new ``FOR KEY
SHARE`` join while another is held even when a ``FOR UPDATE`` is queued, so a
Kea HA pair's overlapping batches starved the delete past the command timeout;
a new shared advisory request does queue behind a waiting exclusive one. Taken
in ascending key order, as each transaction's first lock (the deletes compute
their scope ids with plain reads), by takers none of which takes a zone gate,
with no row lock held that the other side waits for (a batch has inserted its
ingest receipt, which no delete touches). A scope edit needs no gate: its
UPDATE changes no key column, so it takes the row ``FOR NO KEY UPDATE``, which
a ``FOR KEY SHARE`` does not block. A DHCP server-group delete needs none
either: it refuses a group that still has servers, so no agent can post a
batch for its scopes. Any new delete that takes scope rows ``FOR UPDATE`` must
take their gates exclusive before its first row lock.

A create or edit of a pool (#7483, :func:`lock_scope_for_pool_write`) takes
the tree gate shared and then its scope row ``FOR NO KEY UPDATE``, before its
range and overlap checks, and no scope gate and no lease or address row after
it. A restructure waits at the tree gate; a second pool write, an import's
Overwrite and a scope delete wait at the row.

A reservation's row (``dhcp_static_assignment``) comes after its address rows
and before the zones: an edit takes the addresses, then the reservation, before
it writes it (#6828), and an import's Overwrite takes the addresses, then every
reservation it replaces, ``FOR UPDATE``, and deletes only those, so one added
while it runs is kept (#6829). A create takes the row at its address before it
inserts the reservation. Both take the scope's gate shared first
(``hold_scope_for_reservation``): a delete of the scope takes the scope row
before the address rows, and the insert's foreign key takes it after them. The
Windows lease pull takes the same gates, shared, for the scopes it may write
(#6208): it writes the scope row with their address rows in hand.

A scope row (``dhcp_scope``) sits between steps 1 and 2 for the lease writers
that must not write into a scope in the Trash and the delete that puts it there
(#3733). A lease-events batch holds the scopes its events resolve to ``FOR KEY
SHARE`` after its lease rows, and reads them again there. A scope soft-delete
(and a subnet / block / space soft-delete, for every scope its cascade reaches,
ascending id, #3744) takes its scope row ``FOR UPDATE`` before anything it
writes, takes no lease row in that transaction, and tears the scope's leases
down after its commit, one batch per transaction, each batch in the order
above. So the stamp waits for a batch that already holds the scope, and a
later batch waits for the stamp and finds the scope in the Trash.
Each teardown batch also reads its scope row ``FOR SHARE`` after its lease
rows and holds it to its commit (#3777), so a Trash restore (an UPDATE of
``deleted_at``) waits for the batch in flight and the next batch finds the
scope live. After the lease rows, not before: a Trash purge locks the scope's
lease rows and then deletes the scope row, which a batch holding the scope
while it waited for those leases would deadlock with. The restore locks the
scope rows it un-stamps (``FOR NO KEY UPDATE``, ascending id) before the zones
it writes (#3627), since the batch goes on from the scope to its mirrors'
zones. ``FOR SHARE`` and ``FOR NO KEY UPDATE`` both leave a lease-events
batch's ``FOR KEY SHARE`` alone.

Two things a lease-events batch takes WITHOUT waiting, so neither has a place
in the order (#3789). Under Kea HA both members report every lease, so the
two agents' batches carry the same addresses. A renewal whose mirror row
already says what the event would write, and whose DDNS writes nothing, takes
its ``ip_address`` row ``FOR NO KEY UPDATE SKIP LOCKED``, after the batch's
waiting step-2 locks: a row another transaction holds is left to it (the
other member's batch, writing the same values) and the next report repairs
anything it did not. And before inserting a new mirror row, a batch takes the row's
insert claim (:func:`claim_mirror_inserts`) with ``pg_try_advisory_xact_lock``:
a claim another batch holds means that batch is inserting the same row, and
this one leaves the address to it rather than wait on its uncommitted insert
until its commit.

The same holds for a new mirror row whose INSERT finds another transaction's
committed one (#6290). Locking it then is outside step 2's one id-ordered
pass, and waiting for it closed a cycle: its holder, the other member's DDNS
publish, was waiting in id order for a row the batch already held. A writer
that inserts while it holds address rows (a lease-events batch, the lease
pull) takes the incumbent only if nothing holds it
(``insert_ipam_mirror_row``, ``incumbent="skip"``). The pull leaves a held one
to its holder: its next run reads the whole lease table again. A lease batch
is rolled back and run again, and then meets the row in step 2's ordered pass:
a release or a decline is reported once, so it cannot be left out.

Two writers that only stamp sightings on many rows take step 2 up front as
well, because their per-row MAC observations flush one row at a time in the
order the addresses came: the L2 sniffer's ``mac-sightings`` batch and the
discovery sweep (:func:`lock_address_rows`, #6290). The sniffer also commits
the rows it has to create before that lock, so it waits for no row while it
holds an uncommitted address another writer may be inserting.

``tests/_row_lock_order_guard.py`` asserts the order for the whole test suite.
"""

from __future__ import annotations

import ipaddress
import uuid
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Sequence
from contextlib import asynccontextmanager
from typing import Any

import structlog
from fastapi import HTTPException
from sqlalchemy import or_, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

logger = structlog.get_logger(__name__)

# Bind parameters per lock statement; asyncpg refuses more than 32,767.
_CHUNK = 1000


async def lock_lease_rows(db: AsyncSession, *conds: Any) -> list[uuid.UUID]:
    """Step 1: lock the matching ``dhcp_lease`` rows, ascending id."""
    from app.models.dhcp import DHCPLease  # noqa: PLC0415

    return list(
        (
            await db.execute(
                select(DHCPLease.id).where(*conds).order_by(DHCPLease.id).with_for_update()
            )
        )
        .scalars()
        .all()
    )


async def lock_mirror_rows(
    db: AsyncSession,
    keys: set[tuple[Any, str]],
    *,
    chunk: int = _CHUNK,
    discovered: bool = False,
) -> list[Any]:
    """Step 2 for lease mirrors: the ``auto_from_lease`` rows at ``keys``
    ((subnet id, normalised address)), row-locked in ascending id order, with
    their subnets loaded.

    ``discovered`` adds the ``discovered`` rows there, for a writer that may
    take them over (#6392); one ascending pass over both.

    The ids are read first and locked in ascending chunks, which keeps the
    whole lock order ascending however many chunks it takes (#3605). A row
    that stopped matching in between (taken over by a reservation, say) is
    dropped by the locked read; one created in between is not returned.
    """
    from sqlalchemy.orm import selectinload  # noqa: PLC0415

    from app.models.ipam import IPAddress  # noqa: PLC0415
    from app.services.dhcp.normalize import norm_ip  # noqa: PLC0415

    wanted: Any = IPAddress.auto_from_lease.is_(True)
    if discovered:
        wanted = or_(wanted, IPAddress.status == "discovered")

    by_subnet: dict[Any, list[str]] = {}
    for subnet_id, address in keys:
        by_subnet.setdefault(subnet_id, []).append(address)
    ids: set[Any] = set()
    for subnet_id, addresses in by_subnet.items():
        addresses.sort()
        for i in range(0, len(addresses), chunk):
            id_res = await db.execute(
                select(IPAddress.id).where(
                    IPAddress.subnet_id == subnet_id,
                    IPAddress.address.in_(addresses[i : i + chunk]),
                    wanted,
                )
            )
            ids.update(id_res.scalars().all())
    ordered = sorted(ids)
    rows: list[Any] = []
    for i in range(0, len(ordered), chunk):
        res = await db.execute(
            select(IPAddress)
            .where(
                IPAddress.id.in_(ordered[i : i + chunk]),
                wanted,
            )
            .options(selectinload(IPAddress.subnet))
            .order_by(IPAddress.id)
            .with_for_update(of=IPAddress)
            .execution_options(populate_existing=True)
        )
        rows.extend(
            r for r in res.scalars().all() if (r.subnet_id, norm_ip(str(r.address))) in keys
        )
    return rows


#: Advisory-lock namespace of the per-space write lock (#6273), "IPSP".
IPAM_SPACE_NS = 0x49505350

#: How long a request waits for another write to the same space. Below the
#: engine's 30 s ``command_timeout``, so the caller gets an answer it can retry.
IPAM_SPACE_LOCK_TIMEOUT = "20s"


def _space_key(space_id: Any) -> int:
    """Signed 32-bit crc32 of the space id: the second int of the lock's key."""
    key = zlib.crc32(str(space_id).encode("utf-8"))
    return key - 2**32 if key >= 2**31 else key


async def lock_ipam_spaces(db: AsyncSession, space_ids: Iterable[Any]) -> None:
    """Step 0 (#6273): take the write lock of each space in ``space_ids``, in
    ascending key order, to the end of the transaction.

    Call it before the overlap check that guards an insert (or a wider
    ``network``), and before the transaction's first row lock: the holder may
    wait for rows, so a waiter must hold none. Under READ COMMITTED every
    statement after it sees what the previous holder committed. Raises 423 when
    another write keeps the space for ``IPAM_SPACE_LOCK_TIMEOUT``. Two spaces
    whose ids collide on the crc32 share a lock, which only costs a wait."""
    keys = sorted({_space_key(s) for s in space_ids if s is not None})
    if not keys:
        return
    previous = await db.scalar(text("SELECT current_setting('lock_timeout')"))
    set_timeout = text("SELECT set_config('lock_timeout', :value, true)")
    await db.execute(set_timeout, {"value": IPAM_SPACE_LOCK_TIMEOUT})
    for key in keys:
        try:
            await db.execute(
                text("SELECT pg_advisory_xact_lock(:ns, :key)"), {"ns": IPAM_SPACE_NS, "key": key}
            )
        except DBAPIError as exc:
            if getattr(exc.orig, "sqlstate", None) != "55P03":  # lock_not_available
                raise
            raise HTTPException(
                status_code=423,
                detail=(
                    "Another change to this IP space (an import or a large update) is still "
                    "running. Try again shortly."
                ),
            ) from exc
    await db.execute(set_timeout, {"value": previous})


#: Advisory-lock namespaces of the structure hold (#6396, "IPHD") and the tree
#: gate (#6448, "IPTR"). The key is Postgres's ``hashtext`` of the space id, so
#: that :func:`share_address_write` can take the gate in the statement that
#: finds the space.
IPAM_HOLD_NS = 0x49504844
IPAM_TREE_NS = 0x49505452

_IPAM_STRUCTURE_BUSY = (
    "A change to the blocks and subnets of this IP space, or a DHCP import into it, "
    "is still running. Try again shortly."
)


@asynccontextmanager
async def _bounded_lock_wait(db: AsyncSession, busy: str) -> AsyncIterator[None]:
    """Wait at most ``IPAM_SPACE_LOCK_TIMEOUT`` for the locks taken inside;
    423 with ``busy`` after it, not the driver's timeout and a 500."""
    previous = await db.scalar(text("SELECT current_setting('lock_timeout')"))
    set_timeout = text("SELECT set_config('lock_timeout', :value, true)")
    await db.execute(set_timeout, {"value": IPAM_SPACE_LOCK_TIMEOUT})
    try:
        yield
    except DBAPIError as exc:
        if getattr(exc.orig, "sqlstate", None) != "55P03":  # lock_not_available
            raise
        raise HTTPException(status_code=423, detail=busy) from exc
    await db.execute(set_timeout, {"value": previous})


async def _lock_ipam_keys(
    db: AsyncSession, ns: int, space_ids: Iterable[Any], *, exclusive: bool
) -> None:
    """Take the ``ns`` lock of each space, ascending key, waiting at most
    ``IPAM_SPACE_LOCK_TIMEOUT`` (423 after it)."""
    keys = sorted({str(s) for s in space_ids if s is not None})
    if not keys:
        return
    fn = "pg_advisory_xact_lock" if exclusive else "pg_advisory_xact_lock_shared"
    async with _bounded_lock_wait(db, _IPAM_STRUCTURE_BUSY):
        for key in keys:
            await db.execute(text(f"SELECT {fn}(:ns, hashtext(:key))"), {"ns": ns, "key": key})


async def share_ipam_hold(db: AsyncSession, space_ids: Iterable[Any]) -> None:
    """Keep the blocks and subnets of each space as they are until this
    transaction ends (#6396): a restructure waits. Take it before reading the
    subnet the transaction writes into, and before any row lock."""
    await _lock_ipam_keys(db, IPAM_HOLD_NS, space_ids, exclusive=False)


async def share_ipam_tree(db: AsyncSession, space_ids: Iterable[Any]) -> None:
    """The tree gate, shared (#6448), for a request that creates or deletes
    addresses: before its first row lock and its first audit row."""
    await _lock_ipam_keys(db, IPAM_TREE_NS, space_ids, exclusive=False)


async def _ipam_spaces_of(db: AsyncSession, model: Any, ids: Iterable[Any]) -> set[Any]:
    """The spaces of the subnets or blocks ``ids``, trashed ones included."""
    wanted = [i for i in ids if i is not None]
    if not wanted:
        return set()
    found = await db.scalars(
        select(model.space_id)
        .where(model.id.in_(wanted))
        .distinct()
        .execution_options(include_deleted=True)
    )
    return set(found.all())


async def share_ipam_tree_of_subnets(db: AsyncSession, subnet_ids: Iterable[Any]) -> None:
    """:func:`share_ipam_tree` for the spaces of ``subnet_ids``."""
    from app.models.ipam import Subnet  # noqa: PLC0415

    await share_ipam_tree(db, await _ipam_spaces_of(db, Subnet, subnet_ids))


async def share_address_write(db: AsyncSession, subnet_ids: Iterable[Any]) -> None:
    """For a request that creates, edits or deletes addresses of ``subnet_ids``
    (#6448), before its first row lock and its first audit row: the tree gate of
    their spaces, then their allocation gates, both shared. Writers do not hold
    each other up; "Next available" takes the allocation gate exclusively, so
    it never holds a subnet's row while one of them holds the audit-chain lock."""
    wanted = list({i for i in subnet_ids if i is not None})
    if len(wanted) == 1:
        # One round trip for the ordinary create, edit or delete: both gates
        # without waiting, in order. ``false`` (one of them is held) or no row
        # falls through to the waiting path, which may take a gate twice.
        taken = await db.scalar(
            text(
                "SELECT CASE WHEN pg_try_advisory_xact_lock_shared(:tree, "
                "hashtext(space_id::text)) THEN pg_try_advisory_xact_lock_shared(:ns, :key) "
                "ELSE false END FROM subnet WHERE id = CAST(:subnet AS uuid)"
            ),
            {
                "tree": IPAM_TREE_NS,
                "ns": SUBNET_ALLOCATION_NS,
                "key": _allocation_keys(wanted)[0],
                "subnet": str(wanted[0]),
            },
        )
        if taken:
            return
    await share_ipam_tree_of_subnets(db, wanted)
    await share_subnet_allocation(db, *wanted)


async def share_address_write_of_addresses(db: AsyncSession, address_ids: Iterable[Any]) -> None:
    """:func:`share_address_write` for the subnets holding ``address_ids``. The
    rows are not locked and nothing is loaded into the session."""
    from app.models.ipam import IPAddress  # noqa: PLC0415

    wanted = [i for i in address_ids if i is not None]
    subnet_ids: set[Any] = set()
    for i in range(0, len(wanted), _CHUNK):
        found = await db.scalars(
            select(IPAddress.subnet_id).where(IPAddress.id.in_(wanted[i : i + _CHUNK])).distinct()
        )
        subnet_ids.update(found.all())
    await share_address_write(db, subnet_ids)


async def lock_ipam_restructure(
    db: AsyncSession,
    *,
    subnet_ids: Iterable[Any] = (),
    block_ids: Iterable[Any] = (),
    space_ids: Iterable[Any] = (),
    hold: bool = True,
    write_lock: bool = False,
) -> None:
    """The locks of a request that rewrites blocks or subnets, for the spaces
    named or holding the named rows: the structure hold (``hold``), the space
    write lock (``write_lock``) and the tree gate, exclusive. Call it before
    reading the rows the request changes, and before any row lock.

    An edit passes ``hold=False``: it keeps the subnet, so a DHCP import need
    not refuse it. 409 when a row was moved to another space while this
    waited."""
    from app.models.ipam import IPBlock, Subnet  # noqa: PLC0415

    subnets, blocks, named = list(subnet_ids), list(block_ids), list(space_ids)

    async def spaces() -> set[Any]:
        found = set(named)
        found |= await _ipam_spaces_of(db, Subnet, subnets)
        found |= await _ipam_spaces_of(db, IPBlock, blocks)
        return found

    wanted = await spaces()
    if hold:
        await _lock_ipam_keys(db, IPAM_HOLD_NS, wanted, exclusive=True)
    if write_lock:
        await lock_ipam_spaces(db, wanted)
    await _lock_ipam_keys(db, IPAM_TREE_NS, wanted, exclusive=True)
    if await spaces() - wanted:
        raise HTTPException(
            status_code=409, detail="It was moved to another IP space meanwhile; try again."
        )


async def require_live_target(db: AsyncSession, space_id: Any, block_id: Any = None) -> None:
    """404 unless the space, and the block a new range goes under, are still live.

    For a writer that read them before :func:`lock_ipam_spaces`: the wait can
    last seconds, and a delete committed meanwhile would otherwise leave a live
    row under a trashed block."""
    from app.models.ipam import IPBlock, IPSpace  # noqa: PLC0415

    space = select(IPSpace.id).where(IPSpace.id == space_id, IPSpace.deleted_at.is_(None))
    if await db.scalar(space) is None:
        raise HTTPException(status_code=404, detail="IP space not found")
    if block_id is None:
        return
    block = select(IPBlock.id).where(
        IPBlock.id == block_id, IPBlock.space_id == space_id, IPBlock.deleted_at.is_(None)
    )
    if await db.scalar(block) is None:
        raise HTTPException(status_code=404, detail="Block not found in this space")


async def claim_mirror_subnets[T](
    db: AsyncSession,
    space_id: Any,
    desired: Sequence[T],
    cidr_of: Callable[[T], str],
    warnings: list[str],
) -> list[T]:
    """The space write lock for an integration mirror pass (#6273), never
    waiting; call it before the pass reads the space's blocks and subnets.

    A pass that has no new subnet to add takes nothing, so creates do not wait
    on steady-state mirroring. One that has takes the lock to its commit, so it
    cannot insert a twin of a subnet being created by hand. When the lock is
    busy, the new subnets are left out of the returned list for the next pass."""
    if not desired:
        return list(desired)
    have = {
        str(n)
        for (n,) in (
            await db.execute(
                text(
                    "SELECT network FROM subnet "
                    "WHERE space_id = CAST(:space_id AS uuid) AND deleted_at IS NULL"
                ),
                {"space_id": str(space_id)},
            )
        ).all()
    }
    new: set[str] = set()
    for item in desired:
        cidr = cidr_of(item)
        if not cidr:
            continue
        try:
            canonical = str(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue  # the pass reports it
        if canonical not in have:
            new.add(cidr)
    if not new:
        return list(desired)
    if await db.scalar(
        text("SELECT pg_try_advisory_xact_lock(:ns, :key)"),
        {"ns": IPAM_SPACE_NS, "key": _space_key(space_id)},
    ):
        return list(desired)
    logger.info("ipam_mirror_subnets_deferred", space_id=str(space_id), count=len(new))
    warnings.append(
        f"{len(new)} new subnet(s) deferred to the next pass: the IP space is being changed"
    )
    return [item for item in desired if cidr_of(item) not in new]


#: Advisory-lock namespace of the per-group reservation gate (#6208), "DRSV".
RESERVATION_GATE_NS = 0x44525356


async def lock_reservation_gate(db: AsyncSession, group_id: Any, *, exclusive: bool) -> None:
    """Step 0 (#6208): take the reservation gate of a DHCP server group, shared
    (a reservation's create or edit, a DHCP import) or ``exclusive`` (a lease
    pull), to the end of the transaction. Call it before
    any row lock. A group with no id takes nothing."""
    if group_id is None:
        return
    key = zlib.crc32(str(group_id).encode("utf-8"))
    fn = "pg_advisory_xact_lock" if exclusive else "pg_advisory_xact_lock_shared"
    await db.execute(
        text(f"SELECT {fn}(:ns, :key)"),
        {"ns": RESERVATION_GATE_NS, "key": key - 2**32 if key >= 2**31 else key},
    )


#: Advisory-lock namespace of a server group's names lock (#7485), "DNSN".
DNS_GROUP_NAMES_NS = 0x444E534E


async def lock_dns_group_names(
    db: AsyncSession, group_ids: Iterable[Any], *, exclusive: bool
) -> None:
    """Take the names lock (#7485) of each server group in ``group_ids``, in
    ascending key order, to the end of the transaction: ``exclusive`` to take
    an ACL / TSIG key name away or to change which ACLs name each other,
    shared to store a citation of one.

    Call it before reading anything the check depends on, and before the
    transaction's first row lock. Under READ COMMITTED every statement after it
    sees what the previous holder committed; an object loaded earlier does not.
    423 when the lock is not free within ``IPAM_SPACE_LOCK_TIMEOUT``."""
    fn = "pg_advisory_xact_lock" if exclusive else "pg_advisory_xact_lock_shared"
    async with _bounded_lock_wait(
        db,
        "Another change to this server group's zones, views, options, ACLs or TSIG "
        "keys is still running. Try again shortly.",
    ):
        for key in sorted({str(g) for g in group_ids if g is not None}):
            await db.execute(
                text(f"SELECT {fn}(:ns, hashtext(:key))"),
                {"ns": DNS_GROUP_NAMES_NS, "key": key},
            )


#: Advisory-lock namespace of the per-zone sync gate (#3724), "ZSYN".
ZONE_SYNC_GATE_NS = 0x5A53594E


def _zone_gate_key(zone_id: Any) -> int:
    """Signed 32-bit crc32 of the zone id: the second int of the gate's key."""
    key = zlib.crc32(str(zone_id).encode("utf-8"))
    return key - 2**32 if key >= 2**31 else key


async def lock_zone_gate(db: AsyncSession, zone_ids: Iterable[Any], *, exclusive: bool) -> None:
    """Step 0 (#3724): take the sync gate of each zone in ``zone_ids``, shared
    (a batch writer) or ``exclusive`` (a permanent zone delete), in ascending
    key order, to the end of the transaction. Call it before any row lock.
    Two zones whose ids collide on the crc32 share a gate, which only costs a
    wait."""
    fn = "pg_advisory_xact_lock" if exclusive else "pg_advisory_xact_lock_shared"
    for key in sorted({_zone_gate_key(z) for z in zone_ids if z is not None}):
        await db.execute(text(f"SELECT {fn}(:ns, :key)"), {"ns": ZONE_SYNC_GATE_NS, "key": key})


#: Advisory-lock namespace of the per-subnet allocation gate (#6334), "BALC".
SUBNET_ALLOCATION_NS = 0x42414C43


async def lock_subnet_allocation(db: AsyncSession, *subnet_ids: Any) -> None:
    """Take the allocation gate of each subnet (#6334), in ascending key order,
    to the end of the transaction. Call it before any row lock. Two subnets
    whose ids collide on the crc32 share a gate, which only costs a wait.
    423 when a gate is not free within ``IPAM_SPACE_LOCK_TIMEOUT``."""
    async with _bounded_lock_wait(db, _SUBNET_BUSY):
        for key in _allocation_keys(subnet_ids):
            await db.execute(
                text("SELECT pg_advisory_xact_lock(:ns, :key)"),
                {"ns": SUBNET_ALLOCATION_NS, "key": key},
            )


_SUBNET_BUSY = (
    "Another allocation or bulk change in this subnet is still running. Try again shortly."
)


def _allocation_keys(subnet_ids: Iterable[Any]) -> list[int]:
    keys = {zlib.crc32(str(s).encode("utf-8")) for s in subnet_ids}
    return sorted(k - 2**32 if k >= 2**31 else k for k in keys)


async def share_subnet_allocation(db: AsyncSession, *subnet_ids: Any) -> None:
    """The allocation gates of :func:`lock_subnet_allocation`, shared (#6448)."""
    async with _bounded_lock_wait(db, _SUBNET_BUSY):
        for key in _allocation_keys(subnet_ids):
            await db.execute(
                text("SELECT pg_advisory_xact_lock_shared(:ns, :key)"),
                {"ns": SUBNET_ALLOCATION_NS, "key": key},
            )


#: Advisory-lock namespace of the provider zone-name gate (#3888), "DPZN".
PROVIDER_ZONE_NAME_NS = 0x44505A4E


def _provider_zone_name_key(name: str) -> int:
    """Signed 32-bit crc32 of the zone name without case or trailing dot."""
    key = zlib.crc32(name.rstrip(".").lower().encode("utf-8"))
    return key - 2**32 if key >= 2**31 else key


async def lock_provider_zone_name(db: AsyncSession, name: str) -> None:
    """Serialise create / delete pushes of one zone NAME to agentless providers (#3888).

    Two groups can reach one provider copy of a name (#3812), and "another zone
    still uses this copy" is read from rows the other group's transaction may
    not have committed yet: two deletes each see the other's zone as live and
    both keep the copy, and a create landing between a delete's check and its
    push loses the copy it just adopted. An exclusive transaction-scoped
    advisory lock per name, taken before the check and held to commit, makes
    the second transaction read the first's committed rows.

    Placement: after the zone row lock and the zone gate, since every taker
    holds those already. It is the only lock a taker waits for while holding
    them, one name at a time, and its holder waits for nothing but the audit
    chain lock at commit, which no holder of a name lock is waiting to get
    ahead of, so it closes no cycle. The Trash sweep takes several, one per
    purged zone, in the order it purges them; a single-name taker never holds
    another name, so the sweep waits on it and not the reverse. Two names whose
    crc32 collide share a lock, which only costs a wait."""
    await db.execute(
        text("SELECT pg_advisory_xact_lock(:ns, :key)"),
        {"ns": PROVIDER_ZONE_NAME_NS, "key": _provider_zone_name_key(name)},
    )


#: Advisory-lock namespace of the per-scope gate (#3748), "DSCP".
SCOPE_GATE_NS = 0x44534350


def _scope_gate_key(scope_id: Any) -> int:
    """Signed 32-bit crc32 of the scope id: the second int of the gate's key."""
    key = zlib.crc32(str(scope_id).encode("utf-8"))
    return key - 2**32 if key >= 2**31 else key


async def lock_scope_gates(db: AsyncSession, scope_ids: Iterable[Any], *, exclusive: bool) -> None:
    """Step 0 (#3748): take the gate of each scope in ``scope_ids``, shared
    (a lease-events batch) or ``exclusive`` (a delete that takes the scope row
    ``FOR UPDATE``), in ascending key order, to the end of the transaction.
    Call it before any row lock, and before :func:`lock_zone_gate` when a
    transaction takes both (none does today).

    A batch holds its scope ``FOR KEY SHARE`` and Postgres lets a new KEY
    SHARE join while another is held, even with a ``FOR UPDATE`` queued, so
    two agents (a Kea HA pair) posting overlapping batches kept the delete
    waiting until the 30 s command timeout. Advisory locks queue a new shared
    request behind a waiting exclusive one, so the delete waits only for the
    batches already running. Two scopes whose ids collide on the crc32 share a
    gate, which only costs a wait."""
    fn = "pg_advisory_xact_lock" if exclusive else "pg_advisory_xact_lock_shared"
    for key in sorted({_scope_gate_key(s) for s in scope_ids if s is not None}):
        await db.execute(text(f"SELECT {fn}(:ns, :key)"), {"ns": SCOPE_GATE_NS, "key": key})


_SCOPE_BUSY = (
    "Another change to this DHCP scope (a pool save, or an import) is still running. "
    "Try again shortly."
)


async def lock_scope_for_pool_write(db: AsyncSession, scope_id: uuid.UUID) -> bool:
    """For a request that creates or edits a pool of ``scope_id`` (#7483),
    before it reads anything it checks the range against: the tree gate of the
    scope's space, shared, then the scope's row, ``FOR NO KEY UPDATE``, both to
    the end of the transaction. False when there is no live scope.

    The tree gate keeps a split, resize or merge out, and the row lock a second
    pool write (and an import's Overwrite), so the range and overlap checks see
    what they committed. Read the scope, subnet and pools after it. A lease
    batch and a reservation hold the row ``FOR KEY SHARE`` and are not held up.
    423 when either is not free within ``IPAM_SPACE_LOCK_TIMEOUT``."""
    from app.models.dhcp import DHCPScope  # noqa: PLC0415
    from app.models.ipam import Subnet  # noqa: PLC0415

    # Columns only: nothing read before the locks stays in the session.
    space = (
        select(Subnet.space_id)
        .join(DHCPScope, DHCPScope.subnet_id == Subnet.id)
        .where(DHCPScope.id == scope_id, DHCPScope.deleted_at.is_(None))
    )
    space_id = await db.scalar(space)
    if space_id is None:
        return False
    await share_ipam_tree(db, [space_id])
    row = (
        select(DHCPScope.id)
        .where(DHCPScope.id == scope_id, DHCPScope.deleted_at.is_(None))
        .with_for_update(key_share=True)
    )
    async with _bounded_lock_wait(db, _SCOPE_BUSY):
        if await db.scalar(row) is None:
            return False
    if await db.scalar(space) != space_id:
        raise HTTPException(
            status_code=409, detail="It was moved to another IP space meanwhile; try again."
        )
    return True


#: Advisory-lock namespace of a new lease mirror's insert claim (#3789), "DMIR".
MIRROR_INSERT_NS = 0x444D4952


def _mirror_insert_key(subnet_id: Any, address: str) -> int:
    """Signed 32-bit crc32 of (subnet id, normalised address)."""
    key = zlib.crc32(f"{subnet_id}|{address}".encode())
    return key - 2**32 if key >= 2**31 else key


async def claim_mirror_inserts(
    db: AsyncSession, keys: Iterable[tuple[Any, str]]
) -> set[tuple[Any, str]]:
    """Try the insert claim of each new mirror row at ``keys`` ((subnet id,
    normalised address)) to the end of the transaction, never waiting, and
    return the keys claimed (#3789).

    Under Kea HA the two members' batches insert the same new mirror rows on
    a first acquisition. An INSERT that meets another transaction's
    uncommitted row with the same unique key waits for that transaction to
    end (``ON CONFLICT DO NOTHING`` waits just the same), and a batch runs
    for seconds: the second member's batch waited out the first one's and
    hit the 30 s command timeout. A key another batch has claimed is being
    inserted by it, with the same values; the caller leaves that address to
    it. Two keys whose crc32 collide share a claim, which at worst leaves an
    address's mirror to the next report."""
    by_key: dict[int, list[tuple[Any, str]]] = {}
    for subnet_id, address in keys:
        by_key.setdefault(_mirror_insert_key(subnet_id, address), []).append((subnet_id, address))
    if not by_key:
        return set()
    got = (
        await db.execute(
            text(
                "SELECT k FROM unnest(CAST(:keys AS integer[])) AS k "
                "WHERE pg_try_advisory_xact_lock(:ns, k)"
            ),
            {"ns": MIRROR_INSERT_NS, "keys": sorted(by_key)},
        )
    ).scalars()
    return {key for k in got for key in by_key[k]}


async def lock_zone_rows(db: AsyncSession, zone_ids: Iterable[Any]) -> None:
    """Step 3: lock the ``dns_zone`` rows in ``zone_ids``, ascending id.

    A soft-deleted zone is locked too: its restore un-stamps it, and a record
    retraction may still bump its serial."""
    from app.models.dns import DNSZone  # noqa: PLC0415

    ordered = sorted({z for z in zone_ids if z is not None})
    for i in range(0, len(ordered), _CHUNK):
        await db.execute(
            select(DNSZone.id)
            .where(DNSZone.id.in_(ordered[i : i + _CHUNK]))
            .order_by(DNSZone.id)
            .with_for_update(key_share=True)
            # ``lock_order`` lets the test-suite guard tell a pre-lock from
            # a lock taken for another reason (tests/_row_lock_order_guard.py).
            .execution_options(include_deleted=True, lock_order="zone_prelock")
        )


async def address_ids_of_zones(db: AsyncSession, zone_ids: Iterable[Any]) -> set[Any]:
    """The ``ip_address`` rows a delete of ``zone_ids`` rewrites, unlocked.

    ``ip_address.forward_zone_id`` / ``reverse_zone_id`` reference ``dns_zone``
    and ``ip_address.dns_record_id`` references ``dns_record``, all ``ON DELETE
    SET NULL``: deleting a zone (and with it, its records) locks every such
    row. Records in the trash and rows in the trash are included."""
    from app.models.dns import DNSRecord  # noqa: PLC0415
    from app.models.ipam import IPAddress  # noqa: PLC0415

    zones = sorted({z for z in zone_ids if z is not None})
    found: set[Any] = set()
    for i in range(0, len(zones), _CHUNK):
        chunk = zones[i : i + _CHUNK]
        record_ids = (
            select(DNSRecord.id)
            .where(DNSRecord.zone_id.in_(chunk))
            .execution_options(include_deleted=True)
            .scalar_subquery()
        )
        res = await db.execute(
            select(IPAddress.id)
            .where(
                IPAddress.dns_record_id.in_(record_ids)
                | IPAddress.forward_zone_id.in_(chunk)
                | IPAddress.reverse_zone_id.in_(chunk)
            )
            .execution_options(include_deleted=True)
        )
        found.update(res.scalars().all())
    return found


async def address_ids_of_records(db: AsyncSession, record_ids: Iterable[Any]) -> set[Any]:
    """The ``ip_address`` rows a delete of the ``dns_record`` rows
    ``record_ids`` rewrites (``dns_record_id`` is ``ON DELETE SET NULL``),
    unlocked."""
    from app.models.ipam import IPAddress  # noqa: PLC0415

    records = sorted({r for r in record_ids if r is not None})
    found: set[Any] = set()
    for i in range(0, len(records), _CHUNK):
        res = await db.execute(
            select(IPAddress.id)
            .where(IPAddress.dns_record_id.in_(records[i : i + _CHUNK]))
            .execution_options(include_deleted=True)
        )
        found.update(res.scalars().all())
    return found


async def _lock_address_ids(db: AsyncSession, ids: Iterable[Any], *, nowait: bool = False) -> None:
    """Lock ``ip_address`` rows by id, ascending, ``FOR NO KEY UPDATE`` (the
    lock the foreign key's ``SET NULL`` takes). A row deleted meanwhile is
    skipped. ``nowait`` raises ``lock_not_available`` (55P03) instead of
    waiting for a row another transaction holds."""
    from app.models.ipam import IPAddress  # noqa: PLC0415

    ordered = sorted(set(ids))
    for i in range(0, len(ordered), _CHUNK):
        await db.execute(
            select(IPAddress.id)
            .where(IPAddress.id.in_(ordered[i : i + _CHUNK]))
            .order_by(IPAddress.id)
            .with_for_update(key_share=True, nowait=nowait)
            .execution_options(include_deleted=True)
        )


async def lock_address_rows(db: AsyncSession, ids: Iterable[Any]) -> list[Any]:
    """Step 2 for a writer that knows its address rows up front (#3724): lock
    ``ids`` ``FOR NO KEY UPDATE``, ascending id, before it takes any zone.

    A zone delete locks the rows it detaches before the zone (#3691), so a
    writer that took a zone first and wrote an address later (the IPAM -> DNS
    auto-sync, one ``_sync_dns_record`` per row) deadlocked with it."""
    ordered = sorted(set(ids))
    await _lock_address_ids(db, ordered)
    return ordered


async def lock_addresses_of_zones(db: AsyncSession, zone_ids: Iterable[Any]) -> list[Any]:
    """Step 2 for a zone delete: lock the ``ip_address`` rows a delete of
    ``zone_ids`` would rewrite (:func:`address_ids_of_zones`), ascending id,
    BEFORE the zone rows (#3691). Taken after the zone row, by the foreign
    key, that is step 3 before step 2, and a lease batch holding a mirror and
    waiting for the zone deadlocks with it.

    It takes no sync gate (#3724): the trash sweep purges many zones in one
    transaction, each after the last one's rows, so a gate here would be
    taken after a row lock, and in the sweep's order rather than by key. A
    caller that deletes one zone and holds nothing yet takes the gate itself
    first (the Trash page's permanent delete)."""
    ids = await address_ids_of_zones(db, zone_ids)
    await _lock_address_ids(db, ids)
    return sorted(ids)


#: Tries :func:`lock_addresses_before` makes before it waits for a late row.
_LATE_ROW_ATTEMPTS = 5


def _lock_not_available(exc: DBAPIError) -> bool:
    return getattr(exc.orig, "sqlstate", None) == "55P03"


async def lock_addresses_before[T](
    db: AsyncSession,
    find_ids: Callable[[], Awaitable[set[Any]]],
    take: Callable[[], Awaitable[T]],
) -> T:
    """Lock the ``ip_address`` rows ``find_ids`` names, ascending id, then run
    ``take`` (which locks the zone row), and return what it returns (#3691).

    A delete of a zone or of records rewrites the address rows linked to it
    through ``ON DELETE SET NULL`` foreign keys, which locks them after the
    zone row unless they are locked first. A row linked between the first
    lock and ``take`` (by a writer that held the zone row, so the link was
    not visible yet) is still taken after the zone. It is locked ``NOWAIT``:
    if a lease batch has it and waits for the zone, the work is rolled back
    to a savepoint, which releases the zone row, and tried again with the row
    now in the first pass. The last try waits instead of retrying.

    No row can be linked to the zone while ``take``'s lock is held: every
    writer that links an address to a zone or to one of its records takes the
    zone row first (``lock_zones_for_sync``), or its foreign-key check on
    ``forward_zone_id`` / ``reverse_zone_id`` waits for a ``FOR UPDATE``.
    """
    for attempt in range(_LATE_ROW_ATTEMPTS):
        last = attempt == _LATE_ROW_ATTEMPTS - 1
        try:
            async with db.begin_nested():
                held = await find_ids()
                await _lock_address_ids(db, held)
                result = await take()
                await _lock_address_ids(db, await find_ids() - held, nowait=not last)
            return result
        except DBAPIError as exc:
            if last or not _lock_not_available(exc):
                raise
    raise AssertionError("unreachable")  # pragma: no cover


def _uuid_or_none(raw: Any) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(raw))
    except (ValueError, TypeError):
        return None


async def _published_zone_ids(db: AsyncSession, ip_ids: list[Any]) -> set[Any]:
    """The zones holding an auto-generated record of any of ``ip_ids``, live or
    trashed.

    The trashed ones count (#3687): the writers that purge an address's
    trashed records (``purge_trashed_address_records``) delete them in
    whatever zone they sit, and a permanent zone delete takes the zone row
    before it deletes that zone's records, trashed ones included. A purge
    that ran before its zone was locked would hold the record and then wait
    for the zone, the reverse of the delete."""
    from app.models.dns import DNSRecord  # noqa: PLC0415

    found: set[Any] = set()
    ids = sorted({i for i in ip_ids if i is not None})
    for i in range(0, len(ids), _CHUNK):
        found.update(
            (
                await db.execute(
                    select(DNSRecord.zone_id)
                    .where(
                        DNSRecord.ip_address_id.in_(ids[i : i + _CHUNK]),
                        DNSRecord.auto_generated.is_(True),
                    )
                    .distinct()
                    .execution_options(include_deleted=True)
                )
            )
            .scalars()
            .all()
        )
    return found


async def _publish_zone_ids(
    db: AsyncSession,
    ip: Any,
    subnet: Any,
    zone_id: Any,
    subnet_cache: dict[Any, set[Any] | None],
    ddns: bool,
) -> set[Any]:
    """The zones a create / update sync of ``ip`` may write besides the ones
    already holding its records: the forward zone (``zone_id``, else the
    subnet's effective one, else the row's own), the extras, and the reverse
    zone covering the address.

    The reverse zone is resolved only for a row that has none yet: the one it
    has published into is the one it keeps. (A reverse-zone re-layout that
    moves an address's PTR is the case this leaves to the write itself.)

    With ``ddns`` (a lease batch, whose publish passes the subnet's DDNS
    override zone as ``zone_id``, #428): the override zone too, and nothing
    at all for a subnet with DDNS off, where the publish writes nothing."""
    from app.api.v1.ipam.router import (  # noqa: PLC0415
        _resolve_effective_zone,
        _resolve_reverse_zone,
    )
    from app.models.dns import DNSZone  # noqa: PLC0415
    from app.services.dns.ddns import (  # noqa: PLC0415
        _resolve_override_zone_id,
        resolve_effective_ddns,
    )

    if subnet is not None and subnet.id not in subnet_cache:
        eff = await resolve_effective_ddns(db, subnet) if ddns else None
        if eff is not None and not eff.enabled:
            subnet_cache[subnet.id] = None
        else:
            zones = {await _resolve_effective_zone(db, subnet)}
            if eff is not None:
                zones.add(await _resolve_override_zone_id(db, eff.domain_override))
            subnet_cache[subnet.id] = zones
    subnet_zones = subnet_cache.get(subnet.id) if subnet is not None else set()
    if subnet_zones is None:
        return set()
    found: set[Any] = {ip.reverse_zone_id}
    hostname = (ip.hostname or "").strip()
    if ddns or (hostname and hostname != "gateway"):
        # A blank name only retracts what is published (the zones above it),
        # and the gateway placeholder writes no forward record. Neither
        # writes a forward zone, so neither locks one: a subnet create syncs
        # its gateway after auditing the reverse zone it made, and a lock
        # taken after the audit-chain lock deadlocks against a record create
        # (#3503). A lease publish (``ddns``) names the row itself first.
        found |= {ip.forward_zone_id, zone_id}
        if zone_id is None:
            found |= subnet_zones
        found.update(_uuid_or_none(raw) for raw in ip.extra_zone_ids or [])
    if subnet is not None and ip.reverse_zone_id is None:
        try:
            addr = ipaddress.ip_address(str(ip.address))
        except ValueError:
            addr = None
        if addr is not None:
            fwd_id = zone_id or await _resolve_effective_zone(db, subnet) or ip.forward_zone_id
            fwd = await db.get(DNSZone, fwd_id) if fwd_id else None
            rev = await _resolve_reverse_zone(db, subnet, addr, fwd.view_id if fwd else None)
            if rev is not None:
                found.add(rev.id)
    return found


async def lock_zones_for_sync(
    db: AsyncSession,
    ip: Any,
    subnet: Any,
    *,
    zone_id: Any = None,
    action: str = "create",
) -> None:
    """Lock every zone one ``_sync_dns_record`` of ``ip`` may write, in id order.

    A retraction writes only the zones holding the address's records; a
    publish may also write its forward, extra and reverse zones. Locking a
    zone that ends up unwritten costs only the wait a writer to it would have
    had anyway."""
    if action == "delete":
        await lock_zones_for_addresses(db, retracting=[ip])
    else:
        await lock_zones_for_addresses(db, publishing=[(subnet, ip)], zone_id=zone_id)


async def zone_ids_for_addresses(
    db: AsyncSession,
    *,
    publishing: Iterable[tuple[Any, Any]] = (),
    retracting: Iterable[Any] = (),
    zone_id: Any = None,
    ddns: bool = False,
    extra_zone_ids: Iterable[Any] = (),
) -> set[Any]:
    """Every zone the DNS syncs of a unit of work may write (read-only): a
    publish of each ``(subnet, ip_row)`` in ``publishing``, a retraction of
    each row in ``retracting``, and ``extra_zone_ids`` (the zones of records
    the work deletes outright, #3724). ``ddns`` adds each subnet's DDNS
    override zone, which a lease publish writes into instead of the subnet's
    own (#428)."""
    pub = [(subnet, ip) for subnet, ip in publishing if ip is not None]
    rows = [ip for ip in retracting if ip is not None] + [ip for _subnet, ip in pub]
    zones = {z for z in extra_zone_ids if z is not None}
    if not rows:
        return zones
    zones |= await _published_zone_ids(db, [ip.id for ip in rows])
    subnet_cache: dict[Any, set[Any] | None] = {}
    for subnet, ip in pub:
        zones |= await _publish_zone_ids(db, ip, subnet, zone_id, subnet_cache, ddns)
    return zones


async def lock_zones_for_addresses(
    db: AsyncSession,
    *,
    publishing: Iterable[tuple[Any, Any]] = (),
    retracting: Iterable[Any] = (),
    zone_id: Any = None,
    ddns: bool = False,
    extra_zone_ids: Iterable[Any] = (),
    large_delete: bool = False,
) -> None:
    """Lock, in one id-ordered pass, every zone the DNS syncs of a unit of
    work may write (:func:`zone_ids_for_addresses`).

    For a transaction that syncs several addresses (a lease batch, the
    sweep): each sync locks its own zones in order, but one address's zones
    after another's are not in id order between them, so a writer taking the
    same zones for its own addresses in another order could still wait in a
    cycle."""
    zones = await zone_ids_for_addresses(
        db,
        publishing=publishing,
        retracting=retracting,
        zone_id=zone_id,
        ddns=ddns,
        extra_zone_ids=extra_zone_ids,
    )
    if zones:
        if large_delete:
            # Before the rows, so a writer waiting for one finds the marker.
            from app.services.dns.zone_delete_hold import (  # noqa: PLC0415
                mark_zones_held_by_delete,
            )

            await mark_zones_held_by_delete(db, zones)
        await lock_zone_rows(db, zones)


async def _mirror_zone_and_address_ids(
    db: AsyncSession, lease_ids: list[Any]
) -> tuple[set[Any], set[Any]]:
    """(zone ids, ``ip_address`` ids) a teardown of the mirrors at
    ``lease_ids``' addresses writes: the zones holding an auto-generated
    record, live or trashed, of such a mirror, and the mirrors plus every
    address linked to one of those records (``dns_record_id``)."""
    from app.models.dhcp import DHCPLease  # noqa: PLC0415
    from app.models.dns import DNSRecord  # noqa: PLC0415
    from app.models.ipam import IPAddress  # noqa: PLC0415

    zones: set[Any] = set()
    addrs: set[Any] = set()
    records: set[Any] = set()
    for i in range(0, len(lease_ids), _CHUNK):
        chunk = lease_ids[i : i + _CHUNK]
        mirrors = (
            select(IPAddress.id)
            .join(DHCPLease, DHCPLease.ip_address == IPAddress.address)
            .where(DHCPLease.id.in_(chunk), IPAddress.auto_from_lease.is_(True))
            .execution_options(include_deleted=True)
        )
        addrs.update((await db.execute(mirrors)).scalars().all())
        for zone_id, record_id in (
            await db.execute(
                select(DNSRecord.zone_id, DNSRecord.id)
                .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
                .join(DHCPLease, DHCPLease.ip_address == IPAddress.address)
                .where(
                    DHCPLease.id.in_(chunk),
                    IPAddress.auto_from_lease.is_(True),
                    DNSRecord.auto_generated.is_(True),
                )
                .execution_options(include_deleted=True)
            )
        ).all():
            zones.add(zone_id)
            records.add(record_id)
    addrs |= await address_ids_of_records(db, records)
    return zones, addrs


async def lock_zones_for_lease_mirrors(db: AsyncSession, lease_ids: Iterable[Any]) -> None:
    """Lock, in one id-ordered pass, every zone holding an auto-generated
    record, live or trashed, of the lease mirror at any of ``lease_ids``'
    addresses (#3687) — after the ``ip_address`` rows that teardown writes:
    the mirrors and the addresses linked to the records it deletes (``dns_record_id``
    is ``ON DELETE SET NULL``), ascending id (#3690). A permanent zone
    delete locks those address rows before its zone row (#3691), so a
    teardown holding the zone and then writing an address would deadlock
    with it.

    For a unit of work that tears the mirrors down lease by lease (a DHCP
    server delete) and so purges their trashed records in any zone before it
    reaches a later lease's live zones. Matched on address alone: a zone
    locked for an address the lease's own subnet does not hold costs only
    the wait a writer to it would have had anyway."""
    ids = sorted({i for i in lease_ids if i is not None})
    if not ids:
        return

    async def find() -> set[Any]:
        return (await _mirror_zone_and_address_ids(db, ids))[1]

    async def take() -> None:
        await lock_zone_rows(db, (await _mirror_zone_and_address_ids(db, ids))[0])

    await lock_addresses_before(db, find, take)


async def zone_ids_for_subnets(db: AsyncSession, subnet_ids: Iterable[Any]) -> set[Any]:
    """The zones a write over ``subnet_ids`` may touch: the zones holding a
    record of any of their addresses (the lease mirrors' DDNS, the subnet's own
    A / PTR) and the reverse zones the subnets are linked to."""
    from app.models.dns import DNSRecord, DNSZone  # noqa: PLC0415
    from app.models.ipam import IPAddress  # noqa: PLC0415

    ids = sorted({s for s in subnet_ids if s is not None})
    zones: set[Any] = set()
    for i in range(0, len(ids), _CHUNK):
        chunk = ids[i : i + _CHUNK]
        zones.update(
            (
                await db.execute(
                    select(DNSRecord.zone_id)
                    .where(
                        DNSRecord.ip_address_id.in_(
                            select(IPAddress.id).where(IPAddress.subnet_id.in_(chunk))
                        )
                    )
                    .distinct()
                )
            )
            .scalars()
            .all()
        )
        zones.update(
            (await db.execute(select(DNSZone.id).where(DNSZone.linked_subnet_id.in_(chunk))))
            .scalars()
            .all()
        )
    return zones


async def zone_ids_for_scope_statics(db: AsyncSession, scope_ids: Iterable[Any]) -> set[Any]:
    """The zones a restore of ``scope_ids`` publishes their reservations into.

    A soft-delete of a scope (or of its subnet) deletes each reservation's
    address row and its A / PTR records, and the restore re-creates them
    (``remirror_scope_statics``), so no record names the zones yet and
    :func:`zone_ids_for_subnets` cannot find them. They are resolved the way
    the re-mirror's own sync resolves them: ``_publish_zone_ids`` over a
    transient row at each reservation's address, so the forward zone, the
    extras and the reverse zone are the ones the publish will lock. Reads
    include the trashed reservations, which are un-stamped later.

    A row already at the address (a scope trashed on its own leaves its subnet
    live, and the address may have been allocated meanwhile) is taken over by
    the re-mirror, which publishes into that row's own forward zone and keeps
    its reverse zone: its zones are added too."""
    from app.models.dhcp import DHCPScope, DHCPStaticAssignment  # noqa: PLC0415
    from app.models.ipam import IPAddress, Subnet  # noqa: PLC0415
    from app.services.dhcp.normalize import norm_ip  # noqa: PLC0415

    ids = sorted({s for s in scope_ids if s is not None})
    zones: set[Any] = set()
    subnet_cache: dict[Any, set[Any] | None] = {}
    subnets: dict[Any, Any] = {}
    for i in range(0, len(ids), _CHUNK):
        chunk = ids[i : i + _CHUNK]
        scopes = (
            (
                await db.execute(
                    select(DHCPScope)
                    .where(DHCPScope.id.in_(chunk))
                    .execution_options(include_deleted=True)
                )
            )
            .scalars()
            .all()
        )
        by_id = {sc.id: sc for sc in scopes}
        incumbents = {
            (row.subnet_id, norm_ip(str(row.address))): row
            for row in (
                await db.execute(
                    select(IPAddress)
                    .where(IPAddress.subnet_id.in_({sc.subnet_id for sc in scopes}))
                    .where(
                        IPAddress.address.in_(
                            select(DHCPStaticAssignment.ip_address)
                            .where(DHCPStaticAssignment.scope_id.in_(chunk))
                            .execution_options(include_deleted=True)
                        )
                    )
                    .execution_options(include_deleted=True)
                )
            )
            .scalars()
            .all()
        }
        statics = (
            (
                await db.execute(
                    select(DHCPStaticAssignment)
                    .where(DHCPStaticAssignment.scope_id.in_(chunk))
                    .execution_options(include_deleted=True)
                )
            )
            .scalars()
            .all()
        )
        for st in statics:
            scope = by_id.get(st.scope_id)
            if scope is None:
                continue
            if scope.subnet_id not in subnets:
                subnets[scope.subnet_id] = (
                    await db.execute(
                        select(Subnet)
                        .where(Subnet.id == scope.subnet_id)
                        .execution_options(include_deleted=True)
                    )
                ).scalar_one_or_none()
            subnet = subnets[scope.subnet_id]
            if subnet is None:
                continue
            # Never added to the session: built only to be read.
            row = incumbents.get((subnet.id, norm_ip(str(st.ip_address))))
            ip = IPAddress(
                subnet_id=subnet.id,
                address=str(st.ip_address),
                hostname=(st.hostname or "").strip(),
                status="static_dhcp",
                forward_zone_id=row.forward_zone_id if row is not None else None,
                reverse_zone_id=row.reverse_zone_id if row is not None else None,
                extra_zone_ids=list(row.extra_zone_ids or []) if row is not None else [],
            )
            zones |= await _publish_zone_ids(db, ip, subnet, None, subnet_cache, False)
            # The zones the reservation's address was published into when it was
            # deleted (#4754): the re-mirror puts it back in them.
            snap = st.ipam_metadata_snapshot or {}
            zones.add(_uuid_or_none(snap.get("forward_zone_id")))
            zones.update(_uuid_or_none(z) for z in snap.get("extra_zone_ids") or [])
    zones.discard(None)
    return zones


async def lock_zones_for_subnets(db: AsyncSession, subnet_ids: Iterable[Any]) -> None:
    """Lock, in one id-ordered pass, every zone a delete of ``subnet_ids`` may
    write: the zones holding a record of any of their addresses (the lease
    mirrors' DDNS, the subnet's own A / PTR, which a soft-delete retracts),
    and the reverse zones the subnets are linked to (retired or re-linked).

    The subnets' address rows that carry a record or a mirror are locked
    first, ascending id (#3690): the retraction rewrites them, and a
    permanent zone delete locks them before the zone row (#3691)."""
    from app.models.dns import DNSRecord  # noqa: PLC0415
    from app.models.ipam import IPAddress  # noqa: PLC0415

    sids = sorted({s for s in subnet_ids if s is not None})

    async def find() -> set[Any]:
        found: set[Any] = set()
        for i in range(0, len(sids), _CHUNK):
            found.update(
                (
                    await db.execute(
                        select(IPAddress.id)
                        .where(
                            IPAddress.subnet_id.in_(sids[i : i + _CHUNK]),
                            IPAddress.auto_from_lease.is_(True)
                            | IPAddress.dns_record_id.is_not(None)
                            | IPAddress.id.in_(
                                select(DNSRecord.ip_address_id)
                                .where(DNSRecord.ip_address_id.is_not(None))
                                .execution_options(include_deleted=True)
                            ),
                        )
                        .execution_options(include_deleted=True)
                    )
                )
                .scalars()
                .all()
            )
        return found

    async def take() -> None:
        await lock_zone_rows(db, await zone_ids_for_subnets(db, sids))

    await lock_addresses_before(db, find, take)


__all__ = [
    "lock_lease_rows",
    "lock_mirror_rows",
    "lock_zones_for_subnets",
    "lock_zones_for_lease_mirrors",
    "zone_ids_for_subnets",
    "lock_zone_rows",
    "lock_zones_for_addresses",
    "lock_zones_for_sync",
]
