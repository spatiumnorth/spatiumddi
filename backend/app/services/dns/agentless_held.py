"""What is owed to an agentless server that is turned off (#7084) or paused (#7092).

A hosted provider, Windows DNS or Technitium API server has no agent that
catches up by itself, so whatever it may not be sent is kept in the record-op
queue and sent by the retry sweep once the server is on again, or resumed:

* a record change is an ordinary ``pending`` op with :data:`HELD_OFF` or
  :data:`HELD_PAUSED` as its reason; ``agentless_reconcile`` collapses the changes of one name into one;
* a zone made meanwhile is marked for creation
  (``DNSZone.agentless_create_due_at``), with a ``zone_create`` op that says so
  in the server's Sync list. The op is never claimed: the zone create pass
  settles it. While it stands, a zone of that name already at the provider is
  NOT taken as SpatiumDDI's own, so nothing is written into it. An ``applied``
  one is the note that its server has the zone, kept as long as another server
  of the group is still owed it (``tasks/prune_logs``);
* a zone deleted meanwhile, which the server holds, is a ``zone_delete`` op.
  It goes by name, so it is sent only to the account it was queued for (#7155,
  ``vouch_waiting_deletes``).
"""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from collections.abc import Collection, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import and_, delete, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers._winrm import ps_error_text
from app.drivers.dns import get_driver, is_agentless
from app.drivers.dns.base import RecordData
from app.drivers.dns.windows import ZoneLeft
from app.models.audit import AuditLog
from app.models.dns import DNSRecordOp, DNSServer, DNSZone
from app.services.dns import record_ops

logger = structlog.get_logger(__name__)

HELD_OFF = "Not sent: the server is turned off. It is sent when the server is turned on again."
HELD_PAUSED = "Not sent: the server is paused. It is sent after Resume."
HELD_MESSAGES = (HELD_OFF, HELD_PAUSED)
#: Shown for a ``zone_create`` whose zone is in the Trash (#7178). Not stored:
#: the op keeps its place, and a restore sends it.
IN_TRASH = "Not sent: the zone is in the Trash. It is made when the zone is restored."
ZONE_CREATE = "zone_create"
ZONE_DELETE = "zone_delete"
ZONE_OPS = (ZONE_CREATE, ZONE_DELETE)
_UNSENT = ("pending", "in_flight", "failed")
_RECORD_FIELDS = ("name", "record_type", "value", "ttl", "priority", "weight", "port")


def held_reason(server: DNSServer) -> str | None:
    """Why ``server`` may not be written to now, or None when it may."""
    if not server.is_enabled:
        return HELD_OFF
    return HELD_PAUSED if server.maintenance_mode else None


def is_held_message(error: str | None) -> bool:
    return error in HELD_MESSAGES


def _zone_op(
    server: DNSServer, zone: DNSZone, op: str, *, zone_id: uuid.UUID | None, **extra: Any
) -> DNSRecordOp:
    return DNSRecordOp(
        server_id=server.id,
        zone_id=zone_id,
        zone_name=zone.name,
        op=op,
        record={"name": "@", "type": "ZONE", **extra},
        state="pending",
        next_attempt_at=None,
        last_error=held_reason(server),
    )


async def queue_zone_create(
    db: AsyncSession,
    zone: DNSZone,
    servers: Sequence[DNSServer],
    moved_copy_on: Collection[uuid.UUID] = (),
    in_place_on: Collection[uuid.UUID] = (),
) -> None:
    """``zone`` is to be created on ``servers`` once they may be written to.

    ``moved_copy_on`` are those that reach the provider the zone is moved from:
    the copy they will find is SpatiumDDI's own. ``in_place_on`` are the group's
    other servers, given the zone by the same request: see ``note_in_place``."""
    await db.flush()
    delete_marker = delete(DNSRecordOp).where(
        DNSRecordOp.op == ZONE_CREATE,
        DNSRecordOp.zone_id == zone.id,
        DNSRecordOp.server_id.in_([*(s.id for s in servers), *in_place_on]),
    )
    await db.execute(delete_marker)
    for server in servers:
        db.add(
            _zone_op(
                server,
                zone,
                ZONE_CREATE,
                zone_id=zone.id,
                moved_copy=server.id in moved_copy_on,
            )
        )
    await note_in_place(db, zone, in_place_on)
    have_it = await db.scalars(select(DNSServer).where(DNSServer.id.in_(list(in_place_on))))
    await remember_copies(db, zone, have_it.all())
    zone.agentless_create_due_at = datetime.now(UTC) + record_ops.AGENTLESS_DISPATCH_GRACE
    zone.agentless_create_error = "; ".join(
        f"{s.name}: the server is {'paused' if s.is_enabled else 'turned off'}" for s in servers
    )
    await db.flush()
    record_ops.note_zone_provision(db, zone.id)


async def note_in_place(s: AsyncSession, zone: DNSZone, server_ids: Collection[uuid.UUID]) -> None:
    """Note that these servers have ``zone`` while another one is still owed it.

    They are not asked to create it again, which most providers refuse. The note
    is each server's own, so it outlives the server that is waited for."""
    if not server_ids:
        return
    noted = await s.execute(
        select(DNSRecordOp.server_id).where(
            DNSRecordOp.op == ZONE_CREATE,
            DNSRecordOp.zone_id == zone.id,
            DNSRecordOp.server_id.in_(list(server_ids)),
        )
    )
    now = datetime.now(UTC)
    for server_id in sorted(set(server_ids) - set(noted.scalars().all())):
        s.add(
            DNSRecordOp(
                server_id=server_id,
                zone_id=zone.id,
                zone_name=zone.name,
                op=ZONE_CREATE,
                record={"name": "@", "type": "ZONE"},
                state="applied",
                applied_at=now,
            )
        )
    await s.flush()


def _identity(server: DNSServer) -> str | None:
    """The provider account (or address) of ``server`` as a digest: it is only
    ever compared."""
    identity = get_driver(server.driver).provider_identity(server)
    return None if identity is None else hashlib.sha256(identity.encode()).hexdigest()


def _destination(server: DNSServer) -> str | None:
    """What a request of ``server`` goes to, as a digest that is only compared:
    the account the driver can name, else ``unnamed_destination``. None when
    neither can be read."""
    driver = get_driver(server.driver)
    key = driver.provider_identity(server)
    if key is None:
        other = driver.unnamed_destination(server)
        if other is None:
            return None
        key = f"{server.driver}:{other}"
    return hashlib.sha256(key.encode()).hexdigest()


async def vouch_waiting_deletes(db: AsyncSession, before: Any, server: DNSServer) -> None:
    """``server`` was ``before`` and is about to be saved as it is now.

    This is the one moment both sets of credentials are at hand. A waiting zone
    delete follows them only where both reach the same copy of the zone (a
    replaced token of the same account). Every other one stays as it is, and
    ``send_zone_delete`` does not send it.

    Credentials that see several accounts can reach several zones of the name,
    and the delete takes one of them. So one zone in common is not enough there:
    the new ones have to see just the zones that the old ones saw."""
    old, new = _destination(before), _destination(server)
    if old is None or new is None or old == new or before.driver != server.driver:
        return
    with db.no_autoflush:
        rows = await db.scalars(
            select(DNSRecordOp).where(
                DNSRecordOp.server_id == server.id,
                DNSRecordOp.op == ZONE_DELETE,
                DNSRecordOp.state.in_(_UNSENT),
            )
        )
        waiting = [r for r in rows.all() if r.record.get("destination") == old]
    driver = get_driver(server.driver)
    for row in waiting:
        try:
            async with asyncio.timeout(20):
                had = await driver.zone_copy_ids(before, row.zone_name)
                has = await driver.zone_copy_ids(server, row.zone_name) if had else None
        except Exception as exc:  # noqa: BLE001 — cannot tell: the delete is not sent
            logger.warning(
                "dns.zone.held_delete_account_unread",
                server=str(server.id),
                zone=row.zone_name,
                error=ps_error_text(str(exc), 500),
            )
            continue
        if not had or not has:
            continue
        # Where an id names a zone; elsewhere the ids are marks of one zone.
        zone_ids = getattr(driver, "zone_id_is_opaque", False)
        if had == has if zone_ids else had & has:
            row.record = {**row.record, "destination": new}


async def _waiting_ops(s: AsyncSession, zone: DNSZone) -> list[DNSRecordOp]:
    """What servers of the zone's group are owed under its name: its create, or
    the delete of an earlier zone."""
    rows = await s.scalars(
        select(DNSRecordOp)
        .join(DNSServer, DNSServer.id == DNSRecordOp.server_id)
        .where(
            DNSServer.group_id == zone.group_id,
            DNSRecordOp.state.in_(_UNSENT),
            or_(
                and_(DNSRecordOp.op == ZONE_CREATE, DNSRecordOp.zone_id == zone.id),
                and_(DNSRecordOp.op == ZONE_DELETE, DNSRecordOp.zone_name == zone.name),
            ),
        )
        .order_by(DNSRecordOp.id)
        .with_for_update(of=DNSRecordOp)
        .execution_options(populate_existing=True)
    )
    return list(rows)


def _copies(record: dict[str, Any] | None, zone: DNSZone) -> dict[str, dict[str, Any]]:
    kept = (record or {}).get("copies") or {}
    return dict(kept.get("at") or {}) if kept.get("zone") == str(zone.id) else {}


async def remember_copies(s: AsyncSession, zone: DNSZone, servers: Sequence[DNSServer]) -> None:
    """Write into the waiting ops that ``servers`` have ``zone``.

    A waiting server may use the same account, and then finds that copy. The
    server that has it can leave the group, or be removed, before the other one
    is on again, so what tells the copy apart is kept with the op."""
    if not servers:
        return
    await s.flush()
    group = select(DNSServer.id, DNSServer.driver).where(DNSServer.group_id == zone.group_id)
    drivers = dict((await s.execute(group)).tuples().all())
    for op in await _waiting_ops(s, zone):
        at = _copies(op.record, zone)
        for server in servers:
            if server.id != op.server_id and server.driver == drivers.get(op.server_id):
                at.setdefault(str(server.id), {"identity": _identity(server), "ids": None})
        if at:
            op.record = {**(op.record or {}), "copies": {"zone": str(zone.id), "at": at}}
    await s.flush()


async def note_copy_ids(bind: Any, zone: DNSZone, have_it: Sequence[DNSServer]) -> None:
    """``remember_copies`` for ``have_it``, with the ids the provider gave each
    copy. They are read once, while the server that has it can be asked."""
    async with AsyncSession(bind, expire_on_commit=False) as s:
        await remember_copies(s, zone, have_it)
        missing = {
            uuid.UUID(sid)
            for op in await _waiting_ops(s, zone)
            for sid, copy in _copies(op.record, zone).items()
            if not copy.get("ids")
        }
        servers = (
            (await s.scalars(select(DNSServer).where(DNSServer.id.in_(missing)))).all()
            if missing
            else []
        )
        await s.commit()
    found: dict[str, list[str]] = {}
    for server in servers:
        if held_reason(server) is not None:
            continue
        try:
            ids = await get_driver(server.driver).zone_copy_ids(server, zone.name)
        except Exception as exc:  # noqa: BLE001 — asked again on the next pass
            logger.warning(
                "dns.zone.copy_ids_unread",
                server=str(server.id),
                zone=zone.name,
                error=ps_error_text(str(exc), 500),
            )
            continue
        if ids:
            found[str(server.id)] = sorted(ids)
    if not found:
        return
    async with AsyncSession(bind) as s:
        for op in await _waiting_ops(s, zone):
            at = _copies(op.record, zone)
            if not at.keys() & found.keys():
                continue
            at = {sid: {**c, "ids": found.get(sid, c.get("ids"))} for sid, c in at.items()}
            op.record = {**(op.record or {}), "copies": {"zone": str(zone.id), "at": at}}
        await s.commit()


async def remembered_copies(
    s: AsyncSession, zone: DNSZone
) -> dict[uuid.UUID, dict[str, dict[str, Any]]]:
    """Per waiting server, the copies of ``zone`` written into its ops."""
    out: dict[uuid.UUID, dict[str, dict[str, Any]]] = {}
    for op in await _waiting_ops(s, zone):
        out.setdefault(op.server_id, {}).update(_copies(op.record, zone))
    return out


async def reaches_the_copy_of(
    server: DNSServer,
    others: Sequence[DNSServer],
    zone_name: str,
    remembered: dict[str, dict[str, Any]],
) -> bool | None:
    """Whether the copy of the zone at ``server``'s provider is the one that
    ``others`` (servers of the same driver) have, or one ``remembered`` in what
    the server is owed. None when nothing tells.

    Raises when the provider cannot be asked."""
    if not others and not remembered:
        return False
    driver = get_driver(server.driver)
    mine = _identity(server)
    identities = {sid: copy.get("identity") for sid, copy in remembered.items()}
    identities |= {str(o.id): _identity(o) for o in others}
    if mine is not None and mine in identities.values():
        return True
    ids = await driver.zone_copy_ids(server, zone_name)
    if ids is None:
        return None if mine is None or None in identities.values() else False
    if not ids:
        return False  # nothing there
    by_id = {str(o.id): o for o in others}
    verdict: bool | None = False
    for sid in identities:
        theirs = set(remembered.get(sid, {}).get("ids") or ())
        if sid in by_id and not ids & theirs:
            theirs |= await driver.zone_copy_ids(by_id[sid], zone_name) or frozenset()
        if ids & theirs:
            return True
        if not theirs:
            verdict = None  # it should have the zone: nothing to compare with
    return verdict


async def never_created_on(db: AsyncSession, zone: DNSZone) -> set[uuid.UUID]:
    """Servers whose create of ``zone`` was held back and never succeeded, and
    hosted ones its create after the commit has not made it on (#7266). A zone
    of this name there is not SpatiumDDI's, so a delete leaves it."""
    created = set(zone.agentless_created_server_ids or [])
    never = {sid for sid in await creates_owed(db, zone.id) if str(sid) not in created}
    if zone.agentless_create_due_at is not None:
        servers = await db.scalars(select(DNSServer).where(DNSServer.group_id == zone.group_id))
        never |= {
            server.id
            for server in servers.all()
            if is_agentless(server.driver) and await waits_for_create(db, zone, server)
        }
    return never


async def uses_no_copy_at(db: AsyncSession, zone: DNSZone) -> set[uuid.UUID]:
    """Servers at which ``zone`` uses no provider copy (#7237): they still owe it
    its create, and no server is known to have had it."""
    if zone.agentless_create_due_at is None or zone.agentless_created_server_ids:
        return set()
    rows = await db.execute(
        select(DNSRecordOp.server_id, DNSRecordOp.record, DNSRecordOp.state).where(
            DNSRecordOp.op == ZONE_CREATE, DNSRecordOp.zone_id == zone.id
        )
    )
    owed: set[uuid.UUID] = set()
    for server_id, record, state in rows.all():
        if state == "applied" or record.get("moved_copy") or _copies(record, zone):
            return set()
        if state in _UNSENT:
            owed.add(server_id)
    return owed


async def held_as_ours_by(db: AsyncSession, zone: DNSZone) -> set[uuid.UUID]:
    """Servers known to have the copy of ``zone`` that SpatiumDDI made or moved."""
    moved, in_place = await known_copies(db, zone.id)
    created = {uuid.UUID(x) for x in (zone.agentless_created_server_ids or [])}
    return created | moved | in_place


async def forget_zone_creates(
    db: AsyncSession, zone: DNSZone, server_ids: Collection[uuid.UUID]
) -> None:
    """Drop the ``zone_create`` ops of a zone that is being deleted there, or
    moved away from there."""
    await db.execute(
        delete(DNSRecordOp).where(
            DNSRecordOp.op == ZONE_CREATE,
            DNSRecordOp.zone_id == zone.id,
            DNSRecordOp.server_id.in_(list(server_ids)),
        )
    )


async def queue_zone_delete(
    db: AsyncSession,
    zone: DNSZone,
    group_id: uuid.UUID,
    servers: Sequence[DNSServer],
    managed_records: Sequence[RecordData],
    in_place_on: Collection[uuid.UUID] = (),
    deleted_on: Sequence[DNSServer] = (),
) -> None:
    """``zone`` was deleted while ``servers`` may not be written to. Queued only
    for a server that holds it: one that was never given the zone is left
    alone, whatever it has under that name. ``in_place_on`` are servers known to
    have it while another one still waits for its create; ``deleted_on`` are the
    servers this request deletes it on, so one known to use the same account has
    nothing left to delete."""
    await db.flush()
    gone = {(s.driver, get_driver(s.driver).provider_identity(s)) for s in deleted_on}
    created = set(zone.agentless_created_server_ids or []) | {str(sid) for sid in in_place_on}
    for server in servers:
        marker = await db.execute(
            delete(DNSRecordOp).where(*record_ops.zone_create_owed_where(server.id, zone.name))
        )
        # A move's source copy (``group_id`` is not the zone's own any more)
        # is deleted as it is on a server that is on.
        never_there = group_id == zone.group_id and (
            zone.agentless_create_due_at is not None and str(server.id) not in created
        )
        identity = get_driver(server.driver).provider_identity(server)
        same_copy = identity is not None and (server.driver, identity) in gone
        if marker.rowcount or never_there or same_copy:
            logger.info("dns.zone.held_delete_not_needed", server=str(server.id), zone=zone.name)
            continue
        db.add(
            _zone_op(
                server,
                zone,
                ZONE_DELETE,
                zone_id=None,
                group_id=str(group_id),
                destination=_destination(server),
                zone_type=zone.zone_type,
                managed=[{f: getattr(r, f) for f in _RECORD_FIELDS} for r in managed_records],
            )
        )
    await db.flush()


async def zones_owed_a_delete(db: AsyncSession, server_id: uuid.UUID) -> set[str]:
    """Names (no trailing dot) of zones whose delete ``server_id`` is still owed."""
    rows = await db.execute(
        select(DNSRecordOp.zone_name).where(
            DNSRecordOp.op == ZONE_DELETE,
            DNSRecordOp.server_id == server_id,
            DNSRecordOp.state.in_(_UNSENT),
        )
    )
    return {name.rstrip(".") for name in rows.scalars().all()}


async def creates_owed(s: AsyncSession, zone_id: uuid.UUID) -> set[uuid.UUID]:
    """The servers whose create of the zone was held back and is not done."""
    rows = await s.execute(
        select(DNSRecordOp.server_id).where(
            DNSRecordOp.op == ZONE_CREATE,
            DNSRecordOp.zone_id == zone_id,
            DNSRecordOp.state.in_(_UNSENT),
        )
    )
    return set(rows.scalars().all())


async def known_copies(
    s: AsyncSession, zone_id: uuid.UUID
) -> tuple[set[uuid.UUID], set[uuid.UUID]]:
    """What the ``zone_create`` ops of the zone say: the servers that will find
    the zone's own copy after a move, and the ones that have the zone."""
    rows = await s.execute(
        select(DNSRecordOp.server_id, DNSRecordOp.record, DNSRecordOp.state).where(
            DNSRecordOp.op == ZONE_CREATE, DNSRecordOp.zone_id == zone_id
        )
    )
    moved: set[uuid.UUID] = set()
    in_place: set[uuid.UUID] = set()
    for server_id, record, state in rows.all():
        if state == "applied":
            in_place.add(server_id)
        elif state in _UNSENT and record.get("moved_copy"):
            moved.add(server_id)
    return moved, in_place


async def waits_for_create(s: AsyncSession, zone: DNSZone, server: DNSServer) -> bool:
    """Whether ``zone`` is still to be created on ``server``, a hosted one, as far
    as SpatiumDDI knows. What is there under its name, if anything, is then not
    the zone's own copy (#7266)."""
    from app.drivers.dns._cloud_base import CloudDNSDriverBase  # noqa: PLC0415

    if zone.agentless_create_due_at is None:
        return False
    if not isinstance(get_driver(server.driver), CloudDNSDriverBase):
        return False
    owed = await creates_owed(s, zone.id)
    moved, noted = await known_copies(s, zone.id)
    created_on = {uuid.UUID(x) for x in (zone.agentless_created_server_ids or [])}
    return server.id not in ((created_on | noted) - owed) | (owed & moved)


async def _copies_near(
    s: AsyncSession, zone: DNSZone, server: DNSServer
) -> tuple[Sequence[DNSServer], dict[str, dict[str, Any]], bool]:
    """For ``reaches_the_copy_of``: the other servers of ``server``'s driver
    that have ``zone`` and what is remembered of its copies; and whether
    ``server`` is known to have it itself."""
    owed = await creates_owed(s, zone.id)
    moved, noted = await known_copies(s, zone.id)
    created_on = {uuid.UUID(x) for x in (zone.agentless_created_server_ids or [])}
    have_it = ((created_on | noted) - owed) | (owed & moved)
    others = await s.scalars(
        select(DNSServer).where(
            DNSServer.id.in_(have_it - {server.id}),
            DNSServer.group_id == zone.group_id,
            DNSServer.driver == server.driver,
        )
    )
    remembered = (await remembered_copies(s, zone)).get(server.id, {})
    return others.all(), remembered, server.id in have_it


async def settle_zone_creates(
    s: AsyncSession, zone_id: uuid.UUID, outcomes: dict[uuid.UUID, str | None]
) -> None:
    """Record on the ``zone_create`` ops what the create pass found.

    Where the zone is there now, the record changes that used up their attempts
    because it was not are queued again, and those still backing off are due at
    once (#7301). The sender takes them in the order they were queued."""
    now = datetime.now(UTC)
    for server_id, error in outcomes.items():
        if error is None:
            await s.execute(
                update(DNSRecordOp)
                .where(
                    DNSRecordOp.zone_id == zone_id,
                    DNSRecordOp.server_id == server_id,
                    DNSRecordOp.state == "failed",
                    DNSRecordOp.op.not_in(ZONE_OPS),
                    DNSRecordOp.last_error.like("zone % could not be created at the provider:%"),
                )
                .values(state="pending", attempts=0, next_attempt_at=None, updated_at=now)
                .execution_options(synchronize_session=False)
            )
            # #7301 — a change that was tried and waits does not sit out its
            # pause. One never tried keeps the grace its own dispatch holds.
            await s.execute(
                update(DNSRecordOp)
                .where(
                    DNSRecordOp.zone_id == zone_id,
                    DNSRecordOp.server_id == server_id,
                    DNSRecordOp.state == "pending",
                    DNSRecordOp.op.not_in(ZONE_OPS),
                    DNSRecordOp.attempts > 0,
                )
                .values(next_attempt_at=None, updated_at=now)
                .execution_options(synchronize_session=False)
            )
        values: dict[str, Any] = {"last_error": error, "updated_at": now}
        if error is None:
            values.update(state="applied", applied_at=now)
        await s.execute(
            update(DNSRecordOp)
            .where(
                DNSRecordOp.op == ZONE_CREATE,
                DNSRecordOp.zone_id == zone_id,
                DNSRecordOp.server_id == server_id,
                DNSRecordOp.state.in_(_UNSENT),
            )
            .values(**values)
            .execution_options(synchronize_session=False)
        )


async def send_zone_delete(
    bind: Any,
    op_id: uuid.UUID,
    *,
    replaced_by: uuid.UUID | None = None,
    new_zone_near: bool = False,
) -> str | None:
    """Send one claimed ``zone_delete`` op and record the outcome. Returns the
    error, or None when nothing is left to do.

    A zone of the name in the group normally means the delete is not wanted any
    more. ``replaced_by`` is the create pass asking for it on purpose, to empty
    the name before that new zone is made. With ``new_zone_near`` the copy there
    is, or may be, the new zone that another server of the group has
    (``reaches_the_copy_of``). The delete goes by name, so it is dropped: an old
    zone left behind is the lesser harm."""
    from app.services.dns.zone_move import shared_zone_copy_servers  # noqa: PLC0415

    skip: str | None = None
    wait = False
    in_trash: list[tuple[DNSZone, Sequence[DNSServer], dict[str, dict[str, Any]], bool]] = []
    async with AsyncSession(bind, expire_on_commit=False) as s:
        row = await s.get(DNSRecordOp, op_id)
        if row is None:
            return None
        server = await s.get(DNSServer, row.server_id)
        record = row.record or {}
        group_id = uuid.UUID(record["group_id"])
        same_name = (
            (
                await s.execute(
                    # One in the Trash can be live there, and be restored.
                    select(DNSZone)
                    .where(DNSZone.group_id == group_id, DNSZone.name == row.zone_name)
                    .execution_options(include_deleted=True)
                )
            )
            .scalars()
            .all()
        )
        # In the Trash, and not on every server of the group. No create pass runs
        # for such a zone, so whether this server has it is looked up here.
        trashed = [
            z
            for z in same_name
            if z.deleted_at is not None and z.agentless_create_due_at is not None
        ]
        others_here = [z for z in same_name if z not in trashed]
        # #7388 — the row is gone by now, so its kind travels on the op: a
        # Windows server keeps a primary zone with records for any other kind.
        probe = DNSZone(
            id=replaced_by or uuid.uuid4(),
            group_id=group_id,
            name=row.zone_name,
            zone_type=record.get("zone_type") or "primary",
        )
        if server is None or server.group_id != group_id:
            skip = "the server left the zone's group"
        elif record.get("destination") and _destination(server) not in (
            None,  # unreadable: the send fails and says why
            record["destination"],
        ):
            skip = (
                "the server's credentials or address changed, and SpatiumDDI cannot tell "
                "that they reach the account it had the zone in, so nothing was deleted. "
                "If the zone is still there and is yours, delete it at the provider"
            )
        elif new_zone_near:
            skip = "it would delete the new zone of this name that another server has"
        elif replaced_by is None and any(z.agentless_create_due_at for z in others_here):
            wait = True  # the create pass deletes the old zone first
        elif replaced_by is None and others_here:
            skip = "the group has a zone of this name again"
        else:
            shared = await shared_zone_copy_servers(s, probe, ignore=[z.id for z in trashed])
            if server.id in shared.keep_ids:
                skip = "another zone uses the server's copy"
            else:
                in_trash = [(z, *await _copies_near(s, z, server)) for z in trashed]

    error: str | None = None
    left: str | None = None
    if skip is None and not wait and server is not None:
        try:
            for zone, others, remembered, here in in_trash:
                near = here or await reaches_the_copy_of(server, others, zone.name, remembered)
                if near is not False:
                    skip = "it would delete the zone of this name that is in the Trash"
        except Exception as exc:  # noqa: BLE001 — recorded on the op, retried
            error = ps_error_text(str(exc), 500) or exc.__class__.__name__
    if skip is None and error is None and not wait and server is not None:
        try:
            driver = get_driver(server.driver)
            kwargs: dict[str, Any] = {}
            if _takes_managed_records(driver):
                kwargs["managed_records"] = [RecordData(**m) for m in record.get("managed") or []]
            result = await driver.apply_zone_change(server, probe, "delete", **kwargs)
            if isinstance(result, ZoneLeft):
                left = f"{server.name}: {result}"
        except Exception as exc:  # noqa: BLE001 — recorded on the op, retried
            error = ps_error_text(str(exc), 500) or exc.__class__.__name__
            logger.warning(
                "dns.zone.held_delete_failed",
                server=str(server.id),
                zone=probe.name,
                error=error,
            )

    now = datetime.now(UTC)
    async with AsyncSession(bind) as s:
        row = (
            await s.execute(
                select(DNSRecordOp)
                .where(DNSRecordOp.id == op_id, DNSRecordOp.state == "in_flight")
                .with_for_update()
            )
        ).scalar_one_or_none()
        if row is None:
            return error
        if wait:
            row.state = "pending"
            row.next_attempt_at = now + timedelta(minutes=1)
        elif skip is not None:
            logger.info("dns.zone.held_delete_skipped", zone=row.zone_name, reason=skip)
            row.state = "superseded"
            row.next_attempt_at = None
            row.last_error = f"Not sent: {skip}."
        elif error is not None:
            await record_ops.fail_attempts(s, [(row, error)], now=now)
        else:
            await record_ops.mark_ops_applied(s, [row.id], now)
            if left is not None:
                # #7388 — nobody is waiting for an answer: the audit log says
                # what was left, and where.
                s.add(
                    AuditLog(
                        user_display_name="system",
                        auth_source="system",
                        action="permanent_delete",
                        resource_type="dns_zone",
                        resource_id=str(row.id),
                        resource_display=row.zone_name,
                        new_value={"provider_copies_kept": [left]},
                        result="success",
                    )
                )
        await s.commit()
    return error


def _takes_managed_records(driver: Any) -> bool:
    from app.drivers.dns._cloud_base import CloudDNSDriverBase  # noqa: PLC0415

    return isinstance(driver, CloudDNSDriverBase)


async def delete_old_zone_first(
    bind: Any,
    server_id: uuid.UUID,
    zone_id: uuid.UUID,
    zone_name: str,
    *,
    new_zone_near: bool = False,
) -> str | None:
    """Before a zone is created on a server: send the delete still owed for an
    earlier zone of this name, so the new one does not inherit its records.
    ``new_zone_near``: see ``send_zone_delete``. Returns why the create has to
    wait, or None."""
    async with AsyncSession(bind, expire_on_commit=False) as s:
        sending = await s.execute(
            select(DNSRecordOp.id)
            .where(
                DNSRecordOp.op == ZONE_DELETE,
                DNSRecordOp.server_id == server_id,
                DNSRecordOp.zone_name == zone_name,
                DNSRecordOp.state == "in_flight",
            )
            .limit(1)
        )
        if sending.first() is not None:
            # Another worker has it on the wire: a create now could be undone.
            return "the earlier zone of this name is being deleted"
        ids = list(
            (
                await s.execute(
                    select(DNSRecordOp.id).where(
                        DNSRecordOp.op == ZONE_DELETE,
                        DNSRecordOp.server_id == server_id,
                        DNSRecordOp.zone_name == zone_name,
                        DNSRecordOp.state == "pending",
                    )
                )
            )
            .scalars()
            .all()
        )
        claimed = await record_ops._claim(s, ids, now=datetime.now(UTC)) if ids else []
        await s.commit()
    for row in claimed:
        error = await send_zone_delete(
            bind, row.id, replaced_by=zone_id, new_zone_near=new_zone_near
        )
        if error is not None:
            return f"the earlier zone of this name could not be deleted: {error}"
    return None
