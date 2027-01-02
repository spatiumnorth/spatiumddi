"""The DNS names a mirror's sync withdraws, and publishes again (#7045).

A machine that is away for one sync (stopped, or on a node that restarts) loses
its address row, and the records IPAM had published for the row go with it.
When the machine is back it gets a new row, and nothing knew that it had a name
in DNS: IPAM read right again, and DNS answered NXDOMAIN until somebody pressed
"Sync DNS".

So a sync remembers what it withdrew, in the mirror's own JSON memory, and
publishes it again when the same machine is back: the same address, MAC and
host name. Only what was withdrawn is published, so a name that nobody had
published, or that a person took out of DNS, stays out. That includes the new
name of a machine that was renamed after it was published. Nothing is published
where another machine has the address by then, or where the name was given to
something else meanwhile. A memory ends when it is used, when another machine
is at the address, and after :data:`REMEMBERED_FOR`.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Collection, Iterator, Mapping, Sequence, Set
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import cast, exists, func, literal_column, select, tuple_, update
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_wake import collecting_wakes
from app.models.audit import AuditLog
from app.models.dns import DNSRecord
from app.models.ipam import IPAddress, Subnet
from app.services.audit_chain import lock_audit_chain
from app.services.feature_modules import is_module_enabled

logger = structlog.get_logger(__name__)

#: As long as the Trash keeps what somebody deleted.
REMEMBERED_FOR = timedelta(days=30)

#: Names an audit entry lists.
_LISTED = 50
_CHUNK = 5000

#: address → ``{"machine", "mac", "name", "records": [[type, zone id, name]], "at",
#: "clear_until"}``. ``machine`` is the host name in IPAM, and ``name`` what DNS had.
#: ``at`` is when the records were withdrawn. A record that somebody made under
#: the name after ``clear_until`` has taken it.
Memory = dict[str, dict[str, Any]]

#: The address's own host records and PTR, as IPAM publishes them. An alias
#: follows the name by itself (#6880).
_PUBLISHED = (
    DNSRecord.auto_generated.is_(True),
    DNSRecord.ip_alias.is_(False),
    DNSRecord.record_type.in_(("A", "AAAA", "PTR")),
)


def _address(value: Any) -> str:
    return str(ipaddress.ip_interface(str(value)).ip)


def _mac(value: Any) -> str | None:
    return str(value).lower() if value else None


def _chunks[T](items: Collection[T]) -> Iterator[list[T]]:
    """``items`` for ``IN``: the driver takes 32,767 values in one statement."""
    asked = list(items)
    for at in range(0, len(asked), _CHUNK):
        yield asked[at : at + _CHUNK]


def _said(kind: str, name: str, value: str) -> str:
    """The machine's name in a record: a PTR has it as its value."""
    return (value if kind == "PTR" else name).rstrip(".").lower()


def _names(entry: Mapping[str, Any]) -> set[str]:
    return {name for *_, name in entry["records"]}


def _label(address: str, entry: Mapping[str, Any]) -> str:
    return f"{entry['name']} ({address})"


def _listed(names: Sequence[str]) -> list[str]:
    """``names`` for an audit entry, shortened when there are very many."""
    more = len(names) - _LISTED
    return [*names[:_LISTED], *([f"and {more} more"] if more > 0 else [])]


def labels(memory: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """The names in ``memory`` for an audit entry."""
    return _listed([_label(address, entry) for address, entry in memory.items()])


async def _db_now(db: AsyncSession) -> str:
    """The database's clock, which also dates the records."""
    now: datetime = (await db.execute(select(func.clock_timestamp()))).scalar_one()
    return now.isoformat()


async def remembered(db: AsyncSession, model: Any, target_id: uuid.UUID) -> Memory:
    """The memory on the target's row as it is now, the row locked to the commit.

    Never the one that this sync read at its start: the sweep starts every 30
    seconds whether the last one is done or not, so another sync of the same target
    may have written it since. The locks are those of an audited edit of the target,
    in its order: the audit log's, then the row, whose key stays free for the other
    sync's new addresses. So call it after the last write to a zone (#3503)."""
    await db.flush()
    await lock_audit_chain(db)
    names = await db.scalar(
        select(model.last_discovery["read", "names"])
        .where(model.id == target_id)
        .with_for_update(key_share=True)
    )
    return dict(names or {})


async def _take_out(
    db: AsyncSession,
    model: Any,
    target_id: uuid.UUID,
    addresses: Collection[str],
    made: Set[str] = frozenset(),
) -> tuple[Memory, Memory]:
    """Forget ``addresses``, uncommitted. Returns what was remembered of them, which is
    nothing of one that another sync has seen to, and what is left.

    ``made`` are names that this transaction has published. Another address of the same
    machine may come a sync later: those records are no reason against its name."""
    left = await remembered(db, model, target_id)
    taken = {address: left.pop(address) for address in addresses if address in left}
    now = await _db_now(db)
    left = {a: {**e, "clear_until": now} if _names(e) & made else e for a, e in left.items()}
    await db.execute(
        update(model)
        .where(model.id == target_id)
        .values(
            last_discovery=func.jsonb_set(
                model.last_discovery, literal_column("'{read,names}'"), cast(left, JSONB)
            )
        )
        .execution_options(synchronize_session=False)
    )
    return taken, left


async def published_names(db: AsyncSession, own_fk: str, target_id: uuid.UUID) -> Sequence[Any]:
    """The records IPAM publishes for the mirror's addresses, each with its address."""
    return (
        await db.execute(
            select(
                DNSRecord.id,
                DNSRecord.record_type,
                DNSRecord.zone_id,
                DNSRecord.name,
                DNSRecord.value,
                IPAddress.id.label("ip_id"),
                IPAddress.address,
                IPAddress.mac_address,
                IPAddress.hostname,
            )
            .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
            .join(Subnet, Subnet.id == IPAddress.subnet_id)
            .where(getattr(IPAddress, own_fk) == target_id, *_PUBLISHED)
        )
    ).all()


async def withdrawn(db: AsyncSession, published: Sequence[Any]) -> Memory:
    """What of ``published`` the sync has taken out of DNS since: records that went with
    their address. Where the address is still there, a person has deleted the record."""
    await db.flush()
    left: set[uuid.UUID] = set()
    for ids in _chunks([record.id for record in published]):
        left.update(await db.scalars(select(DNSRecord.id).where(DNSRecord.id.in_(ids))))
    gone = [record for record in published if record.id not in left]
    for ids in _chunks({record.ip_id for record in gone}):
        left.update(await db.scalars(select(IPAddress.id).where(IPAddress.id.in_(ids))))
    gone = [record for record in gone if record.ip_id not in left]
    if not gone:
        return {}
    now = await _db_now(db)
    found: Memory = {}
    for record in gone:
        name = _said(record.record_type, record.name, record.value)
        entry = found.setdefault(
            _address(record.address),
            {
                "machine": record.hostname or "",
                "mac": _mac(record.mac_address),
                "name": name,
                "records": [],
                "at": now,
                "clear_until": now,
            },
        )
        if record.record_type != "PTR":
            entry["name"] = name
        entry["records"].append([record.record_type, str(record.zone_id), name])
    return found


@dataclass
class Back:
    """A machine that is back at its address, without the records it had."""

    ip_id: uuid.UUID
    subnet_id: uuid.UUID


async def sort_out(
    db: AsyncSession, own_fk: str, target_id: uuid.UUID, memory: Memory
) -> tuple[Memory, dict[str, Back]]:
    """What of ``memory`` is still worth remembering, and which of its machines are back."""
    oldest = datetime.now(UTC) - REMEMBERED_FOR
    kept = {a: e for a, e in memory.items() if datetime.fromisoformat(e["at"]) > oldest}
    back: dict[str, Back] = {}
    for asked in _chunks(kept):
        rows = await db.execute(
            select(
                IPAddress.id,
                IPAddress.subnet_id,
                IPAddress.address,
                IPAddress.mac_address,
                IPAddress.hostname,
                exists()
                .where(DNSRecord.ip_address_id == IPAddress.id, *_PUBLISHED)
                .label("published"),
            )
            .join(Subnet, Subnet.id == IPAddress.subnet_id)
            .where(
                getattr(IPAddress, own_fk) == target_id,
                IPAddress.address.in_(asked),
            )
        )
        for row in rows:
            address = _address(row.address)
            entry = kept.get(address)
            if entry is None:
                continue
            machine = entry.get("machine"), entry.get("mac")
            same = (row.hostname or "", _mac(row.mac_address)) == machine
            if same and not row.published:
                back[address] = Back(row.id, row.subnet_id)
            else:
                # Another machine, or somebody has published it already.
                del kept[address]
                back.pop(address, None)
    return kept, back


async def _published(db: AsyncSession, ip_ids: Collection[uuid.UUID]) -> dict[uuid.UUID, bool]:
    """Whether each address has a record. One whose row is gone by now is not in it."""
    has = exists().where(DNSRecord.ip_address_id == IPAddress.id, *_PUBLISHED)
    found: dict[uuid.UUID, bool] = {}
    for ids in _chunks(ip_ids):
        rows = await db.execute(select(IPAddress.id, has).where(IPAddress.id.in_(ids)))
        found.update((ip_id, published) for ip_id, published in rows)
    return found


async def _plan(
    db: AsyncSession, subnet_id: uuid.UUID, addresses: Mapping[uuid.UUID, str], memory: Memory
) -> tuple[list[Any], dict[str, str]]:
    """What "Sync DNS" would create for ``addresses`` in the subnet, and of that only the
    records that were withdrawn: a unit per address, and why the others get none. Neither
    for one that is away again, or has its name by now: that is for the next sync."""
    from app.services.dns.sync_check import compute_subnet_dns_drift  # noqa: PLC0415
    from app.tasks.ipam_dns_sync import _Unit  # noqa: PLC0415

    now = await _published(db, addresses)
    addresses = {
        ip_id: address
        for ip_id, address in addresses.items()
        if address in memory and now.get(ip_id) is False
    }
    units: list[Any] = []
    refused: dict[str, str] = {}
    report = await compute_subnet_dns_drift(db, subnet_id)
    blocked = {b.ip_id: b.reason for b in report.blocked}
    missing: dict[uuid.UUID, list[Any]] = {}
    for item in report.missing:
        if item.ip_id in addresses:
            missing.setdefault(item.ip_id, []).append(item)

    wanted: dict[uuid.UUID, list[Any]] = {}
    for ip_id, address in addresses.items():
        had = memory[address]["records"]
        only_ptr = all(kind == "PTR" for kind, *_ in had)
        items: list[Any] = []
        renamed = ""
        for m in missing.get(ip_id, []):
            # A PTR has one zone, by its address, which can have been made again since.
            names = {
                name
                for kind, zone, name in had
                if kind == m.record_type and (kind == "PTR" or zone == str(m.zone_id))
            }
            name = _said(m.record_type, m.expected_name, m.expected_value)
            if name in names:
                items.append(m)
            elif names and (only_ptr or m.record_type != "PTR"):
                renamed = renamed or name
        # A PTR goes with the name it says.
        if items and (only_ptr or any(m.record_type != "PTR" for m in items)):
            wanted[ip_id] = items
        elif ip_id in blocked:
            refused[address] = blocked[ip_id]
        elif renamed:
            refused[address] = f"its name in IPAM is {renamed} now"
        else:
            refused[address] = "its zone or DNS settings have changed since"

    taken = await _last_made(db, [m for items in wanted.values() for m in items])
    for ip_id, items in wanted.items():
        address = addresses[ip_id]
        clear = datetime.fromisoformat(memory[address]["clear_until"])
        if any(taken.get(_key(m), clear) > clear for m in items):
            refused[address] = "a record of that name has been made since"
            continue
        units.append(
            _Unit(
                create_ip_ids=[ip_id],
                skip_records=[
                    (ip_id, m.record_type, m.zone_id) for m in missing[ip_id] if m not in items
                ],
            )
        )
    return units, refused


def _key(item: Any) -> tuple[uuid.UUID, str]:
    return item.zone_id, item.expected_name.lower()


async def _last_made(
    db: AsyncSession, items: Sequence[Any]
) -> dict[tuple[uuid.UUID, str], datetime]:
    """When the youngest record under each item's name was made, whoever's it is."""
    found: dict[tuple[uuid.UUID, str], datetime] = {}
    for names in _chunks(sorted({_key(m) for m in items})):
        name = func.lower(DNSRecord.name)
        for zone_id, owner, made in await db.execute(
            select(DNSRecord.zone_id, name, func.max(DNSRecord.created_at))
            .where(
                tuple_(DNSRecord.zone_id, name).in_(names),
                DNSRecord.record_type.in_(("A", "AAAA", "CNAME", "PTR")),
            )
            .group_by(DNSRecord.zone_id, name)
        ):
            found[(zone_id, owner)] = made
    return found


async def publish_again(
    db: AsyncSession,
    target: Any,
    *,
    resource_type: str,
    memory: Memory,
    back: Mapping[str, Back],
) -> None:
    """Publish what was withdrawn from the addresses in ``back``. Commits.

    Called after the sync has committed, and never fails it. The plan, the
    locks and the batches are those of the scheduled IPAM to DNS sync. A batch
    leaves the memory in its own transaction, so a name that a person removes
    right after is not published a second time. A batch that fails stays in the
    memory, for the next sync.
    """
    from app.tasks.ipam_dns_sync import SYNC_BATCH_SIZE, _first_line  # noqa: PLC0415

    if not back or not await is_module_enabled(db, "core.dns"):
        return
    model, target_id, target_name = type(target), target.id, target.name
    subnets: dict[uuid.UUID, dict[uuid.UUID, str]] = {}
    for address, one in back.items():
        subnets.setdefault(one.subnet_id, {})[one.ip_id] = address

    left = memory
    done: list[str] = []
    refused: list[str] = []
    failed = False

    async def note(exc: Exception) -> None:
        nonlocal failed
        failed = True
        await db.rollback()
        logger.warning(
            "withdrawn_names_not_published",
            resource_type=resource_type,
            target=str(target_id),
            error=_first_line(exc),
        )

    for subnet_id, addresses in subnets.items():
        try:
            units, why = await _plan(db, subnet_id, addresses, left)
            taken: Memory = {}
            if why:
                taken, left = await _take_out(db, model, target_id, why)
            await db.commit()
        except Exception as exc:  # noqa: BLE001 (the sync itself is committed)
            await note(exc)
            continue
        refused += [f"{_label(address, entry)}: {why[address]}" for address, entry in taken.items()]
        for at in range(0, len(units), SYNC_BATCH_SIZE):
            batch = units[at : at + SYNC_BATCH_SIZE]
            part = {u.create_ip_ids[0]: addresses[u.create_ip_ids[0]] for u in batch}
            names = {name for a in part.values() if a in left for name in _names(left[a])}
            try:
                async with collecting_wakes():
                    said = await _publish(db, subnet_id, batch, part)
                    taken, left = await _take_out(db, model, target_id, said, names)
                    await db.commit()
            except Exception as exc:  # noqa: BLE001 (as above, and the next batch goes on)
                await note(exc)
                continue
            for address, entry in taken.items():
                if said[address] is None:
                    done.append(_label(address, entry))
                else:
                    refused.append(f"{_label(address, entry)}: {said[address]}")

    if done or refused:
        db.add(
            AuditLog(
                user_display_name="system",
                auth_source="system",
                action="dns-sync",
                resource_type=resource_type,
                resource_id=str(target_id),
                resource_display=target_name,
                result="success",
                new_value={"published_again": _listed(done), "not_published": _listed(refused)},
            )
        )
        await db.commit()
    if failed:
        await db.refresh(target)  # the rollback expired it


async def _publish(
    db: AsyncSession, subnet_id: uuid.UUID, batch: list[Any], part: Mapping[uuid.UUID, str]
) -> dict[str, str | None]:
    """Publish one batch, uncommitted. Returns the addresses, each with None or with why it
    has no record. One whose row is gone by now is not in it."""
    from app.tasks.ipam_dns_sync import _sync_batch  # noqa: PLC0415

    errors: list[str] = []
    await _sync_batch(db, subnet_id, batch, errors=errors)
    said = dict(error.split(": ", 1) for error in errors if ": " in error)
    return {
        part[ip_id]: None if published else said.get(part[ip_id], "IPAM did not publish it")
        for ip_id, published in (await _published(db, part)).items()
    }


__all__ = [
    "REMEMBERED_FOR",
    "Back",
    "Memory",
    "labels",
    "publish_again",
    "published_names",
    "remembered",
    "sort_out",
    "withdrawn",
]
