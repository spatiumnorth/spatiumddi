"""The DNS names a mirror's sync withdraws, and publishes again (#7045).

A machine that is away for one sync (stopped, or on a node that restarts) loses
its address row, and the records IPAM had published for the row go with it.
When the machine is back it gets a new row, and nothing knew that it had a name
in DNS: IPAM read right again, and DNS answered NXDOMAIN until somebody pressed
"Sync DNS".

So a sync remembers what it withdrew, in the mirror's own JSON memory, and
publishes it again when the same machine is back: the same address, MAC and
host name. Only what was withdrawn is published, so a name that nobody had
published, or that a person took out of DNS, stays out. Nothing is published
where another machine has the address by then, or where the name was given to
something else meanwhile. A memory ends when it is used, when another machine
is at the address, and after :data:`REMEMBERED_FOR`.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import exists, func, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_wake import collecting_wakes
from app.models.audit import AuditLog
from app.models.dns import DNSRecord
from app.models.ipam import IPAddress, Subnet
from app.services.feature_modules import is_module_enabled

logger = structlog.get_logger(__name__)

#: As long as the Trash keeps what somebody deleted.
REMEMBERED_FOR = timedelta(days=30)

#: Names an audit entry lists.
_LISTED = 50
_CHUNK = 5000

#: address → ``{"name", "mac", "records": [[type, zone id]], "at", "clear_until"}``.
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


def labels(memory: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """The names in ``memory`` for an audit entry."""
    shown = [f"{entry['name']} ({address})" for address, entry in memory.items()]
    more = len(shown) - _LISTED
    return shown[:_LISTED] + ([f"and {more} more"] if more > 0 else [])


async def _db_now(db: AsyncSession) -> str:
    """The database's clock, which also dates the records."""
    now: datetime = (await db.execute(select(func.clock_timestamp()))).scalar_one()
    return now.isoformat()


async def published_names(db: AsyncSession, own_fk: str, target_id: uuid.UUID) -> Sequence[Any]:
    """The records IPAM publishes for the mirror's addresses, each with its address."""
    return (
        await db.execute(
            select(
                DNSRecord.id,
                DNSRecord.record_type,
                DNSRecord.zone_id,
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
    """What of ``published`` the sync has taken out of DNS since."""
    await db.flush()
    ids = [record.id for record in published]
    left: set[uuid.UUID] = set()
    for at in range(0, len(ids), _CHUNK):
        left.update(
            await db.scalars(select(DNSRecord.id).where(DNSRecord.id.in_(ids[at : at + _CHUNK])))
        )
    gone = [record for record in published if record.id not in left]
    if not gone:
        return {}
    now = await _db_now(db)
    found: Memory = {}
    for record in gone:
        entry = found.setdefault(
            _address(record.address),
            {
                "name": record.hostname or "",
                "mac": _mac(record.mac_address),
                "records": [],
                "at": now,
                "clear_until": now,
            },
        )
        entry["records"].append([record.record_type, str(record.zone_id)])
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
    asked = list(kept)
    for at in range(0, len(asked), _CHUNK):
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
                IPAddress.address.in_(asked[at : at + _CHUNK]),
            )
        )
        for row in rows:
            address = _address(row.address)
            entry = kept.get(address)
            if entry is None:
                continue
            same = (row.hostname or "", _mac(row.mac_address)) == (entry["name"], entry["mac"])
            if same and not row.published:
                back[address] = Back(row.id, row.subnet_id)
            else:
                # Another machine, or somebody has published it already.
                del kept[address]
                back.pop(address, None)
    return kept, back


async def _plan(
    db: AsyncSession, subnet_id: uuid.UUID, addresses: Mapping[uuid.UUID, str], memory: Memory
) -> tuple[list[Any], dict[str, str]]:
    """What "Sync DNS" would create for ``addresses`` in the subnet, and of that only the
    records that were withdrawn: a unit per address, and why the others get none."""
    from app.services.dns.sync_check import compute_subnet_dns_drift  # noqa: PLC0415
    from app.tasks.ipam_dns_sync import _Unit  # noqa: PLC0415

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
        had = {(kind, zone) for kind, zone in memory[address]["records"]}
        hosts = [
            m
            for m in missing.get(ip_id, [])
            if m.record_type != "PTR" and (m.record_type, str(m.zone_id)) in had
        ]
        # A PTR has one zone, by its address, and goes with the name it says.
        pointers = [m for m in missing.get(ip_id, []) if m.record_type == "PTR"]
        if not any(kind == "PTR" for kind, _ in had) or (
            not hosts and any(kind != "PTR" for kind, _ in had)
        ):
            pointers = []
        if hosts or pointers:
            wanted[ip_id] = [*hosts, *pointers]
        else:
            refused[address] = blocked.get(ip_id) or "its zone or DNS settings have changed since"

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
    names = sorted({_key(m) for m in items})
    found: dict[tuple[uuid.UUID, str], datetime] = {}
    for at in range(0, len(names), _CHUNK):
        name = func.lower(DNSRecord.name)
        for zone_id, owner, made in await db.execute(
            select(DNSRecord.zone_id, name, func.max(DNSRecord.created_at))
            .where(
                tuple_(DNSRecord.zone_id, name).in_(names[at : at + _CHUNK]),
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
    store: Callable[[Memory], None],
) -> None:
    """Publish what was withdrawn from the addresses in ``back``. Commits.

    Called after the sync has committed, and never fails it. The plan, the
    locks and the batches are those of the scheduled IPAM to DNS sync. ``store``
    puts what is left of the memory on ``target`` in the same transaction as
    each batch, so a name that a person removes right after is not published a
    second time. A batch that fails stays in the memory, for the next sync.
    """
    from app.tasks.ipam_dns_sync import SYNC_BATCH_SIZE, _first_line  # noqa: PLC0415

    if not back or not await is_module_enabled(db, "core.dns"):
        return
    target_id, target_name = target.id, target.name
    subnets: dict[uuid.UUID, dict[uuid.UUID, str]] = {}
    for address, one in back.items():
        subnets.setdefault(one.subnet_id, {})[one.ip_id] = address

    left = dict(memory)
    done: Memory = {}
    refused: dict[str, str] = {}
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
            await db.commit()
        except Exception as exc:  # noqa: BLE001 (the sync itself is committed)
            await note(exc)
            continue
        refused.update(why)
        for at in range(0, len(units), SYNC_BATCH_SIZE):
            batch = units[at : at + SYNC_BATCH_SIZE]
            part = {u.create_ip_ids[0]: addresses[u.create_ip_ids[0]] for u in batch}
            names = {left[address]["name"].lower() for address in part.values()}
            try:
                async with collecting_wakes():
                    why = await _publish(db, subnet_id, batch, part)
                    # Another address of the same machine may come a sync later:
                    # the records just made are no reason against its name.
                    now = await _db_now(db)
                    after = {
                        a: {**e, "clear_until": now} if e["name"].lower() in names else e
                        for a, e in left.items()
                        if a not in part.values()
                    }
                    store(after)
                    await db.commit()
            except Exception as exc:  # noqa: BLE001 (as above, and the next batch goes on)
                await note(exc)
                continue
            refused.update(why)
            done.update({a: left[a] for a in part.values() if a not in why})
            left = after

    if done or refused:
        store({a: e for a, e in left.items() if a not in refused})
        db.add(
            AuditLog(
                user_display_name="system",
                auth_source="system",
                action="dns-sync",
                resource_type=resource_type,
                resource_id=str(target_id),
                resource_display=target_name,
                result="success",
                new_value={
                    "published_again": labels(done),
                    "not_published": [
                        f"{memory[address]['name']} ({address}): {reason}"
                        for address, reason in list(refused.items())[:_LISTED]
                    ],
                },
            )
        )
        await db.commit()
    if failed:
        await db.refresh(target)  # the rollback expired it


async def _publish(
    db: AsyncSession, subnet_id: uuid.UUID, batch: list[Any], part: Mapping[uuid.UUID, str]
) -> dict[str, str]:
    """Publish one batch, uncommitted. Returns the addresses that got no record, with why."""
    from app.tasks.ipam_dns_sync import _sync_batch  # noqa: PLC0415

    errors: list[str] = []
    await _sync_batch(db, subnet_id, batch, errors=errors)
    said = dict(error.split(": ", 1) for error in errors if ": " in error)
    have = set(
        await db.scalars(
            select(DNSRecord.ip_address_id).where(DNSRecord.ip_address_id.in_(part), *_PUBLISHED)
        )
    )
    return {
        address: said.get(address, "IPAM did not publish it")
        for ip_id, address in part.items()
        if ip_id not in have
    }


__all__ = [
    "REMEMBERED_FOR",
    "Back",
    "Memory",
    "labels",
    "publish_again",
    "published_names",
    "sort_out",
    "withdrawn",
]
