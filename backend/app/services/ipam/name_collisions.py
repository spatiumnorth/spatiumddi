"""Which addresses already answer for a DNS name (#6229).

One definition of "the name is taken" for every path that gives an address a
name: the address form, a DHCP reservation, an import, a bulk zone change, a
Trash restore and Sync DNS. Two addresses with one name can be on purpose
(round robin), so nothing here refuses; each caller decides how to say it and
how to go on.

A name is taken in one zone only: the same label in another zone, or in another
view's zone of the same name, is a different name. It is taken per address
family too: the IPv4 and IPv6 address of a dual-stack host are meant to share
one name (an A and an AAAA), which is not reported. The address form is older
than this module and still asks about that pair.

Every lookup is batched: a bulk change of 1,000 addresses runs the same few
queries as a change of one.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Collection, Sequence
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPAddress, Subnet

# Names per query: well under the driver's bind-parameter limit.
_CHUNK = 5000
# Addresses named in one line before the rest are only counted.
_LISTED = 5

NameKey = tuple[uuid.UUID, str]  # (forward zone id, lower-cased host label)
CanSee = Callable[[IPAddress], Awaitable[bool]]


def host_records_named(zone_ids: list[uuid.UUID], names: list[str]) -> tuple[Any, ...]:
    """WHERE terms for the IPAM-written A / AAAA records (not aliases) at any of
    the lower-cased ``names`` in ``zone_ids``; served by ``ix_dns_record_zone_lower_name``."""
    return (
        DNSRecord.zone_id.in_(zone_ids),
        func.lower(DNSRecord.name).in_(names),
        DNSRecord.record_type.in_(["A", "AAAA"]),
        DNSRecord.auto_generated.is_(True),
        DNSRecord.ip_alias.is_(False),
    )


def same_family(a: Any, b: Any) -> bool:
    return ip_address(str(a)).version == ip_address(str(b)).version


@dataclass(frozen=True)
class NameHolder:
    ip: IPAddress
    zone_name: str
    subnet_network: str
    hostname: str  # as the holder spells it


async def name_holders(
    db: AsyncSession,
    wanted: Collection[NameKey],
    *,
    exclude_ip_ids: Collection[uuid.UUID] = (),
) -> dict[NameKey, list[NameHolder]]:
    """The addresses that have each of the ``wanted`` names.

    A name is taken by the address that carries it in IPAM, and by one whose
    host record still has it in DNS (#6143): a CNAME can hold an address's new
    name, which leaves its records on the old one.
    """
    out: dict[NameKey, list[NameHolder]] = {}
    keys = set(wanted)
    if not keys:
        return out
    excluded = set(exclude_ip_ids)
    seen: set[tuple[NameKey, uuid.UUID]] = set()

    def _add(key: NameKey, ip: IPAddress, zone_name: str, network: Any, host: str) -> None:
        if key not in keys or ip.id in excluded or (key, ip.id) in seen:
            return
        seen.add((key, ip.id))
        out.setdefault(key, []).append(NameHolder(ip, zone_name, str(network), host))

    zone_ids = list({z for z, _ in keys})
    hosts = sorted({h for _, h in keys})
    for start in range(0, len(hosts), _CHUNK):
        chunk = hosts[start : start + _CHUNK]
        named = (
            select(IPAddress, DNSZone.name, Subnet.network)
            .join(DNSZone, DNSZone.id == IPAddress.forward_zone_id)
            .join(Subnet, Subnet.id == IPAddress.subnet_id)
            .where(IPAddress.forward_zone_id.in_(zone_ids))
            .where(func.lower(IPAddress.hostname).in_(chunk))
        )
        for ip, zone_name, network in (await db.execute(named)).all():
            key = (ip.forward_zone_id, ip.hostname.lower())
            _add(key, ip, zone_name, network, ip.hostname)

        # #6143 — the records, not ``IPAddress.fqdn``: a cleared or orphaned
        # row keeps its ``fqdn`` with nothing served, and an additional zone's
        # record is not in it.
        answering = (
            select(DNSRecord.zone_id, DNSRecord.name, IPAddress, DNSZone.name, Subnet.network)
            .select_from(DNSRecord)
            .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
            .join(Subnet, Subnet.id == IPAddress.subnet_id)
            .join(DNSZone, DNSZone.id == DNSRecord.zone_id)
            .where(*host_records_named(zone_ids, chunk))
        )
        for zone_id, rec_name, ip, zone_name, network in (await db.execute(answering)).all():
            host = rec_name.lower()
            _add((zone_id, host), ip, zone_name, network, host)
    return out


@dataclass(frozen=True)
class PlannedName:
    """An address about to be given ``hostname`` in ``zone_id``."""

    address: str
    zone_id: uuid.UUID
    hostname: str
    ip_id: uuid.UUID | None = None  # None for a row not yet created

    @property
    def key(self) -> NameKey:
        return (self.zone_id, self.hostname.strip().lower())


async def taken_record_keys(
    db: AsyncSession, records: Sequence[tuple[uuid.UUID, str, uuid.UUID, str]]
) -> set[tuple[uuid.UUID, str, uuid.UUID, str]]:
    """Of ``(address id, record type, zone id, name)`` host records about to be
    written, those whose name another address of the same family has, or a
    second record of this list would take.

    Judged per record type: an A and an AAAA of one host are not a shared name.
    """
    holders = await name_holders(db, {(zone, name.lower()) for _, _, zone, name in records})
    writers: dict[tuple[uuid.UUID, str, str], set[uuid.UUID]] = {}
    for ip_id, rtype, zone, name in records:
        writers.setdefault((zone, name.lower(), rtype), set()).add(ip_id)
    taken: set[tuple[uuid.UUID, str, uuid.UUID, str]] = set()
    for record in records:
        ip_id, rtype, zone, name = record
        family = 6 if rtype == "AAAA" else 4
        if len(writers[(zone, name.lower(), rtype)]) > 1 or any(
            h.ip.id != ip_id and ip_address(str(h.ip.address)).version == family
            for h in holders.get((zone, name.lower()), [])
        ):
            taken.add(record)
    return taken


async def planned_name_warnings(
    db: AsyncSession,
    planned: Sequence[PlannedName],
    *,
    can_see: CanSee | None = None,
    can_read_zone: Callable[[uuid.UUID], bool] | None = None,
    batch: str | None = None,
) -> list[str]:
    """One line per planned address whose name another address already has.

    The planned addresses' own current names do not count. With ``batch``
    ("in this file"), a name two planned rows share is reported on the later
    one. An address ``can_see`` refuses is not named, and a zone
    ``can_read_zone`` refuses is left out of the name, and addresses it may not
    see are not counted.
    """
    if not planned:
        return []
    holders = await name_holders(
        db,
        {p.key for p in planned},
        exclude_ip_ids={p.ip_id for p in planned if p.ip_id is not None},
    )
    zone_names: dict[uuid.UUID, str] = {
        zid: name
        for zid, name in (
            await db.execute(
                select(DNSZone.id, DNSZone.name).where(DNSZone.id.in_({p.zone_id for p in planned}))
            )
        ).all()
    }
    # Sorted into families, and ``can_see`` asked, once per name: many rows of
    # one change can carry the same name, and many addresses can hold it.
    by_family: dict[tuple[NameKey, int], list[NameHolder]] = {}
    for held_key, held in holders.items():
        for h in held:
            version = ip_address(str(h.ip.address)).version
            by_family.setdefault((held_key, version), []).append(h)
    told: dict[tuple[NameKey, int], str] = {}

    async def _used_by(group: tuple[NameKey, int]) -> str:
        if group not in told:
            others = by_family[group]
            shown = [str(h.ip.address) for h in others if can_see is None or await can_see(h.ip)]
            if shown:
                listed = ", ".join(shown[:_LISTED])
                if len(shown) > _LISTED:
                    listed += f" and {len(shown) - _LISTED} more"
                # Never how many of the others the caller may not see.
                if len(shown) < len(others):
                    listed += " and others"
                told[group] = f"is already used by {listed}"
            else:
                told[group] = "is already used by another address"
        return told[group]

    # The first addresses of this change given each name, and how many.
    earlier: dict[tuple[NameKey, int], tuple[list[str], int]] = {}
    lines: list[str] = []
    for p in planned:
        key = p.key
        group = (key, ip_address(p.address).version)
        first, count = earlier.get(group, ([], 0))
        if group in by_family or count:
            host = key[1]
            if p.zone_id in zone_names and (can_read_zone is None or can_read_zone(p.zone_id)):
                host = f"{host}.{zone_names[p.zone_id].rstrip('.')}"
            said: list[str] = []
            if group in by_family:
                said.append(await _used_by(group))
            if count:
                listed = ", ".join(first)
                if count > len(first):
                    listed += f" and {count - len(first)} more"
                said.append(f"is also given to {listed} {batch}")
            lines.append(f"{p.address}: the name {host} {' and '.join(said)}")
        if batch:
            if len(first) < _LISTED:
                first = [*first, p.address]
            earlier[group] = (first, count + 1)
    return lines
