"""Which addresses of a NetBox import have a subnet to go to (#7158).

A prefix with a smaller one inside it becomes a block, and a block holds no
addresses. A host that is in it and in none of the smaller ones has no subnet
here, nor has an address that no prefix holds. The commit refused them one by
one, after a preview that had counted them. So the preview leaves them out of
the plan and names them, as the phpIPAM importer does.
"""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Iterable
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import Subnet

from .canonical import ImportedAddress, ImportedBlock, ImportedSubnet
from .names import listed

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class _Nets:
    """Networks, by length: the smallest around an address is found without
    looking at each of them (a pull can have 25,000 of both)."""

    def __init__(self, cidrs: Iterable[str]) -> None:
        self._starts: dict[tuple[int, int], dict[int, IPNetwork]] = {}
        for cidr in cidrs:
            net = ipaddress.ip_network(cidr, strict=False)
            same_length = self._starts.setdefault((net.version, net.prefixlen), {})
            same_length[int(net.network_address)] = net
        self._longest_first = sorted(self._starts, reverse=True)

    def around(self, addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> IPNetwork | None:
        for version, length in self._longest_first:
            if version == addr.version:
                host_bits = addr.max_prefixlen - length
                start = int(addr) >> host_bits << host_bits
                if net := self._starts[version, length].get(start):
                    return net
        return None


def _by_space(rows: Iterable[ImportedBlock | ImportedSubnet]) -> dict[str | None, _Nets]:
    cidrs: dict[str | None, list[str]] = {}
    for row in rows:
        cidrs.setdefault(row.space_name, []).append(row.network)
    return {space: _Nets(nets) for space, nets in cidrs.items()}


async def with_a_subnet(
    db: AsyncSession,
    addresses: list[ImportedAddress],
    *,
    subnets: list[ImportedSubnet],
    enclosing: list[ImportedBlock],
    space_strategy: str,
    target_space_id: uuid.UUID | None,
    filtered: bool,
) -> tuple[list[ImportedAddress], list[str]]:
    """The addresses that a subnet will hold, and what to say of the others.

    A subnet of the plan holds them, or one that is in the IP space already: the
    commit takes the smallest of both. ``enclosing`` are the prefixes that
    become blocks. ``filtered``: NetBox was not asked for everything it has.
    """
    # The commit's own lookup. Imported here, as in the preview: it is the half
    # that writes.
    from .commit import _resolve_target_space

    planned, blocks = _by_space(subnets), _by_space(enclosing)
    here: dict[str | None, _Nets] = {}
    held: list[ImportedAddress] = []
    in_block: dict[tuple[str | None, IPNetwork], int] = {}
    in_nothing: dict[str | None, list[str]] = {}
    for address in addresses:
        space_name, addr = address.space_name, ipaddress.ip_address(address.address)
        if space_name in planned and planned[space_name].around(addr):
            held.append(address)
            continue
        if space_name not in here:
            space = await _resolve_target_space(
                db,
                space_strategy=space_strategy,
                target_space_id=target_space_id,
                space_name=space_name,
            )
            live = (
                select(Subnet.network).where(
                    Subnet.space_id == space.id, Subnet.deleted_at.is_(None)
                )
                if space
                else None
            )
            cidrs: Any = (await db.execute(live)).scalars() if live is not None else ()
            here[space_name] = _Nets(map(str, cidrs))
        if here[space_name].around(addr):
            held.append(address)
        elif space_name in blocks and (net := blocks[space_name].around(addr)):
            in_block[space_name, net] = in_block.get((space_name, net), 0) + 1
        else:
            in_nothing.setdefault(space_name, []).append(address.address)
    return held, _notes(in_block, in_nothing, filtered)


def _notes(
    in_block: dict[tuple[str | None, IPNetwork], int],
    in_nothing: dict[str | None, list[str]],
    filtered: bool,
) -> list[str]:
    """One line for each prefix, in the words of the phpIPAM importer."""
    if not in_block and not in_nothing:
        return []
    why = "Some addresses are not imported, because no subnet would hold them. "
    if in_block:
        why += (
            "A prefix with smaller ones inside it becomes a block, and a block holds no addresses. "
        )
    why += (
        "To import them too, make a subnet for them here, or a prefix in NetBox, "
        "and import again."
    )
    if filtered:
        why += " If a filter held their prefix back, import without it."
    return [
        why,
        *(
            f"{count} address(es) of prefix {net}{f' in IP space {space!r}' if space else ''} fall "
            "in none of the smaller prefixes inside it; they are not imported."
            for (space, net), count in in_block.items()
        ),
        *(
            f"{len(lost)} address(es){f' for IP space {space!r}' if space else ''} are in no "
            f"imported prefix; they are not imported: {listed(lost)}."
            for space, lost in in_nothing.items()
        ),
    ]
