"""Ansible dynamic-inventory endpoint (#67).

``GET /api/v1/ansible/inventory`` returns a standard Ansible dynamic
inventory JSON document built from IPAM data — a drop-in replacement for
a static inventory file or an inventory script. Hosts are grouped by IP
space, IP block, subnet, every tag, and every custom-field value, and
each host's metadata is exposed under ``_meta.hostvars`` so Ansible
needs only the single ``--list`` call (no per-host round-trips).

Read-only and gated on ``read``/``ip_address`` — point Ansible at it with
an API token scoped to read. Non-negotiables:
* #13 (MCP): no dedicated MCP tool — this is a machine-format *export* of
  data the copilot already reads via ``find_ip`` / ``find_subnet``; adding
  a ``get_ansible_inventory`` tool would duplicate that surface. Explicit
  decision: skip.
* #14 (feature module): not a togglable module — it's a single read-only
  projection endpoint gated by the existing IPAM read permission, not a
  new top-level resource family / sidebar section / tool cluster.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator
from typing import Any

import structlog
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select

from app.api.deps import DB
from app.core.permissions import require_permission
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.ipam.host_name import current_fqdn
from app.services.ipam.live_address import live_subnet_clause

logger = structlog.get_logger(__name__)

router = APIRouter()

# The Ansible ``--list`` contract requires the *complete* inventory in one
# response, so this endpoint deliberately loads every address (capping would
# silently drop hosts from automation — far worse than the latency). This is
# the soft size past which we log a heads-up so an operator on a very large
# install has a breadcrumb if the call gets slow / memory-heavy.
_LARGE_INVENTORY_WARN = 50_000

# The status of placeholder rows (the network / broadcast addresses IPAM
# auto-creates), not manageable hosts — never emit them as Ansible hosts.
_NON_HOST_STATUSES = frozenset({"network", "broadcast"})

# An address that no host has any more. IPAM keeps the row with its hostname:
# Delete makes it an orphan. It has the last choice of a name (#6680).
_GIVEN_UP_STATUSES = frozenset({"orphan", "deprecated", "available"})

_INVALID_GROUP_CHARS = re.compile(r"[^A-Za-z0-9_]+")
# Not in a host's name: blanks, and what ``--limit`` reads as a pattern.
_INVALID_HOST_CHARS = re.compile(r"[^\w.-]+")


def _group(*parts: str) -> str:
    """Sanitise a group name to Ansible's ``[A-Za-z0-9_]`` grammar."""
    raw = "_".join(p for p in parts if p)
    cleaned = _INVALID_GROUP_CHARS.sub("_", raw).strip("_")
    return cleaned or "ungrouped"


def _host_names(ip: IPAddress, space: IPSpace | None) -> Iterator[str]:
    """What an address may be called, the shortest name first (#6680).

    Several addresses can share a hostname, and IP spaces can hold the same
    address, so a name that is taken is followed by a longer one and no host
    is lost. The last one is always free.
    """
    addr = str(ip.address)
    if ip.hostname:
        yield ip.hostname
    yield addr
    # ``--limit`` takes a colon for the end of a name. It knows a whole IPv6
    # address, but not one with something behind it.
    longer = addr.replace(":", "-")
    if space and (where := _INVALID_HOST_CHARS.sub("_", space.name).strip("_")):
        longer = f"{longer}_{where}"
        yield longer
    yield f"{longer}_{ip.id}"


@router.get(
    "/inventory",
    summary="Ansible dynamic inventory (JSON)",
    dependencies=[Depends(require_permission("read", "ip_address"))],
    response_model=None,
)
async def ansible_inventory(
    db: DB,
    host: str | None = Query(
        default=None,
        description="Ansible ``--host`` compatibility: return just this host's vars.",
    ),
    status: str | None = Query(
        default=None,
        description="Optional: only include addresses with this lifecycle status.",
    ),
) -> dict[str, Any]:
    """Return the full ``--list`` inventory (with ``_meta.hostvars``), or a
    single host's vars when ``?host=`` is supplied.

    A host is named by its hostname. When another address has that name
    already, it is named by its IP address, and when that is taken too, as IP
    spaces can overlap, by its IP address and the name of its space
    (``10.0.0.5_Branch_2``). The address that was created first has the first
    choice, so a new host takes no name away. One that is deleted (an orphan),
    deprecated or available has the last. The network and broadcast addresses
    of a subnet are not listed.
    """
    # #3537: an address whose subnet is in the Trash is not a host.
    # The order decides who has a name that several want (#6680).
    query = (
        select(IPAddress)
        .where(live_subnet_clause(), IPAddress.status.not_in(_NON_HOST_STATUSES))
        .order_by(
            IPAddress.status.in_(_GIVEN_UP_STATUSES),
            IPAddress.created_at,
            IPAddress.address,
            IPAddress.id,
        )
    )
    addresses = (await db.execute(query)).scalars().all()
    if len(addresses) >= _LARGE_INVENTORY_WARN:
        logger.warning(
            "ansible.inventory.large",
            address_count=len(addresses),
            threshold=_LARGE_INVENTORY_WARN,
        )
    subnets = {s.id: s for s in (await db.execute(select(Subnet))).scalars().all()}
    blocks = {b.id: b for b in (await db.execute(select(IPBlock))).scalars().all()}
    spaces = {sp.id: sp for sp in (await db.execute(select(IPSpace))).scalars().all()}

    groups: dict[str, dict[str, list[str]]] = defaultdict(lambda: {"hosts": []})
    hostvars: dict[str, dict[str, Any]] = {}
    all_hosts: list[str] = []

    for ip in addresses:
        if status is not None and (ip.status or "") != status:
            continue
        # It belongs to a machine that is listed with its own address (#7008).
        if ip.unnamed_cloud_secondary:
            continue

        addr = str(ip.address)
        subnet = subnets.get(ip.subnet_id)
        block = blocks.get(subnet.block_id) if subnet and subnet.block_id else None
        space_id = (subnet.space_id if subnet else None) or (block.space_id if block else None)
        space = spaces.get(space_id) if space_id else None
        # Inventory hostnames must be unique: one that is taken again would
        # drop the host that has it.
        name = next(n for n in _host_names(ip, space) if n not in hostvars)
        # IPAddress.tags is a JSONB dict ({key: value}), not a list — group
        # by key+value (like custom fields) so distinct values don't collide
        # into one group and values aren't dropped.
        tags = dict(ip.tags or {})
        custom = dict(ip.custom_fields or {})

        hostvars[name] = {
            "ansible_host": addr,
            "spatium_address": addr,
            "spatium_status": ip.status,
            "spatium_role": ip.role,
            "spatium_mac": ip.mac_address,
            "spatium_hostname": ip.hostname,
            "spatium_fqdn": current_fqdn(ip.hostname, ip.fqdn),
            "spatium_description": ip.description,
            "spatium_subnet": str(subnet.network) if subnet else None,
            "spatium_subnet_name": subnet.name if subnet else None,
            "spatium_block": block.name if block else None,
            "spatium_space": space.name if space else None,
            "spatium_tags": tags,
            "spatium_custom_fields": custom,
        }

        all_hosts.append(name)
        if space:
            groups[_group("space", space.name)]["hosts"].append(name)
        if block:
            groups[_group("block", block.name)]["hosts"].append(name)
        if subnet:
            groups[_group("subnet", subnet.name or str(subnet.network))]["hosts"].append(name)
        for key, value in tags.items():
            groups[_group("tag", str(key), str(value))]["hosts"].append(name)
        for field, value in custom.items():
            groups[_group("cf", str(field), str(value))]["hosts"].append(name)

    # ``--host`` compatibility — Ansible may still probe individual hosts.
    if host is not None:
        return hostvars.get(host, {})

    inventory: dict[str, Any] = {
        "_meta": {"hostvars": hostvars},
        "all": {"hosts": all_hosts},
    }
    inventory.update(groups)
    return inventory
