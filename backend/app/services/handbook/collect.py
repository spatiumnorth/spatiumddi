"""The handbook's queries, and the column allow-list they are built from.

Layer 1 of the secrets defence (#6031 section 5): a collector cannot read a
column that is not named in :data:`ALLOWED`, and
``tests/test_handbook_secrets.py`` refuses an entry that is binary, is an
encrypted column, or is named like a secret. Every query goes through
:func:`fetch` or :func:`count_by`; no ORM entity is ever loaded, so no
relationship brings another column in behind the list.
"""

from __future__ import annotations

import asyncio
from collections import namedtuple
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import Appliance
from app.models.circuit import Circuit
from app.models.dhcp import (
    DHCPFailoverRelationship,
    DHCPOptionTemplate,
    DHCPPool,
    DHCPScope,
    DHCPServer,
    DHCPServerGroup,
    DHCPStaticAssignment,
)
from app.models.dns import (
    DNSPool,
    DNSPoolMember,
    DNSRecord,
    DNSServer,
    DNSServerGroup,
    DNSServerOptions,
    DNSView,
    DNSZone,
)
from app.models.e911 import EmergencyResponseLocation
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.models.network import NetworkDevice
from app.models.network_service import NetworkService, NetworkServiceResource
from app.models.ownership import Customer, Provider, Site
from app.models.settings import PlatformSettings
from app.models.vlans import VLAN
from app.services.handbook.redact import clean_value

ALLOWED: dict[type, tuple[str, ...]] = {
    PlatformSettings: ("app_title",),
    Site: ("id", "name", "code", "region", "parent_site_id", "notes"),
    IPSpace: ("id", "name", "dns_zone_id", "dns_additional_zone_ids"),
    IPBlock: (
        "id",
        "space_id",
        "parent_block_id",
        "dns_zone_id",
        "dns_additional_zone_ids",
        "dns_inherit_settings",
    ),
    Subnet: (
        "id",
        "space_id",
        "block_id",
        "network",
        "name",
        "gateway",
        "vlan_id",
        "vlan_ref_id",
        "total_ips",
        "allocated_ips",
        "site_id",
        "customer_id",
        "custom_fields",
        "dns_zone_id",
        "dns_additional_zone_ids",
        "dns_inherit_settings",
    ),
    VLAN: ("id", "vlan_id"),
    DHCPScope: (
        "id",
        "group_id",
        "subnet_id",
        "name",
        "address_family",
        "v6_address_mode",
        "is_active",
    ),
    DHCPPool: ("id", "scope_id", "start_ip", "end_ip", "pool_type"),
    DHCPStaticAssignment: ("id", "scope_id"),
    DHCPServerGroup: ("id", "name", "mode", "auto_failover"),
    DHCPServer: (
        "id",
        "name",
        "driver",
        "host",
        "server_group_id",
        "ha_peer_url",
        "last_seen_ip",
        "kea_version",
        "agent_version",
    ),
    DHCPFailoverRelationship: ("id", "server_id", "name", "partner_server", "mode"),
    DHCPOptionTemplate: ("id", "group_id", "name", "address_family"),
    DNSServerGroup: ("id", "name", "is_recursive"),
    DNSServerOptions: ("group_id", "forwarders", "forward_policy"),
    DNSServer: (
        "id",
        "group_id",
        "name",
        "driver",
        "host",
        "is_primary",
        "is_enabled",
        "daemon_version",
        "last_seen_ip",
    ),
    DNSView: ("id", "group_id", "name", "order"),
    DNSZone: (
        "id",
        "group_id",
        "view_id",
        "name",
        "zone_type",
        "kind",
        "dnssec_enabled",
        "linked_subnet_id",
        "customer_id",
    ),
    DNSRecord: ("id", "zone_id"),
    DNSPool: ("id", "group_id", "zone_id", "name", "record_name", "record_type", "enabled"),
    DNSPoolMember: ("id", "pool_id", "address", "weight", "enabled"),
    NetworkDevice: ("id", "name", "ip_address", "device_type", "vendor", "site_id"),
    Circuit: (
        "id",
        "name",
        "ckt_id",
        "provider_id",
        "customer_id",
        "bandwidth_mbps_down",
        "a_end_site_id",
        "z_end_site_id",
        "status",
        "deleted_at",
    ),
    Customer: (
        "id",
        "name",
        "account_number",
        "contact_email",
        "contact_phone",
        "notes",
        "custom_fields",
        "deleted_at",
    ),
    Provider: ("id", "name", "account_number", "contact_email", "contact_phone"),
    EmergencyResponseLocation: (
        "id",
        "name",
        "site_id",
        "country",
        "a1",
        "a3",
        "rd",
        "sts",
        "hno",
        "pc",
        "bld",
        "flr",
        "room",
        "is_active",
    ),
    NetworkService: (
        "id",
        "name",
        "kind",
        "customer_id",
        "status",
        "sla_tier",
        "term_start_date",
        "term_end_date",
        "monthly_cost_usd",
        "currency",
        "deleted_at",
    ),
    NetworkServiceResource: ("id", "service_id", "resource_kind", "resource_id"),
    Appliance: ("id", "hostname", "installed_appliance_version", "state", "appliance_variant"),
}


def _cols(model: type) -> list[Any]:
    return [getattr(model, name) for name in ALLOWED[model]]


_ROWS = {
    model: namedtuple(f"{model.__name__}Row", names)  # type: ignore[misc]
    for model, names in ALLOWED.items()
}


def _clean(model: type, rows: list[Any]) -> list[Any]:
    """Every value scrubbed of typed secrets before anything reads or cuts it."""
    make = _ROWS[model]._make
    return [make(clean_value(value) for value in row) for row in rows]


async def fetch(db: AsyncSession, model: type, *where: Any) -> list[Any]:
    """The allow-listed columns of every ``model`` row matching ``where``,
    scrubbed (``redact``).

    Soft-deleted rows of the types in ``app.db``'s global filter are left out
    by that filter. Customer, Circuit and NetworkService are not in it, so
    their ``deleted_at`` is filtered here.
    """
    stmt = select(*_cols(model))
    if "deleted_at" in ALLOWED[model]:
        stmt = stmt.where(model.deleted_at.is_(None))  # type: ignore[attr-defined]
    if where:
        stmt = stmt.where(*where)
    rows = list((await db.execute(stmt)).all())
    return await asyncio.to_thread(_clean, model, rows)


async def count_by(db: AsyncSession, model: type, column: str) -> dict[Any, int]:
    """``{value of column: row count}``, in one query."""
    if column not in ALLOWED[model]:
        raise ValueError(f"{model.__name__}.{column} is not in the handbook allow-list")
    col = getattr(model, column)
    stmt = select(col, func.count(model.id)).group_by(col)  # type: ignore[attr-defined]
    return {key: n for key, n in (await db.execute(stmt)).all()}
