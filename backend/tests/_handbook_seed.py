"""A small but complete install for the network handbook tests (#6031)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import Group, Role, User
from app.models.circuit import Circuit
from app.models.dhcp import (
    DHCPPool,
    DHCPScope,
    DHCPServer,
    DHCPServerGroup,
    DHCPStaticAssignment,
)
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSZone
from app.models.e911 import EmergencyResponseLocation
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.models.network import NetworkDevice
from app.models.network_service import NetworkService, NetworkServiceResource
from app.models.ownership import Customer, Provider, Site


@dataclass
class Install:
    rows: dict[str, Any] = field(default_factory=dict)

    def __getattr__(self, name: str) -> Any:
        try:
            return self.rows[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


async def make_user(
    db: AsyncSession, *, superadmin: bool = False, perms: list[dict[str, str]] | None = None
) -> tuple[User, dict[str, str]]:
    """A user (with one role when ``perms`` is given) and its auth header."""
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"u-{tag}",
        email=f"{tag}@example.com",
        display_name="Handbook Reader",
        hashed_password=hash_password("x"),
        is_superadmin=superadmin,
    )
    db.add(user)
    await db.flush()
    group = Group(name=f"g-{tag}", description="")
    group.roles = (
        [Role(name=f"r-{tag}", description="", permissions=perms)] if perms is not None else []
    )
    group.users = [user]
    db.add(group)
    await db.flush()
    await db.refresh(user, ["groups"])
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


def reads(*types: str) -> list[dict[str, str]]:
    return [{"action": "read", "resource_type": t} for t in types]


async def seed(db: AsyncSession) -> Install:
    """Two sites (one a child), a customer, a provider and circuit, DNS and
    DHCP with a pair of servers each."""
    r: dict[str, Any] = {}

    def add(key: str, row: Any) -> Any:
        db.add(row)
        r[key] = row
        return row

    hq = add("hq", Site(name="Headquarters", code="HQ-01", region="East"))
    await db.flush()
    wh = add(
        "wh",
        Site(name="Warehouse North", code="WH-N", region="North", parent_site_id=hq.id),
    )
    cust = add(
        "cust",
        Customer(
            name="Internal IT",
            contact_email="it-ops@example.com",
            contact_phone="555-0100",
            notes="CUSTOMERNOTE only when ticked",
            custom_fields={"cost_centre": "CC-42"},
        ),
    )
    other = add("other", Customer(name="Fleet Telematics", contact_phone="555-0142"))
    prov = add("prov", Provider(name="Example Carrier", contact_email="noc@example.net"))
    await db.flush()

    dns_group = add("dns_group", DNSServerGroup(name="internal", description=""))
    dhcp_group = add("dhcp_group", DHCPServerGroup(name="dhcp-main", mode="hot-standby"))
    await db.flush()
    add(
        "ns1",
        DNSServer(
            group_id=dns_group.id, name="ns1.corp.example.com", host="10.20.0.53", is_primary=True
        ),
    )
    add("ns2", DNSServer(group_id=dns_group.id, name="ns2.corp.example.com", host="10.20.16.53"))
    for key, host in (("dhcp1", "10.20.0.67"), ("dhcp2", "10.20.16.67")):
        add(
            key,
            DHCPServer(
                server_group_id=dhcp_group.id,
                name=f"{key}.corp.example.com",
                host=host,
                ha_peer_url=f"http://{host}:8000/",
            ),
        )
    zone = add("zone", DNSZone(group_id=dns_group.id, name="corp.example.com.", kind="forward"))
    await db.flush()
    for n in range(3):
        add(
            f"record{n}",
            DNSRecord(
                zone_id=zone.id,
                name=f"host{n}",
                fqdn=f"host{n}.corp.example.com.",
                record_type="A",
                value=f"10.20.1.{n + 10}",
            ),
        )

    space = add("space", IPSpace(name="Corp", description="", dns_zone_id=str(zone.id)))
    await db.flush()
    block = add("block", IPBlock(space_id=space.id, network="10.20.0.0/16", name="Corp v4"))
    await db.flush()

    def subnet(key: str, network: str, name: str, site: Any, **extra: Any) -> Any:
        return add(
            key,
            Subnet(
                space_id=space.id,
                block_id=block.id,
                network=network,
                name=name,
                site_id=site.id if site is not None else None,
                total_ips=254,
                **extra,
            ),
        )

    subnet(
        "servers",
        "10.20.0.0/24",
        "Servers",
        hq,
        allocated_ips=96,
        vlan_id=10,
        gateway="10.20.0.1",
        customer_id=cust.id,
    )
    staff = subnet(
        "staff", "10.20.1.0/24", "Staff", hq, allocated_ips=187, vlan_id=20, customer_id=cust.id
    )
    subnet(
        "scanners",
        "10.20.17.0/24",
        "Scanners",
        wh,
        allocated_ips=231,
        vlan_id=60,
        customer_id=other.id,
        custom_fields={"owner_team": "Telematics", "wifi_password": "hunter2-field"},
    )
    subnet("orphan", "10.20.99.0/24", "Lab", None, allocated_ips=1)
    subnet("v6", "2001:db8:20:10::/64", "Servers v6", hq, allocated_ips=58, vlan_id=10)
    await db.flush()

    scope = add(
        "scope",
        DHCPScope(group_id=dhcp_group.id, subnet_id=staff.id, name="Staff", is_active=True),
    )
    await db.flush()
    add("pool", DHCPPool(scope_id=scope.id, start_ip="10.20.1.50", end_ip="10.20.1.240"))
    add(
        "static",
        DHCPStaticAssignment(
            scope_id=scope.id, ip_address="10.20.1.5", mac_address="02:00:00:00:00:01"
        ),
    )

    add(
        "device",
        NetworkDevice(
            name="core-sw1",
            hostname="core-sw1.corp.example.com",
            ip_address="10.20.0.2",
            ip_space_id=space.id,
            site_id=hq.id,
        ),
    )
    add(
        "circuit",
        Circuit(
            name="WH link",
            ckt_id="CKT-1001",
            provider_id=prov.id,
            customer_id=cust.id,
            a_end_site_id=wh.id,
            z_end_site_id=hq.id,
            bandwidth_mbps_down=200,
        ),
    )
    add(
        "erl",
        EmergencyResponseLocation(
            name="HQ desk",
            site_id=hq.id,
            country="US",
            hno="100",
            rd="Example Street",
            a3="Sampletown",
        ),
    )
    service = add(
        "service",
        NetworkService(name="Warehouse WAN", kind="custom", customer_id=cust.id, sla_tier="gold"),
    )
    await db.flush()
    add(
        "bound",
        NetworkServiceResource(service_id=service.id, resource_kind="subnet", resource_id=staff.id),
    )
    await db.flush()
    await db.commit()
    return Install(r)
