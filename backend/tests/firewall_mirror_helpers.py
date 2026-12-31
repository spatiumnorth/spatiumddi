"""One firewall of each vendor, for what has to hold for all three mirrors that
share ``app.services.firewall_mirror``: FortiGate, PAN-OS and Meraki."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.fortinet import FortinetFirewall
from app.models.ipam import IPBlock, IPSpace, NATMapping, Subnet
from app.models.meraki import MerakiOrg
from app.models.panos import FirewallObject, PANOSFirewall
from app.services.firewall_mirror import MirrorSummary
from app.services.fortinet import client as fortinet
from app.services.fortinet.reconcile import reconcile_firewall as sync_fortinet
from app.services.meraki import client as meraki
from app.services.meraki.reconcile import reconcile_org as sync_meraki
from app.services.panos import client as panos
from app.services.panos.reconcile import reconcile_firewall as sync_panos
from tests import test_fortinet_reconcile, test_meraki_reconcile, test_panos_reconcile

VENDORS = {
    "fortinet": (FortinetFirewall, "fortinet_firewall_id"),
    "paloalto": (PANOSFirewall, "panos_firewall_id"),
    "meraki": (MerakiOrg, "meraki_org_id"),
}
every_firewall = pytest.mark.parametrize("vendor", list(VENDORS))


@dataclass
class Firewall:
    """A mirrored firewall, and the subnet 10.40.1.0/24 its leases lie in."""

    db: AsyncSession
    vendor: str
    id: uuid.UUID
    space_id: uuid.UUID
    subnet_id: uuid.UUID

    @property
    def model(self) -> Any:
        return VENDORS[self.vendor][0]

    @property
    def fk(self) -> str:
        return VENDORS[self.vendor][1]

    async def sync(
        self,
        *,
        objects: Sequence[tuple[str, str, str]] = (),
        nat: Sequence[tuple[str, str]] = (),
        leases: Sequence[tuple[str, str, str]] = (),
    ) -> MirrorSummary:
        """One sync of a firewall that tells ``objects`` as (name, kind, value),
        ``nat`` as (name, inside address) and ``leases`` as (address, MAC, name)."""
        self.db.expire_all()
        target = await self.db.get(self.model, self.id)
        if self.vendor == "fortinet":
            told = test_fortinet_reconcile._FakeClient(
                objects=[fortinet._FortiAddressObject(n, k, v, "", []) for n, k, v in objects],
                nat=[
                    fortinet._FortiNatRule(n, "1to1", "", "203.0.113.9", ip, None, "")
                    for n, ip in nat
                ],
                leases=[fortinet._FortiLease(ip, mac, name, "leased") for ip, mac, name in leases],
            )
            with test_fortinet_reconcile._patch(told):
                summary = await sync_fortinet(self.db, target)
        elif self.vendor == "paloalto":
            told = test_panos_reconcile._FakeClient(
                objects=[panos._PANAddressObject(n, k, v, "", []) for n, k, v in objects],
                nat=[
                    panos._PANNatRule(n, "1to1", "any", "203.0.113.9", ip, None, "")
                    for n, ip in nat
                ],
                leases=[panos._PANLease(ip, mac, name, "committed") for ip, mac, name in leases],
            )
            with test_panos_reconcile._patch_client(told):
                summary = await sync_panos(self.db, target)
        else:
            told = test_meraki_reconcile._FakeClient(
                networks=[meraki._MerakiNetwork(id="N1", name="Main", product_types=["appliance"])],
                objects=[meraki._MerakiPolicyObject(n, k, v, "", []) for n, k, v in objects],
                nat={
                    "N1": [
                        meraki._MerakiNatRule(n, "1to1", "", "203.0.113.9", ip, None, "")
                        for n, ip in nat
                    ]
                },
                clients={
                    "N1": [
                        meraki._MerakiClientRow("N1", ip, mac, name, "") for ip, mac, name in leases
                    ]
                },
            )
            with test_meraki_reconcile._patch_reconcile(told):
                summary = await sync_meraki(self.db, target)
        self.db.expire_all()
        return summary

    async def error(self) -> str | None:
        """What the firewall's page shows in red."""
        return await self.db.scalar(select(self.model.last_sync_error).filter_by(id=self.id))

    async def objects(self) -> dict[str, str]:
        rows = await self.db.execute(
            select(FirewallObject.name, FirewallObject.value).filter_by(**{self.fk: self.id})
        )
        return {name: value for name, value in rows}

    async def nat(self) -> dict[str, str]:
        rows = await self.db.execute(
            select(NATMapping.name, NATMapping.internal_ip).filter_by(**{self.fk: self.id})
        )
        # Meraki's rules are "<network>/<rule>".
        return {name.removeprefix("Main/"): str(ip) for name, ip in rows}


async def firewall(db: AsyncSession, vendor: str) -> Firewall:
    space = IPSpace(name=f"fw-{uuid.uuid4().hex[:8]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.40.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id, block_id=block.id, network="10.40.1.0/24", name="s", total_ips=254
    )
    db.add(subnet)
    await db.flush()
    target: Any
    if vendor == "fortinet":
        target = await test_fortinet_reconcile._make_fw(db, space, mirror_dhcp_leases=True)
    elif vendor == "paloalto":
        target = await test_panos_reconcile._make_fw(db, space, mirror_dhcp_leases=True)
    else:
        target = await test_meraki_reconcile._make_org(db, space)
        target.mirror_clients = True
    await db.commit()
    return Firewall(db, vendor, target.id, space.id, subnet.id)
