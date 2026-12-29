"""The Proxmox mirror keeps what it could not read, and mirrors every address.

#6989 (a guest whose agent does not answer), #7009 (a node that is not
online), #7010 (an SDN question that fails) and #7011 (several interfaces on
one card). The real client and reconciler run against a stand-in that answers
as the Proxmox VE API does.
"""

from __future__ import annotations

import uuid
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, IPSpace, Subnet
from app.models.proxmox import ProxmoxNode
from app.services.proxmox.client import ProxmoxClient
from app.services.proxmox.reconcile import ReconcileSummary, reconcile_node

LAN, VLAN, ONLY_PVE2, SHOP = (
    "10.59.144.0/24",
    "10.59.146.0/24",
    "10.59.145.0/24",
    "10.59.148.0/24",
)


class Cluster:
    """Two nodes; ``answer`` is the HTTP side of a Proxmox VE API."""

    def __init__(self) -> None:
        self.bridges = {
            "pve1": {"vmbr0": "10.59.144.11/24", "vmbr0.146": "10.59.146.11/24"},
            "pve2": {"vmbr0": "10.59.144.12/24", "vmbr1": "10.59.145.1/24"},
        }
        # name: [node, vmid, kind, bridge, {interface: [address, ...]}]
        self.machines: dict[str, list[Any]] = {
            "app-1": ["pve1", 101, "qemu", "vmbr0", {"eth0": ["10.59.144.21"]}],
            "app-2": ["pve1", 102, "qemu", "vmbr0", {"eth0": ["10.59.144.22"]}],
            "db-1": ["pve2", 201, "qemu", "vmbr1", {"eth0": ["10.59.145.21"]}],
            "box-1": ["pve1", 301, "lxc", "vmbr0", {"eth0": ["10.59.144.71"]}],
        }
        self.sdn = {"shop": (SHOP, "10.59.148.1")}
        self.static: dict[str, str] = {}
        self.offline: set[str] = set()
        self.silent: set[str] = set()
        self.stopped: set[str] = set()
        self.broken: dict[str, int] = {}  # path -> status

    def answer(self, path: str) -> tuple[int, Any]:
        part = path.split("/")
        if path in self.broken:
            return self.broken[path], None
        if path == "version":
            return 200, {"version": "9.1.4", "release": "9.1", "repoid": "x"}
        if path == "cluster/status":
            return 200, [{"type": "cluster", "name": "c", "quorate": 1}] + [
                {"type": "node", "name": n} for n in self.bridges
            ]
        if path == "cluster/sdn/vnets":
            return 200, [{"vnet": v, "zone": "main"} for v in self.sdn]
        if path.startswith("cluster/sdn/vnets/"):
            cidr, gateway = self.sdn[part[3]]
            return 200, [{"cidr": cidr, "gateway": gateway}]
        if path == "nodes":
            return 200, [
                {"node": n, "status": "offline" if n in self.offline else "online"}
                for n in self.bridges
            ]
        node = part[1]
        assert node not in self.offline, f"asked an offline node: {path}"
        if part[2] == "network":
            return 200, [
                {"iface": i, "type": "bridge", "active": 1, "cidr": c}
                for i, c in self.bridges[node].items()
            ]
        here = {
            m[1]: (name, *m[3:])
            for name, m in self.machines.items()
            if m[0] == node and m[2] == part[2]
        }
        if len(part) == 3:
            return 200, [
                {
                    "vmid": vmid,
                    "name": one[0],
                    "status": "stopped" if one[0] in self.stopped else "running",
                }
                for vmid, one in here.items()
            ]
        vmid = int(part[3])
        name, bridge, interfaces = here[vmid]
        mac = f"BC:24:11:59:{vmid // 256:02X}:{vmid % 256:02X}"
        if part[4] == "config" and part[2] == "lxc":
            return 200, {"hostname": name, "net0": f"name=eth0,bridge={bridge},hwaddr={mac}"}
        if part[4] == "config":
            cfg = {"agent": "1", "net0": f"virtio={mac},bridge={bridge}"}
            if name in self.static:
                cfg["ipconfig0"] = f"ip={self.static[name]}/24"
            return 200, cfg
        if name in self.silent:
            return 500, None
        said = [
            {
                "name": iface,
                "hardware-address": mac.lower(),
                "hwaddr": mac.lower(),
                "ip-addresses": [{"ip-address": a, "prefix": 24} for a in addresses],
            }
            for iface, addresses in interfaces.items()
        ]
        if part[2] == "lxc":
            for one in said:
                first = one["ip-addresses"][:1]
                if first:
                    one["inet"] = f"{first[0]['ip-address']}/24"
            return 200, said
        return 200, {"result": said}


async def _sync(db: AsyncSession, node: ProxmoxNode, cluster: Cluster) -> ReconcileSummary:
    def handler(request: httpx.Request) -> httpx.Response:
        status, data = cluster.answer(request.url.path.split("/api2/json/", 1)[1])
        return httpx.Response(status, json={"data": data})

    async def enter(client: ProxmoxClient) -> ProxmoxClient:
        client._client = httpx.AsyncClient(
            base_url=client._base, transport=httpx.MockTransport(handler)
        )
        return client

    with patch.object(ProxmoxClient, "__aenter__", enter):
        summary = await reconcile_node(db, node)
    assert summary.ok, summary.error
    return summary


async def _endpoint(db: AsyncSession, **options: Any) -> ProxmoxNode:
    space = IPSpace(name=f"px-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    node = ProxmoxNode(
        name=f"c-{uuid.uuid4().hex[:6]}",
        host="pve.example.test",
        token_id="reader@pve!mirror",
        token_secret_encrypted=b"",
        ipam_space_id=space.id,
        **options,
    )
    db.add(node)
    await db.commit()
    return node


async def _rows(db: AsyncSession, node: ProxmoxNode) -> dict[str, IPAddress]:
    found = (
        await db.scalars(
            select(IPAddress)
            .join(Subnet, Subnet.id == IPAddress.subnet_id)
            .where(Subnet.space_id == node.ipam_space_id)
            .execution_options(populate_existing=True)
        )
    ).all()
    return {str(r.address): r for r in found}


async def _nets(db: AsyncSession, node: ProxmoxNode) -> dict[str, str]:
    found = await db.execute(
        select(Subnet.network, Subnet.name).where(Subnet.space_id == node.ipam_space_id)
    )
    return {str(n): name for n, name in found.all()}


async def _publish(db: AsyncSession, row: IPAddress) -> uuid.UUID:
    """An auto-generated A record for ``row``, as "Sync DNS" leaves it."""
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    zone = DNSZone(group_id=group.id, name=f"z{uuid.uuid4().hex[:6]}.example.com.")
    db.add(zone)
    await db.flush()
    record = DNSRecord(
        zone_id=zone.id,
        name=row.hostname,
        fqdn=f"{row.hostname}.{zone.name}",
        record_type="A",
        value=str(row.address),
        ip_address_id=row.id,
        auto_generated=True,
    )
    db.add(record)
    await db.commit()
    return record.id


# ── #6989 ────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_silent_guest_keeps_its_rows_and_dns(db_session: AsyncSession) -> None:
    cluster, node = Cluster(), await _endpoint(db_session)
    await _sync(db_session, node, cluster)
    before = await _rows(db_session, node)
    record = await _publish(db_session, before["10.59.144.22"])
    ids = {a: before[a].id for a in ("10.59.144.22", "10.59.144.71")}

    cluster.silent = {"app-2", "box-1"}
    for _ in range(3):
        summary = await _sync(db_session, node, cluster)
    after = await _rows(db_session, node)
    assert {a: after[a].id for a in ids if a in after} == ids
    assert await db_session.get(DNSRecord, record, populate_existing=True) is not None
    assert summary.silent_guests == 2 and summary.addresses_deleted == 0
    assert any("pve1/qemu/102" in w for w in summary.warnings)

    # The agent answers again, with another address: the old one goes.
    cluster.silent = set()
    cluster.machines["app-2"][4] = {"eth0": ["10.59.144.99"]}
    await _sync(db_session, node, cluster)
    after = await _rows(db_session, node)
    assert "10.59.144.99" in after and "10.59.144.22" not in after


@pytest.mark.asyncio
async def test_silent_guest_that_is_stopped_or_deleted_loses_its_rows(
    db_session: AsyncSession,
) -> None:
    cluster, node = Cluster(), await _endpoint(db_session)
    await _sync(db_session, node, cluster)
    cluster.silent = {"app-2", "box-1"}
    await _sync(db_session, node, cluster)
    cluster.stopped = {"app-2"}
    del cluster.machines["box-1"]
    await _sync(db_session, node, cluster)
    rows = await _rows(db_session, node)
    assert "10.59.144.22" not in rows and "10.59.144.71" not in rows


@pytest.mark.asyncio
async def test_address_another_guest_reports_is_that_guests(db_session: AsyncSession) -> None:
    cluster, node = Cluster(), await _endpoint(db_session)
    await _sync(db_session, node, cluster)
    cluster.silent = {"app-2"}
    cluster.machines["app-1"][4] = {"eth0": ["10.59.144.22"]}
    await _sync(db_session, node, cluster)
    assert (await _rows(db_session, node))["10.59.144.22"].hostname == "app-1"
    # And once that guest lets it go, the silent one does not take it back.
    cluster.machines["app-1"][4] = {"eth0": ["10.59.144.21"]}
    await _sync(db_session, node, cluster)
    assert "10.59.144.22" not in await _rows(db_session, node)


@pytest.mark.asyncio
async def test_static_address_still_follows_the_configuration(db_session: AsyncSession) -> None:
    cluster, node = Cluster(), await _endpoint(db_session)
    cluster.silent = {"app-2"}  # no agent in it, ever
    cluster.static["app-2"] = "10.59.144.40"
    await _sync(db_session, node, cluster)
    assert "10.59.144.40" in await _rows(db_session, node)
    cluster.static["app-2"] = "10.59.144.41"
    await _sync(db_session, node, cluster)
    rows = await _rows(db_session, node)
    assert "10.59.144.41" in rows and "10.59.144.40" not in rows


@pytest.mark.asyncio
async def test_adopted_row_stays_claimed_while_the_guest_is_silent(
    db_session: AsyncSession,
) -> None:
    """A row the operator wrote carries neither the sync's description nor MAC."""
    cluster, node = Cluster(), await _endpoint(db_session)
    lan = Subnet(space_id=node.ipam_space_id, network=LAN, name="lan", total_ips=254)
    from app.models.ipam import IPBlock

    block = IPBlock(space_id=node.ipam_space_id, network="10.0.0.0/8", name="ten")
    db_session.add(block)
    await db_session.flush()
    lan.block_id = block.id
    db_session.add(lan)
    await db_session.flush()
    db_session.add(
        IPAddress(subnet_id=lan.id, address="10.59.144.22", status="available", hostname="mine")
    )
    await db_session.commit()
    await _sync(db_session, node, cluster)
    assert (await _rows(db_session, node))["10.59.144.22"].status == "proxmox-vm"

    cluster.silent = {"app-2"}
    await _sync(db_session, node, cluster)
    row = (await _rows(db_session, node))["10.59.144.22"]
    assert (row.status, row.proxmox_node_id) == ("proxmox-vm", node.id)


@pytest.mark.asyncio
async def test_first_sync_after_an_upgrade_holds_by_mac(db_session: AsyncSession) -> None:
    cluster, node = Cluster(), await _endpoint(db_session)
    await _sync(db_session, node, cluster)
    node.last_discovery = None  # an earlier build remembered nothing
    await db_session.commit()
    cluster.silent = {"app-2"}
    await _sync(db_session, node, cluster)
    await _sync(db_session, node, cluster)
    assert "10.59.144.22" in await _rows(db_session, node)


# ── #7009 ────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_offline_node_keeps_its_addresses_and_networks(db_session: AsyncSession) -> None:
    cluster, node = Cluster(), await _endpoint(db_session)
    await _sync(db_session, node, cluster)

    cluster.offline = {"pve2"}
    del cluster.machines["app-2"]
    cluster.machines["app-3"] = ["pve1", 103, "qemu", "vmbr0", {"eth0": ["10.59.144.23"]}]
    for _ in range(2):
        summary = await _sync(db_session, node, cluster)
    rows, nets = await _rows(db_session, node), await _nets(db_session, node)
    assert ONLY_PVE2 in nets
    assert {"10.59.144.12", "10.59.145.1"} <= set(rows)
    # The rest goes on: a new and a vanished guest on the other node, and the
    # offline node's own guest follows "Include stopped" (off).
    assert "10.59.144.23" in rows
    assert "10.59.144.22" not in rows and "10.59.145.21" not in rows
    assert summary.unreadable_nodes == 1

    cluster.offline = set()
    del cluster.bridges["pve2"]["vmbr1"]
    del cluster.machines["db-1"]
    await _sync(db_session, node, cluster)
    assert ONLY_PVE2 not in await _nets(db_session, node)
    assert "10.59.145.1" not in await _rows(db_session, node)


@pytest.mark.asyncio
async def test_offline_node_after_an_upgrade_without_memory(db_session: AsyncSession) -> None:
    cluster, node = Cluster(), await _endpoint(db_session)
    await _sync(db_session, node, cluster)
    node.last_discovery = None
    await db_session.commit()
    cluster.offline = {"pve2"}
    await _sync(db_session, node, cluster)
    await _sync(db_session, node, cluster)
    assert ONLY_PVE2 in await _nets(db_session, node)
    assert {"10.59.144.12", "10.59.145.1"} <= set(await _rows(db_session, node))


@pytest.mark.asyncio
async def test_offline_node_with_include_stopped_holds_only_its_guests(
    db_session: AsyncSession,
) -> None:
    cluster, node = Cluster(), await _endpoint(db_session, include_stopped=True)
    cluster.machines["db-2"] = ["pve2", 202, "qemu", "vmbr0", {"eth0": ["10.59.144.62"]}]
    await _sync(db_session, node, cluster)

    cluster.offline = {"pve2"}
    del cluster.machines["app-2"]
    # db-2 was started on pve1 meanwhile and has another address there.
    cluster.machines["db-2"] = ["pve1", 202, "qemu", "vmbr0", {"eth0": ["10.59.144.63"]}]
    for _ in range(2):
        await _sync(db_session, node, cluster)
    rows = await _rows(db_session, node)
    assert "10.59.145.21" in rows and ONLY_PVE2 in await _nets(db_session, node)
    assert "10.59.144.22" not in rows
    assert "10.59.144.63" in rows and "10.59.144.62" not in rows


@pytest.mark.asyncio
async def test_shared_network_resized_while_a_node_is_offline_is_not_doubled(
    db_session: AsyncSession,
) -> None:
    cluster, node = Cluster(), await _endpoint(db_session)
    await _sync(db_session, node, cluster)
    cluster.offline = {"pve2"}
    cluster.bridges["pve1"]["vmbr0"] = "10.59.144.11/23"
    await _sync(db_session, node, cluster)
    nets = await _nets(db_session, node)
    assert not (LAN in nets and "10.59.144.0/23" in nets), nets
    assert "10.59.144.12" in await _rows(db_session, node)


# ── #7010 ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "broken",
    [
        {"cluster/sdn/vnets/shop/subnets": 500},
        {"cluster/sdn/vnets/shop/subnets": 403},
        {"cluster/sdn/vnets": 500},
        {"cluster/sdn/vnets": 403},
    ],
)
@pytest.mark.asyncio
async def test_unread_sdn_keeps_subnet_and_gateway(
    db_session: AsyncSession, broken: dict[str, int]
) -> None:
    cluster, node = Cluster(), await _endpoint(db_session)
    await _sync(db_session, node, cluster)
    cluster.broken = broken
    for _ in range(2):
        summary = await _sync(db_session, node, cluster)
    assert (await _nets(db_session, node))[SHOP] == "vnet:shop"
    assert (await _rows(db_session, node))["10.59.148.1"].status == "reserved"
    assert summary.unreadable_sdn == 1 and node.last_sync_error is None
    audit = (
        await db_session.scalars(
            select(AuditLog)
            .where(AuditLog.action == "proxmox.reconcile")
            .order_by(AuditLog.seq.desc())
            .limit(1)
        )
    ).one()
    assert any("SDN could not be read" in w for w in audit.new_value["warnings"])

    # A good answer without the network lets it go.
    cluster.broken, cluster.sdn = {}, {}
    await _sync(db_session, node, cluster)
    assert SHOP not in await _nets(db_session, node)
    assert "10.59.148.1" not in await _rows(db_session, node)


@pytest.mark.asyncio
async def test_sdn_404_means_no_sdn(db_session: AsyncSession) -> None:
    cluster, node = Cluster(), await _endpoint(db_session)
    await _sync(db_session, node, cluster)
    cluster.broken = {"cluster/sdn/vnets": 404}
    summary = await _sync(db_session, node, cluster)
    assert SHOP not in await _nets(db_session, node) and not summary.unreadable_sdn


@pytest.mark.asyncio
async def test_unread_sdn_makes_no_guess_and_no_rename(db_session: AsyncSession) -> None:
    cluster, node = Cluster(), await _endpoint(db_session, infer_vnet_subnets=True)
    cluster.machines["till-1"] = ["pve1", 105, "qemu", "shop", {"eth0": ["10.59.150.21"]}]
    cluster.bridges["pve1"]["vmbr9"] = "10.59.148.11/24"
    await _sync(db_session, node, cluster)
    cluster.broken = {"cluster/sdn/vnets/shop/subnets": 500}
    await _sync(db_session, node, cluster)
    nets = await _nets(db_session, node)
    assert nets[SHOP] == "vnet:shop" and "10.59.150.0/24" not in nets, nets
    assert "10.59.148.1" in await _rows(db_session, node)


# ── #7011 ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("name", ["app-1", "box-1"])
@pytest.mark.asyncio
async def test_every_address_of_a_card_is_mirrored(db_session: AsyncSession, name: str) -> None:
    cluster, node = Cluster(), await _endpoint(db_session)
    cluster.machines[name][4] = {
        "eth0": ["10.59.144.30", "10.59.144.31"],
        "eth0.146": ["10.59.146.30"],
        "eth0:1": ["10.59.144.32", "10.59.144.30"],
    }
    await _sync(db_session, node, cluster)
    rows = await _rows(db_session, node)
    wanted = {"10.59.144.30", "10.59.144.31", "10.59.146.30", "10.59.144.32"}
    assert wanted <= set(rows)
    assert {(rows[a].hostname, str(rows[a].mac_address)) for a in wanted} == {
        (name, str(rows["10.59.144.30"].mac_address))
    }
    # A silent guest keeps all of them.
    cluster.silent = {name}
    await _sync(db_session, node, cluster)
    assert wanted <= set(await _rows(db_session, node))


@pytest.mark.asyncio
async def test_duplicate_address_goes_to_the_guest_that_reports_it(
    db_session: AsyncSession,
) -> None:
    cluster, node = Cluster(), await _endpoint(db_session)
    cluster.silent = {"app-1"}
    cluster.static["app-1"] = "10.59.144.22"
    await _sync(db_session, node, cluster)
    assert (await _rows(db_session, node))["10.59.144.22"].hostname == "app-2"


@pytest.mark.asyncio
async def test_sync_with_an_unread_config_does_not_move_the_memory(
    db_session: AsyncSession,
) -> None:
    """The address pass is skipped then (#1559), so the rows are still the old ones."""
    cluster, node = Cluster(), await _endpoint(db_session)
    await _sync(db_session, node, cluster)
    cluster.machines["app-2"][4] = {"eth0": ["10.59.144.99"]}
    cluster.broken = {"nodes/pve1/qemu/101/config": 500}
    await _sync(db_session, node, cluster)
    cluster.broken, cluster.silent = {}, {"app-2"}
    await _sync(db_session, node, cluster)
    assert "10.59.144.22" in await _rows(db_session, node)
