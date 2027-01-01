"""#6963: a mirrored subnet in the Trash can still be restored after a sync.

The sync after the delete used to make a bare subnet for the same network, and the
Restore of the real one was refused because of it. Now the mirrors leave such a network
out and say so, until the subnet is restored or deleted for good. Each mirror's own
reconcile function runs here with its client stubbed, and the deletes and Restores go
through the API, as a person's do.
"""

from __future__ import annotations

import ast
import ipaddress
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.docker import DockerHost
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.unifi import UnifiController
from app.services import lock_order
from app.services.cloud.base import (
    CloudInstance,
    CloudInventory,
    CloudNetwork,
    CloudNic,
    CloudSubnet,
)
from app.services.cloud.reconcile import reconcile_endpoint
from app.services.docker.reconcile import reconcile_host
from app.services.fortinet.client import _FortiInterface, _FortiLease
from app.services.fortinet.reconcile import reconcile_firewall as fortinet_reconcile
from app.services.integration_ownership import networks_to_mirror, owning_integration
from app.services.kubernetes.client import _K8sPod
from app.services.kubernetes.reconcile import reconcile_cluster
from app.services.meraki.client import _MerakiNetwork, _MerakiReservation, _MerakiVlan
from app.services.meraki.reconcile import reconcile_org
from app.services.opnsense.client import _OPNLease
from app.services.opnsense.reconcile import reconcile_router
from app.services.panos.client import _PANInterface, _PANLease
from app.services.panos.reconcile import reconcile_firewall as panos_reconcile
from app.services.proxmox.client import _ProxmoxNetworkIface, _ProxmoxNicDef
from app.services.proxmox.reconcile import reconcile_node
from app.services.soft_delete import restore_batch
from tests import conftest
from tests import test_cloud_reconcile as cloud_t
from tests import test_docker_reconcile as docker_t
from tests import test_fortinet_reconcile as forti_t
from tests import test_kubernetes_reconcile as k8s_t
from tests import test_meraki_reconcile as meraki_t
from tests import test_opnsense_reconcile as opn_t
from tests import test_panos_reconcile as panos_t
from tests import test_proxmox_reconcile as pve_t
from tests.test_mirror_kept_subnet_2790 import _MIRRORS
from tests.test_mirror_resized_network_6830 import Unifi, _row, _subnets
from tests.test_proxmox_names_again_7045 import APP1, APP2, Site
from tests.test_proxmox_unread_6989 import _rows
from tests.test_tailscale_token_expiry_2138 import _headers

NET, GATEWAY, SEEN, MINE = "172.30.30.0/24", "172.30.30.1", "172.30.30.11", "172.30.30.200"
MAC = "02:00:00:00:00:11"
VPC, PRIVATE = "172.30.0.0/16", "172.16.0.0/12"
SAID = " in the Trash, so this sync leaves "


@dataclass
class Source:
    """An integration that reports ``network`` with a machine at ``seen`` in it."""

    db: AsyncSession
    space_id: uuid.UUID
    target: Any
    run: Callable[[Any], Awaitable[Any]]
    network: str = NET
    seen: str = SEEN
    mine: str = MINE

    def __post_init__(self) -> None:
        self.id = self.target.id

    async def read(self) -> Any:
        """The target, which a person's call through the API can have detached."""
        self.target = await self.db.get(type(self.target), self.id, populate_existing=True)
        return self.target

    async def sync(self) -> list[str]:
        """One sync. Returns what it says of the Trash."""
        summary = await self.run(await self.read())
        assert summary.ok, summary.error
        await self.read()
        about = [w for w in summary.warnings if SAID in w]
        # The page of an OPNsense router shows its warnings, the others' the error.
        if hasattr(self.target, "last_sync_warning"):
            assert self.target.last_sync_error is None
            assert (self.target.last_sync_warning or "").count(SAID) == "".join(about).count(SAID)
        else:
            assert self.target.last_sync_error == (about[0] if about else None)
        return about


async def _docker(db: AsyncSession) -> Source:
    space = await docker_t._make_space(db)
    host = await docker_t._make_host(db, space, mirror_containers=True)

    async def run(target: Any) -> Any:
        with docker_t._patch_client(
            docker_t._engine([("lan", NET, GATEWAY)], [("web", "lan", SEEN)])
        ):
            return await reconcile_host(db, target)

    return Source(db, space.id, host, run)


async def _kubernetes(db: AsyncSession) -> Source:
    space = await k8s_t._make_space(db)
    cluster = await k8s_t._make_cluster(db, space, pod_cidr=NET, service_cidr="", mirror_pods=True)
    pod = _K8sPod(namespace="default", name="web", pod_ip=SEEN, phase="Running")

    async def run(target: Any) -> Any:
        with k8s_t._patch_client(k8s_t._FakeClient(pods=[pod])):
            return await reconcile_cluster(db, target)

    return Source(db, space.id, cluster, run)


async def _proxmox(db: AsyncSession, bridge: str, **network: Any) -> Source:
    space = await pve_t._make_space(db)
    node = await pve_t._make_node(db, space)
    guest = pve_t._vm(101, MAC, SEEN)
    guest.nics = [
        _ProxmoxNicDef(slot="net0", mac=MAC, bridge=bridge, vlan_tag=None, static_cidr=None)
    ]

    async def run(target: Any) -> Any:
        with pve_t._patch_client(pve_t._FakeClient(qemu={"pve01": [guest]}, **network)):
            return await reconcile_node(db, target)

    return Source(db, space.id, node, run)


async def _proxmox_bridge(db: AsyncSession) -> Source:
    iface = _ProxmoxNetworkIface(
        node="pve01", iface="vmbr0", iface_type="bridge", cidr="172.30.30.9/24", active=True
    )
    return await _proxmox(db, "vmbr0", networks={"pve01": [iface]})


async def _proxmox_vnet(db: AsyncSession) -> Source:
    return await _proxmox(
        db,
        "v1",
        sdn_vnets=[pve_t._ProxmoxSDNVnet(vnet="v1", zone="z", alias=None, tag=None)],
        sdn_subnets=[
            pve_t._ProxmoxSDNSubnet(
                vnet="v1", zone="z", cidr=NET, gateway=GATEWAY, snat=False, alias=None
            )
        ],
    )


async def _unifi(db: AsyncSession) -> Source:
    m = await Unifi.make(db)
    return Source(db, m.space_id, m.controller, lambda _: _lan(db, m, "24"))


async def _lan(db: AsyncSession, m: Unifi, *sizes: str) -> Any:
    """A sync of a controller whose one network has this size, or was split."""
    m.controller = await db.get(UnifiController, m.id, populate_existing=True)
    gateways = [GATEWAY, "172.30.30.129"]
    networks = {f"lan{n or ''}": (f"{gateways[n]}/{size}", None) for n, size in enumerate(sizes)}
    return await m.sync(db, networks, [SEEN])


async def _opnsense(db: AsyncSession) -> Source:
    space = await opn_t._make_space(db)
    router = await opn_t._make_router(db, space)
    iface = opn_t._iface("lan", "igb1", GATEWAY, NET, "LAN")
    lease = _OPNLease(address=SEEN, mac=MAC, hostname="web", state="active")

    async def run(target: Any) -> Any:
        with opn_t._patch_client(opn_t._FakeClient(interfaces=[iface], leases=[lease])):
            return await reconcile_router(db, target)

    return Source(db, space.id, router, run)


def _vpc(*cidrs: str, failed: str | None = None) -> CloudInventory:
    """A VPC with a subnet at each of ``cidrs`` and a machine at SEEN."""
    return CloudInventory(
        account_id="1",
        networks=[CloudNetwork(id="vpc", name="vpc", cidrs=(VPC,), region="r")],
        subnets=[
            CloudSubnet(id=f"s-{cidr}", name=f"app {cidr}", network_id="vpc", cidr=cidr, region="r")
            for cidr in cidrs
        ],
        instances=[
            CloudInstance(
                id="i-1", name="web", running=True, region="r", nics=(CloudNic(private_ip=SEEN),)
            )
        ],
        failed_scopes=[failed] if failed else [],
    )


async def _cloud(db: AsyncSession, *cidrs: str) -> Source:
    space = await cloud_t._make_space(db)
    endpoint = await cloud_t._make_endpoint(db, space)

    async def run(target: Any) -> Any:
        inventory = _vpc(*(cidrs or (NET,)))
        with cloud_t._patch_connector(cloud_t._FakeConnector(inventory=inventory)):
            return await reconcile_endpoint(db, target)

    return Source(db, space.id, endpoint, run)


async def _fortinet(db: AsyncSession) -> Source:
    space = await forti_t._make_space(db)
    fw = await forti_t._make_fw(db, space, mirror_interfaces=True, mirror_dhcp_leases=True)
    fake = forti_t._FakeClient(
        interfaces=[_FortiInterface("port1", NET, GATEWAY, "lan")],
        leases=[_FortiLease(address=SEEN, mac=MAC, hostname="web", state="leased")],
    )

    async def run(target: Any) -> Any:
        with forti_t._patch(fake):
            return await fortinet_reconcile(db, target)

    return Source(db, space.id, fw, run)


async def _panos(db: AsyncSession) -> Source:
    space = await panos_t._make_space(db)
    fw = await panos_t._make_fw(db, space, mirror_interfaces=True, mirror_dhcp_leases=True)
    fake = panos_t._FakeClient(
        interfaces=[_PANInterface("ethernet1/1", NET, GATEWAY, "trust")],
        leases=[_PANLease(address=SEEN, mac=MAC, hostname="web", state="committed")],
    )

    async def run(target: Any) -> Any:
        with panos_t._patch_client(fake):
            return await panos_reconcile(db, target)

    return Source(db, space.id, fw, run)


async def _meraki(db: AsyncSession) -> Source:
    space = await meraki_t._make_space(db)
    org = await meraki_t._make_org(db, space)
    fake = meraki_t._FakeClient(
        networks=[_MerakiNetwork(id="N1", name="Main", product_types=["appliance"])],
        vlans={"N1": [_MerakiVlan("N1", "Main", "20", "users", NET, GATEWAY)]},
        reservations={"N1": [_MerakiReservation("N1", SEEN, MAC, "web")]},
    )

    async def run(target: Any) -> Any:
        with meraki_t._patch_reconcile(fake):
            return await reconcile_org(db, target)

    return Source(db, space.id, org, run)


async def _overlay(db: AsyncSession, kind: str) -> Source:
    mirror = _MIRRORS[kind]
    space = IPSpace(name=f"trash-6963-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    target = mirror.target(space.id, f"{kind}-{uuid.uuid4().hex[:6]}")
    db.add(target)
    await db.flush()
    network = mirror.cidrs[0]
    seen = next(a for a, cidr in mirror.addresses.items() if cidr == network)
    return Source(
        db, space.id, target, lambda row: mirror.sync(db, row), network, seen, "100.64.9.200"
    )


async def _tailscale(db: AsyncSession) -> Source:
    return await _overlay(db, "tailscale")


async def _netbird(db: AsyncSession) -> Source:
    return await _overlay(db, "netbird")


SOURCES = [
    _docker,
    _kubernetes,
    _proxmox_bridge,
    _proxmox_vnet,
    _unifi,
    _opnsense,
    _cloud,
    _fortinet,
    _panos,
    _meraki,
    _tailscale,
    _netbird,
]


class Person:
    """Somebody at the console, signed in as a superadmin."""

    def __init__(self, http: AsyncClient, headers: dict[str, str]) -> None:
        self.http, self.headers = http, headers

    async def _ask(self, method: str, path: str, expect: int, **json: Any) -> Any:
        answer = await self.http.request(
            method, f"/api/v1{path}", headers=self.headers, json=json or None
        )
        assert answer.status_code == expect, answer.text
        return answer.json() if answer.content else None

    async def reserves(self, subnet_id: uuid.UUID, address: str) -> None:
        body = {"address": address, "hostname": "mine", "status": "reserved"}
        await self._ask("POST", f"/ipam/subnets/{subnet_id}/addresses", 201, **body)

    async def makes_block(
        self, space_id: uuid.UUID, network: str, parent: uuid.UUID | None = None
    ) -> uuid.UUID:
        body = {"space_id": str(space_id), "network": network, "name": f"by hand {network}"}
        if parent is not None:
            body["parent_block_id"] = str(parent)
        return uuid.UUID((await self._ask("POST", "/ipam/blocks", 201, **body))["id"])

    async def makes(
        self, space_id: uuid.UUID, network: str, block: uuid.UUID | None = None
    ) -> uuid.UUID:
        """A subnet, in a block of its own size where ``block`` is not given."""
        body = {"space_id": str(space_id), "network": network}
        body["block_id"] = str(block or await self.makes_block(space_id, network))
        return uuid.UUID((await self._ask("POST", "/ipam/subnets", 201, **body))["id"])

    async def deletes(self, row_id: uuid.UUID, kind: str = "subnet") -> None:
        await self._ask("DELETE", f"/ipam/{kind.removeprefix('ip_')}s/{row_id}?force=true", 204)

    async def restores(self, row_id: uuid.UUID, kind: str = "subnet", expect: int = 200) -> Any:
        return await self._ask("POST", f"/admin/trash/{kind}/{row_id}/restore", expect)

    async def deletes_for_good(self, row_id: uuid.UUID, kind: str = "subnet") -> None:
        await self._ask("DELETE", f"/admin/trash/{kind}/{row_id}", 204)


@pytest.fixture
async def person(client: AsyncClient, db_session: AsyncSession) -> Person:
    return Person(client, await _headers(db_session))


async def _blocks(db: AsyncSession, space_id: uuid.UUID) -> dict[str, uuid.UUID]:
    rows = await db.execute(select(IPBlock.network, IPBlock.id).where(IPBlock.space_id == space_id))
    return {str(network): row_id for network, row_id in rows}


async def _addresses(db: AsyncSession, space_id: uuid.UUID) -> dict[str, uuid.UUID]:
    rows = await db.execute(
        select(IPAddress.address, IPAddress.id)
        .join(Subnet, Subnet.id == IPAddress.subnet_id)
        .where(Subnet.space_id == space_id)
    )
    return {str(address): row_id for address, row_id in rows}


# ── Every mirror ──────────────────────────────────────────────────────


@pytest.mark.parametrize("make", SOURCES, ids=lambda make: make.__name__.strip("_"))
@pytest.mark.asyncio
async def test_a_mirrored_subnet_comes_back_from_the_trash(
    db_session: AsyncSession, person: Person, make: Callable[[AsyncSession], Awaitable[Source]]
) -> None:
    db = db_session
    source = await make(db)
    await db.commit()
    assert await source.sync() == []
    others = await _subnets(db, source.space_id)
    subnet = others.pop(source.network)
    sid, name = subnet.id, subnet.name
    await person.reserves(sid, source.mine)
    blocks, before = await _blocks(db, source.space_id), await _addresses(db, source.space_id)
    assert {source.seen, source.mine} <= set(before)

    await person.deletes(sid)
    left = await _addresses(db, source.space_id)
    for _ in range(2):
        [said] = await source.sync()
        assert said.startswith(f'{source.network} ("{name}") is{SAID}that network out. ')
        assert set(await _subnets(db, source.space_id)) == set(others)
        assert await _blocks(db, source.space_id) == blocks
        assert await _addresses(db, source.space_id) == left

    await person.restores(sid)
    for _ in range(2):
        assert await source.sync() == []
        now = await _subnets(db, source.space_id)
        assert set(now) == {source.network, *others} and now[source.network].id == sid
        assert await _blocks(db, source.space_id) == blocks
        addresses = await _addresses(db, source.space_id)
        assert set(addresses) == set(before) and addresses[source.mine] == before[source.mine]

    # The other way out.
    await person.deletes(sid)
    assert len(await source.sync()) == 1
    await person.deletes_for_good(sid)
    assert await source.sync() == []
    now = await _subnets(db, source.space_id)
    assert set(now) == {source.network, *others} and now[source.network].id != sid
    assert await _blocks(db, source.space_id) == blocks
    assert (await _row(db, source.space_id, source.seen)).subnet_id == now[source.network].id
    assert source.mine not in await _addresses(db, source.space_id)


@pytest.mark.parametrize("notes", [True, False], ids=["with notes", "without"])
@pytest.mark.parametrize("make", SOURCES, ids=lambda make: make.__name__.strip("_"))
@pytest.mark.asyncio
async def test_a_restore_while_a_sync_runs(
    db_session: AsyncSession,
    person: Person,
    monkeypatch: pytest.MonkeyPatch,
    make: Callable[[AsyncSession], Awaitable[Source]],
    notes: bool,
) -> None:
    """The sync has left the network out by then. It keeps the subnet all the same, and
    what is in it: it looked like one whose network had left the source."""
    db = db_session
    source = await make(db)
    await db.commit()
    await source.sync()
    sid = (await _subnets(db, source.space_id))[source.network].id
    if notes:
        await person.reserves(sid, source.mine)
    await person.deletes(sid)
    real, restored = lock_order.claim_mirror_subnets, []

    async def after_the_look(*args: Any, **kwargs: Any) -> Any:
        if not restored:
            async with conftest._TestSessionLocal() as other:
                subnet = await other.get(Subnet, sid, execution_options={"include_deleted": True})
                assert subnet is not None and subnet.deletion_batch_id is not None
                await restore_batch(other, subnet.deletion_batch_id)
                await other.commit()
                restored.append(await _addresses(other, source.space_id))
        return await real(*args, **kwargs)

    with monkeypatch.context() as patched:
        patched.setattr(lock_order, "claim_mirror_subnets", after_the_look)
        assert (await source.run(await source.read())).ok and restored
    for _ in range(2):
        db.expire_all()
        now = (await _subnets(db, source.space_id))[source.network]
        assert now.id == sid and owning_integration(now)
        assert restored[0].items() <= (await _addresses(db, source.space_id)).items()
        assert await source.sync() == []


def test_no_mirror_goes_around_it() -> None:
    """Only ``networks_to_mirror`` calls ``claim_mirror_subnets``, and every
    integration that makes a subnet calls ``networks_to_mirror``."""
    services = Path(lock_order.__file__).parent
    calls: dict[str, set[str]] = {}
    for path in services.rglob("*.py"):
        found = {
            node.func.id
            for node in ast.walk(ast.parse(path.read_text()))
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        for name in found & {"claim_mirror_subnets", "networks_to_mirror", "Subnet"}:
            calls.setdefault(name, set()).add(str(path.relative_to(services)))
    assert calls["claim_mirror_subnets"] == {"integration_ownership.py"}
    mirrors = {f for f in calls["Subnet"] if f.endswith("/reconcile.py")} | {"firewall_mirror.py"}
    assert calls["networks_to_mirror"] == mirrors and len(mirrors) == 9


# ── Which subnet keeps a network out ──────────────────────────────────


@pytest.mark.asyncio
async def test_a_subnet_made_by_hand(db_session: AsyncSession, person: Person) -> None:
    """Another IP space has one at the same network, which stops no Restore here."""
    db = db_session
    source, other = await _unifi(db), await _unifi(db)
    sid = await person.makes(source.space_id, NET)
    await person.makes(other.space_id, NET)
    await source.sync()
    assert (await _row(db, source.space_id, SEEN)).subnet_id == sid
    await person.deletes(sid)
    assert len(await source.sync()) == 1
    await person.restores(sid)
    assert await source.sync() == []
    subnets = await _subnets(db, source.space_id)
    assert list(subnets) == [NET] and subnets[NET].unifi_controller_id is None


@pytest.mark.parametrize("size", ["23", "25"])
@pytest.mark.asyncio
async def test_a_network_that_changed_its_size_meanwhile(
    db_session: AsyncSession, person: Person, size: str
) -> None:
    """After the Restore the next sync follows it as ever (#6830): a larger one is
    resized to, and of a smaller one it says what to do."""
    db = db_session
    m = await Unifi.make(db)
    await _lan(db, m, "24")
    sid = (await _subnets(db, m.space_id))[NET].id
    await person.reserves(sid, MINE)
    await person.deletes(sid)

    for _ in range(2):
        [said] = (await _lan(db, m, size)).warnings
        assert said.startswith(f'{NET} ("lan") is{SAID}')
        assert await _subnets(db, m.space_id) == {}
    await person.restores(sid)
    warnings = (await _lan(db, m, size)).warnings
    subnets = await _subnets(db, m.space_id)
    assert {row.id for row in subnets.values()} == {sid}
    assert not any("Trash" in warning for warning in warnings)
    assert set(subnets) == ({"172.30.30.0/23"} if size == "23" else {NET})
    assert set(await _addresses(db, m.space_id)) >= {SEEN, MINE}


@pytest.mark.asyncio
async def test_the_halves_of_a_network_wait_for_its_subnet(
    db_session: AsyncSession, person: Person
) -> None:
    db = db_session
    m = await Unifi.make(db)
    await _lan(db, m, "24")
    sid = (await _subnets(db, m.space_id))[NET].id
    await person.deletes(sid)
    [said] = (await _lan(db, m, "25", "25")).warnings
    assert said.count(NET) == 1 and await _subnets(db, m.space_id) == {}
    await person.deletes_for_good(sid)
    assert (await _lan(db, m, "25", "25")).warnings == []
    assert set(await _subnets(db, m.space_id)) == {"172.30.30.0/25", "172.30.30.128/25"}


@pytest.mark.parametrize("notes", [True, False], ids=["with notes", "without"])
@pytest.mark.asyncio
async def test_a_network_can_grow_over_one_in_the_trash(
    db_session: AsyncSession, person: Person, notes: bool
) -> None:
    """It has a subnet that is not in the Trash, which follows it as ever (#6830)."""
    db = db_session
    m = await Unifi.make(db)
    both = {"lan": (f"{GATEWAY}/24", None), "guest": ("172.30.31.1/24", None)}
    await m.sync(db, both, [SEEN])
    lan, guest = [(await _subnets(db, m.space_id))[n].id for n in (NET, "172.30.31.0/24")]
    if notes:
        await person.reserves(lan, MINE)
    await person.deletes(guest)
    warnings = (await _lan(db, m, "23")).warnings
    assert not any("Trash" in warning for warning in warnings)
    subnets = await _subnets(db, m.space_id)
    assert set(subnets) == {"172.30.30.0/23"}
    assert not notes or subnets["172.30.30.0/23"].id == lan
    assert set(await _addresses(db, m.space_id)) == {GATEWAY, SEEN, *([MINE] if notes else [])}


@pytest.mark.asyncio
async def test_only_what_a_sync_had_asked_for_goes_on(
    db_session: AsyncSession, person: Person
) -> None:
    """The warning of #6830 asks for the delete of one subnet for one new network of
    one integration."""
    db = db_session
    m, other = await Unifi.make(db), await Unifi.make(db)
    iot = "172.30.30.64/26"
    networks = {"lan": (f"{GATEWAY}/24", None), "iot": ("172.30.30.65/26", None)}
    await m.sync(db, networks, [SEEN])
    await _lan(db, other, "24")
    lan, nested = [(await _subnets(db, m.space_id))[n].id for n in (NET, iot)]
    await person.reserves(lan, MINE)
    await person.deletes(nested)
    [asks] = (await _lan(db, m, "25")).warnings
    assert "delete it" in asks and "Trash" not in asks
    await person.deletes(lan)
    await person.deletes((await _subnets(db, other.space_id))[NET].id)

    # The subnet of another integration, which had not asked.
    [said] = (await _lan(db, other, "25")).warnings
    assert said.startswith(f'{NET} ("lan") is{SAID}')
    # Another subnet, and after it another network.
    [said] = (await _lan(db, m, "25")).warnings
    assert said.startswith(f'{iot} ("iot") is{SAID}')
    await person.deletes_for_good(nested)
    [said] = (await _lan(db, m, "26")).warnings
    assert said.startswith(f'{NET} ("lan") is{SAID}')
    assert await _subnets(db, m.space_id) == {}
    # What it had asked for.
    assert (await _lan(db, m, "25")).warnings == []
    assert set(await _subnets(db, m.space_id)) == {"172.30.30.0/25"}


@pytest.mark.asyncio
async def test_a_subnet_that_cannot_be_restored_keeps_nothing_out(
    db_session: AsyncSession, person: Person
) -> None:
    """Somebody made one at the network by hand after the delete, or an earlier
    version's sync did."""
    db = db_session
    source = await _unifi(db)
    await source.sync()
    first = (await _subnets(db, source.space_id))[NET].id
    await person.deletes(first)
    (block,) = (await _blocks(db, source.space_id)).values()
    second = await person.makes(source.space_id, NET, block)
    await person.restores(first, expect=409)
    assert await source.sync() == []
    assert (await _row(db, source.space_id, SEEN)).subnet_id == second
    # Of two in the Trash the one deleted last is the one to restore. It has no name.
    await person.deletes(second)
    [said] = await source.sync()
    assert said.startswith(f"{NET} is{SAID}")
    # That is also the way out for the first one.
    await person.restores(first)
    assert await source.sync() == []
    assert (await _row(db, source.space_id, SEEN)).subnet_id == first


@pytest.mark.asyncio
async def test_a_subnet_at_a_part_of_it_stops_the_restore_as_well(
    db_session: AsyncSession, person: Person
) -> None:
    db = db_session
    source = await _unifi(db)
    await source.sync()
    sid = (await _subnets(db, source.space_id))[NET].id
    await person.deletes(sid)
    (block,) = (await _blocks(db, source.space_id)).values()
    await person.makes(source.space_id, "172.30.30.0/26", block)
    await person.restores(sid, expect=409)
    assert await source.sync() == []
    assert set(await _subnets(db, source.space_id)) == {NET, "172.30.30.0/26"}


@pytest.mark.asyncio
async def test_what_is_in_the_trash_elsewhere_keeps_nothing_out(
    db_session: AsyncSession, person: Person
) -> None:
    """The same network of another IP space, with its VPC's block, and in this one
    another network and a subnet made by hand for only a part of the network."""
    db = db_session
    source, other = await _cloud(db), await _unifi(db)
    await db.commit()
    vpc = await person.makes_block(other.space_id, VPC)
    await person.makes(other.space_id, NET, vpc)
    await person.deletes(vpc, "ip_block")
    for network in ("172.31.0.0/24", "172.30.30.64/26"):
        await person.deletes(await person.makes(source.space_id, network))
    assert await source.sync() == []
    assert list(await _subnets(db, source.space_id)) == [NET]
    assert VPC in await _blocks(db, source.space_id)


@pytest.mark.parametrize("by_hand", [False, True], ids=["mirrored", "by hand"])
@pytest.mark.asyncio
async def test_a_wider_network_waits_too(
    db_session: AsyncSession, person: Person, by_hand: bool
) -> None:
    """New at the source meanwhile, it would stop the Restore as well. What else is in
    its range: another network of the source, and a subnet the source does not have."""
    db = db_session
    m = await Unifi.make(db)
    await db.commit()
    networks = {"lan": (f"{GATEWAY}/24", None), "other": ("172.30.40.1/24", None)}
    rest = {"172.30.40.0/24", "172.30.50.0/24"}

    async def sync() -> list[str]:
        m.controller = await db.get(UnifiController, m.id, populate_existing=True)
        return [w for w in (await m.sync(db, networks, [SEEN])).warnings if "Trash" in w]

    await person.makes(m.space_id, "172.30.50.0/24")
    if by_hand:
        await person.makes(m.space_id, NET)
    await sync()
    sid = (await _subnets(db, m.space_id))[NET].id
    await person.deletes(sid)
    networks["all"] = ("172.30.0.1/16", None)
    [said] = await sync()
    assert f"{SAID}that network out, and {VPC} over the same range. " in said
    assert set(await _subnets(db, m.space_id)) == rest
    await person.restores(sid)
    assert await sync() == []
    subnets = await _subnets(db, m.space_id)
    assert set(subnets) == {NET, VPC, *rest} and subnets[NET].id == sid


@pytest.mark.asyncio
async def test_the_names_of_the_machines_in_it(
    client: AsyncClient, db_session: AsyncSession, person: Person
) -> None:
    """The Restore publishes them again (#1906), and the sync after it the name of a
    machine that was stopped when the subnet went (#7045)."""
    site = await Site(client, db_session).open()
    await site.publish(APP1, APP2)
    before = await site.names(APP1, APP2)
    site.pve.stopped = {"app-1"}
    await site.sync()
    lan = (await _rows(db_session, site.node))[APP2].subnet_id
    await person.deletes(lan)
    site.pve.stopped = set()
    await site.sync()
    assert await site.names(APP1, APP2) == set()
    await person.restores(lan)
    await site.sync()
    assert await site.names(APP1, APP2) == before != set()


# ── Its blocks ────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_the_private_block_goes_with_everything_in_it(
    db_session: AsyncSession, person: Person
) -> None:
    db = db_session
    source = await _docker(db)
    await db.commit()
    await source.sync()
    before = await _addresses(db, source.space_id), await _blocks(db, source.space_id)
    (block,) = before[1].values()
    await person.deletes(block, "ip_block")
    assert len(await source.sync()) == 1
    assert await _blocks(db, source.space_id) == {}
    await person.restores(block, "ip_block")
    assert await source.sync() == []
    assert (await _addresses(db, source.space_id), await _blocks(db, source.space_id)) == before


@pytest.mark.parametrize("nested", [False, True], ids=["in it", "in a block inside it"])
@pytest.mark.asyncio
async def test_a_vpc_goes_with_its_subnets(
    db_session: AsyncSession, person: Person, nested: bool
) -> None:
    """A cloud's mirror makes the VPC's block whether it has subnets or not."""
    db = db_session
    other = "172.30.40.0/24"
    source = await _cloud(db, NET, other)
    await db.commit()
    if nested:
        outer = await person.makes_block(source.space_id, VPC)
        await person.makes_block(source.space_id, "172.30.0.0/18", outer)
    await source.sync()
    before = await _addresses(db, source.space_id), await _blocks(db, source.space_id)
    block = before[1][VPC]
    assert len(before[1]) == (2 if nested else 1)
    await person.deletes(block, "ip_block")
    [said] = await source.sync()
    assert said.startswith(f'{NET} ("aws:app {NET}"), {other} ("aws:app {other}") are{SAID}')
    assert await _blocks(db, source.space_id) == {}
    await person.restores(block, "ip_block")
    assert await source.sync() == []
    assert (await _addresses(db, source.space_id), await _blocks(db, source.space_id)) == before


@pytest.mark.asyncio
async def test_a_vpc_block_with_nothing_to_restore_is_made_again(
    db_session: AsyncSession, person: Person
) -> None:
    """Its subnet's network has a live subnet made by hand by then. One that can be
    restored went with a block of another IP space."""
    db = db_session
    source, other = await _cloud(db), await _unifi(db)
    await db.commit()
    elsewhere = await person.makes_block(other.space_id, VPC)
    await person.makes(other.space_id, NET, elsewhere)
    await person.deletes(elsewhere, "ip_block")
    await source.sync()
    await person.deletes((await _blocks(db, source.space_id))[VPC], "ip_block")
    by_hand = await person.makes(source.space_id, NET)
    assert await source.sync() == []
    assert set(await _blocks(db, source.space_id)) == {VPC, NET}
    assert (await _row(db, source.space_id, SEEN)).subnet_id == by_hand


def _reports(source: Source, monkeypatch: pytest.MonkeyPatch, *cidrs: str) -> None:
    """From now on the Docker host, or the VPC, has these networks."""
    networks = [(cidr, cidr, str(ipaddress.ip_network(cidr)[1])) for cidr in cidrs]
    engine = docker_t._engine(networks, [("web", cidrs[0], SEEN)])
    fake = cloud_t._FakeConnector(inventory=_vpc(*cidrs))
    reconcile: Any = reconcile_host if isinstance(source.target, DockerHost) else reconcile_endpoint

    async def run(target: Any) -> Any:
        with docker_t._patch_client(engine), cloud_t._patch_connector(fake):
            return await reconcile(source.db, target)

    monkeypatch.setattr(source, "run", run)


@pytest.mark.parametrize("make", SOURCES, ids=lambda make: make.__name__.strip("_"))
@pytest.mark.asyncio
async def test_a_new_network_waits_for_its_block(
    db_session: AsyncSession, person: Person, make: Callable[[AsyncSession], Awaitable[Source]]
) -> None:
    """The block is in the Trash with another subnet in it, and an empty block for the
    network itself. The mirror would make a new one for the network, and that would
    stop the Restore of all three."""
    db = db_session
    source = await make(db)
    await db.commit()
    wide = str(
        ipaddress.ip_network(source.network).supernet(
            new_prefix=12 if "/24" in source.network else 8
        )
    )
    block = await person.makes_block(source.space_id, wide)
    inside = f"{wide.split('.')[0]}.17.0.0/24"
    other = await person.makes(source.space_id, inside, block)
    await person.makes_block(source.space_id, source.network, block)
    await person.deletes(block, "ip_block")
    for _ in range(2):
        [said] = await source.sync()
        assert said.startswith(
            f'Block {wide} ("by hand {wide}") is{SAID}the new network {source.network} out'
        )
        assert source.network not in await _subnets(db, source.space_id)
        assert wide not in await _blocks(db, source.space_id)
    await person.restores(block, "ip_block")
    assert await source.sync() == []
    subnets = await _subnets(db, source.space_id)
    assert {source.network, inside} <= set(subnets) and subnets[inside].id == other
    assert (await _blocks(db, source.space_id))[wide] == block


@pytest.mark.parametrize("gone", ["the block", "its subnet"])
@pytest.mark.parametrize("make", [_docker, _cloud], ids=["private", "vpc"])
@pytest.mark.asyncio
async def test_the_block_is_made_again_once_nothing_in_it_can_be_restored(
    db_session: AsyncSession,
    person: Person,
    monkeypatch: pytest.MonkeyPatch,
    make: Callable[[AsyncSession], Awaitable[Source]],
    gone: str,
) -> None:
    """One block, with the network that had waited in it as well. A VPC had two then,
    one beside the other, for good."""
    db = db_session
    source = await make(db)
    await db.commit()
    await source.sync()
    before = await _blocks(db, source.space_id)
    ((wide, block),) = before.items()
    lan = (await _subnets(db, source.space_id))[NET].id
    await person.deletes(block, "ip_block")

    new = "172.30.40.0/24"
    _reports(source, monkeypatch, NET, new)
    [said] = await source.sync()
    assert said.startswith(f'{NET} ("') and said.count(SAID) == 2
    assert f'Block {wide} ("' in said and f"{SAID}the new network {new} out" in said
    assert await _blocks(db, source.space_id) == {} == await _subnets(db, source.space_id)

    if gone == "the block":
        await person.deletes_for_good(block, "ip_block")
    else:
        await person.deletes_for_good(lan)
    for _ in range(2):
        assert await source.sync() == []
        assert list(await _blocks(db, source.space_id)) == [wide]
        assert set(await _subnets(db, source.space_id)) == {NET, new}
    # And that one can be deleted and restored like the first.
    again = (await _blocks(db, source.space_id))[wide]
    await person.deletes(again, "ip_block")
    assert len(await source.sync()) == 1
    await person.restores(again, "ip_block")
    assert await source.sync() == []
    assert set(await _subnets(db, source.space_id)) == {NET, new}


@pytest.mark.asyncio
async def test_a_new_network_goes_into_a_live_block_around_it(
    db_session: AsyncSession, person: Person
) -> None:
    """Then nothing stops the Restore of the one in the Trash."""
    db = db_session
    source = await _docker(db)
    await db.commit()
    outer = await person.makes_block(source.space_id, PRIVATE)
    lab = await person.makes_block(source.space_id, VPC, outer)
    other = await person.makes(source.space_id, "172.30.40.0/24", lab)
    await person.deletes(lab, "ip_block")
    assert await source.sync() == []
    subnets = await _subnets(db, source.space_id)
    assert list(subnets) == [NET] and subnets[NET].block_id == outer
    await person.restores(lab, "ip_block")
    assert await source.sync() == []
    assert (await _subnets(db, source.space_id))["172.30.40.0/24"].id == other
    assert await _blocks(db, source.space_id) == {PRIVATE: outer, VPC: lab}


@pytest.mark.parametrize("case", ["empty", "of a live block", "mirrored", "has grown"])
@pytest.mark.asyncio
async def test_a_block_in_the_trash_that_keeps_nothing_out(
    db_session: AsyncSession, person: Person, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """Nothing can be restored with it: it had no subnet, or one that a live block had.
    Or no network is new: its subnet, in that live block, is mirrored on, and so is the
    size it has at the source by now."""
    db = db_session
    source = await _docker(db)
    await db.commit()
    by_hand = await person.makes_block(source.space_id, NET if case == "has grown" else VPC)
    await source.sync()
    if PRIVATE not in await _blocks(db, source.space_id):  # as up to #7324
        db.add(IPBlock(space_id=source.space_id, network=PRIVATE, name=f"Private {PRIVATE}"))
        await db.commit()
    private = (await _blocks(db, source.space_id))[PRIVATE]
    first = (await _subnets(db, source.space_id))[NET]
    assert first.block_id == by_hand
    networks = [NET, "172.20.0.0/24"]
    if case == "of a live block":
        await person.deletes(await person.makes(source.space_id, "172.30.40.0/24", by_hand))
    elif case != "empty":
        await person.makes(source.space_id, "172.21.0.0/24", private)
        networks = [NET] if case == "mirrored" else ["172.30.30.0/23"]
    await person.deletes(private, "ip_block")
    _reports(source, monkeypatch, *networks)
    for _ in range(2):
        assert await source.sync() == []
        subnets = await _subnets(db, source.space_id)
        assert set(subnets) == set(networks)
        assert case == "has grown" or subnets[NET].id == first.id
        assert (await _row(db, source.space_id, SEEN)).subnet_id == subnets[networks[0]].id


# ── What the page says, and what it costs ─────────────────────────────


@pytest.mark.asyncio
async def test_the_two_networks_of_a_tailnet(db_session: AsyncSession, person: Person) -> None:
    """They are looked at one by one, and the page names both."""
    db = db_session
    source = await _tailscale(db)
    await db.commit()
    await source.sync()
    subnets = await _subnets(db, source.space_id)
    assert len(subnets) == 2
    for subnet_id in [row.id for row in subnets.values()]:
        await person.deletes(subnet_id)
    warnings = (await source.run(await source.read())).warnings
    page = (await source.read()).last_sync_error
    assert len([w for w in warnings if SAID in w]) == 2 and page.count(SAID) == 1
    assert all(network in page for network in subnets) and " are in the Trash" in page


@pytest.mark.asyncio
async def test_several_networks_are_one_sentence(db_session: AsyncSession, person: Person) -> None:
    db = db_session
    networks = [f"172.30.{n}.0/24" for n in range(30, 35)]
    source = await _cloud(db, *networks)
    await db.commit()
    await source.sync()
    subnets = await _subnets(db, source.space_id)
    for network in networks:
        await person.deletes(subnets[network].id)
    [said] = await source.sync()
    assert said.startswith('172.30.30.0/24 ("aws:app 172.30.30.0/24"), ')
    assert f" and 2 more are{SAID}those networks out. Restore each subnet (" in said
    await person.restores(subnets[NET].id)
    [said] = await source.sync()
    assert NET not in said and " and 1 more are" in said
    assert list(await _subnets(db, source.space_id)) == [NET]


@pytest.mark.asyncio
async def test_it_stands_beside_what_else_went_wrong(
    db_session: AsyncSession, person: Person, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A region that could not be read, and then a sync that fails."""
    db = db_session
    source = await _cloud(db)
    await db.commit()
    await source.sync()
    await person.deletes((await _subnets(db, source.space_id))[NET].id)
    fake = cloud_t._FakeConnector(inventory=_vpc(NET, failed="eu-west-1: no answer"))
    with cloud_t._patch_connector(fake):
        await reconcile_endpoint(db, await source.read())
    error = (await source.read()).last_sync_error
    first, _, then = error.partition(f' {NET} ("aws:app {NET}")')
    assert "eu-west-1: no answer" in first and then.startswith(f" is{SAID}that network out. ")

    def stops(*_: Any, **__: Any) -> None:
        raise RuntimeError("stops")

    monkeypatch.setattr("app.services.cloud.reconcile._apply_addresses", stops)
    with cloud_t._patch_connector(fake), pytest.raises(RuntimeError):
        await reconcile_endpoint(db, await source.read())
    await db.rollback()
    (await source.read()).last_sync_error = "stops"
    await db.commit()
    assert (await source.read()).last_sync_error == "stops"


@pytest.mark.asyncio
async def test_a_savepoint_is_not_the_end_of_the_sync(
    db_session: AsyncSession, person: Person
) -> None:
    db = db_session
    source = await _unifi(db)
    await source.sync()
    await person.deletes((await _subnets(db, source.space_id))[NET].id)
    controller = await source.read()
    warnings: list[str] = []
    left = await networks_to_mirror(
        db, "unifi_controller_id", source.id, source.space_id, [NET], str, warnings
    )
    async with db.begin_nested():
        db.add(IPSpace(name=f"other-{uuid.uuid4().hex[:6]}", description=""))
    controller.last_sync_error = None
    await db.commit()
    assert left == [] and warnings == [(await source.read()).last_sync_error]


@pytest.mark.asyncio
async def test_a_network_that_waits_takes_no_lock_and_asks_little(
    db_session: AsyncSession, person: Person
) -> None:
    """It can wait for weeks: people go on making subnets in the space meanwhile."""
    db = db_session
    source = await _unifi(db)
    asked: list[int] = []
    statements: list[str] = []

    def note(_c: Any, _cur: Any, statement: str, *_: Any) -> None:
        statements.append(statement)

    event.listen(conftest._test_engine.sync_engine, "before_cursor_execute", note)
    try:
        for step in ("new", "mirrored", "in the Trash"):
            if step == "in the Trash":
                await person.deletes((await _subnets(db, source.space_id))[NET].id)
            statements.clear()
            await source.sync()
            asked.append(len(statements))
    finally:
        event.remove(conftest._test_engine.sync_engine, "before_cursor_execute", note)
    assert asked[2] <= asked[1] + 2, asked

    async with conftest._TestSessionLocal() as other:
        await lock_order.lock_ipam_restructure(other, space_ids=[source.space_id], write_lock=True)
        [said] = (await source.run(await source.read())).warnings
        assert SAID in said
        await other.rollback()
