"""A mirrored network that changes size never ends as two live subnets (#6830).

A mirror knows a network by its CIDR, so a /24 made a /23 at its source was
"one gone and one new": the old subnet was kept for what an operator had
written into it (#3532) and the new one was made over it, and each then
offered addresses the other had in use. Every mirror now asks
``integration_ownership.follow_resized_networks`` first. Driven through each
mirror's own reconcile function with its client stubbed.
"""

from __future__ import annotations

import ipaddress
import uuid
from datetime import UTC, datetime
from itertools import combinations
from typing import Any
from unittest.mock import patch

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_wake import dhcp_server_channel
from app.models.audit import AuditLog
from app.models.dhcp import DHCPPool, DHCPScope, DHCPServer, DHCPServerGroup
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.unifi import UnifiController
from app.services import lock_order
from app.services.cloud.base import CloudInventory, CloudNetwork, CloudSubnet
from app.services.cloud.reconcile import reconcile_endpoint
from app.services.docker.reconcile import reconcile_host
from app.services.fortinet.client import _FortiInterface
from app.services.fortinet.reconcile import reconcile_firewall as fortinet_reconcile
from app.services.integration_ownership import RELEASE_AUDIT_ACTION
from app.services.kubernetes.reconcile import reconcile_cluster
from app.services.meraki.client import _MerakiNetwork, _MerakiVlan
from app.services.meraki.reconcile import reconcile_org
from app.services.opnsense.reconcile import reconcile_router
from app.services.panos.client import _PANInterface
from app.services.panos.reconcile import reconcile_firewall as panos_reconcile
from app.services.proxmox.client import _ProxmoxNetworkIface, _ProxmoxNicDef
from app.services.proxmox.reconcile import reconcile_node
from app.services.unifi.client import _UnifiClient, _UnifiNetwork
from app.services.unifi.reconcile import reconcile_controller
from tests import conftest
from tests import test_cloud_reconcile as cloud_t
from tests import test_docker_reconcile as docker_t
from tests import test_fortinet_reconcile as forti_t
from tests import test_kubernetes_reconcile as k8s_t
from tests import test_meraki_reconcile as meraki_t
from tests import test_opnsense_reconcile as opn_t
from tests import test_panos_reconcile as panos_t
from tests import test_proxmox_reconcile as pve_t
from tests.test_mirror_kept_subnet_2790 import _UnifiFake
from tests.test_tailscale_token_expiry_2138 import _headers

# ── UniFi ─────────────────────────────────────────────────────────────


class Unifi:
    """One controller. ``sync`` takes ``{network name: (gateway/prefix, tag)}``
    and the client addresses."""

    def __init__(self, space: IPSpace, controller: UnifiController) -> None:
        self.space_id, self.controller = space.id, controller
        self.id = controller.id

    @classmethod
    async def make(cls, db: AsyncSession) -> Unifi:
        space = IPSpace(name=f"unifi-{uuid.uuid4().hex[:6]}", description="")
        db.add(space)
        await db.flush()
        controller = UnifiController(
            name=f"c-{uuid.uuid4().hex[:6]}", host="192.0.2.10", ipam_space_id=space.id
        )
        db.add(controller)
        await db.commit()
        return cls(space, controller)

    async def sync(
        self,
        db: AsyncSession,
        networks: dict[str, tuple[str, int | None]],
        clients: list[str] | None = None,
    ) -> Any:
        nets = [
            _UnifiNetwork(
                network_id=f"net-{name}",
                name=name,
                purpose="corporate",
                enabled=True,
                ip_subnet=ip_subnet,
                vlan=tag,
                domain_name=None,
                dhcpd_enabled=False,
                dhcpd_start=None,
                dhcpd_stop=None,
                dhcpd_leasetime=None,
            )
            for name, (ip_subnet, tag) in networks.items()
        ]
        seen = [
            _UnifiClient(
                mac=f"02:00:00:00:{n // 256:02x}:{n % 256:02x}",
                ip=ip,
                hostname=f"client-{ip.replace('.', '-')}",
                name=None,
                network_id=None,
                oui=None,
                fixed_ip=False,
                is_wired=True,
                is_vpn=False,
                is_guest=False,
                last_seen=None,
            )
            for n, ip in enumerate(clients or [])
        ]
        fake = _UnifiFake(nets, seen)
        await db.refresh(self.controller)
        with patch("app.services.unifi.reconcile.UnifiClient", side_effect=lambda *_a, **_k: fake):
            summary = await reconcile_controller(db, self.controller)
        assert summary.ok, summary.error
        return summary


async def _subnets(db: AsyncSession, space_id: uuid.UUID) -> dict[str, Subnet]:
    db.expire_all()
    rows = (await db.execute(select(Subnet).where(Subnet.space_id == space_id))).scalars().all()
    return {str(s.network): s for s in rows}


async def _no_overlap(db: AsyncSession, space_id: uuid.UUID) -> None:
    nets = [ipaddress.ip_network(n) for n in await _subnets(db, space_id)]
    clashes = [(str(a), str(b)) for a, b in combinations(nets, 2) if a.overlaps(b)]
    assert not clashes, f"live subnets overlap: {clashes}"


async def _row(db: AsyncSession, space_id: uuid.UUID, address: str) -> IPAddress:
    return (
        await db.execute(
            select(IPAddress)
            .join(Subnet, Subnet.id == IPAddress.subnet_id)
            .where(Subnet.space_id == space_id, IPAddress.address == address)
        )
    ).scalar_one()


async def _note(db: AsyncSession, space_id: uuid.UUID, address: str, text: str) -> None:
    row = await _row(db, space_id, address)
    row.description = text
    row.user_modified_at = datetime.now(UTC)
    await db.commit()


async def _scope(db: AsyncSession, subnet_id: uuid.UUID) -> uuid.UUID:
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=subnet_id, name="op", address_family="ipv4")
    db.add(scope)
    await db.flush()
    db.add(
        DHCPPool(
            scope_id=scope.id,
            start_ip="192.168.30.100",
            end_ip="192.168.30.200",
            pool_type="dynamic",
        )
    )
    await db.commit()
    return scope.id


async def _warning_rows(db: AsyncSession, target_id: uuid.UUID) -> list[str]:
    rows = (
        await db.execute(
            select(AuditLog).where(
                AuditLog.action == RELEASE_AUDIT_ACTION, AuditLog.resource_id == str(target_id)
            )
        )
    ).scalars()
    return [r.new_value["message"] for r in rows]


SMALL = {"iot": ("192.168.30.1/24", 30)}
LARGE = {"iot": ("192.168.30.1/23", 30)}
CLIENTS = ["192.168.30.2", "192.168.30.3"]


@pytest.mark.asyncio
@pytest.mark.parametrize("written", ["note", "tag", "dhcp_scope"])
async def test_unifi_grown_network_resizes_the_subnet(
    db_session: AsyncSession, client: AsyncClient, written: str
) -> None:
    db = db_session
    headers = await _headers(db)
    m = await Unifi.make(db)
    await m.sync(db, SMALL, CLIENTS)
    before = (await _subnets(db, m.space_id))["192.168.30.0/24"]
    sid = before.id
    scope_id = None
    if written == "note":
        await _note(db, m.space_id, "192.168.30.2", "warranty until 2028")
    elif written == "tag":
        before.tags = {"owner": "facilities"}
        await db.commit()
    else:
        scope_id = await _scope(db, sid)

    summary = await m.sync(db, LARGE, [*CLIENTS, "192.168.31.9"])

    subnets = await _subnets(db, m.space_id)
    assert list(subnets) == ["192.168.30.0/23"]
    grown = subnets["192.168.30.0/23"]
    assert grown.id == sid
    assert grown.unifi_controller_id == m.id
    assert grown.total_ips == 510
    assert (await _row(db, m.space_id, "192.168.31.9")).subnet_id == sid
    if written == "note":
        assert (await _row(db, m.space_id, "192.168.30.2")).description == "warranty until 2028"
    elif written == "tag":
        assert grown.tags == {"owner": "facilities"}
    else:
        assert (await db.get(DHCPScope, scope_id)).subnet_id == sid
    [said] = summary.warnings
    assert "192.168.30.0/24 was resized to 192.168.30.0/23" in said
    assert await _warning_rows(db, m.id) == [said]
    resized = (
        await db.execute(
            select(AuditLog).where(AuditLog.resource_id == str(sid), AuditLog.action == "resize")
        )
    ).scalar_one()
    assert resized.user_id is None
    assert resized.new_value["network"] == "192.168.30.0/23"
    # No address in use is offered as free.
    offered = await client.get(f"/api/v1/ipam/subnets/{sid}/next-ip-preview", headers=headers)
    assert offered.status_code == 200, offered.text
    assert offered.json()["address"] not in {"192.168.30.2", "192.168.30.3", "192.168.31.9"}

    for _ in range(2):
        again = await m.sync(db, LARGE, [*CLIENTS, "192.168.31.9"])
        assert again.subnets_created == again.subnets_deleted == 0
        assert not again.warnings
        assert list(await _subnets(db, m.space_id)) == ["192.168.30.0/23"]
    assert len(await _warning_rows(db, m.id)) == 1


@pytest.mark.asyncio
async def test_unifi_grown_downwards_moves_the_network_address(db_session: AsyncSession) -> None:
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, {"iot": ("192.168.31.1/24", 30)}, ["192.168.31.2"])
    await _note(db, m.space_id, "192.168.31.2", "keep")

    await m.sync(db, {"iot": ("192.168.30.1/23", 30)}, ["192.168.31.2"])

    subnets = await _subnets(db, m.space_id)
    assert list(subnets) == ["192.168.30.0/23"]
    assert str(subnets["192.168.30.0/23"].gateway) == "192.168.30.1"
    assert (await _row(db, m.space_id, "192.168.31.2")).description == "keep"


@pytest.mark.asyncio
async def test_unifi_grown_public_network_leaves_one_wrapper(db_session: AsyncSession) -> None:
    """A range outside the private ones sits in a wrapper block of its own size,
    which cannot hold the larger one."""
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, {"dmz": ("198.19.10.1/24", None)}, ["198.19.10.2"])
    await _note(db, m.space_id, "198.19.10.2", "keep")
    sid = (await _subnets(db, m.space_id))["198.19.10.0/24"].id

    await m.sync(db, {"dmz": ("198.19.10.1/23", None)}, ["198.19.10.2"])

    subnets = await _subnets(db, m.space_id)
    assert list(subnets) == ["198.19.10.0/23"] and subnets["198.19.10.0/23"].id == sid
    blocks = (
        (await db.execute(select(IPBlock).where(IPBlock.space_id == m.space_id))).scalars().all()
    )
    assert [str(b.network) for b in blocks] == ["198.19.10.0/23"]


@pytest.mark.asyncio
@pytest.mark.parametrize("outside", [True, False], ids=["rows-outside", "rows-inside"])
async def test_unifi_shrunk_network_keeps_the_old_subnet(
    db_session: AsyncSession, outside: bool
) -> None:
    db = db_session
    m = await Unifi.make(db)
    addresses = ["192.168.30.2", "192.168.30.200"]
    await m.sync(db, SMALL, addresses)
    await _note(db, m.space_id, addresses[1] if outside else addresses[0], "keep")
    sid = (await _subnets(db, m.space_id))["192.168.30.0/24"].id

    for _ in range(3):
        summary = await m.sync(db, {"iot": ("192.168.30.1/25", 30)}, addresses[:1])
        subnets = await _subnets(db, m.space_id)
        assert list(subnets) == ["192.168.30.0/24"]
        assert subnets["192.168.30.0/24"].id == sid
        assert subnets["192.168.30.0/24"].unifi_controller_id == m.id
        [warning] = [w for w in summary.warnings if "192.168.30.0/25" in w]
        assert "does not make a subnet smaller" in warning
        assert len(await _warning_rows(db, m.id)) == 1
    await _no_overlap(db, m.space_id)


@pytest.mark.asyncio
async def test_unifi_shrunk_untouched_network_follows_as_before(db_session: AsyncSession) -> None:
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, SMALL, ["192.168.30.2"])

    summary = await m.sync(db, {"iot": ("192.168.30.1/25", 30)}, ["192.168.30.2"])

    assert list(await _subnets(db, m.space_id)) == ["192.168.30.0/25"]
    assert not summary.warnings


@pytest.mark.asyncio
async def test_unifi_split_and_join_keep_what_is_there(db_session: AsyncSession) -> None:
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, SMALL, ["192.168.30.2"])
    await _note(db, m.space_id, "192.168.30.2", "keep")
    halves = {"a": ("192.168.30.1/25", 30), "b": ("192.168.30.129/25", 31)}
    for _ in range(3):
        summary = await m.sync(db, halves, ["192.168.30.2", "192.168.30.130"])
        assert list(await _subnets(db, m.space_id)) == ["192.168.30.0/24"]
        [warning] = summary.warnings
        assert "192.168.30.0/25, 192.168.30.128/25" in warning
    assert len(await _warning_rows(db, m.id)) == 1
    # Addresses inside the kept subnet stay mirrored.
    assert (await _row(db, m.space_id, "192.168.30.130")).address is not None

    # Join: two subnets, one of them with a note, become one network. The one
    # with nothing written into it stays too, or its hosts would have nowhere
    # to go.
    j = await Unifi.make(db)
    two = {"a": ("10.5.0.1/24", 5), "b": ("10.5.1.1/24", 6)}
    await j.sync(db, two, ["10.5.0.2", "10.5.1.2"])
    await _note(db, j.space_id, "10.5.0.2", "keep")
    for _ in range(3):
        await j.sync(db, {"a": ("10.5.0.1/23", 5)}, ["10.5.0.2", "10.5.1.2"])
        assert sorted(await _subnets(db, j.space_id)) == ["10.5.0.0/24", "10.5.1.0/24"]
        await _row(db, j.space_id, "10.5.1.2")


@pytest.mark.asyncio
async def test_unifi_source_nesting_is_left_alone(db_session: AsyncSession) -> None:
    db = db_session
    m = await Unifi.make(db)
    nested = {"big": ("10.8.0.1/16", 8), "small": ("10.8.5.1/24", 9)}
    await m.sync(db, nested, ["10.8.5.2"])
    await _note(db, m.space_id, "10.8.5.2", "keep")
    ids = {k: v.id for k, v in (await _subnets(db, m.space_id)).items()}
    assert sorted(ids) == ["10.8.0.0/16", "10.8.5.0/24"]

    summary = await m.sync(db, nested, ["10.8.5.2"])
    assert not summary.warnings
    assert {k: v.id for k, v in (await _subnets(db, m.space_id)).items()} == ids
    # The inner one moves to another range inside the outer one.
    await m.sync(db, {**nested, "small": ("10.8.6.1/24", 9)}, ["10.8.6.2"])
    assert "10.8.6.0/24" in await _subnets(db, m.space_id)


@pytest.mark.asyncio
async def test_unifi_grown_into_an_operators_subnet_is_not_created(
    db_session: AsyncSession,
) -> None:
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, SMALL, ["192.168.30.2"])
    await _note(db, m.space_id, "192.168.30.2", "keep")
    block_id = (await _subnets(db, m.space_id))["192.168.30.0/24"].block_id
    db.add(
        Subnet(
            space_id=m.space_id,
            block_id=block_id,
            network="192.168.31.0/24",
            name="mine",
            total_ips=254,
        )
    )
    await db.commit()

    for _ in range(2):
        summary = await m.sync(db, LARGE, ["192.168.30.2", "192.168.31.7"])
        assert sorted(await _subnets(db, m.space_id)) == ["192.168.30.0/24", "192.168.31.0/24"]
        [warning] = summary.warnings
        assert "192.168.30.0/23" in warning and "192.168.31.0/24" in warning
    await _no_overlap(db, m.space_id)


@pytest.mark.asyncio
async def test_unifi_refused_resize_says_why(db_session: AsyncSession) -> None:
    """An operator's block that is just as large as the old subnet: the resize
    that Tools would refuse is refused here too."""
    db = db_session
    m = await Unifi.make(db)
    db.add(IPBlock(space_id=m.space_id, network="192.168.30.0/24", name="site"))
    await db.commit()
    await m.sync(db, SMALL, ["192.168.30.2"])
    await _note(db, m.space_id, "192.168.30.2", "keep")

    for _ in range(2):
        summary = await m.sync(db, LARGE, ["192.168.30.2", "192.168.31.7"])
        assert list(await _subnets(db, m.space_id)) == ["192.168.30.0/24"]
        [warning] = summary.warnings
        assert "not resized" in warning and "block 192.168.30.0/24" in warning, warning
    assert len(await _warning_rows(db, m.id)) == 1


@pytest.mark.asyncio
async def test_unifi_network_over_a_released_subnet_is_created_with_a_warning(
    db_session: AsyncSession,
) -> None:
    """The network was away for a sync, so its subnet was handed back (as
    1.1.0 and 1.1.1 also did for a resized one), and it comes back larger. The
    kept subnet is nobody's now, so the network is mirrored over it, and the
    sync says so once. A further change of size does the same."""
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, SMALL, ["192.168.30.2"])
    await _note(db, m.space_id, "192.168.30.2", "keep")
    await m.sync(db, {})

    summary = await m.sync(db, LARGE, ["192.168.31.7"])

    assert sorted(await _subnets(db, m.space_id)) == ["192.168.30.0/23", "192.168.30.0/24"]
    [warning] = summary.warnings
    assert "192.168.30.0/23 overlaps subnet(s) 192.168.30.0/24" in warning
    assert "offered twice" in warning
    assert not (await m.sync(db, LARGE, ["192.168.31.7"])).warnings
    assert [w for w in await _warning_rows(db, m.id) if "overlaps" in w] == [warning]

    # Nothing written into the new one: it is replaced, and the warning is new.
    summary = await m.sync(db, {"iot": ("192.168.30.1/22", 30)}, ["192.168.31.7"])
    assert sorted(await _subnets(db, m.space_id)) == ["192.168.28.0/22", "192.168.30.0/24"]
    assert any("192.168.28.0/22 overlaps" in w for w in summary.warnings)


@pytest.mark.asyncio
async def test_a_new_network_over_a_hand_made_subnet_is_created_and_says_so_once(
    db_session: AsyncSession,
) -> None:
    db = db_session
    m = await Unifi.make(db)
    block = IPBlock(space_id=m.space_id, network="10.0.0.0/8", name="site")
    db.add(block)
    await db.flush()
    db.add(
        Subnet(
            space_id=m.space_id,
            block_id=block.id,
            network="10.6.1.0/24",
            name="mine",
            total_ips=254,
        )
    )
    await db.commit()
    wide = {"lab": ("10.6.0.1/23", 6)}

    first = await m.sync(db, wide, ["10.6.0.2"])

    assert sorted(await _subnets(db, m.space_id)) == ["10.6.0.0/23", "10.6.1.0/24"]
    [warning] = first.warnings
    assert "10.6.0.0/23 overlaps subnet(s) 10.6.1.0/24" in warning
    for _ in range(2):
        assert not (await m.sync(db, wide, ["10.6.0.2"])).warnings
    assert len(await _warning_rows(db, m.id)) == 1


@pytest.mark.asyncio
async def test_many_networks_over_one_hand_made_subnet_warn_once(db_session: AsyncSession) -> None:
    db = db_session
    m = await Unifi.make(db)
    block = IPBlock(space_id=m.space_id, network="10.0.0.0/8", name="site")
    db.add(block)
    await db.flush()
    db.add(
        Subnet(
            space_id=m.space_id,
            block_id=block.id,
            network="10.6.0.0/16",
            name="mine",
            total_ips=65534,
        )
    )
    await db.commit()
    nets = {f"n{i}": (f"10.6.{i}.1/24", 100 + i) for i in range(12)}

    summary = await m.sync(db, nets)

    assert len(await _subnets(db, m.space_id)) == 13
    [warning] = summary.warnings
    assert "and 4 more overlaps subnet(s) 10.6.0.0/16" in warning
    assert await _warning_rows(db, m.id) == [warning]


@pytest.mark.asyncio
async def test_untouched_subnet_grows_over_a_hand_made_one_as_before(
    db_session: AsyncSession,
) -> None:
    """Nothing of the operator's on the mirrored subnet: nothing of this
    target's is kept, so the network is followed, with the warning."""
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, SMALL, ["192.168.30.2"])
    block_id = (await _subnets(db, m.space_id))["192.168.30.0/24"].block_id
    db.add(
        Subnet(
            space_id=m.space_id,
            block_id=block_id,
            network="192.168.31.0/24",
            name="mine",
            total_ips=254,
        )
    )
    await db.commit()

    summary = await m.sync(db, LARGE, ["192.168.30.2"])

    assert sorted(await _subnets(db, m.space_id)) == ["192.168.30.0/23", "192.168.31.0/24"]
    [warning] = summary.warnings
    assert "overlaps subnet(s) 192.168.31.0/24" in warning


@pytest.mark.asyncio
async def test_two_integrations_with_overlapping_ranges_are_both_mirrored(
    db_session: AsyncSession,
) -> None:
    db = db_session
    space = await docker_t._make_space(db)
    one = await docker_t._make_host(db, space)
    two = await docker_t._make_host(db, space)
    await db.commit()

    async def sync(host: Any, cidr: str) -> Any:
        await db.refresh(host)
        gateway = str(ipaddress.ip_network(cidr).network_address + 1)
        with docker_t._patch_client(docker_t._engine([("lan", cidr, gateway)], [])):
            summary = await reconcile_host(db, host)
        assert summary.ok, summary.error
        return summary

    await sync(one, "172.30.30.0/24")
    said = await sync(two, "172.30.0.0/16")

    assert sorted(await _subnets(db, space.id)) == ["172.30.0.0/16", "172.30.30.0/24"]
    [warning] = said.warnings
    assert "172.30.0.0/16 overlaps subnet(s) 172.30.30.0/24" in warning
    for host, cidr in ((one, "172.30.30.0/24"), (two, "172.30.0.0/16")):
        assert not (await sync(host, cidr)).warnings


@pytest.mark.asyncio
async def test_partial_cloud_pull_makes_no_subnet_over_one_it_cannot_retire(
    db_session: AsyncSession,
) -> None:
    """A scope failed, so nothing is deleted on this pass: a grown network must
    not be made over its old subnet meanwhile."""
    db = db_session
    space = await cloud_t._make_space(db)
    endpoint = await cloud_t._make_endpoint(db, space)
    await db.commit()
    space_id = space.id

    async def sync(prefix: str, failed: tuple[str, ...] = ()) -> Any:
        await db.refresh(endpoint)
        inventory = CloudInventory(
            account_id="1",
            subnets=[
                CloudSubnet(
                    id="s",
                    name="app",
                    network_id="vpc",
                    cidr=f"172.30.30.0/{prefix}",
                    region="us-east-1",
                )
            ],
            failed_scopes=list(failed),
        )
        with cloud_t._patch_connector(cloud_t._FakeConnector(inventory=inventory)):
            summary = await reconcile_endpoint(db, endpoint)
        assert summary.ok, summary.error
        return summary

    await sync("24")
    said = await sync("23", ("eu-west-1",))
    assert list(await _subnets(db, space_id)) == ["172.30.30.0/24"]
    assert any("could not read all of the source" in w for w in said.warnings)

    await sync("23")
    assert list(await _subnets(db, space_id)) == ["172.30.30.0/23"]


@pytest.mark.asyncio
async def test_unifi_resize_over_another_spaces_scope_is_left_alone(
    db_session: AsyncSession,
) -> None:
    """#7270: the grown range would take the server group's other scope off the
    server, so the sync keeps the subnet and says why."""
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, SMALL, ["192.168.30.2"])
    scope_id = await _scope(db, (await _subnets(db, m.space_id))["192.168.30.0/24"].id)
    group_id = (await db.get(DHCPScope, scope_id)).group_id
    other = IPSpace(name=f"other-{uuid.uuid4().hex[:6]}", description="")
    db.add(other)
    await db.flush()
    block = IPBlock(space_id=other.id, network="192.168.0.0/16", name="b")
    db.add(block)
    await db.flush()
    neighbour = Subnet(space_id=other.id, block_id=block.id, network="192.168.31.0/24", name="n")
    db.add(neighbour)
    await db.flush()
    db.add(DHCPScope(group_id=group_id, subnet_id=neighbour.id, name="theirs"))
    await db.commit()

    summary = await m.sync(db, LARGE, ["192.168.30.2", "192.168.31.7"])

    assert list(await _subnets(db, m.space_id)) == ["192.168.30.0/24"]
    [warning] = summary.warnings
    assert "not resized" in warning and "192.168.31.0/24" in warning, warning


@pytest.mark.asyncio
async def test_a_resize_by_a_sync_wakes_the_dhcp_server(db_session: AsyncSession) -> None:
    """A sync runs in a worker, outside a request's wake collector."""
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, SMALL, ["192.168.30.2"])
    scope_id = await _scope(db, (await _subnets(db, m.space_id))["192.168.30.0/24"].id)
    scope = await db.get(DHCPScope, scope_id)
    server = DHCPServer(
        name=f"kea-{uuid.uuid4().hex[:6]}",
        driver="kea",
        host="192.0.2.20",
        server_group_id=scope.group_id,
    )
    db.add(server)
    await db.commit()
    woken: list[str] = []

    async def publish(*channels: str) -> None:
        woken.extend(channels)

    with patch("app.core.agent_wake.publish_wake", new=publish):
        await m.sync(db, LARGE, ["192.168.30.2"])

    assert dhcp_server_channel(server.id) in woken


@pytest.mark.asyncio
async def test_a_subnet_resized_while_the_sync_waited_is_not_reported(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A person resized it first: the sync did not, and says nothing."""
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, SMALL, ["192.168.30.2"])
    await _note(db, m.space_id, "192.168.30.2", "keep")
    sid = (await _subnets(db, m.space_id))["192.168.30.0/24"].id
    real = lock_order.lock_ipam_restructure

    async def resized_meanwhile(session: AsyncSession, **kwargs: Any) -> None:
        async with conftest._TestSessionLocal() as other:
            row = await other.get(Subnet, sid)
            row.network = "192.168.30.0/23"
            await other.commit()
        await real(session, **kwargs)

    monkeypatch.setattr(lock_order, "lock_ipam_restructure", resized_meanwhile)
    summary = await m.sync(db, LARGE, ["192.168.30.2"])

    assert list(await _subnets(db, m.space_id)) == ["192.168.30.0/23"]
    assert not summary.warnings


@pytest.mark.asyncio
async def test_proxmox_guessed_range_is_not_resized_to(db_session: AsyncSession) -> None:
    """A /24 guessed from guest addresses is no reason to widen a /25 for good."""
    db = db_session
    space = await pve_t._make_space(db)
    node = await pve_t._make_node(db, space, infer_vnet_subnets=True)
    await db.commit()
    space_id = space.id

    async def sync(static: str | None) -> Any:
        await db.refresh(node)
        guest = pve_t._ProxmoxGuest(
            kind="qemu",
            vmid=100,
            node="pve01",
            name="vm",
            status="running",
            agent_enabled=True,
            nics=[
                _ProxmoxNicDef(
                    slot="net0",
                    mac="BC:24:11:00:00:01",
                    bridge="v1",
                    vlan_tag=None,
                    static_cidr=static,
                    static_gateway=None,
                )
            ],
            runtime_ips_by_mac={} if static else {"bc:24:11:00:00:01": ["172.30.30.5"]},
        )
        fake = pve_t._FakeClient(
            sdn_vnets=[pve_t._ProxmoxSDNVnet(vnet="v1", zone="z", alias=None, tag=None)],
            qemu={"pve01": [guest]},
        )
        with pve_t._patch_client(fake):
            summary = await reconcile_node(db, node)
        assert summary.ok, summary.error
        return summary

    await sync("172.30.30.5/25")
    old = (await _subnets(db, space_id))["172.30.30.0/25"]
    old.tags = {"owner": "facilities"}
    await db.commit()

    said = await sync(None)

    assert list(await _subnets(db, space_id)) == ["172.30.30.0/25"]
    assert any("only a guess" in w for w in said.warnings), said.warnings


@pytest.mark.asyncio
@pytest.mark.parametrize("remedy", ["split", "delete"])
async def test_the_advice_for_a_smaller_network_works(
    db_session: AsyncSession, client: AsyncClient, remedy: str
) -> None:
    db = db_session
    headers = await _headers(db)
    m = await Unifi.make(db)
    await m.sync(db, SMALL, ["192.168.30.2"])
    await _note(db, m.space_id, "192.168.30.2", "keep")
    sid = (await _subnets(db, m.space_id))["192.168.30.0/24"].id
    half = {"iot": ("192.168.30.1/25", 30)}
    await m.sync(db, half, ["192.168.30.2"])

    if remedy == "split":
        r = await client.post(
            f"/api/v1/ipam/subnets/{sid}/split/commit",
            json={"new_prefix_length": 25, "confirm_cidr": "192.168.30.0/24"},
            headers=headers,
        )
    else:
        r = await client.delete(f"/api/v1/ipam/subnets/{sid}?force=true", headers=headers)
    assert r.status_code in (200, 204), r.text
    summary = await m.sync(db, half, ["192.168.30.2"])

    assert "192.168.30.0/25" in await _subnets(db, m.space_id)
    assert not summary.warnings
    await _no_overlap(db, m.space_id)


@pytest.mark.asyncio
async def test_a_subnet_resized_by_hand_is_not_doubled(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """Resized here before the network is changed there: the sync in between
    keeps it, and it goes on following once the source agrees."""
    db = db_session
    headers = await _headers(db)
    m = await Unifi.make(db)
    await m.sync(db, SMALL, ["192.168.30.2"])
    sid = (await _subnets(db, m.space_id))["192.168.30.0/24"].id
    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/resize", json={"new_cidr": "192.168.30.0/23"}, headers=headers
    )
    assert r.status_code == 200, r.text

    for networks in (SMALL, SMALL, LARGE):
        await m.sync(db, networks, ["192.168.30.2"])
        subnets = await _subnets(db, m.space_id)
        assert list(subnets) == ["192.168.30.0/23"]
        assert subnets["192.168.30.0/23"].unifi_controller_id == m.id


@pytest.mark.asyncio
async def test_resize_refused_after_the_wrapper_was_widened(db_session: AsyncSession) -> None:
    """The refused resize rolls back the wrapper too, and the sync carries on."""
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, {"dmz": ("198.19.10.1/24", None)}, ["198.19.10.2"])
    await _note(db, m.space_id, "198.19.10.2", "keep")
    db.add(IPBlock(space_id=m.space_id, network="198.19.11.0/25", name="other"))
    await db.commit()

    for _ in range(2):
        summary = await m.sync(db, {"dmz": ("198.19.10.1/23", None)}, ["198.19.10.2"])
        [warning] = summary.warnings
        assert "not resized" in warning
        assert list(await _subnets(db, m.space_id)) == ["198.19.10.0/24"]
        blocks = (
            (await db.execute(select(IPBlock).where(IPBlock.space_id == m.space_id)))
            .scalars()
            .all()
        )
        assert sorted(str(b.network) for b in blocks) == ["198.19.10.0/24", "198.19.11.0/25"]


@pytest.mark.asyncio
async def test_resize_waits_for_the_locks_and_defers(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A change of the space that is still running: nothing is made meanwhile."""
    monkeypatch.setattr(lock_order, "IPAM_SPACE_LOCK_TIMEOUT", "200ms")
    db = db_session
    m = await Unifi.make(db)
    await m.sync(db, SMALL, ["192.168.30.2"])
    await _note(db, m.space_id, "192.168.30.2", "keep")

    async with conftest._TestSessionLocal() as other:
        await lock_order.lock_ipam_restructure(other, space_ids=[m.space_id], write_lock=True)
        summary = await m.sync(db, LARGE, ["192.168.30.2"])
        assert list(await _subnets(db, m.space_id)) == ["192.168.30.0/24"]
        assert any("still running" in w for w in summary.warnings), summary.warnings
        await other.rollback()

    await m.sync(db, LARGE, ["192.168.30.2"])
    assert list(await _subnets(db, m.space_id)) == ["192.168.30.0/23"]


# ── The other mirrors ─────────────────────────────────────────────────


async def _grown(db: AsyncSession, space_id: uuid.UUID, sync: Any, fk: str) -> None:
    """``sync("24")`` and ``sync("23")`` report 172.30.30.0 at that size."""
    await sync("24")
    old = (await _subnets(db, space_id))["172.30.30.0/24"]
    sid = old.id
    old.tags = {"owner": "facilities"}
    await db.commit()

    for _ in range(3):
        await sync("23")
        subnets = await _subnets(db, space_id)
        assert list(subnets) == ["172.30.30.0/23"]
        assert subnets["172.30.30.0/23"].id == sid
        assert subnets["172.30.30.0/23"].tags == {"owner": "facilities"}
        assert getattr(subnets["172.30.30.0/23"], fk) is not None


@pytest.mark.asyncio
async def test_docker_grown(db_session: AsyncSession) -> None:
    db = db_session
    space = await docker_t._make_space(db)
    host = await docker_t._make_host(db, space)
    await db.commit()

    async def sync(prefix: str) -> None:
        await db.refresh(host)
        fake = docker_t._engine([("lan", f"172.30.30.0/{prefix}", "172.30.30.1")], [])
        with docker_t._patch_client(fake):
            summary = await reconcile_host(db, host)
        assert summary.ok, summary.error

    await _grown(db, space.id, sync, "docker_host_id")


@pytest.mark.asyncio
async def test_kubernetes_grown(db_session: AsyncSession) -> None:
    db = db_session
    space = await k8s_t._make_space(db)
    cluster = await k8s_t._make_cluster(db, space, pod_cidr="", service_cidr="")
    await db.commit()

    async def sync(prefix: str) -> None:
        await db.refresh(cluster)
        cluster.pod_cidr = f"172.30.30.0/{prefix}"
        await db.commit()
        with k8s_t._patch_client(k8s_t._FakeClient()):
            summary = await reconcile_cluster(db, cluster)
        assert summary.ok, summary.error

    await _grown(db, space.id, sync, "kubernetes_cluster_id")


@pytest.mark.asyncio
@pytest.mark.parametrize("vnet", [False, True], ids=["bridge", "sdn-vnet"])
async def test_proxmox_grown(db_session: AsyncSession, vnet: bool) -> None:
    db = db_session
    space = await pve_t._make_space(db)
    node = await pve_t._make_node(db, space)
    await db.commit()

    async def sync(prefix: str) -> None:
        await db.refresh(node)
        cidr = f"172.30.30.0/{prefix}"
        if vnet:
            fake = pve_t._FakeClient(
                sdn_vnets=[pve_t._ProxmoxSDNVnet(vnet="v1", zone="z", alias=None, tag=None)],
                sdn_subnets=[
                    pve_t._ProxmoxSDNSubnet(
                        vnet="v1", zone="z", cidr=cidr, gateway=None, snat=False, alias=None
                    )
                ],
            )
        else:
            fake = pve_t._FakeClient(
                networks={
                    "pve01": [
                        _ProxmoxNetworkIface(
                            node="pve01",
                            iface="vmbr0",
                            iface_type="bridge",
                            cidr=f"172.30.30.9/{prefix}",
                            active=True,
                        )
                    ]
                }
            )
        with pve_t._patch_client(fake):
            summary = await reconcile_node(db, node)
        assert summary.ok, summary.error

    await _grown(db, space.id, sync, "proxmox_node_id")


@pytest.mark.asyncio
async def test_opnsense_grown(db_session: AsyncSession) -> None:
    db = db_session
    space = await opn_t._make_space(db)
    router = await opn_t._make_router(db, space)
    await db.commit()

    async def sync(prefix: str) -> None:
        await db.refresh(router)
        iface = opn_t._iface("lan", "igb1", "172.30.30.1", f"172.30.30.0/{prefix}", "LAN")
        with opn_t._patch_client(opn_t._FakeClient(interfaces=[iface])):
            summary = await reconcile_router(db, router)
        assert summary.ok, summary.error

    await _grown(db, space.id, sync, "opnsense_router_id")


@pytest.mark.asyncio
async def test_cloud_grown(db_session: AsyncSession) -> None:
    db = db_session
    space = await cloud_t._make_space(db)
    endpoint = await cloud_t._make_endpoint(db, space)
    await db.commit()

    async def sync(prefix: str) -> None:
        await db.refresh(endpoint)
        inventory = CloudInventory(
            account_id="1",
            networks=[
                CloudNetwork(id="vpc", name="vpc", cidrs=("172.30.0.0/16",), region="us-east-1")
            ],
            subnets=[
                CloudSubnet(
                    id="s",
                    name="app",
                    network_id="vpc",
                    cidr=f"172.30.30.0/{prefix}",
                    region="us-east-1",
                )
            ],
        )
        with cloud_t._patch_connector(cloud_t._FakeConnector(inventory=inventory)):
            summary = await reconcile_endpoint(db, endpoint)
        assert summary.ok, summary.error

    await _grown(db, space.id, sync, "cloud_endpoint_id")


@pytest.mark.asyncio
async def test_fortinet_grown(db_session: AsyncSession) -> None:
    db = db_session
    space = await forti_t._make_space(db)
    fw = await forti_t._make_fw(db, space, mirror_interfaces=True)
    await db.commit()

    async def sync(prefix: str) -> None:
        await db.refresh(fw)
        iface = _FortiInterface("port1", f"172.30.30.0/{prefix}", "172.30.30.1", "lan")
        with forti_t._patch(forti_t._FakeClient(interfaces=[iface])):
            summary = await fortinet_reconcile(db, fw)
        assert summary.ok, summary.error

    await _grown(db, space.id, sync, "fortinet_firewall_id")


@pytest.mark.asyncio
async def test_panos_grown(db_session: AsyncSession) -> None:
    db = db_session
    space = await panos_t._make_space(db)
    fw = await panos_t._make_fw(db, space, mirror_interfaces=True)
    await db.commit()

    async def sync(prefix: str) -> None:
        await db.refresh(fw)
        iface = _PANInterface("ethernet1/1", f"172.30.30.0/{prefix}", "172.30.30.1", "trust")
        with panos_t._patch_client(panos_t._FakeClient(interfaces=[iface])):
            summary = await panos_reconcile(db, fw)
        assert summary.ok, summary.error

    await _grown(db, space.id, sync, "panos_firewall_id")


@pytest.mark.asyncio
async def test_meraki_grown(db_session: AsyncSession) -> None:
    db = db_session
    space = await meraki_t._make_space(db)
    org = await meraki_t._make_org(db, space)
    await db.commit()

    async def sync(prefix: str) -> None:
        await db.refresh(org)
        fake = meraki_t._FakeClient(
            networks=[_MerakiNetwork(id="N1", name="Main", product_types=["appliance"])],
            vlans={
                "N1": [
                    _MerakiVlan("N1", "Main", "20", "users", f"172.30.30.0/{prefix}", "172.30.30.1")
                ]
            },
        )
        with meraki_t._patch_reconcile(fake):
            summary = await reconcile_org(db, org)
        assert summary.ok, summary.error

    await _grown(db, space.id, sync, "meraki_org_id")
