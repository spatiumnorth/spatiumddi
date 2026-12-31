"""#7008 — every private address of an AWS network card has its row in IPAM.

A card has one primary private address and any number of secondary ones, each
with a public address of its own. Only the primary was read, so the others,
which are the pods' addresses on EKS, read as free.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.cloud import CloudEndpoint
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.kubernetes import KubernetesCluster
from app.services import integration_claim, integration_ownership
from app.services.cloud import reconcile as reconcile_mod
from app.services.cloud.base import (
    CloudInstance,
    CloudInventory,
    CloudNetwork,
    CloudNic,
    CloudPublicIP,
    CloudSubnet,
)
from app.services.cloud.reconcile import ReconcileSummary, reconcile_endpoint
from app.services.dns.sync_check import compute_subnet_dns_drift
from app.services.kubernetes.client import _K8sLBService, _K8sNode, _K8sPod
from app.services.kubernetes.reconcile import reconcile_cluster
from tests.test_ansible_inventory import _admin_token
from tests.test_cloud_aws import _ec2_full, _elb_stubs, _make_connector, _StubClient
from tests.test_cloud_reconcile import (
    _FakeConnector,
    _make_endpoint,
    _make_space,
    _patch_connector,
)
from tests.test_dns_blank_hostname_retraction import _env
from tests.test_kubernetes_reconcile import _FakeClient, _make_cluster, _patch_client

FIRST = ["10.0.1.10", "10.0.1.11", "10.0.1.12"]
SECOND = ["10.0.1.20", "10.0.1.21"]
NODE = [f"10.0.1.{n}" for n in range(10, 16)]


def _card(*addresses: str, mac: str = "0a:00:00:00:00:01", **public: str) -> dict[str, Any]:
    """A card as EC2 describes it: itself names the primary address, the list
    beside it has that one again. ``public``: the last octet → its public one."""

    def one(address: str) -> dict[str, Any]:
        own = public.get("at_" + address.rsplit(".", 1)[1])
        return {"PrivateIpAddress": address} | ({"Association": {"PublicIp": own}} if own else {})

    return one(addresses[0]) | {
        "MacAddress": mac,
        "PrivateIpAddresses": [{**one(a), "Primary": a == addresses[0]} for a in addresses],
    }


def _account(**machines: list[dict[str, Any]]) -> Any:
    """A connector to the account of ``test_cloud_aws`` with these machines in it."""
    ec2 = _ec2_full()
    ec2._responses["describe_instances"] = {
        "Reservations": [
            {
                "Instances": [
                    {
                        "InstanceId": f"i-{name}",
                        "State": {"Name": "running"},
                        "Tags": [{"Key": "Name", "Value": name}],
                        "NetworkInterfaces": cards,
                    }
                ]
            }
            for name, cards in machines.items()
        ]
    }
    sts = _StubClient({"get_caller_identity": {"Account": "123456789012"}})
    return _make_connector({"sts": sts, "ec2": ec2, **_elb_stubs()})


# ── What the connector reads ──────────────────────────────────────────


async def test_every_private_address_of_a_card_is_read() -> None:
    connector = _account(
        web=[
            _card(*FIRST, mac="0a:00:00:00:00:01", at_10="52.0.0.10", at_12="52.0.0.12"),
            _card(*SECOND, mac="0a:00:00:00:00:02"),
        ]
    )
    (web,) = (await connector.fetch_inventory()).instances
    assert web.nics == (
        CloudNic("10.0.1.10", "52.0.0.10", "0a:00:00:00:00:01", primary=True),
        CloudNic("10.0.1.11", None, "0a:00:00:00:00:01", primary=False),
        CloudNic("10.0.1.12", "52.0.0.12", "0a:00:00:00:00:01", primary=False),
        CloudNic("10.0.1.20", None, "0a:00:00:00:00:02", primary=True),
        CloudNic("10.0.1.21", None, "0a:00:00:00:00:02", primary=False),
    )


@pytest.mark.parametrize("rest", [None, [], [None, {}, {"PrivateIpAddress": None}]])
async def test_a_card_that_lists_nothing_keeps_its_primary_address(rest: Any) -> None:
    card = _card("10.0.1.10", at_10="52.0.0.10") | {"PrivateIpAddresses": rest}
    # A card in a subnet with IPv6 only has no private IPv4 address at all.
    ipv6_only = {"MacAddress": "0a:00:00:00:00:02", "PrivateIpAddresses": []}
    (web,) = (await _account(web=[card, ipv6_only]).fetch_inventory()).instances
    assert web.nics == (CloudNic("10.0.1.10", "52.0.0.10", "0a:00:00:00:00:01"),)


# ── What a sync writes ────────────────────────────────────────────────


async def _sync(
    db: AsyncSession, endpoint: CloudEndpoint, connector: Any
) -> tuple[ReconcileSummary, dict[str, IPAddress]]:
    with _patch_connector(connector):
        summary = await reconcile_endpoint(db, endpoint)
    assert summary.ok, summary.error
    rows = await db.scalars(select(IPAddress).where(IPAddress.cloud_endpoint_id == endpoint.id))
    return summary, {str(row.address): row for row in rows}


async def _endpoint(db: AsyncSession, space_id: uuid.UUID | None = None) -> CloudEndpoint:
    space = await db.get(IPSpace, space_id) if space_id else await _make_space(db)
    assert space is not None
    endpoint = await _make_endpoint(db, space)
    await db.commit()
    return endpoint


async def test_each_address_has_its_row_and_only_the_primary_one_the_name(
    db_session: AsyncSession,
) -> None:
    endpoint = await _endpoint(db_session)
    account = _account(web=[_card(*FIRST), _card(*SECOND, mac="0a:00:00:00:00:02")])
    _, rows = await _sync(db_session, endpoint, account)
    web = "aws instance web (running)"
    assert {address: (row.hostname, row.description) for address, row in rows.items()} == {
        "10.0.1.10": ("web", web),
        "10.0.1.11": ("", f"{web}, secondary address"),
        "10.0.1.12": ("", f"{web}, secondary address"),
        "10.0.1.20": ("web", web),
        "10.0.1.21": ("", f"{web}, secondary address"),
    }
    assert {row.status for row in rows.values()} == {"cloud-instance"}
    assert str(rows["10.0.1.21"].mac_address) == "0a:00:00:00:00:02"
    subnet = await db_session.get(Subnet, rows["10.0.1.11"].subnet_id)
    assert subnet is not None and subnet.allocated_ips == 5
    (seen,) = (endpoint.last_discovery or {})["instances"]
    assert (seen["nic_count"], seen["ips_mirrored"], seen["issue"]) == (2, 5, None)


async def test_the_rows_that_were_there_stay_as_they_are(db_session: AsyncSession) -> None:
    """The first sync after the upgrade adds rows and touches none."""
    endpoint = await _endpoint(db_session)
    _, before = await _sync(db_session, endpoint, _account(web=[_card("10.0.1.10")]))
    was = {a: (r.id, r.hostname, r.description, r.modified_at) for a, r in before.items()}
    summary, rows = await _sync(db_session, endpoint, _account(web=[_card(*FIRST)]))
    assert (summary.addresses_created, summary.addresses_updated) == (2, 0)
    assert {
        a: (r.id, r.hostname, r.description, r.modified_at) for a, r in rows.items() if a in was
    } == was

    # A pod moves to another node, another one ends.
    summary, rows = await _sync(
        db_session, endpoint, _account(web=[_card("10.0.1.10")], db=[_card("10.0.1.30", FIRST[1])])
    )
    assert set(rows) == {"10.0.1.10", "10.0.1.11", "10.0.1.30"}
    assert rows["10.0.1.11"].description == "aws instance db (running), secondary address"
    assert (summary.addresses_updated, summary.addresses_deleted) == (1, 1)


async def test_a_secondary_address_makes_no_dns_name(db_session: AsyncSession) -> None:
    """IPAM publishes the name of every row, and a node has dozens of pods."""
    env = await _env(db_session)
    subnet_id = env.subnet.id
    endpoint = await _endpoint(db_session, env.subnet.space_id)
    inventory = CloudInventory(
        account_id="1",
        networks=[CloudNetwork(id="vpc-1", name="vpc", cidrs=("10.62.0.0/16",))],
        subnets=[CloudSubnet(id="s-1", name="s", network_id="vpc-1", cidr="10.62.7.0/24")],
        instances=[
            CloudInstance(
                id="i-1",
                name="node-1",
                running=True,
                nics=(
                    CloudNic("10.62.7.10"),
                    CloudNic("10.62.7.11", primary=False),
                    CloudNic("10.62.7.12", primary=False),
                ),
            )
        ],
    )
    _, rows = await _sync(db_session, endpoint, _FakeConnector(inventory=inventory))
    assert set(rows) == {"10.62.7.10", "10.62.7.11", "10.62.7.12"}
    report = await compute_subnet_dns_drift(db_session, subnet_id)
    assert {item.ip_address for item in report.missing} == {"10.62.7.10"}

    # A person's name for a secondary address stays, and is published.
    rows["10.62.7.11"].hostname = "mail"
    rows["10.62.7.11"].user_modified_at = datetime.now(UTC)
    await db_session.commit()
    _, rows = await _sync(db_session, endpoint, _FakeConnector(inventory=inventory))
    assert rows["10.62.7.11"].hostname == "mail"
    report = await compute_subnet_dns_drift(db_session, subnet_id)
    assert {item.ip_address for item in report.missing} == {"10.62.7.10", "10.62.7.11"}


async def test_a_row_written_by_hand_keeps_its_words(db_session: AsyncSession) -> None:
    env = await _env(db_session, third=8)
    db_session.add_all(
        IPAddress(
            subnet_id=env.subnet.id,
            address=address,
            status=status,
            hostname=name,
            description=about,
        )
        for address, status, name, about in (
            ("10.62.8.11", "allocated", "mail", "the mail service of web"),
            ("10.62.8.12", "available", "", ""),
        )
    )
    endpoint = await _endpoint(db_session, env.subnet.space_id)
    account = CloudInventory(
        account_id="1",
        instances=[
            CloudInstance(
                id="i-1",
                name="web",
                running=True,
                nics=(
                    CloudNic("10.62.8.10"),
                    CloudNic("10.62.8.11", primary=False),
                    CloudNic("10.62.8.12", primary=False),
                ),
            )
        ],
    )
    _, rows = await _sync(db_session, endpoint, _FakeConnector(inventory=account))
    assert {a: (r.status, r.hostname, r.description) for a, r in rows.items()} == {
        "10.62.8.10": ("cloud-instance", "web", "aws instance web (running)"),
        "10.62.8.11": ("allocated", "mail", "the mail service of web"),
        "10.62.8.12": ("cloud-instance", "", "aws instance web (running), secondary address"),
    }


async def test_a_secondary_address_never_takes_the_place_of_a_machine(
    db_session: AsyncSession,
) -> None:
    """Two networks can have the same range. Whose row it is did not change."""
    endpoint = await _endpoint(db_session)
    connector = _account(web=[_card("10.0.1.10", "10.0.1.50")], db=[_card("10.0.1.50")])
    _, rows = await _sync(db_session, endpoint, connector)
    assert rows["10.0.1.50"].hostname == "db"
    assert rows["10.0.1.50"].description == "aws instance db (running)"


async def test_a_row_of_another_integration_and_a_wider_subnet(db_session: AsyncSession) -> None:
    """The row stays the other's, and the rest goes into the tightest subnet."""
    endpoint = await _endpoint(db_session)
    _, rows = await _sync(db_session, endpoint, _account(web=[_card("10.0.1.10")]))
    subnet = await db_session.get(Subnet, rows["10.0.1.10"].subnet_id)
    space = await db_session.get(IPSpace, endpoint.ipam_space_id)
    assert subnet is not None and space is not None
    other = await _make_endpoint(db_session, space)
    db_session.add_all(
        [
            Subnet(space_id=space.id, block_id=subnet.block_id, network="10.0.0.0/18", name="all"),
            IPAddress(
                subnet_id=subnet.id,
                address=FIRST[1],
                status="cloud-instance",
                hostname="theirs",
                cloud_endpoint_id=other.id,
            ),
        ]
    )
    await db_session.commit()
    summary, rows = await _sync(db_session, endpoint, _account(web=[_card(*FIRST)]))
    assert set(rows) == {FIRST[0], FIRST[2]}
    assert {row.subnet_id for row in rows.values()} == {subnet.id}
    assert [w for w in summary.warnings if FIRST[1] in w]
    theirs = await db_session.scalar(select(IPAddress.hostname).filter_by(address=FIRST[1]))
    assert theirs == "theirs"


async def test_the_public_address_of_a_secondary_one_keeps_its_name(
    db_session: AsyncSession,
) -> None:
    space, public = await _make_space(db_session), await _make_space(db_session)
    block = IPBlock(space_id=public.id, network="198.51.100.0/24", name="ours")
    db_session.add(block)
    await db_session.flush()
    db_session.add(
        Subnet(space_id=public.id, block_id=block.id, network="198.51.100.0/24", name="ours")
    )
    endpoint = await _make_endpoint(db_session, space, public_space_id=public.id)
    await db_session.commit()
    inventory = CloudInventory(
        account_id="1",
        instances=[
            CloudInstance(
                id="i-1",
                name="web",
                running=True,
                nics=(
                    CloudNic("10.0.1.10", "198.51.100.10"),
                    CloudNic("10.0.1.11", "198.51.100.11", primary=False),
                ),
            )
        ],
        public_ips=[
            CloudPublicIP("198.51.100.10", "eip-web", attached=True),
            CloudPublicIP("198.51.100.11", "eip-mail", attached=True),
            CloudPublicIP("198.51.100.12", "eip-nat", attached=True),
            CloudPublicIP("198.51.100.13", "eip-spare"),
        ],
    )
    _, rows = await _sync(db_session, endpoint, _FakeConnector(inventory=inventory))
    assert {a: (r.hostname, r.description) for a, r in rows.items()} == {
        "198.51.100.10": ("web", "aws instance web (running) — public IP"),
        "198.51.100.11": ("eip-mail", "aws public IP eip-mail (attached to web)"),
        "198.51.100.12": ("eip-nat", "aws public IP eip-nat (attached)"),
        "198.51.100.13": ("eip-spare", "aws public IP eip-spare (unattached)"),
    }


# ── Who has the address ───────────────────────────────────────────────
#
# The cloud mirror knows a secondary address and not whose it is.


async def _eks(
    db: AsyncSession, *, pod_cidr: str = ""
) -> tuple[CloudEndpoint, KubernetesCluster, Any]:
    """An account with one node of a cluster, both mirrored into one space."""
    endpoint = await _endpoint(db)
    space = await db.get(IPSpace, endpoint.ipam_space_id)
    assert space is not None
    cluster = await _make_cluster(
        db, space, pod_cidr=pod_cidr, service_cidr="172.20.0.0/16", mirror_pods=True
    )
    await db.commit()
    return endpoint, cluster, _account(**{"node-1": [_card(*NODE)]})


async def _pods(
    db: AsyncSession, cluster: KubernetesCluster, *, vip: str | None = None, **pods: str
) -> dict[str, IPAddress]:
    """A sync of the cluster while ``node-1`` has these pods, name → address."""
    fake = _FakeClient(
        nodes=[_K8sNode(name="node-1", internal_ip=NODE[0], ready=True)],
        lb_services=[_K8sLBService(namespace="shop", name="front", ip=vip, hostname=None)],
        pods=[
            _K8sPod(namespace="shop", name=name, pod_ip=address, phase="Running")
            for name, address in pods.items()
        ],
    )
    with _patch_client(fake):
        summary = await reconcile_cluster(db, cluster)
    assert summary.ok, summary.error
    rows = await db.scalars(select(IPAddress).where(IPAddress.kubernetes_cluster_id == cluster.id))
    return {str(row.address): row for row in rows}


async def test_the_pods_keep_their_names_through_a_roll_out(db_session: AsyncSession) -> None:
    """On EKS a pod has a secondary address of its node, and each new version of
    it another one. By then the cloud mirror has a row there."""
    endpoint, cluster, account = await _eks(db_session)
    # The state of before the upgrade: the primary address and the pods.
    await _sync(db_session, endpoint, _account(**{"node-1": [_card(NODE[0])]}))
    await _pods(db_session, cluster, **{"web-1": NODE[1], "db-1": NODE[2]})
    await _sync(db_session, endpoint, account)

    for n, web, db in ((2, 3, 4), (3, 1, 2)):
        pods = {f"web-{n}": NODE[web], f"db-{n}": NODE[db]}
        rows = await _pods(db_session, cluster, **pods)
        assert {row.hostname: address for address, row in rows.items()} == {
            f"{name}.shop": address for name, address in pods.items()
        }
        # Nothing of the network card's stays on the row of a pod.
        assert {(r.status, r.mac_address, r.cloud_endpoint_id) for r in rows.values()} == {
            ("kubernetes-pod", None, None)
        }
        # The cloud mirror takes nothing from them, and has the others again.
        summary, clouds = await _sync(db_session, endpoint, account)
        assert (summary.addresses_created, summary.addresses_updated) == (2, 0)
        assert set(clouds) == set(NODE) - set(pods.values())
        assert {(r.hostname, r.description, str(r.mac_address)) for r in clouds.values()} == {
            ("node-1", "aws instance node-1 (running)", "0a:00:00:00:00:01"),
            ("", "aws instance node-1 (running), secondary address", "0a:00:00:00:00:01"),
        }
        assert {a: r.hostname for a, r in rows.items()} == {a: f"{p}.shop" for p, a in pods.items()}


async def test_so_does_the_address_of_a_service(db_session: AsyncSession) -> None:
    endpoint, cluster, account = await _eks(db_session)
    await _sync(db_session, endpoint, account)
    rows = await _pods(db_session, cluster, vip=NODE[5])
    assert {a: (r.status, r.hostname) for a, r in rows.items()} == {
        NODE[5]: ("kubernetes-lb", "front.shop")
    }


async def test_a_pod_leaves_a_row_that_somebody_edited(db_session: AsyncSession) -> None:
    endpoint, cluster, account = await _eks(db_session)
    _, rows = await _sync(db_session, endpoint, account)
    rows[NODE[1]].hostname = "mail"
    rows[NODE[2]].description = "kept free for the move"
    rows[NODE[3]].status = "reserved"
    for address in NODE[1:4]:
        rows[address].user_modified_at = datetime.now(UTC)
    await db_session.commit()

    pods = await _pods(db_session, cluster, a=NODE[1], b=NODE[2], c=NODE[3], d=NODE[4])
    assert set(pods) == {NODE[4]}
    _, rows = await _sync(db_session, endpoint, account)
    assert rows[NODE[1]].hostname == "mail"
    assert rows[NODE[2]].description == "kept free for the move"
    assert rows[NODE[3]].status == "reserved"


async def test_what_somebody_put_on_a_row_outlives_the_pod(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A tag locks nothing, so the pod gets the row, and the tag stays on it."""
    endpoint, cluster, account = await _eks(db_session)
    _, rows = await _sync(db_session, endpoint, account)
    was = rows[NODE[1]].id
    headers = {"Authorization": f"Bearer {await _admin_token(db_session)}"}
    await db_session.commit()
    edit = {"tags": {"owner": "shop"}}
    answer = await client.put(f"/api/v1/ipam/addresses/{was}", json=edit, headers=headers)
    assert answer.status_code == 200, answer.text
    await db_session.refresh(rows[NODE[1]])

    pod = (await _pods(db_session, cluster, web=NODE[1]))[NODE[1]]
    assert (pod.id, pod.hostname, pod.tags) == (was, "web.shop", {"owner": "shop"})
    assert await _pods(db_session, cluster) == {}
    _, rows = await _sync(db_session, endpoint, account)
    again = rows[NODE[1]]
    assert (again.id, again.hostname, again.tags) == (was, "", {"owner": "shop"})
    assert again.description == "aws instance node-1 (running), secondary address"


async def test_a_pod_network_of_its_own_leaves_the_card_its_rows(db_session: AsyncSession) -> None:
    """Where the pod's row goes into the cluster's own subnet, none is in its way."""
    endpoint, cluster, account = await _eks(db_session, pod_cidr="10.0.0.0/16")
    _, clouds = await _sync(db_session, endpoint, account)
    was = {address: row.id for address, row in clouds.items()}
    for _ in range(2):
        pods = await _pods(db_session, cluster, web=NODE[1])
        assert pods[NODE[1]].hostname == "web.shop"
        subnet = await db_session.get(Subnet, pods[NODE[1]].subnet_id)
        assert subnet is not None and subnet.kubernetes_cluster_id == cluster.id
        _, clouds = await _sync(db_session, endpoint, account)
        assert {address: row.id for address, row in clouds.items()} == was


async def test_a_pod_never_has_two_rows(db_session: AsyncSession) -> None:
    """The one it has is in a wide subnet made by hand, from before the account came."""
    endpoint, cluster, account = await _eks(db_session)
    block = IPBlock(space_id=endpoint.ipam_space_id, network="10.0.0.0/8", name="all")
    db_session.add(block)
    await db_session.flush()
    db_session.add(
        Subnet(space_id=block.space_id, block_id=block.id, network="10.0.0.0/16", name="all")
    )
    await db_session.commit()
    was = (await _pods(db_session, cluster, web=NODE[1]))[NODE[1]].id
    _, clouds = await _sync(db_session, endpoint, account)
    assert set(clouds) == set(NODE)
    await _pods(db_session, cluster, web=NODE[1])
    query = select(IPAddress.id, IPAddress.kubernetes_cluster_id).filter_by(address=NODE[1])
    assert {id_: owner for id_, owner in (await db_session.execute(query)).all()} == {
        was: cluster.id,
        clouds[NODE[1]].id: None,
    }


async def test_the_ansible_inventory_lists_the_machine_once(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    # A name without one letter that DNS knows leaves a machine without a name.
    account = _account(**{"node-1": [_card(*NODE)], "東京": [_card("10.0.1.40", "10.0.1.41")]})
    endpoint = await _endpoint(db_session)
    _, rows = await _sync(db_session, endpoint, _account(**{"node-1": [_card(NODE[0])]}))
    db_session.add_all(
        IPAddress(
            subnet_id=rows[NODE[0]].subnet_id,
            address=address,
            status="allocated",
            description=about,
        )
        for address, about in ((NODE[1], "the printer"), ("10.0.1.99", "ours, secondary address"))
    )
    await db_session.commit()
    _, rows = await _sync(db_session, endpoint, account)
    assert len(rows) == 8 and rows["10.0.1.40"].hostname == ""
    rows[NODE[2]].hostname = "mail"
    rows[NODE[2]].user_modified_at = datetime.now(UTC)
    headers = {"Authorization": f"Bearer {await _admin_token(db_session)}"}
    await db_session.commit()

    answer = await client.get("/api/v1/ansible/inventory", headers=headers)
    assert answer.status_code == 200, answer.text
    hosts = answer.json()["_meta"]["hostvars"]
    assert {name: host["ansible_host"] for name, host in hosts.items()} == {
        "node-1": NODE[0],
        NODE[1]: NODE[1],
        "mail": NODE[2],
        "10.0.1.40": "10.0.1.40",
        "10.0.1.99": "10.0.1.99",
    }


# ── Thousands of them ─────────────────────────────────────────────────


def _nodes(count: int, pods: int) -> CloudInventory:
    """``count`` nodes, each in a /24 of its own with ``pods`` secondary addresses."""
    return CloudInventory(
        account_id="1",
        networks=[CloudNetwork(id="vpc-1", name="vpc", cidrs=("10.0.0.0/8",))],
        subnets=[
            CloudSubnet(id=f"s-{n}", name=f"s-{n}", network_id="vpc-1", cidr=f"10.7.{n}.0/24")
            for n in range(count)
        ],
        instances=[
            CloudInstance(
                id=f"i-{n}",
                name=f"node-{n}",
                running=True,
                nics=tuple(
                    CloudNic(f"10.7.{n}.{at}", primary=at == 10) for at in range(10, 11 + pods)
                ),
            )
            for n in range(count)
        ],
    )


async def test_a_pod_costs_a_sync_no_question_and_no_look_at_every_network(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    parsed, asked = 0, 0
    parse = reconcile_mod._parse_net

    def counted(value: str) -> Any:
        nonlocal parsed
        parsed += 1
        return parse(value)

    def statement(*_: Any) -> None:
        nonlocal asked
        asked += 1

    monkeypatch.setattr(reconcile_mod, "_parse_net", counted)
    engine = db_session.get_bind()
    work = {}
    for pods in (1, 60):
        endpoint = await _endpoint(db_session)
        parsed = asked = 0
        event.listen(engine, "before_cursor_execute", statement)
        try:
            summary, rows = await _sync(
                db_session, endpoint, _FakeConnector(inventory=_nodes(3, pods))
            )
        finally:
            event.remove(engine, "before_cursor_execute", statement)
        assert summary.addresses_created == len(rows) == 3 * (pods + 1)
        assert {row.description for a, row in rows.items() if a.startswith("10.7.2.")} == {
            "aws instance node-2 (running)",
            "aws instance node-2 (running), secondary address",
        }
        work[pods] = (asked, parsed)
    assert work[60] == work[1]


async def test_more_addresses_than_one_statement_takes(db_session: AsyncSession) -> None:
    """PostgreSQL takes 32,767 values with a statement. A large cluster has more."""
    space = await _make_space(db_session)
    many = [f"10.{n >> 16}.{n >> 8 & 255}.{n & 255}" for n in range(40_000)]
    assert await integration_ownership.addresses_in_space(db_session, space.id, many) == []
    ghosts = [IPAddress(id=uuid.uuid4(), address=address) for address in many]
    gone = await integration_claim.release_vanished(
        db_session, ghosts, "cloud_endpoint_id", ReconcileSummary(ok=True)
    )
    assert len(gone) == len(many)


async def test_asked_in_parts_no_row_is_missed(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(integration_ownership, "ID_CHUNK", 2)
    monkeypatch.setattr(integration_claim, "ID_CHUNK", 2)
    endpoint = await _endpoint(db_session)
    _, rows = await _sync(db_session, endpoint, _FakeConnector(inventory=_nodes(1, 6)))
    was = {address: row.id for address, row in rows.items()}
    for row in rows.values():
        row.tags = {"owner": "somebody"}
    await db_session.commit()

    # The node leaves. Each row that carries something of a person's is kept,
    await _sync(db_session, endpoint, _FakeConnector(inventory=_nodes(1, -1)))
    kept = list(await db_session.scalars(select(IPAddress)))
    assert {str(row.address): row.id for row in kept} == was
    assert {(row.status, row.cloud_endpoint_id) for row in kept} == {("available", None)}

    # and each is found again when it comes back.
    summary, rows = await _sync(db_session, endpoint, _FakeConnector(inventory=_nodes(1, 6)))
    assert {address: row.id for address, row in rows.items()} == was
    assert summary.addresses_created == 0
