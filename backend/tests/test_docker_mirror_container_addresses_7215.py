"""Which container addresses the Docker mirror writes into IPAM.

#7215: none on a network it skips (default bridge, swarm overlay), whatever
subnet of the space holds the address. #7216: the IPv6 address too. #7217:
a stopped container's fixed address.

The engine is stubbed below ``DockerClient._get``, with answers in the shape
Docker Engine 29.10 gives, so the client and the reconciler both run.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any
from unittest.mock import patch

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.docker import DockerHost
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.docker.client import DockerClient
from app.services.docker.reconcile import reconcile_host


def _net(name: str, *cidrs: str, scope: str = "local") -> dict[str, Any]:
    config = [{"Subnet": c, "Gateway": c.split("/")[0] + "1"} for c in cidrs]
    for entry in config:
        if ":" not in entry["Subnet"]:  # 10.0.0.0/24 → 10.0.0.1
            entry["Gateway"] = entry["Subnet"].rsplit(".", 1)[0] + ".1"
    return {
        "Id": f"id-{name}",
        "Name": name,
        "Driver": "overlay" if scope == "swarm" else "bridge",
        "Scope": scope,
        "IPAM": {"Config": config},
    }


def _on(ip: str = "", ip6: str = "", fixed: str = "", fixed6: str = "") -> dict[str, Any]:
    """A container's endpoint on one network."""
    config = {}
    if fixed:
        config["IPv4Address"] = fixed
    if fixed6:
        config["IPv6Address"] = fixed6
    return {"IPAMConfig": config or None, "IPAddress": ip, "GlobalIPv6Address": ip6}


def _ctr(name: str, networks: dict[str, Any], state: str = "running") -> dict[str, Any]:
    return {
        "Id": f"id-{name}",
        "Names": [f"/{name}"],
        "Image": "alpine",
        "State": state,
        "Status": state,
        "NetworkSettings": {"Networks": networks},
    }


async def _make_host(db: AsyncSession, **flags: bool) -> DockerHost:
    space = IPSpace(name=f"docker-7215-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    host = DockerHost(
        name=f"docker-{uuid.uuid4().hex[:6]}",
        connection_type="tcp",
        endpoint="docker.example.test:2376",
        ipam_space_id=space.id,
        mirror_containers=True,
        client_key_encrypted=b"",
        **flags,
    )
    db.add(host)
    await db.commit()
    return host


async def _sync(
    db: AsyncSession,
    host: DockerHost,
    networks: list[dict[str, Any]],
    containers: list[dict[str, Any]],
) -> Any:
    async def answer(self: DockerClient, path: str, **params: Any) -> Any:
        return networks if path == "/networks" else containers

    with patch.object(DockerClient, "_get", answer):
        summary = await reconcile_host(db, host)
    assert summary.ok, summary.error
    return summary


async def _rows(db: AsyncSession, host: DockerHost) -> dict[str, IPAddress]:
    """The container rows in the host's space, by address."""
    res = await db.execute(
        select(IPAddress)
        .join(Subnet, Subnet.id == IPAddress.subnet_id)
        .where(Subnet.space_id == host.ipam_space_id, IPAddress.status != "reserved")
    )
    return {str(a.address): a for a in res.scalars().all()}


async def _operator_subnet(db: AsyncSession, host: DockerHost, cidr: str) -> Subnet:
    block = IPBlock(space_id=host.ipam_space_id, network=cidr, name=cidr)
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=host.ipam_space_id, block_id=block.id, network=cidr, name=cidr)
    db.add(subnet)
    await db.commit()
    return subnet


_SKIPPED_NETS = [
    _net("bridge", "172.17.0.0/16"),
    _net("overlay2", "10.0.1.0/24", scope="swarm"),
    _net("shopnet", "172.29.40.0/24"),
]
_SKIPPED_CTRS = [
    _ctr("on-default", {"bridge": _on("172.17.0.2")}),
    _ctr("on-overlay", {"overlay2": _on("10.0.1.4")}),
    _ctr("on-both", {"bridge": _on("172.17.0.3"), "shopnet": _on("172.29.40.2")}),
]


@pytest.mark.asyncio
async def test_addresses_on_skipped_networks_stay_out_7215(db_session: AsyncSession) -> None:
    host = await _make_host(db_session)
    await _operator_subnet(db_session, host, "172.17.0.0/24")
    await _operator_subnet(db_session, host, "10.0.1.0/24")

    await _sync(db_session, host, _SKIPPED_NETS, _SKIPPED_CTRS)

    assert set(await _rows(db_session, host)) == {"172.29.40.2"}


@pytest.mark.asyncio
async def test_default_bridge_is_mirrored_when_included_7215(db_session: AsyncSession) -> None:
    host = await _make_host(db_session, include_default_networks=True)

    await _sync(db_session, host, _SKIPPED_NETS, _SKIPPED_CTRS)

    assert set(await _rows(db_session, host)) == {"172.17.0.2", "172.17.0.3", "172.29.40.2"}


@pytest.mark.asyncio
async def test_wrongly_mirrored_rows_go_and_a_persons_row_stays_7215(
    db_session: AsyncSession,
) -> None:
    """What an earlier build left: its own row in the operator's LAN, and an
    operator's record it claimed (locked, so only let go)."""
    host = await _make_host(db_session)
    lan = await _operator_subnet(db_session, host, "172.17.0.0/24")
    servers = await _operator_subnet(db_session, host, "10.0.1.0/24")
    db_session.add(
        IPAddress(
            subnet_id=lan.id,
            address="172.17.0.2",
            status="docker-container",
            hostname="on-default",
            docker_host_id=host.id,
        )
    )
    db_session.add(
        IPAddress(
            subnet_id=servers.id,
            address="10.0.1.4",
            status="allocated",
            hostname="file-server",
            docker_host_id=host.id,
            user_modified_at=datetime.now(UTC),
        )
    )
    await db_session.commit()

    await _sync(db_session, host, _SKIPPED_NETS, _SKIPPED_CTRS)

    rows = await _rows(db_session, host)
    assert set(rows) == {"10.0.1.4", "172.29.40.2"}
    kept = rows["10.0.1.4"]
    await db_session.refresh(kept)
    assert (kept.hostname, kept.status, kept.docker_host_id) == ("file-server", "allocated", None)


@pytest.mark.asyncio
async def test_ipv6_address_is_mirrored_7216(db_session: AsyncSession) -> None:
    host = await _make_host(db_session)
    networks = [
        _net("dual", "172.29.41.0/24", "fd00:29:41::/64"),
        _net("six", "fd00:29:43::/64"),
    ]
    containers = [
        _ctr("dual-one", {"dual": _on("172.29.41.2", "fd00:29:41::2")}),
        _ctr("six-one", {"six": _on(ip6="fd00:29:43::2")}),
    ]

    await _sync(db_session, host, networks, containers)

    rows = await _rows(db_session, host)
    assert {a: r.hostname for a, r in rows.items()} == {
        "172.29.41.2": "dual-one",
        "fd00:29:41::2": "dual-one",
        "fd00:29:43::2": "six-one",
    }


@pytest.mark.asyncio
async def test_stopped_container_with_a_fixed_address_7217(db_session: AsyncSession) -> None:
    host = await _make_host(db_session, include_stopped_containers=True)
    networks = [_net("shopnet", "172.29.40.0/24", "fd00:29:40::/64")]
    containers = [
        _ctr(
            "shop-web",
            {"shopnet": _on(fixed="172.29.40.10", fixed6="fd00:0029:0040:0000::0010")},
            state="exited",
        ),
        _ctr("dynamic", {"shopnet": _on()}, state="exited"),
        # Still names a network that is gone, and one made again elsewhere.
        _ctr("orphan", {"removed": _on(fixed="172.29.40.11")}, state="exited"),
        _ctr("stale", {"shopnet": _on(fixed="172.29.99.10")}, state="exited"),
    ]

    await _sync(db_session, host, networks, containers)
    rows = await _rows(db_session, host)
    assert {a: r.hostname for a, r in rows.items()} == {
        "172.29.40.10": "shop-web",
        "fd00:29:40::10": "shop-web",
    }

    # The address as typed by hand must not read as a change at every sync.
    again = await _sync(db_session, host, networks, containers)
    assert (again.addresses_created, again.addresses_updated, again.addresses_deleted) == (0, 0, 0)


@pytest.mark.asyncio
async def test_running_container_wins_over_a_stopped_ones_address_7217(
    db_session: AsyncSession,
) -> None:
    host = await _make_host(db_session, include_stopped_containers=True)
    containers = [
        _ctr("old", {"shopnet": _on(fixed="172.29.40.10")}, state="exited"),
        _ctr("new", {"shopnet": _on("172.29.40.10")}),
    ]

    await _sync(db_session, host, [_net("shopnet", "172.29.40.0/24")], containers)

    assert (await _rows(db_session, host))["172.29.40.10"].hostname == "new"


@pytest.mark.asyncio
async def test_stopped_fixed_address_stays_out_with_the_switch_off_7217(
    db_session: AsyncSession,
) -> None:
    host = await _make_host(db_session)
    containers = [_ctr("shop-web", {"shopnet": _on(fixed="172.29.40.10")}, state="exited")]

    await _sync(db_session, host, [_net("shopnet", "172.29.40.0/24")], containers)

    assert await _rows(db_session, host) == {}
