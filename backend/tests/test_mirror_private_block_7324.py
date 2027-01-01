"""A mirror's private block never stands beside the blocks that it contains (#7324).

Docker, Kubernetes, OPNsense, Proxmox and UniFi put ``Private 10.0.0.0/8``, or the same
for another private range, at the top level of their IP space. They did so also when a
block made by hand had the network already, and left the blocks in that range beside it.
Resize then refused every growth in those blocks, and the Trash every Restore of one.

Each mirror's own reconcile function runs here with its client stubbed. What a person
does goes through the API.
"""

from __future__ import annotations

import asyncio
import ipaddress
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import event, select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased
from structlog.testing import capture_logs

from app.api.v1.ipam.router import _update_block_utilization
from app.models.asn import ASN
from app.models.audit import AuditLog
from app.models.dhcp import DHCPServerGroup
from app.models.dns import DNSServerGroup
from app.models.ipam import IPBlock, IPSpace
from app.models.unifi import UnifiController
from app.models.vrf import VRF
from app.services import integration_blocks, lock_order
from app.services.docker.reconcile import reconcile_host
from app.services.integration_blocks import nest_blocks
from app.services.kubernetes.reconcile import reconcile_cluster
from app.services.opnsense.reconcile import reconcile_router
from app.services.proxmox.client import _ProxmoxNetworkIface
from app.services.proxmox.reconcile import reconcile_node
from tests import conftest
from tests import test_docker_reconcile as docker_t
from tests import test_kubernetes_reconcile as k8s_t
from tests import test_opnsense_reconcile as opn_t
from tests import test_proxmox_reconcile as pve_t
from tests.test_mirror_resized_network_6830 import Unifi, _subnets
from tests.test_tailscale_token_expiry_2138 import _headers

PRIVATE = "172.16.0.0/12"
NET, GROWN = "172.30.30.0/24", "172.30.30.0/23"
# Made by hand: the block that has the network, another one in the private range with a
# subnet and a block in it, and one outside the range.
HOME, OTHER, OUTSIDE = "172.30.0.0/16", "172.20.0.0/16", "10.20.0.0/16"
LAN, INNER = "172.20.4.0/24", "172.20.8.0/21"


@dataclass
class Mirror:
    db: AsyncSession
    space_id: uuid.UUID
    target: Any
    run: Callable[[Any, tuple[str, ...]], Awaitable[Any]]

    def __post_init__(self) -> None:
        self.id = self.target.id

    async def sync(self, *networks: str) -> Any:
        """One sync of a source that has these networks."""
        target = await self.db.get(type(self.target), self.id, populate_existing=True)
        summary = await self.run(target, networks)
        assert summary.ok, summary.error
        assert target.name  # which the sync task reads afterwards
        return summary


def _gateway(cidr: str) -> str:
    return str(ipaddress.ip_network(cidr)[1])


def _on_wire(cidr: str) -> str:
    return f"{_gateway(cidr)}/{cidr.partition('/')[2]}"


async def _docker(db: AsyncSession, space: IPSpace) -> Mirror:
    host = await docker_t._make_host(db, space)

    async def run(target: Any, networks: tuple[str, ...]) -> Any:
        engine = docker_t._engine([(f"n{i}", c, _gateway(c)) for i, c in enumerate(networks)], [])
        with docker_t._patch_client(engine):
            return await reconcile_host(db, target)

    return Mirror(db, space.id, host, run)


async def _kubernetes(db: AsyncSession, space: IPSpace) -> Mirror:
    cluster = await k8s_t._make_cluster(db, space, pod_cidr="", service_cidr="")

    async def run(target: Any, networks: tuple[str, ...]) -> Any:
        target.pod_cidr, target.service_cidr = (*networks, "", "")[:2]
        await db.commit()
        with k8s_t._patch_client(k8s_t._FakeClient()):
            return await reconcile_cluster(db, target)

    return Mirror(db, space.id, cluster, run)


async def _opnsense(db: AsyncSession, space: IPSpace) -> Mirror:
    router = await opn_t._make_router(db, space)

    async def run(target: Any, networks: tuple[str, ...]) -> Any:
        interfaces = [
            opn_t._iface(f"opt{i}", f"igb{i}", _gateway(c), c, f"LAN {i}")
            for i, c in enumerate(networks)
        ]
        with opn_t._patch_client(opn_t._FakeClient(interfaces=interfaces)):
            return await reconcile_router(db, target)

    return Mirror(db, space.id, router, run)


async def _proxmox(db: AsyncSession, space: IPSpace) -> Mirror:
    node = await pve_t._make_node(db, space)

    async def run(target: Any, networks: tuple[str, ...]) -> Any:
        bridges = [
            _ProxmoxNetworkIface(
                node="pve01", iface=f"vmbr{i}", iface_type="bridge", cidr=_on_wire(c), active=True
            )
            for i, c in enumerate(networks)
        ]
        with pve_t._patch_client(pve_t._FakeClient(networks={"pve01": bridges})):
            return await reconcile_node(db, target)

    return Mirror(db, space.id, node, run)


async def _unifi(db: AsyncSession, space: IPSpace) -> Mirror:
    controller = UnifiController(
        name=f"c-{uuid.uuid4().hex[:6]}", host="192.0.2.10", ipam_space_id=space.id
    )
    db.add(controller)
    await db.flush()
    space_id = space.id

    async def run(target: Any, networks: tuple[str, ...]) -> Any:
        return await Unifi(await db.get_one(IPSpace, space_id), target).sync(
            db, {f"n{i}": (_on_wire(c), None) for i, c in enumerate(networks)}
        )

    return Mirror(db, space_id, controller, run)


type Make = Callable[[AsyncSession, IPSpace], Awaitable[Mirror]]
MIRRORS: list[Make] = [_docker, _kubernetes, _opnsense, _proxmox, _unifi]
every_mirror = pytest.mark.parametrize("make", MIRRORS, ids=lambda make: make.__name__.strip("_"))


async def _space(db: AsyncSession) -> IPSpace:
    space = IPSpace(name=f"s-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    return space


class Person:
    """Somebody at the console, signed in as a superadmin."""

    def __init__(self, http: AsyncClient, headers: dict[str, str]) -> None:
        self.http, self.headers = http, headers

    async def ask(self, method: str, path: str, expect: int = 200, **json: Any) -> Any:
        answer = await self.http.request(
            method, f"/api/v1{path}", headers=self.headers, json=json or None
        )
        assert answer.status_code == expect, answer.text
        return answer.json() if answer.content else None

    async def makes_block(
        self, space_id: uuid.UUID, network: str, parent: uuid.UUID | None = None, **more: Any
    ) -> uuid.UUID:
        if parent is not None:
            more["parent_block_id"] = str(parent)
        body = {"space_id": str(space_id), "network": network, "name": "by hand", **more}
        return uuid.UUID((await self.ask("POST", "/ipam/blocks", 201, **body))["id"])

    async def makes_subnet(self, space_id: uuid.UUID, network: str, block: uuid.UUID) -> uuid.UUID:
        body = {"space_id": str(space_id), "network": network, "block_id": str(block)}
        return uuid.UUID((await self.ask("POST", "/ipam/subnets", 201, **body))["id"])

    async def is_refused(self, kind: str, row_id: uuid.UUID, new_cidr: str) -> list[str]:
        """What the preview of Resize has against ``new_cidr``."""
        path = f"/ipam/{kind}s/{row_id}/resize/preview"
        return [c["detail"] for c in (await self.ask("POST", path, new_cidr=new_cidr))["conflicts"]]

    async def deletes(self, block: uuid.UUID) -> None:
        await self.ask("DELETE", f"/ipam/blocks/{block}?force=true", 204)

    async def restores(self, block: uuid.UUID) -> None:
        await self.ask("POST", f"/admin/trash/ip_block/{block}/restore")


@pytest.fixture
async def person(client: AsyncClient, db_session: AsyncSession) -> Person:
    return Person(client, await _headers(db_session))


async def _tree(db: AsyncSession, space_id: uuid.UUID) -> dict[str, str | None]:
    """Each live block of the space with the block that it is under."""
    above = aliased(IPBlock)
    rows = await db.execute(
        select(IPBlock.network, above.network)
        .outerjoin(above, above.id == IPBlock.parent_block_id)
        .where(IPBlock.space_id == space_id)
    )
    return {str(network): parent and str(parent) for network, parent in rows}


async def _block(db: AsyncSession, space_id: uuid.UUID, network: str) -> IPBlock:
    return (
        await db.execute(
            select(IPBlock)
            .where(IPBlock.space_id == space_id, IPBlock.network == network)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()


async def _moves(db: AsyncSession) -> list[tuple[str, dict[str, Any]]]:
    """What the audit log says of the blocks that a sync moved."""
    rows = await db.execute(
        select(AuditLog)
        .where(AuditLog.resource_type == "ip_block", AuditLog.user_display_name == "system")
        .order_by(AuditLog.resource_display)
    )
    return [(row.resource_id, row.new_value) for row in rows.scalars()]


async def _add_private(db: AsyncSession, space_id: uuid.UUID, **settings: Any) -> IPBlock:
    """The private block as 1.1.1 made it: at the top level, whatever stands there."""
    block = IPBlock(
        space_id=space_id,
        network=PRIVATE,
        name=f"Private {PRIVATE}",
        description=f"Auto-created as the private-address parent for {NET}",
        **settings,
    )
    db.add(block)
    await db.commit()
    return block


async def _of_an_older_release(db: AsyncSession, person: Person, make: Make) -> Mirror:
    """A space with HOME, OTHER and LAN made by hand, after a first sync by 1.1.1."""
    mirror = await make(db, await _space(db))
    await db.commit()
    await person.makes_block(mirror.space_id, HOME)
    other = await person.makes_block(mirror.space_id, OTHER)
    await person.makes_subnet(mirror.space_id, LAN, other)
    await mirror.sync(NET)
    if PRIVATE not in await _tree(db, mirror.space_id):
        await _add_private(db, mirror.space_id)
    for block in (await db.execute(select(IPBlock))).scalars():
        block.parent_block_id = None
    await db.commit()
    return mirror


BESIDE = {PRIVATE: None, HOME: None, OTHER: None}
UNDER = {PRIVATE: None, HOME: PRIVATE, OTHER: PRIVATE}


# ── When it comes, and what it takes in ───────────────────────────────


@every_mirror
@pytest.mark.asyncio
async def test_none_comes_when_a_block_has_the_network(
    db_session: AsyncSession, person: Person, make: Make
) -> None:
    db = db_session
    mirror = await make(db, await _space(db))
    await db.commit()
    home = await person.makes_block(mirror.space_id, HOME)
    other = await person.makes_block(mirror.space_id, OTHER)
    lan = await person.makes_subnet(mirror.space_id, LAN, other)

    summary = await mirror.sync(NET)

    assert await _tree(db, mirror.space_id) == {HOME: None, OTHER: None}
    assert summary.blocks_created == 0
    mirrored = (await _subnets(db, mirror.space_id))[NET]
    assert mirrored.block_id == home
    assert await person.is_refused("subnet", lan, "172.20.4.0/23") == []
    assert await person.is_refused("subnet", mirrored.id, GROWN) == []
    assert await person.is_refused("block", other, "172.20.0.0/15") == []


@every_mirror
@pytest.mark.asyncio
async def test_one_that_is_needed_takes_in_the_blocks_in_its_range(
    db_session: AsyncSession, person: Person, make: Make
) -> None:
    db = db_session
    mirror = await make(db, await _space(db))
    await db.commit()
    other = await person.makes_block(mirror.space_id, OTHER)
    await person.makes_block(mirror.space_id, INNER, other)
    await person.makes_block(mirror.space_id, OUTSIDE)
    lan = await person.makes_subnet(mirror.space_id, LAN, other)

    for _ in range(2):
        await mirror.sync(NET)
        tree = await _tree(db, mirror.space_id)
        assert tree == {PRIVATE: None, OTHER: PRIVATE, INNER: OTHER, OUTSIDE: None}

    mirrored = (await _subnets(db, mirror.space_id))[NET].block_id
    private = await _block(db, mirror.space_id, PRIVATE)
    assert mirrored == private.id
    assert await person.is_refused("subnet", lan, "172.20.4.0/23") == []
    assert await person.is_refused("block", other, "172.20.0.0/15") == []
    # Who moved it, and why.
    [(moved, said)] = await _moves(db)
    assert moved == str(other)
    assert said["parent_block_id"] == str(private.id) and said["target_id"] == str(mirror.id)
    assert said["integration"] == make.__name__.strip("_")
    assert PRIVATE in said["reason"]
    # Its counters have what came into it: a recount finds nothing else.
    private = await _block(db, mirror.space_id, PRIVATE)
    counted = private.allocated_ips, private.total_ips, private.utilization_percent
    assert counted[0] >= 3 and counted[1] == 2**20
    await _update_block_utilization(db, private.id)
    assert (private.allocated_ips, private.total_ips, private.utilization_percent) == counted


# ── A space that an older release left ────────────────────────────────


@every_mirror
@pytest.mark.asyncio
async def test_such_a_space_is_put_right_by_the_next_sync(
    db_session: AsyncSession, person: Person, make: Make
) -> None:
    db = db_session
    mirror = await _of_an_older_release(db, person, make)
    subnets = {
        cidr: (s.id, s.block_id) for cidr, s in (await _subnets(db, mirror.space_id)).items()
    }
    assert await _tree(db, mirror.space_id) == BESIDE and await _moves(db) == []

    for _ in range(2):
        await mirror.sync(NET)
        assert await _tree(db, mirror.space_id) == UNDER
        assert len(await _moves(db)) == 2
    now = await _subnets(db, mirror.space_id)
    assert {cidr: (s.id, s.block_id) for cidr, s in now.items()} == subnets


@every_mirror
@pytest.mark.asyncio
async def test_a_network_that_grows_is_followed_in_such_a_space(
    db_session: AsyncSession, person: Person, make: Make
) -> None:
    db = db_session
    mirror = await _of_an_older_release(db, person, make)
    subnet = (await _subnets(db, mirror.space_id))[NET]
    subnet.tags = {"owner": "facilities"}  # or the mirror would replace it
    await db.commit()
    sid = subnet.id

    summary = await mirror.sync(GROWN)

    subnets = await _subnets(db, mirror.space_id)
    assert set(subnets) == {GROWN, LAN} and subnets[GROWN].id == sid, summary.warnings
    assert not any("not resized" in warning for warning in summary.warnings)
    assert await _tree(db, mirror.space_id) == UNDER


@pytest.mark.asyncio
async def test_a_block_goes_under_the_smallest_one_that_holds_it(
    db_session: AsyncSession, person: Person
) -> None:
    """Somebody has made blocks in the private one since, as New Block told them to."""
    db = db_session
    mirror = await _of_an_older_release(db, person, _docker)
    private = (await _block(db, mirror.space_id, PRIVATE)).id
    wide, narrow = "172.16.0.0/13", "172.20.0.0/14"
    await person.makes_block(mirror.space_id, wide, private)
    await person.makes_block(mirror.space_id, narrow, (await _block(db, mirror.space_id, wide)).id)

    await mirror.sync(NET)

    assert await _tree(db, mirror.space_id) == {
        PRIVATE: None,
        HOME: PRIVATE,
        wide: PRIVATE,
        narrow: wide,
        OTHER: narrow,
    }


@pytest.mark.parametrize("deleted", [False, True], ids=["live", "in the Trash"])
@pytest.mark.parametrize("settings", [False, True], ids=["bare", "with settings"])
@pytest.mark.asyncio
async def test_a_block_that_somebody_put_past_another_one(
    db_session: AsyncSession, person: Person, settings: bool, deleted: bool
) -> None:
    """INNER is in OTHER's range, but was made in the private block: New Block names the
    first of the two that has it. With OTHER in the private block as well, the two would
    overlap at one level, and INNER would not come back from the Trash any more. So it goes
    under OTHER, or, when it would get a setting there, both stay where they are."""
    db = db_session
    mirror = await _of_an_older_release(db, person, _docker)
    private = (await _block(db, mirror.space_id, PRIVATE)).id
    inner = await person.makes_block(mirror.space_id, INNER, private)
    if settings:
        (await _block(db, mirror.space_id, OTHER)).ddns_inherit_settings = False
        await db.commit()
    if deleted:
        await person.deletes(inner)

    await mirror.sync(NET)

    if not deleted:
        await person.deletes(inner)
    await person.restores(inner)
    assert await _tree(db, mirror.space_id) == (
        {PRIVATE: None, HOME: PRIVATE, OTHER: None, INNER: PRIVATE}
        if settings
        else {**UNDER, INNER: OTHER}
    )
    assert len(await _moves(db)) == (1 if settings else 3)
    lan = (await _subnets(db, mirror.space_id))[LAN]
    assert await person.is_refused("subnet", lan.id, "172.20.4.0/23") == []


# ── What a move may not change ────────────────────────────────────────


async def _in_effect(person: Person, *rows: tuple[str, uuid.UUID]) -> list[Any]:
    """The settings that hold for each block and subnet, whoever they come from."""
    kinds = ("dns", "ddns", "dhcp", "fields")
    return [
        await person.ask("GET", f"/ipam/{kind}s/{row_id}/effective-{what}")
        for kind, row_id in rows
        for what in kinds
    ]


@pytest.mark.parametrize("own", [False, True], ids=["of the space", "of its own"])
@pytest.mark.asyncio
async def test_a_moved_block_keeps_its_settings(
    db_session: AsyncSession, person: Person, own: bool
) -> None:
    db = db_session
    mirror = await _of_an_older_release(db, person, _unifi)
    groups = [DNSServerGroup(name="dns-a"), DNSServerGroup(name="dns-b")]
    dhcp = [DHCPServerGroup(name="dhcp-a"), DHCPServerGroup(name="dhcp-b")]
    db.add_all([*groups, *dhcp])
    await db.flush()
    space = await db.get(IPSpace, mirror.space_id, populate_existing=True)
    other = await _block(db, mirror.space_id, OTHER)
    for n, row in enumerate([space, other] if own else [space]):
        row.dns_group_ids, row.dhcp_server_group_id = [str(groups[n].id)], dhcp[n].id
        row.ddns_enabled, row.ddns_domain_override = True, f"{n}.example.test"
        row.tags = {"site": f"s{n}"}
    if own:
        other.dns_inherit_settings = other.dhcp_inherit_settings = False
        other.ddns_inherit_settings = False
        other.custom_fields = {"room": "b2"}
    await db.commit()
    rows = [("block", other.id), ("subnet", (await _subnets(db, mirror.space_id))[LAN].id)]
    before = await _in_effect(person, *rows)
    assert f"{int(own)}.example.test" in str(before) and f"s{int(own)}" in str(before)

    await mirror.sync(NET)

    assert await _tree(db, mirror.space_id) == UNDER
    assert await _in_effect(person, *rows) == before


SETTINGS: dict[str, Any] = {
    "dns_inherit_settings": False,
    "dhcp_inherit_settings": False,
    "ddns_inherit_settings": False,
    "do_not_probe": True,
    "custom_fields": {"room": "b2"},
    "tags": {"site": "s1"},
    "vrf_id": lambda: VRF(name="red"),
    "asn_id": lambda: ASN(number=64512),
}


@pytest.mark.parametrize("setting", SETTINGS)
@pytest.mark.asyncio
async def test_a_private_block_with_settings_takes_nothing_in(
    db_session: AsyncSession, person: Person, monkeypatch: pytest.MonkeyPatch, setting: str
) -> None:
    """Somebody gave it some since, and what is inside would take them over. It is no
    obstacle to Resize either way, and no sync locks the space for it."""
    db = db_session
    mirror = await _of_an_older_release(db, person, _docker)
    value = SETTINGS[setting]
    if callable(value):
        db.add(row := value())
        await db.flush()
        value = row.id
    setattr(await _block(db, mirror.space_id, PRIVATE), setting, value)
    await db.commit()
    monkeypatch.setattr(integration_blocks, "lock_ipam_restructure", _never)

    await mirror.sync(NET)

    assert await _tree(db, mirror.space_id) == BESIDE
    lan = (await _subnets(db, mirror.space_id))[LAN]
    assert await person.is_refused("subnet", lan.id, "172.20.4.0/23") == []
    assert await person.is_refused("block", lan.block_id, "172.20.0.0/15") == []


async def _never(*_: Any, **__: Any) -> None:
    raise AssertionError("took the locks of a restructure")


@pytest.mark.asyncio
async def test_nothing_goes_under_a_block_of_an_integration(
    db_session: AsyncSession, person: Person
) -> None:
    """A network outside the private ranges has a block of its own size, which goes when
    the network does. With a block in it, it would stay for good."""
    db = db_session
    mirror = await _docker(db, await _space(db))
    await db.commit()
    mine = await person.makes_block(mirror.space_id, "198.19.10.64/26")
    await mirror.sync("198.19.10.0/24")
    tree = await _tree(db, mirror.space_id)
    assert tree == {"198.19.10.0/24": None, "198.19.10.64/26": None}
    assert await person.is_refused("block", mine, "198.19.10.0/25") == [
        f"New CIDR overlaps existing subnet 198.19.10.0/24 "
        f"(id={(await _subnets(db, mirror.space_id))['198.19.10.0/24'].id})"
    ]
    await mirror.sync()
    assert await _tree(db, mirror.space_id) == {"198.19.10.64/26": None}


# ── Two sessions at once ──────────────────────────────────────────────


@every_mirror
@pytest.mark.asyncio
async def test_a_steady_sync_takes_no_lock_and_asks_once(
    db_session: AsyncSession, person: Person, monkeypatch: pytest.MonkeyPatch, make: Make
) -> None:
    db = db_session
    mirror = await _of_an_older_release(db, person, make)
    await person.deletes((await _block(db, mirror.space_id, OTHER)).id)
    await mirror.sync(NET)
    monkeypatch.setattr(integration_blocks, "lock_ipam_restructure", _never)
    await mirror.sync(NET)

    asked: list[str] = []

    def note(_c: Any, _cur: Any, statement: str, *_: Any) -> None:
        asked.append(statement)

    event.listen(conftest._test_engine.sync_engine, "before_cursor_execute", note)
    try:
        await nest_blocks(db, "docker_host_id", mirror.id, mirror.space_id)
    finally:
        event.remove(conftest._test_engine.sync_engine, "before_cursor_execute", note)
    assert len(asked) == 1, asked


async def _holds(other: AsyncSession, what: str, space_id: uuid.UUID) -> None:
    if what == "the space":  # as New Subnet does
        await lock_order.lock_ipam_spaces(other, [space_id])
    elif what == "its tree":  # as New Address does
        await lock_order.share_ipam_tree(other, [space_id])
    else:  # as Edit Block does
        (await _block(other, space_id, OTHER)).description = "floor 2"
        await other.flush()


@pytest.mark.parametrize("what", ["the space", "its tree", "the block"])
@pytest.mark.asyncio
async def test_a_sync_leaves_it_to_the_next_one_while_somebody_works_there(
    db_session: AsyncSession, person: Person, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    db = db_session
    mirror = await _of_an_older_release(db, person, _docker)
    monkeypatch.setattr(lock_order, "IPAM_SPACE_LOCK_TIMEOUT", "200ms")
    async with conftest._TestSessionLocal() as other:
        await _holds(other, what, mirror.space_id)
        await mirror.sync(NET)
        assert await _tree(db, mirror.space_id) == BESIDE and await _moves(db) == []
        await db.rollback()
        await other.commit()
    await mirror.sync(NET)
    assert await _tree(db, mirror.space_id) == UNDER


@pytest.mark.parametrize("what", ["a fault of ours", "an error of the database"])
@pytest.mark.asyncio
async def test_what_goes_wrong_there_does_not_fail_the_sync(
    db_session: AsyncSession, person: Person, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    """The sync is done by then. Its target would show an error, at every sync."""
    db = db_session
    mirror = await _of_an_older_release(db, person, _docker)

    async def fails(session: AsyncSession, _: Any) -> None:
        assert (await session.scalars(select(IPBlock.parent_block_id))).first() is not None
        if what == "an error of the database":
            await session.execute(text("SELECT 1/0"))
        raise RuntimeError(what)

    with monkeypatch.context() as patched, capture_logs() as logs:
        patched.setattr("app.api.v1.ipam.router._update_blocks_utilization", fails)
        await mirror.sync(NET)
    assert await _tree(db, mirror.space_id) == BESIDE and await _moves(db) == []
    [said] = [log for log in logs if log["event"] == "ip_blocks_not_nested"]
    assert said["log_level"] == "warning" and said["space_id"] == str(mirror.space_id)
    await mirror.sync(NET)
    assert await _tree(db, mirror.space_id) == UNDER


async def _until_waiting(sessions: int = 1) -> None:
    async with conftest._TestSessionLocal() as watch:
        for _ in range(500):
            waiting = await watch.scalar(
                text(
                    "SELECT count(*) FROM pg_stat_activity"
                    " WHERE datname = current_database() AND wait_event_type = 'Lock'"
                )
            )
            if waiting == sessions:
                return
            await watch.rollback()
            await asyncio.sleep(0.01)
    raise AssertionError("nobody waits for a lock")


@pytest.mark.parametrize("did", ["moved the block", "gave the private one settings"])
@pytest.mark.asyncio
async def test_a_sync_looks_again_once_it_has_the_space(
    db_session: AsyncSession, person: Person, did: str
) -> None:
    db = db_session
    mirror = await _of_an_older_release(db, person, _docker)
    async with conftest._TestSessionLocal() as other:
        await lock_order.lock_ipam_restructure(
            other, space_ids=[mirror.space_id], hold=False, write_lock=True
        )
        sync = asyncio.create_task(mirror.sync(NET))
        await _until_waiting()
        private = await _block(other, mirror.space_id, PRIVATE)
        if did == "moved the block":
            (await _block(other, mirror.space_id, OTHER)).parent_block_id = private.id
        else:
            private.tags = {"site": "s1"}
        await other.commit()
        await sync
    moved = did == "moved the block"
    assert await _tree(db, mirror.space_id) == (UNDER if moved else BESIDE)
    assert len(await _moves(db)) == (1 if moved else 0)


@pytest.mark.asyncio
async def test_two_syncs_at_once_move_a_block_once(
    db_session: AsyncSession, person: Person
) -> None:
    db = db_session
    mirror = await _of_an_older_release(db, person, _docker)

    async def nest() -> None:
        async with conftest._TestSessionLocal() as session:
            await nest_blocks(session, "docker_host_id", mirror.id, mirror.space_id)

    async with conftest._TestSessionLocal() as other:
        await lock_order.lock_ipam_spaces(other, [mirror.space_id])
        both = asyncio.gather(nest(), nest())
        await _until_waiting(2)
        await other.rollback()
        await both
    assert await _tree(db, mirror.space_id) == UNDER
    assert len(await _moves(db)) == 2


# ── The Trash ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("older", [False, True], ids=["new space", "older release"])
@pytest.mark.asyncio
async def test_a_block_made_by_hand_comes_back_from_the_trash(
    db_session: AsyncSession, person: Person, older: bool
) -> None:
    db = db_session
    if older:
        mirror = await _of_an_older_release(db, person, _docker)
    else:
        mirror = await _docker(db, await _space(db))
        await db.commit()
        await person.makes_block(mirror.space_id, HOME)
    await mirror.sync(NET)
    tree = await _tree(db, mirror.space_id)
    for cidr in [HOME, PRIVATE] if older else [HOME]:
        block = (await _block(db, mirror.space_id, cidr)).id
        await person.deletes(block)
        assert cidr not in await _tree(db, mirror.space_id)
        await person.restores(block)
        assert await _tree(db, mirror.space_id) == tree
    assert (await _subnets(db, mirror.space_id))[NET].block_id


@pytest.mark.parametrize("older", [False, True], ids=["new space", "older release"])
@pytest.mark.asyncio
async def test_a_block_that_was_in_the_trash_already_comes_back(
    db_session: AsyncSession, person: Person, older: bool
) -> None:
    """Its Restore was refused, as the private block stood around it at the top level."""
    db = db_session
    if older:
        mirror = await _of_an_older_release(db, person, _docker)
        other = (await _block(db, mirror.space_id, OTHER)).id
    else:
        mirror = await _docker(db, await _space(db))
        await db.commit()
        other = await person.makes_block(mirror.space_id, OTHER)
        await person.makes_subnet(mirror.space_id, LAN, other)
    await person.deletes(other)

    await mirror.sync(NET)

    assert OTHER not in await _tree(db, mirror.space_id)
    assert str(other) in [moved for moved, _ in await _moves(db)]
    await person.restores(other)
    assert (await _tree(db, mirror.space_id))[OTHER] == PRIVATE
    assert (await _subnets(db, mirror.space_id))[LAN].block_id == other


@pytest.mark.asyncio
async def test_the_trash_has_it_as_any_block_that_is_in_another_one(
    db_session: AsyncSession, person: Person
) -> None:
    db = db_session
    mirror = await _of_an_older_release(db, person, _docker)
    private = (await _block(db, mirror.space_id, PRIVATE)).id
    other = (await _block(db, mirror.space_id, OTHER)).id
    await person.deletes(other)
    await mirror.sync(NET)

    await person.deletes(private)
    refused = await person.ask("POST", f"/admin/trash/ip_block/{other}/restore", 409)
    assert PRIVATE in str(refused) and "Trash" in str(refused)
    await person.restores(private)
    assert await _tree(db, mirror.space_id) == {PRIVATE: None, HOME: PRIVATE}
    await person.ask("DELETE", f"/admin/trash/ip_block/{other}", 204)
    assert await _tree(db, mirror.space_id) == {PRIVATE: None, HOME: PRIVATE}
    assert set(await _subnets(db, mirror.space_id)) == {NET}


# ── Resize, where no sync comes any more ──────────────────────────────


@pytest.mark.asyncio
async def test_resize_inside_a_block_that_another_one_contains(
    db_session: AsyncSession, person: Person
) -> None:
    """The integration was deleted, and its private block stayed beside the others."""
    db = db_session
    space_id = (await _space(db)).id
    await db.commit()
    other = await person.makes_block(space_id, OTHER)
    lan = await person.makes_subnet(space_id, LAN, other)
    inner = await person.makes_block(space_id, "172.20.6.0/24", other)
    private = (await _add_private(db, space_id)).id

    await person.ask("POST", f"/ipam/subnets/{lan}/resize", new_cidr="172.20.4.0/23")
    await person.ask("POST", f"/ipam/blocks/{other}/resize", new_cidr="172.20.0.0/15")
    assert await _tree(db, space_id) == {
        PRIVATE: None,
        "172.20.0.0/15": None,
        "172.20.6.0/24": "172.20.0.0/15",
    }
    # What is in the way still is.
    for kind, row_id, cidr, named in [
        ("subnet", lan, "172.20.4.0/22", inner),
        ("block", other, PRIVATE, private),
        ("block", other, "172.0.0.0/8", private),
    ]:
        [refusal] = await person.is_refused(kind, row_id, cidr)
        assert "overlaps existing block" in refusal and str(named) in refusal
