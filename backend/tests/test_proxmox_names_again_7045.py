"""#7045: a Proxmox machine that was away for a sync has its name in DNS again.

Its row goes while it is stopped, or while its node is offline, and the records
that "Sync DNS" had published go with the row. They came back with nothing: the
row was there again, and the name was not. The real client and reconciler run
against the stand-in of ``test_proxmox_unread_6989``, and the names are
published through the API, as a person does it.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import event, select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified
from structlog.testing import capture_logs

from app.models.audit import AuditLog
from app.models.dns import DNSRecord, DNSRecordOp, DNSServer, DNSZone
from app.models.feature_module import FeatureModule
from app.models.ipam import IPAddress, IPSpace
from app.models.proxmox import ProxmoxNode
from app.services import withdrawn_names
from app.services.audit_chain import lock_audit_chain
from app.services.feature_modules import invalidate_cache
from app.services.proxmox import reconcile as pve_reconcile
from app.tasks import ipam_dns_sync
from tests.conftest import _test_engine, _TestSessionLocal
from tests.test_dhcp_static_readdress_live_lease import _superadmin_token
from tests.test_proxmox_unread_6989 import Cluster, _endpoint, _rows, _sync
from tests.test_subnet_trash_retracts_dns_1906 import _dns

APP1, APP2, DB1, BOX1 = "10.59.144.21", "10.59.144.22", "10.59.145.21", "10.59.144.71"
WEB1 = "10.59.144.25"
API = "/api/v1/ipam"

Names = set[tuple[str, str, str]]


class Site:
    """A Proxmox endpoint into a space with a DNS zone, and somebody at the console."""

    def __init__(self, client: AsyncClient, db: AsyncSession) -> None:
        self.http, self.db, self.pve = client, db, Cluster()
        self.pve.machines["web-1"] = ["pve1", 103, "qemu", "vmbr0", {}]
        self.pve.static["web-1"] = WEB1  # no agent in it, a fixed address
        self.pve.silent = {"web-1"}
        self.node: ProxmoxNode
        self.zone: DNSZone
        self.server: DNSServer
        self.headers: dict[str, str]

    async def open(self, **options: Any) -> Site:
        self.node = await _endpoint(self.db, **options)
        self.id = self.node.id
        group, self.server, self.zone = await _dns(self.db)
        space = await self.db.get(IPSpace, self.node.ipam_space_id)
        assert space is not None
        space.dns_group_ids, space.dns_zone_id = [str(group.id)], str(self.zone.id)
        self.headers = {"Authorization": f"Bearer {await _superadmin_token(self.db)}"}
        await self.db.commit()
        await self.sync()
        return self

    async def sync(self) -> dict[str, Any]:
        """One sync. Returns its audit entry."""
        await _sync(self.db, self.node, self.pve)
        return (await self.entries("proxmox.reconcile"))[-1]

    async def sync_elsewhere(self, *stopped: str) -> None:
        """A sync by another worker, which sees these machines stopped."""
        mine, self.pve.stopped = self.pve.stopped, set(stopped)
        async with _TestSessionLocal() as other:
            node = await other.get(ProxmoxNode, self.id)
            assert node is not None
            await _sync(other, node, self.pve)
        self.pve.stopped = mine

    async def entries(self, action: str) -> list[dict[str, Any]]:
        found = await self.db.scalars(
            select(AuditLog)
            .where(AuditLog.resource_id == str(self.node.id), AuditLog.action == action)
            .order_by(AuditLog.seq)
        )
        return [row.new_value for row in found]

    async def publish(
        self, *addresses: str, without: Callable[[dict[str, Any]], bool] = lambda m: False
    ) -> None:
        """Press "Sync DNS" on the space, with only ``addresses`` ticked."""
        base = f"{API}/spaces/{self.node.ipam_space_id}/dns-sync"
        shown = await self.http.get(f"{base}/preview", headers=self.headers)
        assert shown.status_code == 200, shown.text
        missing = [m for m in shown.json()["missing"] if m["ip_address"] in addresses]
        assert {m["ip_address"] for m in missing} == set(addresses)
        body = {
            "create_for_ip_ids": sorted({m["ip_id"] for m in missing}),
            "skip_records": [
                {k: m[k] for k in ("ip_id", "record_type", "zone_id")}
                for m in missing
                if without(m)
            ],
        }
        answer = await self.http.post(f"{base}/commit", headers=self.headers, json=body)
        assert answer.status_code == 200 and answer.json()["errors"] == [], answer.text

    async def names(self, *addresses: str) -> Names:
        """What DNS says of the addresses: (type, name, value)."""
        found = await self.db.execute(
            select(DNSRecord.record_type, DNSRecord.fqdn, DNSRecord.value, IPAddress.address)
            .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
            .where(IPAddress.proxmox_node_id == self.node.id)
        )
        return {
            (kind, name.rstrip("."), value.rstrip("."))
            for kind, name, value, address in found
            if str(address) in addresses
        }

    def fqdn(self, name: str) -> str:
        return f"{name}.{self.zone.name}".rstrip(".")

    async def remembered(self) -> dict[str, Any]:
        await self.db.refresh(self.node)
        return self.node.last_discovery["read"]["names"]


async def _put_record(site: Site, name: str, kind: str = "A", value: str = "192.0.2.9") -> None:
    """A record somebody makes by hand."""
    answer = await site.http.post(
        f"/api/v1/dns/groups/{site.zone.group_id}/zones/{site.zone.id}/records",
        headers=site.headers,
        json={"name": name, "record_type": kind, "value": value},
    )
    assert answer.status_code == 201, answer.text


# ── The machine is away, and back ──────────────────────────────────────


def _stopped(pve: Cluster) -> None:
    pve.stopped = {"app-1", "web-1", "box-1", "db-1"}


def _node_away(pve: Cluster) -> None:
    pve.offline = {"pve2"}


def _started(pve: Cluster) -> None:
    pve.stopped, pve.offline = set(), set()


def _failed_over(pve: Cluster) -> None:
    pve.machines["db-1"][0] = "pve1"
    pve.bridges["pve1"]["vmbr1"] = "10.59.145.2/24"


@pytest.mark.parametrize(
    ("away", "back", "addresses"),
    [
        (_stopped, _started, (APP1, WEB1, BOX1, DB1)),
        (_node_away, _started, (DB1,)),
        (_node_away, _failed_over, (DB1,)),
    ],
    ids=["stopped and started", "the node restarted", "started on another node"],
)
@pytest.mark.asyncio
async def test_a_machine_that_was_away_has_its_name_again(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    away: Callable[[Cluster], None],
    back: Callable[[Cluster], None],
    addresses: tuple[str, ...],
) -> None:
    woken: list[str] = []

    async def wake(*channels: str) -> None:
        woken.extend(channels)

    monkeypatch.setattr("app.core.agent_wake.publish_wake", wake)
    site = await Site(client, db_session).open()
    everything = (APP1, WEB1, BOX1, DB1)
    await site.publish(*everything)
    before = await site.names(*everything)
    assert ("A", site.fqdn("db-1"), DB1) in before
    assert len(before) == 2 * len(everything)  # a PTR beside each

    away(site.pve)
    entry = await site.sync()
    assert await site.names(*addresses) == set()
    assert {text.split(" ")[1].strip("()") for text in entry["names_withdrawn"]} == set(addresses)
    assert set(await site.remembered()) == set(addresses)
    assert await site.entries("dns-sync") == []
    entry = await site.sync()  # it is away for longer than one sync
    assert entry["names_withdrawn"] == []
    assert set(await site.remembered()) == set(addresses)

    ops_before = len((await db_session.scalars(select(DNSRecordOp))).all())
    woken.clear()
    back(site.pve)
    await site.sync()
    assert await site.names(*everything) == before
    ops = (await db_session.scalars(select(DNSRecordOp))).all()
    assert len(ops) - ops_before == 2 * len(addresses)  # the DNS server is told
    assert woken, "and at once"
    (said,) = await site.entries("dns-sync")
    assert {text.split(" ")[1].strip("()") for text in said["published_again"]} == set(addresses)
    assert said["not_published"] == []

    # It is over with that: nothing is remembered, and nothing is done twice.
    assert await site.remembered() == {}
    await site.sync()
    assert await site.names(*everything) == before
    assert len(await site.entries("dns-sync")) == 1


@pytest.mark.asyncio
async def test_with_include_stopped_an_address_from_the_agent_has_its_name_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A stopped machine's agent says nothing, so app-1 loses its row there too."""
    site = await Site(client, db_session).open(include_stopped=True)
    await site.publish(APP1, WEB1)
    before = await site.names(APP1, WEB1)
    site.pve.stopped = {"app-1", "web-1"}
    await site.sync()
    assert await site.names(APP1) == set() != await site.names(WEB1)
    site.pve.stopped = set()
    await site.sync()
    assert await site.names(APP1, WEB1) == before


@pytest.mark.asyncio
async def test_a_network_that_was_gone_with_its_machine(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Here the subnet goes too, and is made again."""
    site = await Site(client, db_session).open()
    await site.publish(DB1)
    before = await site.names(DB1)
    bridge = site.pve.bridges["pve2"].pop("vmbr1")
    machine = site.pve.machines.pop("db-1")
    await site.sync()
    assert DB1 not in await _rows(db_session, site.node)
    site.pve.bridges["pve2"]["vmbr1"], site.pve.machines["db-1"] = bridge, machine
    await site.sync()
    assert await site.names(DB1) == before


# ── Two syncs of one endpoint ──────────────────────────────────────────
#
# The sweep starts every 30 seconds, whether the last one is done or not, and it
# reads its endpoints' rows at its start. "Sync Now" can run beside it as well.


def _first(real: Callable[..., Awaitable[Any]], then: Callable[[], Awaitable[None]]) -> Any:
    """``real``, and before its first call ``then``."""
    done: list[bool] = []

    async def both(*args: Any, **kwargs: Any) -> Any:
        if not done:
            done.append(True)
            await then()
        return await real(*args, **kwargs)

    return both


@pytest.mark.parametrize("overtaken", ["before it asks Proxmox", "while it asks"])
@pytest.mark.asyncio
async def test_a_sync_that_began_earlier_keeps_what_another_has_withdrawn(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    overtaken: str,
) -> None:
    site = await Site(client, db_session).open()
    await site.publish(APP1, DB1)
    before = await site.names(APP1, DB1)

    async def other() -> None:
        await site.sync_elsewhere("app-1")

    site.pve.stopped = {"app-1", "db-1"}
    with monkeypatch.context() as patched:
        if overtaken == "while it asks":
            real = pve_reconcile.hold_unread
            patched.setattr(pve_reconcile, "hold_unread", _first(real, other))
        else:
            await other()
        entry = await site.sync()
    assert entry["names_withdrawn"] == [f"db-1 ({DB1})"]
    assert set(await site.remembered()) == {APP1, DB1}

    site.pve.stopped = set()
    await site.sync()
    assert await site.names(APP1, DB1) == before
    assert await site.remembered() == {}


@pytest.mark.parametrize("sees_stopped", ["db-1", "app-1"])
@pytest.mark.asyncio
async def test_another_sync_while_a_name_is_published(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    sees_stopped: str,
) -> None:
    """The commit after the publishing changes the memory too. The other sync either
    takes another name out, and has published app-1 itself by then, which is said once.
    Or it had asked while app-1 was stopped, and takes its row away again."""
    site = await Site(client, db_session).open()
    await site.publish(APP1, DB1)
    before = await site.names(APP1, DB1)
    site.pve.stopped = {"app-1"}
    await site.sync()

    async def other() -> None:
        await site.sync_elsewhere(sees_stopped)

    site.pve.stopped = set()
    with monkeypatch.context() as patched:
        patched.setattr(withdrawn_names, "_plan", _first(withdrawn_names._plan, other))
        await site.sync()
    said = await site.entries("dns-sync")
    if sees_stopped == "db-1":
        assert set(await site.remembered()) == {DB1}
        assert said == [{"published_again": [f"app-1 ({APP1})"], "not_published": []}]
    else:
        assert set(await site.remembered()) == {APP1} and said == []

    await site.sync()
    assert await site.names(APP1, DB1) == before
    assert await site.remembered() == {}


@pytest.mark.asyncio
async def test_a_name_that_another_sync_has_refused(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """While this one publishes in one subnet, the other looks at both."""
    site = await Site(client, db_session).open()
    await site.publish(APP1, DB1)
    site.pve.stopped = {"app-1", "db-1"}
    await site.sync()
    names, real, first = {APP1: "app-1", DB1: "db-1"}, withdrawn_names._publish, []

    async def publish(db: AsyncSession, subnet_id: Any, batch: Any, part: Any) -> Any:
        if not first:
            first.extend(part.values())
            (other,) = set(names) - set(first)
            await _put_record(site, names[other])
            await site.sync_elsewhere()
        return await real(db, subnet_id, batch, part)

    site.pve.stopped = set()
    monkeypatch.setattr(withdrawn_names, "_publish", publish)
    with capture_logs() as log:
        await site.sync()
    assert "withdrawn_names_not_published" not in {entry["event"] for entry in log}
    (said,) = await site.entries("dns-sync")
    assert said["published_again"] == [f"{names[first[0]]} ({first[0]})"]
    assert len(said["not_published"]) == 1
    assert await site.remembered() == {}


@pytest.mark.parametrize("step", ["withdraws", "publishes"])
@pytest.mark.asyncio
async def test_beside_an_edit_of_the_endpoint_and_another_sync(
    client: AsyncClient, db_session: AsyncSession, step: str
) -> None:
    """An edit takes the audit log's lock and then the endpoint's row, so the sync has
    to as well. A sync that has made an address holds the row's key to its end."""
    site = await Site(client, db_session).open()
    await site.publish(APP1, DB1)
    before = await site.names(APP1, DB1)
    site.pve.stopped = {"app-1"}
    if step == "publishes":
        await site.sync()
        site.pve.stopped = set()
    subnet_id = (await _rows(db_session, site.node))[APP2].subnet_id
    await db_session.commit()

    async with _TestSessionLocal() as edit, _TestSessionLocal() as another:
        another.add(IPAddress(subnet_id=subnet_id, address="10.59.144.99", proxmox_node_id=site.id))
        await another.flush()
        await lock_audit_chain(edit)
        sync = asyncio.create_task(site.sync())
        for _ in range(200):
            await asyncio.sleep(0.05)
            waits = await edit.scalar(
                text(
                    "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted"
                    " AND database = (SELECT oid FROM pg_database WHERE datname = current_database())"
                )
            )
            if waits:
                break
        assert waits == 1 and not sync.done()
        await edit.execute(text("SET LOCAL lock_timeout = '3s'"))
        await edit.execute(
            text("UPDATE proxmox_node SET description = 'edited' WHERE id = :id"), {"id": site.id}
        )
        await edit.commit()
        await asyncio.wait_for(sync, 30)
        await another.rollback()
    if step == "withdraws":
        assert set(await site.remembered()) == {APP1}
        site.pve.stopped = set()
        await site.sync()
    assert await site.names(APP1, DB1) == before
    assert await site.remembered() == {}


# ── What stays out of DNS ──────────────────────────────────────────────


@pytest.mark.asyncio
async def test_what_was_not_published_stays_out(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """app-2 never was, a person took box-1 out before it stopped, and of app-1
    only the forward name had been ticked."""
    site = await Site(client, db_session).open()
    await site.publish(BOX1)
    await site.publish(APP1, without=lambda m: m["record_type"] == "PTR")
    for record in await db_session.scalars(
        select(DNSRecord)
        .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
        .where(IPAddress.hostname == "box-1", IPAddress.proxmox_node_id == site.node.id)
    ):
        await db_session.delete(record)
    await db_session.commit()
    before = await site.names(APP1, APP2, BOX1)
    assert before == {("A", site.fqdn("app-1"), APP1)}

    site.pve.stopped = {"app-1", "app-2", "box-1"}
    await site.sync()
    site.pve.stopped = set()
    await site.sync()
    assert await site.names(APP1, APP2, BOX1) == before


@pytest.mark.asyncio
async def test_a_name_taken_out_right_after_is_not_made_twice(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    site = await Site(client, db_session).open()
    await site.publish(APP1)
    site.pve.stopped = {"app-1"}
    await site.sync()
    site.pve.stopped = set()
    await site.sync()
    for record in await db_session.scalars(select(DNSRecord).where(DNSRecord.name == "app-1")):
        await db_session.delete(record)
    await db_session.commit()
    await site.sync()
    assert ("A", site.fqdn("app-1"), APP1) not in await site.names(APP1)


@pytest.mark.asyncio
async def test_a_name_that_a_person_takes_out_while_a_sync_runs(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The machine is not away. Its records go, and its row stays."""
    site = await Site(client, db_session).open()
    await site.publish(APP1, APP2)
    others = await site.names(APP2)

    async def deletes() -> None:
        async with _TestSessionLocal() as other:
            for record in await other.scalars(
                select(DNSRecord)
                .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
                .where(IPAddress.hostname == "app-1", IPAddress.proxmox_node_id == site.id)
            ):
                await other.delete(record)
            await other.commit()

    with monkeypatch.context() as patched:
        real = pve_reconcile._apply_addresses
        patched.setattr(pve_reconcile, "_apply_addresses", _first(real, deletes))
        entry = await site.sync()
    assert await site.names(APP1, APP2) == others
    assert entry["names_withdrawn"] == [] and await site.entries("dns-sync") == []


@pytest.mark.parametrize("ticked", ["both", "PTR"])
@pytest.mark.asyncio
async def test_a_machine_that_was_renamed_after_it_was_published(
    client: AsyncClient, db_session: AsyncSession, ticked: str
) -> None:
    """The new name reached IPAM only, and nobody had published that one."""
    site = await Site(client, db_session).open()
    await site.publish(APP1, without=lambda m: ticked not in ("both", m["record_type"]))
    before = await site.names(APP1)
    had, has = ("app-1", "app-one") if ticked == "both" else map(site.fqdn, ("app-1", "app-one"))
    site.pve.machines["app-one"] = site.pve.machines.pop("app-1")
    await site.sync()
    assert await site.names(APP1) == before
    site.pve.stopped = {"app-one"}
    entry = await site.sync()
    assert entry["names_withdrawn"] == [f"{had} ({APP1})"]

    site.pve.stopped = set()
    await site.sync()
    assert await site.names(APP1) == set() and await site.remembered() == {}
    (said,) = await site.entries("dns-sync")
    why = f"{had} ({APP1}): its name in IPAM is {has} now"
    assert said == {"published_again": [], "not_published": [why]}
    await site.publish(APP1)  # a person can
    assert ("A", site.fqdn("app-one"), APP1) in await site.names(APP1)


@pytest.mark.parametrize("ticked", ["A", "PTR"])
@pytest.mark.asyncio
async def test_a_machine_of_which_only_one_record_was_renamed(
    client: AsyncClient, db_session: AsyncSession, ticked: str
) -> None:
    """Somebody ticked only the name on the DNS page, or only the PTR. That one
    does not come back without the name it says."""
    site = await Site(client, db_session).open()
    await site.publish(APP1)
    site.pve.machines["app-one"] = site.pve.machines.pop("app-1")
    await site.sync()
    base = f"{API}/spaces/{site.node.ipam_space_id}/dns-sync"
    shown = (await client.get(f"{base}/preview", headers=site.headers)).json()["mismatched"]
    (record,) = [m["record_id"] for m in shown if m["record_type"] == ticked]
    answer = await client.post(
        f"{base}/commit", headers=site.headers, json={"update_record_ids": [record]}
    )
    assert answer.status_code == 200 and answer.json()["updated"] == 1, answer.text
    named, points = ("app-one", "app-1") if ticked == "A" else ("app-1", "app-one")
    name = ("A", site.fqdn(named), APP1)
    pointer = ("PTR", "21.144.59.10.in-addr.arpa", site.fqdn(points))
    assert await site.names(APP1) == {name, pointer}

    site.pve.stopped = {"app-one"}
    assert (await site.sync())["names_withdrawn"] == [f"{named} ({APP1})"]
    site.pve.stopped = set()
    await site.sync()
    (said,) = await site.entries("dns-sync")
    if ticked == "A":
        assert await site.names(APP1) == {name}
        assert said == {"published_again": [f"app-one ({APP1})"], "not_published": []}
    else:
        assert await site.names(APP1) == set()
        why = f"app-1 ({APP1}): its name in IPAM is app-one now"
        assert said == {"published_again": [], "not_published": [why]}


@pytest.mark.parametrize("who", ["another machine", "a new name", "a new card"])
@pytest.mark.asyncio
async def test_another_machine_at_the_address(
    client: AsyncClient, db_session: AsyncSession, who: str
) -> None:
    """The address went to another machine meanwhile, or the machine is not the
    same by its name or by its MAC. That ends it, also for later."""
    site = await Site(client, db_session).open()
    await site.publish(APP1)
    machine = site.pve.machines.pop("app-1")
    await site.sync()
    assert set(await site.remembered()) == {APP1}
    name, vmid = {
        "another machine": ("app-7", 107),
        "a new name": ("app-1b", 101),
        "a new card": ("app-1", 999),
    }[who]
    site.pve.machines[name] = ["pve1", vmid, "qemu", "vmbr0", {"eth0": [APP1]}]
    await site.sync()
    assert (await _rows(db_session, site.node))[APP1].hostname == name
    assert await site.names(APP1) == set() and await site.remembered() == {}

    del site.pve.machines[name]
    await site.sync()
    site.pve.machines["app-1"] = machine
    await site.sync()
    assert await site.names(APP1) == set()
    assert await site.entries("dns-sync") == []


@pytest.mark.parametrize("what", ["A", "CNAME", "PTR", "machine"])
@pytest.mark.asyncio
async def test_a_name_that_something_else_has_by_then(
    client: AsyncClient, db_session: AsyncSession, what: str
) -> None:
    """Somebody gave the name to a machine that stands in, or the address a
    name. The audit log says why the name stays away, and it is not tried again."""
    site = await Site(client, db_session).open()
    await site.publish(APP1, DB1)
    site.pve.stopped = {"app-1", "db-1"}
    await site.sync()
    if what == "machine":
        site.pve.machines["APP-1"] = site.pve.machines.pop("app-2")
        await site.sync()
        await site.publish(APP2)
    elif what == "PTR":
        reverse = await db_session.scalar(
            select(DNSZone).where(
                DNSZone.group_id == site.zone.group_id, DNSZone.name.like("%144.59.10.in-addr%")
            )
        )
        assert reverse is not None
        forward, site.zone = site.zone, reverse
        await _put_record(site, "21", "PTR", "stand-in.example.")
        site.zone = forward
    else:
        await _put_record(site, "app-1", what, "192.0.2.9" if what == "A" else "elsewhere.example.")
    others = await site.names(APP2)

    site.pve.stopped = set()
    await site.sync()
    assert await site.names(APP1) == set()
    assert await site.names(APP2) == others
    assert ("A", site.fqdn("db-1"), DB1) in await site.names(DB1)  # the others are not held up
    (said,) = await site.entries("dns-sync")
    (why,) = said["not_published"]
    assert why.startswith(f"app-1 ({APP1}): ")
    assert "CNAME" in why if what == "CNAME" else "has been made since" in why
    assert await site.remembered() == {}
    await site.sync()
    assert len(await site.entries("dns-sync")) == 1


@pytest.mark.asyncio
async def test_two_machines_that_share_a_name_both_have_it_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Nothing took the name: it was on both before, and one is back a sync later."""
    site = await Site(client, db_session).open()
    site.pve.machines["APP-1"] = site.pve.machines.pop("app-2")
    await site.sync()
    await site.publish(APP1, APP2)
    before = await site.names(APP1, APP2)
    site.pve.stopped = {"app-1", "APP-1"}
    await site.sync()
    site.pve.stopped = {"APP-1"}
    await site.sync()
    site.pve.stopped = set()
    await site.sync()
    assert await site.names(APP1, APP2) == before
    assert {name.split(".")[0].lower() for _, name, _ in before if name[0] in "aA"} == {"app-1"}


@pytest.mark.asyncio
async def test_a_space_that_has_another_zone_by_then(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Nobody pressed "Sync DNS" for the new zone, so nothing is put into it."""
    site = await Site(client, db_session).open()
    await site.publish(APP1)
    site.pve.stopped = {"app-1"}
    await site.sync()
    other = DNSZone(group_id=site.zone.group_id, name=f"new-{uuid.uuid4().hex[:6]}.example.")
    db_session.add(other)
    await db_session.flush()
    space = await db_session.get(IPSpace, site.node.ipam_space_id)
    assert space is not None
    space.dns_zone_id = str(other.id)
    await db_session.commit()
    site.pve.stopped = set()
    await site.sync()
    assert await site.names(APP1) == set()
    (said,) = await site.entries("dns-sync")
    assert "DNS settings have changed since" in said["not_published"][0]


@pytest.mark.asyncio
async def test_it_ends_after_thirty_days(client: AsyncClient, db_session: AsyncSession) -> None:
    site = await Site(client, db_session).open()
    await site.publish(APP1, DB1)
    site.pve.stopped = {"app-1", "db-1"}
    await site.sync()
    names = await site.remembered()
    for address, days in ((APP1, 31), (DB1, 29)):
        names[address]["at"] = (datetime.now(UTC) - timedelta(days=days)).isoformat()
    flag_modified(site.node, "last_discovery")
    await db_session.commit()
    await site.sync()
    assert set(await site.remembered()) == {DB1}
    site.pve.stopped = set()
    await site.sync()
    assert await site.names(APP1) == set() != await site.names(DB1)


# ── Beside a DNS that does not do it now ───────────────────────────────


@pytest.mark.asyncio
async def test_a_batch_that_fails_waits_for_the_next_sync(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The sync is not failed by it, the other batches are published, and each
    is on record at once."""
    everything = (APP1, APP2, BOX1, WEB1, DB1)
    site = await Site(client, db_session).open()
    await site.publish(*everything)
    before = await site.names(*everything)
    _stopped(site.pve)
    site.pve.stopped.add("app-2")
    await site.sync()

    monkeypatch.setattr(ipam_dns_sync, "SYNC_BATCH_SIZE", 1)
    real, failed = ipam_dns_sync._sync_batch, []

    async def one_fails(db: AsyncSession, subnet_id: Any, batch: Any, **kwargs: Any) -> Any:
        done = await real(db, subnet_id, batch, **kwargs)
        if not failed:
            failed.append(batch)
            raise RuntimeError("canceling statement due to lock timeout")
        return done

    monkeypatch.setattr(ipam_dns_sync, "_sync_batch", one_fails)
    site.pve.stopped = set()
    await site.sync()
    assert site.node.last_sync_error is None and site.node.name  # still readable
    (missing,) = set(everything) - {value for _, _, value in await site.names(*everything)}
    assert set(await site.remembered()) == {missing}
    (said,) = await site.entries("dns-sync")
    assert len(said["published_again"]) == len(everything) - 1 and said["not_published"] == []

    await site.sync()
    assert await site.names(*everything) == before
    assert await site.remembered() == {}


@pytest.mark.asyncio
async def test_a_worker_that_is_killed_forgets_what_it_has_published(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = await Site(client, db_session).open()
    await site.publish(APP1, DB1)
    site.pve.stopped = {"app-1", "db-1"}
    await site.sync()

    class Killed(BaseException):
        pass

    real, batches = ipam_dns_sync._sync_batch, []

    async def the_second_is_cut_short(db: AsyncSession, subnet_id: Any, *a: Any, **k: Any) -> Any:
        batches.append(subnet_id)
        if len(batches) == 2:
            raise Killed
        return await real(db, subnet_id, *a, **k)

    monkeypatch.setattr(ipam_dns_sync, "_sync_batch", the_second_is_cut_short)
    site.pve.stopped = set()
    with pytest.raises(Killed):
        await site.sync()
    await db_session.rollback()
    remembered = set(await site.remembered())
    published = {value for kind, _, value in await site.names(APP1, DB1) if kind == "A"}
    assert len(remembered) == len(published) == 1 and remembered | published == {APP1, DB1}


@pytest.mark.asyncio
async def test_a_name_that_somebody_published_meanwhile(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The batch failed, and somebody pressed "Sync DNS" before the next sync."""
    site = await Site(client, db_session).open()
    await site.publish(APP1)
    before = await site.names(APP1)
    site.pve.stopped = {"app-1"}
    await site.sync()

    real = ipam_dns_sync._sync_batch

    async def fails(*args: Any, **kwargs: Any) -> Any:
        await real(*args, **kwargs)
        raise RuntimeError("canceling statement due to lock timeout")

    with monkeypatch.context() as patched:
        patched.setattr(ipam_dns_sync, "_sync_batch", fails)
        site.pve.stopped = set()
        await site.sync()
    assert site.node.name  # still readable
    assert set(await site.remembered()) == {APP1}
    await site.publish(APP1)
    await site.sync()
    assert await site.names(APP1) == before
    assert await site.remembered() == {} and await site.entries("dns-sync") == []


@pytest.mark.parametrize(
    ("error", "why"),
    [(f"{APP1}: the name is an alias", "the name is an alias"), ("", "IPAM did not publish it")],
)
@pytest.mark.asyncio
async def test_a_name_that_ipam_does_not_publish(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    error: str,
    why: str,
) -> None:
    """Something came between the look and the batch."""
    site = await Site(client, db_session).open()
    await site.publish(APP1)
    site.pve.stopped = {"app-1"}
    await site.sync()

    async def publishes_nothing(*_: Any, errors: list[str]) -> None:
        errors.append(error)

    monkeypatch.setattr(ipam_dns_sync, "_sync_batch", publishes_nothing)
    site.pve.stopped = set()
    await site.sync()
    (said,) = await site.entries("dns-sync")
    assert said == {"published_again": [], "not_published": [f"app-1 ({APP1}): {why}"]}
    assert await site.remembered() == {}


@pytest.mark.asyncio
async def test_while_dns_is_switched_off_it_waits(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    site = await Site(client, db_session).open()
    await site.publish(APP1)
    before = await site.names(APP1)
    site.pve.stopped = {"app-1"}
    await site.sync()
    off = FeatureModule(id="core.dns", enabled=False)
    db_session.add(off)
    await db_session.commit()
    invalidate_cache()
    try:
        site.pve.stopped = set()
        await site.sync()
        assert await site.names(APP1) == set()
        assert set(await site.remembered()) == {APP1}
    finally:
        await db_session.delete(off)
        await db_session.commit()
        invalidate_cache()
    await site.sync()
    assert await site.names(APP1) == before


@pytest.mark.asyncio
async def test_a_row_in_the_trash_gets_no_name(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The name waited (here DNS was off), and somebody deleted the subnet."""
    site = await Site(client, db_session).open()
    await site.publish(APP1, DB1)
    site.pve.stopped = {"app-1", "db-1"}
    await site.sync()

    async def off(*_: Any) -> bool:
        return False

    with monkeypatch.context() as patched:
        patched.setattr(withdrawn_names, "is_module_enabled", off)
        site.pve.stopped = set()
        await site.sync()
    assert set(await site.remembered()) == {APP1, DB1}
    lan = (await _rows(db_session, site.node))[APP1].subnet_id
    answer = await client.delete(f"{API}/subnets/{lan}", headers=site.headers)
    assert answer.status_code == 204, answer.text
    site.pve.stopped = {"app-1", "app-2", "box-1", "web-1"}
    with capture_logs() as log:
        await site.sync()
    assert "withdrawn_names_not_published" not in {entry["event"] for entry in log}
    assert ("A", site.fqdn("db-1"), DB1) in await site.names(DB1)
    assert await site.names(APP1) == set()
    # It waits on: the subnet can still be restored.
    assert set(await site.remembered()) == {APP1}
    (said,) = await site.entries("dns-sync")
    assert said["not_published"] == []


@pytest.mark.asyncio
async def test_a_sync_that_took_nothing_out_asks_little(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Two questions more for a sync, however many names there are."""
    site = await Site(client, db_session).open()
    asked: dict[str, int] = {}
    for step in ("nothing published", "all published"):
        statements: list[str] = []

        def note(_c: Any, _cur: Any, statement: str, *_: Any, seen: list[str] = statements) -> None:
            seen.append(statement)

        event.listen(_test_engine.sync_engine, "before_cursor_execute", note)
        try:
            await _sync(db_session, site.node, site.pve)
        finally:
            event.remove(_test_engine.sync_engine, "before_cursor_execute", note)
        asked[step] = len(statements)
        if step == "nothing published":
            await site.publish(APP1, APP2, BOX1, WEB1, DB1)
    assert asked["all published"] - asked["nothing published"] <= 1
    assert withdrawn_names.REMEMBERED_FOR == timedelta(days=30)
