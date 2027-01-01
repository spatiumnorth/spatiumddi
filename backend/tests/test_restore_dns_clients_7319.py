"""A restore and the records that the clients of a zone write to it themselves (#7319).

With client updates on, a DHCP server or the hosts register their names at the DNS server,
and SpatiumDDI only reads them back. What people changed since the backup is taken back.
What the clients wrote is not: nobody would tell them to write it again.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from httpx import AsyncClient
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.schema import CreateTable

from app.models.dns import (
    DNSIngestSnapshot,
    DNSPool,
    DNSPoolMember,
    DNSRecord,
    DNSRecordOp,
    DNSServer,
    DNSServerGroup,
    DNSView,
    DNSZone,
)
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services.backup import restore
from tests._restored_dns import Agent, Site, _fingerprint, make_site, needs_postgres_tools

pytestmark = needs_postgres_tools

ZONE = "corp.example."


@pytest.fixture
def site(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> Site:
    return make_site(client, db_session, monkeypatch, tmp_path)


async def _stored(site: Site, zone: uuid.UUID) -> dict[tuple[str, str], str]:
    """The zone's records as the database has them, a client's marked with a star."""
    columns = (DNSRecord.name, DNSRecord.record_type, DNSRecord.value, DNSRecord.import_source)
    rows = (await site.db.execute(select(*columns).where(DNSRecord.zone_id == zone))).all()
    await site.db.commit()
    assert len({(name, rtype) for name, rtype, _value, _source in rows}) == len(rows)
    return {
        (name + "*" * (source == "ddns_external"), rtype): value
        for name, rtype, value, source in rows
    }


async def _registered(site: Site, *drivers: str) -> tuple[uuid.UUID, uuid.UUID, list[Agent]]:
    """A zone with one name of ours and three that clients registered."""
    group, agents = await site.group(*drivers)
    zone = await site.dynamic_zone(group, ZONE)
    await site.add(group, zone, "www", "192.0.2.1")
    for agent in agents:
        await agent.sync()
    said = await agents[0].clients_write(
        ZONE, pc1="203.0.113.1", pc2="203.0.113.2", pc3="203.0.113.3"
    )
    assert said["added"] == 3
    for agent in agents:
        await agent.sync()
        await agent.read_back(ZONE)
    return group, zone, agents


_NOW = {"pc1": "203.0.113.77", "pc3": "203.0.113.3", "pc4": "203.0.113.4"}

# As an upgrade leaves it, with every column that the model has. The tests after this one
# work with the same table.
_REPORTS_TABLE = CreateTable(DNSIngestSnapshot.__table__)


@pytest.mark.parametrize("sections", [(), ("dns",), ("nmap_history",)], ids=["all", "dns", "other"])
@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_what_the_clients_wrote_since_the_backup_stays(
    site: Site, driver: str, sections: tuple[str, ...]
) -> None:
    """One has another address since, one took its name away, one is new."""
    group, zone, (agent,) = await _registered(site, driver)
    heard = await site.db.scalar(select(func.max(DNSIngestSnapshot.reported_at)))
    dump = await site.backup()
    await site.add(group, zone, "new", "192.0.2.3")
    await agent.sync()
    await agent.clients_write(ZONE, pc1=_NOW["pc1"], pc2=None, pc4=_NOW["pc4"])
    # The database's clock is a few seconds behind the api's, and tells of a new record.
    new = update(DNSRecord).where(DNSRecord.value.in_((_NOW["pc1"], _NOW["pc4"])))
    await site.execute(new.values(created_at=heard - timedelta(seconds=5)))
    await site.audit("denied")

    outcome = await site.restore(dump, sections=sections)

    assert [w for w in outcome.warnings if "DNS" in w] == []
    now = {("www", "A"): "192.0.2.1", **{(f"{n}*", "A"): a for n, a in _NOW.items()}}
    assert await _stored(site, zone) == now
    await agent.sync()
    assert agent.a_records(ZONE) == {"www": "192.0.2.1", **_NOW}
    said = await agent.read_back(ZONE)
    assert (said["added"], said["removed"]) == (0, 0)
    assert await _stored(site, zone) == now


@pytest.mark.parametrize("reported", [False, True], ids=["at-once", "later"])
@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_the_same_backup_restored_twice(site: Site, driver: str, reported: bool) -> None:
    """What the clients wrote stays, also in between. The name that one took away does not come
    back with the first restore. With the second it does: the server was sent a backup since,
    so what it does not have does not say who took it away."""
    _group, zone, (agent,) = await _registered(site, driver)
    dump = await site.backup()
    await agent.clients_write(ZONE, pc1=_NOW["pc1"], pc2=None, pc4=_NOW["pc4"])
    now = {"www": "192.0.2.1", **_NOW}

    await site.restore(dump)
    if reported:
        assert await _settled(site, zone, agent) == now
        await agent.clients_write(ZONE, pc5="203.0.113.5")
        now["pc5"] = "203.0.113.5"
    await site.restore(dump)

    assert await _settled(site, zone, agent) == {**now, "pc2": "203.0.113.2"}


async def test_a_backup_that_heard_the_clients_later_brings_its_own(site: Site) -> None:
    """On a new installation the wrong backup, an older one, was restored first."""
    group, zone, (agent,) = await _registered(site, "powerdns")
    await site.a_week_passes()
    older = await site.backup()
    await agent.clients_write(ZONE, pc1=_NOW["pc1"], pc2=None, pc4=_NOW["pc4"])
    newer = await site.backup()
    now = await _stored(site, zone)
    resp = await site.client.delete(
        f"/api/v1/dns/groups/{group}/zones/{zone}?permanent=true", headers=site.headers
    )
    assert resp.status_code in (200, 204), resp.text

    await site.restore(older)
    assert ("pc2*", "A") in await _stored(site, zone)
    await site.restore(newer)
    assert await _stored(site, zone) == now


async def test_a_new_database_knows_only_what_the_backup_has(site: Site) -> None:
    _group, zone, _agents = await _registered(site, "powerdns")
    before = await _stored(site, zone)
    dump = await site.backup()
    await site.execute(text("DROP SCHEMA public CASCADE"))
    await site.execute(text("CREATE SCHEMA public"))

    outcome = await site.restore(dump)

    assert "DNS servers" not in " ".join(outcome.warnings)
    assert await _stored(site, zone) == before


async def test_what_an_operator_did_to_a_clients_record_is_undone(site: Site) -> None:
    """Moved to the trash since the backup, replaced by a record of ours, or edited."""
    group, zone, (agent,) = await _registered(site, "bind9")
    dump = await site.backup()
    of = {
        name: str(await site.db.scalar(select(DNSRecord.id).where(DNSRecord.name == name)))
        for name in ("pc1", "pc2", "pc3")
    }
    await site.db.commit()
    records = f"/api/v1/dns/groups/{group}/zones/{zone}/records"
    resp = await site.client.delete(f"{records}/{of['pc1']}", headers=site.headers)
    assert resp.status_code in (200, 204), resp.text
    await site.delete(group, zone, of["pc2"])
    await site.add(group, zone, "pc2", "192.0.2.200")
    await site.change(group, zone, of["pc3"], "192.0.2.201")
    await agent.sync()
    await agent.read_back(ZONE)

    await site.restore(dump)

    assert await _stored(site, zone) == {
        ("www", "A"): "192.0.2.1",
        ("pc1*", "A"): "203.0.113.1",
        ("pc2*", "A"): "203.0.113.2",
        ("pc3*", "A"): "203.0.113.3",
    }
    await agent.sync()
    assert agent.a_records(ZONE)["pc1"] == "203.0.113.1"


@pytest.mark.parametrize(
    ("then", "since", "by_hand", "now", "expected"),
    [
        pytest.param([10, 11], None, {11: "trash"}, [10], [10, 11], id="one-deleted"),
        pytest.param(
            [10, 11],
            None,
            {10: "trash", 11: "trash"},
            [10],
            [10, 11],
            id="both-deleted-and-one-is-back",
        ),
        pytest.param(
            [10, 11], None, {11: "trash"}, [10, 12], [10, 11, 12], id="one-deleted-and-a-third"
        ),
        pytest.param([10, 11], None, {11: "trash"}, [], [11], id="one-deleted-and-the-other-left"),
        pytest.param([10], None, {10: "trash"}, [77], [77], id="deleted-and-registered-again"),
        pytest.param([10], [77], {77: "trash"}, [], [10], id="a-newer-one-deleted"),
        pytest.param(
            [10, 11], [10, 12], {12: "trash"}, [10], [10, 11], id="the-newer-one-of-two-deleted"
        ),
        pytest.param([10], None, {10: "rename"}, [], [10], id="renamed"),
        pytest.param([10, 11], None, {11: "rename"}, [10], [10, 11], id="one-renamed"),
        pytest.param([10], None, {10: "rename"}, [77], [77], id="renamed-and-registered-again"),
        pytest.param([10], None, {10: "change"}, [10, 99], [10], id="changed-and-registered-again"),
        pytest.param([10], None, {10: "ours"}, [], [10], id="ours-put-over-it-and-deleted"),
    ],
)
@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_what_an_operator_did_to_one_address_of_a_name_is_undone(
    site: Site,
    driver: str,
    then: list[int],
    since: list[int] | None,
    by_hand: dict[int, str],
    now: list[int],
    expected: list[int],
) -> None:
    """And no client is lost with it. ``since`` is what its clients had before that, ``now``
    what the server has when they have registered again, or have not. Of a name with one address
    in the backup, a later one is the same client's."""
    group, (agent,) = await site.group(driver)
    zone = await site.dynamic_zone(group, ZONE)
    await agent.sync()

    async def clients_have(*addresses: int) -> None:
        agent.zones[ZONE].pop(("gc", "A"), None)
        if addresses:
            agent.zones[ZONE][("gc", "A")] = {f"203.0.113.{n}" for n in addresses}
        await agent.read_back(ZONE)

    async def stored() -> list[tuple[str, str]]:
        rows = select(DNSRecord.name, DNSRecord.value).where(DNSRecord.deleted_at.is_(None))
        found = [(name, value) for name, value in (await site.db.execute(rows)).all()]
        await site.db.commit()
        return sorted(found)

    await clients_have(*then)
    dump = await site.backup()
    if since is not None:
        await clients_have(*since)
    for address, action in by_hand.items():
        if action == "ours":
            # Its client's record goes with that, not to the trash.
            record = await site.add(group, zone, "gc", "203.0.113.99")
            await agent.sync()
            await agent.read_back(ZONE)
            assert await stored() == [("gc", "203.0.113.99")]
        else:
            of_it = DNSRecord.value == f"203.0.113.{address}"
            record = str(await site.db.scalar(select(DNSRecord.id).where(of_it)))
            await site.db.commit()
        url = f"/api/v1/dns/groups/{group}/zones/{zone}/records/{record}"
        if action in ("trash", "ours"):
            resp = await site.client.delete(url, headers=site.headers)
        else:
            new = {"name": "renamed"} if action == "rename" else {"value": "203.0.113.99"}
            resp = await site.client.put(url, json=new, headers=site.headers)
        assert resp.status_code in (200, 204), resp.text
    await agent.sync()
    await clients_have(*now)

    await site.restore(dump)

    right = [("gc", f"203.0.113.{n}") for n in expected]
    assert await stored() == right
    for _ in range(2):
        await agent.sync()
        assert agent.zones[ZONE] == {("gc", "A"): {value for _name, value in right}}
        await agent.read_back(ZONE)
    assert await stored() == right


async def test_a_client_that_has_registered_again_is_left_alone(site: Site) -> None:
    """An operator deleted its record. It has written another one, which no server has
    reported yet."""
    group, zone, (agent,) = await _registered(site, "powerdns")
    dump = await site.backup()
    await agent.clients_write(ZONE, pc4=_NOW["pc4"])
    pc4 = await site.db.scalar(select(DNSRecord.id).where(DNSRecord.name == "pc4"))
    await site.db.commit()
    records = f"/api/v1/dns/groups/{group}/zones/{zone}/records"
    resp = await site.client.delete(f"{records}/{pc4}", headers=site.headers)
    assert resp.status_code in (200, 204), resp.text
    await agent.sync()
    assert "pc4" not in agent.a_records(ZONE)
    agent.zones[ZONE][("pc4", "A")] = {"203.0.113.44"}

    await site.restore(dump)

    await agent.sync()
    assert agent.a_records(ZONE)["pc4"] == "203.0.113.44"


@pytest.mark.parametrize(
    "ours", [("A", "192.0.2.9"), ("CNAME", f"print.{ZONE}")], ids=["", "alias"]
)
async def test_a_name_of_ours_stays_ours(site: Site, ours: tuple[str, str]) -> None:
    """It was deleted since the backup, and a client has registered it."""
    rtype, value = ours
    group, (agent,) = await site.group("powerdns")
    zone = await site.dynamic_zone(group, ZONE)
    printer = await site.add(group, zone, "printer", value, rtype)
    await agent.sync()
    before = await _stored(site, zone)
    dump = await site.backup()
    await site.delete(group, zone, printer)
    await agent.sync()
    await agent.clients_write(ZONE, printer="203.0.113.9")
    assert await _stored(site, zone) == {("printer*", "A"): "203.0.113.9"}

    await site.restore(dump)

    assert await _stored(site, zone) == before
    await agent.sync()
    assert set(agent.zones[ZONE]) == {("printer", rtype)}


async def test_a_zone_that_was_moved_since_the_backup(site: Site) -> None:
    """Its clients went on writing to it, on other servers: what they wrote stays. None of
    these had reported to the backup, so the name that is not there any more is back."""
    other, (there,) = await site.group("bind9")
    _group, zone, _agents = await _registered(site, "bind9")
    dump = await site.backup()
    await site.execute(update(DNSZone).where(DNSZone.id == zone).values(group_id=other))
    await there.sync()
    await there.clients_write(ZONE, pc2=None, **_NOW)

    await site.restore(dump)

    stored = await _stored(site, zone)
    assert {n.rstrip("*"): a for (n, _t), a in stored.items()} == {
        "www": "192.0.2.1",
        "pc2": "203.0.113.2",
        **_NOW,
    }


async def _settled(site: Site, zone: uuid.UUID, *agents: Agent) -> dict[str, str]:
    """What the zone has when its servers have asked and reported twice: the same in
    SpatiumDDI and on each of them."""
    for _ in range(2):
        for agent in agents:
            await agent.sync()
            await agent.read_back(ZONE)
    stored = {name.rstrip("*"): value for (name, _), value in (await _stored(site, zone)).items()}
    assert all(agent.a_records(ZONE) == stored for agent in agents)
    return stored


@pytest.mark.parametrize("again", [True, False], ids=["made-again", "gone"])
@pytest.mark.parametrize("trash", [True, False], ids=["in-the-trash", "for-good"])
@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_a_zone_that_was_deleted_by_mistake(
    site: Site, driver: str, trash: bool, again: bool
) -> None:
    """Its clients' names went with it, and none of them took its name away. When it is made
    again, one registers another address before anybody thinks of the backup, and a new one
    comes. The others have not had to yet."""
    group, zone, (agent,) = await _registered(site, driver)
    before = await _settled(site, zone, agent)
    last_report = select(DNSIngestSnapshot.reported_at)
    heard = await site.db.scalar(last_report)
    dump = await site.backup()
    await agent.read_back(ZONE)  # its server goes on reporting them until then
    resp = await site.client.delete(
        f"/api/v1/dns/groups/{group}/zones/{zone}" + "?permanent=true" * (not trash),
        headers=site.headers,
    )
    assert resp.status_code in (200, 204), resp.text
    await agent.sync()
    since = {}
    if again:
        await site.dynamic_zone(group, ZONE)
        await agent.sync()
        since = {"pc1": _NOW["pc1"], "pc4": _NOW["pc4"]}
        assert (await agent.clients_write(ZONE, **since))["added"] == 2

    await site.restore(dump)

    # The records are the backup's, and so is what the server had reported.
    assert await site.db.scalar(last_report) == heard
    assert await _settled(site, zone, agent) == {**before, **since}


async def _a_new_installation(site: Site) -> None:
    await site.execute(text("DROP SCHEMA public CASCADE"))
    await site.execute(text("CREATE SCHEMA public"))


@pytest.mark.parametrize("old_release", [False, True], ids=["", "old-release"])
@pytest.mark.parametrize("name", ["the-same-name", "another-name"])
@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_a_backup_is_tried_on_a_new_installation_before_the_real_one(
    site: Site, driver: str, name: str, old_release: bool
) -> None:
    """Last week's backup, and its DNS server has served that zone since. On the day of the
    move the fresh one is restored. Its reports are the later ones, but of another machine."""
    group, zone, (old,) = await _registered(site, driver)
    await site.execute(update(DNSServer).values(last_seen_at=func.now()))
    await site.a_week_passes()

    async def upgrade() -> None:
        if old_release:
            await site.execute(_REPORTS_TABLE)

    async def backup() -> bytes:
        if old_release:
            await site.execute(text("DROP TABLE dns_ingest_snapshot"))
        dump = await site.backup()
        await upgrade()
        return dump

    last_week = await backup()
    await old.clients_write(ZONE, pc1=_NOW["pc1"], pc2=None, pc4=_NOW["pc4"])
    # The new machine asks for the old one's name minutes after that, not at the same moment.
    await site.execute(update(DNSServer).values(last_seen_at=func.now() - timedelta(minutes=5)))
    fresh = await backup()
    servers = select(DNSServerGroup.name, DNSServer.name).join(DNSServer)
    group_name, server_name = (await site.db.execute(servers)).one()
    if name == "another-name":
        server_name = "ns-new"

    await _a_new_installation(site)
    await site.restore(last_week, upgrade=upgrade)
    there = site.machine(driver)
    await there.register(group_name, server_name)
    assert "pc2" in await _settled(site, zone, there)
    if name == "the-same-name":
        # A client that tried the new server, before the fresh backup was made.
        await there.clients_write(ZONE, pc7="203.0.113.7")
        then = func.now() - timedelta(days=1)
        await site.execute(update(DNSRecord).values(created_at=then).where(DNSRecord.name == "pc7"))
    await site.restore(fresh, upgrade=upgrade)

    now = {"www": "192.0.2.1", **_NOW}
    assert {n.rstrip("*"): a for (n, _), a in (await _stored(site, zone)).items()} == now
    await there.register(group_name, server_name)
    settled = await _settled(site, zone, there)
    if (driver, name) == ("powerdns", "another-name"):
        # The restore took its server away, so none could be told to drop the name, and
        # PowerDNS's agent keeps what it was not sent.
        assert settled.pop("pc2") == "203.0.113.2"
    assert settled == now


@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_only_the_servers_identity_tells_of_a_trial(site: Site, driver: str) -> None:
    """The trial was before the fresh backup was made, which has every name of it. A second
    server has been off since before both backups. It has not reported later, and says
    nothing about the names that are new since."""
    _group, zone, (old, _off) = await _registered(site, driver, driver)
    await site.a_week_passes()
    last_week = await site.backup()
    await old.clients_write(ZONE, pc4=_NOW["pc4"])
    now = await _settled(site, zone, old)
    fresh = await site.backup()
    servers = select(DNSServerGroup.name, DNSServer.name).join(DNSServer)
    place = (await site.db.execute(servers.where(DNSServer.id == old.server_id))).one()

    await _a_new_installation(site)
    await site.restore(last_week, ago=timedelta(days=1))
    there = site.machine(driver)
    await there.register(*place)
    assert "pc4" not in await _settled(site, zone, there)
    await site.restore(fresh)
    await there.register(*place)

    assert await _settled(site, zone, there) == now


@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_an_older_backup_was_restored_first(site: Site, driver: str) -> None:
    """By mistake, on the same installation. What the clients wrote since is still there. A
    name that one took away after the right backup is back."""
    _group, zone, (agent,) = await _registered(site, driver)
    await site.a_week_passes()
    older = await site.backup()
    await agent.clients_write(ZONE, pc1=_NOW["pc1"], pc2=None, pc4=_NOW["pc4"])
    newer = await site.backup()
    await agent.clients_write(ZONE, pc1="203.0.113.88", pc3=None, pc5="203.0.113.5")
    now = {
        "www": "192.0.2.1",
        "pc1": "203.0.113.88",
        "pc4": "203.0.113.4",
        "pc5": "203.0.113.5",
    }

    await site.restore(older)
    assert await _settled(site, zone, agent) == now
    await site.restore(newer)
    assert await _settled(site, zone, agent) == {**now, "pc3": "203.0.113.3"}


@pytest.mark.parametrize("since", ["changes", "only-new-names"])
@pytest.mark.parametrize("how", ["another-database", "a-copy-of-the-disk"])
@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_the_servers_were_sent_an_older_state_in_between(
    site: Site, driver: str, how: str, since: str
) -> None:
    """The database was lost, the DNS server was not, and an older backup was restored first.
    Or the whole machine was put back to last week's copy of its disk, and no restore says
    so. The server's later report is of what it had then, and not what the clients want."""
    _group, zone, (agent,) = await _registered(site, driver)
    await site.a_week_passes()
    older = await site.backup()
    then = {n: dict(getattr(agent, n)) for n in ("zones", "serials", "files", "owned")}
    then["zones"] = {ZONE: dict(agent.zones[ZONE])}
    changes: dict[str, str | None] = {"pc4": _NOW["pc4"]}
    if since == "changes":
        changes |= {"pc1": _NOW["pc1"], "pc2": None}
    await agent.clients_write(ZONE, **changes)
    await agent.restart()  # BIND9's agent has all names in its list then
    now = await _settled(site, zone, agent)
    newer = await site.backup()

    await _a_new_installation(site)
    if how == "another-database":
        await site.restore(older)
    else:
        with site.monkeypatch.context() as patched:
            patched.setattr(restore, "_settle", lambda _tables=None: "")
            await site.restore(older, put_back=True)
        for name, value in then.items():
            setattr(agent, name, value)
        agent.tag, agent.etag = None, None
        if since == "changes":  # and so many after it that the serial does not tell
            agent.serials[ZONE] += 50
            await agent.report()
    assert (await _settled(site, zone, agent))["pc1"] == "203.0.113.1"
    await site.restore(newer)

    assert await _settled(site, zone, agent) == now


async def test_a_name_with_several_addresses(site: Site) -> None:
    """As domain controllers register them: each of them its own, under one name."""
    _group, zone, (agent,) = await _registered(site, "bind9")

    async def values() -> set[str]:
        rows = await site.db.scalars(select(DNSRecord.value).where(DNSRecord.name == "gc"))
        found = set(rows.all())
        await site.db.commit()
        return found

    dcs = [("gc", f"203.0.113.{n}") for n in (10, 11, 12)]
    await agent.ingest(ZONE, *dcs[:2])
    await site.a_week_passes()
    older = await site.backup()
    await agent.ingest(ZONE, *dcs[1:])
    newer = await site.backup()

    await site.restore(older)
    assert await values() == {"203.0.113.11", "203.0.113.12"}, "the first is gone since"

    await _a_new_installation(site)
    for dump in (older, newer):
        await site.restore(dump)
        there = site.machine("bind9")
        names = select(DNSServerGroup.name, DNSServer.name).join(DNSServer)
        await there.register(*(await site.db.execute(names)).one())
        await there.sync()
        rows = {(n, a) for (n, t), vs in there.zones[ZONE].items() for a in vs if n == "gc"}
        await there.ingest(ZONE, *rows)
    assert await values() == {"203.0.113.11", "203.0.113.12"}


@pytest.mark.parametrize("away", [1, 0], ids=["the-other", "the-one-it-wrote-to"])
async def test_a_name_taken_away_while_a_server_was_away_does_not_come_back(
    site: Site, away: int
) -> None:
    """Two servers. The client wrote its name to the first one, and SpatiumDDI told the
    second. One of them is away when the client takes the name away again. What each of them
    reported last is how SpatiumDDI tells an old name from a new one."""
    _group, zone, agents = await _registered(site, "bind9", "bind9")
    dump = await site.backup()
    await agents[0].clients_write(ZONE, pc4=_NOW["pc4"])
    await agents[1].sync()
    await agents[1].read_back(ZONE)
    assert all(a.a_records(ZONE)["pc4"] == _NOW["pc4"] for a in agents)
    # Not a minute ago, when it could still have been our own change that came and went.
    then = func.now() - timedelta(hours=1)
    await site.execute(update(DNSRecordOp).values(applied_at=then))
    await agents[1 - away].clients_write(ZONE, pc4=None)
    assert ("pc4*", "A") not in await _stored(site, zone)

    await site.restore(dump)

    for _ in range(2):
        for agent in agents:
            await agent.sync()
            await agent.read_back(ZONE)
    assert ("pc4*", "A") not in await _stored(site, zone)
    assert not any("pc4" in agent.a_records(ZONE) for agent in agents)


async def _views(site: Site, group: uuid.UUID, *names: str) -> None:
    """The group has these views now, in this order."""
    views = delete(DNSView).where(DNSView.group_id == group, DNSView.name.not_in(names))
    await site.db.execute(views)
    has = set(await site.db.scalars(select(DNSView.name).where(DNSView.group_id == group)))
    for order, name in enumerate(names):
        if name not in has:
            site.db.add(DNSView(group_id=group, name=name, order=order))
        place = update(DNSView).where(DNSView.group_id == group, DNSView.name == name)
        await site.db.flush()
        await site.db.execute(place.values(order=order))
    await site.db.commit()


async def _in_views(site: Site, zone: uuid.UUID) -> dict[tuple[str, str | None], str]:
    """What the clients have, by name and view."""
    rows = select(DNSRecord.name, DNSView.name, DNSRecord.value).outerjoin(
        DNSView, DNSRecord.view_id == DNSView.id
    )
    ours = DNSRecord.import_source.is_(None)
    found = (await site.db.execute(rows.where(DNSRecord.zone_id == zone, ~ours))).all()
    await site.db.commit()
    assert len({(name, view) for name, view, _ in found}) == len(found)
    return {(name, view): value for name, view, value in found}


_THEN = {"pc1": "203.0.113.1", "pc2": "203.0.113.2", "pc3": "203.0.113.3"}
_BOTH = ("internal", "external")


@pytest.mark.parametrize(
    ("then", "since", "expected"),
    [
        pytest.param((), _BOTH, {("pc1", None): 77, ("pc4", None): 4}, id="none-to-two"),
        pytest.param(
            ("internal",),
            _BOTH,
            {("pc1", "internal"): 77, ("pc4", "internal"): 4},
            id="one-to-two",
        ),
        pytest.param(
            ("internal",),
            ("lab", "internal"),
            {("pc1", None): 77, ("pc4", None): 4},
            id="one-to-two-and-the-new-one-is-read",
        ),
        pytest.param(_BOTH, (), {("pc1", "internal"): 77, ("pc4", None): 4}, id="two-to-none"),
        pytest.param(
            _BOTH, ("internal",), {("pc1", "internal"): 77, ("pc4", None): 4}, id="two-to-one"
        ),
        pytest.param(
            _BOTH,
            ("lab", *_BOTH),
            {("pc1", "internal"): 1, ("pc2", "internal"): 2},
            id="two-to-three-and-the-new-one-is-read",
        ),
        pytest.param(_BOTH, ("again", *_BOTH), {("pc1", "internal"): 1}, id="both-made-again"),
    ],
)
async def test_views_that_changed_since_the_backup(
    site: Site,
    then: tuple[str, ...],
    since: tuple[str, ...],
    expected: dict[tuple[str, str | None], int],
) -> None:
    """Each view has a copy of the zone. The server reports the first one's, and a new record
    carries that view where the zone is in more than one. In the restored zone it needs a view
    that the zone is in, or none. Where there is no place for it, the backup's one stands."""
    group, (agent,) = await site.group("bind9")
    zone = await site.dynamic_zone(group, ZONE)
    await _views(site, group, *then)
    await agent.ingest(ZONE, *_THEN.items(), view=next(iter(then), None))
    await site.a_week_passes()
    pc3 = {key: value for key, value in (await _in_views(site, zone)).items() if key[0] == "pc3"}
    dump = await site.backup()
    if since[:1] == ("again",):
        await _views(site, group)
        since = since[1:]
    await _views(site, group, *since)
    await agent.ingest(ZONE, *_NOW.items(), view=next(iter(since), None))

    await site.restore(dump)

    now = {key: f"203.0.113.{n}" for key, n in expected.items()}
    assert await _in_views(site, zone) == {**now, **pc3}
    assert await _waiting(site) == []


async def _only_in(site: Site, zone: uuid.UUID, view: str | None, pinned: bool) -> None:
    """The zone is in this view alone, as it is pinned to it or as our only record with a view
    names it. Without a name it is in all."""
    view_id = await site.db.scalar(select(DNSView.id).where(DNSView.name == view))
    if pinned:
        await site.execute(update(DNSZone).where(DNSZone.id == zone).values(view_id=view_id))
        return
    if view_id is None:
        await site.execute(delete(DNSRecord).where(DNSRecord.import_source.is_(None)))
        return
    fields = {"name": "www", "fqdn": f"www.{ZONE}", "record_type": "A", "value": "192.0.2.1"}
    site.db.add(DNSRecord(zone_id=zone, view_id=view_id, **fields))
    await site.db.commit()


@pytest.mark.parametrize("pinned", [True, False], ids=["pinned", "by-a-record"])
async def test_a_zone_that_was_in_one_view_and_is_in_both_since(site: Site, pinned: bool) -> None:
    """It is in that one alone again. A record that was read from the other view since would
    not be answered in any."""
    group, (agent,) = await site.group("bind9")
    zone = await site.dynamic_zone(group, ZONE)
    await _views(site, group, *_BOTH)
    await _only_in(site, zone, "external", pinned)
    await agent.ingest(ZONE, *_THEN.items(), view="external")
    dump = await site.backup()
    await _only_in(site, zone, None, pinned)
    await agent.ingest(ZONE, *_NOW.items(), view="internal")

    await site.restore(dump)

    assert await _in_views(site, zone) == {(name, None): value for name, value in _NOW.items()}


@pytest.mark.parametrize("pinned", [True, False], ids=["pinned", "by-a-record"])
async def test_a_zone_that_was_in_both_views_and_is_in_one_since(site: Site, pinned: bool) -> None:
    """Its clients write to the other view's copy now. What they wrote there is not put into
    the view that the backup has their names in: nothing would answer them where they are."""
    group, (agent,) = await site.group("bind9")
    zone = await site.dynamic_zone(group, ZONE)
    await _views(site, group, *_BOTH)
    await agent.ingest(ZONE, *_THEN.items(), view="internal")
    dump = await site.backup()
    await _only_in(site, zone, "external", pinned)
    await agent.ingest(ZONE, *_NOW.items(), view="external")

    await site.restore(dump)

    internal = {(name, "internal"): value for name, value in _THEN.items()}
    now = {(name, None): value for name, value in _NOW.items()}
    assert await _in_views(site, zone) == {**internal, **now}


@pytest.mark.parametrize("pinned", [False, True], ids=["one-view", "pinned"])
@pytest.mark.parametrize("still", [True, False], ids=["", "gone-since"])
async def test_a_zone_in_one_view_and_in_those_of_a_pool_that_answers_by_place(
    site: Site, still: bool, pinned: bool
) -> None:
    """Its members for a place bring views of their own, with a copy of the zone in each. So a
    client's name is answered in the operator's view alone, and stays there."""
    group, (agent,) = await site.group("bind9")
    zone = await site.dynamic_zone(group, ZONE)
    await _views(site, group, *_BOTH[: 1 + pinned])
    if pinned:
        await _only_in(site, zone, "internal", pinned)
    fields = {"name": "app", "record_name": "app", "record_type": "A", "hc_type": "none"}
    pool = DNSPool(group_id=group, zone_id=zone, **fields)
    here = DNSPoolMember(address="192.0.2.10", serving_cidrs=["198.51.100.0/24"])
    pool.members = [DNSPoolMember(address="192.0.2.11"), here]
    site.db.add(pool)
    await site.db.commit()
    await agent.ingest(ZONE, *_THEN.items(), view="internal")
    dump = await site.backup()
    if not still:
        await site.execute(delete(DNSPool))
    await agent.ingest(ZONE, *_NOW.items(), view="internal")

    await site.restore(dump)

    now = {(name, "internal"): value for name, value in _NOW.items()}
    if not still:  # and nobody can know where the new one was meant to be answered
        now[("pc4", None)] = now.pop(("pc4", "internal"))
    assert await _in_views(site, zone) == now


async def test_a_name_of_one_view_stays_in_it_beside_one_in_the_trash(site: Site) -> None:
    """The live zone has the name in that view only in the trash. The client's record is from
    there, not from another view, and nothing outside is told its address."""
    group, (agent,) = await site.group("bind9")
    zone = await site.dynamic_zone(group, ZONE)
    await _views(site, group, *_BOTH)
    await agent.ingest(ZONE, ("pc1", "203.0.113.1"), view="internal")
    dump = await site.backup()
    await site.execute(update(DNSRecord).values(deleted_at=func.now()))
    await _views(site, group, "internal")
    await agent.ingest(ZONE, ("pc1", "203.0.113.77"), view="internal")

    await site.restore(dump)

    assert await _in_views(site, zone) == {("pc1", "internal"): "203.0.113.77"}


async def test_a_zone_that_was_moved_to_a_group_with_views_of_its_own(site: Site) -> None:
    """The backup has those views too, and yet the zone is not in them."""
    other, (there,) = await site.group("bind9")
    group, (agent,) = await site.group("bind9")
    zone = await site.dynamic_zone(group, ZONE)
    for each in (group, other):
        await _views(site, each, *_BOTH)
    await agent.ingest(ZONE, *_THEN.items(), view="internal")
    before = await _in_views(site, zone)
    dump = await site.backup()
    await site.execute(update(DNSZone).where(DNSZone.id == zone).values(group_id=other))
    assert (await there.ingest(ZONE, *_NOW.items(), view="internal"))["added"] == 3

    await site.restore(dump)

    assert await _in_views(site, zone) == before


@pytest.mark.parametrize("ours", ["A", "CNAME"])
async def test_a_clients_record_stays_when_a_later_one_cannot_stand(site: Site, ours: str) -> None:
    """The name is ours in one view, and a client's in the other. We deleted ours since the
    backup, and the client wrote another address. Ours is back, so that address has no place
    in the zone. The one in the backup had."""
    group, (agent,) = await site.group("bind9")
    zone = await site.dynamic_zone(group, ZONE)
    await _views(site, group, "external", "internal")
    await agent.ingest(ZONE, ("pc1", "203.0.113.1"), view="external")
    internal = await site.db.scalar(select(DNSView.id).where(DNSView.name == "internal"))
    value = "192.0.2.1" if ours == "A" else f"www.{ZONE}"
    fields = {"name": "pc1", "fqdn": f"pc1.{ZONE}", "record_type": ours, "value": value}
    site.db.add(DNSRecord(zone_id=zone, view_id=internal, **fields))
    await site.db.commit()
    dump = await site.backup()
    await site.execute(delete(DNSRecord).where(DNSRecord.import_source.is_(None)))
    await agent.ingest(ZONE, ("pc1", "203.0.113.77"), view="external")

    await site.restore(dump)

    assert await _in_views(site, zone) == {("pc1", "external"): "203.0.113.1"}


async def test_names_taken_away_do_not_read_all_addresses_each(site: Site) -> None:
    """An address refers to its record and has no index for that, so PostgreSQL read the
    whole table for each record that the restore deletes: minutes in a large network."""
    _group, zone, (agent,) = await _registered(site, "powerdns")
    space = IPSpace(name="guests")
    site.db.add(space)
    await site.db.flush()
    block = IPBlock(space_id=space.id, network="10.9.0.0/16", name="guests")
    site.db.add(block)
    await site.db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.9.0.0/20", name="guests")
    site.db.add(subnet)
    await site.db.flush()
    await site.execute(
        text(
            "INSERT INTO ip_address (id, subnet_id, address, status, description, custom_fields,"
            " tags) SELECT gen_random_uuid(), :subnet, '10.9.0.0'::inet + n, 'allocated', '',"
            " '{}', '{}' FROM generate_series(1, 2000) n"
        ).bindparams(subnet=subnet.id)
    )
    await site.execute(
        text(
            "INSERT INTO dns_record (id, zone_id, name, fqdn, record_type, value, auto_generated,"
            " import_source) SELECT gen_random_uuid(), :zone, 'guest' || n, '', 'A', '10.9.0.1',"
            " false, 'ddns_external' FROM generate_series(1, 300) n"
        ).bindparams(zone=zone)
    )
    dump = await site.backup()
    assert (await agent.read_back(ZONE))["removed"] == 300

    outcome = await site.restore(dump)

    assert outcome.warnings == []
    assert not any(name.startswith("guest") for name, _type in await _stored(site, zone))
    reads = "SELECT seq_scan FROM pg_stat_user_tables WHERE relname = 'ip_address'"
    assert await site.db.scalar(text(reads)) < 100
    left = "SELECT count(*) FROM pg_indexes WHERE indexname LIKE 'spatium%'"
    assert await site.db.scalar(text(left)) == 0


async def test_an_archive_from_before_the_servers_reports_were_kept(site: Site) -> None:
    _group, zone, (agent,) = await _registered(site, "powerdns")
    await site.execute(text("DROP TABLE dns_ingest_snapshot"))
    dump = await site.backup()
    await site.execute(_REPORTS_TABLE)
    await agent.clients_write(ZONE, pc1=_NOW["pc1"], pc2=None, pc4=_NOW["pc4"])

    async def upgrade() -> None:
        await site.execute(_REPORTS_TABLE)

    outcome = await site.restore(dump, upgrade=upgrade)

    assert outcome.warnings == []
    # What was written since stays. What was taken away is back.
    assert await _settled(site, zone, agent) == {
        "www": "192.0.2.1",
        "pc2": "203.0.113.2",
        **_NOW,
    }


@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_client_updates_that_were_turned_on_just_before_the_backup(
    site: Site, driver: str
) -> None:
    """No server had reported the zone by then. Its clients registered later, and none of
    their names is deleted anywhere."""
    group, (agent,) = await site.group(driver)
    zone = await site.dynamic_zone(group, ZONE)
    await site.add(group, zone, "www", "192.0.2.1")
    await agent.sync()
    await site.execute(update(DNSServer).values(last_seen_at=func.now()))
    dump = await site.backup()
    await agent.clients_write(ZONE, **_NOW)

    await site.restore(dump)

    assert await _waiting(site) == []
    assert await _settled(site, zone, agent) == {"www": "192.0.2.1", **_NOW}


@pytest.mark.parametrize("identity", [None, ""], ids=["none", "empty"])
async def test_servers_without_an_identity_are_not_the_same_one(
    site: Site, identity: str | None
) -> None:
    """So the backup's records stand, with what was written since."""
    _group, zone, (agent,) = await _registered(site, "bind9")
    await site.execute(update(DNSServer).values(agent_fingerprint=identity))
    dump = await site.backup()
    await agent.clients_write(ZONE, pc1=_NOW["pc1"], pc2=None, pc4=_NOW["pc4"])

    await site.restore(dump)

    assert await _settled(site, zone, agent) == {
        "www": "192.0.2.1",
        "pc2": "203.0.113.2",
        **_NOW,
    }


@pytest.mark.parametrize(
    ("at_the_backup", "at_the_restore"),
    [
        ("{}", "{}+gone"),
        ("{}+gone", "{}"),
        ("{}", "engine-switch:powerdns:bind9:{}+gone"),
    ],
    ids=["stopped-since", "stopped-at-the-backup", "its-engine-changes"],
)
async def test_what_is_noted_beside_an_identity_does_not_make_it_another_one(
    site: Site, at_the_backup: str, at_the_restore: str
) -> None:
    """The column also says that the agent was stopped, and that a Fleet save gives the row to
    another engine (#7429). It is the same server all the same, and ``pc2`` stays away."""
    _group, zone, (agent,) = await _registered(site, "bind9")
    identity = await site.db.scalar(select(DNSServer.agent_fingerprint))
    assert identity == _fingerprint(agent.agent_id)
    await site.execute(update(DNSServer).values(agent_fingerprint=at_the_backup.format(identity)))
    dump = await site.backup()
    await agent.clients_write(ZONE, pc1=_NOW["pc1"], pc2=None, pc4=_NOW["pc4"])
    await site.execute(update(DNSServer).values(agent_fingerprint=at_the_restore.format(identity)))

    await site.restore(dump)

    assert await _settled(site, zone, agent) == {"www": "192.0.2.1", **_NOW}


async def _another_machine(site: Site) -> None:
    """In the place of the one that reported to the backup."""
    await site.execute(update(DNSServer).values(agent_fingerprint="ab" * 32))


@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_a_client_that_has_one_more_address_keeps_both(site: Site, driver: str) -> None:
    """Where the backup's records stand, too: it is one name. It has had the first one since long
    before the backup."""
    _group, zone, (agent,) = await _registered(site, driver)
    await site.a_week_passes()
    await agent.read_back(ZONE)
    dump = await site.backup()
    await _another_machine(site)
    agent.zones[ZONE][("pc1", "A")] = {"203.0.113.1", "203.0.113.77"}
    both = {"203.0.113.1", "203.0.113.77"}
    report = [("pc1", a) for a in both] + [("pc2", "203.0.113.2"), ("pc3", "203.0.113.3")]
    assert (await agent.ingest(ZONE, *report))["added"] == 1

    await site.restore(dump)

    rows = await site.db.scalars(select(DNSRecord.value).where(DNSRecord.name == "pc1"))
    assert set(rows.all()) == both
    await site.db.commit()
    await agent.sync()
    assert agent.zones[ZONE][("pc1", "A")] == both


@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_a_name_that_several_clients_share_in_a_zone_that_was_made_again(
    site: Site, driver: str
) -> None:
    """Two domain controllers have one name, each with its address. The first one has registered
    again, and a third one is new. The second one has not had to yet, and is still there."""
    group, (agent,) = await site.group(driver)
    zone = await site.dynamic_zone(group, ZONE)
    await agent.sync()
    await agent.ingest(ZONE, ("gc", "203.0.113.10"), ("gc", "203.0.113.11"))
    dump = await site.backup()
    resp = await site.client.delete(
        f"/api/v1/dns/groups/{group}/zones/{zone}?permanent=true", headers=site.headers
    )
    assert resp.status_code in (200, 204), resp.text
    await agent.sync()
    await site.dynamic_zone(group, ZONE)
    await agent.sync()
    await agent.ingest(ZONE, ("gc", "203.0.113.10"), ("gc", "203.0.113.12"))

    await site.restore(dump)

    of_the_zone = select(DNSRecord.value).where(DNSRecord.zone_id == zone)
    found = sorted(await site.db.scalars(of_the_zone))
    await site.db.commit()
    assert found == ["203.0.113.10", "203.0.113.11", "203.0.113.12"]
    await agent.sync()
    assert agent.zones[ZONE] == {("gc", "A"): set(found)}


_Row = tuple[str | None, str, str, int | None]


def _a(address: int, view: str | None = None) -> _Row:
    return view, "A", f"203.0.113.{address}", None


def _srv(host: str, priority: int) -> _Row:
    return None, "SRV", host, priority


# From a state before the backup, which does not have it any more.
_OLDER = _a(9)


@pytest.mark.parametrize(
    ("views", "then", "since", "expected"),
    [
        pytest.param((), [_a(1)], [_a(2)], [_a(2)], id="one-address"),
        pytest.param(
            (), [_a(1), _a(2)], [_a(3), _OLDER], [_a(1), _a(2), _a(3)], id="two-addresses"
        ),
        pytest.param(
            (),
            [_srv("dc1", 0), _srv("dc2", 0)],
            [_srv("dc1", 0), _srv("dc2", 10)],
            [_srv("dc1", 0), _srv("dc2", 0), _srv("dc2", 10)],
            id="another-priority",
        ),
        pytest.param(
            (),
            [_a(1), _a(2)],
            [(None, "CNAME", ZONE, None)],
            [(None, "CNAME", ZONE, None)],
            id="an-alias-since",
        ),
        pytest.param(
            ("internal",),
            [_a(1, "internal")],
            [_a(2, "internal")],
            [_a(2, "internal")],
            id="in-the-only-view",
        ),
        pytest.param(
            ("internal",),
            [_a(1, "internal")],
            [_a(2)],
            [_a(2, "internal")],
            id="without-the-only-view-since",
        ),
        pytest.param(
            _BOTH,
            [_a(1, "internal"), _a(2, "external")],
            [_a(3, "internal")],
            [_a(3, "internal"), _a(2, "external")],
            id="one-in-each-view",
        ),
        pytest.param(
            _BOTH,
            [_a(1, "internal"), _a(2, "external")],
            [_a(3)],
            [_a(3)],
            id="one-in-each-view-and-a-later-one-in-none",
        ),
        pytest.param(
            _BOTH,
            [_a(1), _a(2, "internal")],
            [_a(1, "internal")],
            [_a(1), _a(2, "internal")],
            id="one-from-before-the-views",
        ),
        pytest.param(
            _BOTH,
            [_a(1, "internal"), _a(2, "internal"), ("external", "CNAME", ZONE, None)],
            [_a(1, "external")],
            [_a(1, "internal"), _a(2, "internal"), _a(1, "external")],
            id="an-alias-in-the-other-view",
        ),
    ],
)
async def test_a_later_record_and_those_of_its_name_in_the_backup(
    site: Site,
    views: tuple[str, ...],
    then: list[_Row],
    since: list[_Row],
    expected: list[_Row],
) -> None:
    """The server is another machine since, so nobody knows which of them was taken away. With
    one value in the backup, a later one is the same client's. With more it can be anyone's."""
    group, _agents = await site.group("bind9")
    zone = await site.dynamic_zone(group, ZONE)
    await _views(site, group, *views)
    names = select(DNSView.name, DNSView.id)
    view_ids = {name: view_id for name, view_id in (await site.db.execute(names)).all()}

    async def written(rows: list[_Row]) -> None:
        for row in rows:
            view, record_type, value, priority = row
            record = DNSRecord(zone_id=zone, name="gc", fqdn=f"gc.{ZONE}")
            record.view_id = view_ids.get(view)
            record.record_type, record.value, record.priority = record_type, value, priority
            record.import_source = "ddns_external"
            if row == _OLDER:
                record.created_at = datetime.now(UTC) - timedelta(days=9)
            site.db.add(record)
        await site.db.commit()

    await written(then)
    await site.a_week_passes()
    await site.execute(update(DNSServer).values(last_seen_at=func.now() - timedelta(days=7)))
    dump = await site.backup()
    await _another_machine(site)
    await site.execute(delete(DNSRecord))
    await written(since)

    await site.restore(dump)

    columns = (DNSView.name, DNSRecord.record_type, DNSRecord.value, DNSRecord.priority)
    rows = select(*columns).outerjoin(DNSView, DNSRecord.view_id == DNSView.id)
    found = [tuple(row) for row in (await site.db.execute(rows)).all()]
    await site.db.commit()
    assert sorted(found, key=str) == sorted(expected, key=str)


async def test_a_client_whose_name_is_an_alias_since(site: Site) -> None:
    """Nothing can stand beside an alias, so the address in the backup makes room for it."""
    _group, zone, (agent,) = await _registered(site, "powerdns")
    dump = await site.backup()
    await _another_machine(site)
    alias = update(DNSRecord).where(DNSRecord.name == "pc1")
    await site.execute(alias.values(record_type="CNAME", value=f"www.{ZONE}", id=uuid.uuid4()))
    await site.execute(alias.values(created_at=func.now()))

    await site.restore(dump)

    stored = await _stored(site, zone)
    assert {key: value for key, value in stored.items() if key[0] == "pc1*"} == {
        ("pc1*", "CNAME"): f"www.{ZONE}"
    }


@pytest.mark.parametrize("times", [1, 2], ids=["", "and-of-a-second-one"])
@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_a_client_that_registers_again_before_its_server_hears_of_the_restore(
    site: Site, driver: str, times: int
) -> None:
    """Its old name is not in the backup, and the server is told to drop both its addresses.
    It is away then, and the client registers again, with another one."""
    _group, zone, (agent,) = await _registered(site, driver)
    agent.zones[ZONE][("pc7", "A")] = {"203.0.113.7", "203.0.113.8"}
    assert (await agent.read_back(ZONE))["added"] == 2
    await site.a_week_passes()
    lost = await site.backup()
    await agent.clients_write(ZONE, pc7=None)
    dump = await site.backup()
    await _a_new_installation(site)
    await site.restore(lost)
    await agent.sync()
    await agent.read_back(ZONE)
    if driver == "bind9":  # as if a client had written the name after the last full write
        agent.owned[ZONE].discard(("pc7", "A"))

    for _ in range(times):
        await site.restore(dump)
        assert await _waiting(site) == ["delete", "delete"]
    agent.zones[ZONE][("pc7", "A")] |= {"203.0.113.222"}

    assert (await _settled(site, zone, agent))["pc7"] == "203.0.113.222"


async def test_an_archive_from_before_zones_took_client_updates(site: Site) -> None:
    group, (agent,) = await site.group("powerdns")
    zone = await site.zone(group, "corp.example")
    www = await site.add(group, zone, "www", "192.0.2.1")
    column = "ALTER TABLE dns_zone {} COLUMN dynamic_update_enabled"
    add = column.format("ADD") + " boolean NOT NULL DEFAULT false"
    await site.execute(text(column.format("DROP")))
    dump = await site.backup()
    await site.execute(text(add))
    await site.change(group, zone, www, "192.0.2.99")
    await agent.sync()

    async def upgrade() -> None:
        await site.execute(text(add))

    outcome = await site.restore(dump, upgrade=upgrade)

    assert outcome.warnings == []
    await agent.sync()
    assert agent.a_records(ZONE) == {"www": "192.0.2.1"}


async def _waiting(site: Site) -> list[str]:
    ops = (
        await site.db.scalars(select(DNSRecordOp.op).where(DNSRecordOp.state == "pending"))
    ).all()
    await site.db.commit()
    return list(ops)


async def _take_updates(site: Site, zone: uuid.UUID, on: bool) -> None:
    setting = update(DNSZone).where(DNSZone.id == zone).values(dynamic_update_enabled=on)
    await site.execute(setting)


@pytest.mark.parametrize("off_since", [True, False], ids=["", "on-all-the-time"])
@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_client_updates_that_were_turned_off_since_the_backup(
    site: Site, driver: str, off_since: bool
) -> None:
    """The restore turns them on again. PowerDNS's agent then keeps every name it was not
    sent, and BIND9's has no list of ours from a zone that took no updates. So the name that
    was added in between stayed on the servers, and came back as a client's."""
    group, zone, (agent,) = await _registered(site, driver)
    dump = await site.backup()
    await agent.clients_write(ZONE, pc1="203.0.113.11", pc2=None)
    if off_since:
        await _take_updates(site, zone, False)
    await site.add(group, zone, "new", "192.0.2.3")
    await agent.sync()
    assert set(agent.a_records(ZONE)) == {"www", "pc1", "pc3", "new"}

    await site.restore(dump)

    # BIND9's agent has its list otherwise, and needs no op.
    assert await _waiting(site) == ["delete"] * (off_since or driver == "powerdns")
    await agent.sync()
    left = {"www": "192.0.2.1", "pc1": "203.0.113.11", "pc3": "203.0.113.3"}
    assert agent.a_records(ZONE) == left
    assert (await agent.read_back(ZONE))["added"] == 0
    stored = {name.rstrip("*"): value for (name, _), value in (await _stored(site, zone)).items()}
    assert stored == left


@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_client_updates_that_were_turned_on_since_the_backup(site: Site, driver: str) -> None:
    """The restore turns them off again, and the zone is as it was: its full write takes
    everything else out."""
    group, (agent,) = await site.group(driver)
    zone = await site.zone(group, ZONE)
    await site.add(group, zone, "www", "192.0.2.1")
    await agent.sync()
    dump = await site.backup()
    await _take_updates(site, zone, True)
    await site.add(group, zone, "new", "192.0.2.3")
    await agent.sync()
    assert (await agent.clients_write(ZONE, pc1="203.0.113.1"))["added"] == 1

    await site.restore(dump)

    assert await _waiting(site) == []
    await agent.sync()
    assert agent.a_records(ZONE) == {"www": "192.0.2.1"}
    assert await _stored(site, zone) == {("www", "A"): "192.0.2.1"}


async def test_a_zone_that_was_in_the_trash_at_the_backup_is_there_again(site: Site) -> None:
    """As it was then: without what its clients wrote since. And nothing is asked of a server
    about a zone that it does not serve any more."""
    group, (agent,) = await site.group("powerdns")
    zone = await site.dynamic_zone(group, ZONE)
    trash = update(DNSZone).where(DNSZone.id == zone)
    await site.execute(trash.values(deleted_at=func.now()))
    dump = await site.backup()
    await site.execute(trash.values(deleted_at=None))
    await site.add(group, zone, "new", "192.0.2.3")
    await agent.sync()
    assert (await agent.clients_write(ZONE, pc1="203.0.113.1"))["added"] == 1

    await site.restore(dump)

    assert await _stored(site, zone) == {}
    assert await _waiting(site) == []
    await agent.sync()
    assert ZONE not in agent.zones
