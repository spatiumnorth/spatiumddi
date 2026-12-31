"""A restore and the records that the clients of a zone write to it themselves (#7319).

With client updates on, a DHCP server or the hosts register their names at the DNS server,
and SpatiumDDI only reads them back. What people changed since the backup is taken back.
What the clients wrote is not: nobody would tell them to write it again.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSIngestSnapshot, DNSRecord, DNSRecordOp, DNSView, DNSZone
from app.models.ipam import IPBlock, IPSpace, Subnet
from tests._restored_dns import Agent, Site, make_site, needs_postgres_tools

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


@pytest.mark.parametrize("sections", [(), ("dns",), ("nmap_history",)], ids=["all", "dns", "other"])
@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_what_the_clients_wrote_since_the_backup_stays(
    site: Site, driver: str, sections: tuple[str, ...]
) -> None:
    """One has another address since, one took its name away, one is new."""
    group, zone, (agent,) = await _registered(site, driver)
    dump = await site.backup()
    await site.add(group, zone, "new", "192.0.2.3")
    await agent.sync()
    await agent.clients_write(ZONE, pc1=_NOW["pc1"], pc2=None, pc4=_NOW["pc4"])

    outcome = await site.restore(dump, sections=sections)

    assert [w for w in outcome.warnings if "DNS" in w] == []
    now = {("www", "A"): "192.0.2.1", **{(f"{n}*", "A"): a for n, a in _NOW.items()}}
    assert await _stored(site, zone) == now
    await agent.sync()
    assert agent.a_records(ZONE) == {"www": "192.0.2.1", **_NOW}
    said = await agent.read_back(ZONE)
    assert (said["added"], said["removed"]) == (0, 0)
    assert await _stored(site, zone) == now


async def test_so_it_does_through_a_second_restore(site: Site) -> None:
    """Before any server has reported the zone again."""
    _group, zone, (agent,) = await _registered(site, "bind9")
    dump = await site.backup()
    await agent.clients_write(ZONE, pc1=_NOW["pc1"], pc2=None, pc4=_NOW["pc4"])
    for _ in range(2):
        await site.restore(dump)
    stored = await _stored(site, zone)
    assert {n: a for (n, _t), a in stored.items()} == {
        "www": "192.0.2.1",
        **{f"{n}*": a for n, a in _NOW.items()},
    }


async def test_a_backup_that_heard_the_clients_later_brings_its_own(site: Site) -> None:
    """On a new installation the wrong backup, an older one, was restored first."""
    group, zone, (agent,) = await _registered(site, "powerdns")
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


@pytest.mark.parametrize("case", ["made-again", "in-another-group"])
async def test_a_zone_that_was_made_again_or_moved_since_the_backup(site: Site, case: str) -> None:
    """Its clients went on writing to it, under another id or on other servers."""
    other, (there,) = await site.group("bind9")
    group, zone, (agent,) = await _registered(site, "bind9")
    dump = await site.backup()
    if case == "made-again":
        resp = await site.client.delete(
            f"/api/v1/dns/groups/{group}/zones/{zone}?permanent=true", headers=site.headers
        )
        assert resp.status_code in (200, 204), resp.text
        await site.dynamic_zone(group, ZONE)
        there = agent
    else:
        await site.execute(update(DNSZone).where(DNSZone.id == zone).values(group_id=other))
    await there.sync()
    await there.clients_write(ZONE, pc2=None, **_NOW)

    await site.restore(dump)

    stored = await _stored(site, zone)
    assert {n.rstrip("*"): a for (n, _t), a in stored.items()} == {"www": "192.0.2.1", **_NOW}


async def test_a_zone_in_the_trash_comes_back_with_its_clients_records(site: Site) -> None:
    """Nobody has written to it since."""
    group, zone, _agents = await _registered(site, "bind9")
    before = await _stored(site, zone)
    dump = await site.backup()
    resp = await site.client.delete(
        f"/api/v1/dns/groups/{group}/zones/{zone}", headers=site.headers
    )
    assert resp.status_code in (200, 204), resp.text
    assert await _stored(site, zone) == {}

    await site.restore(dump)

    assert await _stored(site, zone) == before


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


async def test_a_record_of_a_view_that_the_backup_does_not_have_goes_with_it(site: Site) -> None:
    group, zone, _agents = await _registered(site, "bind9")
    before = await _stored(site, zone)
    dump = await site.backup()
    view = DNSView(group_id=group, name="guests")
    site.db.add(view)
    await site.db.flush()
    tablet = {"name": "tablet", "fqdn": f"tablet.{ZONE}", "record_type": "A"}
    site.db.add(
        DNSRecord(
            zone_id=zone,
            view_id=view.id,
            value="203.0.113.8",
            import_source="ddns_external",
            **tablet,
        )
    )
    await site.execute(update(DNSIngestSnapshot).values(reported_at=func.now()))
    assert ("tablet*", "A") in await _stored(site, zone)

    outcome = await site.restore(dump)

    assert outcome.warnings == []
    assert await _stored(site, zone) == before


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
    create = (
        "CREATE TABLE dns_ingest_snapshot (server_id uuid REFERENCES dns_server (id) ON DELETE"
        " CASCADE, zone_id uuid REFERENCES dns_zone (id) ON DELETE CASCADE, record_keys jsonb"
        " NOT NULL DEFAULT '[]', reported_at timestamptz NOT NULL DEFAULT now(),"
        " PRIMARY KEY (server_id, zone_id))"
    )
    await site.execute(text("DROP TABLE dns_ingest_snapshot"))
    dump = await site.backup()
    await site.execute(text(create))
    await agent.clients_write(ZONE, pc1=_NOW["pc1"], pc2=None, pc4=_NOW["pc4"])

    async def upgrade() -> None:
        await site.execute(text(create))

    outcome = await site.restore(dump, upgrade=upgrade)

    assert outcome.warnings == []
    stored = await _stored(site, zone)
    assert {n.rstrip("*"): a for (n, _t), a in stored.items()} == {"www": "192.0.2.1", **_NOW}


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
