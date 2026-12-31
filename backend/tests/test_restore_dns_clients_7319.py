"""A restore and the records that the clients of a zone write to it themselves (#7319).

With client updates on, a DHCP server or the hosts register their names at the DNS server,
and SpatiumDDI only reads them back. What people changed since the backup is taken back.
What the clients wrote is not: nobody would tell them to write it again.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord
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


async def test_a_name_of_ours_stays_ours(site: Site) -> None:
    """It was deleted since the backup, and a client has registered it."""
    group, (agent,) = await site.group("powerdns")
    zone = await site.dynamic_zone(group, ZONE)
    printer = await site.add(group, zone, "printer", "192.0.2.9")
    await agent.sync()
    dump = await site.backup()
    await site.delete(group, zone, printer)
    await agent.sync()
    await agent.clients_write(ZONE, printer="203.0.113.9")
    assert await _stored(site, zone) == {("printer*", "A"): "203.0.113.9"}

    await site.restore(dump)

    assert await _stored(site, zone) == {("printer", "A"): "192.0.2.9"}
    await agent.sync()
    assert agent.a_records(ZONE) == {"printer": "192.0.2.9"}


async def test_a_name_taken_away_while_a_server_was_away_does_not_come_back(site: Site) -> None:
    """Two servers: the client wrote to the first one, and the second has yet to hear of
    it. What each of them reported last is how SpatiumDDI tells an old name from a new one."""
    _group, zone, (first, second) = await _registered(site, "bind9", "bind9")
    dump = await site.backup()
    await first.clients_write(ZONE, pc4=_NOW["pc4"])
    await second.sync()
    await second.read_back(ZONE)
    assert second.a_records(ZONE)["pc4"] == _NOW["pc4"]
    await first.clients_write(ZONE, pc4=None)

    await site.restore(dump)

    for _ in range(2):
        for agent in (first, second):
            await agent.sync()
            await agent.read_back(ZONE)
    assert ("pc4*", "A") not in await _stored(site, zone)
    assert "pc4" not in {**first.a_records(ZONE), **second.a_records(ZONE)}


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
