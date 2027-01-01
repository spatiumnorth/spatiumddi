"""#7319: after a restore, a server counts as restored once it says so.

The restored database holds the serials the servers reported before the backup, so the
console called every zone in sync while the servers still served the records from
before the restore. And what they served could get back into the restored database:
through Sync with server, the scheduled sync, or an agent's report of its clients' own
records.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.drivers.dns.base import RecordData
from app.models.dns import (
    DNSRecord,
    DNSRecordOp,
    DNSServer,
    DNSServerZoneState,
    DNSView,
    DNSZone,
)
from app.services.dns import drift as drift_mod
from app.services.dns import pull_from_server as pfs
from app.services.dns.record_ops import resolve_primary_server
from app.tasks import dns_pull
from tests._restored_dns import (
    ARCHIVED,
    Agent,
    Site,
    changed_since_the_backup,
    make_site,
    needs_postgres_tools,
)
from tests.test_restore_clears_newer_schema import _URL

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


async def _names(site: Site, zone_id: uuid.UUID) -> dict[str, str]:
    rows = await site.db.execute(
        select(DNSRecord.name, DNSRecord.value).where(DNSRecord.zone_id == zone_id)
    )
    found = {name: value for name, value in rows}
    await site.db.commit()
    return found


def _transfers_from(site: Site, agent: Agent) -> None:
    """A zone transfer returns what the server serves at that moment."""

    async def pull(_driver: Any, _server: Any, zone_name: str, _keys: Any, **_kw: Any) -> Any:
        served = agent.a_records(zone_name)
        return [RecordData(n, "A", v, ttl=3600) for n, v in served.items()], None

    site.monkeypatch.setattr(pfs, "pull_zone_records_signed", pull)


async def _sync_with_server(site: Site, group: uuid.UUID, zone: uuid.UUID) -> Any:
    return await site.client.post(
        f"/api/v1/dns/groups/{group}/zones/{zone}/sync-with-server",
        json={"apply": True},
        headers=site.headers,
    )


@pytest.mark.parametrize("driver", ["bind9", "powerdns", "technitium"])
async def test_the_console_waits_for_the_servers(site: Site, driver: str) -> None:
    group, zone, agents, dump = await changed_since_the_backup(site, driver, driver)
    assert (await site.sync_pill(group, zone))["in_sync"] is True

    await site.restore(dump)

    said = await site.sync_pill(group, zone)
    assert said["in_sync"] is False
    assert [(s["current_serial"], s["reported_at"], s["in_sync"]) for s in said["servers"]] == [
        (None, None, False),
        (None, None, False),
    ]
    resp = await site.client.get(
        f"/api/v1/dns/servers/{agents[0].server_id}/zone-state", headers=site.headers
    )
    assert resp.json()["summary"]["not_reported"] == 1
    assert resp.json()["zones"][0]["reported_at"] is None

    await agents[0].sync()
    said = await site.sync_pill(group, zone)
    assert (said["in_sync"], sorted(s["in_sync"] for s in said["servers"])) == (
        False,
        [False, True],
    )
    await agents[1].sync()
    said = await site.sync_pill(group, zone)
    assert (said["in_sync"], said["target_serial"]) == (True, agents[1].serials[ZONE])


@pytest.mark.parametrize("driver", ["bind9", "powerdns", "technitium"])
async def test_a_report_from_before_the_restored_zone_was_written_is_not_filed(
    site: Site, driver: str
) -> None:
    group, zone, (agent,), dump = await changed_since_the_backup(site, driver)
    before = dict(agent.serials)
    await site.restore(dump)
    awaited = await site.last_serial(zone)

    # Nothing has been sent to it yet, whatever serial it says it serves.
    for serial in (before[ZONE], awaited, awaited + 7):
        assert await agent.report({ZONE: serial}) == {"updated": 0, "skipped": 1}
    # Sent the restored zones, and a report from just before it wrote them comes in.
    body = await agent.poll()
    assert body is not None
    assert await agent.report(before) == {"updated": 0, "skipped": 1}
    assert (await site.sync_pill(group, zone))["servers"][0]["current_serial"] is None
    assert await site.last_serial(zone) == awaited

    await agent.apply(body)
    assert (await site.sync_pill(group, zone))["servers"][0]["current_serial"] == awaited


async def test_an_agent_that_comes_back_a_day_later(site: Site) -> None:
    """It says what it serves before it polls, and by then the zone has moved on."""
    group, zone, (agent,), dump = await changed_since_the_backup(site, "bind9")
    await site.restore(dump)
    await site.add(group, zone, "later", "192.0.2.4")
    a_day_ago = func.now() - func.make_interval(0, 0, 0, 1)
    await site.execute(update(DNSServerZoneState).values(reported_at=a_day_ago))

    assert (await agent.report())["skipped"] == 1
    assert (await site.sync_pill(group, zone))["servers"][0]["current_serial"] is None
    await agent.sync()
    assert agent.a_records(ZONE) == {**ARCHIVED, "later": "192.0.2.4"}
    assert (await site.sync_pill(group, zone))["in_sync"] is True


async def test_its_clients_records_are_read_back_once_it_wrote_the_zone(site: Site) -> None:
    group, (agent,) = await site.group("bind9")
    zone = await site.dynamic_zone(group, ZONE)
    await agent.sync()
    dump = await site.backup()
    await site.add(group, zone, "new", "192.0.2.3")
    await agent.sync()
    await site.restore(dump)

    # With the restored records in hand, it takes the ones it still serves for its clients'.
    assert await agent.ingest(ZONE, ("new", "192.0.2.3")) == {
        "zone": ZONE.rstrip("."),
        "skipped": "awaiting_restored_zone",
    }
    assert await _names(site, zone) == {}
    await agent.sync()
    assert (await agent.ingest(ZONE, ("laptop", "192.0.2.50")))["added"] == 1
    assert await _names(site, zone) == {"laptop": "192.0.2.50"}


@pytest.mark.parametrize("zone_id", [True, False], ids=["", "archive-from-before-zone_id"])
async def test_powerdns_drops_our_names_from_a_zone_its_clients_write_to(
    site: Site, zone_id: bool
) -> None:
    """Its agent cannot tell a name we gave it from one a client wrote. So in such a zone
    it keeps what the bundle does not have, and the ones added since the backup stayed.
    So did one that was in the trash then and is not now."""
    group, agents = await site.group("powerdns", "powerdns")
    zone = await site.dynamic_zone(group, ZONE)
    www = await site.add(group, zone, "www", "192.0.2.1")
    back = await site.add(group, zone, "back", "192.0.2.5")
    for agent in agents:
        await agent.sync()
    in_the_trash = update(DNSRecord).where(DNSRecord.id == uuid.UUID(back))
    await site.execute(in_the_trash.values(deleted_at=datetime.now(UTC)))
    column = "ALTER TABLE dns_record_op {} COLUMN zone_id"
    if not zone_id:
        await site.execute(text(column.format("DROP")))
    dump = await site.backup()
    if not zone_id:
        await site.execute(text(column.format("ADD") + " uuid"))
    await site.execute(in_the_trash.values(deleted_at=None))
    await site.change(group, zone, www, "192.0.2.99")
    for value in ("192.0.2.3", "192.0.2.4"):
        await site.add(group, zone, "new", value)
    phone = {"name": "phone", "fqdn": f"phone.{ZONE}", "record_type": "A", "value": "192.0.2.51"}
    site.db.add(DNSRecord(zone_id=zone, import_source="ddns_external", **phone))
    await site.db.commit()
    for agent in agents:
        await agent.sync()
        assert set(agent.a_records(ZONE)) == {"www", "new", "back"}
        # What clients wrote: one it reported (the row above), one it has yet to report.
        agent.zones[ZONE][("phone", "A")] = {"192.0.2.51"}
        agent.zones[ZONE][("laptop", "A")] = {"192.0.2.50"}

    await site.restore(dump)

    if not zone_id:
        await site.execute(text(column.format("ADD") + " uuid"))
    for agent in agents:
        await agent.sync()
        assert agent.a_records(ZONE) == {
            "www": "192.0.2.1",
            "phone": "192.0.2.51",
            "laptop": "192.0.2.50",
        }


@pytest.mark.parametrize("is_older", [False, True], ids=["", "older-agent"])
@pytest.mark.parametrize("was", ["A", "CNAME"])
async def test_an_address_that_became_an_alias_is_one_again(
    site: Site, was: str, is_older: bool
) -> None:
    """And the other way round. PowerDNS keeps nothing beside an alias: an older agent has
    the restored record refused as long as the other one is there. That one is taken out
    after the full write, so the restored one goes out once more behind it. Without that
    the name had no record at all."""
    group, (agent,) = await site.group("powerdns")
    agent.is_older = is_older
    zone = await site.dynamic_zone(group, ZONE)
    values = {"A": "192.0.2.1", "CNAME": f"web.{ZONE}"}
    www = await site.add(group, zone, "www", values[was], was)
    await agent.sync()
    before = {k: v for k, v in agent.zones[ZONE].items() if k[0] == "www"}
    assert list(before) == [("www", was)]
    dump = await site.backup()
    await site.delete(group, zone, www)
    now = "CNAME" if was == "A" else "A"
    await site.add(group, zone, "www", values[now], now)
    await agent.sync()
    assert ("www", now) in agent.zones[ZONE]

    await site.restore(dump)

    queued = select(DNSRecordOp.op, DNSRecordOp.created_at).where(DNSRecordOp.state == "pending")
    ops = dict((await site.db.execute(queued)).tuples().all())
    await agent.sync()
    assert {k: v for k, v in agent.zones[ZONE].items() if k[0] == "www"} == before
    # Also in this order where an older archive has no number for it.
    assert ops["delete"] < ops["create"]


@pytest.mark.parametrize("driver", ["powerdns", "bind9"])
async def test_a_name_added_and_deleted_since_the_backup_goes_as_well(
    site: Site, driver: str
) -> None:
    """Its deletion still waited for a server that was away. The restore replaces the queue,
    and the name is neither in the database nor in the backup. BIND9's agent knows our names,
    but not one that was added while the zone took no client updates."""
    group, (agent, away) = await site.group(driver, driver)
    zone = await site.dynamic_zone(group, ZONE)
    await site.add(group, zone, "www", "192.0.2.1")
    dump = await site.backup()
    if driver == "bind9":
        off = update(DNSZone).where(DNSZone.id == zone).values(dynamic_update_enabled=False)
        await site.execute(off)
    new = await site.add(group, zone, "new", "192.0.2.3")
    for server in (agent, away):
        await server.sync()
    await site.delete(group, zone, new)
    await agent.sync()
    assert set(away.a_records(ZONE)) == {"www", "new"}

    await site.restore(dump)

    waiting = select(DNSRecordOp.server_id).where(DNSRecordOp.state == "pending")
    assert (await site.db.scalars(waiting)).all() == [away.server_id]
    for server in (agent, away):
        await server.sync()
        assert server.a_records(ZONE) == {"www": "192.0.2.1"}


@pytest.mark.parametrize("case", ["", "added-again", "off-in-the-backup"])
async def test_a_server_that_is_turned_on_again_takes_the_names_out(site: Site, case: str) -> None:
    """What waits for a server is dropped as it is turned on, since it writes all its zones.
    The names to take out are the exception, unless one was added again meanwhile."""
    group, (agent,) = await site.group("powerdns")

    async def turned(on: bool) -> None:
        server = f"/api/v1/dns/groups/{group}/servers/{agent.server_id}"
        resp = await site.client.put(server, json={"is_enabled": on}, headers=site.headers)
        assert resp.status_code == 200, resp.text

    zone = await site.dynamic_zone(group, ZONE)
    await site.add(group, zone, "www", "192.0.2.1")
    await agent.sync()
    if case == "off-in-the-backup":
        await turned(False)
    dump = await site.backup()
    if case == "off-in-the-backup":
        await turned(True)
        await agent.read_back(ZONE)
    await site.add(group, zone, "new", "192.0.2.3")
    await agent.sync()
    left = {"www": "192.0.2.1"}
    assert agent.a_records(ZONE) == {**left, "new": "192.0.2.3"}

    await site.restore(dump)

    if case != "off-in-the-backup":
        await turned(False)
    if case == "added-again":
        await site.add(group, zone, "new", "192.0.2.33")
        left["new"] = "192.0.2.33"
    await turned(True)
    await agent.sync()
    assert agent.a_records(ZONE) == left


async def test_a_name_on_its_way_out_is_not_taken_for_a_clients(site: Site) -> None:
    """The agent reads the zone for its clients' records on its own time, so it can do so
    after it wrote the restored zone and before it took the name out."""
    group, (agent, other) = await site.group("powerdns", "powerdns")
    zone = await site.dynamic_zone(group, ZONE)
    await agent.sync()
    dump = await site.backup()
    await site.add(group, zone, "new", "192.0.2.3")
    for server in (agent, other):
        await server.sync()
    await site.restore(dump)

    body = await agent.poll()
    assert body is not None
    await agent.apply({**body, "pending_record_ops": []})
    said = await agent.ingest(ZONE, ("new", "192.0.2.3"), ("laptop", "192.0.2.50"))
    assert said["added"] == 1
    assert await _names(site, zone) == {"laptop": "192.0.2.50"}
    await other.sync()
    assert "new" not in other.a_records(ZONE)


async def test_a_server_that_was_off_does_not_wait_for_its_own_reports(site: Site) -> None:
    """Turned on again, a server first reports its clients' records and only then writes
    its zones. After a restore that report is not taken, so nothing would come of it."""
    group, (agent,) = await site.group("bind9")
    zone = await site.dynamic_zone(group, ZONE)
    await site.add(group, zone, "www", "192.0.2.1")
    await agent.sync()
    server = f"/api/v1/dns/groups/{group}/servers/{agent.server_id}"
    resp = await site.client.put(server, json={"is_enabled": False}, headers=site.headers)
    assert resp.status_code == 200, resp.text
    dump = await site.backup()
    await site.restore(dump)

    resp = await site.client.put(server, json={"is_enabled": True}, headers=site.headers)
    assert resp.status_code == 200, resp.text
    assert (await site.row(DNSServer, agent.server_id)).zone_resync_pending_since is None
    assert (await agent.ingest(ZONE, ("old", "192.0.2.9")))["skipped"] == "awaiting_restored_zone"
    writes = agent.full_writes
    await agent.sync()
    assert (agent.full_writes, agent.a_records(ZONE)) == (writes + 1, {"www": "192.0.2.1"})


async def test_a_zone_in_the_trash_is_not_waited_for(site: Site) -> None:
    """Deleted after the restore and before its server wrote it, a zone is never reported
    again. The server is done with the restore all the same: turned off and on again, it
    reports its clients' records before it writes its zones, as it did before."""
    group, (agent,) = await site.group("bind9")
    await site.dynamic_zone(group, ZONE)
    gone = await site.dynamic_zone(group, "gone.example.")
    await agent.sync()
    await site.restore(await site.backup())
    zones = f"/api/v1/dns/groups/{group}/zones"
    resp = await site.client.delete(f"{zones}/{gone}", headers=site.headers)
    assert resp.status_code in (200, 204), resp.text
    await agent.sync()

    server = f"/api/v1/dns/groups/{group}/servers/{agent.server_id}"
    for enabled in (False, True):
        resp = await site.client.put(server, json={"is_enabled": enabled}, headers=site.headers)
        assert resp.status_code == 200, resp.text
    assert (await site.row(DNSServer, agent.server_id)).zone_resync_pending_since is not None
    assert (await agent.ingest(ZONE, ("laptop", "192.0.2.50")))["added"] == 1


@pytest.mark.parametrize("driver", ["bind9", "technitium"])
async def test_sync_with_server_does_not_bring_the_old_records_back(
    site: Site, driver: str
) -> None:
    group, zone, (agent,), dump = await changed_since_the_backup(site, driver)
    _transfers_from(site, agent)
    await site.restore(dump)

    resp = await _sync_with_server(site, group, zone)
    assert resp.status_code == 400
    assert "since the database was restored" in resp.json()["detail"]
    assert await _names(site, zone) == ARCHIVED

    await agent.sync()
    resp = await _sync_with_server(site, group, zone)
    assert (resp.status_code, resp.json()["imported"]) == (200, 0)
    assert await _names(site, zone) == ARCHIVED


async def test_a_transfer_read_before_the_restore_is_not_imported_after_it(site: Site) -> None:
    """The scheduled sync reads with no session open. A restore can come and go, and the
    server can be done with it, before what was read is applied."""
    _group, zone, (agent,), dump = await changed_since_the_backup(site, "bind9")
    _transfers_from(site, agent)

    async def read_then_restore(wire: Any) -> None:
        await pfs.fetch_wire(wire)
        await site.restore(dump)
        await agent.sync()

    engine = create_async_engine(_URL, poolclass=NullPool)
    try:
        done = await dns_pull._sync_one_zone(
            async_sessionmaker(engine, expire_on_commit=False),
            zone,
            deps=(
                pfs.sync_zone_with_server,
                pfs.prepare_wire_read,
                read_then_restore,
                resolve_primary_server,
            ),
        )
    finally:
        await engine.dispose()
    assert done is None
    assert await _names(site, zone) == ARCHIVED


async def test_a_server_that_never_comes_back_holds_up_no_other(site: Site) -> None:
    group, (agent, _gone) = await site.group("bind9", "bind9")
    zone = await site.dynamic_zone(group, ZONE)
    await site.add(group, zone, "www", "192.0.2.1")
    await agent.sync()
    _transfers_from(site, agent)
    await site.restore(await site.backup())
    await agent.sync()

    said = {s["server_id"]: s for s in (await site.sync_pill(group, zone))["servers"]}
    assert said[str(agent.server_id)]["in_sync"] is True
    # The group takes a serial its servers count further by themselves only when all of
    # them serve it. What the other one is awaited at is not what it serves.
    awaited = await site.last_serial(zone)
    assert (await agent.report({ZONE: awaited + 5}))["updated"] == 1
    assert await site.last_serial(zone) == awaited
    assert (await _sync_with_server(site, group, zone)).status_code == 200
    assert (await agent.ingest(ZONE, ("laptop", "192.0.2.50")))["added"] == 1


async def test_the_drift_tab_shows_no_serial_until_there_is_one(site: Site) -> None:
    group, zone, (agent,), dump = await changed_since_the_backup(site, "bind9")
    await site.restore(dump)

    class _Serves:
        async def pull_zone_records(self, *_a: Any, **_k: Any) -> list[RecordData]:
            return [RecordData(n, "A", v, ttl=3600) for n, v in agent.a_records(ZONE).items()]

    site.monkeypatch.setattr(drift_mod, "get_driver", lambda _driver: _Serves())
    row = await site.db.get(DNSZone, zone)
    assert row is not None
    report = await drift_mod.compute_zone_drift(site.db, group_id=group, zone=row)
    (server,) = report.servers
    assert (server.current_serial, server.status) == (None, "syncing")


async def test_a_name_in_two_views_stays_awaited_until_the_server_was_sent_it(site: Site) -> None:
    """A report cannot say which view's copy it means, so the rows of such a name are
    dropped, but not by a report from before the restored copies."""
    group, (agent,) = await site.group("bind9")
    for name in ("inside", "outside"):
        view = DNSView(group_id=group, name=name, match_clients=["10.0.0.0/8"])
        site.db.add(view)
        await site.db.flush()
        site.db.add(DNSZone(group_id=group, view_id=view.id, name=ZONE, last_serial=5))
    await site.db.commit()
    await agent.sync()
    await site.restore(await site.backup())
    rows = select(func.count()).select_from(DNSServerZoneState)

    await agent.report()
    assert await site.db.scalar(rows) == 2
    await agent.sync()
    assert await site.db.scalar(rows) == 0


async def test_a_server_without_an_agent_is_never_awaited(site: Site) -> None:
    """Its zone was read back once, by a write; that says nothing about the zone now, and
    no agent will ever say more. Nor is a secondary zone: its serial is its primary's."""
    group, _agents = await site.group("technitium_api")
    zone = DNSZone(group_id=group, name=ZONE, zone_type="primary", last_serial=7)
    site.db.add(zone)
    with_agent, _agents = await site.group("bind9")
    site.db.add(DNSZone(group_id=with_agent, name=ZONE, zone_type="secondary", last_serial=7))
    await site.db.flush()
    server = await site.server_id(group)
    site.db.add(DNSServerZoneState(server_id=server, zone_id=zone.id, current_serial=7))
    await site.db.commit()
    zone_id = zone.id
    assert (await site.sync_pill(group, zone_id))["in_sync"] is True
    await site.restore(await site.backup())
    said = await site.sync_pill(group, zone_id)
    assert (said["target_serial"], said["servers"][0]["current_serial"]) == (7, None)
    assert await site.db.scalar(select(func.count()).select_from(DNSServerZoneState)) == 0
