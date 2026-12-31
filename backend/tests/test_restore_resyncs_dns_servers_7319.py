"""#7319: after a restore, every DNS server answers from the restored database.

In a group without views neither the records nor the serial are part of the tag that
makes an agent write its zones again: a change reaches it as a queued op. A restore
replaces the rows and queues nothing, so the agent was told nothing had changed and
went on serving the records from before the restore.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from httpx import AsyncClient
from sqlalchemy import delete, func, select, text, update
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import undefer

from app.models.dns import (
    DNSAgentBundle,
    DNSRecordOp,
    DNSServer,
    DNSServerGroup,
    DNSServerZoneState,
    DNSZone,
)
from app.services.backup import dns_servers, restore
from app.services.dns.server_resync import force_overdue_resyncs, resync_stamp
from tests._restored_dns import (
    ARCHIVED,
    SERIAL_SPACE,
    Site,
    changed_since_the_backup,
    later,
    make_site,
    needs_postgres_tools,
)

pytestmark = needs_postgres_tools


@pytest.fixture
def site(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> Site:
    return make_site(client, db_session, monkeypatch, tmp_path)


@pytest.mark.parametrize("driver", ["bind9", "powerdns", "technitium"])
async def test_every_server_serves_the_restored_records_at_a_later_serial(
    site: Site, driver: str
) -> None:
    _group, _zone, agents, dump = await changed_since_the_backup(site, driver, driver)
    before = [agent.serials["corp.example."] for agent in agents]
    writes = [agent.full_writes for agent in agents]

    await site.restore(dump)

    # The full write has every record of the zone, so nothing is queued beside it.
    waiting = select(DNSRecordOp.op).where(DNSRecordOp.state == "pending")
    assert (await site.db.scalars(waiting)).all() == []
    for agent, served, written in zip(agents, before, writes, strict=True):
        await agent.sync()
        assert agent.a_records("corp.example.") == ARCHIVED
        assert later(agent.serials["corp.example."], served)
        # One write of its zones, not one per poll.
        assert agent.full_writes == written + 1


@pytest.mark.parametrize(
    ("driver", "known_live"),
    [("bind9", True), ("bind9", False), ("powerdns", False)],
    ids=["over-the-install", "onto-a-new-one", "powerdns-onto-a-new-one"],
)
async def test_the_number_the_agent_holds_is_never_sent_again(
    site: Site, driver: str, known_live: bool
) -> None:
    """The archive has a copy of the number too: one more than that is what a server
    that was turned off and on again since the backup was sent already. And on a new
    install nothing says at which serial the servers of the old one go on serving."""
    group, (agent,) = await site.group(driver)
    zone = await site.zone(group, "corp.example")
    await site.add(group, zone, "www", "192.0.2.1")
    numbered = update(DNSServer).where(DNSServer.id == agent.server_id)
    await site.execute(numbered.values(zone_resync_seq=3))
    dump = await site.backup()
    await site.add(group, zone, "new", "192.0.2.3")
    dirty = DNSServer.bundle_dirty_seq + 1
    await site.execute(numbered.values(zone_resync_seq=4, bundle_dirty_seq=dirty))
    await agent.sync()
    before = agent.serials["corp.example."]
    if not known_live:
        await site.execute(delete(DNSZone))
        await site.execute(delete(DNSServer))

    await site.restore(dump)

    await agent.sync()
    assert agent.a_records("corp.example.") == {"www": "192.0.2.1"}
    assert later(agent.serials["corp.example."], before)


@pytest.mark.parametrize("ahead", ["here", "in-the-backup"])
async def test_a_clock_that_was_ahead_once_does_not_bring_a_number_back(
    site: Site, ahead: str
) -> None:
    """The number is the time. It goes past the ones that a wrong clock has given out."""
    _group, (agent,) = await site.group("bind9")
    numbered = update(DNSServer).where(DNSServer.id == agent.server_id)
    far = resync_stamp() + 86_400
    archived, live = (1, far) if ahead == "here" else (far, 1)
    await site.execute(numbered.values(zone_resync_seq=archived))
    dump = await site.backup()
    await site.execute(numbered.values(zone_resync_seq=live))

    await site.restore(dump)

    assert (await site.row(DNSServer, agent.server_id)).zone_resync_seq == far + 1


async def test_a_write_that_was_owed_at_the_backup_is_done_with_this_one(site: Site) -> None:
    """A server that is turned on again may wait for its own reports before it writes
    its zones. It would write them a second time, minutes after the restore."""
    group, (agent,) = await site.group("bind9")
    await site.dynamic_zone(group, "dyn.example")
    numbered = update(DNSServer).where(DNSServer.id == agent.server_id)
    long_ago = datetime.now(UTC) - timedelta(hours=1)
    await site.execute(numbered.values(zone_resync_pending_since=long_ago))
    dump = await site.backup()

    await site.restore(dump)

    assert await force_overdue_resyncs(site.db) == []


async def test_a_bundle_from_before_the_restore_is_not_served_again(site: Site) -> None:
    """The archive holds the last bundle that was rendered, and a render that was under
    way can still store one from the rows that were there before."""
    _group, _zone, (agent,), dump = await changed_since_the_backup(site, "bind9")
    stale = await site.db.scalar(
        select(DNSAgentBundle)
        .options(undefer(DNSAgentBundle.body))
        .order_by(DNSAgentBundle.dirty_watermark.desc())
        .limit(1)
    )
    assert stale is not None
    fields = {c.key: getattr(stale, c.key) for c in sa_inspect(DNSAgentBundle).column_attrs}

    await site.restore(dump)

    server = await site.row(DNSServer, agent.server_id)
    assert (server.bundle_watermark, server.last_config_etag) == (None, None)
    assert server.bundle_dirty_seq > stale.dirty_watermark
    site.db.add(DNSAgentBundle(**{**fields, "id": uuid.uuid4()}))
    server.bundle_watermark, server.bundle_etag = stale.dirty_watermark, stale.etag
    server.bundle_renderer_revision = stale.renderer_revision
    await site.db.commit()
    await agent.sync()
    assert agent.a_records("corp.example.") == ARCHIVED


# The day, as a serial counts it.
def _first_of_today(days_on: int = 0) -> int:
    return int((datetime.now(UTC) + timedelta(days=days_on)).strftime("%Y%m%d")) * 100


# Past today's number also when the day turns while the tests run.
_SOON = _first_of_today(days_on=2)
_TOP = SERIAL_SPACE - 1


@pytest.mark.parametrize(
    ("archived", "live", "reported", "restored"),
    [
        (2026010100, 2026010105, None, None),  # today's first
        (_SOON + 1, _SOON + 40, None, _SOON + 41),
        # A signed zone, or one its clients write to, is served past our number.
        (_SOON + 1, _SOON + 2, _SOON + 77, _SOON + 78),
        (_SOON + 1, _SOON + 9, _SOON + 2, _SOON + 10),
        # A server numbered the zone by the day before we did.
        (1, 5, _SOON + 30, _SOON + 31),
        # A number that is wrong rather than ahead.
        (_SOON + 1, _SOON + 2, _SOON + 5_000_000, _SOON + 3),
        # The backup is the later one (another install's).
        (_SOON + 50, _SOON + 2, None, _SOON + 51),
        # Past the largest 32-bit number, a serial starts again.
        (_TOP - 5, _TOP - 1, None, _TOP),
        (_TOP - 5, _TOP - 1, 3, None),
        (_TOP - 5, _TOP, None, 1),
    ],
    ids=(
        "by-the-day live reported earlier-report reported-by-the-day wrong-report"
        " later-backup to-the-top report-past-the-top past-the-top"
    ).split(),
)
async def test_the_restored_zone_is_later_than_any_copy_of_it(
    site: Site, archived: int, live: int, reported: int | None, restored: int | None
) -> None:
    group, (agent,) = await site.group("bind9")
    zone = await site.zone(group, "corp.example")
    numbered = update(DNSZone).where(DNSZone.id == zone)
    await site.execute(numbered.values(last_serial=archived))
    dump = await site.backup()
    await site.execute(numbered.values(last_serial=live))
    if reported is not None:
        site.db.add(
            DNSServerZoneState(server_id=agent.server_id, zone_id=zone, current_serial=reported)
        )
        await site.db.commit()

    today = {_first_of_today()}
    await site.restore(dump)
    today.add(_first_of_today())

    assert await site.last_serial(zone) in (today if restored is None else {restored})


async def test_a_second_restore_before_the_servers_reported(site: Site) -> None:
    """The serial a server is awaited at is not one that it serves."""
    _group, zone, (agent,), dump = await changed_since_the_backup(site, "bind9")
    await site.restore(dump)
    once = await site.last_serial(zone)

    await site.restore(dump)

    assert await site.last_serial(zone) in (once + 1, _first_of_today())
    await agent.sync()
    assert agent.a_records("corp.example.") == ARCHIVED


async def test_a_zone_made_again_or_renamed_since_the_backup_is_later_too(site: Site) -> None:
    """The archive has the one under another id and the other under another name. One in
    the trash can be brought back, so it counts as well."""
    group, _agents = await site.group("bind9")
    made_again = await site.zone(group, "corp.example")
    renamed = await site.zone(group, "first.example")
    trashed = await site.zone(group, "old.example")
    await site.execute(update(DNSZone).values(last_serial=_SOON + 1))
    await site.execute(
        update(DNSZone).where(DNSZone.id == trashed).values(deleted_at=datetime.now(UTC))
    )
    dump = await site.backup()
    await site.execute(delete(DNSZone).where(DNSZone.id == made_again))
    again = await site.zone(group, "Corp.Example")
    await site.execute(update(DNSZone).where(DNSZone.id == again).values(last_serial=_SOON + 60))
    await site.execute(
        update(DNSZone)
        .where(DNSZone.id == renamed)
        .values(name="second.example.", last_serial=_SOON + 30)
    )
    await site.execute(
        text(f"UPDATE dns_zone SET last_serial = {_SOON + 7} WHERE deleted_at IS NOT NULL")
    )

    await site.restore(dump)

    assert await site.last_serial(made_again) == _SOON + 61
    assert await site.last_serial(renamed) == _SOON + 31
    assert await site.last_serial(trashed) == _SOON + 8
    # No server serves the one in the trash, so none is waited for.
    assert set(await site.db.scalars(select(DNSServerZoneState.zone_id))) == {made_again, renamed}


async def test_a_serial_that_can_have_moved_on_unseen_is_left_far_behind(site: Site) -> None:
    """A client's update moves the serial at the server, which says so later or not at
    all. And with a zone that was deleted, its last serial is gone."""
    group, _agents = await site.group("powerdns")
    by_clients = await site.dynamic_zone(group, "dyn.example")
    deleted = await site.zone(group, "gone.example")
    await site.execute(update(DNSZone).values(last_serial=_SOON + 1))
    dump = await site.backup()
    await site.execute(
        update(DNSZone).where(DNSZone.id == by_clients).values(last_serial=_SOON + 9)
    )
    await site.execute(delete(DNSZone).where(DNSZone.id == deleted))

    await site.restore(dump)

    assert await site.last_serial(by_clients) == _SOON + 10 + 100_000
    assert await site.last_serial(deleted) == _SOON + 2 + 100_000


async def test_a_zone_without_an_agent_server_keeps_its_serial(site: Site) -> None:
    """Nothing would ever report the new one, so the zone would read as behind."""
    group, _none = await site.group("windows_dns")
    zone = DNSZone(group_id=group, name="corp.example.", zone_type="primary", last_serial=7)
    site.db.add(zone)
    await site.db.commit()
    before = await site.row(DNSServer, await site.server_id(group))
    dump = await site.backup()
    await site.execute(update(DNSZone).values(last_serial=9))

    await site.restore(dump)

    assert await site.last_serial(zone.id) == 7
    after = await site.row(DNSServer, before.id)
    assert after.zone_resync_seq == 0


async def test_only_what_the_restored_records_do_not_say_stays_queued(site: Site) -> None:
    """The full write carries every record. A key rollover asked for before the backup
    was carried out; signing is what the restored zone asks for."""
    group, (agent,) = await site.group("bind9")
    await site.zone(group, "corp.example")
    ops = {
        "create": {"name": "www", "type": "A", "value": "192.0.2.1"},
        "delete": {"name": "old", "type": "A", "value": "192.0.2.1"},
        "dnssec_rollover": {"name": "@", "type": "DNSSEC"},
        "dnssec_sign": {"name": "@", "type": "DNSSEC"},
        "dnssec_unsign": {"name": "@", "type": "DNSSEC"},
    }
    for op, record in ops.items():
        for state in ("pending", "in_flight", "applied"):
            site.db.add(
                DNSRecordOp(
                    server_id=agent.server_id,
                    zone_name="corp.example.",
                    op=op,
                    record=record,
                    state=state,
                )
            )
    await site.restore(await site.backup())

    rows = (await site.db.execute(select(DNSRecordOp.op, DNSRecordOp.state))).all()
    kept = {op for op, state in rows if state != "applied"}
    assert kept == {"dnssec_sign", "dnssec_unsign"}
    assert {op for op, state in rows if state == "applied"} == set(ops)


async def test_two_thousand_zones_that_clients_write_to_are_settled_in_seconds(
    site: Site, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The replay reads tables that it has only just loaded, and PostgreSQL has not looked at
    them yet. It compared every noted name with every record then, which took 50 s here and
    minutes in a larger estate, with every table locked."""
    group, _agents = await site.group("powerdns")
    await site.execute(
        text(
            "INSERT INTO dns_zone (id, group_id, name, zone_type, kind, ttl, refresh, retry,"
            " expire, minimum, primary_ns, admin_email, is_auto_generated, dnssec_enabled,"
            " last_serial, dynamic_update_enabled) SELECT gen_random_uuid(), :group,"
            " 'site' || n || '.example.', 'primary', 'forward', 3600, 86400, 7200, 3600000,"
            " 3600, '', '', false, false, 1, true FROM generate_series(1, 2000) n"
        ).bindparams(group=group)
    )
    records = (
        "INSERT INTO dns_record (id, zone_id, name, fqdn, record_type, value, auto_generated)"
        " SELECT gen_random_uuid(), z.id, 'host' || n, '', 'A', '192.0.2.1', false"
        " FROM dns_zone z, generate_series({}) n"
    )
    await site.execute(text(records.format("1, 50")))
    dump = await site.backup()
    await site.execute(text(records.format("51, 51")))
    await site.execute(text("ANALYZE"))
    plain = restore._pg_subprocess_env

    def ten_seconds_a_statement(pg_env: dict[str, str]) -> dict[str, str]:
        return {**plain(pg_env), "PGOPTIONS": "-c statement_timeout=10s"}

    monkeypatch.setattr(restore, "_pg_subprocess_env", ten_seconds_a_statement)

    outcome = await site.restore(dump)

    assert outcome.warnings == []
    assert await site.db.scalar(select(func.count()).select_from(DNSRecordOp)) == 2000


async def test_a_restore_of_other_sections_that_brings_records_back(site: Site) -> None:
    """Records reload with everything they point to. One changed just before the restore
    is still queued, and it must not end up on top of the restored one."""
    group, (agent,) = await site.group("bind9")
    zone = await site.zone(group, "corp.example")
    www = await site.add(group, zone, "www", "192.0.2.1")
    await agent.sync()
    dump = await site.backup()
    await site.change(group, zone, www, "192.0.2.99")
    before = await site.last_serial(zone)

    outcome = await site.restore(dump, sections=["nmap_history"])

    assert outcome.restored_tables is not None
    assert "dns_record" in outcome.restored_tables
    assert "dns_record_op" not in outcome.restored_tables
    await agent.sync()
    assert agent.a_records("corp.example.") == {"www": "192.0.2.1"}
    assert later(agent.serials["corp.example."], before)


@pytest.mark.parametrize("sections", [("dns",), ("ipam",)])
async def test_a_restore_of_some_sections(site: Site, sections: tuple[str, ...]) -> None:
    _group, _zone, (agent,), dump = await changed_since_the_backup(site, "bind9")
    before = agent.serials["corp.example."]
    await site.restore(dump, sections=sections)
    await agent.sync()
    assert agent.a_records("corp.example.") == ARCHIVED
    # The very next number: it is further off where the live one was not looked at.
    assert agent.serials["corp.example."] in (before + 1, _first_of_today())


async def test_a_restore_without_dns_leaves_the_servers_alone(site: Site) -> None:
    _group, zone, (agent,), dump = await changed_since_the_backup(site, "bind9")
    serial, writes = await site.last_serial(zone), agent.full_writes
    await site.restore(dump, sections=["audit"])
    await agent.sync()
    assert (await site.last_serial(zone), agent.full_writes) == (serial, writes)


@pytest.mark.parametrize(("fmt", "put_back"), [("plain", False), ("custom", True)])
async def test_a_plain_archive_and_the_put_back_of_an_upgrade(
    site: Site, fmt: str, put_back: bool
) -> None:
    _group, _zone, (agent,), dump = await changed_since_the_backup(site, "bind9", fmt=fmt)
    before = agent.serials["corp.example."]
    outcome = await site.restore(dump, fmt=fmt, put_back=put_back)
    assert outcome.warnings == []
    await agent.sync()
    assert agent.a_records("corp.example.") == ARCHIVED
    assert later(agent.serials["corp.example."], before)


async def _before_the_number(site: Site) -> bytes:
    """An archive from before ``dns_server.zone_resync_seq``."""
    await site.db.commit()
    column = "ALTER TABLE dns_server {} COLUMN zone_resync_seq"
    await site.execute(text(column.format("DROP")))
    dump = await site.backup()
    await site.execute(text(column.format("ADD") + " integer NOT NULL DEFAULT 0"))
    return dump


async def test_an_older_archive_is_settled_after_the_schema_upgrade(site: Site) -> None:
    group, (agent,) = await site.group("bind9")
    zone = await site.zone(group, "corp.example")
    await site.add(group, zone, "www", "192.0.2.1")
    dump = await _before_the_number(site)
    await site.add(group, zone, "new", "192.0.2.3")
    await agent.sync()
    before = agent.serials["corp.example."]

    async def add_the_column() -> None:
        await site.execute(
            text("ALTER TABLE dns_server ADD COLUMN zone_resync_seq integer NOT NULL DEFAULT 0")
        )

    outcome = await site.restore(dump, upgrade=add_the_column)

    assert outcome.warnings == []
    assert not (await site.sync_pill(group, zone))["in_sync"]
    await agent.sync()
    assert agent.a_records("corp.example.") == {"www": "192.0.2.1"}
    assert later(agent.serials["corp.example."], before)
    assert (await site.sync_pill(group, zone))["in_sync"]


@pytest.mark.parametrize(
    "column",
    ["", "ADD COLUMN zone_resync_seq integer NOT NULL DEFAULT 0 CHECK (zone_resync_seq = 0)"],
    ids=["no-column", "a-column-that-keeps-0"],
)
async def test_an_upgrade_that_fails_is_said(site: Site, column: str) -> None:
    await site.group("bind9")
    dump = await _before_the_number(site)

    async def upgrade() -> None:
        if column:
            await site.execute(text(f"ALTER TABLE dns_server {column}"))

    outcome = await site.restore(dump, upgrade=upgrade)

    try:
        (said,) = outcome.warnings
        assert "Could not have the DNS servers write the restored records" in said
    finally:
        # The next test's database has the column as it was.
        for change in (
            "DROP COLUMN IF EXISTS zone_resync_seq",
            "ADD COLUMN zone_resync_seq integer NOT NULL DEFAULT 0",
        ):
            await site.execute(text(f"ALTER TABLE dns_server {change}"))


@pytest.mark.parametrize("driver", ["bind9", "powerdns", "technitium"])
async def test_what_the_warning_advises_helps(site: Site, driver: str) -> None:
    """The replay could not settle the servers. It says so, and an agent that is restarted
    writes the restored records. Turning the server off and on again would not do for BIND9:
    it writes the same file again."""
    group, (agent,) = await site.group(driver)
    zone = await site.zone(group, "corp.example")
    await site.add(group, zone, "www", "192.0.2.1")
    await site.execute(update(DNSServer).values(zone_resync_seq=1))
    dump = await site.backup()
    await site.add(group, zone, "new", "192.0.2.3")
    await agent.sync()
    failed = "DO $$ BEGIN RAISE WARNING 'spatium-restored-dns-failed: no'; END $$;\n"
    site.monkeypatch.setattr(dns_servers, "replay_postlude", lambda _tables=None: failed)

    (said,) = (await site.restore(dump)).warnings

    assert "Could not have the DNS servers write the restored records (no)" in said
    assert "restart the DNS agent of each server" in said
    await agent.sync()
    assert agent.a_records("corp.example.") == {"www": "192.0.2.1", "new": "192.0.2.3"}
    await agent.restart()
    assert agent.a_records("corp.example.") == {"www": "192.0.2.1"}


async def test_an_archive_from_before_the_wide_serial(site: Site) -> None:
    group, _agents = await site.group("bind9")
    zone = await site.zone(group, "corp.example")
    column = "ALTER TABLE dns_zone ALTER COLUMN last_serial TYPE {}"
    await site.execute(text(column.format("integer")))
    dump = await site.backup()
    await site.execute(text(column.format("bigint")))
    await site.execute(update(DNSZone).values(last_serial=4_000_000_000))

    outcome = await site.restore(dump)

    assert outcome.warnings == []
    assert await site.last_serial(zone) == 4_000_000_001


@pytest.mark.parametrize(
    ("driver", "others", "prepared"),
    [("bind9", ["bind9"], False), ("bind9", ["bind9"], True), ("powerdns", [], False)],
    ids=["new-row", "row-made-by-hand", "first-of-its-group"],
)
async def test_a_server_the_backup_does_not_know_registers_and_writes_its_zones(
    site: Site, driver: str, others: list[str], prepared: bool
) -> None:
    """Its row is gone, so it registers again. Nothing else in its group changed, and
    the bundle of a new row used to be the one it held."""
    group, _agents = await site.group(*others)
    zone = await site.zone(group, "corp.example")
    await site.add(group, zone, "www", "192.0.2.1")
    dump = await site.backup()
    agent = await site.server(group, driver)
    name = (await site.row(DNSServer, agent.server_id)).name
    group_name = (await site.row(DNSServerGroup, group)).name
    await site.add(group, zone, "new", "192.0.2.3")
    await agent.sync()
    assert agent.a_records("corp.example.") == {"www": "192.0.2.1", "new": "192.0.2.3"}
    before = agent.serials["corp.example."]

    await site.restore(dump)

    resp = await site.client.get("/api/v1/dns/agents/config", headers=agent.headers)
    assert resp.status_code == 404
    if prepared:
        site.db.add(DNSServer(group_id=group, driver=driver, host="10.0.0.9", name=name))
        await site.db.commit()
    site.monkeypatch.setenv("DNS_AGENT_KEY", "psk-7319")
    resp = await site.client.post(
        "/api/v1/dns/agents/register",
        json={
            "hostname": name,
            "driver": driver,
            "group_name": group_name,
            "fingerprint": "fp",
            "agent_id": str(uuid.uuid4()),
        },
        headers={"X-DNS-Agent-Key": "psk-7319"},
    )
    assert resp.status_code == 200, resp.text
    agent.headers = {"Authorization": f"Bearer {resp.json()['agent_token']}"}
    await agent.sync()
    assert agent.a_records("corp.example.") == {"www": "192.0.2.1"}
    assert later(agent.serials["corp.example."], before)
