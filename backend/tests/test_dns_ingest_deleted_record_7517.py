"""A record deleted here is not taken back from a server that still holds it (#7517).

Drives the real ingest endpoint as an agent and deletes through the real record
API, then reads the database and the record ops.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import DNSIngestSnapshot, DNSRecord, DNSRecordOp, DNSServer, DNSZone
from app.services.dns.agent_instance import claim_poll
from app.services.dns.ingest import forget_reporting_engine
from tests.test_dns_ingest_multi_server_2654 import (
    _apply_all,
    _group,
    _mirrors,
    _ops,
    _post,
    _set_enabled,
)

WWW = {"name": "www", "record_type": "A", "value": "192.0.2.10", "ttl": 300}


async def _token(db: AsyncSession) -> dict[str, str]:
    tag = uuid.uuid4().hex[:8]
    user = User(
        username=f"a-{tag}",
        email=f"{tag}@example.com",
        display_name="A",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


def _url(zone: DNSZone) -> str:
    return f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/records"


async def _create(
    client: AsyncClient, db: AsyncSession, zone: DNSZone, **body: Any
) -> dict[str, Any]:
    body = {"name": "www", "record_type": "A", "value": "192.0.2.10", "ttl": 300} | body
    r = await client.post(_url(zone), json=body, headers=await _token(db))
    assert r.status_code == 201, r.text
    return r.json()


async def _delete(client: AsyncClient, db: AsyncSession, zone: DNSZone, rec: dict) -> None:
    r = await client.delete(f"{_url(zone)}/{rec['id']}", headers=await _token(db))
    assert r.status_code == 204, r.text


async def _live(db: AsyncSession, zone: DNSZone) -> list[tuple[str, str]]:
    rows = await db.execute(
        select(DNSRecord.name, DNSRecord.value)
        .where(DNSRecord.zone_id == zone.id, DNSRecord.deleted_at.is_(None))
        .execution_options(populate_existing=True)
    )
    return sorted((n, v) for n, v in rows)


async def _deletes(db: AsyncSession, zone: DNSZone, server: DNSServer) -> list[DNSRecordOp]:
    return [
        o
        for o in await _ops(db, zone)
        if o.server_id == server.id and o.record.get("rrset_action") == "delete_value"
    ]


async def _age_ops(db: AsyncSession, zone: DNSZone) -> None:
    """Move applied ops and reports back, as if a sweep interval had passed."""
    gap = timedelta(seconds=180)
    await db.execute(
        update(DNSRecordOp)
        .where(DNSRecordOp.zone_id == zone.id)
        .values(applied_at=DNSRecordOp.applied_at - gap)
    )
    await db.execute(
        update(DNSIngestSnapshot)
        .where(DNSIngestSnapshot.zone_id == zone.id)
        .values(reported_at=DNSIngestSnapshot.reported_at - gap)
    )
    await db.commit()


async def _held_then_disabled_and_deleted(
    client: AsyncClient, db: AsyncSession, zone: DNSZone, server: DNSServer
) -> dict:
    rec = await _create(client, db, zone)
    await _apply_all(db, zone)
    await _post(client, server, [WWW])
    await _set_enabled(db, server, False)
    await _delete(client, db, zone, rec)
    return rec


async def test_single_server_off_then_delete_stays_deleted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    zone, (ns1,) = await _group(db_session, "powerdns")
    await _held_then_disabled_and_deleted(client, db_session, zone, ns1)

    for _ in range(2):  # still off
        r = await _post(client, ns1, [WWW])
        assert (r["added"], r["corrections"]) == (0, 0)
    assert await _live(db_session, zone) == []

    await _set_enabled(db_session, ns1, True)
    r = await _post(client, ns1, [WWW])
    assert (r["added"], r["corrections"]) == (0, 1)
    (op,) = await _deletes(db_session, zone, ns1)
    assert (op.op, op.record["name"], op.record["value"]) == (
        "delete",
        "www",
        "192.0.2.10",
    )
    r = await _post(client, ns1, [WWW])  # queued: not repeated
    assert (r["added"], r["corrections"]) == (0, 0)

    await _apply_all(db_session, zone)
    await _age_ops(db_session, zone)
    await _post(client, ns1, [])
    # A client writes the same value later: it is new.
    r = await _post(client, ns1, [WWW])
    assert r["added"] == 1
    assert await _mirrors(db_session, zone) == [("www", "192.0.2.10")]


async def test_record_created_and_deleted_between_two_reports(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    zone, (ns1,) = await _group(db_session, "bind9")
    rec = await _create(client, db_session, zone)
    await _apply_all(db_session, zone)
    await _set_enabled(db_session, ns1, False)
    await _delete(client, db_session, zone, rec)
    r = await _post(client, ns1, [WWW])
    assert r["added"] == 0
    assert await _live(db_session, zone) == []


async def test_server_of_a_group_off_does_not_spread_the_deleted_record(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    zone, (ns1, ns2) = await _group(db_session, "bind9", "bind9")
    rec = await _create(client, db_session, zone)
    await _apply_all(db_session, zone)
    await _post(client, ns1, [WWW])
    await _post(client, ns2, [WWW])
    await _set_enabled(db_session, ns2, False)
    await _delete(client, db_session, zone, rec)
    await _apply_all(db_session, zone)
    await _set_enabled(db_session, ns2, True)
    await _age_ops(db_session, zone)

    r = await _post(client, ns2, [WWW])
    assert (r["added"], r["peer_ops"], r["corrections"]) == (0, 0, 1)
    assert await _live(db_session, zone) == []
    assert len(await _deletes(db_session, zone, ns2)) == 1
    assert await _deletes(db_session, zone, ns1) == []


async def test_engine_switch_both_ways(client: AsyncClient, db_session: AsyncSession) -> None:
    zone, (ns1,) = await _group(db_session, "powerdns")
    rec = await _create(client, db_session, zone)
    await _apply_all(db_session, zone)
    await _post(client, ns1, [WWW])

    # To BIND9, delete there (BIND9 applies it; PowerDNS' store is untouched),
    # and back without BIND9 ever having reported.
    async def _switch(driver: str) -> None:
        await forget_reporting_engine(db_session, ns1.id)
        ns1.driver = driver
        await db_session.commit()

    await _switch("bind9")
    await _delete(client, db_session, zone, rec)
    await _apply_all(db_session, zone)
    await _age_ops(db_session, zone)
    await _switch("powerdns")

    r = await _post(client, ns1, [WWW])
    assert (r["added"], r["corrections"]) == (0, 1)
    assert await _live(db_session, zone) == []


async def test_old_value_of_an_edit_then_deleted_name(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    zone, (ns1,) = await _group(db_session, "powerdns")
    rec = await _create(client, db_session, zone)
    await _apply_all(db_session, zone)
    await _post(client, ns1, [WWW])
    await _set_enabled(db_session, ns1, False)
    r = await client.put(
        f"{_url(zone)}/{rec['id']}",
        json={"value": "192.0.2.20"},
        headers=await _token(db_session),
    )
    assert r.status_code == 200, r.text
    await _post(client, ns1, [WWW])  # managed name: skipped, remembered
    await _delete(client, db_session, zone, rec)
    r = await _post(client, ns1, [WWW])
    assert r["added"] == 0
    assert await _live(db_session, zone) == []


async def test_learned_record_deleted_by_a_person(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    zone, (ns1,) = await _group(db_session, "bind9")
    await _post(client, ns1, [WWW])
    await _post(client, ns1, [WWW])
    await _set_enabled(db_session, ns1, False)
    row = (
        await db_session.execute(select(DNSRecord).where(DNSRecord.zone_id == zone.id))
    ).scalar_one()
    await _delete(client, db_session, zone, {"id": row.id})
    await _set_enabled(db_session, ns1, True)
    r = await _post(client, ns1, [WWW])
    assert (r["added"], r["corrections"]) == (0, 1)


async def test_learned_record_deleted_after_its_first_report(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """One report brought the client's record in; no second one before the delete."""
    for driver, names in (("bind9", 1), ("powerdns", 1), ("bind9", 2)):
        zone, servers = await _group(db_session, *[driver] * names)
        ns1 = servers[0]
        assert (await _post(client, ns1, [WWW]))["added"] == 1
        await _set_enabled(db_session, ns1, False)
        row = (
            await db_session.execute(select(DNSRecord).where(DNSRecord.zone_id == zone.id))
        ).scalar_one()
        await _delete(client, db_session, zone, {"id": row.id})
        await _set_enabled(db_session, ns1, True)
        r = await _post(client, ns1, [WWW])
        assert (r["added"], r["corrections"]) == (0, 1), (driver, names)
        assert await _live(db_session, zone) == []


async def test_a_delete_that_waited_over_off_and_on_is_sent_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Enabled on stamps the waiting delete applied without sending it."""
    zone, (ns1,) = await _group(db_session, "powerdns")
    rec = await _create(client, db_session, zone)
    await _apply_all(db_session, zone)
    await _post(client, ns1, [WWW])
    await _delete(client, db_session, zone, rec)  # its daemon is down: still queued
    for on in (False, True):
        r = await client.put(
            f"/api/v1/dns/groups/{zone.group_id}/servers/{ns1.id}",
            json={"is_enabled": on},
            headers=await _token(db_session),
        )
        assert r.status_code == 200, r.text

    r = await _post(client, ns1, [WWW])
    assert (r["added"], r["corrections"]) == (0, 1)
    await _apply_all(db_session, zone)
    await _age_ops(db_session, zone)
    # That one did reach the server, so the value is a client's again.
    r = await _post(client, ns1, [WWW])
    assert (r["added"], r["corrections"]) == (1, 0)


async def test_each_off_and_on_before_the_next_report_counts(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Two in a row: the first one's delete is not taken for one that landed."""
    zone, (ns1,) = await _group(db_session, "bind9")
    mail = {**WWW, "name": "mail", "value": "192.0.2.20"}
    first = await _create(client, db_session, zone)
    second = await _create(client, db_session, zone, name="mail", value="192.0.2.20")
    await _apply_all(db_session, zone)
    await _post(client, ns1, [WWW, mail])
    for rec in (first, second):
        await _delete(client, db_session, zone, rec)
        for on in (False, True):
            r = await client.put(
                f"/api/v1/dns/groups/{zone.group_id}/servers/{ns1.id}",
                json={"is_enabled": on},
                headers=await _token(db_session),
            )
            assert r.status_code == 200, r.text
        # Time passes: the ops, the last report and the windows move together.
        await _age_ops(db_session, zone)
        snap = await db_session.scalar(
            select(DNSIngestSnapshot)
            .where(DNSIngestSnapshot.zone_id == zone.id)
            .execution_options(populate_existing=True)
        )
        assert snap is not None and snap.managed_held is not None
        moved = [
            (datetime.fromisoformat(t) - timedelta(seconds=180)).isoformat()
            for t in snap.managed_held["retired"]
        ]
        snap.managed_held = {**snap.managed_held, "retired": moved}
        await db_session.commit()

    r = await _post(client, ns1, [WWW, mail])
    assert (r["added"], r["corrections"]) == (0, 2)
    assert await _live(db_session, zone) == []


async def test_a_clients_other_value_at_a_managed_name_is_never_deleted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    zone, (ns1,) = await _group(db_session, "bind9")
    rec = await _create(client, db_session, zone)
    await _apply_all(db_session, zone)
    theirs = {**WWW, "value": "192.0.2.99"}
    await _post(client, ns1, [WWW, theirs])
    await _delete(client, db_session, zone, rec)
    await _apply_all(db_session, zone)
    await _age_ops(db_session, zone)
    r = await _post(client, ns1, [theirs])
    assert (r["added"], r["corrections"]) == (1, 0)
    assert await _live(db_session, zone) == [("www", "192.0.2.99")]


async def test_written_again_before_the_first_report_after_our_delete(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    zone, (ns1,) = await _group(db_session, "bind9")
    rec = await _create(client, db_session, zone)
    await _apply_all(db_session, zone)
    await _post(client, ns1, [WWW])
    await _delete(client, db_session, zone, rec)
    await _apply_all(db_session, zone)  # the server dropped it
    await _age_ops(db_session, zone)
    r = await _post(client, ns1, [WWW])
    assert (r["added"], r["corrections"]) == (1, 0)


async def test_a_report_taken_while_the_delete_landed_is_not_mirrored(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    zone, (ns1,) = await _group(db_session, "bind9")
    rec = await _create(client, db_session, zone)
    await _apply_all(db_session, zone)
    await _post(client, ns1, [WWW])
    await _delete(client, db_session, zone, rec)
    await _apply_all(db_session, zone)
    r = await _post(client, ns1, [WWW])  # read just before the apply
    assert (r["added"], r["corrections"]) == (0, 0)


async def test_first_report_after_an_upgrade_deletes_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    zone, (ns1,) = await _group(db_session, "bind9")
    rec = await _create(client, db_session, zone)
    await _apply_all(db_session, zone)
    await _post(client, ns1, [WWW])
    await db_session.execute(
        update(DNSIngestSnapshot).where(DNSIngestSnapshot.zone_id == zone.id)
        # A row from before the column existed.
        .values(managed_held=None)
    )
    await db_session.commit()
    await _set_enabled(db_session, ns1, False)
    await _delete(client, db_session, zone, rec)
    await _set_enabled(db_session, ns1, True)
    r = await _post(client, ns1, [WWW])
    assert (r["added"], r["corrections"]) == (1, 0)
    assert await _deletes(db_session, zone, ns1) == []


async def test_restored_record_is_left_alone(client: AsyncClient, db_session: AsyncSession) -> None:
    zone, (ns1,) = await _group(db_session, "bind9")
    rec = await _held_then_disabled_and_deleted(client, db_session, zone, ns1)
    await _post(client, ns1, [WWW])
    await db_session.execute(
        update(DNSRecord)
        .where(DNSRecord.id == uuid.UUID(rec["id"]))
        .values(deleted_at=None, deletion_batch_id=None)
        .execution_options(include_deleted=True)
    )
    await db_session.commit()
    await _set_enabled(db_session, ns1, True)
    r = await _post(client, ns1, [WWW])
    assert (r["added"], r["corrections"]) == (0, 0)
    assert await _live(db_session, zone) == [("www", "192.0.2.10")]


HTTPS = {"name": "web", "record_type": "HTTPS", "value": '1 . alpn="h2,h3"', "ttl": 300}


async def _switch_engine(db: AsyncSession, server: DNSServer, driver: str) -> None:
    await forget_reporting_engine(db, server.id)
    server.driver = driver
    await db.commit()


async def test_a_clients_record_the_other_engine_never_took_over_survives(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """There and back: PowerDNS never held it, so nobody deleted it."""
    for names in (1, 2):
        zone, servers = await _group(db_session, *["bind9"] * names)
        ns1 = servers[0]
        for _ in range(2):
            await _post(client, ns1, [WWW, HTTPS])
        await _apply_all(db_session, zone)
        await _switch_engine(db_session, ns1, "powerdns")
        assert (await _post(client, ns1, [WWW]))["removed"] == 0, names
        # It was never there, so it is sent: once, while that is on its way.
        assert (await _post(client, ns1, [WWW]))["removed"] == 0, names
        assert (await _post(client, ns1, [WWW]))["corrections"] == 0, names
        sent = [o for o in await _ops(db_session, zone) if o.state == "pending"]
        assert [(o.server_id, o.op, o.record["type"]) for o in sent] == [
            (ns1.id, "create", "HTTPS")
        ], names
        for peer in servers[1:]:
            assert await _deletes(db_session, zone, peer) == []
        await _apply_all(db_session, zone)
        await _age_ops(db_session, zone)
        await _switch_engine(db_session, ns1, "bind9")

        before = len(await _deletes(db_session, zone, ns1))
        r = await _post(client, ns1, [WWW, HTTPS])
        assert (r["added"], r["removed"]) == (0, 0), names
        assert len(await _deletes(db_session, zone, ns1)) == before, names
        assert await _live(db_session, zone) == [
            ("web", '1 . alpn="h2,h3"'),
            ("www", "192.0.2.10"),
        ]


async def test_the_first_report_after_a_switch_takes_nothing_away(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The new engine has not taken the current configuration yet."""
    for names in (1, 2):
        zone, servers = await _group(db_session, *["bind9"] * names)
        ns1 = servers[0]
        await _post(client, ns1, [WWW])
        await _apply_all(db_session, zone)
        await _switch_engine(db_session, ns1, "powerdns")
        assert (await _post(client, ns1, []))["removed"] == 0, names
        assert await _live(db_session, zone) == [("www", "192.0.2.10")]
        assert (await _post(client, ns1, [WWW]))["removed"] == 0, names
        # From here on it holds the record, and a client can delete it.
        assert (await _post(client, ns1, []))["removed"] == 1, names
        assert len([d for s in servers[1:] for d in await _deletes(db_session, zone, s)]) == (
            names - 1
        )


async def test_an_engine_that_comes_back_from_its_cache_with_a_deleted_record(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """PowerDNS never reported the record, but its cached configuration had it."""
    zone, (ns1,) = await _group(db_session, "bind9")
    await _post(client, ns1, [])
    rec = await _create(client, db_session, zone)
    await _apply_all(db_session, zone)
    await _switch_engine(db_session, ns1, "powerdns")
    await _post(client, ns1, [])
    await _switch_engine(db_session, ns1, "bind9")
    await _post(client, ns1, [WWW])
    await _delete(client, db_session, zone, rec)
    await _apply_all(db_session, zone)
    await _age_ops(db_session, zone)
    await _switch_engine(db_session, ns1, "powerdns")
    r = await _post(client, ns1, [WWW])
    assert (r["added"], r["corrections"]) == (0, 1)
    assert await _live(db_session, zone) == []


async def test_a_clients_record_deleted_under_the_other_engine_stays_deleted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """PowerDNS held it and then did not: the client deleted it there."""
    zone, (ns1,) = await _group(db_session, "bind9")
    await _post(client, ns1, [WWW])
    await _switch_engine(db_session, ns1, "powerdns")
    await _post(client, ns1, [WWW])
    assert (await _post(client, ns1, []))["removed"] == 1
    await _switch_engine(db_session, ns1, "bind9")
    r = await _post(client, ns1, [WWW])
    assert (r["added"], r["corrections"]) == (0, 1)
    assert await _live(db_session, zone) == []


TXT = {"name": "note", "record_type": "TXT", "value": '"a short text"', "ttl": 300}
TXT_BARE = {**TXT, "value": "a short text"}  # the same record, as PowerDNS gives it


async def test_a_clients_txt_deleted_under_an_engine_that_spells_it_differently(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The row stays one row through the switch, and its delete holds on the way back."""
    zone, (ns1,) = await _group(db_session, "bind9")
    await _post(client, ns1, [TXT])
    await _switch_engine(db_session, ns1, "powerdns")
    for _ in range(2):
        r = await _post(client, ns1, [TXT_BARE])
        assert (r["added"], r["removed"]) == (0, 0)
    (row,) = (await db_session.scalars(select(DNSRecord).where(DNSRecord.zone_id == zone.id))).all()
    await _delete(client, db_session, zone, {"id": str(row.id)})
    await _apply_all(db_session, zone)
    await _post(client, ns1, [])
    await _age_ops(db_session, zone)
    await _switch_engine(db_session, ns1, "bind9")
    r = await _post(client, ns1, [TXT])
    assert (r["added"], r["corrections"]) == (0, 1)
    assert await _live(db_session, zone) == []


async def test_two_engines_in_one_group_keep_one_txt(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Each spells it its own way: one row, and nothing is sent to either."""
    zone, (ns1, ns2) = await _group(db_session, "bind9", "powerdns")
    await _post(client, ns1, [TXT])
    await _apply_all(db_session, zone)
    sent = len(await _ops(db_session, zone))
    for _ in range(3):
        await _age_ops(db_session, zone)
        for server, rec in ((ns2, TXT_BARE), (ns1, TXT)):
            r = await _post(client, server, [rec])
            assert (r["added"], r["removed"]) == (0, 0)
    assert await _live(db_session, zone) == [("note", TXT["value"])]
    assert len(await _ops(db_session, zone)) == sent


async def test_a_mirror_kept_twice_loses_only_the_row(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Rows an earlier build stored under both spellings: no peer loses the record."""
    zone, (ns1, ns2) = await _group(db_session, "bind9", "bind9")
    await _post(client, ns1, [TXT, TXT_BARE])
    await _apply_all(db_session, zone)
    await _age_ops(db_session, zone)
    await _age_ops(db_session, zone)
    assert len(await _live(db_session, zone)) == 2
    assert (await _post(client, ns1, [TXT]))["removed"] == 1
    assert await _live(db_session, zone) == [("note", TXT["value"])]
    assert await _deletes(db_session, zone, ns2) == []


async def _hand_over_then_off_and_on(
    client: AsyncClient,
    db: AsyncSession,
    zone: DNSZone,
    server: DNSServer,
    **heard: Any,
) -> None:
    """The queued ops go out on a poll; ``heard`` is what the agent's last
    request left on the server row, as seconds after that."""
    handed = datetime.now(UTC) - timedelta(seconds=10)
    await db.execute(
        update(DNSRecordOp)
        .where(DNSRecordOp.zone_id == zone.id, DNSRecordOp.state == "pending")
        .values(state="in_flight", updated_at=handed, dispatched_to="one")
    )
    await db.execute(
        update(DNSServer)
        .where(DNSServer.id == server.id)
        .values(
            agent_instance=heard.pop("agent_instance", "one"),
            **{k: handed + timedelta(seconds=v) for k, v in heard.items()},
        )
    )
    await db.commit()
    for on in (False, True):
        r = await client.put(
            f"/api/v1/dns/groups/{zone.group_id}/servers/{server.id}",
            json={"is_enabled": on},
            headers=await _token(db),
        )
        assert r.status_code == 200, r.text


@pytest.mark.parametrize("by", ["last_seen_at", "agent_instance_seen_at"])
async def test_a_delete_already_shipped_at_off_and_on_counts_as_landed(
    by: str, client: AsyncClient, db_session: AsyncSession
) -> None:
    """A client wrote the value again after it: that one is the client's."""
    zone, (ns1,) = await _group(db_session, "powerdns")
    rec = await _create(client, db_session, zone)
    await _apply_all(db_session, zone)
    await _post(client, ns1, [WWW])
    await _delete(client, db_session, zone, rec)
    await _hand_over_then_off_and_on(client, db_session, zone, ns1, **{"last_seen_at": -20, by: 1})
    assert (await _post(client, ns1, [WWW]))["corrections"] == 0
    await _age_ops(db_session, zone)
    r = await _post(client, ns1, [WWW])
    assert (r["added"], r["corrections"]) == (1, 0)
    assert await _deletes(db_session, zone, ns1) == []


@pytest.mark.parametrize(
    "heard",
    [
        {"last_seen_at": -20, "agent_instance_seen_at": -5},
        # Its replacement announced itself, and has not been handed them again.
        {"last_seen_at": 1, "agent_instance_seen_at": 1, "agent_instance": "two"},
    ],
    ids=["silent", "replaced"],
)
async def test_a_delete_handed_to_an_agent_that_had_died_is_sent_again(
    heard: dict[str, Any], client: AsyncClient, db_session: AsyncSession
) -> None:
    """Its last poll was still open at the API, and nobody read the answer."""
    zone, (ns1,) = await _group(db_session, "powerdns")
    rec = await _create(client, db_session, zone)
    await _apply_all(db_session, zone)
    await _post(client, ns1, [WWW])
    await _delete(client, db_session, zone, rec)
    await _hand_over_then_off_and_on(client, db_session, zone, ns1, **heard)
    reports = [await _post(client, ns1, [WWW])]
    await _age_ops(db_session, zone)
    reports.append(await _post(client, ns1, [WWW]))
    assert [r["added"] for r in reports] == [0, 0]
    assert sum(r["corrections"] for r in reports) >= 1
    assert await _live(db_session, zone) == []


async def test_a_poll_after_a_hand_over_is_recorded_at_once(
    db_session: AsyncSession,
) -> None:
    """A poll within the stamp's refresh time is not written, unless it tells
    that the agent took what it was handed."""
    zone, (ns1,) = await _group(db_session, "bind9")
    t0 = datetime.now(UTC)
    assert await claim_poll(db_session, ns1, "one", now=t0)
    assert await claim_poll(db_session, ns1, "one", now=t0 + timedelta(seconds=1))
    assert ns1.agent_instance_seen_at == t0
    db_session.add(
        DNSRecordOp(
            server_id=ns1.id,
            zone_name=zone.name,
            zone_id=zone.id,
            op="delete",
            record={},
            state="in_flight",
            updated_at=t0 + timedelta(seconds=2),
        )
    )
    await db_session.commit()
    t3 = t0 + timedelta(seconds=3)
    assert await claim_poll(db_session, ns1, "one", now=t3)
    assert ns1.agent_instance_seen_at == t3
    assert await claim_poll(db_session, ns1, "one", now=t0 + timedelta(seconds=4))
    assert ns1.agent_instance_seen_at == t3


async def test_one_server_alone_keeps_and_is_sent_what_the_new_engine_never_had(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Dropped, they were gone for good when the first engine started from the
    current configuration on the way back."""
    zone, (ns1,) = await _group(db_session, "bind9")
    await _post(client, ns1, [WWW, TXT, HTTPS])
    await _switch_engine(db_session, ns1, "powerdns")
    assert (await _post(client, ns1, []))["corrections"] == 0  # an older configuration
    r = await _post(client, ns1, [])
    assert (r["removed"], r["corrections"]) == (0, 3)
    assert {(o.op, o.record["rrset_action"]) for o in await _ops(db_session, zone)} == {
        ("create", "add")
    }
    assert len(await _live(db_session, zone)) == 3
    await _apply_all(db_session, zone)
    # It took two of them; the client then deletes one of those there.
    await _post(client, ns1, [WWW, TXT_BARE])
    await _age_ops(db_session, zone)
    r = await _post(client, ns1, [TXT_BARE])
    assert r["removed"] == 1
    assert sorted(n for n, _ in await _live(db_session, zone)) == ["note", "web"]
    # Back: BIND9 comes up with what the zone holds now.
    await _switch_engine(db_session, ns1, "bind9")
    for _ in range(2):
        r = await _post(client, ns1, [TXT, HTTPS])
        assert (r["added"], r["removed"]) == (0, 0)
    assert await _deletes(db_session, zone, ns1) == []


async def test_a_switched_off_server_is_not_sent_what_it_lacks(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    zone, (ns1,) = await _group(db_session, "bind9")
    await _post(client, ns1, [WWW])
    await _switch_engine(db_session, ns1, "powerdns")
    await _set_enabled(db_session, ns1, False)
    for _ in range(2):
        r = await _post(client, ns1, [])
        assert (r["removed"], r["corrections"]) == (0, 0)
    await _set_enabled(db_session, ns1, True)
    assert (await _post(client, ns1, []))["corrections"] == 1


async def test_a_switched_server_that_lacks_everything_is_sent_it_and_the_peer_is_not_touched(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """#7589: PowerDNS came up on an old configuration, twice without the records."""
    zone, (ns1, ns2) = await _group(db_session, "bind9", "bind9")
    for server in (ns1, ns2):
        await _post(client, server, [WWW, TXT, HTTPS])
    await _apply_all(db_session, zone)
    await _age_ops(db_session, zone)
    await _switch_engine(db_session, ns1, "powerdns")
    assert (await _post(client, ns1, []))["removed"] == 0
    await _age_ops(db_session, zone)
    before = {o.id for o in await _ops(db_session, zone)}
    r = await _post(client, ns1, [])
    assert (r["removed"], r["peer_ops"], r["corrections"]) == (0, 0, 3)
    sent = [o for o in await _ops(db_session, zone) if o.id not in before]
    assert {(o.server_id, o.op) for o in sent} == {(ns1.id, "create")}
    assert len(await _live(db_session, zone)) == 3


async def test_a_record_deleted_after_a_switched_server_was_sent_it_stays_deleted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The new engine lacked it and was sent it, so the old engine's list still
    counts: its store comes back with the record (#7311)."""
    zone, (ns1, ns2) = await _group(db_session, "bind9", "bind9")
    for server in (ns1, ns2):
        await _post(client, server, [WWW])
    await _apply_all(db_session, zone)
    await _age_ops(db_session, zone)
    await _switch_engine(db_session, ns1, "powerdns")
    for _ in range(2):
        await _post(client, ns1, [])
        await _age_ops(db_session, zone)
    (row,) = (await db_session.scalars(select(DNSRecord).where(DNSRecord.zone_id == zone.id))).all()
    await _delete(client, db_session, zone, {"id": str(row.id)})
    await _apply_all(db_session, zone)
    await _age_ops(db_session, zone)
    await _switch_engine(db_session, ns1, "bind9")
    before = {o.id for o in await _ops(db_session, zone)}
    added = 0
    for _ in range(2):
        added += (await _post(client, ns1, [WWW]))["added"]
        await _age_ops(db_session, zone)
    assert added == 0
    assert await _live(db_session, zone) == []
    sent = [o for o in await _ops(db_session, zone) if o.id not in before]
    assert {(o.server_id, o.op) for o in sent} <= {
        (ns1.id, "delete"),
        (ns1.id, "update"),
    }
    assert sent


@pytest.mark.parametrize("known", [True, False])
async def test_a_client_deletes_at_the_second_server_what_it_was_just_sent(
    known: bool, client: AsyncClient, db_session: AsyncSession
) -> None:
    """The first report without it is put off, as our own change is that young.
    The next one is still a delete by the client."""
    zone, (ns1, ns2) = await _group(db_session, "bind9", "bind9")
    await _post(client, ns2, [])
    await _post(client, ns1, [WWW])
    await _apply_all(db_session, zone)
    await _post(client, ns2, [WWW])
    if not known:  # a snapshot from before the column
        await db_session.execute(
            update(DNSIngestSnapshot)
            .where(DNSIngestSnapshot.server_id == ns2.id)
            .values(managed_held=None)
        )
        await db_session.commit()
    r = await _post(client, ns2, [])
    assert (r["removed"], r["corrections"]) == (0, 0)
    # Our change is out of the time that explains it.
    await db_session.execute(
        update(DNSRecordOp)
        .where(DNSRecordOp.zone_id == zone.id)
        .values(applied_at=DNSRecordOp.applied_at - timedelta(minutes=10))
    )
    await db_session.commit()
    r = await _post(client, ns2, [])
    assert (r["removed"], r["peer_ops"], r["corrections"]) == (1, 1, 0)
    assert await _live(db_session, zone) == []
    assert len(await _deletes(db_session, zone, ns1)) == 1
