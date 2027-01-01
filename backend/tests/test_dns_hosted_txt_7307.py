"""TXT records of several strings, and what older releases left (#7307, #7309).

The real drivers run against in-memory stand-ins: nothing may change what a
zone serves unless a record is changed, and a record is never served twice.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dns.router import SyncFromServerResponse, ZoneSyncItem
from app.drivers.dns import get_driver
from app.models.audit import AuditLog
from app.models.dns import DNSRecordOp, DNSServer
from app.models.settings import PlatformSettings
from app.services.dns.agentless_reconcile import _changes
from app.services.dns.drift import compute_zone_drift
from app.services.dns.pull_from_server import sync_zone_with_server
from app.tasks import dns_pull
from app.tasks.dns_sync_job import _had_errors, _server_summary
from tests import dns_hosted_stand_ins as hosted
from tests.dns_hosted_txt_stand_ins import install
from tests.test_dns_hosted_existing_zone_7080 import _headers
from tests.test_dns_hosted_txt_7076 import (
    CREDS,
    ZONE,
    _apply,
    _server,
    _set,
    _values,
    _zone,
)

SPLIT = '"key=one" "key=two"'
JOINED = "key=onekey=two"
DKIM_SPLIT = '"' + "A" * 250 + '" "' + "B" * 160 + '"'
CODES = r'"menu=caf\195\169"'
OTHER = "hello"

#: The drivers whose reads keep the strings; the others hold the value as typed.
READERS = ("route53", "google_dns", "azure_dns", "hetzner")
JOINERS = ("azure_dns", "hetzner")
STRINGS = (b"key=one", b"key=two")
AS_ONE = (JOINED.encode(),)


def _hold(world: Any, driver: str, *strings: tuple[str, ...]) -> None:
    """The records at the apex, as the provider holds them."""
    if driver == "azure_dns":
        world.put("@", *[list(s) for s in strings])
    else:
        world.put("@", *[" ".join(f'"{part}"' for part in s) for s in strings])


async def _drift(db: AsyncSession, zone: Any) -> tuple[int, int]:
    [server] = (await compute_zone_drift(db, group_id=zone.group_id, zone=zone)).servers
    return len(server.missing_on_server), len(server.extra_on_server)


@pytest.mark.parametrize("driver", READERS)
@pytest.mark.parametrize("value", [SPLIT, DKIM_SPLIT, CODES], ids=["two", "dkim", "codes"])
async def test_strings_saved_apart_are_published_once_and_read_in_sync(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str, value: str
) -> None:
    world = install(monkeypatch, driver)
    zone = await _zone(db_session, driver, value)
    await sync_zone_with_server(db_session, zone)
    served, writes = world.served(), world.writes

    second = await sync_zone_with_server(db_session, zone)

    assert (second.pull.imported, second.push.pushed, second.push.push_errors) == (0, 0, [])
    assert (world.served(), world.writes) == (served, writes)
    assert len(served) == 1
    assert await _values(db_session, zone) == [value]
    assert await _drift(db_session, zone) == (0, 0)


@pytest.mark.parametrize("driver", ["cloudflare", "digitalocean", "linode", "vultr"])
async def test_row_providers_keep_one_record_of_two_strings(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = hosted.install(monkeypatch, driver)
    monkeypatch.setitem(CREDS, driver, hosted.CREDS[driver])
    world.add_zone(ZONE)
    zone = await _zone(db_session, driver, SPLIT)
    await sync_zone_with_server(db_session, zone)
    held = world.names(ZONE)

    second = await sync_zone_with_server(db_session, zone)

    assert (second.pull.imported, second.push.pushed) == (0, 0)
    assert world.names(ZONE) == held
    assert len(held) == 1


@pytest.mark.parametrize("driver", JOINERS)
async def test_a_record_read_in_keeps_its_strings(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    _hold(world, driver, ("key=one", "key=two"))
    zone = await _zone(db_session, driver)
    await sync_zone_with_server(db_session, zone)
    assert await _values(db_session, zone) == [SPLIT]


@pytest.mark.parametrize("driver", JOINERS)
async def test_a_record_stored_joined_is_neither_drift_nor_sent_again(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    _hold(world, driver, ("key=one", "key=two"))
    zone = await _zone(db_session, driver, JOINED)

    result = await sync_zone_with_server(db_session, zone)

    assert (result.pull.imported, result.push.pushed, result.push.push_errors) == (0, 0, [])
    assert (world.served(), world.writes) == ([STRINGS], 0)
    assert await _drift(db_session, zone) == (0, 0)


@pytest.mark.parametrize("driver", JOINERS)
async def test_other_text_is_not_taken_for_a_joined_record(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    _hold(world, driver, ("key=one ", "key=two"))
    zone = await _zone(db_session, driver, JOINED)
    assert await _drift(db_session, zone) == (1, 1)
    assert world.writes == 0


@pytest.mark.parametrize("driver", JOINERS)
async def test_the_pair_an_older_release_left_is_named_and_not_published_twice(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    _hold(world, driver, ("key=one", "key=two"))
    zone = await _zone(db_session, driver, SPLIT, JOINED)

    result = await sync_zone_with_server(db_session, zone)

    assert (result.pull.imported, result.push.pushed, world.writes) == (0, 0, 0)
    assert result.push.push_errors == []
    [message] = result.notes
    assert "two saved records" in message and JOINED in message
    assert await _values(db_session, zone) == sorted([SPLIT, JOINED])
    assert await _drift(db_session, zone) == (0, 0)


@pytest.mark.parametrize("driver", JOINERS)
@pytest.mark.parametrize("saved", [(JOINED,), (SPLIT, JOINED)], ids=["joined", "pair"])
@pytest.mark.parametrize("op", ["create", "update"])
async def test_a_change_to_another_value_leaves_a_joined_record_as_served(
    monkeypatch: pytest.MonkeyPatch, driver: str, saved: tuple[str, ...], op: str
) -> None:
    world = install(monkeypatch, driver)
    _hold(world, driver, ("key=one", "key=two"))
    await _apply(driver, op, OTHER, rrset=_set(*saved, OTHER))
    assert world.served() == sorted([STRINGS, (OTHER.encode(),)])


@pytest.mark.parametrize("driver", JOINERS)
@pytest.mark.parametrize(
    ("deleted", "left", "served"),
    [
        (JOINED, (), []),
        (JOINED, (SPLIT,), [STRINGS]),
        (SPLIT, (JOINED,), [AS_ONE]),
        (OTHER, (JOINED,), [STRINGS]),
    ],
    ids=["only", "joined-of-pair", "split-of-pair", "another"],
)
async def test_a_delete_takes_the_held_form(
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
    deleted: str,
    left: tuple[str, ...],
    served: list[tuple[bytes, ...]],
) -> None:
    world = install(monkeypatch, driver)
    held = [("key=one", "key=two")]
    if deleted == OTHER:
        held.append((OTHER,))
    _hold(world, driver, *held)
    await _apply(driver, "delete", deleted, rrset=_set(*left))
    assert world.served() == served


@pytest.mark.parametrize("driver", JOINERS)
@pytest.mark.parametrize("op", ["delete", "update"])
async def test_the_joined_record_itself_can_be_deleted_or_changed(
    monkeypatch: pytest.MonkeyPatch, driver: str, op: str
) -> None:
    world = install(monkeypatch, driver)
    _hold(world, driver, ("key=one", "key=two"))
    if op == "delete":  # as an op without the record set sends it
        await _apply(driver, "delete", JOINED)
        assert world.served() == []
    else:
        await _apply(driver, "update", "new", rrset=_set("new"))
        assert world.served() == [(b"new",)]


async def test_a_value_google_was_left_cut_is_named_and_kept(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = install(monkeypatch, "google_dns")
    right, cut = "v=DMARC1; p=reject", '"v=DMARC1;" "p=reject"'
    world.put("@", cut)
    zone = await _zone(db_session, "google_dns", right, cut)

    result = await sync_zone_with_server(db_session, zone)

    assert result.push.push_errors == []
    [message] = result.notes
    assert "v=DMARC1; p=reject" in message
    assert await _values(db_session, zone) == sorted([right, cut])
    assert (b"v=DMARC1;", b"p=reject") in world.served()


RIGHT, CUT = "v=DMARC1; p=reject", '"v=DMARC1;" "p=reject"'


async def test_a_preview_names_the_pair(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = install(monkeypatch, "google_dns")
    zone = await _zone(db_session, "google_dns", RIGHT, CUT)
    result = await sync_zone_with_server(db_session, zone, apply=False)
    assert len(result.notes) == 1
    assert (result.push.push_errors, world.writes) == ([], 0)


async def test_many_pairs_are_capped_and_counted(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    install(monkeypatch, "google_dns")
    values = [v for n in range(13) for v in (f"a b{n}", f'"a" "b{n}"')]
    zone = await _zone(db_session, "google_dns", *values)
    result = await sync_zone_with_server(db_session, zone, apply=False)
    assert len(result.notes) == 11
    assert result.notes[-1].startswith("3 more such pairs")


async def test_the_zone_sync_answers_the_note(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    install(monkeypatch, "google_dns")
    zone = await _zone(db_session, "google_dns", RIGHT, CUT)
    await db_session.commit()
    resp = await client.post(
        f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/sync-with-server",
        json={"apply": True},
        headers=await _headers(db_session),
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["push_errors"] == []
    assert len(resp.json()["notes"]) == 1


def test_a_sync_job_keeps_the_notes_and_does_not_read_failed() -> None:
    item = ZoneSyncItem(
        zone="example.com",
        imported=0,
        pushed=0,
        server_records=2,
        push_errors=[],
        notes=["look"],
    )
    result = SyncFromServerResponse(
        zones_attempted=1,
        zones_succeeded=1,
        zones_failed=0,
        total_imported=0,
        total_pushed=0,
        total_push_errors=0,
        zones_on_server=[],
        new_zones_on_server=[],
        zones_imported=[],
        zones_skipped_system=[],
        items=[item],
    )
    summary = _server_summary(result)
    assert (summary["notes"], summary["notes_total"]) == (["example.com: look"], 1)
    assert summary["failed_items"] == []
    assert not _had_errors(result)


async def test_the_scheduled_sync_reads_success(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = install(monkeypatch, "google_dns")
    world.put("@", CUT)
    await _zone(db_session, "google_dns", RIGHT, CUT)
    db_session.add(
        PlatformSettings(
            id=1,
            dns_pull_from_server_enabled=True,
            dns_pull_from_server_interval_minutes=1,
        )
    )
    await db_session.commit()

    out = await dns_pull._run_sync()

    assert (out["pushed"], out["push_errors"]) == (1, 0)
    [row] = (
        (await db_session.execute(select(AuditLog).where(AuditLog.action == "dns-server-sync")))
        .scalars()
        .all()
    )
    assert row.result == "success"


@pytest.mark.parametrize(
    ("stored", "octets"),
    [(r'"\251 2026"', b"\xa9 2026"), (r'"a\011b"', b"a\tb")],
    ids=["copyright", "tab"],
)
async def test_route53_codes_an_older_release_kept_are_not_rewritten(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, stored: str, octets: bytes
) -> None:
    world = install(monkeypatch, "route53")
    world.put("@", stored)
    zone = await _zone(db_session, "route53", stored)

    first = await sync_zone_with_server(db_session, zone)

    assert (first.pull.imported, first.push.pushed, world.writes) == (0, 0, 0)
    assert world.served() == [(octets,)]
    assert [r["action"] for r in first.pull.repaired_records] == ["repaired"]
    assert await _drift(db_session, zone) == (0, 0)
    second = await sync_zone_with_server(db_session, zone)
    assert (second.push.pushed, second.pull.repaired_records) == (0, [])


async def test_route53_codes_are_not_sent_while_a_change_of_the_name_waits(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = install(monkeypatch, "route53")
    stored = r'"\251 2026"'
    world.put("@", stored)
    zone = await _zone(db_session, "route53", stored)
    server = (
        await db_session.execute(select(DNSServer).where(DNSServer.group_id == zone.group_id))
    ).scalar_one()
    op = DNSRecordOp(
        server_id=server.id,
        zone_id=zone.id,
        zone_name=zone.name,
        op="create",
        record={"name": "@", "type": "TXT", "value": OTHER, "ttl": 300},
        state="pending",
    )
    db_session.add(op)
    await db_session.flush()

    waiting = await sync_zone_with_server(db_session, zone)

    assert (waiting.push.pushed, world.writes) == (0, 0)
    assert "still queued" in str(waiting.push.push_errors)
    assert world.served() == [(b"\xa9 2026",)]

    await db_session.delete(op)
    await db_session.flush()
    later = await sync_zone_with_server(db_session, zone)
    assert [r["action"] for r in later.pull.repaired_records] == ["repaired"]
    assert world.served() == [(b"\xa9 2026",)]


async def test_route53_codes_that_read_as_another_record_are_not_sent(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An older release's Sync brought the served value in beside the typed one."""
    world = install(monkeypatch, "route53")
    stored = r'"\101bc"'
    world.put("@", stored)
    zone = await _zone(db_session, "route53", stored, '"Abc"')

    result = await sync_zone_with_server(db_session, zone)

    assert (result.push.pushed, world.writes) == (0, 0)
    assert "correct or delete it" in str(result.push.push_errors)
    assert world.served() == [(b"Abc",)]
    assert await _values(db_session, zone) == ['"Abc"', stored]


async def test_route53_codes_served_as_saved_are_left(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = install(monkeypatch, "route53")
    stored = r'"\100"'  # decimal: d
    world.put("@", r'"d"')
    zone = await _zone(db_session, "route53", stored)
    result = await sync_zone_with_server(db_session, zone)
    assert (result.pull.repaired_records, world.writes) == ([], 0)
    assert await _values(db_session, zone) == [stored]


@pytest.mark.parametrize("whole", [True, False], ids=["sets", "values"])
@pytest.mark.parametrize(
    ("driver", "held", "stays", "goes"),
    [
        ("hetzner", [STRINGS, AS_ONE], SPLIT, JOINED),
        ("hetzner", [STRINGS, AS_ONE], JOINED, SPLIT),
        ("azure_dns", [STRINGS, AS_ONE], SPLIT, JOINED),
        ("azure_dns", [STRINGS, AS_ONE], JOINED, SPLIT),
        # Cloud DNS was left the unquoted text cut at its blank.
        ("google_dns", [(b"key=one key=two",), STRINGS], SPLIT, "key=one key=two"),
    ],
)
async def test_a_waiting_removal_leaves_the_record_of_the_same_text(
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
    held: list[tuple[bytes, ...]],
    stays: str,
    goes: str,
    whole: bool,
) -> None:
    """One of a pair was deleted while the provider did not answer, and another
    TXT was added at the name: both saved records are served afterwards."""
    world = install(monkeypatch, driver)
    _hold(world, driver, *[tuple(s.decode() for s in strings) for strings in held])
    server = _server(driver)
    server.driver = driver
    newest = SimpleNamespace(
        zone_name=ZONE, target_serial=1, record={"name": "@", "type": "TXT", "value": OTHER}
    )
    member = {"priority": None, "weight": None, "port": None}
    payload = {"ttl": 300, "members": [{"value": v, **member} for v in (stays, OTHER)]}

    for change in _changes(
        server,
        newest,  # type: ignore[arg-type]
        payload,
        [{"value": goes, **member}],
        only_deletes=False,
        whole=whole,
        replace=False,
    ):
        await get_driver(driver).apply_record_change(server, change)

    kept = STRINGS if stays == SPLIT else AS_ONE
    assert sorted(world.served()) == sorted([kept, (OTHER.encode(),)])
