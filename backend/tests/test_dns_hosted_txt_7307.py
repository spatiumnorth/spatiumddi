"""TXT records of several strings, and what older releases left (#7307, #7309).

The real drivers run against in-memory stand-ins: nothing may change what a
zone serves unless a record is changed, and a record is never served twice.
"""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.dns.drift import compute_zone_drift
from app.services.dns.pull_from_server import sync_zone_with_server
from tests import dns_hosted_stand_ins as hosted
from tests.dns_hosted_txt_stand_ins import install
from tests.test_dns_hosted_txt_7076 import CREDS, ZONE, _apply, _set, _values, _zone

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
    [message] = result.push.push_errors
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

    [message] = result.push.push_errors
    assert "v=DMARC1; p=reject" in message
    assert await _values(db_session, zone) == sorted([right, cut])
    assert (b"v=DMARC1;", b"p=reject") in world.served()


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
