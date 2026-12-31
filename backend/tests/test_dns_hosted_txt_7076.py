"""TXT at Route 53, Google Cloud DNS and Azure DNS (#7076).

The real drivers run against the stand-ins in ``dns_hosted_txt_stand_ins``: what
is typed must be what the zone serves, whatever an older release left there.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.drivers.dns import get_driver
from app.drivers.dns._txt import txt_strings
from app.drivers.dns.base import RecordChange, RecordData, RRsetData, RRsetMember
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSZone
from app.services.dns.pull_from_server import _key, sync_zone_with_server
from tests import dns_hosted_stand_ins as hosted
from tests.dns_hosted_txt_stand_ins import install

DRIVERS = ("route53", "google_dns", "azure_dns")
ZONE = "example.com."
CREDS = {**hosted.CREDS, "route53": {"access_key_id": "a", "secret_access_key": "s"}}

SPF = "v=spf1 include:_spf.example.net ~all"
DKIM = "v=DKIM1; k=rsa; p=" + "A" * 400
TOKEN = "google-site-verification=abc"

#: typed value -> the character-strings the zone must serve.
VALUES: dict[str, tuple[bytes, ...]] = {
    SPF: (SPF.encode(),),
    "v=DMARC1; p=reject; rua=mailto:d@example.com": (
        b"v=DMARC1; p=reject; rua=mailto:d@example.com",
    ),
    DKIM: (DKIM.encode()[:255], DKIM.encode()[255:]),
    f'"{SPF}"': (SPF.encode(),),
    '"k=1" "path=/a b"': (b"k=1", b"path=/a b"),
    'say "hi" to C:\\tmp;  two  spaces': (b'say "hi" to C:\\tmp;  two  spaces',),
    " padded ": (b" padded ",),
    "": (b"",),
    "café ✓": ("café ✓".encode(),),
    '"a\\009b"': (b"a\tb",),
    "x" * 255: (b"x" * 255,),
    "x" * 256: (b"x" * 255, b"x"),
    "x" * 510: (b"x" * 255, b"x" * 255),
    # 254 bytes, then a two-byte character: the cut is before it.
    "x" * 254 + "é" + "y": (b"x" * 254, "éy".encode()),
}


def _server(driver: str) -> Any:
    return SimpleNamespace(
        id=uuid.uuid4(), name=driver, credentials_encrypted=encrypt_dict(CREDS[driver])
    )


def _rec(value: str, name: str = "@") -> RecordData:
    return RecordData(name=name, record_type="TXT", value=value, ttl=300)


async def _apply(driver: str, op: str, value: str, *, name: str = "@", rrset: Any = None) -> None:
    change = RecordChange(
        op=op, zone_name=ZONE, record=_rec(value, name), target_serial=1, rrset=rrset
    )
    await get_driver(driver).apply_record_change(_server(driver), change)


def _set(*values: str) -> RRsetData:
    return RRsetData(ttl=300, members=tuple(RRsetMember(value=v) for v in values))


async def _read(driver: str) -> list[RecordData]:
    return await get_driver(driver).pull_zone_records(_server(driver), ZONE)


async def _delete_zone(driver: str, records: list[RecordData]) -> None:
    await get_driver(driver).apply_zone_change(
        _server(driver),
        SimpleNamespace(id=uuid.uuid4(), name=ZONE),
        "delete",
        managed_records=records,
    )


def _strings(value: str) -> tuple[bytes, ...]:
    return VALUES.get(value, (value.encode(),))


@pytest.mark.parametrize("driver", DRIVERS)
@pytest.mark.parametrize("value", VALUES, ids=range(len(VALUES)))
async def test_what_is_typed_is_served_read_back_and_removed(
    monkeypatch: pytest.MonkeyPatch, driver: str, value: str
) -> None:
    world = install(monkeypatch, driver)
    await _apply(driver, "create", value)
    assert world.served() == [VALUES[value]]

    # Read back as the same record.
    [read] = await _read(driver)
    assert _key(read, ZONE, relative_targets=False) == _key(
        _rec(value), ZONE, relative_targets=False
    )

    # A second add writes nothing.
    writes = world.writes
    await _apply(driver, "create", value)
    assert world.served() == [VALUES[value]]
    if driver != "azure_dns":  # Azure's add has always re-sent the set
        assert world.writes == writes

    await _apply(driver, "delete", value)
    assert world.served() == []


@pytest.mark.parametrize("driver", DRIVERS)
async def test_the_other_values_at_the_name_are_kept(
    monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    await _apply(driver, "create", SPF)
    await _apply(driver, "create", TOKEN, rrset=_set(SPF, TOKEN))
    assert world.served() == sorted([_strings(SPF), _strings(TOKEN)])

    edited = "v=spf1 -all"
    await _apply(driver, "update", edited, rrset=_set(edited, TOKEN))
    assert world.served() == sorted([_strings(edited), _strings(TOKEN)])

    await _apply(driver, "delete", edited, rrset=_set(TOKEN))
    assert world.served() == [_strings(TOKEN)]


@pytest.mark.parametrize("driver", DRIVERS)
async def test_a_zone_holding_txt_records_can_be_deleted(
    monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    values = [SPF, DKIM, "café ✓", '"k=1" "path=/a b"']
    for n, value in enumerate(values):
        await _apply(driver, "create", value, name=f"n{n}")
    await _delete_zone(driver, [_rec(v, f"n{n}") for n, v in enumerate(values)])
    assert world.gone


@pytest.mark.parametrize("beside_an_address", [False, True], ids=["txt-only", "with-a"])
@pytest.mark.parametrize("held", [f'"{TOKEN}"', TOKEN], ids=["quoted", "bare"])
async def test_a_one_word_txt_typed_without_quotes_does_not_keep_a_google_zone(
    monkeypatch: pytest.MonkeyPatch, held: str, beside_an_address: bool
) -> None:
    # The delete check (#7306) and the step that empties the zone must read
    # this value alike, or the zone is emptied around it and then refused.
    world = install(monkeypatch, "google_dns")
    world.put("@", held)
    records = [_rec(TOKEN)]
    if beside_an_address:
        world.put("www", "192.0.2.80", rtype="A")
        records.append(RecordData(name="www", record_type="A", value="192.0.2.80", ttl=300))

    await _delete_zone("google_dns", records)

    assert world.gone
    assert world.rrsets == []


@pytest.mark.parametrize("driver", DRIVERS)
async def test_text_we_do_not_have_stays_and_keeps_the_zone(
    monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    await _apply(driver, "create", SPF)
    await _apply(driver, "create", "made by hand", rrset=_set(SPF, "made by hand"))
    with pytest.raises(Exception, match="(?i)not"):
        await _delete_zone(driver, [_rec(SPF)])
    assert not world.gone
    assert (b"made by hand",) in world.served()


# ── What an older release left ──────────────────────────────────────────

#: (driver, the value SpatiumDDI stores, what the provider holds for it)
LEFT = {
    "google-split": ("google_dns", SPF, ['"v=spf1"', '"include:_spf.example.net"', '"~all"']),
    "google-as-sent": ("google_dns", SPF, None),
    "azure-with-quotes": ("azure_dns", f'"{SPF}"', None),
    "route53-octal": ("route53", '"caf\\303\\251"', None),
}


def _leave(world: Any, case: str) -> tuple[str, str]:
    driver, stored, _ = LEFT[case]
    if case == "google-split":
        # One record of three strings, as a zone file reader makes of it.
        world.put("@", " ".join(LEFT[case][2]))
    elif driver == "azure_dns":
        world.put("@", [stored])
    else:
        world.put("@", stored)
    return driver, stored


@pytest.mark.parametrize("case", LEFT)
@pytest.mark.parametrize("op", ["delete", "create", "zone"])
async def test_what_an_older_release_wrote_is_repaired_or_removed(
    monkeypatch: pytest.MonkeyPatch, case: str, op: str
) -> None:
    driver = LEFT[case][0]
    world = install(monkeypatch, driver)
    _, stored = _leave(world, case)
    # ``\303`` can only be octal: a value imported from Route 53 by an older
    # release goes on meaning what it meant there.
    right = {"route53-octal": ("café".encode(),), "azure-with-quotes": (SPF.encode(),)}
    if op == "zone":
        await _delete_zone(driver, [_rec(stored)])
        assert world.gone
        return
    await _apply(driver, op, stored, rrset=_set(stored) if op == "create" else None)
    assert world.served() == ([] if op == "delete" else [right.get(case, (SPF.encode(),))])


@pytest.mark.parametrize("driver", ["route53", "google_dns", "azure_dns"])
async def test_an_octal_value_from_an_older_import_means_the_same_everywhere(
    monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    await _apply(driver, "create", r'"caf\303\251 \100"')
    assert world.served() == [("café @".encode(),)]


@pytest.mark.parametrize(
    ("stored", "octets"),
    [
        (r'"caf\303\251"', "café".encode()),
        (r'"caf\195\169"', "café".encode()),  # decimal stays decimal
        (r'"\100"', b"d"),  # either reading is possible: decimal, as before
        (r'"\303\189"', rb'"\303\189"'),  # neither: text, as before
        (r'"\\303"', rb"\303"),  # an escaped backslash, not a code
    ],
)
def test_which_values_are_read_as_octal(stored: str, octets: bytes) -> None:
    assert txt_strings(stored) == [octets]


async def test_a_record_that_really_is_several_strings_is_not_taken_for_a_leftover(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    world = install(monkeypatch, "google_dns")
    split = '"v=spf1" "~all"'
    await _apply("google_dns", "create", split)
    await _apply("google_dns", "create", "v=spf1 ~all", rrset=_set(split, "v=spf1 ~all"))
    assert world.served() == [(b"v=spf1", b"~all"), (b"v=spf1 ~all",)]
    await _apply("google_dns", "delete", "v=spf1 ~all", rrset=_set(split))
    assert world.served() == [(b"v=spf1", b"~all")]


async def test_azure_refuses_bytes_that_are_not_text() -> None:
    refusal = get_driver("azure_dns").record_value_refusal
    assert refusal("TXT", '"\\255"')
    assert refusal("TXT", DKIM) is None


# ── Sync with Servers ───────────────────────────────────────────────────


async def _zone(db: AsyncSession, driver: str, *values: str) -> DNSZone:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    db.add(
        DNSServer(
            group_id=group.id,
            name=driver,
            driver=driver,
            host=driver,
            port=443,
            is_primary=True,
            credentials_encrypted=encrypt_dict(CREDS[driver]),
        )
    )
    zone = DNSZone(group_id=group.id, name=ZONE, zone_type="primary", kind="forward")
    db.add(zone)
    await db.flush()
    for value in values:
        db.add(
            DNSRecord(
                zone_id=zone.id,
                name="@",
                fqdn="example.com",
                record_type="TXT",
                value=value,
                ttl=300,
            )
        )
    await db.flush()
    return zone


async def _values(db: AsyncSession, zone: DNSZone) -> list[str]:
    rows = await db.execute(select(DNSRecord.value).where(DNSRecord.zone_id == zone.id))
    return sorted(rows.scalars().all())


@pytest.mark.parametrize("driver", DRIVERS)
async def test_sync_finds_our_own_records_and_writes_nothing(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    typed = [SPF, DKIM, "café ✓", '"k=1" "path=/a b"', TOKEN]
    zone = await _zone(db_session, driver, *typed)
    first = await sync_zone_with_server(db_session, zone)
    assert (first.pull.imported, first.push.pushed, first.push.push_errors) == (0, 5, [])
    writes = world.writes
    second = await sync_zone_with_server(db_session, zone)
    assert (second.pull.imported, second.push.pushed) == (0, 0)
    assert world.writes == writes
    assert await _values(db_session, zone) == sorted(typed)


@pytest.mark.parametrize("case", LEFT)
async def test_sync_repairs_what_an_older_release_wrote(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    driver, stored, _ = LEFT[case]
    world = install(monkeypatch, driver)
    _leave(world, case)
    zone = await _zone(db_session, driver, stored)
    first = await sync_zone_with_server(db_session, zone)
    # Route 53's octal codes were right all along; the others are written anew.
    assert (first.pull.imported, first.push.pushed) == (0, 0 if driver == "route53" else 1)
    assert len(world.served()) == 1
    assert await _values(db_session, zone) == [stored]
    second = await sync_zone_with_server(db_session, zone)
    assert (second.pull.imported, second.push.pushed) == (0, 0)


async def test_sync_does_not_import_azure_strings_that_were_read_as_one(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = install(monkeypatch, "azure_dns")
    world.put("@", ["v=spf1 ", "-all"])
    zone = await _zone(db_session, "azure_dns", "v=spf1 -all")
    result = await sync_zone_with_server(db_session, zone)
    assert result.pull.imported == 0
    assert b"".join(world.served()[0]) == b"v=spf1 -all"
    assert len(world.served()) == 1


# ── The providers that keep one row per value ───────────────────────────


@pytest.mark.parametrize("driver", ["cloudflare", "digitalocean", "linode", "vultr"])
@pytest.mark.parametrize("value", [DKIM, f'"{SPF}"'], ids=["long", "quoted"])
async def test_row_providers_add_read_and_delete_long_and_quoted_text(
    monkeypatch: pytest.MonkeyPatch, driver: str, value: str
) -> None:
    world = hosted.install(monkeypatch, driver)
    world.add_zone(ZONE)
    await _apply(driver, "create", value)
    [row] = world.zones["example.com"]
    # Vultr takes the text itself and quotes it; the others get it as typed.
    assert row["value"] == (value.strip('"') if driver == "vultr" else value)
    await _apply(driver, "delete", value)
    assert world.zones["example.com"] == []
