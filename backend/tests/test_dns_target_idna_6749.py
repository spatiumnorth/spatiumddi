"""#6749 — the name a record points at is stored and served in DNS form.

A CNAME / DNAME target typed with a letter outside ASCII was stored as typed,
and BIND served the raw bytes. New records are stored as ``xn--``; rows from
before the fix are converted wherever they are served or compared.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dns_names import dns_form_target, record_value_error
from app.drivers.dns.base import RecordData
from app.models.dns import DNSRecord, DNSZone
from app.services.ai.operations import CreateDNSRecordArgs
from tests.test_dns_import_export import _admin_auth, _make_zone

_ACE = "www.xn--mnchen-3ya.example"


@pytest.mark.parametrize(
    ("rtype", "typed", "served"),
    [
        ("CNAME", "www.münchen.example.", f"{_ACE}."),
        # No final dot typed, none added: the name stays relative.
        ("CNAME", "www.münchen.example", _ACE),
        ("DNAME", "MÜNCHEN.Example.", "xn--mnchen-3ya.Example."),
        ("ALIAS", "straße.example.", "xn--strae-oqa.example."),
        ("PTR", "münchen.", "xn--mnchen-3ya."),
        ("MX", "münchen.example.", "xn--mnchen-3ya.example."),
        ("HTTPS", "0 münchen.example.", "0 xn--mnchen-3ya.example."),
        ("SVCB", "1 münchen.example. alpn=h2", "1 xn--mnchen-3ya.example. alpn=h2"),
        (
            "NAPTR",
            '100 10 "u" "E2U+sip" "!^.*$!sip:ü@example.com!" münchen.example.',
            '100 10 "u" "E2U+sip" "!^.*$!sip:ü@example.com!" xn--mnchen-3ya.example.',
        ),
        # ASCII is stored exactly as typed, case and underscores included.
        ("CNAME", "_Acme.WWW.Example.COM", "_Acme.WWW.Example.COM"),
        ("CNAME", "@", "@"),
        # A wide space pasted with the name is not part of it.
        ("CNAME", "\u3000münchen.example.", "xn--mnchen-3ya.example."),
        ("MX", ".", "."),
        # Not a name.
        ("TXT", "Grüße aus münchen", "Grüße aus münchen"),
    ],
)
def test_dns_form_target(rtype: str, typed: str, served: str) -> None:
    assert dns_form_target(rtype, typed) == served
    assert dns_form_target(rtype, served) == served


def test_a_name_the_codec_refuses_is_refused_on_save() -> None:
    assert record_value_error("CNAME", "☃.example.") is not None
    error = record_value_error("NAPTR", '100 10 "s" "SIP+D2U" "" ☃.example.')
    assert error is not None and "internationalized" in error


def test_drivers_and_copilot_are_handed_the_dns_form() -> None:
    assert RecordData(name="shop", record_type="CNAME", value="münchen.de.").value == (
        "xn--mnchen-3ya.de."
    )
    args = CreateDNSRecordArgs(
        zone_id="x", name="shop", record_type="cname", value="www.münchen.example."
    )
    assert args.value == f"{_ACE}."


async def _setup(db: AsyncSession) -> tuple[str, DNSZone, dict[str, str]]:
    headers = await _admin_auth(db)
    group, zone = await _make_zone(db)
    return f"/api/v1/dns/groups/{group.id}/zones/{zone.id}", zone, headers


async def _stored(db: AsyncSession, record_id: str) -> str:
    db.expire_all()
    return (await db.execute(select(DNSRecord.value).where(DNSRecord.id == record_id))).scalar_one()


@pytest.mark.asyncio
async def test_create_edit_and_bulk_create_store_the_dns_form(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    base, _, headers = await _setup(db_session)
    made = await client.post(
        f"{base}/records",
        json={"name": "shop", "record_type": "CNAME", "value": "www.münchen.example."},
        headers=headers,
    )
    assert made.status_code == 201, made.text
    assert made.json()["value"] == f"{_ACE}."
    rid = made.json()["id"]

    edited = await client.put(
        f"{base}/records/{rid}", json={"value": "köln.example"}, headers=headers
    )
    assert edited.status_code == 200, edited.text
    assert await _stored(db_session, rid) == "xn--kln-sna.example"

    bulk = await client.post(
        f"{base}/records/bulk-create",
        json={"records": [{"name": "d", "record_type": "DNAME", "value": "münchen.example."}]},
        headers=headers,
    )
    assert bulk.status_code in (200, 201), bulk.text
    export = (await client.get(f"{base}/export", headers=headers)).text
    assert "xn--mnchen-3ya.example." in export
    assert "münchen" not in export


@pytest.mark.asyncio
async def test_a_row_stored_before_is_served_and_compared_in_dns_form(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    base, zone, headers = await _setup(db_session)
    old = DNSRecord(
        zone_id=zone.id,
        name="shop",
        fqdn="shop.example.com.",
        record_type="CNAME",
        value="www.münchen.example.",
    )
    db_session.add(old)
    await db_session.commit()
    rid = str(old.id)

    export = (await client.get(f"{base}/export", headers=headers)).text
    assert f"{_ACE}." in export and "münchen" not in export
    # Our own export re-imports as no change.
    preview = await client.post(
        f"{base}/import/preview",
        json={"zone_file": export, "zone_name": "example.com.", "conflict_strategy": "replace"},
        headers=headers,
    )
    assert preview.status_code == 200, preview.text
    assert preview.json()["to_create"] == []
    assert preview.json()["to_delete"] == []
    assert preview.json()["to_update"] == []

    # The same record typed again, either way, is a duplicate.
    for value in ("www.münchen.example.", f"{_ACE}."):
        again = await client.post(
            f"{base}/records",
            json={"name": "shop", "record_type": "CNAME", "value": value},
            headers=headers,
        )
        assert again.status_code == 409, again.text

    # A TTL edit keeps the row's target and stores it in DNS form.
    edited = await client.put(f"{base}/records/{rid}", json={"ttl": 300}, headers=headers)
    assert edited.status_code == 200, edited.text
    assert await _stored(db_session, rid) == f"{_ACE}."
