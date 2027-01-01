"""#7404 — a zone-file import names the records it leaves out as outside the zone.

dnspython passes over a record whose name is not below the origin and says
nothing, so the preview and the result read as complete.
"""

from __future__ import annotations

import io
import tarfile
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import DNSServerGroup, DNSZone
from app.services.dns_import.bind9 import parse_bind9_archive
from app.services.dns_import.canonical import ImportPreview
from app.services.dns_import.commit import commit_import
from app.services.dns_io.parser import MAX_OUTSIDE_NAMES, parse_zone_file

ZONE = "new.example.com."

FILE = """$TTL 300
@ IN SOA ns1.new.example.com. host.new.example.com. 1 3600 600 86400 300
www IN A 192.0.2.11
ftp.elsewhere.example.net. 300 IN A 192.0.2.21
$ORIGIN old.example.org.
@ IN SOA ns1.old.example.org. host.old.example.org. 1 3600 600 86400 300
intranet IN A 192.0.2.31
           IN AAAA 2001:db8::31
txt IN TXT ( "one"
             "two" )
"""


def test_the_parser_counts_and_names_them() -> None:
    parsed = parse_zone_file(FILE, ZONE)
    assert [r.name for r in parsed.records] == ["www"]
    # ftp, intranet twice, txt. The other zone's SOA is no record to import.
    assert parsed.outside_count == 4
    assert parsed.outside_names == [
        "ftp.elsewhere.example.net.",
        "intranet.old.example.org.",
        "txt.old.example.org.",
    ]


def test_the_list_is_capped_and_the_count_is_full() -> None:
    many = "".join(f"h{i}.other.example. 300 IN A 192.0.2.1\n" for i in range(500))
    parsed = parse_zone_file("$TTL 300\n" + many, ZONE)
    assert parsed.outside_count == 500
    assert len(parsed.outside_names) == MAX_OUTSIDE_NAMES
    note = parsed.outside_note(ZONE)
    assert note is not None and note.startswith("500 record(s) skipped")
    assert note.endswith("and more") and len(note) < 1000


def test_a_generate_range_outside_the_zone_counts_whole() -> None:
    text = "$TTL 300\n$GENERATE 1-50 h$.other.example. A 192.0.2.$\nwww A 192.0.2.1\n"
    parsed = parse_zone_file(text, ZONE)
    assert parsed.outside_count == 50
    assert [r.name for r in parsed.records] == ["www"]


def _user() -> User:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="x",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    user.groups = []
    return user


def _bind9_preview() -> ImportPreview:
    buf = io.BytesIO()
    conf = 'zone "new.example.com" { type master; file "new.db"; };\n'
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, body in (("named.conf", conf), ("new.db", FILE)):
            info = tarfile.TarInfo(name)
            info.size = len(body.encode())
            tf.addfile(info, io.BytesIO(body.encode()))
    return parse_bind9_archive(buf.getvalue())


def test_the_bind9_configuration_import_warns() -> None:
    (zone,) = _bind9_preview().zones
    assert any("4 record(s) skipped" in w for w in zone.parse_warnings), zone.parse_warnings


@pytest.mark.asyncio
async def test_the_bind9_configuration_import_result_says_it(db_session: AsyncSession) -> None:
    user = _user()
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add_all([user, group])
    await db_session.commit()
    result = await commit_import(
        db_session,
        preview=_bind9_preview(),
        target_group_id=group.id,
        target_view_id=None,
        conflict_actions={},
        current_user=user,
    )
    assert any("4 record(s) skipped" in w for w in result.warnings), result.warnings


@pytest.mark.asyncio
async def test_the_zone_file_preview_and_result_say_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = _user()
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add_all([user, group])
    await db_session.flush()
    zone = DNSZone(
        group_id=group.id,
        name=ZONE,
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.new.example.com.",
        admin_email="host.new.example.com.",
    )
    db_session.add(zone)
    await db_session.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    base = f"/api/v1/dns/groups/{group.id}/zones/{zone.id}/import"

    for step in ("preview", "commit"):
        r = await client.post(f"{base}/{step}", json={"zone_file": FILE}, headers=headers)
        assert r.status_code == 200, r.text
        line = r.json()["skipped"][0]
        assert line.startswith("4 record(s) skipped"), line
        assert "not in the zone new.example.com" in line
        assert "ftp.elsewhere.example.net." in line
