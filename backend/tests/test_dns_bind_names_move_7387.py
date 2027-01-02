"""A zone with a name BIND9 does not load is not handed to BIND9 (#7387)."""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSZone

from .test_dns_windows_unread_6171 import _group, _token


async def _zone_with(
    db: AsyncSession, group: DNSServerGroup, *records: tuple[str, str, str]
) -> Any:
    zone = DNSZone(group_id=group.id, name="example.com.", zone_type="primary")
    db.add(zone)
    await db.flush()
    for name, rtype, value in records:
        db.add(
            DNSRecord(
                zone_id=zone.id,
                name=name,
                record_type=rtype,
                value=value,
                fqdn=f"{name}.example.com.",
            )
        )
    await db.flush()
    return zone


async def _server(db: AsyncSession, group: DNSServerGroup, name: str, driver: str) -> DNSServer:
    server = DNSServer(group_id=group.id, name=name, driver=driver, host=name, port=53)
    db.add(server)
    await db.flush()
    return server


@pytest.mark.parametrize(
    ("record", "named"),
    [
        (("print_server", "A", "192.0.2.81"), "print_server A 192.0.2.81"),
        (("b\u00fcro", "A", "192.0.2.82"), "b\u00fcro A"),
        (("@", "MX", "mail_1.example.com."), "@ MX mail_1.example.com."),
        (("sub", "NS", "dc_01.example.com."), "sub NS dc_01"),
    ],
)
async def test_move_into_bind9_names_the_record(
    client: AsyncClient, db_session: AsyncSession, record: tuple[str, str, str], named: str
) -> None:
    headers = {"Authorization": f"Bearer {await _token(db_session)}"}
    src, dst = await _group(db_session), await _group(db_session)
    await _server(db_session, dst, "ns1", "bind9")
    zone = await _zone_with(db_session, src, ("www", "A", "192.0.2.80"), record)
    await db_session.commit()
    url = f"/api/v1/dns/groups/{src.id}/zones/{zone.id}/move"
    preview = await client.post(
        f"{url}/preview", json={"target_group_id": str(dst.id)}, headers=headers
    )
    assert named in (preview.json()["record_type_refusal"] or ""), preview.text
    commit = await client.post(
        f"{url}/commit",
        json={"target_group_id": str(dst.id), "confirmation_zone_name": zone.name},
        headers=headers,
    )
    assert commit.status_code == 422, commit.text
    assert named in commit.json()["detail"]


async def test_move_into_bind9_takes_host_names_and_other_underscore_records(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = {"Authorization": f"Bearer {await _token(db_session)}"}
    src, dst = await _group(db_session), await _group(db_session)
    await _server(db_session, dst, "ns1", "bind9")
    zone = await _zone_with(
        db_session,
        src,
        ("print-server", "A", "192.0.2.81"),
        ("_ldap._tcp", "SRV", "dc1.example.com."),
        ("_dmarc", "TXT", "v=DMARC1; p=none"),
    )
    await db_session.commit()
    preview = await client.post(
        f"/api/v1/dns/groups/{src.id}/zones/{zone.id}/move/preview",
        json={"target_group_id": str(dst.id)},
        headers=headers,
    )
    assert preview.json()["record_type_refusal"] is None, preview.text


async def test_a_first_bind9_server_is_refused_and_named(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = {"Authorization": f"Bearer {await _token(db_session)}"}
    group = await _group(db_session)
    win = await _server(db_session, group, "dc1", "windows_dns")
    await _zone_with(db_session, group, ("print_server", "A", "192.0.2.81"))
    await db_session.commit()
    url = f"/api/v1/dns/groups/{group.id}/servers"
    # The group's only server changes its engine.
    changed = await client.put(f"{url}/{win.id}", json={"driver": "bind9"}, headers=headers)
    assert changed.status_code == 422, changed.text
    assert "print_server" in changed.json()["detail"]
    # The Windows server is taken out and a BIND9 one added.
    await db_session.delete(win)
    await db_session.commit()
    added = await client.post(
        url, json={"name": "ns1", "driver": "bind9", "host": "ns1"}, headers=headers
    )
    assert added.status_code == 422, added.text
    assert "print_server" in added.json()["detail"]
