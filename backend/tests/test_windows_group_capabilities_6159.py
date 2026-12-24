"""#6159 — a Windows DNS group says what it cannot do, and the API refuses it.

The dialogs offered DNSSEC, secondary / stub / forward zones and an rndc / REST
port there; the API accepted the zone types and the port.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import DNSServer, DNSServerGroup, DNSZone
from app.services.dns.record_ops import provision_zone_at_agentless_servers


async def _headers(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="t",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _group(
    db: AsyncSession, driver: str | None, *, credentials: bool = True
) -> DNSServerGroup:
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    if driver:
        db.add(
            DNSServer(
                group_id=grp.id,
                name="s1",
                driver=driver,
                host="192.0.2.10",
                is_primary=True,
                credentials_encrypted=(
                    encrypt_dict({"username": "u", "password": "p"}) if credentials else None
                ),
            )
        )
    await db.flush()
    return grp


async def test_group_response_says_what_the_group_cannot_do(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    win = await _group(db_session, "windows_dns")
    path_a = await _group(db_session, "windows_dns", credentials=False)
    bind = await _group(db_session, "bind9", credentials=False)
    headers = await _headers(db_session)

    res = await client.get("/api/v1/dns/groups", headers=headers)
    by_id = {g["id"]: g for g in res.json()}

    assert by_id[str(win.id)]["dnssec_signing_supported"] is False
    assert by_id[str(win.id)]["unsupported_zone_types"] == ["secondary", "stub", "forward"]
    # Path A only records zones that exist on the server; it still cannot sign.
    assert by_id[str(path_a.id)]["unsupported_zone_types"] == []
    assert by_id[str(path_a.id)]["dnssec_signing_supported"] is False
    assert by_id[str(bind.id)]["dnssec_signing_supported"] is True
    assert by_id[str(bind.id)]["unsupported_zone_types"] == []
    one = await client.get(f"/api/v1/dns/groups/{win.id}", headers=headers)
    assert one.json()["unsupported_zone_types"] == ["secondary", "stub", "forward"]


@pytest.mark.parametrize(
    "body",
    [
        {"zone_type": "secondary", "masters": ["192.0.2.1"]},
        {"zone_type": "stub", "masters": ["192.0.2.1"]},
        {"zone_type": "forward", "forwarders": ["192.0.2.1"]},
    ],
    ids=["secondary", "stub", "forward"],
)
async def test_zone_type_the_server_cannot_be_given_is_refused(
    client: AsyncClient, db_session: AsyncSession, body: dict[str, Any]
) -> None:
    grp = await _group(db_session, "windows_dns")
    zone = DNSZone(group_id=grp.id, name="have.example.", zone_type="primary", kind="forward")
    db_session.add(zone)
    headers = await _headers(db_session)
    url = f"/api/v1/dns/groups/{grp.id}/zones"

    created = await client.post(url, headers=headers, json={"name": "new.example.", **body})
    assert created.status_code == 422, created.text
    assert "Windows DNS server" in created.json()["detail"]

    changed = await client.put(f"{url}/{zone.id}", headers=headers, json=body)
    assert changed.status_code == 422, changed.text
    assert "Windows DNS server" in changed.json()["detail"]


async def test_a_zone_already_of_that_type_stays_editable(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    grp = await _group(db_session, "windows_dns")
    zone = DNSZone(
        group_id=grp.id,
        name="old.example.",
        zone_type="forward",
        kind="forward",
        forwarders=["192.0.2.1"],
    )
    db_session.add(zone)
    headers = await _headers(db_session)

    res = await client.put(
        f"/api/v1/dns/groups/{grp.id}/zones/{zone.id}",
        headers=headers,
        json={"zone_type": "forward", "ttl": 600},
    )

    assert res.status_code == 200, res.text


async def test_windows_server_refuses_an_rndc_port_and_key(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    grp = await _group(db_session, None)
    headers = await _headers(db_session)
    url = f"/api/v1/dns/groups/{grp.id}/servers"
    base = {"name": "dc1", "driver": "windows_dns", "host": "192.0.2.10"}

    for extra in ({"api_port": 953}, {"api_key": "k"}):
        res = await client.post(url, headers=headers, json={**base, **extra})
        assert res.status_code == 422, res.text
        assert "do not apply" in res.json()["detail"]

    ok = await client.post(url, headers=headers, json={**base, "api_port": None})
    assert ok.status_code == 201, ok.text
    server = f"{url}/{ok.json()['id']}"

    res = await client.put(server, headers=headers, json={"api_port": 953})
    assert res.status_code == 422, res.text

    # A port stored before this check round-trips and can be cleared.
    row = await db_session.get(DNSServer, uuid.UUID(ok.json()["id"]))
    assert row is not None
    row.api_port = 953
    await db_session.commit()
    same = await client.put(server, headers=headers, json={"api_port": 953, "notes": "n"})
    assert same.status_code == 200, same.text
    cleared = await client.put(server, headers=headers, json={"api_port": None})
    assert cleared.status_code == 200, cleared.text
    assert cleared.json()["api_port"] is None


@pytest.mark.parametrize("zone_type", ["secondary", "stub", "forward"])
async def test_the_copilot_refuses_what_the_rest_create_refuses(
    db_session: AsyncSession, zone_type: str
) -> None:
    from app.services.ai.operations import CreateDNSZoneArgs, get_operation

    user = User(
        username=f"cp-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.test",
        display_name="cp",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    user.groups = []
    db_session.add(user)
    grp = await _group(db_session, "windows_dns")
    await db_session.commit()
    op = get_operation("create_dns_zone")
    assert op is not None
    args = CreateDNSZoneArgs(name="cp.example.com", group_id=str(grp.id), zone_type=zone_type)

    preview = await op.preview(db_session, user, args)

    assert preview.ok is False and "Windows DNS" in preview.detail
    with pytest.raises(ValueError, match="Windows DNS"):
        await op.apply(db_session, user, args)


@pytest.mark.parametrize("zone_type", ["secondary", "stub", "forward"])
async def test_an_imported_zone_of_another_type_is_not_queued_for_windows(
    db_session: AsyncSession, zone_type: str
) -> None:
    """An import writes the zone and asks for it at the provider; Windows would
    be given an empty primary, or refuse it for good."""
    grp = await _group(db_session, "windows_dns")
    zone = DNSZone(group_id=grp.id, name="imported.example.", zone_type=zone_type, kind="forward")
    db_session.add(zone)
    await db_session.flush()

    assert await provision_zone_at_agentless_servers(db_session, zone) is False
    assert zone.agentless_create_due_at is None
