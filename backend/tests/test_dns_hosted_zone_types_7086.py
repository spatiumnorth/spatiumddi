"""A hosted provider is given primary zones only (#7086).

A forward, stub or secondary zone in a provider's group was taken, and the
driver, which never looks at the type, made an ordinary, empty, public zone of
that name. Refused on every path that makes or moves one; a zone stored that way
by an older release stays editable and deletable.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns import CLOUD_DNS_DRIVERS, get_driver
from app.models.dns import DNSServer, DNSServerGroup, DNSZone
from app.services.dns.server_move import served_zone_type_refusal
from tests.test_zone_forward_transport import _group, _headers

_TYPES = ("forward", "stub", "secondary")


def _body(zone_type: str) -> dict[str, Any]:
    extra: dict[str, Any] = (
        {"forwarders": ["192.0.2.53"]} if zone_type == "forward" else {"masters": ["192.0.2.1"]}
    )
    return {"name": f"{zone_type}-{uuid.uuid4().hex[:5]}.example.", "zone_type": zone_type, **extra}


def _zone(group_id: uuid.UUID, zone_type: str, name: str = "held.example.") -> DNSZone:
    return DNSZone(
        group_id=group_id,
        name=name,
        zone_type=zone_type,
        kind="forward",
        forwarders=["192.0.2.53"] if zone_type == "forward" else [],
        masters=["192.0.2.1"] if zone_type != "forward" else [],
    )


def test_every_hosted_provider_takes_primary_zones_only() -> None:
    for driver in CLOUD_DNS_DRIVERS:
        assert served_zone_type_refusal({driver}, "primary") is None
        for zone_type in _TYPES:
            assert "hosted DNS provider" in (served_zone_type_refusal({driver}, zone_type) or "")
    assert served_zone_type_refusal({"bind9"}, "secondary") is None


@pytest.mark.parametrize("zone_type", _TYPES)
async def test_create_and_change_of_type_are_refused(
    client: AsyncClient, db_session: AsyncSession, zone_type: str
) -> None:
    headers = await _headers(db_session)
    group = await _group(db_session, "cloudflare")
    primary = DNSZone(group_id=group.id, name="p.example.", zone_type="primary", kind="forward")
    db_session.add(primary)
    await db_session.commit()
    base = f"/api/v1/dns/groups/{group.id}/zones"

    created = await client.post(base, json=_body(zone_type), headers=headers)
    assert created.status_code == 422, created.text
    assert "hosted DNS provider" in created.json()["detail"]

    change = _body(zone_type)
    del change["name"]
    changed = await client.put(f"{base}/{primary.id}", json=change, headers=headers)
    assert changed.status_code == 422, changed.text

    shown = await client.get(f"/api/v1/dns/groups/{group.id}", headers=headers)
    assert shown.json()["unsupported_zone_types"] == ["secondary", "stub", "forward"]


async def test_move_into_a_hosted_group_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)
    src = await _group(db_session, "bind9")
    dst = await _group(db_session, "route53")
    zone = _zone(src.id, "forward", "mv.example.")
    db_session.add(zone)
    await db_session.commit()
    base = f"/api/v1/dns/groups/{src.id}/zones/{zone.id}/move"

    preview = await client.post(
        f"{base}/preview", json={"target_group_id": str(dst.id)}, headers=headers
    )
    assert preview.status_code == 200, preview.text
    assert "hosted DNS provider" in (preview.json()["powerdns_refusal"] or "")
    commit = await client.post(
        f"{base}/commit",
        json={
            "target_group_id": str(dst.id),
            "confirmation_zone_name": "mv.example.",
            "acknowledgements": [],
        },
        headers=headers,
    )
    assert commit.status_code == 422, commit.text


@pytest.mark.parametrize("zone_type", _TYPES)
async def test_a_provider_cannot_join_a_group_holding_such_a_zone(
    client: AsyncClient, db_session: AsyncSession, zone_type: str
) -> None:
    headers = await _headers(db_session)
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(group)
    await db_session.flush()
    db_session.add(_zone(group.id, zone_type))
    await db_session.commit()

    added = await client.post(
        f"/api/v1/dns/groups/{group.id}/servers",
        json={
            "name": "cf",
            "driver": "cloudflare",
            "host": "cloudflare",
            "credentials": {"api_token": "not-a-token"},
        },
        headers=headers,
    )

    assert added.status_code == 422, added.text
    assert "held.example" in added.text and "hosted DNS provider" in added.text
    rows = await db_session.execute(select(DNSServer).where(DNSServer.group_id == group.id))
    assert rows.scalars().all() == []


async def test_a_trashed_zone_is_not_restored_into_a_hosted_group(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(group)
    await db_session.flush()
    zone = _zone(group.id, "secondary")
    db_session.add(zone)
    await db_session.commit()
    gone = await client.delete(f"/api/v1/dns/groups/{group.id}/zones/{zone.id}", headers=headers)
    assert gone.status_code == 204, gone.text
    db_session.add(DNSServer(group_id=group.id, driver="vultr", host="vultr", name="v1"))
    await db_session.commit()

    restored = await client.post(f"/api/v1/admin/trash/dns_zone/{zone.id}/restore", headers=headers)

    assert restored.status_code == 409, restored.text
    assert "hosted DNS provider" in restored.text


async def test_a_zone_stored_that_way_stays_editable_and_deletable(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)
    group = await _group(db_session, "cloudflare")
    zone = _zone(group.id, "forward", "old.example.")
    db_session.add(zone)
    await db_session.commit()
    url = f"/api/v1/dns/groups/{group.id}/zones/{zone.id}"

    edited = await client.put(url, json={"zone_type": "forward", "ttl": 600}, headers=headers)
    assert edited.status_code == 200, edited.text
    deleted = await client.delete(url, headers=headers)
    assert deleted.status_code == 204, deleted.text


@pytest.mark.parametrize("driver_name", sorted(CLOUD_DNS_DRIVERS))
async def test_the_driver_makes_no_such_zone(
    monkeypatch: pytest.MonkeyPatch, driver_name: str
) -> None:
    """Sync with Servers and an owed create call the driver, not the API."""
    driver = get_driver(driver_name)
    calls: list[str] = []

    async def _apply_zone(_server: Any, _creds: Any, _zone: Any, op: str, **_kw: Any) -> bool:
        calls.append(op)
        return True

    monkeypatch.setattr(driver, "_load_credentials", lambda _server: {})
    monkeypatch.setattr(driver, "_apply_zone", _apply_zone)
    server = DNSServer(id=uuid.uuid4(), name="h", driver=driver_name, host="h")
    zone = _zone(uuid.uuid4(), "forward")

    with pytest.raises(ValueError, match="hosted DNS provider"):
        await driver.apply_zone_change(server, zone, "create")
    assert calls == []
    # Deleting one made by an older release is still asked of the provider.
    await driver.apply_zone_change(server, zone, "delete")
    assert calls == ["delete"]
