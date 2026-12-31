"""#7395 — a Tailscale / NetBird zone the target no longer feeds is released.

It kept its owner after the DNS group was unbound, so nobody could edit or
delete it and no sync touched it any more. Driven through the harness of
``test_mirror_dns_record_ops_7141``; no request leaves the process.
"""

from __future__ import annotations

import uuid
from dataclasses import replace
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from tests.test_mirror_dns_record_ops_7141 import KEEP, SOURCES, _admin, _setup, _Source, _sync

pytestmark = pytest.mark.asyncio

_OWNING = pytest.mark.parametrize(
    "source", [s for s in SOURCES if s.owns_zone], ids=lambda s: s.name
)


async def _zones(db: AsyncSession) -> list[DNSZone]:
    stmt = select(DNSZone).order_by(DNSZone.created_at, DNSZone.name)
    return list((await db.execute(stmt.execution_options(populate_existing=True))).scalars())


async def _records(db: AsyncSession, zone: DNSZone) -> dict[str, DNSRecord]:
    stmt = select(DNSRecord).where(DNSRecord.zone_id == zone.id)
    rows = (await db.execute(stmt.execution_options(populate_existing=True))).scalars()
    return {r.name: r for r in rows}


async def _group(db: AsyncSession) -> DNSServerGroup:
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.commit()
    return grp


async def _synced(db: AsyncSession, source: _Source) -> tuple[Any, DNSZone]:
    target = await _setup(db, source)
    await _sync(db, source, target, KEEP)
    [zone] = await _zones(db)
    assert getattr(zone, source.fk) == target.id
    return target, zone


async def _assert_released(db: AsyncSession, source: _Source, zone_id: uuid.UUID) -> DNSZone:
    zone = next(z for z in await _zones(db) if z.id == zone_id)
    assert getattr(zone, source.fk) is None
    records = await _records(db, zone)
    assert {n: r.value for n, r in records.items()} == KEEP
    assert [(getattr(r, source.fk), r.auto_generated) for r in records.values()] == [(None, False)]
    audit = await db.scalars(
        select(AuditLog).where(
            AuditLog.resource_type == "dns_zone", AuditLog.resource_id == str(zone_id)
        )
    )
    assert [a.new_value["outcome"] for a in audit if a.new_value.get("outcome")] == ["released"]
    return zone


@_OWNING
async def test_unbinding_the_group_releases_the_zone(
    client: AsyncClient, db_session: AsyncSession, source: _Source
) -> None:
    headers = await _admin(db_session)
    target, zone = await _synced(db_session, source)
    url = f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}"

    refused = await client.put(url, headers=headers, json={"ttl": 600})
    assert refused.status_code == 422, refused.text

    r = await client.put(f"{source.url}/{target.id}", headers=headers, json={"dns_group_id": None})
    assert r.status_code == 200, r.text
    await _assert_released(db_session, source, zone.id)

    # A sync leaves it alone.
    await _sync(db_session, source, target, {"other": "100.64.7.9"})
    await _assert_released(db_session, source, zone.id)

    # A person can do with it what they can with any zone.
    record = (await _records(db_session, zone))["keep"]
    for method, path, body, status in [
        ("put", url, {"ttl": 600}, 200),
        ("put", f"{url}/records/{record.id}", {"value": "100.64.7.2"}, 200),
        ("post", f"{url}/records", {"name": "n", "record_type": "A", "value": "10.0.0.9"}, 201),
        ("delete", f"{url}/records/{record.id}", None, 204),
        ("delete", url, None, 204),
    ]:
        kwargs = {} if body is None else {"json": body}
        resp = await client.request(method, path, headers=headers, **kwargs)
        assert resp.status_code == status, f"{method} {path}: {resp.text}"


@_OWNING
async def test_another_group_releases_the_old_zone_and_makes_a_new_one(
    client: AsyncClient, db_session: AsyncSession, source: _Source
) -> None:
    headers = await _admin(db_session)
    target, zone = await _synced(db_session, source)
    other = await _group(db_session)

    r = await client.put(
        f"{source.url}/{target.id}", headers=headers, json={"dns_group_id": str(other.id)}
    )
    assert r.status_code == 200, r.text
    await _sync(db_session, source, target, KEEP)

    await _assert_released(db_session, source, zone.id)
    new = next(z for z in await _zones(db_session) if z.id != zone.id)
    assert (new.group_id, getattr(new, source.fk)) == (other.id, target.id)


@_OWNING
async def test_binding_the_same_group_again_leaves_the_released_zone_alone(
    client: AsyncClient, db_session: AsyncSession, source: _Source
) -> None:
    headers = await _admin(db_session)
    target, zone = await _synced(db_session, source)
    for group in (None, str(zone.group_id)):
        r = await client.put(
            f"{source.url}/{target.id}", headers=headers, json={"dns_group_id": group}
        )
        assert r.status_code == 200, r.text

    await db_session.refresh(target)
    await _sync(db_session, source, target, {"other": "100.64.7.9"})
    await _assert_released(db_session, source, zone.id)
    assert len(await _zones(db_session)) == 1


@_OWNING
async def test_a_zone_orphaned_before_is_released_by_the_next_sync(
    db_session: AsyncSession, source: _Source
) -> None:
    target, zone = await _synced(db_session, source)
    target.dns_group_id = None  # what a save did before: the binding alone
    await db_session.commit()

    await _sync(db_session, source, target, KEEP)
    await _assert_released(db_session, source, zone.id)


@_OWNING
async def test_deleting_the_target_after_an_unbind_keeps_the_zone(
    client: AsyncClient, db_session: AsyncSession, source: _Source
) -> None:
    headers = await _admin(db_session)
    target, zone = await _synced(db_session, source)
    url = f"{source.url}/{target.id}"

    r = await client.put(url, headers=headers, json={"dns_group_id": None})
    assert r.status_code == 200, r.text
    r = await client.delete(url, headers=headers)
    assert r.status_code == 204, r.text
    await _assert_released(db_session, source, zone.id)


@_OWNING
async def test_a_new_domain_releases_the_zone_of_the_old_one(
    db_session: AsyncSession, source: _Source
) -> None:
    target, zone = await _synced(db_session, source)
    moved = replace(source, domain="new.moved.example")

    await _sync(db_session, moved, target, KEEP)
    await _assert_released(db_session, source, zone.id)
    new = next(z for z in await _zones(db_session) if z.id != zone.id)
    assert (new.name, getattr(new, source.fk)) == ("new.moved.example.", target.id)


@_OWNING
async def test_no_machine_left_takes_the_names_out(
    db_session: AsyncSession, source: _Source
) -> None:
    target, zone = await _synced(db_session, source)

    await _sync(db_session, source, target, {})
    assert await _records(db_session, zone) == {}
    [same] = await _zones(db_session)
    assert getattr(same, source.fk) == target.id
