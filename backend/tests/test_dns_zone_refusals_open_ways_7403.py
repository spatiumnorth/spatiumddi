"""A refused change of a zone's type or name names a way that is open (#7403).

A stub zone takes no records, and a second zone of the same name cannot be
made beside the first, so neither may be offered.
"""

from __future__ import annotations

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.test_dns_zone_type_change_4257 import _record, _setup, _url, _zone


async def test_a_stub_zone_is_told_to_delete_and_create_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    grp, h = await _setup(db_session)
    zone = await _zone(db_session, grp, "stub")
    r = await client.put(_url(zone), headers=h, json={"zone_type": "primary"})
    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert "Add its records first" not in detail
    assert "Delete the zone and create it again" in detail


async def test_a_zone_with_records_is_told_to_delete_and_create_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    grp, h = await _setup(db_session)
    zone = await _zone(db_session, grp, "primary")
    await _record(db_session, zone, "www", "A", "192.0.2.5")
    r = await client.put(
        _url(zone), headers=h, json={"zone_type": "secondary", "masters": ["192.0.2.1"]}
    )
    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert "create the zone under the new type and move" not in detail
    assert "delete the zone and create it again under the new type" in detail


async def test_a_refused_rename_says_how_to_move_the_records(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    grp, h = await _setup(db_session)
    zone = await _zone(db_session, grp, "primary")
    await _record(db_session, zone, "www", "A", "192.0.2.5")
    r = await client.put(_url(zone), headers=h, json={"name": "other.example."})
    assert r.status_code == 409, r.text
    assert "Import CSV" in r.json()["detail"]
