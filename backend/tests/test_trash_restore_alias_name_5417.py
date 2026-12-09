"""A Trash restore holds an IP alias to the alias doors' rule for its name (#5417).

Add alias, Allocate IP and Next available refuse an alias whose zone, name and
type another record holds (#2122). While an alias sat in the Trash its name was
free, and Restore ran only the record API's rules, so a second A alias at the
name came back beside the first, unsaid.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.test_trash_restore_cname_rule_3187 import _admin, _all, _delete, _rec, _zone


def _alias(zone, name: str, value: str):  # type: ignore[no-untyped-def]
    rec = _rec(zone, name, "A", value)
    rec.ip_alias = True
    return rec


@pytest.mark.asyncio
async def test_an_alias_is_not_restored_beside_one_another_took_meanwhile(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session)
    first = _alias(zone, "www", "192.0.2.5")
    first_id = first.id
    db_session.add(first)
    await db_session.commit()
    await _delete(client, headers, zone, first_id)
    # The name is free while the first sits in the Trash; another alias takes it.
    db_session.add(_alias(zone, "WWW", "192.0.2.21"))
    await db_session.commit()

    resp = await client.post(f"/api/v1/admin/trash/dns_record/{first_id}/restore", headers=headers)
    assert resp.status_code == 409, resp.text
    [conflict] = resp.json()["detail"]["conflicts"]
    assert conflict["id"] == str(first_id)
    assert "already holds an A record" in conflict["reason"]

    db_session.expire_all()
    assert (await _all(db_session, zone.id))[first_id].deleted_at is not None


@pytest.mark.asyncio
async def test_a_plain_record_is_unaffected_by_the_alias_rule(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Only IP aliases are held to the alias rule: two plain A records are RRset members."""
    headers = await _admin(db_session)
    zone = await _zone(db_session)
    first = _rec(zone, "multi", "A", "192.0.2.5")
    first_id = first.id
    db_session.add(first)
    await db_session.commit()
    await _delete(client, headers, zone, first_id)
    db_session.add(_rec(zone, "multi", "A", "192.0.2.21"))
    await db_session.commit()

    resp = await client.post(f"/api/v1/admin/trash/dns_record/{first_id}/restore", headers=headers)
    assert resp.status_code == 200, resp.text
    assert uuid.UUID(str(first_id))
