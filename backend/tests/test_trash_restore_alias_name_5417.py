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


@pytest.mark.asyncio
async def test_a_subnet_restore_is_refused_when_its_alias_name_was_taken(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The issue's path: Delete Subnet, add the alias name to another address,
    Restore the subnet. Refused whole, naming the holder; nothing comes back."""
    from tests.test_ipam_alias_cname_exclusive_2080 import _setup  # noqa: PLC0415

    headers, sid, zone = await _setup(client, db_session)
    group_id, zone_id = str(zone.group_id), str(zone.id)
    sub = (await client.get(f"/api/v1/ipam/subnets/{sid}", headers=headers)).json()
    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/addresses",
        headers=headers,
        json={
            "address": "10.98.5.5",
            "hostname": "host-a",
            "aliases": [{"name": "www", "record_type": "A"}],
        },
    )
    assert r.status_code == 201, r.text
    r = await client.post(
        "/api/v1/ipam/subnets",
        headers=headers,
        json={
            "space_id": sub["space_id"],
            "block_id": sub["block_id"],
            "network": "10.98.6.0/24",
            "dns_group_id": group_id,
            "dns_zone_id": zone_id,
            "skip_reverse_zone": True,
        },
    )
    assert r.status_code == 201, r.text
    sid_b = r.json()["id"]
    r = await client.post(
        f"/api/v1/ipam/subnets/{sid_b}/addresses",
        headers=headers,
        json={"address": "10.98.6.21", "hostname": "host-b"},
    )
    assert r.status_code == 201, r.text
    b1 = r.json()["id"]
    url = f"/api/v1/ipam/addresses/{b1}/aliases"
    body = {"name": "www", "record_type": "A"}
    assert (await client.post(url, headers=headers, json=body)).status_code == 409

    assert (await client.delete(f"/api/v1/ipam/subnets/{sid}", headers=headers)).status_code == 204
    r = await client.post(url, headers=headers, json=body)
    assert r.status_code == 201, r.text

    r = await client.post(f"/api/v1/admin/trash/subnet/{sid}/restore", headers=headers)
    assert r.status_code == 409, r.text
    [conflict] = r.json()["detail"]["conflicts"]
    assert "www" in conflict["display"]
    assert "an alias of address 10.98.6.21" in conflict["reason"]
    assert (await client.get(f"/api/v1/ipam/subnets/{sid}", headers=headers)).status_code == 404
