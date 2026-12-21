"""A per-primary TSIG key counts as a use of the key (#5685).

A secondary zone's ``master_options`` holds the key by name. Renaming or
deleting the key, or moving the zone to a group that lacks it, must not leave
the zone naming a key its group no longer defines.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.models.dns import DNSTSIGKey
from tests.test_dns_tsig_key_references_2282 import _admin, _group_with_key, _zone
from tests.test_dns_zone_group_move import _group, _preview

KEY = "ext-key"


async def _secondary(db: AsyncSession, group, key_name: str = KEY):
    z = await _zone(
        db,
        group,
        masters=["192.0.2.94", "192.0.2.95"],
        master_options={"192.0.2.94": {"tsig_key": key_name}},
    )
    z.zone_type = "secondary"
    await db.flush()
    return z


@pytest.mark.asyncio
async def test_rename_of_a_per_primary_key_is_refused(client: AsyncClient, db_session):
    hdr = await _admin(db_session)
    group, key = await _group_with_key(db_session)
    zone = await _secondary(db_session, group)
    r = await client.put(
        f"/api/v1/dns/groups/{group.id}/tsig-keys/{key.id}", json={"name": "renamed"}, headers=hdr
    )
    assert r.status_code == 409, r.text
    assert zone.name in r.json()["detail"]["message"]
    assert "master_options" in r.json()["detail"]["references"][0]
    await db_session.refresh(key)
    assert key.name == KEY


@pytest.mark.asyncio
async def test_delete_of_a_per_primary_key_is_refused(client: AsyncClient, db_session):
    hdr = await _admin(db_session)
    group, key = await _group_with_key(db_session)
    await _secondary(db_session, group)
    r = await client.delete(f"/api/v1/dns/groups/{group.id}/tsig-keys/{key.id}", headers=hdr)
    assert r.status_code == 409, r.text
    assert (await db_session.get(DNSTSIGKey, key.id)) is not None


@pytest.mark.asyncio
async def test_case_and_dot_variant_of_the_stored_name_still_counts(
    client: AsyncClient, db_session
):
    hdr = await _admin(db_session)
    group, key = await _group_with_key(db_session)
    await _secondary(db_session, group, key_name="EXT-KEY.")
    r = await client.delete(f"/api/v1/dns/groups/{group.id}/tsig-keys/{key.id}", headers=hdr)
    assert r.status_code == 409, r.text


@pytest.mark.asyncio
async def test_unused_key_still_deletes_beside_a_keyless_secondary(client: AsyncClient, db_session):
    hdr = await _admin(db_session)
    group, key = await _group_with_key(db_session)
    other = DNSTSIGKey(
        group_id=group.id,
        name="other",
        algorithm="hmac-sha256",
        secret_encrypted=encrypt_str("c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"),
    )
    db_session.add(other)
    await _secondary(db_session, group)
    await db_session.flush()
    r = await client.delete(f"/api/v1/dns/groups/{group.id}/tsig-keys/{other.id}", headers=hdr)
    assert r.status_code == 204, r.text


@pytest.mark.asyncio
async def test_move_preview_names_a_per_primary_key_the_target_lacks(
    client: AsyncClient, db_session
):
    hdr = await _admin(db_session)
    token = hdr["Authorization"].removeprefix("Bearer ")
    group, _key = await _group_with_key(db_session)
    zone = await _secondary(db_session, group)
    target = await _group(db_session, f"t-{uuid.uuid4().hex[:6]}")
    r = await _preview(client, token, zone, target)
    assert r.status_code == 200, r.text
    assert r.json()["key_names_lost"] == [KEY]


@pytest.mark.asyncio
async def test_trashed_secondary_blocks_delete_and_restore_refused_once_key_is_gone(
    client: AsyncClient, db_session
):
    hdr = await _admin(db_session)
    group, key = await _group_with_key(db_session)
    zone = await _secondary(db_session, group)
    await db_session.commit()
    r = await client.delete(f"/api/v1/dns/groups/{group.id}/zones/{zone.id}", headers=hdr)
    assert r.status_code == 204, r.text
    r = await client.delete(f"/api/v1/dns/groups/{group.id}/tsig-keys/{key.id}", headers=hdr)
    assert r.status_code == 409, r.text
    msg = r.json()["detail"]["message"]
    assert "in the Trash" in msg and "Administration > Trash" in msg
    # The key goes by a path the guard does not cover; the restore must refuse.
    await db_session.delete(key)
    await db_session.commit()
    r = await client.post(f"/api/v1/admin/trash/dns_zone/{zone.id}/restore", headers=hdr)
    assert r.status_code == 409, r.text
    assert f"TSIG key '{KEY}'" in r.text and "no longer defines" in r.text


def test_zone_master_key_names_tolerates_odd_shapes():
    from app.services.dns.tsig import zone_master_key_names

    assert zone_master_key_names(None) == []
    assert zone_master_key_names("x") == []
    assert zone_master_key_names(
        {
            "192.0.2.1": {"tls_hostname": "a"},
            "2001:db8::1": {"tsig_key": "k6"},
            "192.0.2.2": "junk",
            "192.0.2.3": {"tsig_key": None},
        }
    ) == ["k6"]
