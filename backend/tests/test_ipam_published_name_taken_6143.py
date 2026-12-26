"""The name DNS still has for an address is not free for another one (#6143).

A CNAME holding an address's new name keeps its records on the old name, and the
collision check compared only the names in IPAM.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import Subnet
from tests.test_address_set_delegate_list_5641 import _grant
from tests.test_address_set_security import _auth, _set, _user
from tests.test_ipam_alias_cname_exclusive_2080 import _alloc
from tests.test_ipam_alias_follows_rename_6028 import ADDR, _cam, _fqdn, _value
from tests.test_ipam_cname_held_name_6090 import _held, _import
from tests.test_ipam_cname_held_review_6090 import _in_zones, _zone


def _kinds(response) -> list[str]:
    return [w["kind"] for w in response.json()["detail"]["warnings"]]


@pytest.mark.asyncio
async def test_the_name_an_address_is_still_published_under_is_taken(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, _zone, ip_id, _scope, _before = await _held(client, db_session)
    other = await _alloc(client, headers, sid, "10.98.5.41", "other")
    assert other.status_code == 201, other.text
    await _import(client, headers, sid, f"{ADDR},held\n")  # IPAM held, DNS cam-12

    refused = [
        await _alloc(client, headers, sid, "10.98.5.40", "CAM-12"),
        await client.post(
            f"/api/v1/ipam/subnets/{sid}/next", headers=headers, json={"hostname": "cam-12"}
        ),
        await client.put(
            f"/api/v1/ipam/addresses/{other.json()['id']}",
            headers=headers,
            json={"hostname": "cam-12"},
        ),
    ]
    for r in refused:
        assert r.status_code == 409, r.text
        assert _kinds(r) == ["fqdn_collision"], r.text

    bulk = {
        "range_start": "10.98.5.60",
        "range_end": "10.98.5.60",
        "hostname_template": "cam-12",
        "on_collision": "skip",
    }
    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/bulk-allocate/preview", headers=headers, json=bulk
    )
    assert r.status_code == 200, r.text
    assert (r.json()["conflicts_fqdn"], r.json()["will_create"]) == (1, 0), r.text

    # The address is not in its own way, and ``force`` still gets past.
    r = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json={"hostname": "cam-12"}
    )
    assert r.status_code == 200, r.text
    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/addresses",
        headers=headers,
        json={"address": "10.98.5.40", "hostname": "cam-12", "force": True},
    )
    assert r.status_code == 201, r.text


@pytest.mark.asyncio
async def test_a_name_an_address_has_left_is_free(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, _zone, ip_id, _scope = await _cam(client, db_session)
    r = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json={"hostname": "moved"}
    )
    assert r.status_code == 200, r.text

    r = await _alloc(client, headers, sid, "10.98.5.40", "cam-12")

    assert r.status_code == 201, r.text


@pytest.mark.asyncio
async def test_an_import_of_an_own_alias_name_leaves_an_additional_zone_answering(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The second part of #6143: the aliases live in an additional zone."""
    headers, sid, zone, ip_id, _scope = await _cam(client, db_session)
    other = await _zone(db_session, zone)
    r = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}",
        headers=headers,
        json={"dns_zone_id": str(other.id), "extra_zone_ids": [str(zone.id)], "force": True},
    )
    assert r.status_code == 200, r.text

    result = await _import(client, headers, sid, f"{ADDR},door-12\n")

    assert any("holds a CNAME" in e for e in result["errors"]), result
    # The old zone is as it was: its host record, and both aliases leading to it.
    assert ("cam-12", zone.id) in await _in_zones(db_session, ip_id)
    assert await _value(db_session, zone.id, "door-12") == _fqdn("cam-12", zone)
    assert await _value(db_session, zone.id, "www") == _fqdn("cam-12", zone)


@pytest.mark.asyncio
async def test_next_available_tells_a_delegate_the_name_is_taken_not_where(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The 409 of Next available is redacted as the create's is (#2438)."""
    headers, sid, zone, _ip_id, _scope = await _cam(client, db_session)
    first = await db_session.get(Subnet, uuid.UUID(sid))
    assert first is not None
    r = await client.post(
        "/api/v1/ipam/subnets",
        headers=headers,
        json={
            "space_id": str(first.space_id),
            "block_id": str(first.block_id),
            "network": "10.98.6.0/24",
            "dns_group_id": str(zone.group_id),
            "dns_zone_id": str(zone.id),
            "skip_reverse_zone": True,
        },
    )
    assert r.status_code == 201, r.text
    other = await db_session.get(Subnet, uuid.UUID(r.json()["id"]))
    assert other is not None
    mine = await _set(db_session, subnet=other, start="10.98.6.10", end="10.98.6.20")
    _user_row, token = await _user(
        db_session, name="deleg", permissions=[_grant("write", "address_set", mine.id)]
    )
    await db_session.commit()

    r = await client.post(
        f"/api/v1/ipam/subnets/{other.id}/next",
        headers=_auth(token),
        json={"hostname": "cam-12"},
    )

    assert r.status_code == 409, r.text
    (warning,) = r.json()["detail"]["warnings"]
    assert set(warning) == {"kind", "fqdn"}, warning
