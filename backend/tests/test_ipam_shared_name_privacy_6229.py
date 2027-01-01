"""What a shared-name warning may tell a narrowed caller (#6229 review)."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import generate_api_token
from app.models.auth import APIToken, User
from app.models.ipam import IPAddress, Subnet
from app.services.ipam.name_collisions import PlannedName, planned_name_warnings
from tests._tenancy_helpers import make_side
from tests.test_address_set_delegate_list_5641 import _grant, _set
from tests.test_address_set_security import _auth, _user
from tests.test_ipam_shared_name_warnings_6229 import FIRST, _import, _named, _static


async def _other_subnet(db: AsyncSession, sid: str) -> Subnet:
    mine = await db.get(Subnet, uuid.UUID(sid))
    assert mine is not None
    other = Subnet(
        space_id=mine.space_id,
        block_id=mine.block_id,
        network="10.98.9.0/24",
        name="elsewhere",
        dns_zone_id=mine.dns_zone_id,
        dns_group_ids=mine.dns_group_ids,
    )
    db.add(other)
    await db.commit()
    return other


async def _holders(db: AsyncSession, subnet: Subnet, zone_id: uuid.UUID, *addresses: str) -> None:
    for address in addresses:
        db.add(
            IPAddress(
                subnet_id=subnet.id,
                address=address,
                status="allocated",
                hostname="cam-12",
                forward_zone_id=zone_id,
            )
        )
    await db.commit()


async def _bound_token(db: AsyncSession, subnet_id: str) -> str:
    owner = (await db.execute(select(User).where(User.is_superadmin.is_(True)))).scalars().first()
    assert owner is not None
    raw, _prefix, token_hash = generate_api_token()
    db.add(
        APIToken(
            name=f"t-{uuid.uuid4().hex[:6]}",
            token_hash=token_hash,
            prefix=raw[:10],
            scope="user",
            user_id=owner.id,
            created_by_user_id=owner.id,
            is_active=True,
            resource_grants=[_grant("admin", "subnet", subnet_id)],
        )
    )
    await db.commit()
    return raw


@pytest.mark.asyncio
async def test_a_token_bound_to_one_subnet_is_not_told_addresses_of_another(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _headers, sid, zone, _ip_id, scope = await _named(client, db_session)
    elsewhere = await _other_subnet(db_session, sid)
    await _holders(db_session, elsewhere, zone.id, "10.98.9.7")
    token = _auth(await _bound_token(db_session, sid))

    said: list[str] = []
    body = "address,hostname\n10.98.5.40,cam-12\n"
    preview = await _import(client, token, sid, body, step="preview")
    assert len(preview["name_warnings"]) == 1, preview
    said.extend(preview["name_warnings"])
    result = await _import(client, token, sid, body)
    said.extend(result["name_warnings"])

    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/statics",
        headers=token,
        json=_static("10.98.5.41", 3, "cam-12"),
    )
    said.append(r.text)

    moved = IPAddress(
        subnet_id=uuid.UUID(sid), address="10.98.5.50", status="allocated", hostname="cam-12"
    )
    db_session.add(moved)
    await db_session.commit()
    change = {"ip_ids": [str(moved.id)], "changes": {"dns_zone_id": str(zone.id)}}
    for route in ("bulk-edit/preview", "bulk-edit"):
        r = await client.post(f"/api/v1/ipam/addresses/{route}", headers=token, json=change)
        assert r.status_code == 200, r.text
        assert r.json()["name_warnings"], r.text
        said.extend(r.json()["name_warnings"])

    assert not [s for s in said if "10.98.9." in s], said


@pytest.mark.asyncio
async def test_hidden_holders_are_not_counted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _headers, sid, zone, _ip_id, scope = await _named(client, db_session)
    elsewhere = await _other_subnet(db_session, sid)
    await _holders(db_session, elsewhere, zone.id, "10.98.9.7", "10.98.9.8", "10.98.9.9")
    _row, token = await _user(
        db_session,
        name="one-subnet",
        permissions=[_grant("admin", "subnet", sid), _grant("admin", "dhcp_static")],
    )
    _row2, blind = await _user(
        db_session, name="dhcp-only", permissions=[_grant("admin", "dhcp_static")]
    )
    await db_session.commit()

    moved = IPAddress(
        subnet_id=uuid.UUID(sid), address="10.98.5.50", status="allocated", hostname="cam-12"
    )
    db_session.add(moved)
    await db_session.commit()
    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit/preview",
        headers=_auth(token),
        json={"ip_ids": [str(moved.id)], "changes": {"dns_zone_id": str(zone.id)}},
    )
    assert r.status_code == 200, r.text
    (line,) = r.json()["name_warnings"]
    assert FIRST in line and "more" not in line and "10.98.9." not in line, line

    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/statics",
        headers=_auth(blind),
        json=_static("10.98.5.40", 1, "cam-12"),
    )
    assert r.status_code == 409, r.text
    assert len(r.json()["detail"]["warnings"]) == 1, r.text


@pytest.mark.asyncio
async def test_a_tenant_user_learns_nothing_of_another_tenants_names(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _headers, _sid, zone, _ip_id, _scope = await _named(client, db_session)
    mine = await make_side(db_session, "Beta", network="10.60.0.0/16", subnet="10.60.1.0/24")
    theirs = await make_side(db_session, "Acme", network="10.60.0.0/16", subnet="10.60.1.0/24")
    theirs.address.hostname = "payroll"
    theirs.address.forward_zone_id = zone.id
    mine.address.hostname = "payroll"
    await db_session.commit()
    change = {"ip_ids": [str(mine.address.id)], "changes": {"dns_zone_id": str(zone.id)}}

    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit/preview", headers=mine.headers, json=change
    )
    assert r.status_code == 200, r.text
    assert r.json()["name_warnings"] == [], r.text

    # Their ids in the body answer as unknown ones.
    theirs_change = {"ip_ids": [str(theirs.address.id)], "changes": change["changes"]}
    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit/preview", headers=mine.headers, json=theirs_change
    )
    assert r.status_code == 200, r.text
    assert r.json()["name_warnings"] == [], r.text


@pytest.mark.asyncio
async def test_the_preview_covers_only_what_an_address_set_delegate_may_edit(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _headers, sid, zone, _ip_id, _scope = await _named(client, db_session)
    subnet = await db_session.get(Subnet, uuid.UUID(sid))
    assert subnet is not None
    mine = await _set(db_session, subnet, name="mine", start="10.98.5.100", end="10.98.5.110")
    rows = [
        IPAddress(subnet_id=subnet.id, address=a, status="allocated", hostname="cam-12")
        for a in ("10.98.5.100", "10.98.5.200")
    ]
    db_session.add_all(rows)
    await db_session.commit()
    _row, token = await _user(
        db_session, name="set", permissions=[_grant("write", "address_set", mine.id)]
    )
    await db_session.commit()

    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit/preview",
        headers=_auth(token),
        json={"ip_ids": [str(x.id) for x in rows], "changes": {"dns_zone_id": str(zone.id)}},
    )

    assert r.status_code == 200, r.text
    (line,) = r.json()["name_warnings"]
    # Its own address only; the holder outside its set is neither named nor counted.
    assert line == "10.98.5.100: the name cam-12 is already used by another address", line


@pytest.mark.asyncio
async def test_a_name_many_rows_share_asks_about_each_holder_once(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """An import giving 1,000 rows one name took seconds per thousand holders."""
    _headers, sid, zone, _ip_id, _scope = await _named(client, db_session)
    elsewhere = await _other_subnet(db_session, sid)
    await _holders(db_session, elsewhere, zone.id, "10.98.9.7", "10.98.9.8", "10.98.9.9")
    asked: list[str] = []

    async def _can_see(ip: IPAddress) -> bool:
        asked.append(str(ip.address))
        return True

    lines = await planned_name_warnings(
        db_session,
        [PlannedName(f"10.98.5.{n}", zone.id, "cam-12") for n in range(100, 150)],
        can_see=_can_see,
        batch="in this file",
    )

    assert len(lines) == 50 and len(asked) == 4, asked
    assert lines[-1].endswith(
        "and is also given to 10.98.5.100, 10.98.5.101, 10.98.5.102, 10.98.5.103, "
        "10.98.5.104 and 44 more in this file"
    ), lines[-1]
