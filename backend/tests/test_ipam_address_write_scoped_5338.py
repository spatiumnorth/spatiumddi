"""#5338: a write grant on ONE subnet edits and deletes that subnet's addresses.

``POST /subnets/{id}/addresses`` honoured the grant while ``PUT`` / ``DELETE
/addresses/{id}`` asked a write on subnets as a type. The gate now admits the
holder and the handler checks the grant against the address's own subnet.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import generate_api_token
from app.models.auth import APIToken, User
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, Subnet
from tests.test_ipam_subnet_scoped_grant import _make_user, _rw, _two_subnets, _user


async def _addr(db: AsyncSession, subnet: Subnet, ip: str) -> IPAddress:
    row = IPAddress(subnet_id=subnet.id, address=ip, status="allocated", hostname="h")
    db.add(row)
    await db.commit()
    return row


async def _token(db: AsyncSession, owner: User, grants: list[dict]) -> dict[str, str]:
    raw, _prefix, token_hash = generate_api_token()
    db.add(
        APIToken(
            name=f"t-{uuid.uuid4().hex[:6]}",
            token_hash=token_hash,
            prefix=raw[:10],
            scope="user",
            scopes=[],
            resource_grants=grants,
            user_id=owner.id,
            created_by_user_id=owner.id,
            is_active=True,
        )
    )
    await db.commit()
    return {"Authorization": f"Bearer {raw}"}


def _g(action: str, subnet: Subnet) -> dict:
    return {"action": action, "resource_type": "subnet", "resource_id": str(subnet.id)}


async def _exists(db: AsyncSession, ip_id: uuid.UUID) -> bool:
    db.expire_all()
    return (await db.get(IPAddress, ip_id)) is not None


@pytest.mark.asyncio
async def test_scoped_writer_edits_own_subnet_address_only(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.30")
    mine_id = mine.id
    theirs = await _addr(db_session, y, "10.0.6.30")
    theirs_id = theirs.id
    h = await _user(db_session, _rw(x))
    await db_session.commit()

    r = await client.put(
        f"/api/v1/ipam/addresses/{mine_id}", json={"description": "edited"}, headers=h
    )
    assert r.status_code == 200, r.text
    assert r.json()["description"] == "edited"
    r = await client.put(
        f"/api/v1/ipam/addresses/{theirs_id}", json={"description": "no"}, headers=h
    )
    assert r.status_code == 404, r.text
    await db_session.refresh(theirs)
    assert theirs.description != "no"


@pytest.mark.asyncio
async def test_scoped_writer_deletes_own_subnet_address_only(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.31")
    mine_id = mine.id
    theirs = await _addr(db_session, y, "10.0.6.31")
    theirs_id = theirs.id
    h = await _user(db_session, [*_rw(x), _g("delete", x)])
    await db_session.commit()

    r = await client.delete(f"/api/v1/ipam/addresses/{theirs_id}?permanent=true", headers=h)
    assert r.status_code == 404, r.text
    assert await _exists(db_session, theirs_id)
    r = await client.delete(f"/api/v1/ipam/addresses/{mine_id}?permanent=true", headers=h)
    assert r.status_code == 204, r.text
    assert not await _exists(db_session, mine_id)


@pytest.mark.asyncio
async def test_scoped_writer_without_delete_cannot_delete(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, _y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.32")
    mine_id = mine.id
    h = await _user(db_session, _rw(x))
    await db_session.commit()

    r = await client.delete(f"/api/v1/ipam/addresses/{mine_id}?permanent=true", headers=h)
    assert r.status_code == 403, r.text
    assert await _exists(db_session, mine_id)


@pytest.mark.asyncio
async def test_reader_without_write_still_refused(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, _y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.33")
    mine_id = mine.id
    scoped = await _user(db_session, [_g("read", x)])
    typed = await _user(db_session, [{"action": "read", "resource_type": "subnet"}])
    await db_session.commit()

    for h in (scoped, typed):
        r = await client.put(
            f"/api/v1/ipam/addresses/{mine_id}", json={"description": "no"}, headers=h
        )
        assert r.status_code == 403, r.text
        r = await client.delete(f"/api/v1/ipam/addresses/{mine_id}", headers=h)
        assert r.status_code == 403, r.text


@pytest.mark.asyncio
async def test_scoped_token_edits_only_inside_its_subnet(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, y, _o = await _two_subnets(db_session)
    in_x = await _addr(db_session, x, "10.0.5.34")
    in_y = await _addr(db_session, y, "10.0.6.34")
    owner = await _make_user(db_session, [*_rw(x), *_rw(y)])
    on_x = await _token(db_session, owner, _rw(x))
    on_y = await _token(db_session, owner, _rw(y))

    for h, row, want in ((on_x, in_x, 200), (on_x, in_y, 403), (on_y, in_x, 403)):
        r = await client.put(
            f"/api/v1/ipam/addresses/{row.id}", json={"description": "tok"}, headers=h
        )
        assert r.status_code == want, (row.address, r.text)


@pytest.mark.asyncio
async def test_bulk_edit_and_delete_touch_only_the_granted_subnet(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.35")
    mine_id = mine.id
    theirs = await _addr(db_session, y, "10.0.6.35")
    theirs_id = theirs.id
    h = await _user(db_session, [*_rw(x), _g("delete", x)])
    await db_session.commit()

    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        json={"ip_ids": [str(mine_id), str(theirs_id)], "changes": {"description": "bulk"}},
        headers=h,
    )
    assert r.status_code == 200, r.text
    assert r.json()["updated_count"] == 1
    r = await client.post(
        "/api/v1/ipam/addresses/bulk-delete",
        json={"ip_ids": [str(mine_id), str(theirs_id)], "permanent": True},
        headers=h,
    )
    assert r.status_code == 200, r.text
    assert await _exists(db_session, theirs_id)
    assert not await _exists(db_session, mine_id)


@pytest.mark.asyncio
async def test_unrelated_routes_stay_closed_to_scoped_writer(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, _y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.36")
    mine_id = mine.id
    h = await _user(db_session, _rw(x))
    await db_session.commit()
    r = await client.post(f"/api/v1/ipam/addresses/{mine_id}/wake", headers=h)
    assert r.status_code == 403, r.text
    assert "on each of" in r.json()["detail"]
    r = await client.put(f"/api/v1/ipam/addresses/{uuid.uuid4()}", json={}, headers=h)
    assert r.status_code == 404, r.text


async def _primary_zones(db: AsyncSession, x: Subnet) -> tuple[DNSZone, DNSZone]:
    """``x`` publishes into ``own``; ``foreign`` is a zone the grant never names."""
    tag = uuid.uuid4().hex[:6]
    group = DNSServerGroup(name=f"g-{tag}", description="")
    db.add(group)
    await db.flush()
    own, foreign = (
        DNSZone(
            group_id=group.id,
            name=f"{n}-{tag}.example.",
            zone_type="primary",
            kind="forward",
            primary_ns="ns1.example.",
            admin_email="admin.example.",
        )
        for n in ("own", "foreign")
    )
    db.add_all([own, foreign])
    await db.flush()
    x.dns_zone_id = str(own.id)
    x.dns_inherit_settings = False
    await db.commit()
    return own, foreign


@pytest.mark.asyncio
async def test_edit_collision_warning_does_not_reveal_other_subnets(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """The edit warns about a MAC taken in another subnet, as the create does,
    without naming that row to a holder who cannot read it."""
    x, y, _o = await _two_subnets(db_session)
    db_session.add(
        IPAddress(
            subnet_id=y.id,
            address="10.0.6.9",
            hostname="secret-host",
            mac_address="aa:bb:cc:00:11:22",
        )
    )
    mine = await _addr(db_session, x, "10.0.5.40")
    mine_id = mine.id
    h = await _user(db_session, _rw(x))
    await db_session.commit()

    r = await client.put(
        f"/api/v1/ipam/addresses/{mine_id}",
        json={"mac_address": "aa:bb:cc:00:11:22"},
        headers=h,
    )
    assert r.status_code == 409, r.text
    assert "mac_collision" in r.text
    for hidden in ("secret-host", "10.0.6.9", "10.0.6.0/24"):
        assert hidden not in r.text


@pytest.mark.asyncio
async def test_edit_names_only_zones_the_subnet_uses(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, _y, _o = await _two_subnets(db_session)
    own, foreign = await _primary_zones(db_session, x)
    mine = await _addr(db_session, x, "10.0.5.41")
    mine_id = mine.id
    h = await _user(db_session, _rw(x))
    await db_session.commit()

    for body in ({"dns_zone_id": str(foreign.id)}, {"extra_zone_ids": [str(foreign.id)]}):
        r = await client.put(f"/api/v1/ipam/addresses/{mine_id}", json=body, headers=h)
        assert r.status_code == 403, r.text
    r = await client.put(
        f"/api/v1/ipam/addresses/{mine_id}", json={"dns_zone_id": str(own.id)}, headers=h
    )
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_scoped_writer_adds_alias_only_on_its_subnet_in_its_zone(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, y, _o = await _two_subnets(db_session)
    own, _foreign = await _primary_zones(db_session, x)
    mine = await _addr(db_session, x, "10.0.5.42")
    mine.forward_zone_id = own.id
    theirs = await _addr(db_session, y, "10.0.6.42")
    mine_id, theirs_id = mine.id, theirs.id
    writer = await _user(db_session, _rw(x))
    deleter = await _user(db_session, [*_rw(x), _g("delete", x)])
    await db_session.commit()

    r = await client.post(
        f"/api/v1/ipam/addresses/{theirs_id}/aliases",
        json={"name": "nope", "record_type": "CNAME"},
        headers=writer,
    )
    assert r.status_code == 404, r.text
    r = await client.post(
        f"/api/v1/ipam/addresses/{mine_id}/aliases",
        json={"name": "www", "record_type": "CNAME"},
        headers=writer,
    )
    assert r.status_code == 201, r.text
    assert r.json()["zone_id"] == str(own.id)
    rec_id = r.json()["id"]
    # Removing it takes delete as well (#3636).
    r = await client.delete(f"/api/v1/ipam/addresses/{mine_id}/aliases/{rec_id}", headers=writer)
    assert r.status_code == 403, r.text
    r = await client.delete(f"/api/v1/ipam/addresses/{mine_id}/aliases/{rec_id}", headers=deleter)
    assert r.status_code == 204, r.text
    db_session.expire_all()
    assert await db_session.get(DNSRecord, uuid.UUID(rec_id)) is None


@pytest.mark.asyncio
async def test_unlisted_address_routes_stay_closed_to_scoped_writer(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """Only the six listed routes are admitted, matched on the route template."""
    x, _y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.43")
    mine_id = mine.id
    h = await _user(db_session, [*_rw(x), _g("delete", x)])
    await db_session.commit()
    r = await client.post(f"/api/v1/ipam/addresses/{mine_id}/profile", json={}, headers=h)
    assert r.status_code == 403, r.text
    r = await client.post(
        f"/api/v1/ipam/subnets/{x.id}/orphans/purge", json={"ip_ids": [str(mine_id)]}, headers=h
    )
    assert r.status_code == 403, r.text


@pytest.mark.asyncio
async def test_scoped_token_deletes_only_inside_its_subnet(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, y, _o = await _two_subnets(db_session)
    in_x = await _addr(db_session, x, "10.0.5.44")
    in_y = await _addr(db_session, y, "10.0.6.44")
    in_x_id, in_y_id = in_x.id, in_y.id
    grants = [*_rw(x), _g("delete", x), *_rw(y), _g("delete", y)]
    owner = await _make_user(db_session, grants)
    on_x = await _token(db_session, owner, [*_rw(x), _g("delete", x)])

    r = await client.delete(f"/api/v1/ipam/addresses/{in_y_id}?permanent=true", headers=on_x)
    assert r.status_code == 403, r.text
    r = await client.post(
        "/api/v1/ipam/addresses/bulk-delete",
        json={"ip_ids": [str(in_x_id), str(in_y_id)], "permanent": True},
        headers=on_x,
    )
    assert r.status_code == 200, r.text
    assert await _exists(db_session, in_y_id)
    assert not await _exists(db_session, in_x_id)


async def _expect_unknown(client: AsyncClient, h: dict[str, str], foreign: IPAddress) -> None:
    """Every address write answers a foreign row exactly as it answers an
    unknown id, and the answer carries no address."""
    real, ghost = foreign.id, uuid.uuid4()
    addr = str(foreign.address)
    calls = [
        ("put", "/api/v1/ipam/addresses/{}", {"json": {"description": "x"}}),
        ("delete", "/api/v1/ipam/addresses/{}", {}),
        ("post", "/api/v1/ipam/addresses/{}/aliases", {"json": {"name": "a", "record_type": "A"}}),
        ("delete", "/api/v1/ipam/addresses/{}/aliases/" + str(uuid.uuid4()), {}),
    ]
    for method, path, kw in calls:
        a = await getattr(client, method)(path.format(real), headers=h, **kw)
        b = await getattr(client, method)(path.format(ghost), headers=h, **kw)
        assert (a.status_code, a.json()) == (b.status_code, b.json()), (method, path, a.text)
        # A route's own coarse gate refuses before it looks at the id, so it
        # cannot differ between the two; every other answer is the 404.
        assert a.status_code == 404 or "Permission denied" in a.text, (method, path, a.text)
        assert addr not in a.text, (method, path, a.text)
    for route, body in (
        ("bulk-edit", {"changes": {"description": "x"}}),
        ("bulk-delete", {"permanent": True}),
    ):
        r = await client.post(
            f"/api/v1/ipam/addresses/{route}",
            json={"ip_ids": [str(real), str(ghost)], **body},
            headers=h,
        )
        if r.status_code == 403:  # the delete route's coarse gate, id-independent
            assert "Permission denied" in r.text and addr not in r.text, r.text
            continue
        assert r.status_code == 200, r.text
        got = r.json()
        assert sorted(got["not_found"]) == sorted([str(real), str(ghost)]), r.text
        assert got["skipped"] == [] and addr not in r.text, r.text


@pytest.mark.asyncio
async def test_foreign_address_is_not_found_not_forbidden(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.50")
    mine_id = mine.id
    theirs = await _addr(db_session, y, "10.0.6.50")
    writer = await _user(db_session, _rw(x))
    deleter = await _user(db_session, [*_rw(x), _g("delete", x)])
    await db_session.commit()

    for h in (writer, deleter):
        await _expect_unknown(client, h, theirs)
    r = await client.put(
        f"/api/v1/ipam/addresses/{mine_id}", json={"description": "ok"}, headers=writer
    )
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_reader_of_other_subnet_gets_a_clear_refusal(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    x, y, _o = await _two_subnets(db_session)
    theirs = await _addr(db_session, y, "10.0.6.51")
    theirs_id = theirs.id
    h = await _user(db_session, [*_rw(x), _g("read", y)])
    await db_session.commit()

    r = await client.put(
        f"/api/v1/ipam/addresses/{theirs_id}", json={"description": "no"}, headers=h
    )
    assert r.status_code == 403, r.text
    r = await client.delete(f"/api/v1/ipam/addresses/{theirs_id}", headers=h)
    assert r.status_code == 403, r.text


@pytest.mark.asyncio
async def test_scoped_token_of_one_subnet_owner_finds_no_foreign_address(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """A token bound to the owner's one subnet: an address in a subnet the
    owner cannot see answers as an unknown id. The router-level token check
    looks the id up before the handler, so it must not be the one to say it
    exists (a 403 there against a 404 for an unknown id)."""
    x, y, _o = await _two_subnets(db_session)
    mine = await _addr(db_session, x, "10.0.5.60")
    mine_id = mine.id
    theirs = await _addr(db_session, y, "10.0.6.60")
    grants = [*_rw(x), _g("delete", x)]
    owner = await _make_user(db_session, grants)
    tok = await _token(db_session, owner, grants)

    await _expect_unknown(client, tok, theirs)
    r = await client.put(
        f"/api/v1/ipam/addresses/{mine_id}", json={"description": "tok"}, headers=tok
    )
    assert r.status_code == 200, r.text
