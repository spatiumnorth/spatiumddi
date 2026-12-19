"""#5669 end to end through the real endpoints: Split a subnet, delete one
child, and the other child keeps its reverse zones and PTRs."""

from __future__ import annotations

import ipaddress
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPBlock, IPSpace


async def _headers(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="admin",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _ptrs(db: AsyncSession, group_id: str) -> set[str]:
    """Live PTRs of live reverse zones of the group, as 'zone|name'."""
    rows = (
        await db.execute(
            select(DNSZone.name, DNSRecord.name)
            .join(DNSRecord, DNSRecord.zone_id == DNSZone.id)
            .where(
                DNSZone.group_id == uuid.UUID(group_id),
                DNSZone.kind == "reverse",
                DNSRecord.record_type == "PTR",
            )
            .execution_options(populate_existing=True)
        )
    ).all()
    return {f"{z}|{n}" for z, n in rows}


async def _run(
    client: AsyncClient,
    db: AsyncSession,
    block_net: str,
    parent: str,
    prefix: int,
    first_addr: str,
    second_addr: str,
    delete_index: int,
) -> tuple[str, list[str], list[str]]:
    headers = await _headers(db)
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:8]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network=block_net, name="b")
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add_all([block, grp])
    await db.flush()
    fwd = DNSZone(
        group_id=grp.id,
        name="s.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.s.example.",
        admin_email="admin.s.example.",
    )
    db.add(fwd)
    await db.commit()
    gid = str(grp.id)
    resp = await client.post(
        "/api/v1/ipam/subnets",
        headers=headers,
        json={
            "space_id": str(space.id),
            "block_id": str(block.id),
            "network": parent,
            "dns_group_id": gid,
            "dns_zone_id": str(fwd.id),
        },
    )
    assert resp.status_code == 201, resp.text
    sid = resp.json()["id"]
    for i, addr in enumerate((first_addr, second_addr)):
        r = await client.post(
            f"/api/v1/ipam/subnets/{sid}/addresses",
            headers=headers,
            json={"address": addr, "hostname": f"h{i}"},
        )
        assert r.status_code == 201, r.text
    before = await _ptrs(db, gid)
    assert len(before) >= 2
    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/split/commit",
        headers=headers,
        json={"new_prefix_length": prefix, "confirm_cidr": parent},
    )
    assert r.status_code == 200, r.text
    children = sorted(r.json()["children"], key=lambda c: ipaddress.ip_network(c["network"]))
    assert len(children) == 2
    r = await client.delete(f"/api/v1/ipam/subnets/{children[delete_index]['id']}", headers=headers)
    assert r.status_code == 204, r.text
    after = await _ptrs(db, gid)
    return gid, sorted(before), sorted(after)


@pytest.mark.asyncio
@pytest.mark.parametrize("delete_index", [0, 1])
async def test_split_16_to_17s_delete_one_keeps_the_others_ptrs(
    client: AsyncClient, db_session: AsyncSession, delete_index: int
) -> None:
    _, before, after = await _run(
        client,
        db_session,
        "10.80.0.0/16",
        "10.80.0.0/16",
        17,
        "10.80.5.10",
        "10.80.200.10",
        delete_index,
    )
    keep = "10.200" if delete_index == 0 else "10.5"
    assert any(p.endswith(f"|{keep}") for p in after), (before, after)


@pytest.mark.asyncio
@pytest.mark.parametrize("delete_index", [0, 1])
async def test_split_22_to_23s_delete_one_keeps_the_others_ptrs(
    client: AsyncClient, db_session: AsyncSession, delete_index: int
) -> None:
    _, before, after = await _run(
        client,
        db_session,
        "10.81.0.0/16",
        "10.81.40.0/22",
        23,
        "10.81.40.10",
        "10.81.43.10",
        delete_index,
    )
    keep = "43.81.10.in-addr.arpa.|10" if delete_index == 0 else "40.81.10.in-addr.arpa.|10"
    assert keep in after, (before, after)
    gone = "40.81.10.in-addr.arpa.|10" if delete_index == 0 else "43.81.10.in-addr.arpa.|10"
    assert gone not in after


@pytest.mark.asyncio
async def test_split_23_to_24s_delete_second_retires_its_zone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    gid, _, after = await _run(
        client, db_session, "10.82.0.0/16", "10.82.50.0/23", 24, "10.82.50.10", "10.82.51.10", 1
    )
    names = (
        (
            await db_session.execute(
                select(DNSZone.name).where(
                    DNSZone.group_id == uuid.UUID(gid), DNSZone.kind == "reverse"
                )
            )
        )
        .scalars()
        .all()
    )
    assert "51.82.10.in-addr.arpa." not in names
    assert "50.82.10.in-addr.arpa." in names
    assert "50.82.10.in-addr.arpa.|10" in after


@pytest.mark.asyncio
@pytest.mark.parametrize("delete_index", [0, 1])
async def test_split_ipv6_45_to_46s_delete_one_keeps_the_others_ptrs(
    client: AsyncClient, db_session: AsyncSession, delete_index: int
) -> None:
    _, before, after = await _run(
        client,
        db_session,
        "2001:db8::/32",
        "2001:db8::/45",
        46,
        "2001:db8:0:1::10",
        "2001:db8:5:1::10",
        delete_index,
    )
    # /46 halves: the first holds /48 zones 0-3, the second 4-7.
    first_zone = "0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
    fifth = "5.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
    assert any(p.startswith(first_zone) for p in before)
    assert any(p.startswith(fifth) for p in before)
    kept, gone = (fifth, first_zone) if delete_index == 0 else (first_zone, fifth)
    assert any(p.startswith(kept) for p in after), (before, after)
    assert not any(p.startswith(gone) for p in after), (before, after)
