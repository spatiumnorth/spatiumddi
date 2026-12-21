"""spatiumddi#5468 / #5469 / #5470 — gaps in the view-aware auto reverse zones
(#5145 / #5146 / #5147): a view move carries the reverse zones of a subnet wider
than one reverse zone, a forward zone served in every view is not left without a
reverse zone in the views a pinned covering zone does not serve, and an address
put in a zone of another view than its subnet's gets a reverse zone there."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSZone
from tests.test_reverse_zone_follow_5145 import _group, _mk_subnet, _space_block, _zone, _zones
from tests.test_subnet_delete_reverse_zone_1066 import _admin_headers


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["none", "outside"])
async def test_view_move_carries_every_reverse_zone_of_a_wide_subnet_5468(
    client: AsyncClient, db_session: AsyncSession, target: str
) -> None:
    headers = await _admin_headers(db_session)
    grp, (inside, outside) = await _group(db_session, views=True)
    fwd = _zone(grp.id, "fw.test.", "forward", inside.id)
    db_session.add(fwd)
    await db_session.flush()
    space, block = await _space_block(db_session, "10.0.0.0/16")
    await db_session.commit()
    await _mk_subnet(
        client,
        headers,
        space,
        block,
        "10.0.40.0/23",
        dns_group_id=str(grp.id),
        dns_zone_id=str(fwd.id),
    )
    names = ["40.0.10.in-addr.arpa.", "41.0.10.in-addr.arpa."]
    for n in names:
        assert [z.view_id for z in await _zones(db_session, n)] == [inside.id]

    outside_id = outside.id
    resp = await client.put(
        f"/api/v1/dns/groups/{grp.id}/zones/{fwd.id}",
        headers=headers,
        json={"view_id": None if target == "none" else str(outside_id)},
    )
    assert resp.status_code == 200, resp.text

    db_session.expire_all()
    for n in names:
        zones = await _zones(db_session, n)
        assert [z.view_id for z in zones] == [None if target == "none" else outside_id]


@pytest.mark.asyncio
async def test_forward_zone_in_every_view_is_not_covered_by_a_one_view_zone_5469(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    grp, (inside, _) = await _group(db_session, views=True)
    fwd = _zone(grp.id, "fv.test.", "forward")  # no view: served in every view
    db_session.add_all([fwd, _zone(grp.id, "0.10.in-addr.arpa.", "reverse", inside.id)])
    await db_session.flush()
    space, block = await _space_block(db_session, "10.0.0.0/16")
    await db_session.commit()

    sid = await _mk_subnet(
        client,
        headers,
        space,
        block,
        "10.0.50.0/24",
        dns_group_id=str(grp.id),
        dns_zone_id=str(fwd.id),
    )
    own = await _zones(db_session, "50.0.10.in-addr.arpa.")
    assert [(str(z.linked_subnet_id), z.view_id) for z in own] == [(sid, None)]


@pytest.mark.asyncio
async def test_address_in_a_zone_of_another_view_gets_its_ptr_there_5470(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    grp, (inside, outside) = await _group(db_session, views=True)
    internal = _zone(grp.id, "int.test.", "forward", inside.id)
    external = _zone(grp.id, "ext.test.", "forward", outside.id)
    db_session.add_all([internal, external])
    await db_session.flush()
    space, block = await _space_block(db_session, "10.0.0.0/16", grp, internal)
    block.dns_additional_zone_ids = [str(external.id)]
    await db_session.commit()
    outside_id, ext_id = outside.id, external.id

    sid = await _mk_subnet(client, headers, space, block, "10.0.10.0/24")  # inherits
    resp = await client.post(
        f"/api/v1/ipam/subnets/{sid}/addresses",
        headers=headers,
        json={"address": "10.0.10.20", "hostname": "www", "dns_zone_id": str(ext_id)},
    )
    assert resp.status_code == 201, resp.text

    zones = {z.view_id: z for z in await _zones(db_session, "10.0.10.in-addr.arpa.")}
    assert set(zones) == {inside.id, outside_id}
    ptrs = (
        await db_session.execute(
            select(DNSRecord.value)
            .where(DNSRecord.zone_id == zones[outside_id].id, DNSRecord.record_type == "PTR")
            .execution_options(populate_existing=True)
        )
    ).scalars()
    assert "www.ext.test." in set(ptrs)
    # One PTR for the address in all, none in the subnet's own-view zone.
    all_ptrs = (
        (
            await db_session.execute(
                select(DNSRecord)
                .where(DNSRecord.record_type == "PTR", DNSRecord.value == "www.ext.test.")
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    assert [r.zone_id for r in all_ptrs] == [zones[outside_id].id]
    assert isinstance(zones[outside_id], DNSZone)


@pytest.mark.asyncio
async def test_view_move_leaves_a_sibling_subnet_in_another_view_alone_5468(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    grp, (inside, outside) = await _group(db_session, views=True)
    fwd = _zone(grp.id, "fw.test.", "forward", inside.id)
    other = _zone(grp.id, "ot.test.", "forward", outside.id)
    db_session.add_all([fwd, other])
    await db_session.flush()
    space, block = await _space_block(db_session, "10.0.0.0/16")
    await db_session.commit()
    kw = {"dns_group_id": str(grp.id)}
    await _mk_subnet(client, headers, space, block, "10.0.40.0/23", dns_zone_id=str(fwd.id), **kw)
    await _mk_subnet(client, headers, space, block, "10.0.42.0/24", dns_zone_id=str(other.id), **kw)
    inside_id, outside_id = inside.id, outside.id
    resp = await client.put(
        f"/api/v1/dns/groups/{grp.id}/zones/{fwd.id}", headers=headers, json={"view_id": None}
    )
    assert resp.status_code == 200, resp.text
    db_session.expire_all()
    for n in ["40.0.10.in-addr.arpa.", "41.0.10.in-addr.arpa."]:
        assert [z.view_id for z in await _zones(db_session, n)] == [None]
    assert [z.view_id for z in await _zones(db_session, "42.0.10.in-addr.arpa.")] == [outside_id]
    assert inside_id


@pytest.mark.asyncio
async def test_no_view_address_zone_over_a_one_view_reverse_zone_is_flagged_5661(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The subnet's reverse zone is pinned to view A (its forward zone is). An
    address put in an additional zone of NO view is served in every view, but
    its PTR is in A's zone only. View A keeps its PTR, nothing is made beside
    A's zone (BIND would see the name twice in A), and the subnet's DNS Sync
    preview says the other views get none."""
    headers = await _admin_headers(db_session)
    grp, (inside, _) = await _group(db_session, views=True)
    pinned = _zone(grp.id, "a.test.", "forward", inside.id)
    shared = _zone(grp.id, "all.test.", "forward")
    db_session.add_all([pinned, shared])
    await db_session.flush()
    space, block = await _space_block(db_session, "10.0.0.0/16")
    block.dns_additional_zone_ids = [str(shared.id)]
    await db_session.commit()
    shared_id, inside_id, inside_name = shared.id, inside.id, inside.name

    sid = await _mk_subnet(
        client,
        headers,
        space,
        block,
        "10.0.60.0/24",
        dns_group_id=str(grp.id),
        dns_zone_id=str(pinned.id),
    )
    resp = await client.get(f"/api/v1/ipam/subnets/{sid}/dns-sync/preview", headers=headers)
    assert resp.json()["reverse_view_gap"] is None  # no address yet

    resp = await client.post(
        f"/api/v1/ipam/subnets/{sid}/addresses",
        headers=headers,
        json={"address": "10.0.60.20", "hostname": "h20", "dns_zone_id": str(shared_id)},
    )
    assert resp.status_code == 201, resp.text

    db_session.expire_all()
    zones = await _zones(db_session, "60.0.10.in-addr.arpa.")
    assert [z.view_id for z in zones] == [inside_id]  # nothing made beside it
    ptrs = (
        (await db_session.execute(select(DNSRecord).where(DNSRecord.record_type == "PTR")))
        .scalars()
        .all()
    )
    assert [r.zone_id for r in ptrs if r.value == "h20.all.test."] == [zones[0].id]

    resp = await client.get(f"/api/v1/ipam/subnets/{sid}/dns-sync/preview", headers=headers)
    gap = resp.json()["reverse_view_gap"]
    assert gap and "60.0.10.in-addr.arpa." in gap and f"view {inside_name}" in gap
