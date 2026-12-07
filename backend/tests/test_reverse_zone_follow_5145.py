"""spatiumddi#5145 / #5146 / #5147 — a subnet's auto reverse zone sits where its
PTRs go: in the view of its effective (inherited) forward zone, never inside a
wider reverse zone its group already holds, and it follows its forward zone when
Edit Zone moves that zone to another view."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSServerGroup, DNSView, DNSZone
from app.models.ipam import IPBlock, IPSpace
from tests.test_subnet_delete_reverse_zone_1066 import _admin_headers


def _zone(
    gid: uuid.UUID,
    name: str,
    kind: str,
    view_id: uuid.UUID | None = None,
    zone_type: str = "primary",
) -> DNSZone:
    return DNSZone(
        group_id=gid,
        view_id=view_id,
        name=name,
        zone_type=zone_type,
        kind=kind,
        primary_ns="ns1.x.",
        admin_email="a.x.",
        masters=["192.0.2.53"] if zone_type in {"secondary", "stub"} else [],
        forwarders=["192.0.2.53"] if zone_type == "forward" else [],
    )


async def _group(db: AsyncSession, views: bool = False) -> tuple[DNSServerGroup, list[DNSView]]:
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    vs = []
    if views:
        vs = [DNSView(group_id=grp.id, name="inside"), DNSView(group_id=grp.id, name="outside")]
        db.add_all(vs)
        await db.flush()
    return grp, vs


async def _space_block(
    db: AsyncSession,
    net: str,
    grp: DNSServerGroup | None = None,
    fwd: DNSZone | None = None,
) -> tuple[IPSpace, IPBlock]:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:8]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network=net, name="b")
    if grp is not None:
        block.dns_inherit_settings = False
        block.dns_group_ids = [str(grp.id)]
        block.dns_zone_id = str(fwd.id) if fwd else None
    db.add(block)
    await db.flush()
    return space, block


async def _mk_subnet(
    client: AsyncClient, headers: dict, space: IPSpace, block: IPBlock, net: str, **extra: str
) -> str:
    resp = await client.post(
        "/api/v1/ipam/subnets",
        headers=headers,
        json={"space_id": str(space.id), "block_id": str(block.id), "network": net, **extra},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


async def _zones(db: AsyncSession, name: str) -> list[DNSZone]:
    return list((await db.execute(select(DNSZone).where(DNSZone.name == name))).scalars().all())


@pytest.mark.asyncio
async def test_inheriting_subnet_gets_reverse_zone_in_forward_zones_view_5145(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    grp, (inside, outside) = await _group(db_session, views=True)
    rev = "11.11.10.in-addr.arpa."
    fwd = _zone(grp.id, "fa.test.", "forward", inside.id)
    db_session.add_all([fwd, _zone(grp.id, rev, "reverse", outside.id)])
    await db_session.flush()
    space, block = await _space_block(db_session, "10.11.0.0/16", grp, fwd)
    await db_session.commit()

    sid = await _mk_subnet(client, headers, space, block, "10.11.11.0/24")  # inherits

    by_view = {z.view_id: z for z in await _zones(db_session, rev)}
    assert set(by_view) == {outside.id, inside.id}
    assert str(by_view[inside.id].linked_subnet_id) == sid


@pytest.mark.asyncio
async def test_subnet_makes_no_zone_inside_a_covering_forwarder_5146(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    grp, _ = await _group(db_session)
    fwd = _zone(grp.id, "fd.test.", "forward")
    db_session.add_all([fwd, _zone(grp.id, "5.10.in-addr.arpa.", "reverse", None, "forward")])
    await db_session.flush()
    space, block = await _space_block(db_session, "10.5.0.0/16")
    await db_session.commit()

    await _mk_subnet(
        client,
        headers,
        space,
        block,
        "10.5.16.0/24",
        dns_group_id=str(grp.id),
        dns_zone_id=str(fwd.id),
    )

    assert await _zones(db_session, "16.5.10.in-addr.arpa.") == []


@pytest.mark.asyncio
async def test_subnet_makes_no_zone_inside_a_wider_primary_5146(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    grp, _ = await _group(db_session)
    fwd = _zone(grp.id, "fe.test.", "forward")
    wide = _zone(grp.id, "5.10.in-addr.arpa.", "reverse")
    db_session.add_all([fwd, wide])
    await db_session.flush()
    space, block = await _space_block(db_session, "10.5.0.0/16")
    await db_session.commit()

    await _mk_subnet(
        client,
        headers,
        space,
        block,
        "10.5.20.0/24",
        dns_group_id=str(grp.id),
        dns_zone_id=str(fwd.id),
    )
    assert await _zones(db_session, "20.5.10.in-addr.arpa.") == []

    # A subnet in a group with no covering zone still gets its own (control).
    grp2, _ = await _group(db_session)
    fwd2 = _zone(grp2.id, "ff.test.", "forward")
    db_session.add(fwd2)
    await db_session.commit()
    await _mk_subnet(
        client,
        headers,
        space,
        block,
        "10.5.30.0/24",
        dns_group_id=str(grp2.id),
        dns_zone_id=str(fwd2.id),
    )
    assert len(await _zones(db_session, "30.5.10.in-addr.arpa.")) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["none", "outside"])
async def test_edit_zone_view_move_carries_reverse_zones_5147(
    client: AsyncClient, db_session: AsyncSession, target: str
) -> None:
    headers = await _admin_headers(db_session)
    grp, (inside, outside) = await _group(db_session, views=True)
    fwd = _zone(grp.id, "fm.test.", "forward", inside.id)
    db_session.add(fwd)
    await db_session.flush()
    space, block = await _space_block(db_session, "10.11.0.0/16")
    await db_session.commit()
    await _mk_subnet(
        client,
        headers,
        space,
        block,
        "10.11.40.0/24",
        dns_group_id=str(grp.id),
        dns_zone_id=str(fwd.id),
    )
    rev = "40.11.10.in-addr.arpa."
    assert [z.view_id for z in await _zones(db_session, rev)] == [inside.id]

    outside_id = outside.id
    new_view = None if target == "none" else str(outside_id)
    resp = await client.put(
        f"/api/v1/dns/groups/{grp.id}/zones/{fwd.id}",
        headers=headers,
        json={"view_id": new_view},
    )
    assert resp.status_code == 200, resp.text

    db_session.expire_all()
    zones = await _zones(db_session, rev)
    assert len(zones) == 1
    assert zones[0].view_id == (None if target == "none" else outside_id)
    from app.models.audit import AuditLog

    audit = (
        (
            await db_session.execute(
                select(AuditLog).where(
                    AuditLog.resource_type == "dns_zone",
                    AuditLog.resource_id == str(zones[0].id),
                    AuditLog.action == "update",
                )
            )
        )
        .scalars()
        .all()
    )
    assert [a.changed_fields for a in audit] == [["view_id"]]


async def _shared_setup(
    client: AsyncClient, db_session: AsyncSession, headers: dict, first: str
) -> tuple[DNSServerGroup, DNSView, DNSView, DNSZone, DNSZone]:
    """Two forward zones pinned to ``inside``, each bound to one /25 of the same
    /24, so both subnets write their PTRs into ONE aggregated reverse zone
    (linked to whichever subnet was made ``first``)."""
    grp, (inside, outside) = await _group(db_session, views=True)
    f1 = _zone(grp.id, "f1.test.", "forward", inside.id)
    f2 = _zone(grp.id, "f2.test.", "forward", inside.id)
    db_session.add_all([f1, f2])
    await db_session.flush()
    space, block = await _space_block(db_session, "10.11.0.0/16")
    await db_session.commit()
    order = [("10.11.40.0/25", f1), ("10.11.40.128/25", f2)]
    if first == "f2":
        order.reverse()
    for net, fz in order:
        await _mk_subnet(
            client, headers, space, block, net, dns_group_id=str(grp.id), dns_zone_id=str(fz.id)
        )
    assert [z.view_id for z in await _zones(db_session, "40.11.10.in-addr.arpa.")] == [inside.id]
    return grp, inside, outside, f1, f2


@pytest.mark.asyncio
@pytest.mark.parametrize("first", ["f1", "f2"])
async def test_view_move_refused_while_a_shared_reverse_zone_serves_another_forward_zone_5147(
    client: AsyncClient, db_session: AsyncSession, first: str
) -> None:
    """The reverse zone is shared with a subnet of ANOTHER forward zone that
    stays in ``inside``: carrying it to ``outside`` would take that subnet's
    PTRs out of the view serving its names, and leaving it would strand the
    moved zone's PTRs. The move is refused in words, naming the zone, and
    nothing moves."""
    headers = await _admin_headers(db_session)
    grp, inside, outside, f1, _ = await _shared_setup(client, db_session, headers, first)
    inside_id, outside_id, f1_id = inside.id, outside.id, f1.id

    resp = await client.put(
        f"/api/v1/dns/groups/{grp.id}/zones/{f1_id}",
        headers=headers,
        json={"view_id": str(outside_id)},
    )
    assert resp.status_code == 409, resp.text
    assert "40.11.10.in-addr.arpa" in resp.json()["detail"]
    assert "f2.test" in resp.json()["detail"]
    db_session.expire_all()
    assert (await db_session.get(DNSZone, f1_id)).view_id == inside_id
    assert [z.view_id for z in await _zones(db_session, "40.11.10.in-addr.arpa.")] == [inside_id]


@pytest.mark.asyncio
@pytest.mark.parametrize("first", ["f1", "f2"])
async def test_move_to_no_view_unpins_a_shared_reverse_zone_5147(
    client: AsyncClient, db_session: AsyncSession, first: str
) -> None:
    """To no view the shared zone is unpinned whichever subnet it is linked to:
    served in every view, it still serves the other forward zone's view."""
    headers = await _admin_headers(db_session)
    grp, _, _, f1, _ = await _shared_setup(client, db_session, headers, first)

    resp = await client.put(
        f"/api/v1/dns/groups/{grp.id}/zones/{f1.id}", headers=headers, json={"view_id": None}
    )
    assert resp.status_code == 200, resp.text
    db_session.expire_all()
    assert [z.view_id for z in await _zones(db_session, "40.11.10.in-addr.arpa.")] == [None]


@pytest.mark.asyncio
async def test_ptrs_go_into_a_covering_primary_served_in_every_view_5146(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A wider primary pinned to no view is served in the forward zone's view
    too, so it owns the subnet's names there: no /24 is made, and the PTRs IPAM
    writes (the gateway's at create, the host's on allocate) land in the /16,
    which the Sync DNS preview reports as the subnet's reverse zone, in sync."""
    from app.models.dns import DNSRecord

    headers = await _admin_headers(db_session)
    grp, (inside, _) = await _group(db_session, views=True)
    fwd = _zone(grp.id, "fg.test.", "forward", inside.id)
    wide = _zone(grp.id, "5.10.in-addr.arpa.", "reverse")
    db_session.add_all([fwd, wide])
    await db_session.flush()
    wide_id = wide.id
    space, block = await _space_block(db_session, "10.5.0.0/16")
    await db_session.commit()

    sid = await _mk_subnet(
        client,
        headers,
        space,
        block,
        "10.5.20.0/24",
        dns_group_id=str(grp.id),
        dns_zone_id=str(fwd.id),
    )
    resp = await client.post(
        f"/api/v1/ipam/subnets/{sid}/addresses",
        headers=headers,
        json={"address": "10.5.20.10", "hostname": "h20"},
    )
    assert resp.status_code == 201, resp.text

    assert await _zones(db_session, "20.5.10.in-addr.arpa.") == []
    ptrs = (
        await db_session.execute(
            select(DNSRecord.name, DNSRecord.value)
            .where(DNSRecord.zone_id == wide_id, DNSRecord.record_type == "PTR")
            .execution_options(populate_existing=True)
        )
    ).all()
    assert ("10.20", "h20.fg.test.") in {(str(n), str(v)) for n, v in ptrs}
    report = (
        await client.get(f"/api/v1/ipam/subnets/{sid}/dns-sync/preview", headers=headers)
    ).json()
    assert report["reverse_zone_id"] == str(wide_id)
    assert (report["missing"], report["mismatched"], report["stale"]) == ([], [], [])


@pytest.mark.asyncio
async def test_view_move_onto_a_reverse_zone_already_there_is_refused_whole_5147(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """``outside`` already holds a zone of the subnet's reverse name: carrying
    the auto zone there would render the name twice in one view. The move is
    refused (409) naming the zone, and neither zone moves."""
    headers = await _admin_headers(db_session)
    grp, (inside, outside) = await _group(db_session, views=True)
    rev = "40.11.10.in-addr.arpa."
    fwd = _zone(grp.id, "fm.test.", "forward", inside.id)
    db_session.add_all([fwd, _zone(grp.id, rev, "reverse", outside.id)])
    await db_session.flush()
    fwd_id, inside_id, outside_id = fwd.id, inside.id, outside.id
    space, block = await _space_block(db_session, "10.11.0.0/16")
    await db_session.commit()
    await _mk_subnet(
        client,
        headers,
        space,
        block,
        "10.11.40.0/24",
        dns_group_id=str(grp.id),
        dns_zone_id=str(fwd_id),
    )
    assert sorted(str(z.view_id) for z in await _zones(db_session, rev)) == sorted(
        [str(inside_id), str(outside_id)]
    )

    resp = await client.put(
        f"/api/v1/dns/groups/{grp.id}/zones/{fwd_id}",
        headers=headers,
        json={"view_id": str(outside_id)},
    )
    assert resp.status_code == 409, resp.text
    assert "40.11.10.in-addr.arpa" in str(resp.json()["detail"])
    db_session.expire_all()
    assert (await db_session.get(DNSZone, fwd_id)).view_id == inside_id
    assert sorted(str(z.view_id) for z in await _zones(db_session, rev)) == sorted(
        [str(inside_id), str(outside_id)]
    )


@pytest.mark.asyncio
async def test_move_to_no_view_beside_another_views_zone_of_the_name_is_refused_5147(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Unpinned, the auto zone would render in ``outside`` too, beside the zone
    of its name ``outside`` already holds: refused, naming the zone."""
    headers = await _admin_headers(db_session)
    grp, (inside, outside) = await _group(db_session, views=True)
    rev = "40.11.10.in-addr.arpa."
    fwd = _zone(grp.id, "fm.test.", "forward", inside.id)
    db_session.add_all([fwd, _zone(grp.id, rev, "reverse", outside.id)])
    await db_session.flush()
    fwd_id, inside_id = fwd.id, inside.id
    space, block = await _space_block(db_session, "10.11.0.0/16")
    await db_session.commit()
    await _mk_subnet(
        client,
        headers,
        space,
        block,
        "10.11.40.0/24",
        dns_group_id=str(grp.id),
        dns_zone_id=str(fwd_id),
    )

    resp = await client.put(
        f"/api/v1/dns/groups/{grp.id}/zones/{fwd_id}", headers=headers, json={"view_id": None}
    )
    assert resp.status_code == 409, resp.text
    assert "40.11.10.in-addr.arpa" in str(resp.json()["detail"])
    db_session.expire_all()
    assert (await db_session.get(DNSZone, fwd_id)).view_id == inside_id


@pytest.mark.asyncio
async def test_preview_names_the_covering_forwarder_that_owns_the_names_5146(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """With no zone made inside the covering forwarder, the Sync DNS preview
    says which zone owns the subnet's reverse names and why no PTR is written,
    rather than that no reverse zone covers the subnet."""
    headers = await _admin_headers(db_session)
    grp, _ = await _group(db_session)
    fwd = _zone(grp.id, "fd.test.", "forward")
    db_session.add_all([fwd, _zone(grp.id, "5.10.in-addr.arpa.", "reverse", None, "forward")])
    await db_session.flush()
    space, block = await _space_block(db_session, "10.5.0.0/16")
    await db_session.commit()
    sid = await _mk_subnet(
        client,
        headers,
        space,
        block,
        "10.5.16.0/24",
        dns_group_id=str(grp.id),
        dns_zone_id=str(fwd.id),
    )
    report = (
        await client.get(f"/api/v1/ipam/subnets/{sid}/dns-sync/preview", headers=headers)
    ).json()
    assert report["reverse_zone_id"] is None
    reason = report["reverse_zone_skipped_reason"]
    assert "5.10.in-addr.arpa" in reason and "conditional forwarder" in reason, reason
