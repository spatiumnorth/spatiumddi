"""#6623 -- a template carve holds New Subnet's no-overlap rule for the space."""

from __future__ import annotations

import ipaddress
import uuid
from datetime import UTC, datetime
from itertools import combinations
from typing import Any

from httpx import AsyncClient, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.ipam import router
from app.models.auth import User
from app.models.ipam import IPAMTemplate, IPBlock, IPSpace, Subnet
from tests.test_ipam_overlap_race_6273 import World, engine, refused, world  # noqa: F401
from tests.test_ipam_template_fields_written_1634 import _headers


async def _space(db: AsyncSession) -> IPSpace:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    return space


async def _template(db: AsyncSession, *prefixes: int) -> IPAMTemplate:
    template = IPAMTemplate(
        name=f"t6623-{uuid.uuid4().hex[:6]}",
        applies_to="block",
        tags={"owner": "template"},
        child_layout={"children": [{"prefix": p} for p in prefixes]},
    )
    db.add(template)
    await db.flush()
    return template


async def _block(
    db: AsyncSession,
    space: IPSpace,
    network: str,
    parent: IPBlock | None = None,
    template: IPAMTemplate | None = None,
) -> IPBlock:
    block = IPBlock(
        space_id=space.id,
        network=network,
        name=network,
        parent_block_id=parent.id if parent else None,
        applied_template_id=template.id if template else None,
    )
    db.add(block)
    await db.flush()
    return block


async def _sub(db: AsyncSession, block: IPBlock, network: str, **cols: object) -> Subnet:
    subnet = Subnet(
        space_id=block.space_id, block_id=block.id, network=network, name=network, **cols
    )
    db.add(subnet)
    await db.flush()
    return subnet


async def _live(db: AsyncSession, space_id: uuid.UUID) -> list[str]:
    rows = await db.scalars(
        select(Subnet.network)
        .where(Subnet.space_id == space_id, Subnet.deleted_at.is_(None))
        .order_by(Subnet.network)
    )
    return [str(n) for n in rows]


def _no_overlap(nets: list[str]) -> bool:
    parsed = [ipaddress.ip_network(n) for n in nets]
    return not any(a.overlaps(b) for a, b in combinations(parsed, 2))


async def _new_block(
    client: AsyncClient,
    h: dict[str, str],
    space_id: uuid.UUID,
    network: str,
    template_id: uuid.UUID,
    parent_id: uuid.UUID | None = None,
) -> Response:
    body = {
        "space_id": str(space_id),
        "network": network,
        "name": "new",
        "template_id": str(template_id),
    }
    if parent_id:
        body["parent_block_id"] = str(parent_id)
    return await client.post("/api/v1/ipam/blocks", headers=h, json=body)


async def _refused_and_nothing_made(
    db: AsyncSession, r: Response, space_id: uuid.UUID, network: str, before: list[str]
) -> None:
    assert r.status_code == 422, r.text
    assert "overlaps existing subnet" in r.json()["detail"]
    # The request's session closes without a commit; do the same here.
    await db.rollback()
    assert await _live(db, space_id) == before
    made = await db.scalars(
        select(IPBlock.id).where(IPBlock.space_id == space_id, IPBlock.network == network)
    )
    assert made.all() == []


async def test_child_block_over_the_parents_subnet(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    space = await _space(db_session)
    parent = await _block(db_session, space, "10.0.0.0/22")
    await _sub(db_session, parent, "10.0.0.0/25")
    template = await _template(db_session, 24)
    await db_session.commit()
    sid, pid, tid = space.id, parent.id, template.id

    r = await _new_block(client, h, sid, "10.0.0.0/23", tid, pid)
    assert "10.0.0.0/24" in r.text and "10.0.0.0/25" in r.text
    await _refused_and_nothing_made(db_session, r, sid, "10.0.0.0/23", ["10.0.0.0/25"])


async def test_child_block_inside_the_parents_subnet(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    space = await _space(db_session)
    parent = await _block(db_session, space, "10.1.0.0/22")
    await _sub(db_session, parent, "10.1.0.0/23")
    template = await _template(db_session, 25)
    await db_session.commit()
    sid, pid, tid = space.id, parent.id, template.id

    r = await _new_block(client, h, sid, "10.1.0.0/24", tid, pid)
    await _refused_and_nothing_made(db_session, r, sid, "10.1.0.0/24", ["10.1.0.0/23"])


async def test_new_block_above_a_block_with_a_subnet(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    space = await _space(db_session)
    lower = await _block(db_session, space, "10.2.0.0/23")
    await _sub(db_session, lower, "10.2.0.0/24")
    template = await _template(db_session, 24)
    await db_session.commit()
    sid, tid = space.id, template.id

    r = await _new_block(client, h, sid, "10.2.0.0/22", tid)
    await _refused_and_nothing_made(db_session, r, sid, "10.2.0.0/22", ["10.2.0.0/24"])


async def test_apply_over_a_child_blocks_subnet(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    space = await _space(db_session)
    block = await _block(db_session, space, "10.3.0.0/22")
    child = await _block(db_session, space, "10.3.0.0/23", parent=block)
    await _sub(db_session, child, "10.3.0.0/24")
    template = await _template(db_session, 24)
    await db_session.commit()
    sid = space.id

    r = await client.post(
        f"/api/v1/ipam/templates/{template.id}/apply",
        headers=h,
        json={"block_id": str(block.id)},
    )
    assert r.status_code == 422, r.text
    assert "10.3.0.0/24" in r.json()["detail"]
    assert await _live(db_session, sid) == ["10.3.0.0/24"]


async def test_reapply_after_a_child_block_took_the_carve_over(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    space = await _space(db_session)
    template = await _template(db_session, 24, 24)
    block = await _block(db_session, space, "10.4.0.0/22", template=template)
    child = await _block(db_session, space, "10.4.0.0/23", parent=block)
    for net in ("10.4.0.0/24", "10.4.1.0/24"):
        await _sub(db_session, child, net, applied_template_id=template.id)
    await db_session.commit()
    sid = space.id
    url = f"/api/v1/ipam/templates/{template.id}/reapply-all"

    r = await client.post(url, headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["instances_processed"] == 1 and r.json()["instances_skipped"] == 0
    assert await _live(db_session, sid) == ["10.4.0.0/24", "10.4.1.0/24"]

    # One more child in the template is carved beside what the child block holds.
    template.child_layout = {"children": [{"prefix": 24}] * 3}
    await db_session.commit()
    r = await client.post(url, headers=h)
    assert r.json()["instances_skipped"] == 0, r.text
    nets = await _live(db_session, sid)
    assert nets == ["10.4.0.0/24", "10.4.1.0/24", "10.4.2.0/24"] and _no_overlap(nets)


async def test_reapply_skips_the_block_in_the_way_and_does_the_others(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    space = await _space(db_session)
    template = await _template(db_session, 24, 24)
    blocked = await _block(db_session, space, "10.5.0.0/22", template=template)
    child = await _block(db_session, space, "10.5.0.0/23", parent=blocked)
    # The first child is free; the second lands on a hand-made subnet.
    await _sub(db_session, child, "10.5.1.0/25")
    await _block(db_session, space, "10.5.4.0/22", template=template)
    await db_session.commit()
    sid, bid = space.id, blocked.id

    r = await client.post(f"/api/v1/ipam/templates/{template.id}/reapply-all", headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["instances_processed"] == 1 and body["instances_skipped"] == 1
    assert body["skipped"][0]["target_id"] == str(bid)
    assert "10.5.1.0/24" in body["skipped"][0]["reason"]
    assert "10.5.1.0/25" in body["skipped"][0]["reason"]
    assert await _live(db_session, sid) == ["10.5.1.0/25", "10.5.4.0/24", "10.5.5.0/24"]
    await db_session.refresh(blocked)
    assert not (blocked.tags or {}).get("owner")


async def test_new_block_adopts_the_templates_own_carve_without_a_second_one(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    space = await _space(db_session)
    template = await _template(db_session, 24)
    parent = await _block(db_session, space, "10.6.0.0/22")
    await _sub(db_session, parent, "10.6.0.0/24", applied_template_id=template.id)
    await db_session.commit()
    sid = space.id

    r = await _new_block(client, h, sid, "10.6.0.0/23", template.id, parent.id)
    assert r.status_code == 201, r.text
    assert await _live(db_session, sid) == ["10.6.0.0/24"]


async def test_ordinary_carve_ignores_the_trash_and_other_spaces(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    other = await _space(db_session)
    await _sub(db_session, await _block(db_session, other, "10.7.0.0/22"), "10.7.0.0/24")
    space = await _space(db_session)
    parent = await _block(db_session, space, "10.7.0.0/16")
    await _sub(db_session, parent, "10.7.0.0/25", deleted_at=datetime.now(UTC))
    template = await _template(db_session, 24, 24)
    await db_session.commit()
    sid = space.id

    r = await _new_block(client, h, sid, "10.7.0.0/22", template.id, parent.id)
    assert r.status_code == 201, r.text
    assert await _live(db_session, sid) == ["10.7.0.0/24", "10.7.1.0/24"]


async def test_ipv6_child_block_over_the_parents_subnet(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    space = await _space(db_session)
    parent = await _block(db_session, space, "fd00:6623::/48")
    await _sub(db_session, parent, "fd00:6623::/72")
    template = await _template(db_session, 64)
    await db_session.commit()
    sid, pid, tid = space.id, parent.id, template.id

    r = await _new_block(client, h, sid, "fd00:6623::/56", tid, pid)
    await _refused_and_nothing_made(db_session, r, sid, "fd00:6623::/56", ["fd00:6623::/72"])


async def test_a_new_block_carve_waits_for_a_create_in_the_parent(
    world: World,  # noqa: F811 — the fixture imported above
) -> None:
    """Sent at one moment: the carve sees the subnet once it is committed."""
    async with AsyncSession(world.engine, expire_on_commit=False) as db:
        template = await _template(db, 24)
        await db.commit()

    async def _new_block(db: AsyncSession, user: User) -> Any:
        body = router.IPBlockCreate(
            space_id=world.space_id,
            network="10.0.0.0/16",
            name="c",
            parent_block_id=world.block_id,
            template_id=template.id,
        )
        return await router.create_block(body, user, db)

    refused(await world.behind(world.create("10.0.0.0/25"), _new_block), 422)
    assert await world.subnets() == ["10.0.0.0/25"]
