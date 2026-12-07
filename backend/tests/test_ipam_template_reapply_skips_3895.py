"""#3895 -- reapply-all names each skipped instance and leaves it as it was."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPAMTemplate, IPBlock, IPSpace, Subnet
from tests.test_ipam_template_fields_written_1634 import _headers


@pytest.mark.asyncio
async def test_block_skipped_for_overlap_keeps_its_fields_and_says_why(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    hdr = await _headers(db_session)
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db_session.add(space)
    await db_session.flush()
    block = IPBlock(space_id=space.id, network="10.46.0.0/16", name="b", tags={"owner": "operator"})
    db_session.add(block)
    await db_session.flush()
    db_session.add(Subnet(space_id=space.id, block_id=block.id, network="10.46.0.0/25", name="s"))
    template = IPAMTemplate(
        name=f"t-{uuid.uuid4().hex[:6]}",
        applies_to="block",
        tags={"owner": "template"},
        child_layout={"children": [{"prefix": 26, "name_template": "{name}"}]},
    )
    db_session.add(template)
    await db_session.flush()
    block.applied_template_id = template.id
    await db_session.commit()

    resp = await client.post(f"/api/v1/ipam/templates/{template.id}/reapply-all", headers=hdr)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["instances_processed"] == 0 and body["instances_skipped"] == 1
    assert body["skipped"][0]["target_id"] == str(block.id)
    assert body["skipped"][0]["network"] == "10.46.0.0/16"
    assert "overlaps" in body["skipped"][0]["reason"]

    got = await client.get(f"/api/v1/ipam/blocks/{block.id}", headers=hdr)
    assert got.json()["tags"] == {"owner": "operator"}


async def _template_with_blocks(
    db: AsyncSession, n: int, **template_fields: object
) -> tuple[IPAMTemplate, list[IPBlock]]:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    template = IPAMTemplate(
        name=f"t-{uuid.uuid4().hex[:6]}",
        applies_to="block",
        tags={"owner": "template"},
        **template_fields,
    )
    db.add(template)
    await db.flush()
    blocks = [
        IPBlock(
            space_id=space.id,
            network=f"10.{i // 256}.{i % 256}.0/24",
            name=f"b{i}",
            tags={"owner": "old"},
            applied_template_id=template.id,
        )
        for i in range(n)
    ]
    db.add_all(blocks)
    await db.commit()
    return template, blocks


async def _stale(db: AsyncSession) -> int:
    return int(
        await db.scalar(
            select(func.count()).select_from(IPBlock).where(IPBlock.tags["owner"].astext == "old")
        )
        or 0
    )


@pytest.mark.asyncio
async def test_rerun_reaches_the_instances_a_capped_run_left_5106(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """201 instances: the first run stamps 200 and says one is left, the
    second stamps that one and says none is left. Before #5106 both runs
    took the same unordered list and answered 200 of 201, cap reached."""
    hdr = await _headers(db_session)
    template, _ = await _template_with_blocks(
        db_session,
        201,
        custom_fields={"site": "x"},
        ddns_enabled=True,
        ddns_ttl=300,
        dns_zone_id="zone-a",
        dns_additional_zone_ids=["zone-b"],
    )
    url = f"/api/v1/ipam/templates/{template.id}/reapply-all"

    first = await client.post(url, headers=hdr)
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["instances_total"] == 201
    assert body["instances_processed"] == 200
    assert body.get("instances_remaining") == 1
    assert body.get("cap_reached") is True
    assert await _stale(db_session) == 1

    second = await client.post(url, headers=hdr)
    assert second.status_code == 200, second.text
    body = second.json()
    assert body["instances_processed"] == 201
    assert body.get("instances_remaining") == 0
    assert body.get("cap_reached") is False
    assert await _stale(db_session) == 0

    # A third run over instances that all match changes nothing and says so.
    third = (await client.post(url, headers=hdr)).json()
    assert third["instances_processed"] == 201 and third["cap_reached"] is False


@pytest.mark.asyncio
async def test_skipped_instances_do_not_stall_the_rest_5106(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """An instance that cannot be stamped is retried and skipped on every
    run; it must not use up the cap, or 200 of them would stop the rest
    from ever being reached."""
    hdr = await _headers(db_session)
    template, blocks = await _template_with_blocks(
        db_session, 202, child_layout={"children": [{"prefix": 25}]}
    )
    # The first block (10.0.0.0/24 sorts first) holds a subnet the layout's
    # /25 overlaps, so its carve is refused on every run.
    db_session.add(
        Subnet(
            space_id=blocks[0].space_id,
            block_id=blocks[0].id,
            network="10.0.0.0/26",
            name="s",
        )
    )
    await db_session.commit()
    url = f"/api/v1/ipam/templates/{template.id}/reapply-all"

    first = (await client.post(url, headers=hdr)).json()
    assert first["instances_skipped"] == 1
    assert first["instances_processed"] == 200
    assert first.get("instances_remaining") == 1

    second = (await client.post(url, headers=hdr)).json()
    assert second["instances_skipped"] == 1
    assert second["instances_processed"] == 201
    assert second.get("instances_remaining") == 0 and second["cap_reached"] is False
    assert await _stale(db_session) == 1  # only the refused block
