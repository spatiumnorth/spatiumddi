"""spatiumddi#5670 — through the real Split endpoint: the children after the
first keep their PTRs in the wide reverse zone the Split handed to child one."""

from __future__ import annotations

import ipaddress
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord, DNSZone
from tests.test_reverse_zone_follow_5145 import _group, _mk_subnet, _space_block, _zone
from tests.test_subnet_delete_reverse_zone_1066 import _admin_headers


async def _reverse(db: AsyncSession) -> dict[str, DNSZone]:
    rows = await db.execute(
        select(DNSZone).where(DNSZone.kind == "reverse").execution_options(populate_existing=True)
    )
    return {z.name: z for z in rows.scalars()}


async def _ptrs(db: AsyncSession, zone_id: uuid.UUID) -> set[tuple[str, str]]:
    rows = await db.execute(
        select(DNSRecord.name, DNSRecord.value)
        .where(DNSRecord.zone_id == zone_id, DNSRecord.record_type == "PTR")
        .execution_options(populate_existing=True)
    )
    return {(str(n), str(v)) for n, v in rows.all()}


CASES = [
    ("10.0.0.0/15", "10.0.0.0/16", 17, "10.0.200.10", "10.0.130.10"),
    ("10.0.0.0/15", "10.0.0.0/16", 18, "10.0.200.10", "10.0.130.10"),
    (
        "fd00::/32",
        "fd00:0:1::/48",
        49,
        "fd00:0:1:8000::10",
        "fd00:0:1:8001::10",
    ),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("block_net,net,new_prefix,early,late", CASES)
async def test_split_then_allocate_in_later_child_5670(
    client: AsyncClient,
    db_session: AsyncSession,
    block_net: str,
    net: str,
    new_prefix: int,
    early: str,
    late: str,
) -> None:
    headers = await _admin_headers(db_session)
    grp, _ = await _group(db_session)
    fwd = _zone(grp.id, "sp.test.", "forward")
    db_session.add(fwd)
    await db_session.flush()
    space, block = await _space_block(db_session, block_net, grp, fwd)
    await db_session.commit()
    sid = await _mk_subnet(client, headers, space, block, net)

    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/addresses",
        headers=headers,
        json={"address": early, "hostname": "early"},
    )
    assert r.status_code == 201, r.text
    before = await _reverse(db_session)
    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/split/commit",
        headers=headers,
        json={"new_prefix_length": new_prefix, "confirm_cidr": net},
    )
    assert r.status_code == 200, r.text
    children = r.json()["children"]
    # one session serves test and app here: a real next request starts clean
    db_session.expire_all()
    # the child holding `late`
    target = next(
        c for c in children if ipaddress.ip_address(late) in ipaddress.ip_network(c["network"])
    )
    r = await client.post(
        f"/api/v1/ipam/subnets/{target['id']}/addresses",
        headers=headers,
        json={"address": late, "hostname": "late"},
    )
    assert r.status_code == 201, r.text
    after = await _reverse(db_session)
    # no zone made inside the wide one ...
    assert set(after) == set(before), sorted(set(after) ^ set(before))
    # ... and both addresses' PTRs, the earlier one included, answer from it.
    (zone,) = after.values()
    names = {
        n for n, v in await _ptrs(db_session, zone.id) if v in {"early.sp.test.", "late.sp.test."}
    }
    assert len(names) == 2


@pytest.mark.asyncio
async def test_trashed_sibling_does_not_cover_5670(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A sibling in the Trash is not a live owner: its wide zone does not stand
    in for the next child's own zones (the rule #5146 had, unchanged)."""
    from datetime import UTC, datetime

    from app.models.ipam import Subnet
    from app.services.dns.reverse_zone import ensure_reverse_zones_for_subnet
    from tests.test_split_sibling_reverse_zone_5670 import _fixture

    grp, first, second = await _fixture(client, db_session, False)
    for z in (await db_session.execute(select(DNSZone).where(DNSZone.kind == "reverse"))).scalars():
        await db_session.delete(z)
    wide = _zone(grp.id, "0.10.in-addr.arpa.", "reverse")
    wide.is_auto_generated = True
    wide.linked_subnet_id = uuid.UUID(first)
    db_session.add(wide)
    gone = await db_session.get(Subnet, uuid.UUID(first))
    assert gone is not None
    gone.deleted_at = datetime.now(UTC)
    await db_session.commit()
    db_session.expire_all()
    sub = await db_session.get(Subnet, uuid.UUID(second))
    assert sub is not None
    await ensure_reverse_zones_for_subnet(db_session, sub, None)
    await db_session.commit()
    assert len(await _reverse(db_session)) == 129
