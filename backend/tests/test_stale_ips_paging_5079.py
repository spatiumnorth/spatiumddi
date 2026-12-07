"""Stale-IP report pages each row exactly once (#5079).

Overlapping IP spaces may hold the same address, and with no discovery every
such row has ``last_seen_at`` NULL, so ``(last_seen_at, address)`` ties. The
report is paged by LIMIT/OFFSET, so its ORDER BY must end in a unique column
(``IPAddress.id``) or rows tied across a page boundary repeat and drop.
"""

from __future__ import annotations

import uuid

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.ipam.stale_ips import build_stale_ip_report

N_SPACES = 12
ADDRESSES = [f"198.51.100.{i}" for i in range(10, 14)]


async def _seed_twins(db: AsyncSession) -> set[str]:
    """``N_SPACES`` spaces, each holding the same never-seen addresses."""
    ids: set[str] = set()
    for _ in range(N_SPACES):
        space = IPSpace(name=f"p5079-{uuid.uuid4().hex[:6]}", description="")
        db.add(space)
        await db.flush()
        block = IPBlock(space_id=space.id, network="198.51.100.0/24", name="b")
        db.add(block)
        await db.flush()
        subnet = Subnet(space_id=space.id, block_id=block.id, network="198.51.100.0/24", name="s")
        db.add(subnet)
        await db.flush()
        for addr in ADDRESSES:
            row = IPAddress(subnet_id=subnet.id, address=addr, status="allocated")
            db.add(row)
            await db.flush()
            ids.add(str(row.id))
    return ids


async def test_tied_rows_come_in_id_order(db_session: AsyncSession) -> None:
    ids = await _seed_twins(db_session)
    rep = await build_stale_ip_report(db_session, include_never_seen=True, limit=1000)
    entries = rep["entries"]
    assert {e["id"] for e in entries} == ids
    # Rows sharing (last_seen_at, address) are ordered by their unique id, so
    # the order does not depend on how PostgreSQL happens to sort ties.
    for addr in ADDRESSES:
        tied = [e["id"] for e in entries if e["address"] == addr]
        assert len(tied) == N_SPACES
        assert tied == sorted(tied, key=uuid.UUID), addr


async def test_endpoint_pages_cover_every_row_exactly_once(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    ids = await _seed_twins(db_session)
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Test",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.commit()
    h = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    total = len(ids)
    for size in (5, 7, 11, 13):
        seen: list[str] = []
        for off in range(0, total, size):
            r = await client.get(
                "/api/v1/ipam/reports/stale-ips",
                params={
                    "include_never_seen": "true",
                    "stale_days": 1,
                    "limit": size,
                    "offset": off,
                },
                headers=h,
            )
            assert r.status_code == 200, r.text
            assert r.json()["total"] == total
            seen += [e["id"] for e in r.json()["entries"]]
        assert len(seen) == total, size
        assert set(seen) == ids, size
