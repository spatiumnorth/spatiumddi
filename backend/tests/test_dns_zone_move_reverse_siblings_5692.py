"""#5692 — Move zone's advice for bound subnets, the reverse zone's own Move,
and Sync DNS after a subnet is re-bound to a group that has no reverse zone."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSServerGroup, DNSZone
from app.models.ipam import Subnet
from tests.test_bound_group_reverse_zone_5052 import ZONE, _env, _group_only_subnet, _preview
from tests.test_dns_zone_move_same_provider_3805 import (  # noqa: F401
    _A,
    _B,
    _setup,
    _token,
)
from tests.test_subnet_delete_reverse_zone_1066 import _admin_headers, _zone_row


async def _preview_move(client: AsyncClient, token: str, zone: DNSZone, dst: DNSServerGroup):
    resp = await client.post(
        f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/move/preview",
        json={"target_group_id": str(dst.id)},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


@pytest.mark.asyncio
async def test_bound_refusal_names_the_way_that_works(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    token = await _token(db_session)
    zone, dst = await _setup(db_session, _A, _B)
    e = await _env(db_session)
    db_session.add(
        Subnet(
            space_id=uuid.UUID(e["s"]),
            block_id=uuid.UUID(e["k"]),
            network="10.77.5.0/24",
            name="n",
            dns_inherit_settings=False,
            dns_group_ids=[str(zone.group_id)],
            dns_zone_id=str(zone.id),
        )
    )
    await db_session.flush()
    pv = await _preview_move(client, token, zone, dst)
    msg = pv["bound_subnets_refusal"]
    assert "reverse zones with Move" in msg and "does not take its PTRs along" in msg


@pytest.mark.asyncio
async def test_reverse_zone_move_warns_when_its_subnet_stays_behind(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    token = await _token(db_session)
    e = await _env(db_session)
    await _group_only_subnet(client, headers, e, "10.77.22.0/24")
    rev = await _zone_row(db_session, e["g"], ZONE)
    assert rev is not None
    _, dst = await _setup(db_session, _A, _B)
    pv = await _preview_move(client, token, rev, dst)
    assert any("reverse zone of IPAM subnet(s) 10.77.22.0/24" in w for w in pv["warnings"])


@pytest.mark.asyncio
async def test_sync_dns_says_where_the_ptrs_stayed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    e = await _env(db_session)
    sid = await _group_only_subnet(client, headers, e, "10.77.22.0/24")
    other = DNSServerGroup(name=f"other-{uuid.uuid4().hex[:6]}")
    db_session.add(other)
    await db_session.flush()
    await db_session.execute(
        update(Subnet).where(Subnet.id == uuid.UUID(sid)).values(dns_group_ids=[str(other.id)])
    )
    await db_session.commit()
    pv = await _preview(client, headers, sid)
    reason = pv["reverse_zone_skipped_reason"]
    assert "No reverse zone covers this subnet" in reason
    assert "exists in DNS group" in reason
