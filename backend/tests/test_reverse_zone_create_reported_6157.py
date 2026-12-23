"""#6157 — a reverse zone SpatiumDDI could not create on an agentless server is
reported: on the request that needed it, on the zone and in Sync DNS.

It was a log line only. The fake provider and the IPAM setup are the #1932
ones.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import DNSZone
from app.services.dns.record_ops import apply_pending_agentless_ops
from tests.test_dns_auto_zone_agentless_1932 import (  # noqa: F401 — fixture
    REV,
    _FakeTechnitium,
    _setup,
    provider,
)

NEXT = "8.55.10.in-addr.arpa."


async def _headers(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="t",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def test_create_subnet_says_the_reverse_zone_is_not_on_the_server(
    client: AsyncClient,
    db_session: AsyncSession,
    provider: type[_FakeTechnitium],  # noqa: F811
) -> None:
    seeded, grp = await _setup(db_session, agentless=True)
    headers = await _headers(db_session)
    provider.fail_zone_create = True

    res = await client.post(
        "/api/v1/ipam/subnets",
        headers=headers,
        json={
            "space_id": str(seeded.space_id),
            "block_id": str(seeded.block_id),
            "network": "10.55.8.0/24",
            "name": "n",
            "dns_inherit_settings": False,
            "dns_group_ids": [str(grp.id)],
        },
    )

    # The subnet itself is created.
    assert res.status_code == 201, res.text
    [warning] = res.json()["warnings"]
    assert NEXT in warning
    assert "503 provider unavailable" in warning
    server_name = warning.split("(", 1)[1].split(":", 1)[0]
    assert server_name

    zone = (await db_session.execute(select(DNSZone).where(DNSZone.name == NEXT))).scalar_one()
    detail = await client.get(f"/api/v1/dns/groups/{grp.id}/zones/{zone.id}", headers=headers)
    assert "503 provider unavailable" in detail.json()["provider_create_warning"]

    subnet_id = res.json()["id"]
    zone_id, group_id = zone.id, grp.id
    for path in ("preview", "summary"):
        sync = await client.get(
            f"/api/v1/ipam/subnets/{subnet_id}/dns-sync/{path}", headers=headers
        )
        assert sync.status_code == 200, sync.text
        assert any(NEXT in w for w in sync.json()["zone_warnings"]), path
    block = await client.get(
        f"/api/v1/ipam/blocks/{seeded.block_id}/dns-sync/preview", headers=headers
    )
    assert any(NEXT in w for w in block.json()["zone_warnings"])

    # The retry that succeeds takes the warning away everywhere.
    provider.fail_zone_create = False
    await apply_pending_agentless_ops(db_session, now=datetime.now(UTC) + timedelta(hours=1))
    # The test client shares this session; the sweep wrote through its own.
    db_session.expire_all()
    detail = await client.get(f"/api/v1/dns/groups/{group_id}/zones/{zone_id}", headers=headers)
    assert detail.json()["provider_create_warning"] is None
    sync = await client.get(f"/api/v1/ipam/subnets/{subnet_id}/dns-sync/preview", headers=headers)
    assert sync.json()["zone_warnings"] == []


async def test_a_zone_that_was_created_adds_no_warning(
    client: AsyncClient,
    db_session: AsyncSession,
    provider: type[_FakeTechnitium],  # noqa: F811
) -> None:
    seeded, grp = await _setup(db_session, agentless=True)
    headers = await _headers(db_session)

    res = await client.post(
        "/api/v1/ipam/subnets",
        headers=headers,
        json={
            "space_id": str(seeded.space_id),
            "block_id": str(seeded.block_id),
            "network": "10.55.8.0/24",
            "name": "n",
            "dns_inherit_settings": False,
            "dns_group_ids": [str(grp.id)],
        },
    )

    assert res.status_code == 201, res.text
    assert res.json()["warnings"] == []
    assert NEXT in provider.zones


async def test_backfill_reports_it(
    client: AsyncClient,
    db_session: AsyncSession,
    provider: type[_FakeTechnitium],  # noqa: F811
) -> None:
    seeded, _grp = await _setup(db_session, agentless=True)
    await db_session.commit()
    headers = await _headers(db_session)
    provider.fail_zone_create = True

    res = await client.post(
        f"/api/v1/ipam/subnets/{seeded.id}/reverse-zones/backfill", headers=headers
    )

    assert res.status_code == 200, res.text
    assert [c["zone"] for c in res.json()["created"]] == [REV]
    assert any("503 provider unavailable" in w for w in res.json()["warnings"])

    # Asked again, the zone is not "created" twice but is still not there.
    again = await client.post(
        f"/api/v1/ipam/subnets/{seeded.id}/reverse-zones/backfill", headers=headers
    )
    assert again.json()["created"] == []
    assert any(REV in w for w in again.json()["warnings"])
