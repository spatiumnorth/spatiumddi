"""#5692 — Move zone's advice for bound subnets, the reverse zone's own Move,
and Sync DNS after a subnet is re-bound to a group that has no reverse zone."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSServer, DNSServerGroup, DNSZone
from app.models.ipam import IPBlock, IPSpace, Subnet
from tests.test_bound_group_reverse_zone_5052 import ZONE, _env, _group_only_subnet, _preview
from tests.test_dns_zone_move_same_provider_3805 import (  # noqa: F401
    _A,
    _B,
    _setup,
    _token,
)
from tests.test_subnet_delete_reverse_zone_1066 import _admin_headers, _zone_row


class _Noop:
    def __getattr__(self, name: str):
        async def _f(*a, **k):
            return True

        return _f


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
    # The counts-only summary says it too, for Sync All (#5927).
    r = await client.get(f"/api/v1/ipam/subnets/{sid}/dns-sync/summary", headers=headers)
    assert r.json()["reverse_zone_skipped_reason"] == reason


async def _commit_move(client: AsyncClient, token: str, zone: DNSZone, dst: DNSServerGroup):
    return await client.post(
        f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/move/commit",
        json={
            "target_group_id": str(dst.id),
            "confirmation_zone_name": zone.name,
            "acknowledgements": [],
        },
        headers={"Authorization": f"Bearer {token}"},
    )


async def _zones_named(db: AsyncSession, name: str) -> list[DNSZone]:
    stmt = select(DNSZone).where(DNSZone.name == name).execution_options(populate_existing=True)
    return list((await db.execute(stmt)).scalars().all())


@pytest.mark.asyncio
async def test_documented_route_ends_with_ptrs_in_new_group_and_in_sync(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refused -> rebind elsewhere -> move the reverse zone -> move the forward
    zone -> bind back: PTRs are in the new group, Sync DNS is in sync, and no
    second reverse zone appears (#5692)."""
    monkeypatch.setattr("app.drivers.dns.get_driver", lambda name: _Noop())
    headers = await _admin_headers(db_session)
    token = await _token(db_session)
    # Agent-managed BIND9 groups: Route 53 groups opt out of reverse zones.
    src = DNSServerGroup(name=f"src-{uuid.uuid4().hex[:6]}")
    dst = DNSServerGroup(name=f"dst-{uuid.uuid4().hex[:6]}")
    db_session.add_all([src, dst])
    await db_session.flush()
    for g in (src, dst):
        db_session.add(
            DNSServer(
                group_id=g.id,
                name=f"ns-{g.name}",
                driver="bind9",
                host="h",
                port=53,
                roles=["authoritative"],
                status="active",
            )
        )
    fwd = DNSZone(group_id=src.id, name="corp.example.test.", zone_type="primary", kind="forward")
    db_session.add(fwd)
    await db_session.flush()
    src_id = fwd.group_id
    parking = DNSZone(group_id=src_id, name="parking.example.test.", zone_type="primary")
    db_session.add(parking)
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:8]}", description="")
    db_session.add(space)
    await db_session.flush()
    block = IPBlock(space_id=space.id, network="10.77.0.0/16", name="b")
    db_session.add(block)
    await db_session.commit()

    resp = await client.post(
        "/api/v1/ipam/subnets",
        headers=headers,
        json={
            "space_id": str(space.id),
            "block_id": str(block.id),
            "network": "10.77.22.0/24",
            "dns_group_id": str(src_id),
            "dns_zone_id": str(fwd.id),
        },
    )
    assert resp.status_code == 201, resp.text
    sid = resp.json()["id"]
    resp = await client.post(
        f"/api/v1/ipam/subnets/{sid}/addresses",
        headers=headers,
        json={
            "address": "10.77.22.11",
            "hostname": "h11",
            "status": "allocated",
            "dns_zone_id": str(fwd.id),
        },
    )
    assert resp.status_code == 201, resp.text
    rev = await _zone_row(db_session, str(src_id), ZONE)
    assert rev is not None

    # 1. refused, and the text names the way.
    pv = await _preview_move(client, token, fwd, dst)
    assert pv["bound_subnets_refusal"]

    async def put_subnet(**body: object) -> None:
        r = await client.put(f"/api/v1/ipam/subnets/{sid}", headers=headers, json=body)
        assert r.status_code == 200, r.text

    # 2. rebind to the other zone of A.
    await put_subnet(dns_zone_id=str(parking.id))
    # 3. move the reverse zone, then the forward zone.
    r = await _commit_move(client, token, rev, dst)
    assert r.status_code == 200, r.text
    r = await _commit_move(client, token, fwd, dst)
    assert r.status_code == 200, r.text
    # 4. bind back to the forward zone, now in the new group.
    await put_subnet(dns_group_ids=[str(dst.id)], dns_zone_id=str(fwd.id))

    sync = await _preview(client, headers, sid)
    assert not sync["missing"] and not sync["mismatched"] and not sync["stale"], sync
    assert sync["reverse_zone_skipped_reason"] is None
    # 5. the next address does not make a second reverse zone.
    resp = await client.post(
        f"/api/v1/ipam/subnets/{sid}/addresses",
        headers=headers,
        json={
            "address": "10.77.22.12",
            "hostname": "h12",
            "status": "allocated",
            "dns_zone_id": str(fwd.id),
        },
    )
    assert resp.status_code == 201, resp.text
    zones = await _zones_named(db_session, ZONE)
    assert [(z.id, z.group_id) for z in zones] == [(rev.id, dst.id)]


@pytest.mark.asyncio
async def test_reverse_zone_move_is_quiet_when_the_subnet_is_bound_to_the_target(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    token = await _token(db_session)
    e = await _env(db_session)
    sid = await _group_only_subnet(client, headers, e, "10.77.22.0/24")
    rev = await _zone_row(db_session, e["g"], ZONE)
    assert rev is not None
    _, dst = await _setup(db_session, _A, _B)
    await db_session.execute(
        update(Subnet)
        .where(Subnet.id == uuid.UUID(sid))
        .values(dns_group_ids=[e["g"], str(dst.id)])
    )
    await db_session.commit()
    pv = await _preview_move(client, token, rev, dst)
    assert not any("reverse zone of IPAM subnet" in w for w in pv["warnings"])


@pytest.mark.asyncio
async def test_sync_dns_ignores_a_trashed_reverse_zone_elsewhere(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    e = await _env(db_session)
    sid = await _group_only_subnet(client, headers, e, "10.77.22.0/24")
    other = DNSServerGroup(name=f"other-{uuid.uuid4().hex[:6]}")
    db_session.add(other)
    await db_session.flush()
    rev = await _zone_row(db_session, e["g"], ZONE)
    assert rev is not None
    rev.deleted_at = datetime.now(UTC)
    await db_session.execute(
        update(Subnet).where(Subnet.id == uuid.UUID(sid)).values(dns_group_ids=[str(other.id)])
    )
    await db_session.commit()
    pv = await _preview(client, headers, sid)
    assert "exists in DNS group" not in (pv["reverse_zone_skipped_reason"] or "")
