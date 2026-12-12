"""#4724 — a subnet answered by two independent DHCP systems.

Covers the finder (``services.dhcp.dual_served``), the conformity check, the
REST routes (permissioned on subnet read) and the MCP tool. The negative cases
carry the weight: a failover pair is ONE system, and a subnet with a single
system must never be reported.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import Group, Role, User
from app.models.dhcp import (
    DHCPFailoverRelationship,
    DHCPPool,
    DHCPScope,
    DHCPServer,
    DHCPServerGroup,
    DHCPServerScopeState,
)
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.opnsense import OPNsenseRouter
from app.services.conformity.checks import (
    CHECK_REGISTRY,
    STATUS_FAIL,
    STATUS_NOT_APPLICABLE,
    STATUS_PASS,
    STATUS_WARN,
)
from app.services.dhcp.dual_served import (
    KIND_PREFIX_OVERLAP,
    KIND_RANGE_OVERLAP,
    dual_served_findings,
)

CIDR = "10.70.0.0/24"
SID = "10.70.0.0"


async def _subnet(db: AsyncSession, network: str = CIDR) -> Subnet:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.70.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network=network, name="s")
    db.add(subnet)
    await db.flush()
    return subnet


async def _group(
    db: AsyncSession,
    subnet: Subnet,
    *,
    name: str,
    drivers: tuple[str, ...] = ("kea",),
    pool: tuple[str, str] | None = ("10.70.0.10", "10.70.0.100"),
    host_prefix: str | None = None,
    **server_kw: Any,
) -> tuple[DHCPServerGroup, list[DHCPServer], DHCPScope]:
    group = DHCPServerGroup(name=f"{name}-{uuid.uuid4().hex[:4]}", description="")
    db.add(group)
    await db.flush()
    servers = []
    for i, driver in enumerate(drivers):
        s = DHCPServer(
            name=f"{host_prefix or name}{i}-{uuid.uuid4().hex[:4]}",
            driver=driver,
            host=f"{host_prefix or name}{i}.example",
            port=67,
            server_group_id=group.id,
            **server_kw,
        )
        servers.append(s)
    db.add_all(servers)
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, is_active=True)
    db.add(scope)
    await db.flush()
    if pool:
        db.add(DHCPPool(scope_id=scope.id, start_ip=pool[0], end_ip=pool[1], pool_type="dynamic"))
    await db.flush()
    return group, servers, scope


async def _user(
    db: AsyncSession, perms: list[dict] | None = None, superadmin: bool = False
) -> tuple[User, str]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"u-{uuid.uuid4().hex[:8]}@t.io",
        display_name="u",
        hashed_password=hash_password("x"),
        is_superadmin=superadmin,
    )
    user.groups = []
    if perms:
        role = Role(name=f"r-{uuid.uuid4().hex[:8]}", permissions=perms)
        grp = Group(name=f"g-{uuid.uuid4().hex[:8]}")
        grp.roles = [role]
        user.groups = [grp]
        db.add_all([role, grp])
    db.add(user)
    await db.flush()
    return user, create_access_token(str(user.id))


# ── finder ────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_kea_and_windows_groups_with_overlapping_pools_is_range_overlap(
    db_session: AsyncSession,
) -> None:
    subnet = await _subnet(db_session)
    await _group(db_session, subnet, name="kea")
    await _group(
        db_session,
        subnet,
        name="win",
        drivers=("windows_dhcp",),
        pool=("10.70.0.50", "10.70.0.150"),
    )
    (f,) = await dual_served_findings(db_session, subnet_ids=[subnet.id])
    assert f.severity == KIND_RANGE_OVERLAP
    assert {s.system for s in f.sides} == {"kea", "windows_dhcp"}
    assert f.public()["sides"][0]["ranges"][0]["start"].startswith("10.70.0.")


@pytest.mark.asyncio
async def test_disjoint_pools_in_one_subnet_still_warn_as_prefix_overlap(
    db_session: AsyncSession,
) -> None:
    """Two systems on one prefix with non-overlapping pools: still two offers, so
    it is reported, but as the lesser ``prefix_overlap`` — and the conformity
    check says ``warn``, not ``fail``."""
    subnet = await _subnet(db_session)
    await _group(db_session, subnet, name="kea", pool=("10.70.0.10", "10.70.0.50"))
    await _group(
        db_session,
        subnet,
        name="win",
        drivers=("windows_dhcp",),
        pool=("10.70.0.100", "10.70.0.150"),
    )
    (f,) = await dual_served_findings(db_session, subnet_ids=[subnet.id])
    assert f.severity == KIND_PREFIX_OVERLAP
    out = await CHECK_REGISTRY["dhcp_single_system"](
        db_session, target=subnet, target_kind="subnet", args={}, now=datetime.now(UTC)
    )
    assert out.status == STATUS_WARN


@pytest.mark.asyncio
async def test_kea_ha_pair_is_one_system(db_session: AsyncSession) -> None:
    subnet = await _subnet(db_session)
    await _group(db_session, subnet, name="kea", drivers=("kea", "kea"))
    assert await dual_served_findings(db_session, subnet_ids=[subnet.id]) == []
    out = await CHECK_REGISTRY["dhcp_single_system"](
        db_session, target=subnet, target_kind="subnet", args={}, now=datetime.now(UTC)
    )
    assert out.status == STATUS_PASS


@pytest.mark.asyncio
async def test_windows_failover_pair_in_separate_groups_is_one_system(
    db_session: AsyncSession,
) -> None:
    subnet = await _subnet(db_session)
    now = datetime.now(UTC)
    _, (w1,), _ = await _group(
        db_session, subnet, name="wina", drivers=("windows_dhcp",), scopes_observed_at=now
    )
    _, (w2,), _ = await _group(
        db_session, subnet, name="winb", drivers=("windows_dhcp",), scopes_observed_at=now
    )
    for srv, partner in ((w1, w2), (w2, w1)):
        db_session.add(
            DHCPFailoverRelationship(
                server_id=srv.id,
                name="pair",
                partner_server=partner.host,
                mode="LoadBalance",
                scope_ids=[SID],
            )
        )
    await db_session.flush()
    assert await dual_served_findings(db_session, subnet_ids=[subnet.id]) == []


@pytest.mark.asyncio
async def test_windows_groups_without_a_relationship_are_two_systems(
    db_session: AsyncSession,
) -> None:
    subnet = await _subnet(db_session)
    now = datetime.now(UTC)
    await _group(db_session, subnet, name="wina", drivers=("windows_dhcp",), scopes_observed_at=now)
    await _group(db_session, subnet, name="winb", drivers=("windows_dhcp",), scopes_observed_at=now)
    (f,) = await dual_served_findings(db_session, subnet_ids=[subnet.id])
    assert len(f.sides) == 2


@pytest.mark.asyncio
async def test_windows_scope_without_a_dhcp_scope_row_counts(db_session: AsyncSession) -> None:
    """A Windows server reporting the scope that IPAM never adopted for its group."""
    subnet = await _subnet(db_session)
    await _group(db_session, subnet, name="kea")
    group = DHCPServerGroup(name=f"orphan-{uuid.uuid4().hex[:4]}", description="")
    db_session.add(group)
    await db_session.flush()
    srv = DHCPServer(
        name=f"w-{uuid.uuid4().hex[:4]}",
        driver="windows_dhcp",
        host="w.example",
        port=67,
        server_group_id=group.id,
        scopes_observed_at=datetime.now(UTC),
    )
    db_session.add(srv)
    await db_session.flush()
    db_session.add(
        DHCPServerScopeState(
            server_id=srv.id,
            scope_cidr=CIDR,
            is_active=True,
            start_ip="10.70.0.20",
            end_ip="10.70.0.30",
            exclusions=[],
        )
    )
    await db_session.flush()
    (f,) = await dual_served_findings(db_session, subnet_ids=[subnet.id])
    assert f.severity == KIND_RANGE_OVERLAP
    assert {s.kind for s in f.sides} == {"group_scope", "windows_scope"}


@pytest.mark.asyncio
async def test_stale_windows_observation_is_ignored(db_session: AsyncSession) -> None:
    subnet = await _subnet(db_session)
    await _group(db_session, subnet, name="kea")
    group = DHCPServerGroup(name=f"o-{uuid.uuid4().hex[:4]}", description="")
    db_session.add(group)
    await db_session.flush()
    srv = DHCPServer(
        name=f"w-{uuid.uuid4().hex[:4]}",
        driver="windows_dhcp",
        host="w.example",
        port=67,
        server_group_id=group.id,
        scopes_observed_at=None,
    )
    db_session.add(srv)
    await db_session.flush()
    db_session.add(
        DHCPServerScopeState(server_id=srv.id, scope_cidr=CIDR, is_active=True, exclusions=[])
    )
    await db_session.flush()
    assert await dual_served_findings(db_session, subnet_ids=[subnet.id]) == []


async def _firewall_lease(
    db: AsyncSession,
    subnet: Subnet,
    addr: str,
    description: str = "OPNsense DHCPv4 lease (active)",
) -> OPNsenseRouter:
    fw = OPNsenseRouter(
        name=f"opn-{uuid.uuid4().hex[:4]}",
        host="fw.example",
        api_key="k",
        api_secret_encrypted=b"x",
        ipam_space_id=subnet.space_id,
        last_synced_at=datetime.now(UTC),
    )
    db.add(fw)
    await db.flush()
    db.add(
        IPAddress(
            subnet_id=subnet.id,
            address=addr,
            status="dhcp",
            description=description,
            opnsense_router_id=fw.id,
        )
    )
    await db.flush()
    return fw


@pytest.mark.asyncio
async def test_firewall_lease_inside_a_pool_is_range_overlap_outside_is_prefix(
    db_session: AsyncSession,
) -> None:
    inside = await _subnet(db_session)
    await _group(db_session, inside, name="kea")
    await _firewall_lease(db_session, inside, "10.70.0.60")
    (f,) = await dual_served_findings(db_session, subnet_ids=[inside.id])
    assert f.severity == KIND_RANGE_OVERLAP
    fw_side = next(s for s in f.sides if s.kind == "firewall_leases")
    assert fw_side.system == "opnsense" and fw_side.inferred

    outside = await _subnet(db_session)
    await _group(db_session, outside, name="kea2")
    await _firewall_lease(db_session, outside, "10.70.0.200")
    (f2,) = await dual_served_findings(db_session, subnet_ids=[outside.id])
    assert f2.severity == KIND_PREFIX_OVERLAP


@pytest.mark.asyncio
async def test_firewall_alone_or_inactive_or_deleted_scope_is_not_reported(
    db_session: AsyncSession,
) -> None:
    alone = await _subnet(db_session)
    await _firewall_lease(db_session, alone, "10.70.0.60")
    assert await dual_served_findings(db_session, subnet_ids=[alone.id]) == []

    sub = await _subnet(db_session)
    await _group(db_session, sub, name="kea")
    _, _, scope = await _group(db_session, sub, name="off", drivers=("windows_dhcp",))
    scope.is_active = False
    await db_session.flush()
    assert await dual_served_findings(db_session, subnet_ids=[sub.id]) == []

    scope.is_active = True
    scope.deleted_at = datetime.now(UTC)
    await db_session.flush()
    assert await dual_served_findings(db_session, subnet_ids=[sub.id]) == []


@pytest.mark.asyncio
async def test_check_fails_on_overlap_and_is_pass_when_single(db_session: AsyncSession) -> None:
    subnet = await _subnet(db_session)
    await _group(db_session, subnet, name="kea")
    ok = await CHECK_REGISTRY["dhcp_single_system"](
        db_session, target=subnet, target_kind="subnet", args={}, now=datetime.now(UTC)
    )
    assert ok.status == STATUS_PASS
    await _group(db_session, subnet, name="win", drivers=("windows_dhcp",))
    bad = await CHECK_REGISTRY["dhcp_single_system"](
        db_session, target=subnet, target_kind="subnet", args={}, now=datetime.now(UTC)
    )
    assert bad.status == STATUS_FAIL
    na = await CHECK_REGISTRY["dhcp_single_system"](
        db_session, target=None, target_kind="subnet", args={}, now=datetime.now(UTC)
    )
    assert na.status == STATUS_NOT_APPLICABLE


# ── REST + MCP ────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_routes_list_filter_paginate_and_scope_by_subnet_read(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    s1 = await _subnet(db_session, "10.70.0.0/24")
    s2 = await _subnet(db_session, "10.70.1.0/24")
    for s, pool in ((s1, ("10.70.0.10", "10.70.0.50")), (s2, ("10.70.1.10", "10.70.1.50"))):
        await _group(db_session, s, name="k", pool=pool)
    await _group(
        db_session, s1, name="w", drivers=("windows_dhcp",), pool=("10.70.0.40", "10.70.0.90")
    )
    await _group(
        db_session, s2, name="w", drivers=("windows_dhcp",), pool=("10.70.1.100", "10.70.1.120")
    )
    _, admin = await _user(db_session, superadmin=True)
    _, scoped = await _user(
        db_session, [{"action": "read", "resource_type": "subnet", "resource_id": str(s1.id)}]
    )
    _, nobody = await _user(db_session, [{"action": "read", "resource_type": "dns_zone"}])
    await db_session.commit()

    h = {"Authorization": f"Bearer {admin}"}
    r = await client.get("/api/v1/dhcp/dual-served-subnets", headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 2
    assert body["items"][0]["severity"] == "range_overlap"  # worst first
    r = await client.get("/api/v1/dhcp/dual-served-subnets?severity=prefix_overlap", headers=h)
    assert [i["subnet_id"] for i in r.json()["items"]] == [str(s2.id)]
    r = await client.get("/api/v1/dhcp/dual-served-subnets?limit=1&offset=1", headers=h)
    assert r.json()["total"] == 2 and len(r.json()["items"]) == 1
    assert (
        await client.get("/api/v1/dhcp/dual-served-subnets?limit=0", headers=h)
    ).status_code == 422
    assert (
        await client.get("/api/v1/dhcp/dual-served-subnets?limit=501", headers=h)
    ).status_code == 422

    sh = {"Authorization": f"Bearer {scoped}"}
    r = await client.get("/api/v1/dhcp/dual-served-subnets", headers=sh)
    assert [i["subnet_id"] for i in r.json()["items"]] == [str(s1.id)]
    assert (
        await client.get(f"/api/v1/dhcp/subnets/{s1.id}/dual-served", headers=sh)
    ).status_code == 200
    assert (
        await client.get(f"/api/v1/dhcp/subnets/{s2.id}/dual-served", headers=sh)
    ).status_code == 403

    nh = {"Authorization": f"Bearer {nobody}"}
    assert (await client.get("/api/v1/dhcp/dual-served-subnets", headers=nh)).status_code == 403
    assert (
        await client.get(f"/api/v1/dhcp/subnets/{s1.id}/dual-served", headers=nh)
    ).status_code == 403


@pytest.mark.asyncio
async def test_subnet_route_is_null_for_a_single_system(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    s = await _subnet(db_session)
    await _group(db_session, s, name="kea", drivers=("kea", "kea"))
    _, admin = await _user(db_session, superadmin=True)
    await db_session.commit()
    r = await client.get(
        f"/api/v1/dhcp/subnets/{s.id}/dual-served", headers={"Authorization": f"Bearer {admin}"}
    )
    assert r.status_code == 200 and r.json() is None


@pytest.mark.asyncio
async def test_mcp_tool_lists_findings_and_respects_subnet_read(
    db_session: AsyncSession,
) -> None:
    from app.services.ai.tools.dhcp import (
        FindDHCPDualServedSubnetsArgs,
        find_dhcp_dual_served_subnets,
    )

    s1 = await _subnet(db_session, "10.70.0.0/24")
    s2 = await _subnet(db_session, "10.70.1.0/24")
    for s in (s1, s2):
        await _group(db_session, s, name="k")
        await _group(db_session, s, name="w", drivers=("windows_dhcp",))
    admin, _ = await _user(db_session, superadmin=True)
    scoped, _ = await _user(
        db_session, [{"action": "read", "resource_type": "subnet", "resource_id": str(s1.id)}]
    )
    await db_session.refresh(scoped, ["groups"])
    args = FindDHCPDualServedSubnetsArgs()
    assert len(await find_dhcp_dual_served_subnets(db_session, admin, args)) == 2
    rows = await find_dhcp_dual_served_subnets(db_session, scoped, args)
    assert [r["subnet_id"] for r in rows] == [str(s1.id)]


@pytest.mark.asyncio
async def test_disabled_stale_or_expired_firewall_leases_do_not_warn(
    db_session: AsyncSession,
) -> None:
    from datetime import timedelta

    sub = await _subnet(db_session)
    await _group(db_session, sub, name="kea")
    fw = await _firewall_lease(db_session, sub, "10.70.0.60")
    assert len(await dual_served_findings(db_session, subnet_ids=[sub.id])) == 1

    fw.enabled = False
    await db_session.flush()
    assert await dual_served_findings(db_session, subnet_ids=[sub.id]) == []

    fw.enabled = True
    fw.last_synced_at = datetime.now(UTC) - timedelta(days=3)
    await db_session.flush()
    assert await dual_served_findings(db_session, subnet_ids=[sub.id]) == []

    fw.last_synced_at = None
    await db_session.flush()
    assert await dual_served_findings(db_session, subnet_ids=[sub.id]) == []

    fw.last_synced_at = datetime.now(UTC)
    fw.mirror_dhcp_leases = False
    await db_session.flush()
    assert await dual_served_findings(db_session, subnet_ids=[sub.id]) == []

    expired = await _subnet(db_session)
    await _group(db_session, expired, name="kea-x")
    await _firewall_lease(db_session, expired, "10.70.0.61", "OPNsense DHCPv4 lease (expired)")
    assert await dual_served_findings(db_session, subnet_ids=[expired.id]) == []
