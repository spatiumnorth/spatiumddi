"""Values Kea refuses the WHOLE configuration for are refused at save, and left
out of the bundle when an older release stored them (#6542, #6543, #6544,
#6554). The limits were measured with ``kea-dhcp4 -t`` / ``kea-dhcp6 -t`` 3.2.1.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dhcp import (
    DHCPClientClass,
    DHCPPool,
    DHCPPXEArchMatch,
    DHCPPXEProfile,
    DHCPScope,
    DHCPServer,
    DHCPServerGroup,
)
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services.dhcp import agent_bundle
from app.services.dhcp.config_bundle import build_config_bundle

V6 = "2001:db8:f192:8000::/64"


async def _headers(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Test",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _subnet(db: AsyncSession, network: str) -> Subnet:
    space = IPSpace(name=f"s-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network=network, name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network=network, name="s")
    db.add(subnet)
    await db.commit()
    return subnet


async def _group(db: AsyncSession, **kwargs: Any) -> DHCPServerGroup:
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", **kwargs)
    db.add(group)
    await db.commit()
    return group


async def _scope(
    db: AsyncSession, group: DHCPServerGroup, network: str, **kwargs: Any
) -> DHCPScope:
    subnet = await _subnet(db, network)
    scope = DHCPScope(
        group_id=group.id,
        subnet_id=subnet.id,
        name="scope",
        address_family="ipv6" if ":" in network else "ipv4",
        **kwargs,
    )
    db.add(scope)
    await db.commit()
    return scope


async def _bundle(db: AsyncSession, group: DHCPServerGroup) -> Any:
    server = DHCPServer(
        name=f"k-{uuid.uuid4().hex[:6]}",
        driver="kea",
        host="192.0.2.1",
        port=67,
        server_group_id=group.id,
    )
    db.add(server)
    await db.commit()
    server_id = server.id
    db.expunge_all()
    server = (await db.execute(select(DHCPServer).where(DHCPServer.id == server_id))).scalar_one()
    return await build_config_bundle(db, server)


# ── #6542: prefix delegation pools ──────────────────────────────────


@pytest.mark.asyncio
async def test_delegation_pools_kea_refuses_are_refused_at_save(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)
    scope = await _scope(db_session, await _group(db_session), V6)
    url = f"/api/v1/dhcp/scopes/{scope.id}/pools"

    async def post(body: dict) -> Any:
        return await client.post(url, json=body, headers=headers)

    def pd(prefix: str, length: int = 56, **kw: Any) -> dict:
        return {"pool_type": "pd", "pd_prefix": prefix, "delegated_length": length, **kw}

    lan = {"start_ip": "2001:db8:f192:8000::100", "end_ip": "2001:db8:f192:8000::1ff"}
    assert (await post(lan)).status_code == 201
    assert (await post(pd("2001:db8:f192:9000::/52"))).status_code == 201
    r = await post(pd("2001:db8:f192:9000::/52", 60))
    assert r.status_code == 409 and "overlaps prefix delegation pool" in r.text, r.text
    r = await post(pd("2001:db8:f192:8000::/52"))
    assert r.status_code == 409 and "overlaps address pool" in r.text, r.text
    r = await post(
        pd("2001:db8:f192:b000::/52", excluded_prefix="2001:db8:f192:bfff::/64"),
    )
    assert r.status_code == 422 and "first delegated prefix" in r.text, r.text
    ok = await post(pd("2001:db8:f192:b000::/52", excluded_prefix="2001:db8:f192:b0ff::/64"))
    assert ok.status_code == 201, ok.text
    # An address range over a delegation pool, too.
    assert (await post(pd("2001:db8:f192:8000::8000:0/112", 120))).status_code == 201
    r = await post(
        {"start_ip": "2001:db8:f192:8000::8000:10", "end_ip": "2001:db8:f192:8000::8000:20"}
    )
    assert r.status_code == 409 and "prefix delegation pool" in r.text, r.text


@pytest.mark.asyncio
async def test_stored_delegation_pools_are_left_out_and_still_renamed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)
    group = await _group(db_session)
    scope = await _scope(db_session, group, V6)
    old = datetime.now(UTC) - timedelta(days=1)
    pools = [
        DHCPPool(
            scope_id=scope.id,
            name=name,
            pool_type="pd",
            start_ip=prefix,
            end_ip=prefix,
            pd_prefix=f"{prefix}/52",
            delegated_length=length,
            excluded_prefix=excluded,
            created_at=old + timedelta(minutes=i),
        )
        for i, (name, prefix, length, excluded) in enumerate(
            [
                ("first", "2001:db8:f192:9000::", 56, None),
                ("twice", "2001:db8:f192:9000::", 60, None),
                ("excl", "2001:db8:f192:b000::", 56, "2001:db8:f192:bfff::/64"),
            ]
        )
    ]
    db_session.add_all(pools)
    await db_session.commit()
    ids = [p.id for p in pools]
    bundle = await _bundle(db_session, group)
    (rendered,) = bundle.scopes
    assert [(p.pd_prefix, p.delegated_length) for p in rendered.pools] == [
        ("2001:db8:f192:9000::/52", 56)
    ]
    for pool_id in ids[1:]:
        r = await client.put(
            f"/api/v1/dhcp/pools/{pool_id}", json={"name": "renamed"}, headers=headers
        )
        assert r.status_code == 200, r.text


# ── #6543: single values ────────────────────────────────────────────


@pytest.mark.asyncio
async def test_single_values_kea_refuses_are_refused_at_save(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)
    group = await _group(db_session)
    scope = await _scope(db_session, group, "10.72.0.0/24")
    classes = f"/api/v1/dhcp/server-groups/{group.id}/client-classes"

    for url, body, word in [
        (f"/api/v1/dhcp/scopes/{scope.id}", {"lease_cache_threshold": 1}, "below 1"),
        (f"/api/v1/dhcp/server-groups/{group.id}", {"lease_cache_threshold": 1}, "below 1"),
    ]:
        r = await client.put(url, json=body, headers=headers)
        assert r.status_code == 422 and word in r.text, r.text
    for body, word in [
        ({"name": ""}, "name is required"),
        ({"name": "x", "match_expression": "(option[60].hex == 'badge'"}, "parentheses"),
        ({"name": "x", "match_expression": 'option[60].text == "a"'}, "double quote"),
    ]:
        r = await client.post(classes, json=body, headers=headers)
        assert r.status_code == 422 and word in r.text, r.text
    r = await client.post(
        classes,
        json={"name": "ok", "match_expression": "option[60].text == '('"},
        headers=headers,
    )
    assert r.status_code == 201, r.text

    def profile(boot: str) -> dict:
        return {
            "name": uuid.uuid4().hex[:8],
            "next_server": "192.0.2.10",
            "matches": [{"boot_filename": boot}],
        }

    pxe = f"/api/v1/dhcp/server-groups/{group.id}/pxe-profiles"
    r = await client.post(pxe, json=profile("x" * 128), headers=headers)
    assert r.status_code == 422 and "at most 127 bytes" in r.text, r.text
    # Bytes, not characters.
    r = await client.post(pxe, json=profile("é" * 64), headers=headers)
    assert r.status_code == 422, r.text
    r = await client.post(pxe, json=profile("x" * 127), headers=headers)
    assert r.status_code == 201, r.text


@pytest.mark.asyncio
async def test_stored_values_are_left_out_and_do_not_block_other_edits(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)
    group = await _group(db_session, lease_cache_threshold=1.0)
    scope = await _scope(db_session, group, "10.73.0.0/24", lease_cache_threshold=1.0)
    profile = DHCPPXEProfile(
        group_id=group.id,
        name="pxe",
        next_server="tftp.example.net",
        matches=[DHCPPXEArchMatch(boot_filename="x" * 140)],
    )
    db_session.add(profile)
    await db_session.flush()
    scope.pxe_profile_id = profile.id
    db_session.add_all(
        [
            DHCPClientClass(group_id=group.id, name="", match_expression=""),
            DHCPClientClass(group_id=group.id, name="open", match_expression="(pkt4.mac"),
            DHCPClientClass(group_id=group.id, name="fine", match_expression=""),
        ]
    )
    await db_session.commit()
    scope_id, group_id, profile_id = scope.id, group.id, profile.id

    bundle = await _bundle(db_session, group)
    assert bundle.lease_cache_threshold == 0.0
    assert bundle.scopes[0].lease_cache_threshold is None
    assert [c.name for c in bundle.client_classes] == ["fine"]
    (pxe,) = bundle.pxe_classes
    assert (pxe.next_server, pxe.boot_file_name) == ("", "")

    # The dialogs send stored values back on an unrelated Save.
    for url, body in [
        (f"/api/v1/dhcp/scopes/{scope_id}", {"name": "n", "lease_cache_threshold": 1}),
        (
            f"/api/v1/dhcp/server-groups/{group_id}",
            {"description": "d", "lease_cache_threshold": 1},
        ),
        (
            f"/api/v1/dhcp/pxe-profiles/{profile_id}",
            {"description": "d", "next_server": "tftp.example.net"},
        ),
    ]:
        r = await client.put(url, json=body, headers=headers)
        assert r.status_code == 200, r.text


# ── #6554: a host name as next-server ───────────────────────────────


@pytest.mark.asyncio
async def test_a_host_name_as_next_server_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)
    group = await _group(db_session)
    r = await client.post(
        f"/api/v1/dhcp/server-groups/{group.id}/pxe-profiles",
        json={"name": "p", "next_server": "tftp.example.net"},
        headers=headers,
    )
    assert r.status_code == 422 and "IPv4 address" in r.text, r.text


# ── #6544: class order ──────────────────────────────────────────────


@pytest.mark.asyncio
async def test_classes_are_sent_after_the_classes_they_name(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)
    group = await _group(db_session)
    url = f"/api/v1/dhcp/server-groups/{group.id}/client-classes"
    made: dict[str, str] = {}
    for name in ("guests", "staff"):
        r = await client.post(url, json={"name": name}, headers=headers)
        made[name] = r.json()["id"]
    r = await client.put(
        f"/api/v1/dhcp/client-classes/{made['guests']}",
        json={"match_expression": "not member('staff') and member('KNOWN')"},
        headers=headers,
    )
    assert r.status_code == 200, r.text
    bundle = await _bundle(db_session, group)
    assert [c.name for c in bundle.client_classes] == ["staff", "guests"]

    for body, word in [
        ({"match_expression": "member('guests')"}, "circle"),
        ({"match_expression": "member('staff')"}, "its own class"),
        ({"match_expression": "member('nosuch')"}, "does not exist"),
        ({"match_expression": "member('DROP')"}, "does not exist"),
    ]:
        r = await client.put(
            f"/api/v1/dhcp/client-classes/{made['staff']}", json=body, headers=headers
        )
        assert r.status_code == 422 and word in r.text, r.text
    r = await client.put(
        f"/api/v1/dhcp/client-classes/{made['staff']}",
        json={"address_family": "ipv6"},
        headers=headers,
    )
    assert r.status_code == 409, r.text
    r = await client.post(
        f"/api/v1/dhcp/server-groups/{group.id}/device-policies",
        json={"name": "p", "match_override": "member('nosuch')"},
        headers=headers,
    )
    assert r.status_code == 422, r.text


@pytest.mark.asyncio
async def test_stored_circles_and_unknown_names_are_left_out(db_session: AsyncSession) -> None:
    group = await _group(db_session)
    db_session.add_all(
        [
            DHCPClientClass(group_id=group.id, name="a", match_expression="member('b')"),
            DHCPClientClass(group_id=group.id, name="b", match_expression="member('a')"),
            DHCPClientClass(group_id=group.id, name="c", match_expression="member('gone')"),
            DHCPClientClass(
                group_id=group.id, name="d", match_expression="member('VENDOR_CLASS_x')"
            ),
        ]
    )
    await db_session.commit()
    bundle = await _bundle(db_session, group)
    assert [c.name for c in bundle.client_classes] == ["d"]


def test_the_renderer_revision_moved() -> None:
    assert agent_bundle.RENDERER_REVISION >= 8
