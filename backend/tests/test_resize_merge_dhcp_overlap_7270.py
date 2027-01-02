"""Resize and Merge do not widen a subnet over another DHCP scope of the group (#7270).

A Kea server serves an address once, so of two overlapping active scopes of one
server group the bundle ships the older and leaves the other out. New Scope
refuses that state (#844); so do Resize and Merge, whichever IP space the other
scope is in.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPServerGroup
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services.dhcp.scope_overlap import resize_overlap_refusals
from app.services.tenancy import set_session_scope
from tests._tenancy_helpers import bearer, make_side, make_user


async def _headers(db: AsyncSession) -> dict[str, str]:
    user = await make_user(db, superadmin=True)
    await db.commit()
    return bearer(user)


async def _group(db: AsyncSession) -> DHCPServerGroup:
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    return group


async def _space(db: AsyncSession, block: str = "10.242.64.0/18") -> tuple[IPSpace, IPBlock]:
    space = IPSpace(name=f"s-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    row = IPBlock(space_id=space.id, network=block, name="b")
    db.add(row)
    await db.flush()
    return space, row


async def _subnet(
    db: AsyncSession,
    where: tuple[IPSpace, IPBlock],
    network: str,
    group: DHCPServerGroup | None = None,
    **scope: object,
) -> Subnet:
    """A subnet, with a scope in ``group`` when one is given."""
    space, block = where
    subnet = Subnet(space_id=space.id, block_id=block.id, network=network, name=network)
    db.add(subnet)
    await db.flush()
    if group is not None:
        family = "ipv6" if ":" in network else "ipv4"
        db.add(
            DHCPScope(
                group_id=group.id,
                subnet_id=subnet.id,
                name=f"scope {network}",
                address_family=family,
                **scope,
            )
        )
        await db.flush()
    return subnet


async def _resize(
    client: AsyncClient, headers: dict[str, str], subnet: Subnet, cidr: str
) -> tuple[list[dict], int, str]:
    """(preview conflicts, commit status, commit body)."""
    url = f"/api/v1/ipam/subnets/{subnet.id}/resize"
    preview = await client.post(f"{url}/preview", headers=headers, json={"new_cidr": cidr})
    assert preview.status_code == 200, preview.text
    commit = await client.post(url, headers=headers, json={"new_cidr": cidr})
    return preview.json()["conflicts"], commit.status_code, commit.text


async def _merge(
    client: AsyncClient, headers: dict[str, str], a: Subnet, b: Subnet, cidr: str
) -> tuple[list[dict], int, str]:
    url = f"/api/v1/ipam/subnets/{a.id}/merge"
    body = {"sibling_subnet_ids": [str(b.id)]}
    preview = await client.post(f"{url}/preview", headers=headers, json=body)
    assert preview.status_code == 200, preview.text
    commit = await client.post(
        f"{url}/commit", headers=headers, json={**body, "confirm_cidr": cidr}
    )
    return preview.json()["conflicts"], commit.status_code, commit.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("block", "mine", "theirs", "wider"),
    [
        ("10.242.64.0/18", "10.242.64.0/24", "10.242.65.0/24", "10.242.64.0/23"),
        ("fd00:7270::/48", "fd00:7270::/64", "fd00:7270:0:1::/64", "fd00:7270::/63"),
    ],
    ids=["ipv4", "ipv6"],
)
@pytest.mark.parametrize("older", ["mine", "theirs"])
async def test_resize_over_another_spaces_scope_is_refused(
    client: AsyncClient,
    db_session: AsyncSession,
    block: str,
    mine: str,
    theirs: str,
    wider: str,
    older: str,
) -> None:
    db = db_session
    headers = await _headers(db)
    group = await _group(db)
    a, b = await _space(db, block), await _space(db, block)
    early, late = datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 2, 1, tzinfo=UTC)
    subnet = await _subnet(db, a, mine, group, created_at=early if older == "mine" else late)
    await _subnet(db, b, theirs, group, created_at=late if older == "mine" else early)
    await db.commit()
    group_name, space_name = group.name, b[0].name

    conflicts, status, text = await _resize(client, headers, subnet, wider)

    [conflict] = conflicts
    assert conflict["type"] == "dhcp_scope_overlap"
    for word in (theirs, group_name, space_name, "Deactivate or delete"):
        assert word in conflict["detail"]
    assert status == 409, text
    assert theirs in text and group_name in text
    await db.refresh(subnet)
    assert str(subnet.network) == mine


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "why", ["other_group", "other_inactive", "other_trashed", "own_inactive", "side_by_side"]
)
async def test_resize_that_keeps_both_scopes_served_goes_through(
    client: AsyncClient, db_session: AsyncSession, why: str
) -> None:
    db = db_session
    headers = await _headers(db)
    group = await _group(db)
    a, b = await _space(db), await _space(db)
    subnet = await _subnet(db, a, "10.242.64.0/24", group, is_active=why != "own_inactive")
    theirs: dict[str, object] = {}
    if why == "other_inactive":
        theirs["is_active"] = False
    if why == "other_trashed":
        theirs["deleted_at"] = datetime.now(UTC)
    await _subnet(
        db,
        b,
        "10.242.66.0/24" if why == "side_by_side" else "10.242.65.0/24",
        await _group(db) if why == "other_group" else group,
        **theirs,
    )
    await db.commit()

    conflicts, status, text = await _resize(client, headers, subnet, "10.242.64.0/23")

    assert conflicts == []
    assert status == 200, text


@pytest.mark.asyncio
@pytest.mark.parametrize("scoped", [0, 1], ids=["target", "sibling"])
async def test_merge_over_another_spaces_scope_is_refused(
    client: AsyncClient, db_session: AsyncSession, scoped: int
) -> None:
    db = db_session
    headers = await _headers(db)
    group = await _group(db)
    a, b = await _space(db), await _space(db)
    pair = [
        await _subnet(db, a, "10.242.64.0/25", group if scoped == 0 else None),
        await _subnet(db, a, "10.242.64.128/25", group if scoped == 1 else None),
    ]
    # Overlaps the merged range, not the source that has the scope.
    theirs = "10.242.64.128/25" if scoped == 0 else "10.242.64.0/25"
    await _subnet(db, b, theirs, group)
    await db.commit()

    conflicts, status, text = await _merge(client, headers, *pair, "10.242.64.0/24")

    [conflict] = conflicts
    assert conflict["type"] == "dhcp_scope_overlap"
    assert theirs in conflict["detail"] and b[0].name in conflict["detail"]
    assert status == 409, text
    assert theirs in text


@pytest.mark.asyncio
@pytest.mark.parametrize("why", ["other_group", "other_inactive", "own_inactive", "side_by_side"])
async def test_merge_that_keeps_both_scopes_served_goes_through(
    client: AsyncClient, db_session: AsyncSession, why: str
) -> None:
    db = db_session
    headers = await _headers(db)
    group = await _group(db)
    a, b = await _space(db), await _space(db)
    first = await _subnet(db, a, "10.242.64.0/25", group, is_active=why != "own_inactive")
    second = await _subnet(db, a, "10.242.64.128/25")
    await _subnet(
        db,
        b,
        "10.242.65.0/25" if why == "side_by_side" else "10.242.64.128/25",
        await _group(db) if why == "other_group" else group,
        is_active=why != "other_inactive",
    )
    await db.commit()

    conflicts, status, text = await _merge(client, headers, first, second, "10.242.64.0/24")

    assert conflicts == []
    assert status == 200, text


@pytest.mark.asyncio
async def test_a_tenant_is_not_told_another_tenants_names(db_session: AsyncSession) -> None:
    db = db_session
    mine = await make_side(db, "Acme", network="10.242.64.0/18", subnet="10.242.64.0/24")
    theirs = await make_side(db, "Beta", network="10.242.64.0/18", subnet="10.242.65.0/24")
    theirs.space.name = "Beta secret space"
    group = await _group(db)
    for side, name in ((mine, "acme scope"), (theirs, "beta secret scope")):
        db.add(DHCPScope(group_id=group.id, subnet_id=side.subnet.id, name=name))
    await db.commit()
    subnet_id, group_name = mine.subnet.id, group.name

    [told] = await resize_overlap_refusals(db, [subnet_id], "10.242.64.0/23")
    assert "Beta secret space" in told and "beta secret scope" in told

    set_session_scope(db.sync_session, frozenset({mine.tenant.id}))
    [told] = await resize_overlap_refusals(db, [subnet_id], "10.242.64.0/23")
    set_session_scope(db.sync_session, None)

    assert group_name in told
    for secret in ("Beta", "beta", "10.242.65.0"):
        assert secret not in told
