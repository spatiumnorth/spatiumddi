"""DUID-keyed DHCPv6 reservations (#3900): the edges the first pass missed.

* RFC 8415 lets a DUID run to 130 octets, which is 389 characters in the
  canonical colon form; ``dhcp_static_assignment.duid`` was 255 wide, so a long
  DUID that validation accepted failed the INSERT as a 500.
* Restoring a trashed v6 scope ran the group-wide MAC clash check across both
  address families, so a dual-stack host's v4 reservation blocked the restore
  of its own v6 one.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPServer, DHCPServerGroup, DHCPStaticAssignment
from app.models.ipam import IPBlock, IPSpace, Subnet

MAC = "aa:bb:cc:dd:ee:01"
# DUID-EN (type 2) at the RFC 8415 maximum: 2 type + 4 enterprise + 124 id octets.
LONG_DUID = ":".join(["00", "02", "00", "00", "00", "09"] + ["ab"] * 124)


async def _admin(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"s-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="Admin",
        hashed_password=hash_password("x" * 12),
        auth_source="local",
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _dual_stack(db: AsyncSession) -> tuple[DHCPScope, DHCPScope]:
    space = IPSpace(name=f"s-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    b4 = IPBlock(space_id=space.id, network="172.16.0.0/16", name="b4")
    b6 = IPBlock(space_id=space.id, network="2a11:6c7:1100::/48", name="b6")
    db.add_all([b4, b6])
    await db.flush()
    s4 = Subnet(space_id=space.id, block_id=b4.id, network="172.16.10.0/24", name="v4")
    s6 = Subnet(space_id=space.id, block_id=b6.id, network="2a11:6c7:1100:6e84::/64", name="v6")
    db.add_all([s4, s6])
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    db.add(DHCPServer(name="k", driver="kea", host="127.0.0.1", server_group_id=group.id))
    sc4 = DHCPScope(group_id=group.id, subnet_id=s4.id, name="sc4", address_family="ipv4")
    sc6 = DHCPScope(group_id=group.id, subnet_id=s6.id, name="sc6", address_family="ipv6")
    db.add_all([sc4, sc6])
    await db.flush()
    return sc4, sc6


def test_long_duid_is_the_rfc_maximum() -> None:
    assert len(LONG_DUID.split(":")) == 130
    assert len(LONG_DUID) > 255


@pytest.mark.asyncio
async def test_a_130_octet_duid_is_stored_on_a_dhcp_static(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    _, sc6 = await _dual_stack(db_session)
    scope_id = sc6.id
    await db_session.commit()

    resp = await client.post(
        f"/api/v1/dhcp/scopes/{scope_id}/statics",
        headers=headers,
        json={"ip_address": "2a11:6c7:1100:6e84::46", "duid": LONG_DUID},
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["duid"] == LONG_DUID


@pytest.mark.asyncio
async def test_a_130_octet_duid_from_ipam_reaches_the_reservation(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    _, sc6 = await _dual_stack(db_session)
    subnet_id = sc6.subnet_id
    await db_session.commit()

    resp = await client.post(
        f"/api/v1/ipam/subnets/{subnet_id}/addresses",
        headers=headers,
        json={
            "address": "2a11:6c7:1100:6e84::47",
            "status": "static_dhcp",
            "hostname": "long-duid",
            "duid": LONG_DUID,
        },
    )
    assert resp.status_code == 201, resp.text
    statics = list((await db_session.execute(select(DHCPStaticAssignment))).scalars().all())
    assert [s.duid for s in statics] == [LONG_DUID]


@pytest.mark.asyncio
async def test_restoring_a_v6_scope_is_not_blocked_by_the_hosts_v4_reservation(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Dual-stack: the v6 reservation and the v4 one share the MAC by design,
    so a restore must judge the MAC clash within the v6 family only."""
    headers = await _admin(db_session)
    sc4, sc6 = await _dual_stack(db_session)
    id4, id6 = sc4.id, sc6.id
    db_session.add(
        DHCPStaticAssignment(scope_id=id6, ip_address="2a11:6c7:1100:6e84::45", mac_address=MAC)
    )
    await db_session.commit()

    deleted = await client.delete(f"/api/v1/dhcp/scopes/{id6}", headers=headers)
    assert deleted.status_code == 204, deleted.text
    r4 = await client.post(
        f"/api/v1/dhcp/scopes/{id4}/statics",
        headers=headers,
        json={"ip_address": "172.16.10.45", "mac_address": MAC},
    )
    assert r4.status_code == 201, r4.text

    restore = await client.post(f"/api/v1/admin/trash/dhcp_scope/{id6}/restore", headers=headers)
    assert restore.status_code == 200, restore.text


@pytest.mark.asyncio
async def test_ipam_edit_audits_the_duid_it_replaces(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The address audit row records the DUID before and after, as it does the MAC."""
    from app.models.audit import AuditLog  # noqa: PLC0415

    headers = await _admin(db_session)
    _, sc6 = await _dual_stack(db_session)
    subnet_id = sc6.subnet_id
    await db_session.commit()
    first = "00:01:00:01:2a:3b:4c:5d:aa:bb:cc:dd:ee:01"
    second = "00:01:00:01:2a:3b:4c:5d:aa:bb:cc:dd:ee:02"
    created = await client.post(
        f"/api/v1/ipam/subnets/{subnet_id}/addresses",
        headers=headers,
        json={
            "address": "2a11:6c7:1100:6e84::48",
            "status": "static_dhcp",
            "hostname": "audited",
            "duid": first,
        },
    )
    assert created.status_code == 201, created.text
    ip_id = created.json()["id"]

    edited = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}", headers=headers, json={"duid": second}
    )
    assert edited.status_code == 200, edited.text

    row = (
        (
            await db_session.execute(
                select(AuditLog)
                .where(
                    AuditLog.resource_type == "ip_address",
                    AuditLog.resource_id == ip_id,
                    AuditLog.action == "update",
                )
                .order_by(AuditLog.timestamp.desc())
            )
        )
        .scalars()
        .first()
    )
    assert row is not None
    assert row.old_value["duid"] == first
    assert row.new_value["duid"] == second
