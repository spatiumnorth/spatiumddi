"""LoRaWAN registry tests — issue #4747 (part of #543).

The load-bearing cases are the DevAddr math: a block outside its own
NetID's Type-derived prefix range is refused (422), and two blocks
under the same NetID that overlap are refused (409) — both re-derived
from LoRa Alliance Backend Interfaces (TS002) Table 2, not asserted
against a canned fixture. Also covers gateway EUI uniqueness, the
``network.lorawan`` feature-module gate, and RBAC.
"""

from __future__ import annotations

import asyncio
import uuid

from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import Group, Role, User
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.lorawan.registry import (
    _BLOCK_WRITE_LOCK_KEY,
    netid_prefix_range,
    netid_type_from_value,
)


async def _make_superadmin(db: AsyncSession) -> tuple[User, str]:
    u = User(
        username=f"admin-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@x.com",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(u)
    await db.flush()
    return u, create_access_token(str(u.id))


async def _make_user_with_perm(db: AsyncSession, perm: dict | None) -> tuple[User, str]:
    u = User(
        username=f"user-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@x.com",
        display_name="User",
        hashed_password=hash_password("x"),
        is_superadmin=False,
    )
    db.add(u)
    await db.flush()
    if perm is not None:
        role = Role(name=f"r-{uuid.uuid4().hex[:6]}", description="", permissions=[perm])
        db.add(role)
        await db.flush()
        group = Group(name=f"g-{uuid.uuid4().hex[:6]}", description="")
        group.roles = [role]
        group.users = [u]
        db.add(group)
        await db.flush()
    return u, create_access_token(str(u.id))


async def _make_subnet(db: AsyncSession, network: str = "10.0.0.0/24") -> Subnet:
    space = IPSpace(name=f"lora-space-{uuid.uuid4().hex[:8]}")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, name="b", network="10.0.0.0/16")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, name="s", network=network)
    db.add(subnet)
    await db.flush()
    return subnet


async def _make_ip(db: AsyncSession, subnet: Subnet, addr: str) -> IPAddress:
    ip = IPAddress(subnet_id=subnet.id, address=addr, status="allocated")
    db.add(ip)
    await db.flush()
    return ip


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# ── NetID prefix math (pure function, re-derived from TS002 Table 2) ──


def test_netid_type_0_nwkid_zero_owns_the_bottom_25_bit_slice() -> None:
    """Type 0 has a 1-bit prefix ``0``, a 6-bit NwkID and a 25-bit
    NwkAddr (1 + 6 + 25 = 32). NetID 0 has NwkID 0 too, so it owns
    exactly the bottom ``2**25`` DevAddr values — the Type's prefix
    bit fixes only the top bit; the NwkID fixes 6 more."""
    start, end = netid_prefix_range(0x000000)
    assert netid_type_from_value(0x000000) == 0
    assert start == 0x00000000
    assert end == (1 << 25) - 1
    assert end - start == (1 << 25) - 1


def test_netid_type_7_prefix_is_one_256th_of_the_space() -> None:
    """Type 7 (NetID top 3 bits = 111) has an 8-bit prefix + 17-bit
    NwkID + 7-bit NwkAddr (sum 32). NwkID 0 -> the very top of the
    DevAddr space, a 2^7-wide range."""
    netid_value = 7 << 21  # Type 7, NwkID (low 17 bits) = 0
    assert netid_type_from_value(netid_value) == 7
    start, end = netid_prefix_range(netid_value)
    assert end - start == (1 << 7) - 1
    assert start == 0xFE000000


def test_netid_type_2_nwkid_shifts_the_range() -> None:
    """Type 2: 3-bit prefix ``110``, 9-bit NwkID, 20-bit NwkAddr. A
    nonzero NwkID shifts the whole 2^20-wide range up by NwkID<<20."""
    # Type 2 = 010 in top 3 bits; NwkID is the low 9 bits -> 5.
    netid_value = (0b010 << 21) | 5
    start, end = netid_prefix_range(netid_value)
    prefix = 0b110 << 29
    expected_start = prefix | (5 << 20)
    assert start == expected_start
    assert end == expected_start + (1 << 20) - 1


def test_netid_ranges_match_published_values() -> None:
    """Literal values, not re-derived: widths cross-checked against The Things
    Stack pkg/types/devaddr.go (NwkAddr bits 25, 24, 20, 17, 15, 13, 10, 7),
    plus TTN's published NetID 0x000013 -> 26000000/7. Type 3 and 4 are worked
    by hand: 1110|NwkID(11)|NwkAddr(17) and 11110|NwkID(12)|NwkAddr(15)."""
    cases = {
        0x000013: (0x26000000, 0x27FFFFFF),  # Type 0, NwkID 19
        0x200003: (0x83000000, 0x83FFFFFF),  # Type 1, NwkID 3
        0x400005: (0xC0500000, 0xC05FFFFF),  # Type 2, NwkID 5 (110, 9 bits, 20)
        0x6000FF: (0xE1FE0000, 0xE1FFFFFF),  # Type 3 spec example, NwkID 255 (11 bits, 17)
        0x8007FF: (0xF3FF8000, 0xF3FFFFFF),  # Type 4, NwkID 2047 (12 bits, 15)
        0xA00001: (0xF8002000, 0xF8003FFF),  # Type 5, NwkID 1 (13 bits, 13)
        0xC00001: (0xFC000400, 0xFC0007FF),  # Type 6, NwkID 1 (15 bits, 10)
        0xE00001: (0xFE000080, 0xFE0000FF),  # Type 7, NwkID 1 (17 bits, 7)
    }
    for netid, expected in cases.items():
        assert netid_prefix_range(netid) == expected, hex(netid)


async def test_netid_with_rfu_bits_set_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Types 0-2 have RFU bits that must be zero (0x000100 is not a Type 0 ID)."""
    _, token = await _make_superadmin(db_session)
    headers = _auth(token)
    for bad in (0x000040, 0x000100, 0x200040, 0x400200):
        resp = await client.post(
            "/api/v1/lorawan/netids", headers=headers, json={"netid_value": bad}
        )
        assert resp.status_code == 422, (hex(bad), resp.text)
    ok = await client.post(
        "/api/v1/lorawan/netids", headers=headers, json={"netid_value": 0x00003F}
    )
    assert ok.status_code == 201, ok.text


async def test_block_write_waits_for_the_install_wide_lock(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A block create must serialise behind another writer's lock, else two
    concurrent creates both pass the overlap check."""
    _, token = await _make_superadmin(db_session)
    headers = _auth(token)
    netid = await client.post("/api/v1/lorawan/netids", headers=headers, json={"netid_value": 0})
    nid = netid.json()["id"]
    await db_session.commit()
    async with db_session.bind.connect() as other:  # type: ignore[union-attr]
        await other.execute(text(f"SELECT pg_advisory_lock({_BLOCK_WRITE_LOCK_KEY})"))
        try:
            task = asyncio.ensure_future(
                client.post(
                    f"/api/v1/lorawan/netids/{nid}/blocks",
                    headers=headers,
                    json={"start_devaddr": 0, "end_devaddr": 9},
                )
            )
            done, _pending = await asyncio.wait({task}, timeout=1.5)
            assert not done, "block create did not wait for the advisory lock"
        finally:
            await other.execute(text(f"SELECT pg_advisory_unlock({_BLOCK_WRITE_LOCK_KEY})"))
        resp = await asyncio.wait_for(task, 10)
    assert resp.status_code == 201, resp.text


# ── NetID CRUD ──────────────────────────────────────────────────────


async def test_netid_create_round_trip_and_duplicate_conflict(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, token = await _make_superadmin(db_session)
    headers = _auth(token)

    created = await client.post(
        "/api/v1/lorawan/netids",
        headers=headers,
        json={"netid_value": 0x000001, "name": "Primary NetID"},
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["netid_type"] == 0
    # Type 0: 1-bit prefix, 6-bit NwkID (=1), 25-bit NwkAddr.
    assert body["prefix_start_devaddr"] == 0x02000000
    assert body["prefix_end_devaddr"] == 0x03FFFFFF

    dup = await client.post(
        "/api/v1/lorawan/netids", headers=headers, json={"netid_value": 0x000001}
    )
    assert dup.status_code == 409


# ── DevAddr block validation ────────────────────────────────────────


async def test_block_outside_netid_prefix_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, token = await _make_superadmin(db_session)
    headers = _auth(token)

    netid = await client.post(
        "/api/v1/lorawan/netids", headers=headers, json={"netid_value": 0x000000}
    )
    assert netid.status_code == 201
    netid_id = netid.json()["id"]
    # Type 0's range tops out at 0x7FFFFFFF; this block reaches past it.
    resp = await client.post(
        f"/api/v1/lorawan/netids/{netid_id}/blocks",
        headers=headers,
        json={"start_devaddr": 0x70000000, "end_devaddr": 0x80000000},
    )
    assert resp.status_code == 422, resp.text


async def test_block_inside_prefix_then_overlap_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, token = await _make_superadmin(db_session)
    headers = _auth(token)

    netid = await client.post(
        "/api/v1/lorawan/netids", headers=headers, json={"netid_value": 0x000000}
    )
    netid_id = netid.json()["id"]

    first = await client.post(
        f"/api/v1/lorawan/netids/{netid_id}/blocks",
        headers=headers,
        json={"start_devaddr": 0x00000000, "end_devaddr": 0x0000FFFF, "name": "tenant-a"},
    )
    assert first.status_code == 201, first.text

    overlapping = await client.post(
        f"/api/v1/lorawan/netids/{netid_id}/blocks",
        headers=headers,
        json={"start_devaddr": 0x0000F000, "end_devaddr": 0x0001FFFF, "name": "tenant-b"},
    )
    assert overlapping.status_code == 409, overlapping.text

    adjacent = await client.post(
        f"/api/v1/lorawan/netids/{netid_id}/blocks",
        headers=headers,
        json={"start_devaddr": 0x00010000, "end_devaddr": 0x0001FFFF, "name": "tenant-c"},
    )
    assert adjacent.status_code == 201, adjacent.text


async def test_block_overlap_is_refused_across_netids(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Same-Type NetIDs whose ID fields differ above the NwkID width share a range."""
    _, token = await _make_superadmin(db_session)
    headers = _auth(token)
    ids = []
    for value in (0x600005, 0x600005 | (1 << 11)):
        resp = await client.post(
            "/api/v1/lorawan/netids", headers=headers, json={"netid_value": value}
        )
        assert resp.status_code == 201, resp.text
        ids.append(resp.json()["id"])
    start, end = netid_prefix_range(0x600005)
    first = await client.post(
        f"/api/v1/lorawan/netids/{ids[0]}/blocks",
        headers=headers,
        json={"start_devaddr": start, "end_devaddr": start + 99},
    )
    assert first.status_code == 201, first.text
    second = await client.post(
        f"/api/v1/lorawan/netids/{ids[1]}/blocks",
        headers=headers,
        json={"start_devaddr": start + 50, "end_devaddr": start + 149},
    )
    assert second.status_code == 409, second.text


async def test_netid_is_public_round_trip(client: AsyncClient, db_session: AsyncSession) -> None:
    _, token = await _make_superadmin(db_session)
    headers = _auth(token)
    resp = await client.post(
        "/api/v1/lorawan/netids", headers=headers, json={"netid_value": 0x000013, "is_public": True}
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["is_public"] is True
    patched = await client.patch(
        f"/api/v1/lorawan/netids/{resp.json()['id']}", headers=headers, json={"is_public": False}
    )
    assert patched.json()["is_public"] is False


async def test_deleting_netid_cascades_its_blocks(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, token = await _make_superadmin(db_session)
    headers = _auth(token)

    netid = await client.post(
        "/api/v1/lorawan/netids", headers=headers, json={"netid_value": 0x000000}
    )
    netid_id = netid.json()["id"]
    block = await client.post(
        f"/api/v1/lorawan/netids/{netid_id}/blocks",
        headers=headers,
        json={"start_devaddr": 0, "end_devaddr": 0xFF},
    )
    block_id = block.json()["id"]

    deleted = await client.delete(f"/api/v1/lorawan/netids/{netid_id}", headers=headers)
    assert deleted.status_code == 204

    gone = await client.get(f"/api/v1/lorawan/blocks/{block_id}", headers=headers)
    assert gone.status_code == 404


# ── Gateway CRUD ────────────────────────────────────────────────────


async def test_gateway_crud_round_trip(client: AsyncClient, db_session: AsyncSession) -> None:
    _, token = await _make_superadmin(db_session)
    subnet = await _make_subnet(db_session)
    ip = await _make_ip(db_session, subnet, "10.0.0.9")
    headers = _auth(token)

    created = await client.post(
        "/api/v1/lorawan/gateways",
        headers=headers,
        json={
            "gateway_eui": "AA:BB:CC:DD:EE:FF:00:11",
            "ip_address_id": str(ip.id),
            "name": "roof-gw-1",
            "channel_plan": "US915",
        },
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["gateway_eui"] == "aabbccddeeff0011"
    assert body["address"] == "10.0.0.9"
    assert body["subnet_id"] == str(subnet.id)

    patched = await client.patch(
        f"/api/v1/lorawan/gateways/{body['id']}",
        headers=headers,
        json={"location": "Roof, NE corner"},
    )
    assert patched.status_code == 200
    assert patched.json()["location"] == "Roof, NE corner"

    deleted = await client.delete(f"/api/v1/lorawan/gateways/{body['id']}", headers=headers)
    assert deleted.status_code == 204


async def test_gateway_without_address_is_allowed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A gateway can be catalogued before its backhaul address exists —
    the ``lorawan_gateway_no_address`` conformity check is what flags
    it, not a 422 here."""
    _, token = await _make_superadmin(db_session)
    headers = _auth(token)
    created = await client.post(
        "/api/v1/lorawan/gateways",
        headers=headers,
        json={"gateway_eui": "0011223344556677", "name": "unracked"},
    )
    assert created.status_code == 201, created.text
    assert created.json()["ip_address_id"] is None


async def test_duplicate_gateway_eui_conflicts(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, token = await _make_superadmin(db_session)
    headers = _auth(token)
    first = await client.post(
        "/api/v1/lorawan/gateways", headers=headers, json={"gateway_eui": "1122334455667788"}
    )
    assert first.status_code == 201
    dup = await client.post(
        "/api/v1/lorawan/gateways",
        headers=headers,
        json={"gateway_eui": "11:22:33:44:55:66:77:88"},
    )
    assert dup.status_code == 409


# ── RBAC ────────────────────────────────────────────────────────────


async def test_list_gateways_requires_permission(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, token = await _make_user_with_perm(db_session, None)
    resp = await client.get("/api/v1/lorawan/gateways", headers=_auth(token))
    assert resp.status_code == 403


async def test_list_gateways_with_read_permission_succeeds(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, token = await _make_user_with_perm(
        db_session, {"action": "read", "resource_type": "lorawan_gateway"}
    )
    resp = await client.get("/api/v1/lorawan/gateways", headers=_auth(token))
    assert resp.status_code == 200
    assert resp.json()["items"] == []


# ── Pagination ───────────────────────────────────────────────────────


async def test_gateway_list_is_paginated(client: AsyncClient, db_session: AsyncSession) -> None:
    _, token = await _make_superadmin(db_session)
    headers = _auth(token)
    for i in range(3):
        resp = await client.post(
            "/api/v1/lorawan/gateways",
            headers=headers,
            json={"gateway_eui": f"{i:016x}", "name": f"gw-{i}"},
        )
        assert resp.status_code == 201

    page = await client.get("/api/v1/lorawan/gateways?limit=2&offset=0", headers=headers)
    assert page.status_code == 200
    body = page.json()
    assert body["total"] == 3
    assert len(body["items"]) == 2

    rest = await client.get("/api/v1/lorawan/gateways?limit=2&offset=2", headers=headers)
    assert len(rest.json()["items"]) == 1


# ── Feature-module gate ──────────────────────────────────────────────


async def test_disabled_module_returns_404(client: AsyncClient, db_session: AsyncSession) -> None:
    _, token = await _make_superadmin(db_session)

    await db_session.execute(
        text(
            "INSERT INTO feature_module (id, enabled) VALUES (:id, false) "
            "ON CONFLICT (id) DO UPDATE SET enabled = false"
        ).bindparams(id="network.lorawan")
    )
    await db_session.commit()

    from app.services.feature_modules import invalidate_cache

    invalidate_cache()
    try:
        resp = await client.get("/api/v1/lorawan/gateways", headers=_auth(token))
        assert resp.status_code == 404
    finally:
        await db_session.execute(
            text("UPDATE feature_module SET enabled = true WHERE id = :id").bindparams(
                id="network.lorawan"
            )
        )
        await db_session.commit()
        invalidate_cache()
