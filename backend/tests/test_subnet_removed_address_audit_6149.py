"""Addresses a subnet operation removes by itself are audited (#6149).

Moving or clearing a gateway, dropping the network / broadcast rows, Resize,
Split, Merge and the subnet import's overwrite deleted ``ip_address`` rows with
no ``delete`` row of their own: only the subnet's row was written.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable

import pytest
from httpx import AsyncClient, Response
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.audit_chain import verify_chain
from tests.conftest import _TestSessionLocal
from tests.test_dhcp_static_readdress_live_lease import _superadmin_token

pytestmark = pytest.mark.asyncio


async def _space(db: AsyncSession, block_cidr: str) -> tuple[dict[str, str], str, str]:
    h = {"Authorization": f"Bearer {await _superadmin_token(db)}"}
    space = IPSpace(name=f"sp6149-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network=block_cidr, name="b")
    db.add(block)
    await db.commit()
    return h, str(space.id), str(block.id)


async def _subnet(client: AsyncClient, h: dict, space: str, block: str, cidr: str) -> str:
    r = await client.post(
        "/api/v1/ipam/subnets",
        headers=h,
        json={"space_id": space, "block_id": block, "network": cidr, "skip_reverse_zone": True},
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


async def _rows(db: AsyncSession, *subnet_ids: str) -> dict[str, str]:
    """``{row id: address}`` for the subnets' address rows."""
    res = await db.execute(
        select(IPAddress.id, IPAddress.address).where(
            IPAddress.subnet_id.in_([uuid.UUID(s) for s in subnet_ids])
        )
    )
    return {str(i): str(a) for i, a in res.all()}


async def _deletes(db: AsyncSession) -> dict[str, str]:
    """``{row id: address}`` of every ``ip_address`` delete row."""
    res = await db.execute(
        select(AuditLog).where(AuditLog.action == "delete", AuditLog.resource_type == "ip_address")
    )
    rows = res.scalars().all()
    for row in rows:
        assert row.old_value["address"] == row.resource_display
        assert row.old_value["status"] in ("reserved", "network", "broadcast")
        assert row.user_display_name and row.result == "success"
    found = {row.resource_id: row.resource_display for row in rows}
    assert len(found) == len(rows), "one row per removed address"
    return found


@pytest.mark.parametrize(("net", "new_gateway"), [("10.149", "10.149.1.6"), ("10.150", None)])
async def test_moving_or_clearing_the_gateway(
    client: AsyncClient, db_session: AsyncSession, net: str, new_gateway: str | None
) -> None:
    h, space, block = await _space(db_session, f"{net}.0.0/16")
    sid = await _subnet(client, h, space, block, f"{net}.1.0/24")
    before = await _rows(db_session, sid)
    old = {i: a for i, a in before.items() if a == f"{net}.1.1"}

    r = await client.put(f"/api/v1/ipam/subnets/{sid}", headers=h, json={"gateway": new_gateway})
    assert r.status_code == 200, r.text
    assert await _deletes(db_session) == old


async def test_an_ipv6_gateway_move(client: AsyncClient, db_session: AsyncSession) -> None:
    h, space, block = await _space(db_session, "fd61:49::/48")
    sid = await _subnet(client, h, space, block, "fd61:49::/64")
    old = {i: a for i, a in (await _rows(db_session, sid)).items() if a == "fd61:49::1"}
    r = await client.put(f"/api/v1/ipam/subnets/{sid}", headers=h, json={"gateway": "fd61:49::fe"})
    assert r.status_code == 200, r.text
    assert await _deletes(db_session) == old


async def test_removing_the_network_and_broadcast_rows(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, space, block = await _space(db_session, "10.151.0.0/16")
    sid = await _subnet(client, h, space, block, "10.151.1.0/24")
    old = {
        i: a
        for i, a in (await _rows(db_session, sid)).items()
        if a in ("10.151.1.0", "10.151.1.255")
    }
    r = await client.put(
        f"/api/v1/ipam/subnets/{sid}", headers=h, json={"manage_auto_addresses": True}
    )
    assert r.status_code == 200, r.text
    assert await _deletes(db_session) == old


async def test_a_resize_that_moves_the_gateway(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, space, block = await _space(db_session, "10.152.0.0/16")
    sid = await _subnet(client, h, space, block, "10.152.1.128/25")
    before = await _rows(db_session, sid)
    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/resize",
        headers=h,
        json={"new_cidr": "10.152.1.0/24", "move_gateway_to_first_usable": True},
    )
    assert r.status_code == 200, r.text
    after = await _rows(db_session, sid)
    gone = {i: a for i, a in before.items() if i not in after}
    assert sorted(gone.values()) == ["10.152.1.128", "10.152.1.129", "10.152.1.255"]
    assert await _deletes(db_session) == gone


async def test_split_and_merge(client: AsyncClient, db_session: AsyncSession) -> None:
    h, space, block = await _space(db_session, "10.153.0.0/16")
    sid = await _subnet(client, h, space, block, "10.153.1.0/24")
    before = await _rows(db_session, sid)
    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/split/commit",
        headers=h,
        json={"new_prefix_length": 25, "confirm_cidr": "10.153.1.0/24"},
    )
    assert r.status_code == 200, r.text
    children = [c["id"] for c in r.json()["children"]]
    split_rows = await _rows(db_session, *children)
    gone = {i: a for i, a in before.items() if i not in split_rows}
    assert sorted(gone.values()) == ["10.153.1.0", "10.153.1.255"]
    assert await _deletes(db_session) == gone

    r = await client.post(
        f"/api/v1/ipam/subnets/{children[0]}/merge/commit",
        headers=h,
        json={"sibling_subnet_ids": children[1:], "confirm_cidr": "10.153.1.0/24"},
    )
    assert r.status_code == 200, r.text
    merged = (
        await db_session.execute(select(Subnet.id).where(Subnet.network == "10.153.1.0/24"))
    ).scalar_one()
    merged_rows = await _rows(db_session, str(merged))
    gone |= {i: a for i, a in split_rows.items() if i not in merged_rows}
    assert await _deletes(db_session) == gone
    assert len(gone) > 2


async def test_an_import_overwrite_that_moves_the_gateway(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, space, block = await _space(db_session, "10.154.0.0/16")
    sid = await _subnet(client, h, space, block, "10.154.1.0/24")
    old = {i: a for i, a in (await _rows(db_session, sid)).items() if a == "10.154.1.1"}
    r = await client.post(
        "/api/v1/ipam/import/commit",
        headers=h,
        files={"file": ("s.csv", b"network,gateway\n10.154.1.0/24,10.154.1.9\n", "text/csv")},
        data={"space_id": space, "strategy": "overwrite"},
    )
    assert r.status_code == 200, r.text
    assert await _deletes(db_session) == old


async def test_the_audit_chain_still_verifies(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, space, block = await _space(db_session, "10.156.0.0/16")
    sid = await _subnet(client, h, space, block, "10.156.1.0/24")
    r = await client.put(
        f"/api/v1/ipam/subnets/{sid}",
        headers=h,
        json={"gateway": "10.156.1.6", "manage_auto_addresses": True},
    )
    assert r.status_code == 200, r.text
    assert sorted((await _deletes(db_session)).values()) == [
        "10.156.1.0",
        "10.156.1.1",
        "10.156.1.255",
    ]
    assert (await verify_chain(db_session)).ok


async def _while_another_removes(
    subnet_id: str, addresses: list[str], request: Awaitable[Response]
) -> Response:
    """Run ``request`` against a concurrent transaction that has deleted
    ``addresses`` and commits only once the request is waiting on them."""
    async with _TestSessionLocal() as other, _TestSessionLocal() as watch:
        await other.execute(
            delete(IPAddress).where(
                IPAddress.subnet_id == uuid.UUID(subnet_id), IPAddress.address.in_(addresses)
            )
        )
        task = asyncio.ensure_future(request)
        waiting = text(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE datname = current_database() AND wait_event_type = 'Lock'"
        )
        for _ in range(200):
            if task.done() or await watch.scalar(waiting):
                break
            await watch.rollback()
            await asyncio.sleep(0.05)
        await other.commit()
        return await task


@pytest.mark.parametrize(
    ("net", "body", "gone"),
    [
        ("10.157", {"gateway": "10.157.1.6"}, ["10.157.1.1"]),
        ("10.158", {"manage_auto_addresses": True}, ["10.158.1.0", "10.158.1.255"]),
    ],
)
async def test_a_row_a_concurrent_request_removed_is_not_reported_twice(
    client: AsyncClient, db_session: AsyncSession, net: str, body: dict, gone: list[str]
) -> None:
    h, space, block = await _space(db_session, f"{net}.0.0/16")
    sid = await _subnet(client, h, space, block, f"{net}.1.0/24")
    r = await _while_another_removes(
        sid, gone, client.put(f"/api/v1/ipam/subnets/{sid}", headers=h, json=body)
    )
    assert r.status_code == 200, r.text
    assert await _deletes(db_session) == {}


async def test_an_import_does_not_report_a_row_removed_meanwhile(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, space, block = await _space(db_session, "10.159.0.0/16")
    sid = await _subnet(client, h, space, block, "10.159.1.0/24")
    r = await _while_another_removes(
        sid,
        ["10.159.1.1"],
        client.post(
            "/api/v1/ipam/import/commit",
            headers=h,
            files={"file": ("s.csv", b"network,gateway\n10.159.1.0/24,10.159.1.9\n", "text/csv")},
            data={"space_id": space, "strategy": "overwrite"},
        ),
    )
    assert r.status_code == 200, r.text
    assert await _deletes(db_session) == {}
