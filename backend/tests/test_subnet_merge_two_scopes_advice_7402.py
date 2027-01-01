"""The refusal to merge two subnets with DHCP names a way that exists (#7402).

It said to "delete or relocate" the other scopes. A scope cannot be moved, and a
delete takes the reservations' addresses and DNS names with it.
"""

from __future__ import annotations

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope, DHCPServerGroup, DHCPStaticAssignment
from app.models.ipam import IPAddress, Subnet
from app.services.ipam.subnet_merge import SubnetMergePreview, preview_subnet_merge
from tests.test_ipam_static_dhcp_1628 import _admin
from tests.test_subnet_merge import _make_pair

HOSTS = ("10.0.0.10", "10.0.0.140")


async def test_the_refusal_names_the_way_that_keeps_the_addresses(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The way the text names, walked through: both addresses and both
    reservations are there after the merge."""
    _, h = await _admin(db_session)
    a, b = await _make_pair(db_session)
    group = DHCPServerGroup(name="g-7402")
    db_session.add(group)
    await db_session.flush()
    scopes = [DHCPScope(group_id=group.id, subnet_id=s.id, name=s.name) for s in (a, b)]
    db_session.add_all(scopes)
    a_id, b_id = a.id, b.id
    await db_session.commit()
    second = scopes[1].id
    rows: list[str] = []
    for n, (subnet_id, address) in enumerate(zip((a_id, b_id), HOSTS, strict=True)):
        r = await client.post(
            f"/api/v1/ipam/subnets/{subnet_id}/addresses",
            headers=h,
            json={
                "address": address,
                "hostname": f"host-{n}",
                "status": "static_dhcp",
                "mac_address": f"aa:bb:cc:dd:ee:0{n}",
            },
        )
        assert r.status_code == 201, r.text
        rows.append(r.json()["id"])

    async def _preview() -> SubnetMergePreview:
        db_session.expire_all()
        target = await db_session.get(Subnet, a_id)
        assert target is not None
        return await preview_subnet_merge(db_session, target, [b_id])

    preview = await _preview()
    (detail,) = [c.detail for c in preview.conflicts if c.type == "multiple_dhcp_scopes"]

    assert "relocate" not in detail, detail
    assert "cannot be moved or combined" in detail, detail
    assert "10.0.0.128/25 (1 reservation(s))" in detail, detail
    assert "set its static_dhcp addresses to allocated" in detail, detail
    assert "options, client ID and tags" in detail, detail
    assert "Windows" not in detail, detail

    async def _status(value: str) -> None:
        r = await client.post(
            "/api/v1/ipam/addresses/bulk-edit",
            headers=h,
            json={"ip_ids": [rows[1]], "changes": {"status": value}},
        )
        assert r.status_code == 200, r.text

    await _status("allocated")
    r = await client.delete(f"/api/v1/dhcp/scopes/{second}", headers=h)
    assert r.status_code == 204, r.text

    preview = await _preview()
    (trash,) = [c.detail for c in preview.conflicts if c.type == "dhcp_scope_in_trash"]
    assert "loses its pools and reservations for good" in trash, trash

    r = await client.delete(f"/api/v1/admin/trash/dhcp_scope/{second}", headers=h)
    assert r.status_code == 204, r.text
    r = await client.post(
        f"/api/v1/ipam/subnets/{a_id}/merge/commit",
        headers=h,
        json={"sibling_subnet_ids": [str(b_id)], "confirm_cidr": "10.0.0.0/24"},
    )
    assert r.status_code == 200, r.text
    await _status("static_dhcp")

    db_session.expire_all()
    kept = (await db_session.execute(select(IPAddress).where(IPAddress.id.in_(rows)))).scalars()
    assert sorted((str(row.address), row.hostname) for row in kept) == [
        (HOSTS[0], "host-0"),
        (HOSTS[1], "host-1"),
    ]
    statics = (await db_session.execute(select(DHCPStaticAssignment))).scalars()
    assert sorted(str(st.ip_address) for st in statics) == list(HOSTS)
