"""Dangling DNS records report (#4723).

A / AAAA records whose IP IPAM says nobody holds: in no subnet, unallocated,
decommissioned, or not seen by discovery. Covers the classification, a record
in a view, AAAA, soft-deleted exclusion, pagination, RBAC (a user without DNS
read is refused; a zone-bound token sees only its zones) and the MCP twin.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, generate_api_token, hash_password
from app.models.auth import APIToken, Group, Role, User
from app.models.dns import DNSPool, DNSPoolMember, DNSRecord, DNSServerGroup, DNSView, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet

URL = "/api/v1/dns/dangling-records"
OLD = datetime.now(UTC) - timedelta(days=200)
RECENT = datetime.now(UTC) - timedelta(days=2)


async def _admin(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"dr-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@t.io",
        display_name="dangling",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _dns(db: AsyncSession) -> tuple[DNSServerGroup, DNSZone]:
    tag = uuid.uuid4().hex[:6]
    grp = DNSServerGroup(name=f"g-{tag}", description="")
    db.add(grp)
    await db.flush()
    zone = DNSZone(group_id=grp.id, name=f"z{tag}.test.", kind="forward")
    db.add(zone)
    await db.flush()
    return grp, zone


async def _subnet(db: AsyncSession, cidr: str) -> Subnet:
    space = IPSpace(name=f"s-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network=cidr, name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network=cidr, name="n")
    db.add(subnet)
    await db.flush()
    return subnet


def _rec(zone: DNSZone, host: str, value: str, rtype: str = "A", **kw: object) -> DNSRecord:
    return DNSRecord(
        zone_id=zone.id,
        name=host,
        fqdn=f"{host}.{zone.name}",
        record_type=rtype,
        value=value,
        **kw,
    )


async def _seed(db: AsyncSession) -> tuple[DNSServerGroup, DNSZone]:
    """One record per verdict, plus the healthy ones that must not show."""
    grp, zone = await _dns(db)
    v4 = await _subnet(db, "192.0.2.0/24")
    v6 = await _subnet(db, "2001:db8:1::/64")
    db.add_all(
        [
            IPAddress(
                subnet_id=v4.id, address="192.0.2.10", status="allocated", last_seen_at=RECENT
            ),
            IPAddress(subnet_id=v4.id, address="192.0.2.11", status="allocated", last_seen_at=OLD),
            IPAddress(subnet_id=v4.id, address="192.0.2.12", status="allocated"),  # never seen
            IPAddress(subnet_id=v4.id, address="192.0.2.13", status="deprecated"),
            IPAddress(
                subnet_id=v4.id,
                address="192.0.2.14",
                status="allocated",
                last_seen_at=RECENT,
                decom_date=date.today() - timedelta(days=1),
            ),
            IPAddress(subnet_id=v4.id, address="192.0.2.15", status="available"),
            IPAddress(subnet_id=v4.id, address="192.0.2.16", status="reserved"),
            IPAddress(subnet_id=v6.id, address="2001:db8:1::5", status="deprecated"),
        ]
    )
    db.add_all(
        [
            _rec(zone, "healthy", "192.0.2.10"),
            _rec(zone, "dead", "192.0.2.11"),
            _rec(zone, "never", "192.0.2.12"),
            _rec(zone, "deprecated", "192.0.2.13"),
            _rec(zone, "decomdate", "192.0.2.14"),
            _rec(zone, "avail", "192.0.2.15"),
            _rec(zone, "held", "192.0.2.16"),
            _rec(zone, "norow", "192.0.2.99"),  # in the subnet, no IPAM row
            _rec(zone, "nosubnet", "203.0.113.7"),  # in no subnet at all
            _rec(zone, "six", "2001:db8:1::5", "AAAA"),
            _rec(zone, "alias", "healthy.example.", "CNAME"),  # not an address record
        ]
    )
    await db.flush()
    return grp, zone


def _by_name(body: dict) -> dict[str, str]:
    return {i["name"]: i["reason"] for i in body["items"]}


@pytest.mark.asyncio
async def test_each_verdict(client: AsyncClient, db_session: AsyncSession) -> None:
    h = await _admin(db_session)
    grp, _ = await _seed(db_session)
    await db_session.commit()
    r = await client.get(URL, params={"group_id": str(grp.id)}, headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert _by_name(body) == {
        "dead": "dead",
        "deprecated": "decommissioned",
        "decomdate": "decommissioned",
        "avail": "unallocated",
        "norow": "unallocated",
        "nosubnet": "no_subnet",
        "six": "decommissioned",
    }
    assert body["counts"] == {"no_subnet": 1, "unallocated": 2, "decommissioned": 3, "dead": 1}
    dead = next(i for i in body["items"] if i["name"] == "dead")
    assert dead["days_stale"] >= 199 and dead["subnet"] == "192.0.2.0/24"


@pytest.mark.asyncio
async def test_never_seen_is_opt_in(client: AsyncClient, db_session: AsyncSession) -> None:
    h = await _admin(db_session)
    grp, _ = await _seed(db_session)
    await db_session.commit()
    r = await client.get(
        URL, params={"group_id": str(grp.id), "include_never_seen": "true"}, headers=h
    )
    assert _by_name(r.json())["never"] == "dead"


@pytest.mark.asyncio
async def test_reason_filter_and_stale_window(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    grp, _ = await _seed(db_session)
    await db_session.commit()
    r = await client.get(URL, params={"group_id": str(grp.id), "reason": "no_subnet"}, headers=h)
    body = r.json()
    assert [i["name"] for i in body["items"]] == ["nosubnet"]
    # the counts ignore the reason filter, so chips can show what each holds
    assert body["counts"]["decommissioned"] == 3
    # a 365-day window no longer calls the 200-day-old row dead
    r = await client.get(URL, params={"group_id": str(grp.id), "stale_days": 365}, headers=h)
    assert "dead" not in _by_name(r.json())


@pytest.mark.asyncio
async def test_another_healthy_row_for_the_address_clears_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    grp, zone = await _dns(db_session)
    a = await _subnet(db_session, "198.51.100.0/24")
    b = await _subnet(db_session, "198.51.100.0/24")  # the same range in another space
    db_session.add_all(
        [
            IPAddress(subnet_id=a.id, address="198.51.100.5", status="deprecated"),
            IPAddress(
                subnet_id=b.id, address="198.51.100.5", status="allocated", last_seen_at=RECENT
            ),
            _rec(zone, "shared", "198.51.100.5"),
        ]
    )
    await db_session.commit()
    r = await client.get(URL, params={"group_id": str(grp.id)}, headers=h)
    assert r.json()["items"] == []


@pytest.mark.asyncio
async def test_view_deleted_and_managed_records(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    grp, zone = await _dns(db_session)
    view = DNSView(group_id=grp.id, name="internal")
    db_session.add(view)
    pool = DNSPool(group_id=grp.id, zone_id=zone.id, name="p", record_name="pooled")
    db_session.add(pool)
    await db_session.flush()
    member = DNSPoolMember(pool_id=pool.id, address="203.0.113.3")
    db_session.add(member)
    await db_session.flush()
    db_session.add_all(
        [
            _rec(zone, "inview", "203.0.113.1", view_id=view.id),
            _rec(zone, "trashed", "203.0.113.2", deleted_at=datetime.now(UTC)),
            _rec(zone, "pooled", "203.0.113.3", pool_member_id=member.id),
        ]
    )
    await db_session.flush()
    await db_session.commit()
    r = await client.get(URL, params={"group_id": str(grp.id)}, headers=h)
    items = r.json()["items"]
    assert [i["name"] for i in items] == ["inview"]
    assert items[0]["view_name"] == "internal"
    assert items[0]["group_id"] == str(grp.id) and items[0]["zone_id"] == str(zone.id)


@pytest.mark.asyncio
async def test_pagination(client: AsyncClient, db_session: AsyncSession) -> None:
    h = await _admin(db_session)
    grp, zone = await _dns(db_session)
    db_session.add_all([_rec(zone, f"h{i:02d}", f"203.0.113.{i + 1}") for i in range(5)])
    await db_session.commit()
    seen: list[str] = []
    for page in (1, 2, 3):
        r = await client.get(
            URL, params={"group_id": str(grp.id), "page": page, "page_size": 2}, headers=h
        )
        body = r.json()
        assert body["total"] == 5 and body["counts"]["no_subnet"] == 5
        seen += [i["name"] for i in body["items"]]
    assert seen == [f"h{i:02d}" for i in range(5)]


@pytest.mark.asyncio
async def test_needs_dns_zone_and_dns_record_read(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    async def holder(perms: list[str]) -> dict[str, str]:
        user = User(
            username=f"dr-{uuid.uuid4().hex[:8]}",
            email=f"{uuid.uuid4().hex[:8]}@t.io",
            display_name="x",
            hashed_password=hash_password("x"),
        )
        role = Role(
            name=f"r-{uuid.uuid4().hex[:8]}",
            permissions=[{"action": "read", "resource_type": t} for t in perms],
        )
        group = Group(name=f"g-{uuid.uuid4().hex[:8]}")
        group.roles = [role]
        user.groups = [group]
        db_session.add_all([role, group, user])
        await db_session.flush()
        return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}

    nothing = await holder(["subnet"])
    record_only = await holder(["dns_record"])
    both = await holder(["dns_zone", "dns_record"])
    await db_session.commit()
    assert (await client.get(URL, headers=nothing)).status_code == 403
    assert (await client.get(URL, headers=record_only)).status_code == 403
    assert (await client.get(URL, headers=both)).status_code == 200


@pytest.mark.asyncio
async def test_zone_bound_token_sees_only_its_zone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    owner_h = await _admin(db_session)
    grp, zone_a = await _dns(db_session)
    zone_b = DNSZone(group_id=grp.id, name=f"b{uuid.uuid4().hex[:6]}.test.", kind="forward")
    db_session.add(zone_b)
    await db_session.flush()
    db_session.add_all([_rec(zone_a, "ina", "203.0.113.1"), _rec(zone_b, "inb", "203.0.113.2")])
    user = User(
        username=f"tk-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@t.io",
        display_name="x",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.flush()
    raw, _prefix, token_hash = generate_api_token()
    db_session.add(
        APIToken(
            name="t",
            token_hash=token_hash,
            prefix=raw[:10],
            scope="user",
            scopes=[],
            resource_grants=[
                {"action": "read", "resource_type": "dns_zone", "resource_id": str(zone_a.id)},
                {"action": "read", "resource_type": "dns_record", "resource_id": "*"},
            ],
            user_id=user.id,
            created_by_user_id=user.id,
            is_active=True,
        )
    )
    await db_session.commit()
    r = await client.get(
        URL, params={"group_id": str(grp.id)}, headers={"Authorization": f"Bearer {raw}"}
    )
    assert r.status_code == 200, r.text
    assert [i["name"] for i in r.json()["items"]] == ["ina"]
    both = await client.get(URL, params={"group_id": str(grp.id)}, headers=owner_h)
    assert {i["name"] for i in both.json()["items"]} == {"ina", "inb"}


@pytest.mark.asyncio
async def test_mcp_tool_reports_the_same(db_session: AsyncSession) -> None:
    from app.services.ai.tools.base import REGISTRY
    from app.services.ai.tools.dns import FindDanglingDNSRecordsArgs, find_dangling_dns_records

    user = User(
        username=f"mcp-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@t.io",
        display_name="x",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db_session.add(user)
    grp, _ = await _seed(db_session)
    await db_session.flush()
    tool = REGISTRY.get("find_dangling_dns_records")
    assert tool is not None and tool.default_enabled
    out = await find_dangling_dns_records(
        db_session,
        user,
        FindDanglingDNSRecordsArgs(group_id=str(grp.id), reason="no_subnet"),
    )
    assert [i["name"] for i in out["items"]] == ["nosubnet"]


@pytest.mark.asyncio
async def test_lease_mirror_and_do_not_probe_are_not_dead(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Never-seen is not evidence on a no-probe subnet or on a lease mirror."""
    headers = await _admin(db_session)
    _grp, zone = await _dns(db_session)
    quiet = await _subnet(db_session, "198.51.100.0/24")
    quiet.do_not_probe = True
    plain = await _subnet(db_session, "192.0.2.0/24")
    db_session.add_all(
        [
            IPAddress(subnet_id=quiet.id, address="198.51.100.5", status="allocated"),
            IPAddress(subnet_id=plain.id, address="192.0.2.5", status="allocated"),
            IPAddress(
                subnet_id=plain.id,
                address="192.0.2.6",
                status="allocated",
                auto_from_lease=True,
                last_seen_at=OLD,
            ),
        ]
    )
    db_session.add_all(
        [
            _rec(zone, "quiet", "198.51.100.5"),
            _rec(zone, "plain", "192.0.2.5"),
            _rec(zone, "lease", "192.0.2.6"),
        ]
    )
    await db_session.commit()
    resp = await client.get(URL, params={"include_never_seen": "true"}, headers=headers)
    assert _by_name(resp.json()) == {"plain": "dead"}


@pytest.mark.asyncio
async def test_inherited_do_not_probe_is_not_dead(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The flag ORs down the chain: a block at any depth, or the IP space."""
    headers = await _admin(db_session)
    _grp, zone = await _dns(db_session)
    by_block = await _subnet(db_session, "198.51.100.0/24")
    by_space = await _subnet(db_session, "203.0.113.0/24")
    plain = await _subnet(db_session, "192.0.2.0/24")

    # Flag a grandparent of one subnet's block, and the other subnet's space.
    parent = await db_session.get(IPBlock, by_block.block_id)
    assert parent is not None
    for network in ("198.51.0.0/16", "198.0.0.0/8"):
        above = IPBlock(space_id=parent.space_id, network=network, name=network)
        db_session.add(above)
        await db_session.flush()
        parent.parent_block_id = above.id
        parent = above
    parent.do_not_probe = True
    parent.deleted_at = datetime.now(UTC)  # a trashed ancestor still counts
    space = await db_session.get(IPSpace, by_space.space_id)
    assert space is not None
    space.do_not_probe = True

    for subnet, address, name in (
        (by_block, "198.51.100.5", "block"),
        (by_space, "203.0.113.5", "space"),
        (plain, "192.0.2.5", "plain"),
    ):
        db_session.add(IPAddress(subnet_id=subnet.id, address=address, status="allocated"))
        db_session.add(_rec(zone, name, address))
    await db_session.commit()
    resp = await client.get(URL, params={"include_never_seen": "true"}, headers=headers)
    assert resp.status_code == 200, resp.text
    assert _by_name(resp.json()) == {"plain": "dead"}


@pytest.mark.asyncio
async def test_ipam_evidence_needs_ipam_read(client: AsyncClient, db_session: AsyncSession) -> None:
    """A DNS-only reader sees the reason, not the IPAM row / subnet behind it."""
    _grp, zone = await _dns(db_session)
    subnet = await _subnet(db_session, "192.0.2.0/24")
    db_session.add(IPAddress(subnet_id=subnet.id, address="192.0.2.13", status="deprecated"))
    db_session.add(_rec(zone, "old", "192.0.2.13"))

    async def holder(perms: list[str]) -> dict[str, str]:
        user = User(
            username=f"dr-{uuid.uuid4().hex[:8]}",
            email=f"{uuid.uuid4().hex[:8]}@t.io",
            display_name="x",
            hashed_password=hash_password("x"),
        )
        role = Role(
            name=f"r-{uuid.uuid4().hex[:8]}",
            permissions=[{"action": "read", "resource_type": t} for t in perms],
        )
        group = Group(name=f"g-{uuid.uuid4().hex[:8]}")
        group.roles = [role]
        user.groups = [group]
        db_session.add_all([role, group, user])
        await db_session.flush()
        return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}

    dns_only = await holder(["dns_zone", "dns_record"])
    with_ipam = await holder(["dns_zone", "dns_record", "ip_address", "subnet"])
    await db_session.commit()
    lean = (await client.get(URL, headers=dns_only)).json()["items"][0]
    full = (await client.get(URL, headers=with_ipam)).json()["items"][0]
    assert lean["reason"] == full["reason"] == "decommissioned"
    assert lean["subnet"] is None and lean["ip_status"] is None and lean["subnet_id"] is None
    assert full["subnet"] == "192.0.2.0/24" and full["ip_status"] == "deprecated"


@pytest.mark.asyncio
async def test_page_of_two_from_a_larger_set(client: AsyncClient, db_session: AsyncSession) -> None:
    """Paging and counts are computed over the whole set, not the page."""
    headers = await _admin(db_session)
    _grp, zone = await _dns(db_session)
    subnet = await _subnet(db_session, "192.0.2.0/24")
    for i in range(5):
        db_session.add(
            IPAddress(subnet_id=subnet.id, address=f"192.0.2.{20 + i}", status="deprecated")
        )
        db_session.add(_rec(zone, f"dep{i}", f"192.0.2.{20 + i}"))
    for i in range(3):
        db_session.add(_rec(zone, f"nos{i}", f"203.0.113.{i + 1}"))
    db_session.add(_rec(zone, "junk", "not-an-ip"))
    await db_session.commit()
    body = (await client.get(URL, params={"page": 2, "page_size": 2}, headers=headers)).json()
    assert body["counts"] == {"no_subnet": 3, "unallocated": 0, "decommissioned": 5, "dead": 0}
    assert body["total"] == 8
    assert [i["name"] for i in body["items"]] == ["dep2", "dep3"]
    only = (
        await client.get(URL, params={"reason": "no_subnet", "page_size": 2}, headers=headers)
    ).json()
    assert only["total"] == 3 and len(only["items"]) == 2
    assert only["counts"]["decommissioned"] == 5
