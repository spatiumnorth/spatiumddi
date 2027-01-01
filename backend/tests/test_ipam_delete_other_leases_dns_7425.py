"""#7425: a subnet, block or IP space delete withdraws the DNS records of its
own DHCP leases only.

The delete withdraws the A / PTR of the lease mirrors its scopes' teardown
removes after the commit (#3744). The set it selected them with was not limited
to the scopes of the delete, so deleting any subnet, block or space, an empty
one too, took the name of every DHCP lease of the installation out of DNS, and
each stayed out until its client renewed.

Two IP spaces here hold the same network, each with a DDNS subnet, its own DNS
and DHCP groups and two leases; the first also has an IPv6 subnet with one.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from fastapi import Request
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dhcp.agents import _auth_agent
from app.main import app
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPServer, DHCPServerGroup
from app.models.dns import DNSRecord, DNSRecordOp, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.ai.operations import get_operation
from tests.test_dhcp_scope_lease_teardown import _make_admin
from tests.test_lease_events_insert_order_3480 import _ddns_subnet, _lease
from tests.test_lease_events_trashed_scope_3733 import (
    concurrent_client,  # noqa: F401 — the fixture, shared
)

_KINDS = ["subnet", "block", "space"]
_V4 = ["10.31.1.10", "10.31.1.11"]
_V6 = "2001:db8:7425:1::10"
_V6_REVERSE = "1.0.0.0.5.2.4.7.8.b.d.0.1.0.0.2.ip6.arpa."


def _any_lease(ip: str, n: int) -> dict[str, Any]:
    lease = _lease(ip, n)
    if ":" in ip:
        lease["duid"] = "00:01:00:01:74:25:00:01"
    return lease


async def _v6_subnet(db: AsyncSession, beside: Subnet) -> Subnet:
    """An IPv6 DDNS subnet in ``beside``'s space, published by the same group."""
    block = IPBlock(space_id=beside.space_id, network="2001:db8:7425::/48", name="b6")
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=beside.space_id,
        block_id=block.id,
        network="2001:db8:7425:1::/64",
        name="s6",
        dns_zone_id=beside.dns_zone_id,
        dns_group_ids=beside.dns_group_ids,
        dns_inherit_settings=False,
        ddns_enabled=True,
        ddns_inherit_settings=False,
        ddns_hostname_policy="client_or_generated",
    )
    db.add(subnet)
    await db.flush()
    zone = await db.get(DNSZone, uuid.UUID(str(beside.dns_zone_id)))
    assert zone is not None
    db.add(
        DNSZone(
            group_id=zone.group_id,
            name=_V6_REVERSE,
            zone_type="primary",
            kind="reverse",
            primary_ns=zone.primary_ns,
            admin_email=zone.admin_email,
            linked_subnet_id=subnet.id,
        )
    )
    await db.flush()
    return subnet


async def _two_spaces(
    client: AsyncClient, db: AsyncSession
) -> tuple[list[Subnet], Subnet, dict[str, str], User]:
    """The same network in two IP spaces, each leased; an IPv6 subnet beside
    the first. Returns (the two IPv4 subnets, the IPv6 one, headers, admin)."""
    admin, token = await _make_admin(db)
    first, _ = await _ddns_subnet(db)
    second, _ = await _ddns_subnet(db)
    v6 = await _v6_subnet(db, first)
    servers: list[DHCPServer] = []
    for subnets in ([first, v6], [second]):
        tag = uuid.uuid4().hex[:6]
        grp = DHCPServerGroup(name=f"g-{tag}", description="")
        db.add(grp)
        await db.flush()
        server = DHCPServer(
            name=f"k-{tag}", driver="kea", host="127.0.0.1", port=67, server_group_id=grp.id
        )
        db.add(server)
        for s in subnets:
            db.add(
                DHCPScope(
                    group_id=grp.id,
                    subnet_id=s.id,
                    is_active=True,
                    address_family="ipv6" if s is v6 else "ipv4",
                )
            )
        servers.append(server)
    await db.commit()
    by_id = {str(s.id): s for s in servers}

    def _agent(request: Request) -> tuple[DHCPServer, dict[str, Any]]:
        return by_id[request.headers["x-test-server"]], {}

    app.dependency_overrides[_auth_agent] = _agent
    for server, ips in ((servers[0], [*_V4, _V6]), (servers[1], _V4)):
        resp = await client.post(
            "/api/v1/dhcp/agents/lease-events",
            headers={"x-test-server": str(server.id)},
            json={"leases": [_any_lease(ip, n) for n, ip in enumerate(ips)]},
        )
        assert resp.status_code == 200, resp.text
    return [first, second], v6, {"Authorization": f"Bearer {token}"}, admin


async def _records(db: AsyncSession, subnet: Subnet) -> list[tuple[str, str, str]]:
    """The live generated records of ``subnet``'s addresses."""
    rows = await db.execute(
        select(DNSRecord.record_type, DNSRecord.name, DNSRecord.value)
        .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
        .where(IPAddress.subnet_id == subnet.id, DNSRecord.auto_generated.is_(True))
        .order_by(DNSRecord.record_type, DNSRecord.value)
    )
    return [tuple(r) for r in rows.all()]


async def _delete_ops(db: AsyncSession) -> int:
    return (
        await db.execute(
            select(func.count()).select_from(DNSRecordOp).where(DNSRecordOp.op == "delete")
        )
    ).scalar_one()


async def _empty_subnet(db: AsyncSession) -> Subnet:
    """A subnet with no zone and no scope, in a third IP space."""
    space = IPSpace(name=f"empty-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.99.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.99.1.0/24", name="e")
    db.add(subnet)
    await db.commit()
    return subnet


def _url(kind: str, subnet: Subnet) -> str:
    if kind == "subnet":
        return f"/api/v1/ipam/subnets/{subnet.id}"
    if kind == "block":
        return f"/api/v1/ipam/blocks/{subnet.block_id}"
    return f"/api/v1/ipam/spaces/{subnet.space_id}"


async def _preview(db: AsyncSession, user: User, kind: str, subnet: Subnet) -> str:
    op = get_operation(f"delete_{kind}")
    assert op is not None
    ids = {"subnet": subnet.id, "block": subnet.block_id, "space": subnet.space_id}
    result = await op.preview(db, user, op.args_model(**{f"{kind}_id": ids[kind]}))
    assert result.ok, result.detail
    return result.preview_text


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", _KINDS)
async def test_deleting_an_empty_one_leaves_the_leases_of_others_published(
    kind: str,
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    """Delete an empty subnet, block or space, restore it, delete it again and
    purge it: the records of the leases elsewhere stay, and no delete is queued
    to any DNS server."""
    (first, second), v6, headers, user = await _two_spaces(concurrent_client, db_session)
    empty = await _empty_subnet(db_session)
    before = {s.id: await _records(db_session, s) for s in (first, second, v6)}
    assert [len(before[s.id]) for s in (first, second, v6)] == [4, 4, 2], before
    preview = await _preview(db_session, user, kind, empty)
    assert "DNS record" not in preview

    gone = await concurrent_client.delete(_url(kind, empty), headers=headers)
    assert gone.status_code == 204, gone.text
    assert {s.id: await _records(db_session, s) for s in (first, second, v6)} == before
    assert await _delete_ops(db_session) == 0

    batch = (
        await db_session.execute(
            select(Subnet.deletion_batch_id)
            .where(Subnet.id == empty.id)
            .execution_options(include_deleted=True)
        )
    ).scalar_one()
    # A space's or a block's batch is restored by any row of it.
    restored = await concurrent_client.post(
        f"/api/v1/admin/trash/subnet/{empty.id}/restore", headers=headers
    )
    assert restored.status_code == 200, f"{batch}: {restored.text}"
    again = await concurrent_client.delete(_url(kind, empty), headers=headers)
    assert again.status_code == 204, again.text
    purged = await concurrent_client.delete(
        f"/api/v1/admin/trash/subnet/{empty.id}", headers=headers
    )
    assert purged.status_code == 204, purged.text
    assert {s.id: await _records(db_session, s) for s in (first, second, v6)} == before
    assert await _delete_ops(db_session) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", _KINDS)
async def test_deleting_leased_ones_withdraws_their_names_only(
    kind: str,
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    """Delete the first space's IPv4 subnet, its block, or the space with its
    IPv6 subnet too: those names go, the ones of the same network in the other
    space (and, for a subnet or block delete, the IPv6 one) stay."""
    (first, second), v6, headers, user = await _two_spaces(concurrent_client, db_session)
    kept = [second] if kind == "space" else [second, v6]
    going = [first, v6] if kind == "space" else [first]
    before = {s.id: await _records(db_session, s) for s in kept}
    n_going = sum([len(await _records(db_session, s)) for s in going])
    preview = await _preview(db_session, user, kind, first)

    gone = await concurrent_client.delete(_url(kind, first), headers=headers)
    assert gone.status_code == 204, gone.text
    for s in going:
        assert await _records(db_session, s) == []
    assert {s.id: await _records(db_session, s) for s in kept} == before
    assert await _delete_ops(db_session) == n_going
    # The lease mirrors' records go with the mirrors, so the preview never
    # counted them.
    assert "DNS record" not in preview, preview


@pytest.mark.asyncio
async def test_deleting_the_ipv6_subnet_withdraws_its_name_only(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    (first, second), v6, headers, _user = await _two_spaces(concurrent_client, db_session)
    before = {s.id: await _records(db_session, s) for s in (first, second)}

    gone = await concurrent_client.delete(_url("subnet", v6), headers=headers)
    assert gone.status_code == 204, gone.text
    assert await _records(db_session, v6) == []
    assert {s.id: await _records(db_session, s) for s in (first, second)} == before
    assert await _delete_ops(db_session) == 2
