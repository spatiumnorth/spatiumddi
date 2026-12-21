"""#5671 -- the address import reads the export's fqdn column to pick the zone."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.models.auth import User
from app.models.dns import DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.ipam_io import (
    commit_address_import,
    export_subtree,
    parse_payload,
    preview_address_import,
)


async def _world(db: AsyncSession, tag: str):
    g = DNSServerGroup(name=f"g-{tag}", description="")
    db.add(g)
    await db.flush()
    prim = DNSZone(group_id=g.id, name=f"primary-{tag}.test.", kind="forward")
    extra = DNSZone(group_id=g.id, name=f"extra-{tag}.test.", kind="forward")
    other = DNSZone(group_id=g.id, name=f"other-{tag}.test.", kind="forward")
    db.add_all([prim, extra, other])
    await db.flush()
    space = IPSpace(name=f"sp-{tag}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="10.0.60.0/24",
        name="n",
        total_ips=254,
        dns_inherit_settings=False,
        dns_group_ids=[str(g.id)],
        dns_zone_id=str(prim.id),
        dns_additional_zone_ids=[str(extra.id)],
    )
    db.add(subnet)
    await db.flush()
    user = User(
        username=f"u{tag}",
        email=f"{tag}@example.com",
        display_name="U",
        hashed_password=hash_password("x" * 10),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return space, subnet, prim, extra, user


@pytest.mark.asyncio
async def test_roundtrip_keeps_additional_zone(db_session: AsyncSession) -> None:
    space, subnet, prim, extra, user = await _world(db_session, "rt")
    db_session.add(
        IPAddress(
            subnet_id=subnet.id,
            address="10.0.60.10",
            status="allocated",
            hostname="h60",
            fqdn=f"h60.{extra.name}",
            forward_zone_id=extra.id,
        )
    )
    await db_session.flush()
    data, _, _ = await export_subtree(
        db_session, space_id=space.id, format="csv", include_addresses=True
    )
    # Import into an empty rebuilt subnet bound to the same zones.
    ip = (await db_session.execute(select(IPAddress))).scalars().one()
    await db_session.delete(ip)
    await db_session.flush()
    parsed = parse_payload(data, "rt.csv", None)
    result = await commit_address_import(
        db_session, parsed, current_user=user, subnet_id=subnet.id, strategy="skip"
    )
    assert result.created == 1, result.errors
    row = (
        await db_session.execute(select(IPAddress).where(IPAddress.address == "10.0.60.10"))
    ).scalar_one()
    assert row.forward_zone_id == extra.id
    assert row.fqdn == f"h60.{extra.name.rstrip('.')}"


@pytest.mark.asyncio
async def test_unoffered_zone_refused_per_row(db_session: AsyncSession) -> None:
    _, subnet, prim, _, user = await _world(db_session, "bad")
    csv = b"address,hostname,fqdn\n10.0.60.11,a,a.other-bad.test\n10.0.60.12,b,b.%b\n" % (
        prim.name.rstrip(".").encode()
    )
    parsed = parse_payload(csv, "x.csv", None)
    preview = await preview_address_import(db_session, parsed, subnet_id=subnet.id, strategy="skip")
    assert [r.network for r in preview.creates] == ["10.0.60.12"]
    assert [r.network for r in preview.errors] == ["10.0.60.11"]
    assert "not a DNS zone" in preview.errors[0].reason
    result = await commit_address_import(
        db_session, parsed, current_user=user, subnet_id=subnet.id, strategy="skip"
    )
    assert result.created == 1
    assert len(result.errors) == 1 and "10.0.60.11" in result.errors[0]


@pytest.mark.asyncio
async def test_file_without_fqdn_uses_primary_zone(db_session: AsyncSession) -> None:
    _, subnet, prim, _, user = await _world(db_session, "nofq")
    parsed = parse_payload(b"address,hostname\n10.0.60.13,c\n", "x.csv", None)
    result = await commit_address_import(
        db_session, parsed, current_user=user, subnet_id=subnet.id, strategy="skip"
    )
    assert result.created == 1, result.errors
    row = (
        await db_session.execute(select(IPAddress).where(IPAddress.address == "10.0.60.13"))
    ).scalar_one()
    assert row.forward_zone_id == prim.id


@pytest.mark.asyncio
async def test_trailing_dot_case_and_dotted_hostname(db_session: AsyncSession) -> None:
    _, subnet, _, extra, user = await _world(db_session, "dot")
    zn = extra.name.rstrip(".").upper().encode()
    csv = (
        b"address,hostname,fqdn\n"
        b"10.0.60.20,Web.A,Web.A." + zn + b".\n"  # trailing dot, case, dotted hostname
        b"10.0.60.21,apex,apex\n"  # fqdn is not <hostname>.<zone>: zone left to the subnet
    )
    parsed = parse_payload(csv, "x.csv", None)
    result = await commit_address_import(
        db_session, parsed, current_user=user, subnet_id=subnet.id, strategy="skip"
    )
    assert result.created == 2, result.errors
    rows = {
        str(r.address): r for r in (await db_session.execute(select(IPAddress))).scalars().all()
    }
    assert rows["10.0.60.20"].forward_zone_id == extra.id
    assert rows["10.0.60.21"].forward_zone_id != extra.id


@pytest.mark.asyncio
async def test_nested_zones_follow_the_hostname_boundary(db_session: AsyncSession) -> None:
    """Both b.<z> and <z> offered: fqdn a.b.<z> with hostname ``a`` is in b.<z>,
    with hostname ``a.b`` it is in <z>."""
    _, subnet, prim, extra, user = await _world(db_session, "nest")
    g = prim.group_id
    child = DNSZone(group_id=g, name=f"b.{prim.name}", kind="forward")
    db_session.add(child)
    await db_session.flush()
    subnet.dns_additional_zone_ids = [str(extra.id), str(child.id)]
    await db_session.flush()
    p = prim.name.rstrip(".")
    csv = f"address,hostname,fqdn\n10.0.60.30,a,a.b.{p}\n10.0.60.31,a.b,a.b.{p}\n".encode()
    result = await commit_address_import(
        db_session,
        parse_payload(csv, "x.csv", None),
        current_user=user,
        subnet_id=subnet.id,
        strategy="skip",
    )
    assert result.created == 2, result.errors
    rows = {
        str(r.address): r for r in (await db_session.execute(select(IPAddress))).scalars().all()
    }
    assert rows["10.0.60.30"].forward_zone_id == child.id
    assert rows["10.0.60.31"].forward_zone_id == prim.id


@pytest.mark.asyncio
async def test_json_import_reads_fqdn(db_session: AsyncSession) -> None:
    _, subnet, _, extra, user = await _world(db_session, "js")
    body = json.dumps(
        [{"address": "10.0.60.40", "hostname": "j", "fqdn": f"j.{extra.name}"}]
    ).encode()
    result = await commit_address_import(
        db_session,
        parse_payload(body, "x.json", None),
        current_user=user,
        subnet_id=subnet.id,
        strategy="skip",
    )
    assert result.created == 1, result.errors
    row = (await db_session.execute(select(IPAddress))).scalar_one()
    assert row.forward_zone_id == extra.id
