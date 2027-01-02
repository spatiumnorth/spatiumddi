"""#5381 -- the IPAM export carries tags and the import reads them back."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.models.auth import User
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.ipam_io import (
    commit_address_import,
    commit_import,
    export_subtree,
    parse_payload,
)


async def _user(db: AsyncSession) -> User:
    u = User(
        username="tagadmin",
        email="tag@example.com",
        display_name="Tag Admin",
        hashed_password=hash_password("x" * 10),
        is_superadmin=True,
    )
    db.add(u)
    await db.flush()
    return u


async def _tree(db: AsyncSession, name: str) -> tuple[IPSpace, Subnet]:
    space = IPSpace(name=name, description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="b", tags={"tier": "core"})
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="10.7.1.0/24",
        name="n",
        total_ips=254,
        tags={"env": "lab"},
    )
    db.add(subnet)
    await db.flush()
    db.add(
        IPAddress(
            subnet_id=subnet.id,
            address="10.7.1.5",
            status="allocated",
            hostname="h",
            tags={"role": "printer"},
        )
    )
    await db.flush()
    return space, subnet


@pytest.mark.asyncio
async def test_json_export_carries_tags(db_session: AsyncSession) -> None:
    space, _ = await _tree(db_session, "TagsJson")
    data, _, _ = await export_subtree(
        db_session, space_id=space.id, format="json", include_addresses=True
    )
    body = json.loads(data)
    assert body["blocks"][0]["tags"] == {"tier": "core"}
    assert body["subnets"][0]["tags"] == {"env": "lab"}
    assert body["addresses"][0]["tags"] == {"role": "printer"}


@pytest.mark.asyncio
@pytest.mark.parametrize("fmt", ["json", "xlsx"])
async def test_export_import_roundtrip_keeps_tags(db_session: AsyncSession, fmt: str) -> None:
    space, _ = await _tree(db_session, f"TagsSrc-{fmt}")
    data, _, _ = await export_subtree(
        db_session, space_id=space.id, format=fmt, include_addresses=True
    )
    parsed = parse_payload(data, f"rt.{fmt}", None)
    dst_space = IPSpace(name=f"TagsDst-{fmt}", description="")
    db_session.add(dst_space)
    await db_session.flush()
    user = await _user(db_session)
    result = await commit_import(
        db_session, parsed, current_user=user, space_id=dst_space.id, strategy="fail"
    )
    assert not result.errors
    dst = (
        await db_session.execute(select(Subnet).where(Subnet.network == "10.7.1.0/24"))
    ).scalars()
    tags = [s.tags for s in dst if s.space_id != space.id]
    assert tags == [{"env": "lab"}]


@pytest.mark.asyncio
@pytest.mark.parametrize("fmt", ["csv", "json"])
async def test_address_roundtrip_keeps_tags(db_session: AsyncSession, fmt: str) -> None:
    space, src = await _tree(db_session, f"TagsAddr-{fmt}")
    data, _, _ = await export_subtree(
        db_session, subnet_id=src.id, format=fmt, include_addresses=True
    )
    parsed = parse_payload(data, f"rt.{fmt}", None)
    assert parsed.addresses[0]["tags"] == {"role": "printer"}
    # Import into a second subnet carrying nothing yet.
    dst = Subnet(space_id=space.id, block_id=src.block_id, network="10.7.2.0/24", name="d")
    db_session.add(dst)
    await db_session.flush()
    for row in parsed.addresses:
        row["address"] = "10.7.2.9"
    user = await _user(db_session)
    result = await commit_address_import(
        db_session, parsed, current_user=user, subnet_id=dst.id, strategy="fail"
    )
    assert not result.errors
    ip = (
        await db_session.execute(select(IPAddress).where(IPAddress.address == "10.7.2.9"))
    ).scalar_one()
    assert ip.tags == {"role": "printer"}


@pytest.mark.asyncio
async def test_old_files_without_tags_column_still_import(db_session: AsyncSession) -> None:
    space = IPSpace(name="OldFmt", description="")
    db_session.add(space)
    await db_session.flush()
    user = await _user(db_session)
    csv_subnets = b"network,name,description\n10.9.1.0/24,old,\n"
    r = await commit_import(
        db_session,
        parse_payload(csv_subnets, "o.csv", "text/csv"),
        current_user=user,
        space_id=space.id,
        strategy="fail",
    )
    assert not r.errors and r.created_subnets == 1
    s = (
        await db_session.execute(select(Subnet).where(Subnet.network == "10.9.1.0/24"))
    ).scalar_one()
    assert s.tags == {}
    csv_addrs = b"address,hostname\n10.9.1.7,old-host\n"
    ra = await commit_address_import(
        db_session,
        parse_payload(csv_addrs, "a.csv", "text/csv"),
        current_user=user,
        subnet_id=s.id,
        strategy="fail",
    )
    assert not ra.errors


@pytest.mark.asyncio
async def test_non_object_tags_cell_is_a_row_error(db_session: AsyncSession) -> None:
    space, src = await _tree(db_session, "BadTags")
    user = await _user(db_session)
    parsed = parse_payload(b"address,tags\n10.7.1.50,not json\n", "a.csv", "text/csv")
    ra = await commit_address_import(
        db_session, parsed, current_user=user, subnet_id=src.id, strategy="skip"
    )
    assert any("tags" in e for e in ra.errors)
