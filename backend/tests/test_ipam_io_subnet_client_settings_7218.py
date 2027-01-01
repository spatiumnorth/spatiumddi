"""A subnet export carries its domain name and DNS servers back in (#7218).

The export wrote neither, so a space copied by export and import lost both
without a word.
"""

from __future__ import annotations

import io
import uuid
from typing import Any

import openpyxl
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import User
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services.ipam_io.export import export_subtree
from app.services.ipam_io.importer import commit_import, preview_import
from app.services.ipam_io.parser import parse_payload

SERVERS = ["192.0.2.53", "2001:db8::53"]


async def _space(db: AsyncSession) -> IPSpace:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    return space


async def _user(db: AsyncSession) -> User:
    user = User(
        username=f"u-{uuid.uuid4().hex[:6]}",
        email=f"u-{uuid.uuid4().hex[:6]}@example.test",
        display_name="u",
        hashed_password="x",
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return user


async def _source(db: AsyncSession, **settings: Any) -> IPSpace:
    space = await _space(db)
    block = IPBlock(space_id=space.id, network="10.80.0.0/16", name="blk")
    db.add(block)
    await db.flush()
    db.add(
        Subnet(
            space_id=space.id,
            block_id=block.id,
            network="10.80.1.0/24",
            name="n",
            **settings,
        )
    )
    await db.flush()
    return space


async def _subnet(db: AsyncSession, space: IPSpace) -> Subnet:
    return (await db.execute(select(Subnet).where(Subnet.space_id == space.id))).scalar_one()


async def _copy(
    db: AsyncSession, source: IPSpace, target: IPSpace, fmt: str, strategy: str = "fail"
) -> None:
    data, ctype, name = await export_subtree(db, space_id=source.id, format=fmt)
    await commit_import(
        db,
        parse_payload(data, name, ctype),
        current_user=await _user(db),
        space_id=target.id,
        strategy=strategy,
    )


@pytest.mark.parametrize("fmt", ["csv", "json", "xlsx"])
async def test_both_settings_survive_export_and_import(db_session: AsyncSession, fmt: str) -> None:
    source = await _source(db_session, domain_name="floor1.example.net", dns_servers=SERVERS)
    target = await _space(db_session)
    await _copy(db_session, source, target, fmt)
    got = await _subnet(db_session, target)
    assert got.domain_name == "floor1.example.net"
    assert got.dns_servers == SERVERS
    assert not got.custom_fields


async def test_an_overwrite_with_blank_cells_keeps_what_is_stored(
    db_session: AsyncSession,
) -> None:
    source = await _source(db_session)
    target = await _source(db_session, domain_name="keep.example.net", dns_servers=SERVERS)
    await _copy(db_session, source, target, "csv", "overwrite")
    got = await _subnet(db_session, target)
    assert (got.domain_name, got.dns_servers) == ("keep.example.net", SERVERS)


async def test_an_overwrite_sets_them(db_session: AsyncSession) -> None:
    source = await _source(db_session, dns_servers=SERVERS)
    target = await _source(db_session, dns_servers=["198.51.100.1"])
    await _copy(db_session, source, target, "csv", "overwrite")
    assert (await _subnet(db_session, target)).dns_servers == SERVERS


async def test_a_zone_index_is_refused_as_the_api_refuses_it(db_session: AsyncSession) -> None:
    target = await _space(db_session)
    payload = parse_payload(b'network,dns_servers\n10.81.0.0/24,"fe80::1%eth0"\n', "s.csv", None)
    preview = await preview_import(db_session, payload, space_id=target.id)
    assert "zone index" in (preview.errors[0].reason or "")


@pytest.mark.parametrize("fmt", ["csv", "xlsx"])
async def test_a_server_entry_is_written_as_text(db_session: AsyncSession, fmt: str) -> None:
    space = await _source(db_session, dns_servers=["=1+1", "192.0.2.53"])
    data, _, _ = await export_subtree(db_session, space_id=space.id, format=fmt)
    if fmt == "csv":
        assert '"\'=1+1, 192.0.2.53"' in data.decode()
    else:
        sheet = openpyxl.load_workbook(io.BytesIO(data))["subnets"]
        cells = [c for row in sheet.iter_rows() for c in row if "1+1" in str(c.value)]
        assert [(c.data_type, c.value) for c in cells] == [("s", "'=1+1, 192.0.2.53")]
