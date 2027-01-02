"""#5617 / #5616 -- a ``tags`` custom field next to the real ``tags`` column, a
duplicate header, and a bad subnet tags cell in the preview."""

from __future__ import annotations

import io

import pytest
from fastapi import HTTPException
from openpyxl import Workbook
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
from app.services.ipam_io.importer import preview_address_import, preview_import


async def _user(db: AsyncSession) -> User:
    u = User(
        username="cfadmin",
        email="cf@example.com",
        display_name="CF Admin",
        hashed_password=hash_password("x" * 10),
        is_superadmin=True,
    )
    db.add(u)
    await db.flush()
    return u


async def _space(db: AsyncSession, name: str) -> IPSpace:
    space = IPSpace(name=name, description="")
    db.add(space)
    await db.flush()
    return space


async def _tree(db: AsyncSession, name: str) -> tuple[IPSpace, Subnet]:
    space = await _space(db, name)
    block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="10.7.1.0/24",
        name="n",
        total_ips=254,
        tags={"env": "real"},
        custom_fields={"tags": "cf-value", "owner": "ops"},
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
            custom_fields={"tags": "addr-cf", "status": "x"},
        )
    )
    await db.flush()
    return space, subnet


@pytest.mark.asyncio
@pytest.mark.parametrize("fmt", ["csv", "xlsx"])
async def test_subnet_roundtrip_keeps_tags_and_tags_custom_field(
    db_session: AsyncSession, fmt: str
) -> None:
    space, _ = await _tree(db_session, f"CfSrc-{fmt}")
    data, _, _ = await export_subtree(db_session, space_id=space.id, format=fmt)
    parsed = parse_payload(data, f"rt.{fmt}", None)
    assert not parsed.duplicate_headers
    dst = await _space(db_session, f"CfDst-{fmt}")
    user = await _user(db_session)
    preview = await preview_import(db_session, parsed, space_id=dst.id, strategy="fail")
    assert not preview.errors
    result = await commit_import(
        db_session, parsed, current_user=user, space_id=dst.id, strategy="fail"
    )
    assert not result.errors and result.created_subnets == 1
    row = (await db_session.execute(select(Subnet).where(Subnet.space_id == dst.id))).scalar_one()
    assert row.tags == {"env": "real"}
    assert row.custom_fields == {"tags": "cf-value", "owner": "ops"}


@pytest.mark.asyncio
@pytest.mark.parametrize("fmt", ["csv", "xlsx"])
async def test_address_roundtrip_keeps_tags_and_colliding_custom_fields(
    db_session: AsyncSession, fmt: str
) -> None:
    space, src = await _tree(db_session, f"CfAddr-{fmt}")
    data, _, _ = await export_subtree(
        db_session, subnet_id=src.id, format=fmt, include_addresses=True
    )
    parsed = parse_payload(data, f"rt.{fmt}", None)
    assert not parsed.duplicate_headers
    assert parsed.addresses[0]["tags"] == {"role": "printer"}
    assert parsed.addresses[0]["status"] == "allocated"
    assert parsed.addresses[0]["custom_fields"] == {"tags": "addr-cf", "status": "x"}


@pytest.mark.asyncio
async def test_unrelated_custom_field_columns_are_not_prefixed(
    db_session: AsyncSession,
) -> None:
    space, _ = await _tree(db_session, "CfPlain")
    data, _, _ = await export_subtree(db_session, space_id=space.id, format="csv")
    header = data.decode().splitlines()[0].split(",")
    assert header.count("tags") == 1
    assert "cf:tags" in header and "owner" in header


@pytest.mark.asyncio
async def test_duplicate_header_is_named_in_preview_and_refused_at_commit(
    db_session: AsyncSession,
) -> None:
    space = await _space(db_session, "DupHdr")
    user = await _user(db_session)
    parsed = parse_payload(
        b'network,name,tags,tags\n10.9.1.0/24,a,"{""env"":""x""}",other\n', "d.csv", "text/csv"
    )
    preview = await preview_import(db_session, parsed, space_id=space.id, strategy="fail")
    assert any("'tags' appears more than once" in e.reason for e in preview.errors)
    with pytest.raises(HTTPException) as exc:
        await commit_import(
            db_session, parsed, current_user=user, space_id=space.id, strategy="fail"
        )
    assert exc.value.status_code == 422 and "tags" in str(exc.value.detail)


@pytest.mark.asyncio
async def test_duplicate_header_xlsx_and_addresses(db_session: AsyncSession) -> None:
    _, src = await _tree(db_session, "DupHdrX")
    wb = Workbook()
    ws = wb.active
    ws.title = "subnets"
    ws.append(["network", "Tags", "tags"])
    ws.append(["10.9.2.0/24", "{}", "{}"])
    buf = io.BytesIO()
    wb.save(buf)
    parsed = parse_payload(buf.getvalue(), "d.xlsx", None)
    assert len(parsed.duplicate_headers) == 1
    space = await _space(db_session, "DupHdrX2")
    preview = await preview_import(db_session, parsed, space_id=space.id, strategy="fail")
    # Two spellings of one column name both of them (#5711).
    assert any("'Tags' and 'tags' are read as the same column" in e.reason for e in preview.errors)

    addr = parse_payload(b"address,hostname,hostname\n10.7.1.60,a,b\n", "a.csv", "text/csv")
    ap = await preview_address_import(db_session, addr, subnet_id=src.id, strategy="skip")
    assert any("more than once" in e.reason for e in ap.errors)
    with pytest.raises(HTTPException):
        await commit_address_import(
            db_session, addr, current_user=await _user(db_session), subnet_id=src.id
        )


@pytest.mark.asyncio
async def test_bad_subnet_tags_cell_is_a_preview_error(db_session: AsyncSession) -> None:
    space = await _space(db_session, "BadSubTags")
    user = await _user(db_session)
    parsed = parse_payload(
        b'network,name,tags\n10.9.1.0/24,a,"{""env"":""ok""}"\n10.9.2.0/24,b,prod\n'
        b"10.9.3.0/24,c,\n",
        "s.csv",
        "text/csv",
    )
    preview = await preview_import(db_session, parsed, space_id=space.id, strategy="fail")
    assert [(e.network, e.reason) for e in preview.errors] == [
        ("10.9.2.0/24", "tags must be a JSON object")
    ]
    assert "10.9.2.0/24" not in {r.network for r in preview.creates}
    assert {"10.9.1.0/24", "10.9.3.0/24"} <= {r.network for r in preview.creates}
    result = await commit_import(
        db_session, parsed, current_user=user, space_id=space.id, strategy="fail"
    )
    assert result.created_subnets == 2
    assert result.errors == ["10.9.2.0/24: tags must be a JSON object"]


@pytest.mark.asyncio
@pytest.mark.parametrize("fmt", ["csv", "xlsx"])
async def test_address_custom_field_named_network_stays_an_address_file(
    db_session: AsyncSession, fmt: str
) -> None:
    """A ``network`` column makes the CSV reader take the file for subnets, so an
    address custom field of that name must be prefixed too."""
    _, src = await _tree(db_session, f"CfNet-{fmt}")
    addr = (
        await db_session.execute(select(IPAddress).where(IPAddress.subnet_id == src.id))
    ).scalar_one()
    addr.custom_fields = {"network": "lan", "cf:odd": "y", "Vlan": "7"}
    await db_session.flush()
    data, _, _ = await export_subtree(
        db_session, subnet_id=src.id, format=fmt, include_addresses=True
    )
    parsed = parse_payload(data, f"rt.{fmt}", None)
    assert not parsed.duplicate_headers
    assert len(parsed.addresses) == 1
    if fmt == "csv":
        assert not parsed.subnets
    assert parsed.addresses[0]["custom_fields"] == {"network": "lan", "cf:odd": "y", "Vlan": "7"}
