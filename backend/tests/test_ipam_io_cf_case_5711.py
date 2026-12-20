"""#5711 -- custom fields "Cost Center" and "cost_center" are two fields; the
duplicate-header check must not read them as one column named twice."""

from __future__ import annotations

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
from app.services.ipam_io.importer import preview_address_import, preview_import


def test_distinct_custom_field_names_are_not_duplicate_headers() -> None:
    parsed = parse_payload(
        b"network,name,Cost Center,cost_center\n10.9.5.0/24,a,1,2\n", "s.csv", "text/csv"
    )
    assert not parsed.duplicate_headers
    assert parsed.subnets[0]["custom_fields"] == {"Cost Center": "1", "cost_center": "2"}


def test_address_export_with_both_names_parses() -> None:
    parsed = parse_payload(
        b"address,hostname,Cost Center,cost_center\n10.9.5.9,h,1,2\n", "a.csv", "text/csv"
    )
    assert not parsed.duplicate_headers
    assert parsed.addresses[0]["custom_fields"] == {"Cost Center": "1", "cost_center": "2"}


def test_builtin_and_same_custom_name_still_duplicates_with_hint() -> None:
    parsed = parse_payload(b"network,Tags,tags\n10.9.5.0/24,{},{}\n", "s.csv", "text/csv")
    assert len(parsed.duplicate_headers) == 1
    assert "cf:<name>" in parsed.duplicate_headers[0]
    same = parse_payload(b"network,Owner,Owner\n10.9.5.0/24,a,b\n", "s.csv", "text/csv")
    assert len(same.duplicate_headers) == 1
    pre = parse_payload(
        b"network,cf:Cost Center,cf:cost_center\n10.9.5.0/24,1,2\n", "s.csv", "text/csv"
    )
    assert not pre.duplicate_headers


# The built-in columns are those of the table being read, not of both.
_SUBNET_CF_NAMES = ["address", "hostname", "fqdn", "mac_address", "duid", "icon", "subnet"]
_ADDRESS_CF_NAMES = ["name", "gateway", "space", "block"]


def _xlsx(sheet: str, headers: list[str], row: list[str]) -> bytes:
    import io

    from openpyxl import Workbook

    wb = Workbook()
    ws = wb.active
    ws.title = sheet
    ws.append(headers)
    ws.append(row)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


@pytest.mark.parametrize("name", _SUBNET_CF_NAMES)
def test_subnet_custom_fields_named_like_address_columns(name: str) -> None:
    hdr = f"network,{name.title()},{name}\n10.9.5.0/24,1,2\n".encode()
    parsed = parse_payload(hdr, "s.csv", "text/csv")
    assert not parsed.duplicate_headers
    assert parsed.subnets[0]["custom_fields"] == {name.title(): "1", name: "2"}
    x = parse_payload(
        _xlsx("subnets", ["network", name.title(), name], ["10.9.5.0/24", "1", "2"]), "s.xlsx", None
    )
    assert not x.duplicate_headers


@pytest.mark.parametrize("name", _ADDRESS_CF_NAMES)
def test_address_custom_fields_named_like_subnet_columns(name: str) -> None:
    hdr = f"address,{name.title()},{name}\n10.9.5.9,1,2\n".encode()
    parsed = parse_payload(hdr, "a.csv", "text/csv")
    assert not parsed.duplicate_headers
    assert parsed.addresses[0]["custom_fields"] == {name.title(): "1", name: "2"}
    x = parse_payload(
        _xlsx("addresses", ["address", name.title(), name], ["10.9.5.9", "1", "2"]), "a.xlsx", None
    )
    assert not x.duplicate_headers


def test_real_builtin_duplicate_on_each_table_still_refused() -> None:
    s = parse_payload(b"network,Name,name\n10.9.5.0/24,a,b\n", "s.csv", "text/csv")
    assert len(s.duplicate_headers) == 1
    a = parse_payload(b"address,Hostname,hostname\n10.9.5.9,a,b\n", "a.csv", "text/csv")
    assert len(a.duplicate_headers) == 1
    x = parse_payload(_xlsx("addresses", ["address", "IP", "ip"], ["1", "2", "3"]), "a.xlsx", None)
    assert len(x.duplicate_headers) == 1


def test_bare_and_prefixed_custom_field_are_one_column() -> None:
    parsed = parse_payload(b"network,Owner,cf:Owner\n10.9.5.0/24,a,b\n", "s.csv", "text/csv")
    assert len(parsed.duplicate_headers) == 1
    assert "cf:<name>" not in parsed.duplicate_headers[0]
    addr = parse_payload(b"address,cf:Owner,Owner\n10.9.5.9,a,b\n", "a.csv", "text/csv")
    assert len(addr.duplicate_headers) == 1
    x = parse_payload(
        _xlsx("subnets", ["network", "Owner", "cf:Owner"], ["10.9.5.0/24", "1", "2"]),
        "s.xlsx",
        None,
    )
    assert len(x.duplicate_headers) == 1


@pytest.mark.parametrize(
    ("sheet", "headers", "row"),
    [
        ("Sheet1", ["network", "Hostname", "hostname"], ["10.9.5.0/24", "1", "2"]),
        ("Addresses", ["address", "Name", "name"], ["10.9.5.9", "1", "2"]),
        ("SUBNETS", ["network", "Subnet", "subnet"], ["10.9.5.0/24", "1", "2"]),
    ],
)
def test_single_sheet_workbook_sniffs_the_table_for_the_header_check(
    sheet: str, headers: list[str], row: list[str]
) -> None:
    """A workbook whose one sheet is not named ``subnets`` / ``addresses`` (any
    other case included) is sniffed, and the header check follows the sniff."""
    x = parse_payload(_xlsx(sheet, headers, row), "w.xlsx", None)
    assert not x.duplicate_headers
    rows = x.subnets or x.addresses
    assert rows[0]["custom_fields"] == {headers[1]: "1", headers[2]: "2"}


@pytest.mark.parametrize(
    "csv",
    [
        # A subnet ``custom_fields`` cell is text, so the coercer stores it as a
        # custom field: its cf: spelling is the same field.
        b"network,custom_fields,cf:custom_fields\n10.9.5.0/24,a,b\n",
        # The coercer unescapes a header, so ``'=x`` is the field ``=x``.
        b"network,'=x,cf:=x\n10.9.5.0/24,a,b\n",
        b"address,'=x,cf:=x\n10.9.5.9,a,b\n",
    ],
    ids=["subnet-custom_fields", "subnet-escaped", "address-escaped"],
)
def test_headers_the_coercer_stores_under_one_key_are_refused(csv: bytes) -> None:
    parsed = parse_payload(csv, "x.csv", "text/csv")
    assert len(parsed.duplicate_headers) == 1


def test_subnet_custom_fields_spellings_are_two_fields() -> None:
    parsed = parse_payload(
        b"network,CustomFields,custom_fields\n10.9.5.0/24,a,b\n", "s.csv", "text/csv"
    )
    assert not parsed.duplicate_headers
    assert parsed.subnets[0]["custom_fields"] == {"CustomFields": "a", "custom_fields": "b"}


async def _roundtrip_tree(db_session: AsyncSession, label: str) -> tuple[IPSpace, Subnet]:
    space = IPSpace(name=f"Rt5711-{label}", description="")
    db_session.add(space)
    await db_session.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="b")
    db_session.add(block)
    await db_session.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="10.57.1.0/24",
        name="n",
        total_ips=254,
        custom_fields={"Hostname": "H", "hostname": "h"},
    )
    db_session.add(subnet)
    await db_session.flush()
    db_session.add(
        IPAddress(
            subnet_id=subnet.id,
            address="10.57.1.5",
            status="allocated",
            hostname="host",
            custom_fields={"Name": "N", "name": "n"},
        )
    )
    await db_session.flush()
    return space, subnet


@pytest.mark.asyncio
@pytest.mark.parametrize("fmt", ["csv", "xlsx"])
async def test_export_round_trip_with_case_twin_custom_fields(
    db_session: AsyncSession, fmt: str
) -> None:
    """The app's own export of a subnet with ``Hostname`` + ``hostname`` and an
    address with ``Name`` + ``name`` imports back with every value."""
    space, src = await _roundtrip_tree(db_session, fmt)
    user = User(
        username=f"rt5711{fmt}",
        email=f"rt5711{fmt}@example.com",
        display_name="rt",
        hashed_password=hash_password("x" * 10),
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.flush()

    data, _, _ = await export_subtree(db_session, space_id=space.id, format=fmt)
    parsed = parse_payload(data, f"rt.{fmt}", None)
    assert not parsed.duplicate_headers
    dst = IPSpace(name=f"Rt5711Dst-{fmt}", description="")
    db_session.add(dst)
    await db_session.flush()
    preview = await preview_import(db_session, parsed, space_id=dst.id, strategy="fail")
    assert not preview.errors
    result = await commit_import(
        db_session, parsed, current_user=user, space_id=dst.id, strategy="fail"
    )
    assert not result.errors and result.created_subnets == 1
    row = (await db_session.execute(select(Subnet).where(Subnet.space_id == dst.id))).scalar_one()
    assert row.custom_fields == {"Hostname": "H", "hostname": "h"}

    data, _, _ = await export_subtree(
        db_session, subnet_id=src.id, format=fmt, include_addresses=True
    )
    parsed = parse_payload(data, f"rt.{fmt}", None)
    assert not parsed.duplicate_headers
    ap = await preview_address_import(db_session, parsed, subnet_id=row.id, strategy="skip")
    assert not ap.errors
    await commit_address_import(db_session, parsed, current_user=user, subnet_id=row.id)
    addr = (
        await db_session.execute(
            select(IPAddress).where(IPAddress.subnet_id == row.id, IPAddress.address == "10.57.1.5")
        )
    ).scalar_one()
    assert addr.custom_fields == {"Name": "N", "name": "n"}


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        (
            ["network", "VLAN", "VLAN ID"],
            "columns 'VLAN' and 'VLAN ID' are read as the same column",
        ),
        (
            ["network", "Owner", "cf:Owner"],
            "columns 'Owner' and 'cf:Owner' are read as the same column",
        ),
        (["network", "tags", "tags"], "column 'tags' appears more than once"),
    ],
)
def test_duplicate_header_message_names_both_spellings(headers: list[str], expected: str) -> None:
    """A collision of two different spellings names both of them (#5711)."""
    from app.services.ipam_io.parser import _duplicate_headers

    msgs = _duplicate_headers(headers, "CSV header", False)
    assert len(msgs) == 1
    assert expected in msgs[0]


def test_duplicate_header_message_names_both_on_addresses() -> None:
    from app.services.ipam_io.parser import _duplicate_headers

    msgs = _duplicate_headers(["IP", "IP Address"], "CSV header", True)
    assert len(msgs) == 1
    assert "columns 'IP' and 'IP Address' are read as the same column" in msgs[0]
