"""#5711 -- custom fields "Cost Center" and "cost_center" are two fields; the
duplicate-header check must not read them as one column named twice."""

from __future__ import annotations

import pytest

from app.services.ipam_io import parse_payload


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
