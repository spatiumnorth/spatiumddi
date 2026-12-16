"""#5711 -- custom fields "Cost Center" and "cost_center" are two fields; the
duplicate-header check must not read them as one column named twice."""

from __future__ import annotations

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
