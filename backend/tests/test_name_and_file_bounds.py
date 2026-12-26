"""Sizes a short request may not name, and forms a name may not take.

A zone file's ``$GENERATE`` range, a name template's padding width, a blocking
list entry, and the value ACME ``/update`` stores.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.api.v1.acme.router import ACMEUpdateRequest
from app.api.v1.ipam.templates_router import _validate_child_layout as door_layout
from app.api.v1.multicast.router import MulticastBulkAllocateRequest
from app.core.blocklist_names import clean_entry_name, clean_exception_name, render_name
from app.core.name_templates import name_template_error
from app.services.dns_io.parser import ZoneParseError, parse_zone_file
from app.services.ipam.templates import TemplateError
from app.services.ipam.templates import _validate_child_layout as apply_layout

# The last one spells 1000 in Arabic-Indic digits, which format() reads.
WIDE = [
    "x{n:\u0661\u0660\u0660\u0660}",
    "x{n:100}",
    "x{n:4000}",
    "x{n:>500}",
    "x{n:.500f}",
    "x{n:{oct1}}",
    "x{n.real:5}",
]


@pytest.mark.parametrize("template", WIDE)
def test_a_wide_template_is_refused_at_every_door(template: str) -> None:
    layout = {"children": [{"prefix": 24, "name_template": template}]}
    with pytest.raises(ValueError):
        door_layout(layout)
    # A template stored before the bound, when it is applied.
    with pytest.raises(TemplateError):
        apply_layout(layout, 16)
    with pytest.raises(ValidationError):
        MulticastBulkAllocateRequest(
            space_id="00000000-0000-0000-0000-000000000001",
            count=1,
            name_template=template,
            start_address="239.1.1.1",
        )


def test_ordinary_templates_pass() -> None:
    for template in ("net-{n}", "net-{n:03d}", "c{n:099}-{oct3}-{oct4:x}", "{{n}}-{n:5}"):
        assert name_template_error(template) is None, template
    assert name_template_error("a" * 256) is not None


def _generated(*lines: str) -> str:
    return "$TTL 60\n" + "".join(f"{line}\n" for line in lines)


@pytest.mark.parametrize(
    "lines",
    [
        ["$GENERATE 1-10001 h$ A 192.0.2.1"],
        ["$generate 1-40000 h$ A 192.0.2.1"],
        ["$GENERATE 1-6000 a$ A 192.0.2.1", "$GENERATE 1-6000 b$ A 192.0.2.1"],
        ["$GENERATE (1-20000) h$ A 192.0.2.1"],
        # A second directive on the line of the first, which the reader runs.
        ["$GENERATE 1-1 a$ A 192.0.2.1()$GENERATE 1-20000 b$ A 192.0.2.1"],
        ["$GENERATE 1-1 a$ A 192.0.2.1(", ")$GENERATE 1-20000 b$ A 192.0.2.1"],
    ],
)
def test_a_range_over_the_bound_is_refused(lines: list[str]) -> None:
    with pytest.raises(ZoneParseError, match="10,000"):
        parse_zone_file(_generated(*lines), "example.test")


def test_ranges_within_the_bound_are_read() -> None:
    parsed = parse_zone_file(
        _generated("$GENERATE 1-254 h$ A 192.0.2.$", "$GENERATE 0-20000/10 s$ A 192.0.2.1"),
        "example.test",
    )
    assert len(parsed.records) == 254 + 2001
    # The word inside a value is not the directive.
    assert parse_zone_file(_generated('t TXT "$GENERATE 1-99999"'), "example.test").records


@pytest.mark.parametrize(
    "name",
    [
        "32.1.2.0.192.rpz-ip",
        "24.0.2.0.192.rpz-client-ip",
        "ns.example.rpz-nsdname",
        "x.RPZ-NSIP",
        # Full-width letters, which the A-label form turns into the label.
        "a.\uff52\uff50\uff5a-ip",
    ],
)
def test_a_trigger_label_is_no_entry(name: str) -> None:
    for door in (clean_entry_name, clean_exception_name):
        with pytest.raises(ValueError):
            door(name)
    assert render_name(name.lower()) is None


@pytest.mark.parametrize(
    "name", ["$generate 1-3 a$.example.test", "$include /tmp/x.db ;", "$origin example.test"]
)
def test_a_directive_is_no_entry(name: str) -> None:
    with pytest.raises(ValueError):
        clean_entry_name(name)
    assert render_name(name) is None


@pytest.mark.parametrize("value", ["one\ntwo", "one\rtwo", "one\x00two"])
def test_acme_update_takes_the_record_apis_values_only(value: str) -> None:
    with pytest.raises(ValidationError):
        ACMEUpdateRequest(subdomain="s", txt=value)


def test_acme_update_keeps_an_ordinary_value_and_the_empty_one() -> None:
    assert ACMEUpdateRequest(subdomain="s", txt="a" * 43).txt == "a" * 43
    assert ACMEUpdateRequest(subdomain="s", txt="").txt == ""
