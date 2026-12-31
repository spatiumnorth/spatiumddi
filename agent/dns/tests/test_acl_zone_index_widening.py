"""An ACL entry left out over its zone index never widens a rendered list."""

from __future__ import annotations

from typing import Any

import pytest

from spatium_dns_agent.drivers.bind9 import (
    _deny_zone_losses,
    _render_acl_statements,
    _render_allow_update,
    _without_zone_index,
    _without_zone_indexes,
)

#: No address in front of the ``%``, so the entry can only be left out.
BAD = "fe80::1::2%eth0"


def _acl(name: str, *values: str) -> dict[str, Any]:
    entries = [{"value": v.removeprefix("!"), "negate": v.startswith("!")} for v in values]
    return {"name": name, "entries": entries}


def _render(acls: list[dict[str, Any]]) -> str:
    return _render_acl_statements(_deny_zone_losses({"acls": acls})["acls"])


@pytest.mark.parametrize("values", [(f"!{BAD}", "any"), ("any", f"!{BAD}")])
def test_an_acl_that_lost_a_negated_entry_renders_none(values: tuple[str, str]) -> None:
    assert _render([_acl("a", *values)]) == 'acl "a" { none; };\n'


def test_a_nested_negated_citation_renders_none() -> None:
    text = _render(
        [_acl("short", BAD, "10.0.0.1"), _acl("mid", "short"), _acl("top", "!mid", "any")]
    )
    assert 'acl "mid" { short; };' in text
    assert 'acl "top" { none; };' in text


def test_a_cycle_ends() -> None:
    assert 'acl "b" { none; };' in _render([_acl("a", "b", BAD), _acl("b", "!a", "any")])


def test_lists_that_negate_a_short_acl_are_closed() -> None:
    out = _deny_zone_losses(
        {
            "acls": [_acl("short", BAD, "10.0.0.1")],
            "options": {"allow_query": ["!short", "any"], "also_notify": ["!short"]},
            "views": [{"name": "v", "match_clients": ["!short", "any"]}],
            "zones": [{"name": "z.", "allow_transfer": ["!short", "any"]}],
        }
    )
    assert out["options"] == {"allow_query": ["none"], "also_notify": ["!short"]}
    assert out["views"][0]["match_clients"] == ["none"]
    assert out["zones"][0]["allow_transfer"] == ["none"]


def test_a_bundle_without_a_zone_index_is_not_touched() -> None:
    bundle = {"acls": [_acl("a", "!10.0.0.1", "any")], "options": {"allow_query": ["!a"]}}
    assert _deny_zone_losses(bundle) is bundle


@pytest.mark.parametrize(
    ("stored", "shipped"),
    [
        ("fe80::1%eth0", "fe80::1"),
        ("!fe80::1%2", "!fe80::1"),
        ("fe80::1%eth0 plain", "fe80::1"),
        ("fe80::1%eth0\nplain/64", "fe80::1/64"),
        ("fe80::%eth0/64", "fe80::/64"),
        ("fe80::1", "fe80::1"),
        ("10.0.0.0/8", "10.0.0.0/8"),
        (BAD, BAD),
        ("office%x", "office%x"),
    ],
)
def test_an_entry_keeps_its_address(stored: str, shipped: str) -> None:
    assert _without_zone_index(stored) == shipped


def test_only_lists_that_match_clients_lose_the_index() -> None:
    zoned = "fe80::1%eth0"
    out = _without_zone_indexes(
        {
            "acls": [_acl("a", f"!{zoned}", "10.0.0.0/8")],
            "options": {
                "allow_query": [f"!{zoned}", "any"],
                "blackhole": ["!a", "any"],
                "also_notify": [zoned],
                "forwarders": [zoned],
            },
            "views": [{"name": "v", "match_clients": ["!a", "any"], "forwarders": [zoned]}],
            "zones": [{"name": "z.", "allow_transfer": [zoned], "masters": [zoned]}],
        }
    )
    closed = _deny_zone_losses(out)
    assert closed is out  # nothing was lost, so nothing is closed
    assert _render_acl_statements(out["acls"]) == 'acl "a" { !fe80::1; 10.0.0.0/8; };\n'
    assert out["options"] == {
        "allow_query": ["!fe80::1", "any"],
        "blackhole": ["!a", "any"],
        "also_notify": [zoned],
        "forwarders": [zoned],
    }
    assert out["views"][0] == {
        "name": "v",
        "match_clients": ["!a", "any"],
        "forwarders": [zoned],
    }
    assert out["zones"][0] == {"name": "z.", "allow_transfer": ["fe80::1"], "masters": [zoned]}


def test_a_bundle_without_a_zone_index_is_the_same_object() -> None:
    bundle = {"acls": [_acl("a", "!10.0.0.1", "any")], "options": {"allow_query": ["!a"]}}
    assert _without_zone_indexes(bundle) is bundle


def test_an_update_source_keeps_its_address() -> None:
    zone = {
        "name": "z.",
        "dynamic_update_enabled": True,
        "update_acl": [{"action": "grant", "match_kind": "ip", "ip_cidr": "fe80::1%eth0"}],
    }
    assert "fe80::1;" in _render_allow_update(zone, None)
