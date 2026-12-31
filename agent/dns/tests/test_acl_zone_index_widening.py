"""An ACL entry left out over its zone index never widens a rendered list."""

from __future__ import annotations

from typing import Any

import pytest

from spatium_dns_agent.drivers.bind9 import _deny_zone_losses, _render_acl_statements

BAD = "fe80::1%eth0 plain"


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
