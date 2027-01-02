"""Rebinding protection renders ``deny-answer-addresses`` inside a view (#4728).

A view that does not opt in renders byte-identically, and nothing the bundle
carries can inject statements into ``named.conf``.
"""

from __future__ import annotations

import re
from pathlib import Path

from spatium_dns_agent.drivers.bind9 import Bind9Driver


def _view(name: str, **extra: object) -> dict:
    return {
        "name": name,
        "match_clients": ["any"],
        "match_destinations": [],
        "recursion": True,
        "order": 0,
        **extra,
    }


def _render(tmp_path: Path, views: list[dict]) -> str:
    Bind9Driver(state_dir=tmp_path).render(
        {
            "server": {"name": "s1", "driver": "bind9"},
            "options": {},
            "acls": [],
            "views": views,
            "zones": [],
            "blocklists": [],
            "tsig_keys": [],
            "pending_ops": [],
        }
    )
    return (tmp_path / "rendered.new" / "named.conf").read_text()


def _block(conf: str, name: str) -> str:
    return re.search(rf'view "{name}" \{{\n(.*?)\n\}};', conf, re.S).group(1)  # type: ignore[union-attr]


def test_deny_answers_render_in_the_view_with_except_from(tmp_path: Path) -> None:
    conf = _render(
        tmp_path,
        [
            _view(
                "guest",
                deny_answers={
                    "addresses": ["10.0.0.0/8", "fc00::/7"],
                    "except_from": ["Partner.Example.com", "corp.example."],
                },
            ),
            _view("staff"),
        ],
    )
    assert (
        '    deny-answer-addresses { 10.0.0.0/8; fc00::/7; } '
        'except-from { "partner.example.com"; "corp.example"; };'
    ) in _block(conf, "guest")
    assert "deny-answer" not in _block(conf, "staff")


def test_view_without_a_block_renders_as_before(tmp_path: Path) -> None:
    assert "deny-answer" not in _render(tmp_path, [_view("guest"), _view("staff")])


def test_no_exceptions_omits_except_from(tmp_path: Path) -> None:
    conf = _render(
        tmp_path, [_view("guest", deny_answers={"addresses": ["10.0.0.0/8"], "except_from": []})]
    )
    assert "    deny-answer-addresses { 10.0.0.0/8; };" in _block(conf, "guest")
    assert "except-from" not in conf


def test_injected_elements_are_dropped_not_rendered(tmp_path: Path) -> None:
    conf = _render(
        tmp_path,
        [
            _view(
                "guest",
                deny_answers={
                    "addresses": ["10.0.0.0/8; }; options { x", "not-an-ip", "fe80::1%eth0", "192.168.1.5"],
                    "except_from": ['x"; }; zone "evil', "ok.example.com", "a b"],
                },
            )
        ],
    )
    guest = _block(conf, "guest")
    assert "deny-answer-addresses { 192.168.1.5/32; }" in guest
    assert 'except-from { "ok.example.com"; }' in guest
    assert "evil" not in conf and "not-an-ip" not in conf and "%" not in conf


def test_no_usable_address_renders_no_filter(tmp_path: Path) -> None:
    conf = _render(tmp_path, [_view("guest", deny_answers={"addresses": ["junk"]})])
    assert "deny-answer" not in conf
