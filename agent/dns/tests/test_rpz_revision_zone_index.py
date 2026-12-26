"""A policy zone file written before the renderer changed is not reused."""

from __future__ import annotations

from spatium_dns_agent.drivers import bind9


def test_an_older_render_is_not_linked_forward() -> None:
    assert bind9._rpz_render_key({"rpz_sha256": "a" * 64}) != "r4:" + "a" * 64
