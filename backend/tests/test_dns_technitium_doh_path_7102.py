"""Technitium answers DoH at /dns-query only, so another path is refused (#7102)."""

from __future__ import annotations

from app.services.dns import option_support as table


def test_technitium_refuses_a_changed_doh_path() -> None:
    assert table.refusals("technitium", {"doh_path": "/resolve"}, None) == [
        "doh_path: Technitium answers DNS-over-HTTPS at /dns-query only"
    ]
    # The default may be saved again, and the other drivers still take a path.
    assert table.refusals("technitium", {"doh_path": "/dns-query"}, None) == []
    assert table.refusals("bind9", {"doh_path": "/resolve"}, None) == []
    assert table.refusals("powerdns", {"doh_path": "/resolve"}, None) == []
