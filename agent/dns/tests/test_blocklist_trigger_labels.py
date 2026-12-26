"""A policy zone reads some last labels as triggers on addresses or name
servers; a blocking list row with one is left out."""

from __future__ import annotations

import pytest

from spatium_dns_agent.blocklist_names import render_name


@pytest.mark.parametrize(
    "name",
    [
        "32.1.2.0.192.rpz-ip",
        "a.rpz-client-ip",
        "a.rpz-nsdname",
        "a.RPZ-NSIP.",
        "a.\uff52\uff50\uff5a-ip",
    ],
)
def test_a_trigger_row_is_not_rendered(name: str) -> None:
    assert render_name(name) is None


def test_the_label_elsewhere_in_a_name_is_a_name() -> None:
    assert render_name("rpz-ip.example.test") == "rpz-ip.example.test"
