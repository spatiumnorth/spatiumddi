"""A phone profile without an option 60 match answers its scopes' clients (#6420).

It rendered as a class with no ``test``, which Kea assigns to no packet, so
the options reached nobody. It is now a selector (``member('ALL')``, no
option, so a pool can be restricted to it) and an ``only-in-additional-list``
options class that the attached scopes' subnets list. Measured on
kea-dhcp4 3.2.1.
"""

from __future__ import annotations

from typing import Any

from spatium_dhcp_agent.render_kea import render

ALWAYS: dict[str, Any] = {
    "name": "voip-aaaa",
    "match_expression": "",
    "options": {"tftp-server-name": "always"},
}
MATCHED: dict[str, Any] = {
    "name": "voip-bbbb",
    "match_expression": "substring(option[60].hex,0,4)=='ubnt'",
    "options": {"tftp-server-name": "matched"},
}


def _scope(cidr: str, **over: object) -> dict[str, Any]:
    return {
        "subnet_cidr": cidr,
        "address_family": "ipv4",
        "is_active": True,
        "lease_time": 3600,
        "options": {},
        "pools": [],
        "statics": [],
        **over,
    }


def _render(*scopes: dict[str, Any], phones: list[dict[str, Any]], **over: object) -> Any:
    return render(
        {
            "server": {"dhcp_socket_type": "raw"},
            "global_options": {"lease_time": 3600},
            "scopes": list(scopes),
            "phone_classes": phones,
            **over,
        }
    )["Dhcp4"]


def test_a_profile_without_a_match_is_sent_to_the_scopes_that_list_it() -> None:
    doc = _render(
        _scope("10.0.20.0/24", phone_class_names=["voip-aaaa"]),
        _scope("10.0.21.0/24", phone_class_names=[]),
        phones=[ALWAYS, MATCHED],
    )

    selector, options, matched = doc["client-classes"]
    assert selector == {"name": "voip-aaaa", "test": "member('ALL')"}
    assert options["name"] == "voip-aaaa-options"
    assert options["only-in-additional-list"] is True
    assert "test" not in options
    assert [o["data"] for o in options["option-data"]] == ["always"]
    assert matched["test"] == MATCHED["match_expression"]
    assert "only-in-additional-list" not in matched
    first, second = doc["subnet4"]
    assert first["evaluate-additional-classes"] == ["voip-aaaa-options"]
    assert "evaluate-additional-classes" not in second


def test_it_is_listed_after_the_scopes_pxe_boot_classes() -> None:
    doc = _render(
        _scope("10.0.20.0/24", pxe_class_names=["pxe-a"], phone_class_names=["voip-aaaa"]),
        phones=[ALWAYS],
        pxe_classes=[
            {
                "name": "pxe-a",
                "match_expression": "",
                "next_server": "10.0.0.5",
                "boot_file_name": "ipxe.efi",
            }
        ],
    )

    assert doc["subnet4"][0]["evaluate-additional-classes"] == [
        "pxe-a-boot",
        "voip-aaaa-options",
    ]


def test_an_older_control_planes_bundle_renders_as_before() -> None:
    doc = _render(_scope("10.0.20.0/24"), phones=[ALWAYS])

    (only,) = doc["client-classes"]
    assert only["name"] == "voip-aaaa" and "test" not in only
    assert "evaluate-additional-classes" not in doc["subnet4"][0]
