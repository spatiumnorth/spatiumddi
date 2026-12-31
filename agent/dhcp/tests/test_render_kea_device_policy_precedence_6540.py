"""A device policy's options win over the scope's and the pool's (#6540).

Kea takes an option from the pool and subnet before any class, so the policy's
value is written into each of them too, tagged with the policy's class. The
control plane's preview does the same
(``backend/tests/test_dhcp_device_policy_precedence_6540.py``).
"""

from __future__ import annotations

from typing import Any

from spatium_dhcp_agent.render_kea import render


def _policy(name: str, **options: Any) -> dict[str, Any]:
    return {
        "name": name,
        "match_expression": f"option[60].hex == '{name}'",
        "options": {k.replace("_", "-"): v for k, v in options.items()},
    }


def _render(
    policies: list[dict[str, Any]],
    *,
    options: dict[str, Any],
    pool_options: dict[str, Any] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    return render(
        {
            "server": {},
            "scopes": [
                {
                    "subnet_cidr": "192.0.2.0/24",
                    "options": options,
                    "pools": [
                        {
                            "start_ip": "192.0.2.10",
                            "end_ip": "192.0.2.20",
                            "options_override": pool_options,
                        }
                    ],
                    "statics": [
                        {
                            "ip_address": "192.0.2.30",
                            "mac_address": "02:00:00:00:00:01",
                            "options_override": {"dns-servers": "192.0.2.9"},
                        }
                    ],
                }
            ],
            "device_policy_classes": policies,
            **extra,
        }
    )["Dhcp4"]


def _entries(node: dict[str, Any]) -> list[tuple[Any, str, list[str] | None]]:
    return [
        (e.get("name") or e.get("code"), e["data"], e.get("client-classes"))
        for e in node.get("option-data", [])
    ]


def test_the_policy_value_is_tagged_in_the_subnet_and_the_pool() -> None:
    doc = _render(
        [_policy("p", dns_servers="192.0.2.53", ntp_servers="192.0.2.123")],
        options={"dns-servers": "192.0.2.1"},
        pool_options={"dns-servers": "192.0.2.2"},
    )

    (subnet,) = doc["subnet4"]
    name = "domain-name-servers"
    for node, own in ((subnet, "192.0.2.1"), (subnet["pools"][0], "192.0.2.2")):
        # Not the NTP server: the scope sets none, the class delivers it.
        assert _entries(node) == [(name, "192.0.2.53", ["p"]), (name, own, None)]
    # A reservation's own option stays the only one, and Kea takes it first.
    assert _entries(subnet["reservations"][0]) == [(name, "192.0.2.9", None)]


def test_a_scope_without_the_option_is_unaffected() -> None:
    options = {"routers": "192.0.2.254"}
    with_policy = _render([_policy("p", dns_servers="192.0.2.53")], options=options)
    without = _render([], options=options)

    assert with_policy["subnet4"] == without["subnet4"]


def test_overlapping_policies_get_tags_that_cannot_both_match() -> None:
    doc = _render(
        [
            _policy("first", dns_servers="192.0.2.51"),
            _policy("other", ntp_servers="192.0.2.123"),
            _policy("third", dns_servers="192.0.2.53", ntp_servers="192.0.2.124"),
        ],
        options={"dns-servers": "192.0.2.1", "ntp-servers": "192.0.2.2"},
    )

    classes = {c["name"]: c.get("test") for c in doc["client-classes"]}
    tags = {
        data: tag[0] for _, data, tag in _entries(doc["subnet4"][0]) if tag is not None
    }
    assert tags["192.0.2.51"] == "first"
    assert tags["192.0.2.123"] == "other"
    assert classes[tags["192.0.2.53"]] == "member('third') and not member('first')"
    assert classes[tags["192.0.2.124"]] == "member('third') and not member('other')"
    # A helper class refers only to classes declared before it.
    order = list(classes)
    assert order[:3] == ["first", "other", "third"]


def test_one_option_written_by_name_and_by_code_is_one_option() -> None:
    doc = _render(
        [
            _policy("named", tftp_server_address="192.0.2.55"),
            {
                "name": "coded",
                "match_expression": "true",
                "options": {"code:150": "192.0.2.57"},
            },
        ],
        options={"code:150": "192.0.2.77"},
        option_defs=[{"name": "o150", "code": 150, "space": "dhcp4"}],
    )

    entries = _entries(doc["subnet4"][0])
    assert [(data, bool(tag)) for _, data, tag in entries] == [
        ("192.0.2.55", True),
        ("192.0.2.57", True),
        ("192.0.2.77", False),
    ]
    assert entries[1][2] != ["coded"]


def test_client_classes_and_phone_profiles_are_left_alone() -> None:
    options = {"dns-servers": "192.0.2.53"}
    doc = _render(
        [],
        options={"dns-servers": "192.0.2.1"},
        client_classes=[{"name": "c", "match_expression": "true", "options": options}],
        phone_classes=[{"name": "p", "match_expression": "true", "options": options}],
    )

    assert _entries(doc["subnet4"][0]) == [("domain-name-servers", "192.0.2.1", None)]


def test_a_policy_without_a_test_tags_nothing() -> None:
    doc = _render(
        [{"name": "p", "options": {"dns-servers": "192.0.2.53"}}],
        options={"dns-servers": "192.0.2.1"},
    )

    assert _entries(doc["subnet4"][0]) == [("domain-name-servers", "192.0.2.1", None)]
