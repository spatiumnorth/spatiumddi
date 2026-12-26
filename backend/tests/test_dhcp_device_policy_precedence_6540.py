"""The Config tab shows a device policy winning over the scope's option (#6540).

The agent's renderer does the same
(``agent/dhcp/tests/test_render_kea_device_policy_precedence_6540.py``).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from app.drivers.dhcp.base import (
    ConfigBundle,
    DevicePolicyClassDef,
    PoolDef,
    ScopeDef,
    ServerOptionsDef,
)
from app.drivers.dhcp.kea import KeaDriver
from app.services.dhcp_import import parse_kea_config


def _render(*policies: DevicePolicyClassDef, **scope: Any) -> dict[str, Any]:
    bundle = ConfigBundle(
        server_id="00000000-0000-0000-0000-000000000000",
        server_name="kea-policy-test",
        driver="kea",
        roles=(),
        options=ServerOptionsDef(options={}, lease_time=3600),
        scopes=(ScopeDef(subnet_cidr="192.0.2.0/24", **scope),),
        client_classes=(),
        generated_at=datetime.now(UTC),
        device_policy_classes=policies,
    )
    return json.loads(KeaDriver().render_config(bundle))["Dhcp4"]


def _policy(name: str, dns: str) -> DevicePolicyClassDef:
    return DevicePolicyClassDef(name=name, match_expression="true", options={"dns-servers": dns})


def _tags(node: dict[str, Any]) -> list[tuple[str, list[str] | None]]:
    return [(e["data"], e.get("client-classes")) for e in node["option-data"]]


def test_subnet_and_pool_carry_the_policy_value_in_priority_order() -> None:
    doc = _render(
        _policy("first", "192.0.2.51"),
        _policy("second", "192.0.2.52"),
        options={"dns-servers": "192.0.2.1"},
        pools=(
            PoolDef(
                start_ip="192.0.2.10",
                end_ip="192.0.2.20",
                options_override={"dns-servers": "192.0.2.2"},
            ),
        ),
    )

    (subnet,) = doc["subnet4"]
    helper = subnet["option-data"][1]["client-classes"][0]
    for node, own in ((subnet, "192.0.2.1"), (subnet["pools"][0], "192.0.2.2")):
        assert _tags(node) == [
            ("192.0.2.51", ["first"]),
            ("192.0.2.52", [helper]),
            (own, None),
        ]
    classes = [c["name"] for c in doc["client-classes"]]
    assert classes == ["first", "second", helper]
    assert doc["client-classes"][2]["test"] == "member('second') and not member('first')"


def test_a_scope_without_the_option_is_left_alone() -> None:
    doc = _render(_policy("p", "192.0.2.53"), options={"routers": "192.0.2.254"})

    assert _tags(doc["subnet4"][0]) == [("192.0.2.254", None)]
    assert [c["name"] for c in doc["client-classes"]] == ["p"]


def test_the_importer_does_not_take_a_policy_s_value_for_the_scope_s() -> None:
    """Our own rendered file carries the policy's copy beside the scope's. The
    two spell option 150 differently, so the copy would import as a second
    option of the scope."""
    doc = _render(
        DevicePolicyClassDef(
            name="spatium-device-phones",
            match_expression="true",
            options={"code:150": "192.0.2.51"},
        ),
        options={"tftp-server-address": ["192.0.2.1"]},
    )

    (scope,) = parse_kea_config(json.dumps({"Dhcp4": doc}).encode()).scopes

    assert scope.options == {"tftp-server-address": "192.0.2.1"}
