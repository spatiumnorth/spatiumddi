"""A first-stage rule of a profile with a chain rule gives iPXE nothing (#6539).

The control plane writes the chain rule's own user-class test and sends
``excludes_ipxe`` on the first-stage rules; see
``backend/tests/test_dhcp_pxe_ipxe_chain_6539.py``.
"""

from __future__ import annotations

from typing import Any

from spatium_dhcp_agent.render_kea import IPXE_USER_CLASS_TEST, render


def _rule(name: str, expr: str, **kw: Any) -> dict[str, Any]:
    return {
        "name": name,
        "match_expression": expr,
        "next_server": "192.0.2.10",
        "boot_file_name": f"{name}.efi",
        **kw,
    }


def _classes(*rules: dict[str, Any]) -> dict[str, dict[str, Any]]:
    doc = render(
        {
            "server": {},
            "scopes": [
                {
                    "subnet_cidr": "192.0.2.0/24",
                    "pxe_class_names": [r["name"] for r in rules],
                }
            ],
            "pxe_classes": list(rules),
        }
    )["Dhcp4"]
    return {c["name"]: c for c in doc["client-classes"]}


def test_only_the_boot_class_leaves_ipxe_out() -> None:
    classes = _classes(_rule("fw", "arch-test", excludes_ipxe=True))

    # The selector, which a pool can be restricted to, still matches iPXE.
    assert classes["fw"]["test"] == "arch-test"
    assert classes["fw-boot"]["test"] == (
        f"member('fw') and not ({IPXE_USER_CLASS_TEST})"
    )


def test_a_catch_all_first_stage_rule_leaves_ipxe_out_too() -> None:
    classes = _classes(_rule("any", "", excludes_ipxe=True))

    assert classes["any"]["test"] == "member('ALL')"
    assert classes["any-boot"]["test"] == (
        f"member('any') and not ({IPXE_USER_CLASS_TEST})"
    )


def test_a_rule_without_the_flag_renders_as_before() -> None:
    classes = _classes(_rule("fw", "arch-test"), _rule("any", ""))

    assert classes["fw-boot"]["test"] == "member('fw')"
    assert "test" not in classes["any-boot"]
