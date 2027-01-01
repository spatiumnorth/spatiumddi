"""The catalog says which template fields become a target name (#6425)."""

from __future__ import annotations

from app.services.dns.zone_templates import list_templates


def test_the_host_name_fields_are_marked() -> None:
    marked = {(t.id, key) for t in list_templates() for key in t.name_target_keys}

    assert marked == {
        ("mail-basic", "mx_host"),
        ("active-directory", "dc_hostname"),
        ("mta-sts", "policy_host"),
    }
