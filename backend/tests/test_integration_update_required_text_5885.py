"""An integration edit refuses a blank required text field its create refuses (#5885)."""

from __future__ import annotations

import importlib

import pytest
from pydantic import ValidationError

# (router module, Update body class, field, blank value the create refuses)
_CASES = [
    ("vsphere", "TargetUpdate", "username", ""),
    ("vsphere", "TargetUpdate", "username", "   "),
    ("panos", "FirewallUpdate", "host", ""),
    ("panos", "FirewallUpdate", "port", 0),
    ("fortinet", "FirewallUpdate", "host", ""),
    ("fortinet", "FirewallUpdate", "port", 70000),
    ("opnsense", "RouterUpdate", "host", ""),
    ("opnsense", "RouterUpdate", "port", 0),
    ("opnsense", "RouterUpdate", "api_key", "  "),
    ("meraki", "OrgUpdate", "org_id", " "),
    ("meraki", "OrgUpdate", "base_url", "ftp://x"),
    ("tailscale", "TenantUpdate", "tailnet", ""),
    ("tailscale", "TenantUpdate", "cgnat_cidr", ""),
    ("tailscale", "TenantUpdate", "ipv6_cidr", "not-a-cidr"),
    ("docker", "HostUpdate", "endpoint", " "),
    ("docker", "HostUpdate", "connection_type", "ssh"),
    ("kubernetes", "ClusterUpdate", "api_server_url", "ftp://x"),
    ("kubernetes", "ClusterUpdate", "pod_cidr", "nope"),
    ("unifi", "ControllerUpdate", "mode", "other"),
    ("unifi", "ControllerUpdate", "auth_kind", "other"),
    ("unifi", "ControllerUpdate", "port", 0),
    ("proxmox", "NodeUpdate", "host", ""),
    ("proxmox", "NodeUpdate", "port", 0),
    ("proxmox", "NodeUpdate", "token_id", ""),
    ("cloud", "EndpointUpdate", "name", "   "),
]


def _model(mod: str, cls: str):
    return getattr(importlib.import_module(f"app.api.v1.{mod}.router"), cls)


@pytest.mark.parametrize("mod,cls,field,bad", _CASES)
def test_update_refuses_what_create_refuses(mod: str, cls: str, field: str, bad) -> None:
    with pytest.raises(ValidationError, match=field):
        _model(mod, cls)(**{field: bad})


def test_vsphere_update_strips_and_keeps_valid_username() -> None:
    m = _model("vsphere", "TargetUpdate")
    assert m(username="  svc@vsphere.local ").username == "svc@vsphere.local"
    assert m().username is None


def test_vsphere_update_refusal_names_create_words() -> None:
    with pytest.raises(ValidationError, match=r"username is required \(e\.g\. svc-spatium"):
        _model("vsphere", "TargetUpdate")(username="")
