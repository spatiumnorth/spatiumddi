"""An integration edit is held to the same sync-interval floor as its create (#5384)."""

from __future__ import annotations

import importlib

import pytest
from pydantic import ValidationError

# (router module, Update body class, floor in seconds)
_CASES = [
    ("docker", "HostUpdate", 30),
    ("kubernetes", "ClusterUpdate", 30),
    ("proxmox", "NodeUpdate", 30),
    ("tailscale", "TenantUpdate", 30),
    ("unifi", "ControllerUpdate", 30),
    ("opnsense", "RouterUpdate", 30),
    ("panos", "FirewallUpdate", 30),
    ("fortinet", "FirewallUpdate", 30),
    ("meraki", "OrgUpdate", 30),
    ("cloud", "EndpointUpdate", 60),
    ("netbird", "InstanceUpdate", 30),
]


def _model(mod: str, cls: str):
    return getattr(importlib.import_module(f"app.api.v1.{mod}.router"), cls)


@pytest.mark.parametrize("mod,cls,floor", _CASES)
@pytest.mark.parametrize("below", ["floor-1", 1, 0, -5])
def test_update_refuses_interval_below_floor(mod: str, cls: str, floor: int, below) -> None:
    model = _model(mod, cls)
    bad = floor - 1 if below == "floor-1" else below
    with pytest.raises(ValidationError, match="sync_interval_seconds"):
        model(sync_interval_seconds=bad)


@pytest.mark.parametrize("mod,cls,floor", _CASES)
def test_update_accepts_floor_and_omitted(mod: str, cls: str, floor: int) -> None:
    model = _model(mod, cls)
    assert model(sync_interval_seconds=floor).sync_interval_seconds == floor
    assert model().sync_interval_seconds is None
