"""The appliance's neighbour table has room for a flat LAN (#6123).

The Linux default of 1024 entries is one table for the node and its pods.

    python3 -m pytest appliance/tests/test_neighbour_table_sysctl.py -v
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DROPIN = REPO / "appliance/mkosi.extra/etc/sysctl.d/60-spatium-net.conf"
KEY = re.compile(r"^\s*net\.ipv4\.neigh\.default\.(gc_thresh[123])\s*=\s*(\d+)", re.M)


def test_dropin_raises_the_three_limits() -> None:
    assert {k: int(v) for k, v in KEY.findall(DROPIN.read_text())} == {
        "gc_thresh1": 1024,
        "gc_thresh2": 4096,
        "gc_thresh3": 8192,
    }


def test_docs_name_the_limits() -> None:
    ipam = (REPO / "docs/features/IPAM.md").read_text()
    assert "gc_thresh3" in ipam
    assert "gc_thresh3" in (REPO / "docs/deployment/APPLIANCE.md").read_text()
