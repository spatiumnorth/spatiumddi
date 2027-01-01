"""The DHCP headless Services list a pod before it is ready (#7209).

An HA pair writes Kea's peer URLs from those names. A pod that has just started
is not ready, so without ``publishNotReadyAddresses`` it finds neither itself
nor, during a rolling restart, its partner.

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_dhcp_headless_not_ready_7209.py -v
"""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent.parent


@pytest.mark.parametrize(
    "path",
    ["charts/spatiumddi/templates/dhcp-agent.yaml", "k8s/dhcp/service-dhcp.yaml"],
)
def test_headless_service_publishes_not_ready_addresses(path: str) -> None:
    documents = (ROOT / path).read_text().split("\n---")
    headless = [d for d in documents if "clusterIP: None" in d]
    assert headless
    for document in headless:
        assert "\n  publishNotReadyAddresses: true\n" in document
