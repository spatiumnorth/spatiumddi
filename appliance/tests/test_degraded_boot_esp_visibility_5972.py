"""The api and supervisor see an ESP that ``degraded-boot`` mounts (#5972).

On a mirrored appliance missing its first disk, nothing is at ``/boot/efi``
until ``spatiumddi-degraded-boot`` mounts the second disk's ESP (or the
operator does). A pod sees that only if k3s starts after the unit, or if the
hostPath propagates mounts made later.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
UNIT = REPO / "appliance/mkosi.extra/etc/systemd/system/spatiumddi-degraded-boot.service"


def _values(key: str) -> list[str]:
    lines = UNIT.read_text(encoding="utf-8").splitlines()
    return [v for ln in lines if ln.startswith(f"{key}=") for v in ln.split("=", 1)[1].split()]


def test_k3s_starts_after_the_esp_is_mounted() -> None:
    assert "k3s.service" in _values("Before")
    # k3s waits for it now, so it must not be able to wait for ever.
    assert _values("TimeoutStartSec")


@pytest.mark.parametrize(
    "template",
    [
        "charts/spatiumddi/templates/api.yaml",
        "charts/spatiumddi-appliance/templates/supervisor.yaml",
    ],
)
def test_the_esp_mount_follows_a_later_host_mount(template: str) -> None:
    text = (REPO / template).read_text(encoding="utf-8")
    mounts = re.findall(
        r"- name: boot-efi\n\s+mountPath: \S+\n((?:\s+(?!- )\S+: \S+\n)+)", text
    )
    assert len(mounts) == 1
    assert "mountPropagation: HostToContainer" in mounts[0]
