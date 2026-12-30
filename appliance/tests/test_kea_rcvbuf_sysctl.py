"""Kea's DHCP socket gets 1 MiB buffers on the appliance: receive (#4544) and send (#7199).

Kea never calls setsockopt(SO_RCVBUF) or (SO_SNDBUF), so the socket takes
net.core.rmem_default and wmem_default. The appliance image sets both (and
rmem_max, wmem_max) to 1 MiB in a sysctl drop-in, and nothing else in the image
may set one lower. With the kernel's own 212992 a stall of Kea drops requests,
and a standstill of the interface throws replies away.

    python3 -m pytest appliance/tests/test_kea_rcvbuf_sysctl.py -v
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DROPIN = REPO / "appliance/mkosi.extra/etc/sysctl.d/60-spatium-net.conf"
WANT = 1048576
KEYS = ("rmem_default", "rmem_max", "wmem_default", "wmem_max")
KEY = re.compile(
    r"^\s*(?:net\.core\.|net/core/)([rw]mem_(?:default|max))\s*=\s*(\d+)", re.M
)


def _values(text: str) -> dict[str, int]:
    return {k: int(v) for k, v in KEY.findall(text)}


def test_dropin_sets_all_four_to_one_mib() -> None:
    assert DROPIN.is_file()
    assert _values(DROPIN.read_text()) == dict.fromkeys(KEYS, WANT)


def test_nothing_else_in_the_image_sets_them_lower() -> None:
    for root in ("appliance", "charts"):
        for p in (REPO / root).rglob("*"):
            if not p.is_file() or p == DROPIN or "tests" in p.parts:
                continue
            try:
                text = p.read_text()
            except UnicodeDecodeError:
                continue
            for k, v in _values(text).items():
                assert v >= WANT, f"{p} sets {k} = {v}"


def test_docs_mention_the_buffers() -> None:
    dhcp = (REPO / "docs/features/DHCP.md").read_text()
    assert "rmem_default" in dhcp and "60-spatium-net.conf" in dhcp
    obs = (REPO / "docs/OBSERVABILITY.md").read_text()
    assert "rmem_default" in obs and "ss -uanm" in obs
    assert "DHCP4_PACKET_SEND_FAIL" in dhcp and "DHCP4_PACKET_SEND_FAIL" in obs


def test_the_docs_give_a_docker_host_the_same_four_lines() -> None:
    dhcp = (REPO / "docs/features/DHCP.md").read_text()
    block = re.search(r"echo '(net\.core[^']+)' \| sudo tee /etc/sysctl\.d/60-spatium-net", dhcp)
    assert block
    lines = re.sub(r"^ +", "", block.group(1), flags=re.M)
    assert _values(lines) == _values(DROPIN.read_text())
