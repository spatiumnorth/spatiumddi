"""A node lists every image it has (#6745).

The kubelet puts at most ``nodeStatusMaxImages`` images in the Node's
``status.images``, 50 unless it is told otherwise, the biggest first. The
supervisors of the other nodes and the appliance chart read that list to know
whether a node has a supervisor image (#6607). A node with more than 50 could
have the image and not list it.

The limit is lifted by a kubelet drop-in in the slot's /usr that k3s.service
copies before every start of k3s, beside the one of #1976 (see
``test_kubelet_graceful_shutdown.py``). That way a slot upgrade and a join bring
it to every node, which ``/etc/rancher/k3s/config.yaml`` does not.

    python3 -m pytest appliance/tests/test_kubelet_node_images_6745.py -v
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
EXTRA = REPO / "appliance" / "mkosi.extra"
UNIT = EXTRA / "etc" / "systemd" / "system" / "k3s.service"
CONFIG = EXTRA / "etc" / "rancher" / "k3s" / "config.yaml"
DROP_INS = "/usr/lib/spatiumddi/kubelet.conf.d"
NAME = "50-spatium-node-images.conf"
KUBELET_CONFIG_DIR = "/var/lib/rancher/k3s/agent/etc/kubelet.conf.d"

pytestmark = pytest.mark.skipif(not UNIT.is_file(), reason="appliance tree not present")


def test_the_limit_is_lifted_and_nothing_else_is_set() -> None:
    """The kubelet merges the file over what k3s worked out for the node, so any
    other field would silently replace k3s's value."""
    assert yaml.safe_load((EXTRA / DROP_INS.lstrip("/") / NAME).read_text()) == {
        "apiVersion": "kubelet.config.k8s.io/v1beta1",
        "kind": "KubeletConfiguration",
        "nodeStatusMaxImages": -1,
    }


def test_no_flag_sets_the_limit_again() -> None:
    """A flag wins over the drop-ins."""
    args = yaml.safe_load(CONFIG.read_text())["kubelet-arg"]
    assert not [a for a in args if a.startswith("node-status-max-images")]


def test_k3s_service_installs_every_drop_in_the_image_ships() -> None:
    """Before k3s starts, under its own name, after the directory is made. A file
    that ships and is not copied does nothing, and nothing says so."""
    lines = [line.strip() for line in UNIT.read_text().splitlines()]
    copies = [i for i, line in enumerate(lines) if DROP_INS in line and not line.startswith("#")]
    shipped = {p.name for p in (EXTRA / DROP_INS.lstrip("/")).iterdir()}
    assert NAME in shipped
    copied = set()
    for i in copies:
        found = re.fullmatch(
            rf"ExecStartPre=-/usr/bin/install -m 0600 {DROP_INS}/(\S+) {KUBELET_CONFIG_DIR}/(\S+)",
            lines[i],
        )
        assert found and found[1] == found[2], lines[i]
        copied.add(found[1])
    assert copied == shipped
    made = lines.index(f"ExecStartPre=-/usr/bin/install -d -m 0700 {KUBELET_CONFIG_DIR}")
    assert made < min(copies)
    assert max(copies) < lines.index("ExecStart=/usr/local/bin/k3s server")
