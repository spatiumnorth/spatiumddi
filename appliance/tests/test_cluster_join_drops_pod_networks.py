"""spatium-cluster-join takes down the networks of the pods it reaps (#6385).

A pod has a network namespace of its own (cni-<id>), with an address and a link
to the bridge cni0, and loses all of it when containerd tears the pod down.
Nothing tears down the pods of a join, of a leave or of a failed join's
rollback: the runner kills their shims and sets aside the state containerd would
know them by. Their networks stayed until the node was rebooted, and the cluster
that came next handed the same addresses out again, so one address could have
two owners.

The real script is sourced as a library and ``do_join`` / ``do_leave`` run with
``systemctl`` and ``ip`` replaced by the small node model below, which gives one
new pod a network at every start of k3s. A pod's own processes outlive its shim,
so, as on a real node, a namespace that only loses its name keeps its link.

    python3 -m pytest appliance/tests/test_cluster_join_drops_pod_networks.py -v
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).parent.parent / "mkosi.extra" / "usr" / "local" / "bin" / "spatium-cluster-join"
)
JOIN_CONFIRM = "SPATIUMDDI-CLUSTER-JOIN-CONFIRM-V1"
LEAVE_CONFIRM = "SPATIUMDDI-CLUSTER-LEAVE-CONFIRM-V1"
SEED = "https://192.0.2.10:6443"

NODE_MODEL = """
import json, sys
from pathlib import Path

here = Path(__file__).parent
program, words = sys.argv[1], sys.argv[2:]
node = json.loads((here / "node.json").read_text())
names, links = node["names"], node["links"]

if program == "systemctl":
    if words[0] == "is-active":
        sys.exit(3)
    if words == ["start", "k3s"]:
        starts = json.loads((here / "starts.json").read_text())
        (here / "starts.json").write_text(json.dumps([*starts, node]))
        pod = f"cni-new{len(starts)}"
        names.append(pod)
        links.append(pod)
elif words == ["netns", "list"]:
    for number, name in enumerate(names):
        print(name, f"(id: {number})" if number % 2 else "")
elif words[0] == "-n" and words[2:] == ["link", "delete", "eth0"]:
    if words[1] not in names or words[1] not in links:
        sys.exit('Cannot find device "eth0"')
    links.remove(words[1])
elif words[:2] == ["netns", "delete"]:
    if words[2] not in names:
        sys.exit(f'Cannot remove namespace file "/run/netns/{words[2]}"')
    names.remove(words[2])
else:
    node["not the runner's business"] = words
(here / "node.json").write_text(json.dumps(node))
"""


def _node(*pods: str) -> dict[str, list[str]]:
    """The named network namespaces of a node, and those of them that hold a
    link: those of ``pods``, and one that is no pod's."""
    return {"names": ["not-cni-1", *pods], "links": ["not-cni-1", *pods]}


def _run(
    tmp_path: Path, call: str, node: dict, *, ready: bool = True, ip: str | None = None
) -> tuple[subprocess.CompletedProcess[str], list[dict], dict]:
    """Run ``call`` from the script. Returns the process, the networks every
    start of k3s found, and the networks at the end."""
    model = tmp_path / "node.py"
    model.write_text(NODE_MODEL)
    (tmp_path / "node.json").write_text(json.dumps(node))
    (tmp_path / "starts.json").write_text("[]")
    rs = tmp_path / "release-state"
    rs.mkdir()
    (rs / "cluster-join-pending").write_text(f"{JOIN_CONFIRM}\n{SEED}\nK10seed::server:secret\n")
    (rs / "cluster-leave-pending").write_text(f"{LEAVE_CONFIRM}\n")
    k3s_config = tmp_path / "config.yaml"
    k3s_config.write_text("cluster-init: true\n")
    evict = tmp_path / "evict"
    evict.write_text("#!/bin/sh\nexit 0\n")
    evict.chmod(0o755)
    ip = ip or f'"{sys.executable}" "{model}" ip "$@"'
    driver = f"""
        source "{SCRIPT}"
        pkill() {{ :; }}
        umount() {{ :; }}
        nft() {{ :; }}
        ip() {{ {ip}; }}
        systemctl() {{ "{sys.executable}" "{model}" systemctl "$@"; }}
        wait_ready() {{ return {0 if ready else 1}; }}
        node_registered_with_cluster_etcd() {{ return 1; }}
        clear_stale_pod_routes() {{ :; }}
        rerender_bootstrap_manifests() {{ :; }}
        restore_bootstrap_sentinel() {{ :; }}
        _k3s_log_since() {{ :; }}
        {call}
    """
    env = {
        **os.environ,
        "SPATIUM_CLUSTER_JOIN_LIB": "1",
        "SPATIUM_RELEASE_STATE": str(rs),
        "SPATIUM_LOG_DIR": str(tmp_path / "log"),
        "SPATIUM_K3S_CONFIG": str(k3s_config),
        "SPATIUM_K3S_DROPIN_DIR": str(tmp_path / "dropin"),
        "SPATIUM_K3S_SERVER_DIR": str(tmp_path / "k3s-server"),
        "SPATIUM_K3S_AGENT_DIR": str(tmp_path / "k3s-agent"),
        "SPATIUM_K3S_NODE_PASSWORD": str(tmp_path / "node" / "password"),
        "SPATIUM_K3S_KUBECONFIG": str(tmp_path / "k3s.yaml"),
        "SPATIUM_FLANNEL_SUBNET_ENV": str(tmp_path / "flannel" / "subnet.env"),
        "SPATIUM_CNI_NETWORKS_DIR": str(tmp_path / "cni" / "networks"),
        "SPATIUM_ETCD_EVICT": str(evict),
        "SPATIUM_ETCD_CONFIG_FILE": str(tmp_path / "etcd-config"),
        "SPATIUM_ETCD_MEMBER_SIDECAR": str(tmp_path / "no-member-marker"),
    }
    r = subprocess.run(["bash", "-c", driver], env=env, capture_output=True, text=True, check=False)
    return (
        r,
        json.loads((tmp_path / "starts.json").read_text()),
        json.loads((tmp_path / "node.json").read_text()),
    )


@pytest.mark.parametrize(
    ("call", "ready", "rc", "starts"),
    [("do_leave", True, 0, 1), ("do_join", True, 0, 1), ("do_join", False, 1, 2)],
    ids=["leave", "join", "failed-join-rolled-back"],
)
def test_k3s_never_starts_beside_the_networks_of_reaped_pods(
    tmp_path: Path, call: str, ready: bool, rc: int, starts: int
) -> None:
    """Neither a name nor a link of theirs is left, and nothing else on the
    node is touched."""
    r, found, _ = _run(tmp_path, call, _node("cni-old", "cni-older"), ready=ready)
    assert r.returncode == rc, r.stderr
    assert found == [_node()] * starts


def test_a_join_that_is_driven_again_cleans_up_too(tmp_path: Path) -> None:
    """It keeps the node's identity and containerd's state (#1052)."""
    (tmp_path / "dropin").mkdir()
    (tmp_path / "dropin" / "spatium-cluster.yaml").write_text(f"server: {SEED}\n")
    (tmp_path / "etcd-config").write_text("name: node\n")
    (tmp_path / "k3s-agent" / "containerd").mkdir(parents=True)
    r, found, _ = _run(tmp_path, "do_join", _node("cni-old"))
    assert r.returncode == 0, r.stderr
    assert found == [_node()]
    assert (tmp_path / "k3s-agent" / "containerd").is_dir()


def test_after_a_demote_and_a_promote_only_the_new_pods_have_a_network(tmp_path: Path) -> None:
    r, _, end = _run(tmp_path, "( do_leave ); do_join", _node("cni-old"))
    assert r.returncode == 0, r.stderr
    assert end == _node("cni-new1")


def test_a_pod_without_a_link_still_loses_its_namespace(tmp_path: Path) -> None:
    node = _node("cni-half", "cni-old")
    node["links"].remove("cni-half")
    r, _, end = _run(tmp_path, "clean_k3s_runtime", node)
    assert r.returncode == 0, r.stderr
    assert end == _node()


def test_a_node_without_pods_is_left_alone_and_nothing_is_said(tmp_path: Path) -> None:
    r, _, end = _run(tmp_path, "clean_k3s_runtime", _node())
    assert r.returncode == 0, r.stderr
    assert end == _node()
    assert "Traceback" not in r.stderr and r.stdout == ""


@pytest.mark.parametrize("ip", ["return 127", "echo cni-old; return 1"], ids=["none", "refuses"])
def test_a_leave_does_not_depend_on_the_cleanup(tmp_path: Path, ip: str) -> None:
    r, found, _ = _run(tmp_path, "do_leave", _node("cni-old"), ip=ip)
    assert r.returncode == 0, r.stderr
    assert len(found) == 1
    assert (tmp_path / "release-state" / "cluster-join.state").read_text().startswith("left")
