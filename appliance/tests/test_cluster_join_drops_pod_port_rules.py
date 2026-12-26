"""spatium-cluster-join drops the port rules of the pods it reaps (#6332).

The portmap network plugin publishes a pod's hostPort: one rule in the nat
table's CNI-HOSTPORT-DNAT chain jumps to a chain of the pod's own, and the
plugin removes both when containerd tears the pod down. Nothing tears down the
pods of a join, of a leave or of a failed join's rollback: the runner kills
their shims and sets aside the state containerd would know them by. Their rules
stayed first in the chain, so after a demote and a promote with no reboot in
between, the port led to a pod that no longer existed.

The real script is sourced as a library and ``do_join`` / ``do_leave`` run with
``systemctl`` and ``nft`` replaced by the small node model below. It keeps the
ruleset in a file, publishes one pod's port at every start of k3s, and refuses
what the kernel refuses: a chain that still has rules, or that a rule still
jumps to, is not deleted, and a batch is applied whole or not at all.

    python3 -m pytest appliance/tests/test_cluster_join_drops_pod_port_rules.py -v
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
DISPATCH = "CNI-HOSTPORT-DNAT"

NODE_MODEL = '''
import json, sys
from pathlib import Path

here = Path(__file__).parent
program, words = sys.argv[1], sys.argv[2:]
state = json.loads((here / "ruleset.json").read_text())


def nft(verb, kind, family, *rest):
    if [verb, kind] == ["list", "chains"]:
        for table, chains in state.items():
            if table.split()[0] == family:
                print("table", table, "{")
                for chain in chains:
                    print("\\tchain", chain, "{\\n\\t}")
                print("}")
        sys.exit()  # it changes nothing, and what it prints is piped to a batch
    table, chain = rest
    chains = state[f"{family} {table}"]
    if [verb, kind] == ["flush", "chain"]:
        chains[chain].clear()
    elif [verb, kind] == ["delete", "chain"]:
        in_use = any(r.endswith(f"jump {chain}") for rules in chains.values() for r in rules)
        if chains[chain] or in_use:
            sys.exit(f"{chain}: Device or resource busy")
        del chains[chain]
    else:
        sys.exit("the runner has no business with this command")


if program == "nft":
    lines = [w.split() for w in sys.stdin] if words == ["-f", "-"] else [words]
    for line in lines:
        nft(*line)
elif words == ["start", "k3s"]:
    starts = json.loads((here / "starts.json").read_text())
    (here / "starts.json").write_text(json.dumps([*starts, state]))
    pod = f"CNI-DN-new{len(starts)}"
    for family in ("ip nat", "ip6 nat"):
        state[family][pod] = ["dnat to the new pod"]
        state[family].setdefault("CNI-HOSTPORT-DNAT", []).append(f"tcp dport 8080 jump {pod}")
(here / "ruleset.json").write_text(json.dumps(state))
'''


def _ruleset(*pods: str) -> dict[str, dict[str, list[str]]]:
    """A node's tables, with port 8080 published for each of ``pods``."""
    nat = {
        "PREROUTING": ["jump KUBE-SERVICES", f"fib daddr type local jump {DISPATCH}"],
        "OUTPUT": ["jump KUBE-SERVICES", f"fib daddr type local jump {DISPATCH}"],
        "POSTROUTING": ["jump CNI-HOSTPORT-MASQ", "jump FLANNEL-POSTRTG"],
        "KUBE-SERVICES": ["tcp dport 443 jump KUBE-SVC-API"],
        "KUBE-SVC-API": ["dnat to 192.0.2.11:6443"],
        "FLANNEL-POSTRTG": ["masquerade"],
        "CNI-HOSTPORT-SETMARK": ["meta mark set 0x2000"],
        "CNI-HOSTPORT-MASQ": ["meta mark 0x2000 masquerade"],
        DISPATCH: [f"tcp dport 8080 jump CNI-DN-{pod}" for pod in pods],
        **{f"CNI-DN-{pod}": ["dnat to a pod that is gone"] for pod in pods},
    }
    return {
        "ip nat": nat,
        "ip filter": {"FORWARD": ["jump KUBE-FORWARD"], "KUBE-FORWARD": ["accept"]},
        "ip6 nat": nat,
        "inet filter": {"input": ["tcp dport 22 accept"]},
    }


def _run(
    tmp_path: Path, call: str, ruleset: dict, *, ready: bool = True, nft: str | None = None
) -> tuple[subprocess.CompletedProcess[str], list[dict], dict]:
    """Run ``call`` from the script. Returns the process, the ruleset every
    start of k3s found, and the ruleset at the end."""
    model = tmp_path / "node.py"
    model.write_text(NODE_MODEL)
    (tmp_path / "ruleset.json").write_text(json.dumps(ruleset))
    (tmp_path / "starts.json").write_text("[]")
    rs = tmp_path / "release-state"
    rs.mkdir()
    (rs / "cluster-join-pending").write_text(
        f"{JOIN_CONFIRM}\nhttps://192.0.2.10:6443\nK10seed::server:secret\n"
    )
    (rs / "cluster-leave-pending").write_text(f"{LEAVE_CONFIRM}\n")
    k3s_config = tmp_path / "config.yaml"
    k3s_config.write_text("cluster-init: true\n")
    evict = tmp_path / "evict"
    evict.write_text("#!/bin/sh\nexit 0\n")
    evict.chmod(0o755)
    nft = nft or f'"{sys.executable}" "{model}" nft "$@"'
    driver = f"""
        source "{SCRIPT}"
        pkill() {{ :; }}
        umount() {{ :; }}
        nft() {{ {nft}; }}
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
        "SPATIUM_ETCD_CONFIG_FILE": str(tmp_path / "no-etcd-config"),
        "SPATIUM_ETCD_MEMBER_SIDECAR": str(tmp_path / "no-member-marker"),
    }
    r = subprocess.run(["bash", "-c", driver], env=env, capture_output=True, text=True, check=False)
    return (
        r,
        json.loads((tmp_path / "starts.json").read_text()),
        json.loads((tmp_path / "ruleset.json").read_text()),
    )


@pytest.mark.parametrize(
    ("call", "ready", "rc", "starts"),
    [("do_leave", True, 0, 1), ("do_join", True, 0, 1), ("do_join", False, 1, 2)],
    ids=["leave", "join", "failed-join-rolled-back"],
)
def test_k3s_never_starts_on_the_port_rules_of_reaped_pods(
    tmp_path: Path, call: str, ready: bool, rc: int, starts: int
) -> None:
    """Every other rule and chain is there as before, the plugin's shared
    chains and kube-proxy's included."""
    r, found, _ = _run(tmp_path, call, _ruleset("old", "older"), ready=ready)
    assert r.returncode == rc, r.stderr
    assert found == [_ruleset()] * starts


def test_after_a_demote_and_a_promote_the_new_pods_rule_is_the_only_one(tmp_path: Path) -> None:
    r, _, end = _run(tmp_path, "( do_leave ); do_join", _ruleset("old"))
    assert r.returncode == 0, r.stderr
    for family in ("ip nat", "ip6 nat"):
        assert end[family][DISPATCH] == ["tcp dport 8080 jump CNI-DN-new1"]
        assert [c for c in end[family] if c.startswith("CNI-DN-")] == ["CNI-DN-new1"]


def test_a_node_that_never_published_a_port_is_left_alone_and_nothing_is_said(
    tmp_path: Path,
) -> None:
    ruleset = {"ip nat": {"PREROUTING": []}, "inet filter": {"input": ["tcp dport 22 accept"]}}
    r, _, end = _run(tmp_path, "clean_k3s_runtime", ruleset)
    assert r.returncode == 0, r.stderr
    assert end == ruleset
    assert "Traceback" not in r.stderr and r.stdout == ""


def test_an_ipv6_only_cluster_is_cleaned_too(tmp_path: Path) -> None:
    v4 = {"PREROUTING": ["jump KUBE-SERVICES"]}
    r, _, end = _run(tmp_path, "clean_k3s_runtime", {**_ruleset("old"), "ip nat": v4})
    assert r.returncode == 0, r.stderr
    assert end == {**_ruleset(), "ip nat": v4}


@pytest.mark.parametrize("nft", ["return 127", "cat; return 1"], ids=["no-nft", "nft-refuses"])
def test_a_leave_does_not_depend_on_the_cleanup(tmp_path: Path, nft: str) -> None:
    r, found, _ = _run(tmp_path, "do_leave", _ruleset("old"), nft=nft)
    assert r.returncode == 0, r.stderr
    assert len(found) == 1
    assert (tmp_path / "release-state" / "cluster-join.state").read_text().startswith("left")
