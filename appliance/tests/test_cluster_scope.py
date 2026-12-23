"""The appliance forwards only what the cluster needs, and packets for the
cluster's internal networks only between its own nodes and pods
(spatium-cluster-scope).

The first tests run the script's own functions on files and canned ``ip``
output, so they run anywhere. The last one sends real packets through network
namespaces (_cluster_scope_netns.py) and is skipped where an unprivileged user
namespace, nft, iptables or br_netfilter is not available.

    python3 -m pytest appliance/tests/test_cluster_scope.py -v
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "mkosi.extra" / "usr" / "local" / "bin" / "spatium-cluster-scope"


@pytest.fixture()
def scope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    loader = SourceFileLoader("spatium_cluster_scope", str(SCRIPT))
    module = module_from_spec(spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    dropins = tmp_path / "config.yaml.d"
    dropins.mkdir()
    for name, value in (
        ("CONFIG", tmp_path / "config.yaml"),
        ("DROPIN_DIR", dropins),
        ("FLANNEL_ENV", tmp_path / "subnet.env"),
        ("KUBECONFIG", tmp_path / "k3s.yaml"),
        ("STATE_FILE", tmp_path / "state" / "state.json"),
    ):
        monkeypatch.setattr(module, name, value)
    return module


def test_nothing_configured_means_k3s_defaults(scope) -> None:
    assert scope.cluster_cidrs(ask_cluster=True) == (["10.42.0.0/16"], ["10.43.0.0/16"])


@pytest.mark.parametrize(
    "text",
    [
        "cluster-cidr: 10.62.0.0/16,fd00:62::/56\n",
        'cluster-cidr: "10.62.0.0/16,fd00:62::/56"  # pair\n',
        "cluster-cidr: [10.62.0.0/16, fd00:62::/56]\n",
        "cluster-cidr:\n  - 10.62.0.0/16\n  - 'fd00:62::/56'\ndisable:\n  - traefik\n",
    ],
)
def test_configured_cidrs_replace_the_defaults(scope, text: str) -> None:
    (scope.DROPIN_DIR / "spatium-cidrs.yaml").write_text(text)
    pods, services = scope.cluster_cidrs(ask_cluster=False)
    assert pods == ["10.62.0.0/16", "fd00:62::/56"]
    assert services == ["10.43.0.0/16"]


def test_a_later_file_replaces_and_plus_appends(scope) -> None:
    scope.CONFIG.write_text("service-cidr: 10.1.0.0/16\n")
    (scope.DROPIN_DIR / "a.yaml").write_text("service-cidr: 10.2.0.0/16\n")
    (scope.DROPIN_DIR / "b.yaml").write_text("service-cidr+: fd00:2::/112\n")
    assert scope.configured_cidrs()[1] == ["10.2.0.0/16", "fd00:2::/112"]


def test_values_that_are_not_networks_are_dropped(scope) -> None:
    (scope.DROPIN_DIR / "x.yaml").write_text(
        "cluster-cidr: 0.0.0.0/0,10.62.0.0/16 }; flush ruleset,10.63.0.0/16\n"
    )
    assert scope.configured_cidrs()[0] == ["10.63.0.0/16"]


def test_a_joined_node_takes_the_clusters_networks_and_remembers_them(
    scope, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An Additional node pins no CIDRs: it runs with the cluster's."""
    scope.FLANNEL_ENV.write_text("FLANNEL_NETWORK=10.62.0.0/16\n")
    monkeypatch.setattr(scope, "cluster_service_cidrs", lambda: ["10.63.0.0/16"])
    assert scope.cluster_cidrs(ask_cluster=True) == (["10.62.0.0/16"], ["10.63.0.0/16"])
    # The next boot, before flannel and the apiserver are up.
    scope.FLANNEL_ENV.unlink()
    monkeypatch.setattr(scope, "cluster_service_cidrs", lambda: None)
    assert scope.cluster_cidrs(ask_cluster=True) == (["10.62.0.0/16"], ["10.63.0.0/16"])


def test_peers_are_the_nodes_flannel_routes_to(scope, monkeypatch) -> None:
    routes = {
        "-4": [
            {"dst": "default", "gateway": "192.168.50.1"},
            {"dst": "10.62.0.0/24", "dev": "cni0", "protocol": "kernel"},
            {"dst": "10.62.1.0/24", "gateway": "192.168.50.11"},
            {"dst": "10.62.2.0/24", "gateway": "192.168.50.20", "protocol": "static"},
            {"dst": "10.62.3.0/24", "gateway": "192.168.50.21", "protocol": "dhcp"},
            # The whole pod network is not one node's slice of it.
            {"dst": "10.62.0.0/16", "gateway": "192.168.50.22"},
            {"dst": "10.9.0.0/24", "gateway": "192.168.50.23"},
        ],
        "-6": [{"dst": "fd00:62:0:1::/64", "gateway": "fd00:50::11"}],
    }
    neighbours = [
        {"dst": "192.168.50.11", "lladdr": "52:54:00:00:00:0B"},
        {"dst": "192.168.50.1", "lladdr": "52:54:00:00:00:01"},
    ]
    monkeypatch.setattr(
        scope,
        "_ip_json",
        lambda *a: neighbours if a[0] == "neigh" else routes[a[0]],
    )
    assert scope.peers(["10.62.0.0/16", "fd00:62::/56"]) == (
        ["10.62.1.0/24", "fd00:62:0:1::/64"],
        ["192.168.50.11", "fd00:50::11"],
        ["52:54:00:00:00:0b"],
    )


def test_unreadable_routes_keep_the_table_or_load_it_without_peers(
    scope, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*_args):
        raise subprocess.CalledProcessError(1, "ip")

    monkeypatch.setattr(scope, "_ip_json", fail)
    monkeypatch.setattr(scope, "_loaded", lambda: True)
    with pytest.raises(subprocess.CalledProcessError):
        scope.ruleset()
    # At boot there is nothing to keep: the networks are still not left open.
    monkeypatch.setattr(scope, "_loaded", lambda: False)
    assert "counter drop" in scope.ruleset()


def test_the_rules_and_their_order(scope) -> None:
    """The namespace test below needs user namespaces, which GitHub's runners
    refuse, so the whole chain is pinned here."""
    text = scope.render(
        ["10.62.0.0/16", "fd00:62::/56"],
        ["10.62.1.0/24", "fd00:62:0:1::/64"],
        ["192.168.50.11", "fd00:50::11"],
        ["52:54:00:00:00:0b"],
    )
    chain = text[text.index("  chain prerouting {") : text.index("  chain forward {")]
    assert [line.strip() for line in chain.splitlines()] == [
        "chain prerouting {",
        "type filter hook prerouting priority mangle; policy accept;",
        'iifname "lo" accept',
        'iifname "cni0" accept',
        'iifname "flannel*" accept',
        "ct direction reply accept",
        "ip saddr @peers4 accept",
        "ip6 saddr @peers6 accept",
        "ether saddr @peer_macs accept",
        "ip saddr @cluster4 fib daddr type local tcp dport { 6443, 10250 } counter drop",
        "ip6 saddr @cluster6 fib daddr type local tcp dport { 6443, 10250 } counter drop",
        "ip daddr @cluster4 fib daddr type != { local, broadcast, multicast } counter drop",
        "ip6 daddr @cluster6 fib daddr type != { local, multicast } counter drop",
        "}",
    ]
    forward = text[text.index("  chain forward {") :]
    assert [line.strip() for line in forward.splitlines()] == [
        "chain forward {",
        "type filter hook forward priority filter + 10; policy drop;",
        'iifname "cni0" accept',
        'iifname "flannel*" accept',
        "ct direction reply accept",
        "ct state related accept",
        "ct status dnat accept",
        "ip saddr @peers4 ip daddr @cluster4 accept",
        "ip6 saddr @peers6 ip6 daddr @cluster6 accept",
        "ether saddr @peer_macs ip daddr @cluster4 accept",
        "ether saddr @peer_macs ip6 daddr @cluster6 accept",
        "counter",
        "}",
        "}",
    ]
    for name, element in (
        ("cluster4", "10.62.0.0/16"),
        ("cluster6", "fd00:62::/56"),
        ("peers4", "10.62.1.0/24, 192.168.50.11"),
        ("peers6", "fd00:62:0:1::/64, fd00:50::11"),
        ("peer_macs", "52:54:00:00:00:0b"),
    ):
        body = text[text.index(f"  set {name} {{") :]
        assert f"elements = {{ {element} }}" in body[: body.index("\n  }\n")]


def test_the_disabled_file_takes_the_table_out(scope, monkeypatch: pytest.MonkeyPatch) -> None:
    loaded: list[str] = []
    monkeypatch.setattr(scope, "apply", lambda text: loaded.append(text) or True)
    monkeypatch.setattr(scope, "_loaded", lambda: True)
    scope.STATE_FILE.parent.mkdir()
    (scope.STATE_FILE.parent / "disabled").touch()
    assert scope.main(["apply"]) == 0
    assert loaded == [
        "add table inet spatium_cluster_scope\ndelete table inet spatium_cluster_scope\n"
    ]


def test_a_boot_with_the_disabled_file_says_the_table_is_off(
    scope, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Nothing to remove at boot: the journal is all that says why a node is open."""
    loaded: list[str] = []
    monkeypatch.setattr(scope, "apply", lambda text: loaded.append(text) or True)
    monkeypatch.setattr(scope, "_loaded", lambda: False)
    scope.STATE_FILE.parent.mkdir()
    (scope.STATE_FILE.parent / "disabled").touch()
    assert scope.main(["apply"]) == 0
    assert loaded == []
    assert "disabled: the table is not loaded" in caplog.text


def test_the_ruleset_replaces_only_its_own_table_before_dnat(scope) -> None:
    text = scope.render(["10.62.0.0/16", "10.63.0.0/16"], [], [], [])
    assert "flush ruleset" not in text
    assert "inet filter" not in text
    assert "delete table inet spatium_cluster_scope\n" in text
    assert "hook prerouting priority mangle" in text
    assert "elements = { 10.62.0.0/16, 10.63.0.0/16 }" in text
    assert "fib daddr type != { local, broadcast, multicast } counter drop" in text


def test_the_unit_loads_it_before_the_network() -> None:
    unit = (
        HERE.parent / "mkosi.extra" / "etc" / "systemd" / "system"
    ) / "spatium-cluster-scope.service"
    text = unit.read_text()
    assert "Before=network-pre.target" in text
    assert "ExecStart=/usr/local/bin/spatium-cluster-scope apply" in text


# ── Real packets ─────────────────────────────────────────────────────────────

_PATH = f"{os.environ.get('PATH', '')}:/usr/sbin:/sbin"
_UNSHARE = [
    "unshare",
    "--user",
    "--map-root-user",
    "--net",
    "--mount",
    "--pid",
    "--fork",
    "--mount-proc",
]


def _namespaces_usable() -> bool:
    # br_netfilter: same-node pod traffic has to cross the IP hooks, as on k3s.
    if not Path("/proc/sys/net/bridge").is_dir() or not all(
        shutil.which(tool, path=_PATH)
        for tool in ("unshare", "ip", "nft", "iptables", "ip6tables", "sysctl")
    ):
        return False
    trial = (
        "mount -t tmpfs none /run && ip netns add t && "
        "ip netns exec t iptables -t nat -A PREROUTING -d 10.0.0.1 -p tcp "
        "--dport 1 -j DNAT --to-destination 10.0.0.2:1 && "
        "ip netns exec t nft add table inet t && "
        "ip netns exec t nft add chain inet t c "
        "'{ type filter hook prerouting priority raw; }' && "
        "ip netns exec t nft add rule inet t c fib daddr type local accept"
    )
    env = {**os.environ, "PATH": _PATH}
    try:
        result = subprocess.run(
            [*_UNSHARE, "sh", "-c", trial],
            env=env,
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


@pytest.fixture(scope="module")
def packets(tmp_path_factory: pytest.TempPathFactory) -> dict[str, bool]:
    if not _namespaces_usable():
        pytest.skip("needs unprivileged user namespaces with nft and iptables")
    result = subprocess.run(
        [
            *_UNSHARE,
            sys.executable,
            str(HERE / "_cluster_scope_netns.py"),
            str(tmp_path_factory.mktemp("rig")),
        ],
        env={**os.environ, "PATH": _PATH},
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert result.returncode == 0, result.stderr[-3000:]
    return json.loads(result.stdout)


def _named(packets: dict[str, bool], prefix: str) -> dict[str, bool]:
    found = {k: v for k, v in packets.items() if k.startswith(f"{prefix}: ")}
    assert found, prefix
    return found


def test_the_rig_reaches_the_cluster_networks_without_the_table(packets) -> None:
    """Without this, "dropped" below could just be a broken rig."""
    assert [k for k, v in _named(packets, "before").items() if not v] == []


@pytest.mark.parametrize("prefix", ["after", "after reload"])
def test_a_lan_host_no_longer_reaches_them(packets, prefix: str) -> None:
    assert [k for k, v in _named(packets, prefix).items() if v] == []


@pytest.mark.parametrize("prefix", ["published", "cluster"])
def test_every_other_path_still_works(packets, prefix: str) -> None:
    assert [k for k, v in _named(packets, prefix).items() if not v] == []


def test_the_rig_routes_between_the_two_networks_without_the_table(packets) -> None:
    assert [k for k, v in _named(packets, "forwarded before").items() if not v] == []
    assert [k for k, v in _named(packets, "turned off").items() if not v] == []


@pytest.mark.parametrize("prefix", ["forwarded after", "forwarded after reload"])
def test_nothing_else_is_forwarded(packets, prefix: str) -> None:
    assert [k for k, v in _named(packets, prefix).items() if v] == []


def test_the_role_drop_in_takes_ipv4_pod_sources_from_the_pod_bridge_only(packets) -> None:
    before = _named(packets, "claimed before")
    assert [k for k, v in before.items() if v and k.endswith("to 10250") and " v4 " in k] == []
    # A multi-node IPv6 rule names no interface, and 6443 is open to the LAN:
    # those are the table's to refuse. Without this the rig could be broken.
    assert [k for k, v in before.items() if not v and (" v6 " in k or k.endswith("to 6443"))] == []


def test_a_lan_host_cannot_use_a_cluster_address_for_the_api_ports(packets) -> None:
    assert [k for k, v in _named(packets, "claimed after").items() if v] == []


def test_peers_follow_cluster_membership(packets) -> None:
    assert packets["peer's second address to pod"]
    assert not packets["joining node before its route: pod to pod"]
    assert packets["joined node: pod to pod within 8s"]
    assert packets["removed node: dropped within 8s"]
    assert packets["turned off: reachable within 15s"]
    assert packets["turned on again: dropped within 15s"]
    assert packets["table removed: restored within 15s"]


def test_a_flow_opened_without_the_table_does_not_outlive_it(packets) -> None:
    """``systemctl restart nftables`` leaves the node without the table for a
    moment. A flow that starts then must not be carried on afterwards."""
    assert packets["flow opened while off: answered"]
    assert not packets["flow opened while off: still answered once on"]
