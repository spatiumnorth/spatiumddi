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
import socket
import subprocess
import sys
import types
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
        ("NODES_FILE", tmp_path / "nodes.json"),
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
    refuse, so both chains are pinned here."""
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
<<<<<<< HEAD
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
=======
        "chain forward {",
        "type filter hook forward priority filter + 10; policy accept;",
        'iifname "cni0" accept',
        'iifname "flannel*" accept',
        "ct direction reply accept",
        "ct status dnat accept",
        "ip saddr @cluster4 ip daddr != @cluster4 counter drop",
        "ip6 saddr @cluster6 ip6 daddr != @cluster6 counter drop",
>>>>>>> origin/release/1.1.1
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


# Messages of ctnetlink about connections of the node 192.168.122.146, as its kernel (6.12)
# sent them: a pod through the apiserver's Service to another member and to its own node, one
# over IPv6, and the same when its client has said goodbye.
TO_MEMBER_CT = bytes.fromhex(
    "3400018014000180080001000a2a0020080002000a2b00011c000280050001000600000006000200866c0000"
    "0600030001bb0000340002801400018008000100c0a87acf08000200c0a87a921c0002800500010006000000"
    "06000200192b0000060003002310000008000300000001be080008000000000008000c00e2d51cf608000b00"
    "00000001080007000000012b300004802c000180050001000300000005000200070000000500030007000000"
    "06000400330000000600050023000000"
)
TO_ITSELF_CT = bytes.fromhex(
    "3400018014000180080001000a2a0003080002000a2b00011c000280050001000600000006000200b27e0000"
    "0600030001bb0000340002801400018008000100c0a87a92080002000a2a00031c0002800500010006000000"
    "06000200192b000006000300b27e000008000300000001ae080008000000000008000c0025f9976d08000b00"
    "00000001080007000001517f300004802c000180050001000300000005000200070000000500030007000000"
    "06000400230000000600050023000000"
)
TO_MEMBER_V6_CT = bytes.fromhex(
    "4c0001802c00018014000300fd42000000000000000000000000000314000400fd4300000000000000000000"
    "000000011c000280050001000600000006000200b28800000600030001bb00004c0002802c00018014000300"
    "fd00005000000000000000000000001214000400fd4200000000000000000000000000031c00028005000100"
    "0600000006000200192b000006000300b288000008000300000001ae080008000000000008000c00bd9deafe"
    "08000b0000000001080007000006977f300004802c0001800500010003000000050002000700000005000300"
    "0700000006000400230000000600050023000000"
)
ENDING_V6_CT = TO_MEMBER_V6_CT.replace(
    bytes.fromhex("0006977f300004802c0001800500010003"),
    bytes.fromhex("0000003b300004802c0001800500010005"),
)
TO_MEMBER = ("10.42.0.32", 34412, "10.43.0.1", "192.168.122.207")
TO_ITSELF = ("10.42.0.3", 45694, "10.43.0.1", "192.168.122.146")
TO_MEMBER_V6 = ("fd42::3", 45704, "fd43::1", "fd00:50::12")


def test_connections_through_the_apiservers_service_are_found(
    scope, monkeypatch: pytest.MonkeyPatch
) -> None:
    table = {
        socket.AF_INET: (TO_MEMBER_CT, TO_ITSELF_CT),
        socket.AF_INET6: (ENDING_V6_CT, TO_MEMBER_V6_CT),
    }
    monkeypatch.setattr(scope, "_tracked", lambda family: iter(table[family]))
    assert scope.api_connections() == [TO_ITSELF, TO_MEMBER, TO_MEMBER_V6]

    def refused(_family):
        raise PermissionError(1, "Operation not permitted")

    # Not the same as having none: the watcher then keeps what it knows and has loaded.
    monkeypatch.setattr(scope, "_tracked", refused)
    with pytest.raises(ValueError, match="connections unreadable"):
        scope.api_connections()


class Looks:
    """The looks the watcher takes at the cluster of the nodes A (its own), B and C."""

    def __init__(self, scope, monkeypatch: pytest.MonkeyPatch) -> None:
        self.scope, self.patch = scope, monkeypatch
        self.known: dict[str, str] = {}
        self.asked: list[tuple[str, ...]] = []

    def __call__(
        self, nodes: str | None, listed: str = "", to: str = "ABC", routes: str = ""
    ) -> str:
        """Whose connections end, when the cluster has these ``nodes``, the apiserver's
        Service lists these (``nodes`` None: no answer), pods of A are connected to the
        apiservers ``to``, and flannel has a route to ``routes``."""
        found = [
            self.scope.Connection(
                f"10.42.0.{n}", 40000 + n, "10.43.0.1", f"192.168.122.{ord(name)}"
            )
            for n, name in enumerate(to, 9)
        ]
        links = [{"addr_info": [{"local": "192.168.122.65"}]}, {"ifname": "tap0"}]
        flannel = [
            {"dst": f"10.42.{n}.0/24", "gateway": f"192.168.122.{ord(name)}"}
            for n, name in enumerate(routes, 1)
        ]
        tables = {"addr": links, "-4": flannel}
        answer = None
        if nodes is not None:
            words = [[f"192.168.122.{ord(name)}" for name in part] for part in (nodes, listed)]
            answer = [*words[0], "/", *words[1]]
        self.patch.setattr(self.scope, "api_connections", lambda: found)
        self.patch.setattr(self.scope, "_ip_json", lambda *a: tables.get(a[0], []))
        self.patch.setattr(self.scope, "_kubectl_get", lambda *a: self.asked.append(a) or answer)
        ending, self.known = self.scope.left_behind(self.known)
        return "".join(chr(int(c.apiserver.rpartition(".")[2])) for c in ending)


@pytest.fixture()
def look(scope, monkeypatch: pytest.MonkeyPatch) -> Looks:
    return Looks(scope, monkeypatch)


def test_connections_to_a_replaced_box_end(look: Looks) -> None:
    """#6860: its apiserver can run on without a datastore, and its clients hear of no change
    any more. The Service lists it until its lease has run out, seconds after its node went."""
    assert look("ABC", "ABC") == ""
    assert look("AC", "ABC") == ""
    assert look("AC", "AC") == "B"
    assert look("AC", "AC") == "B"  # The client has not sent anything since.
    assert look("AC", "AC", to="ACC") == ""


def test_a_member_that_is_slow_or_restarts_keeps_its_connections(look: Looks) -> None:
    """Its lease runs out when etcd is slow or its k3s restarts. Its node stays."""
    assert look("ABC", "ABC") == ""
    for listed in ("AC", "ABC", "AC", "AC", "AB", "AB", "ABC", "A", "BC", "ABC"):
        assert look("ABC", listed) == ""


def test_an_apiserver_that_joins_keeps_its_connections(look: Looks) -> None:
    """The Service lists it for a moment, not while it starts, and again when it is ready. It
    has a node a minute or two later, and until then etcd can be slow as well."""
    for listed in ("AB", "ABC", "AB", "AB", "ABC", "AB", "ABC"):
        assert look("AB", listed) == ""
    assert look("ABC", "ABC") == ""
    assert look("ABC", "AB") == ""
    # From here on it can leave, like any other.
    assert look("AB", "AB") == "C"


@pytest.mark.parametrize("still", ["", "B"], ids=["forgotten", "a silent client left"])
def test_a_box_that_comes_back_with_its_address_joins_like_any_other(
    look: Looks, still: str
) -> None:
    """Replaced, and promoted again. With or without a client that has not said anything since."""
    assert look("ABC", "ABC") == ""
    assert look("AC", "AC", to="ABC") == "B"
    assert look("AC", "AC", to="AC" + still) == still
    # It joins: listed, not listed, and listed before it has a node.
    for listed in ("ABC", "AC", "AC", "ABC", "AC"):
        assert look("AC", listed) == ""
    for listed in ("ABC", "AC", "ABC"):
        assert look("ABC", listed) == ""
    # And is replaced a second time.
    assert look("AC", "ABC") == ""
    assert look("AC", "AC") == "B"


def test_a_box_that_joins_again_keeps_the_connections_to_itself(look: Looks) -> None:
    """It was a node, heard nothing while it was out, and its own apiserver answers before it
    is a node again."""
    assert look("ABC", "ABC") == look(None) == ""
    for listed in ("ABC", "BC", "ABC", "BC", "BC"):
        assert look("BC", listed) == ""
    assert look("ABC", "ABC") == ""


def test_a_connection_opened_while_the_box_leaves_ends_as_well(look: Looks) -> None:
    """As long as the Service lists it, and until kube-proxy has heard that it does not."""
    assert look("ABC", "ABC", to="AC") == ""
    assert look("AC", "ABC", to="AC") == ""
    assert look("AC", "AC", to="AC") == ""
    assert look("AC", "AC", to="ABC") == "B"


def test_nothing_is_left_behind_when_nobody_can_say(look: Looks) -> None:
    """Such as on a node that Replace took out: its own apiserver answers nothing, and the pods
    there keep what they have. When it was the node's own k3s that was down, it ends what is
    left behind once that is back."""
    assert look(None) == ""
    assert look("ABC", "ABC") == ""
    assert look(None) == ""
    assert look("", "AC") == look("AC", "") == ""  # Half an answer is none.
    assert look("AC", "AC") == "B"
    assert look(None) == "B"


def test_a_single_node_does_not_ask_its_cluster(look: Looks) -> None:
    assert look("A", "A", to="A") == ""
    assert look.asked == [] and look.known == {}
    # It does so as soon as it has a route to another one, or a connection.
    assert look("AB", "AB", to="A", routes="B") == ""
    assert look("A", "A", to="A") == look("A", "A", to="A") == ""
    asked = len(look.asked)
    assert asked == 3 and look("A", "A", to="A") == "" and len(look.asked) == asked
    assert look("AB", "AB", to="AB") == "" and len(look.asked) == asked + 1


def test_the_nodes_and_the_service_are_asked_at_once(look: Looks) -> None:
    """In one answer: a node that comes or goes between two would be in neither."""
    look("ABC", "ABC")
    ((what, namespace, _, path),) = look.asked
    assert (what, namespace) == ("nodes,endpointslices.discovery.k8s.io", "--namespace=default")
    assert '@.metadata.name=="kubernetes"' in path and " / " in path


def test_the_watcher_knows_the_nodes_after_a_restart(scope) -> None:
    assert scope.load_nodes() == {}
    known = {"192.168.122.65": "node", "192.168.122.66": "leaving"}
    scope._write(scope.NODES_FILE, known)
    assert scope.load_nodes() == known
    for text in ("", "[1]", "nothing"):
        scope.NODES_FILE.write_text(text)
        assert scope.load_nodes() == {}


def test_the_watcher_looks_again_soon_while_a_node_leaves(
    scope, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Once a minute, 10 s after the last look when a route has changed since, and every 10 s
    from the moment a node has gone until its apiserver is off the Service's list."""
    now, looks, loaded = [0.0], [], []
    routes_change = [63.0, 65.0, 200.0]

    class Over(Exception):
        pass

    def select(read, _write, _error, timeout):
        due = [t for t in routes_change if now[0] < t <= now[0] + timeout]
        now[0] = due[0] if due else now[0] + timeout
        if now[0] > 300:
            raise Over
        return (read if due else [], [], [])

    gone = scope.Connection("10.42.0.9", 40009, "10.43.0.1", "192.168.122.66")

    def left_behind(known):
        looks.append((now[0], *known.values()))
        state = "node" if now[0] < 62 else "leaving" if now[0] < 78 else "left"
        return [gone] if state == "left" else [], {"192.168.122.66": state}

    monitor = types.SimpleNamespace(stdout=types.SimpleNamespace(fileno=lambda: 99))
    monkeypatch.setattr(scope.subprocess, "Popen", lambda *a, **k: monitor)
    monkeypatch.setattr(scope.select, "select", select)
    monkeypatch.setattr(scope.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(scope.time, "sleep", lambda _s: None)
    monkeypatch.setattr(scope, "ruleset", lambda ask, ending: f"{len(ending)} resets")
    monkeypatch.setattr(scope, "apply", lambda text: loaded.append((now[0], text)) or True)
    monkeypatch.setattr(scope, "_loaded", lambda: True)
    monkeypatch.setattr(scope, "left_behind", left_behind)
    scope._write(scope.NODES_FILE, {"192.168.122.66": "from before a restart"})
    with pytest.raises(Over):
        scope.watch()
    assert looks[:3] == [(0, "from before a restart"), (60, "node"), (75, "node")]
    assert looks[3:] == [(85, "leaving"), (145, "left"), (200, "left"), (260, "left")]
    # What is found is loaded at once, not at the next look.
    assert loaded == [(0, "0 resets"), (85, "1 resets")]
    assert scope.load_nodes() == {"192.168.122.66": "left"}


def test_a_connection_left_behind_is_answered_with_a_reset(scope) -> None:
    """The one connection, not the address: the apiserver can be a member again. Without such
    a connection the table is what it was before."""
    cidrs = ["10.42.0.0/16", "fd42::/56"]
    before = scope.render(cidrs, [], [], [])
    assert "reject" not in before and "chain output" not in before
    node = ("192.168.122.146", 40036, "10.43.0.1", "192.168.122.207")
    ending = [scope.Connection(*c) for c in (TO_MEMBER, node, TO_MEMBER_V6)]
    text = scope.render(cidrs, [], [], [], ending)
    ends = "tcp dport 443 counter reject with tcp reset"
    v4 = "10.42.0.32 . 34412 . 10.43.0.1, 192.168.122.146 . 40036 . 10.43.0.1"
    v6 = "fd42::3 . 45704 . fd43::1"
    rules = [
        f"ip saddr . tcp sport . ip daddr {{ {v4} }} {ends}",
        f"ip6 saddr . tcp sport . ip6 daddr {{ {v6} }} {ends}",
    ]
    lines = [line.strip() for line in text.splitlines()]
    # Ahead of what lets a pod's packets in, and of the DNAT (priority dstnat, -100).
    start = lines.index("chain prerouting {")
    assert lines[start + 1 : start + 5] == [
        "type filter hook prerouting priority mangle; policy accept;",
        *rules,
        'iifname "lo" accept',
    ]
    # And for the processes of the node itself.
    assert lines[lines.index("chain output {") :] == [
        "chain output {",
        "type filter hook output priority mangle; policy accept;",
        *rules,
        "}",
        "}",
    ]
    assert text.replace("".join(f"    {r}\n" for r in rules), "").startswith(before[:-2])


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


def test_connections_to_an_apiserver_that_left_the_cluster_end(packets) -> None:
    """#6860: those of a pod and of a process of the node, over IPv4 and IPv6. One to a member
    stands, also while the Service does not list it, and so does one to the node's own address:
    k3s joins a cluster over it. That the watcher was started anew does not matter."""
    states = ("listed", "slow", "leaving", "leaves", "left")
    for prefix in (f"apiserver {state}" for state in states):
        assert [k for k, v in _named(packets, prefix).items() if not v] == []


def test_a_flow_opened_without_the_table_does_not_outlive_it(packets) -> None:
    """``systemctl restart nftables`` leaves the node without the table for a
    moment. A flow that starts then must not be carried on afterwards."""
    assert packets["flow opened while off: answered"]
    assert not packets["flow opened while off: still answered once on"]
