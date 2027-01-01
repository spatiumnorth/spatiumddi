"""A member that Fleet's Replace removed rejoins once it is promoted again (#6514).

etcd tells such a node that its member is gone. k3s then needs one more start: it finds
its tombstone, moves the old datastore aside itself and joins as a new member. Nothing
gave it that start, and when etcd's own main loop was first to read the error, k3s had
written no tombstone, so every start ran the removed member again. The row stayed
``joining`` for good.

`spatium-etcd-evict --member-removed` answers whether this node is in that place, and
`spatium-cluster-join rejoin`, which spatiumddi-cluster-rejoin.timer runs, acts on it. A
node that is still a member of its cluster must never get a yes, so most of these tests
are the ways to a no. They run the real scripts against fake answers.

    python3 -m pytest appliance/tests/test_replaced_member_rejoins.py -v
"""

from __future__ import annotations

import fcntl
import http.server
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

APPLIANCE = Path(__file__).resolve().parents[1]
BIN = APPLIANCE / "mkosi.extra" / "usr" / "local" / "bin"
EVICT = BIN / "spatium-etcd-evict"
JOIN = BIN / "spatium-cluster-join"
UNITS = APPLIANCE / "mkosi.extra" / "etc" / "systemd" / "system"

HOST = "ddipg-member-2"
NAME = "ddipg-member-2-bc128f9c"
SEED = {"ID": 1383042143226534265, "name": "ddipg-seed-ca682b05",
        "peerURLs": ["https://192.168.122.51:2380"]}
OTHER = {"ID": 13002144283218227831, "name": "ddipg-member-1-aea9a10e",
         "peerURLs": ["https://192.168.122.163:2380"]}
ME = {"ID": 14519366014285134966, "name": NAME, "peerURLs": ["https://192.168.122.202:2380"]}
# What the control plane sends the seed as its peers, once this node is promoted again.
WANTED = "192.168.122.163/32,192.168.122.202/32"

# From a member's journal on a three-node cluster, the second it was removed (25 Dec
# 2026, k3s v1.36.7+k3s1). The first line is about a peer and proves nothing on its own.
PEER_LINE = (
    '{"level":"warn","ts":"2026-12-25T17:38:55.020055Z","caller":"rafthttp/peer_status.go:66",'
    '"msg":"peer became inactive (message send to peer failed)","peer-id":"1331f4d4db259979",'
    '"error":"failed to dial 1331f4d4db259979 on stream MsgApp v2 (the member has been '
    'permanently removed from the cluster)"}'
)
REMOVED_LINE = (
    '{"level":"warn","ts":"2026-12-25T17:38:55.027239Z","caller":"etcdserver/server.go:860",'
    '"msg":"server error","error":"the member has been permanently removed from the cluster"}'
)
# What a member hears from a control plane that was restored from a snapshot: another
# cluster ID. Nobody removed it by its id.
RESTORED_LINE = (
    '{"level":"warn","ts":"2026-12-25T17:38:55.027239Z","caller":"rafthttp/stream.go:653",'
    '"msg":"request sent was ignored by remote peer due to cluster ID mismatch",'
    '"error":"cluster ID mismatch"}'
)


YES, NO, NOT_YET = 0, 1, 3


class Node:
    """A joined member's files. By default the node was told that its member is gone,
    and the seed answers, does not list it and says that it is wanted again: the one
    case that is a yes."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.etcd = tmp / "server" / "db" / "etcd"
        self.etcd.mkdir(parents=True)
        (self.etcd / "config").write_text(
            f"advertise-client-urls: https://192.168.122.202:2379\ndata-dir: {self.etcd}\n"
            f"name: {NAME}\n")
        self.tombstone = self.etcd / "tombstone"
        self.tombstone.touch()
        self.dropin = tmp / "config.yaml.d" / "spatium-cluster.yaml"
        self.dropin.parent.mkdir()
        self.dropin.write_text("server: https://192.168.122.51:6443\ntoken: x\n")
        self.log = tmp / "k3s.log"
        self.log.write_text("")
        self.lock = tmp / "cluster-join.lock"
        self.mark = tmp / "cluster-rejoin"
        self.seed_lists([SEED, OTHER])
        self.seed_wants(WANTED)
        self.health = "http://127.0.0.1:1/health"  # nothing listens there
        self.fake_systemctl(":")

    def fake_systemctl(self, script: str) -> None:
        tool = self.tmp / "bin" / "systemctl"
        tool.parent.mkdir(exist_ok=True)
        tool.write_text(f"#!/bin/sh\n{script}\n")
        tool.chmod(0o755)

    def seed_lists(self, members: list[dict]) -> None:
        seed = self.tmp / "seed.json"
        seed.write_text(json.dumps({"members": members}))
        self.survivor = f"cat {seed}"

    def seed_wants(self, peers: str | None, *, address: str = "192.168.122.51") -> None:
        """The cluster's Nodes. Only the seed's own says whom the control plane wants:
        every other one here names this node, as a list from before the Replace does."""
        def item(name: str, addresses: list[str], said: str | None) -> dict:
            notes = {"other": "x"} if said is None else {"spatium.io/cluster-peers": said}
            return {"metadata": {"name": name, "annotations": notes},
                    "status": {"addresses": [{"type": "Hostname", "address": name}] + [
                        {"type": "InternalIP", "address": a} for a in addresses]}}

        nodes = self.tmp / "nodes.json"
        nodes.write_text(json.dumps({"items": [
            item("ddipg-member-1", ["192.168.122.163"], WANTED),
            item("ddipg-seed", ["fd00:122::51", address], peers),
        ]}))
        self.nodes = f"cat {nodes}"

    def env(self) -> dict[str, str]:
        return {
            **os.environ,
            "PATH": f"{self.tmp / 'bin'}:{os.environ['PATH']}",
            "SPATIUM_RELEASE_STATE": str(self.tmp),
            "SPATIUM_LOG_DIR": str(self.tmp / "log"),
            "SPATIUM_K3S_SERVER_DIR": str(self.tmp / "server"),
            "SPATIUM_K3S_DROPIN_DIR": str(self.dropin.parent),
            "SPATIUM_NODE_NAME": HOST,
            "SPATIUM_ETCD_HEALTH_URL": self.health,
            "SPATIUM_ETCD_SURVIVOR_MEMBERS_CMD": self.survivor,
            "SPATIUM_ETCD_SURVIVOR_NODES_CMD": self.nodes,
            "SPATIUM_K3S_LOG_CMD": f"cat {self.log}",
            "SPATIUM_CLUSTER_JOIN_LOCK": str(self.lock),
            "SPATIUM_CLUSTER_REJOIN_MARK": str(self.mark),
        }

    def files(self) -> dict[str, str]:
        return {str(p.relative_to(self.tmp)): p.read_text()
                for p in sorted(self.tmp.rglob("*")) if p.is_file()}

    def ask(self) -> tuple[int, str]:
        """(YES, NO or NOT_YET, what it said). A no prints no name, and no answer writes
        anything but the log line of a yes."""
        before = self.files()
        r = subprocess.run([sys.executable, str(EVICT), "--member-removed"], env=self.env(),
                           capture_output=True, text=True, timeout=60, check=False)
        after = self.files()
        after.pop("log/etcd-evict.log", None)
        before.pop("log/etcd-evict.log", None)
        assert after == before
        assert r.returncode in (YES, NO, NOT_YET), r.stderr
        assert r.stdout.strip() == ("" if r.returncode == NO else NAME), r.stdout
        return r.returncode, r.stderr


@pytest.fixture()
def node(tmp_path: Path) -> Node:
    return Node(tmp_path)


# ---- the question --------------------------------------------------------------------

def test_a_tombstone_and_a_seed_that_does_not_list_it_is_a_yes(node: Node) -> None:
    assert node.ask()[0] == YES


def test_etcds_own_line_counts_when_k3s_wrote_no_tombstone(node: Node) -> None:
    node.tombstone.unlink()
    node.log.write_text(f"{PEER_LINE}\n{REMOVED_LINE}\n")
    assert node.ask()[0] == YES


@pytest.mark.parametrize("log", [
    "",
    PEER_LINE,
    RESTORED_LINE,
    # The same words in a line that is not etcd's own, and in one that is cut off.
    ('time="2026-12-25T17:38:55Z" level=info msg="server error: the member has been '
     'permanently removed from the cluster"'),
    REMOVED_LINE.replace("etcdserver/server.go:860", "rafthttp/stream.go:617"),
    REMOVED_LINE[:-3],
])
def test_a_node_that_was_not_told_is_a_member(node: Node, log: str) -> None:
    """The seed that does not list it is not enough: a node that is still joining is not
    listed either, and a restored control plane never removed it."""
    node.tombstone.unlink()
    node.log.write_text(log + "\n")
    answer, said = node.ask()
    assert answer == NO
    assert "nothing told this node" in said


@pytest.mark.parametrize("name", [NAME, f"{HOST}-0a1b2c3d"])
def test_a_member_the_seed_lists_is_a_member(node: Node, name: str) -> None:
    """Whatever this node was told: under its own name, or a new one for its hostname."""
    node.log.write_text(REMOVED_LINE + "\n")
    node.seed_lists([SEED, OTHER, {**ME, "name": name}])
    answer, said = node.ask()
    assert answer == NO
    assert name in said


@pytest.mark.parametrize("peers", [
    "",                                               # the seed is alone: Replace, twice
    "192.168.122.163/32",
    "192.168.122.20/32,192.168.122.2/32,2.168.122.202/32",
])
def test_a_node_nobody_promoted_is_not_a_yes(node: Node, peers: str) -> None:
    """The seed's API port is open to every address while the seed is the only member, and
    to the networks on the Kubernetes API access list. So the seed answers, and the list of
    members alone would bring the node back."""
    node.seed_wants(peers)
    answer, said = node.ask()
    assert answer == NOT_YET
    assert "it is not promoted again" in said


@pytest.mark.parametrize("own, peers, answer", [
    ("https://[fd00:122:0::202]:2379", "192.168.122.202/32,FD00:122::202/128", YES),
    ("https://[fd00:122:0::202]:2379", "192.168.122.202/32,fd00:122::20/128", NOT_YET),
    # No address of its own to look for, and a seed that wants nobody.
    ("", "", NOT_YET),
])
def test_it_looks_for_its_own_address(node: Node, own: str, peers: str, answer: int) -> None:
    (node.etcd / "config").write_text(f"advertise-client-urls: {own}\nname: {NAME}\n")
    node.seed_wants(peers)
    assert node.ask()[0] == answer


@pytest.mark.parametrize("nodes", [
    None,                                             # a seed that does not write it yet
    "false",
    "echo 'curl: (28) Operation timed out'",
    "echo '{\"items\": []}'",
    "echo '{\"kind\": \"Status\", \"code\": 403}'",
])
def test_a_seed_that_does_not_say_it_is_not_a_yes(node: Node, nodes: str | None) -> None:
    node.seed_wants(None)
    node.nodes = nodes or node.nodes
    answer, said = node.ask()
    assert answer == NOT_YET
    assert "does not say whether the control plane wants this node" in said


def test_only_the_node_it_joined_is_believed(node: Node) -> None:
    """The seed takes a node off its list before it evicts it. Another member can still
    have the list from before."""
    node.seed_wants(WANTED, address="192.168.122.52")
    assert node.ask()[0] == NOT_YET


def test_the_seed_writes_what_the_node_reads() -> None:
    k8s_api = APPLIANCE.parent / "agent" / "supervisor" / "spatium_supervisor" / "k8s_api.py"
    assert '\nCLUSTER_PEERS_ANNOTATION = "spatium.io/cluster-peers"\n' in k8s_api.read_text()
    assert '\nPEERS_ANNOTATION = "spatium.io/cluster-peers"\n' in EVICT.read_text()


@pytest.mark.parametrize("survivor", [
    "false",                                          # no answer
    "echo 'curl: (28) Operation timed out'",          # not a list
    "echo '{\"members\": []}'",
    # k3s's canned answer when its own MemberList failed: itself, without an ID.
    "echo '{\"members\": [{\"name\": \"ddipg-seed-ca682b05\"}]}'",
])
def test_a_seed_that_does_not_answer_is_not_a_yes(node: Node, survivor: str) -> None:
    """While two or more members are left, the seed's firewall is closed to a replaced
    node until it is promoted again."""
    node.log.write_text(REMOVED_LINE + "\n")
    node.survivor = survivor
    answer, said = node.ask()
    assert answer == NOT_YET
    assert "does not answer this node" in said


@pytest.mark.parametrize("status, answer", [(200, NO), (503, YES)])
def test_a_healthy_etcd_is_never_asked_anything_else(node: Node, status: int,
                                                     answer: int) -> None:
    class Health(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(status)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    with http.server.HTTPServer(("127.0.0.1", 0), Health) as srv:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        node.health = f"http://127.0.0.1:{srv.server_port}/health"
        got, said = node.ask()
        srv.shutdown()
    assert got == answer
    assert ("is healthy" in said) == (answer == NO)


@pytest.mark.parametrize("ran_for_s, answer", [(20, NO), (600, YES)])
def test_a_k3s_that_just_started_gets_its_time(node: Node, ran_for_s: int,
                                               answer: int) -> None:
    """It acts on the tombstone by itself. A look twice a minute would restart a slow
    one before it got there, over and over."""
    started = int((time.monotonic() - ran_for_s) * 1e6)
    node.fake_systemctl(f'case "$*" in *ExecMainStartTimestampMonotonic*) echo {started};; esac')
    got, said = node.ask()
    assert got == answer
    assert ("just started" in said) == (answer == NO)


def test_a_seed_and_a_node_that_never_joined_are_never_asked(node: Node) -> None:
    node.dropin.unlink()
    assert node.ask()[0] == NO


def test_a_node_whose_k3s_has_no_member_yet_is_left_alone(node: Node) -> None:
    """What k3s leaves after it took the tombstone, while it waits for the seed."""
    (node.etcd / "config").unlink()
    assert node.ask()[0] == NO


# ---- the rejoin ----------------------------------------------------------------------

# The runner as a library, with the host's tools stubbed. Each writes down that it ran, and
# whether the runner held its lock then.
STUBS = """
source "$RUNNER"
did() { if flock -n "$LOCK" true; then echo "$* (no lock)"; else echo "$*"; fi >> "$CALLS"; }
systemctl() {
    [ "$1" = is-active ] || did "systemctl $*"
    case "$1 $2" in
        stop*) eval "$ON_STOP" ;;
        "start --no-block") eval "$ON_ORDER" ;;
        "start k3s") eval "$ON_START" ;;      # the one that waits until k3s is up
        is-active*) [ "$2" = --quiet ] || echo "$K3S"; [ "$K3S" = active ] ;;
    esac
}
timeout() { shift; "$@"; }
clean_k3s_runtime() { did clean; }
wait_ready() { did wait; }
backup_and_wipe_identity() { did wipe; }
ip() {
    case "$*" in
        *" del "*) did "ip $*" ;;
        "-4 route show root 10.52.0.0/16") printf '%s' "$ROUTES" ;;
    esac
}
rerender_bootstrap_manifests() { :; }
restore_bootstrap_sentinel() { :; }
"""


# Flannel's file and its routes on a member: one to each other node's pod subnet, without a
# protocol. The last one names its protocol, so it is not flannel's.
NETWORK = "FLANNEL_NETWORK=10.52.0.0/16\nFLANNEL_SUBNET=10.52.2.1/24\n"
ROUTES = ("10.52.0.0/24 via 192.168.122.51 dev enp1s0 \n"
          "10.52.1.0/24 via 192.168.122.163 dev enp1s0 \n"
          "10.52.2.0/24 dev cni0 proto kernel scope link src 10.52.2.1 \n"
          "10.52.7.0/24 via 192.168.122.1 dev enp1s0 proto static \n")
ROUTES_GO = ["ip -4 route del 10.52.0.0/24 via 192.168.122.51",
             "ip -4 route del 10.52.1.0/24 via 192.168.122.163"]


def _start(node: Node, mode: str, *, evict: str = "", on_stop: str = ":", on_order: str = ":",
           on_start: str = ":", k3s: str = "active", routes: str = "") -> subprocess.Popen[str]:
    if shutil.which("flock") is None:
        pytest.skip("needs flock(1), of util-linux")
    calls = node.tmp / f"calls-{mode}"
    calls.write_text("")
    env = {**node.env(), "SPATIUM_CLUSTER_JOIN_LIB": "1", "RUNNER": str(JOIN), "CALLS": str(calls),
           "ON_STOP": on_stop, "ON_ORDER": on_order, "ON_START": on_start, "K3S": k3s,
           "ROUTES": routes,
           "SPATIUM_FLANNEL_SUBNET_ENV": str(node.tmp / "subnet.env"),
           "SPATIUM_CNI_NETWORKS_DIR": str(node.tmp / "networks"),
           "SPATIUM_K3S_CONFIG": str(node.tmp / "config.yaml"),
           "SPATIUM_ETCD_EVICT": evict or str(EVICT)}
    return subprocess.Popen(["bash", "-c", f"{STUBS}\ndo_{mode}"], env=env, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def _did(node: Node, mode: str) -> list[str]:
    return (node.tmp / f"calls-{mode}").read_text().split("\n")[:-1]


def _rejoin(node: Node, **how: str) -> tuple[list[str], str]:
    """Run do_rejoin with the host's tools stubbed: (what it did, its log)."""
    flannel, cni = node.tmp / "subnet.env", node.tmp / "networks"
    flannel.write_text(NETWORK)
    cni.mkdir(exist_ok=True)
    run = _start(node, "rejoin", **how)
    _out, log = run.communicate(timeout=60)
    assert run.returncode == 0, log
    done = _did(node, "rejoin")
    assert (flannel.exists(), cni.exists()) == ((not done), (not done))
    return done, log


RESTARTED = ["systemctl stop k3s", "clean", "systemctl start --no-block k3s",
             "systemctl start k3s"]


@pytest.mark.parametrize("tombstone", [True, False])
def test_a_removed_member_gets_a_tombstone_and_one_more_start(node: Node,
                                                             tombstone: bool) -> None:
    if not tombstone:
        node.tombstone.unlink()
        node.log.write_text(REMOVED_LINE + "\n")
    before = node.files()
    done, log = _rejoin(node)
    assert done == RESTARTED
    assert NAME in log
    assert ("k3s left no tombstone; writing it" in log) is not tombstone
    assert node.tombstone.read_bytes() == b""
    if not tombstone:
        assert node.tombstone.stat().st_mode & 0o777 == 0o600
    # Its datastore and its join configuration are still there: k3s moves the datastore
    # aside itself.
    after = node.files()
    assert {k: after.get(k) for k in before} == before


def test_a_rejoin_takes_flannels_old_routes_away(node: Node) -> None:
    """#6859: a removed member does not hear that another node leaves after it, and its route
    to that node's subnet stayed. When it got this subnet itself, the route stood before its
    own, its pods had no network, and its row stayed ``joining``. The routes go before k3s
    starts, and before the file goes that says which network they are in."""
    done, log = _rejoin(node, routes=ROUTES)
    assert done == [*RESTARTED[:2], *ROUTES_GO, *RESTARTED[2:]]
    assert "kept the pod-network route 10.52.7.0/24" in log


@pytest.mark.parametrize("tombstone", [True, False])
@pytest.mark.parametrize("seed", ["does not answer", "is the only member"])
def test_a_node_nobody_promoted_gets_no_more_than_its_tombstone(node: Node, seed: str,
                                                                tombstone: bool) -> None:
    """k3s's log line can be gone by the time it is promoted, and a start without the
    tombstone runs the removed member again."""
    if seed == "is the only member":
        node.seed_lists([SEED])
        node.seed_wants("")
    else:
        node.survivor = "false"
    node.log.write_text(REMOVED_LINE + "\n")
    if not tombstone:
        node.tombstone.unlink()
    done, log = _rejoin(node)
    assert done == []
    assert node.tombstone.exists()
    assert ("k3s left no tombstone; writing it" in log) is not tombstone
    assert _rejoin(node) == ([], "")


def test_a_member_is_left_alone(node: Node) -> None:
    node.seed_lists([SEED, OTHER, ME])
    before = node.files()
    done, log = _rejoin(node)
    assert (done, log) == ([], "")
    after = node.files()
    assert {k: after.get(k) for k in before} == before


@pytest.mark.parametrize("seed, answer", [("", YES), ("false", NOT_YET)])
def test_a_node_that_is_being_demoted_is_not_brought_back(node: Node, seed: str,
                                                          answer: int) -> None:
    """A demote removes the node's own member first and wipes the node after that. A
    k3s started in between would leave a member behind that nobody answers for."""
    (node.tmp / "cluster-leave-pending").write_text("SPATIUMDDI-CLUSTER-LEAVE-CONFIRM-V1\n")
    node.tombstone.unlink()
    node.log.write_text(REMOVED_LINE + "\n")
    node.survivor = seed or node.survivor
    assert node.ask()[0] == answer
    assert _rejoin(node) == ([], "")
    assert not node.tombstone.exists()


def test_a_demote_keeps_its_trigger_until_the_node_is_wiped() -> None:
    """What the check above rests on: every way out of do_leave moves the trigger, and
    none of them comes before the wipe is done or refused."""
    text = JOIN.read_text()
    start = text.index("do_leave() {")
    body = text[start:text.index("\n}\n", start)]
    removal, wipe = body.index('"$ETCD_EVICT" --leave-self'), body.index("backup_and_wipe_identity")
    moved = [i for i in range(len(body)) if body.startswith('mv -fT "$LEAVE_TRIGGER"', i)]
    refused = [i for i in moved if removal < i < wipe]
    assert len(refused) == 1
    assert "refused" in body[body.rindex("*)", 0, refused[0]):refused[0]]
    assert [i for i in moved if i > wipe]


def test_a_new_member_does_not_get_the_old_ones_tombstone(node: Node) -> None:
    """k3s restarted itself after the question and joined: that member is not removed."""
    config = node.etcd / "config"
    evict = node.tmp / "evict"
    evict.write_text(f"#!/bin/sh\necho {NAME}\n")
    evict.chmod(0o755)
    node.tombstone.unlink()
    done, log = _rejoin(node, evict=str(evict),
                        on_stop=f"echo 'name: {HOST}-67cf87c6' > {config}")
    assert done == RESTARTED
    assert not node.tombstone.exists()
    assert f"etcd member is {HOST}-67cf87c6 now, no longer {NAME}" in log


# ---- a join, a leave and a rejoin, one at a time --------------------------------------

@pytest.fixture()
def ordered(node: Node) -> Node:
    """A node with a join order and a demote order of its supervisor on it."""
    (node.tmp / "cluster-join-pending").write_text(
        "SPATIUMDDI-CLUSTER-JOIN-CONFIRM-V1\nhttps://192.168.122.51:6443\nx\n")
    (node.tmp / "cluster-leave-pending").write_text("SPATIUMDDI-CLUSTER-LEAVE-CONFIRM-V1\n")
    leave_self = node.tmp / "leave-self"      # it stops k3s too
    leave_self.write_text('#!/bin/sh\nflock -n "$SPATIUM_CLUSTER_JOIN_LOCK" true '
                          '&& echo "leave-self (no lock)" >> "$CALLS"\nexit 0\n')
    leave_self.chmod(0o755)
    return node


def test_a_rejoin_gives_way_and_the_timer_comes_again(node: Node) -> None:
    with node.lock.open("w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        assert _rejoin(node) == ([], "")
    assert _rejoin(node)[0] == RESTARTED


@pytest.mark.parametrize("mode", ["join", "leave"])
def test_a_join_and_a_leave_wait_for_their_turn(ordered: Node, mode: str) -> None:
    with ordered.lock.open("w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        run = _start(ordered, mode, evict=str(ordered.tmp / "leave-self"))
        with pytest.raises(subprocess.TimeoutExpired):
            run.wait(timeout=1.5)
        assert _did(ordered, mode) == []
    _out, log = run.communicate(timeout=60)
    assert run.returncode == 0, log
    assert _did(ordered, mode)


@pytest.mark.parametrize("mode", ["join", "leave"])
def test_the_lock_is_theirs_until_k3s_is_ready(ordered: Node, mode: str) -> None:
    """A join as a new member (this node was in no cluster), and a leave."""
    if mode == "join":
        ordered.dropin.unlink()
    run = _start(ordered, mode, evict=str(ordered.tmp / "leave-self"))
    _out, log = run.communicate(timeout=60)
    assert run.returncode == 0, log
    did = _did(ordered, mode)
    assert "wipe" in did and did[-2:] == ["systemctl start k3s", "wait"]
    assert not [d for d in did if "(no lock)" in d]


@pytest.mark.parametrize("k3s, did", [
    # k3s up, without its etcd.
    ("active", ["wait (no lock)"]),
    # k3s starting, and waiting for its etcd for good.
    ("activating", ["systemctl stop k3s", "clean", "systemctl start --no-block k3s",
                    "systemctl start k3s (no lock)", "wait (no lock)"]),
])
def test_a_join_that_waits_for_a_member_leaves_the_rejoin_its_turn(ordered: Node, k3s: str,
                                                                   did: list[str]) -> None:
    """The join order of a promoted node finds the member the cluster removed, and waits up
    to 10 minutes for it to be Ready. Only the rejoin can make it so."""
    run = _start(ordered, "join", k3s=k3s)
    _out, log = run.communicate(timeout=60)
    assert run.returncode == 0, log
    assert _did(ordered, "join") == did


def test_a_join_order_in_the_middle_of_a_rejoin_only_settles_the_row(ordered: Node) -> None:
    """k3s has moved the old datastore aside and has not joined yet. A join that looked at
    this node now would find no member, and start over with a wipe."""
    (ordered.tmp / "cluster-leave-pending").unlink()
    aside, on = ordered.tmp / "aside", ordered.tmp / "on"
    config = ordered.etcd / "config"
    rejoin = _start(ordered, "rejoin", on_start=f"mv {config} {aside}; until [ -e {on} ]; do "
                    f"sleep 0.05; done; echo 'name: {HOST}-67cf87c6' > {config}")
    deadline = time.monotonic() + 30
    while not aside.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not config.exists()
    join = _start(ordered, "join")
    with pytest.raises(subprocess.TimeoutExpired):
        join.wait(timeout=1.5)
    assert _did(ordered, "join") == []
    on.touch()
    assert [run.communicate(timeout=60) and run.returncode for run in (rejoin, join)] == [0, 0]
    assert _did(ordered, "rejoin") == RESTARTED
    assert _did(ordered, "join") == ["wait (no lock)"]
    assert (ordered.tmp / "cluster-join.state").read_text().startswith("ready\t")


# ---- a rejoin that is cut short ------------------------------------------------------

def test_a_rejoin_that_was_cut_short_is_finished_without_the_seed(node: Node) -> None:
    """Killed after it stopped k3s. The next run gets no answer from the seed."""
    node.tombstone.unlink()
    node.log.write_text(REMOVED_LINE + "\n")
    cut = _start(node, "rejoin", on_stop="kill -KILL $$")
    cut.communicate(timeout=60)
    assert cut.returncode == -signal.SIGKILL
    assert _did(node, "rejoin") == ["systemctl stop k3s"]
    assert not node.tombstone.exists()
    node.survivor = "false"
    done, log = _rejoin(node, k3s="inactive")
    assert done == RESTARTED
    assert f"an earlier run for etcd member {NAME} was cut short" in log
    assert node.tombstone.exists()
    assert not node.mark.exists()


def test_k3s_that_somebody_else_stopped_stays_stopped(node: Node) -> None:
    """An operator, some time after a rejoin."""
    assert _rejoin(node)[0] == RESTARTED
    node.survivor = "false"
    assert _rejoin(node, k3s="inactive") == ([], "")


def test_a_start_that_systemd_refused_is_tried_again(node: Node) -> None:
    assert _rejoin(node, on_order="false")[0] == RESTARTED
    node.survivor = "false"
    assert _rejoin(node, k3s="failed")[0] == RESTARTED
    assert not node.mark.exists()


@pytest.mark.parametrize("k3s", ["active", "activating"])
def test_a_rejoin_that_got_as_far_as_the_start_is_not_done_twice(node: Node, k3s: str) -> None:
    node.mark.write_text(NAME + "\n")
    node.survivor = "false"
    assert _rejoin(node, k3s=k3s) == ([], "")
    assert not node.mark.exists()


def test_a_demote_takes_over_from_a_rejoin_that_was_cut_short(node: Node) -> None:
    (node.tmp / "cluster-leave-pending").write_text("SPATIUMDDI-CLUSTER-LEAVE-CONFIRM-V1\n")
    node.mark.write_text(NAME + "\n")
    assert _rejoin(node, k3s="inactive") == ([], "")


def test_nothing_is_wiped_by_the_rejoin() -> None:
    text = JOIN.read_text()
    start = text.index("mark_member_removed() {")
    body = text[start:text.index("\n}\n", text.index("do_rejoin() {"))]
    body = body.replace('rm -f "$REJOIN_MARK"', "")
    for word in ("backup_and_wipe_identity", "restore_identity", "write_state", "JOIN_DROPIN",
                 "rm -"):
        assert word not in body, word


def test_a_node_that_joined_nobody_says_nothing(node: Node) -> None:
    """The timer runs on every appliance, twice a minute."""
    node.dropin.unlink()
    r = subprocess.run(["bash", str(JOIN), "rejoin"], env=node.env(), capture_output=True,
                       text=True, timeout=60, check=False)
    assert (r.returncode, r.stdout, r.stderr) == (0, "", "")
    assert not (node.tmp / "log" / "cluster-join.log").exists()


def test_the_timer_is_enabled_and_runs_the_rejoin() -> None:
    postinst = (APPLIANCE / "mkosi.postinst").read_text()
    assert "\n            spatiumddi-cluster-rejoin.timer \\\n" in postinst
    service = (UNITS / "spatiumddi-cluster-rejoin.service").read_text()
    assert "\nExecStart=/usr/local/bin/spatium-cluster-join rejoin\n" in service
    # A condition on the drop-in would skip the service, and a timer counted from its
    # last start would never run it again. The script asks instead.
    assert "ConditionPathExists" not in service
    timer = (UNITS / "spatiumddi-cluster-rejoin.timer").read_text()
    assert "\nOnUnitActiveSec=30s\n" in timer
    assert "\nWantedBy=timers.target\n" in timer


# ---- the old pod network -------------------------------------------------------------

STEP = "ExecStartPre=-/usr/local/bin/spatium-cluster-join new-subnet"


@pytest.mark.parametrize("tombstone", [True, False])
@pytest.mark.parametrize("known", [True, False])
def test_a_k3s_that_joins_again_forgets_the_old_pod_network(node: Node, known: bool,
                                                            tombstone: bool) -> None:
    """k3s also starts without a rejoin: when it ended by itself, when an operator restarts
    it, and when a join order finds it hanging (#6514). On a member there is no tombstone,
    and its pods keep their network. After a boot there is no file and no route."""
    unit = (UNITS / "k3s.service").read_text().splitlines()
    assert unit.index(STEP) < unit.index("ExecStart=/usr/local/bin/k3s server")
    if not tombstone:
        node.tombstone.unlink()
    flannel, calls = node.tmp / "flannel" / "subnet.env", node.tmp / "calls"
    if known:
        flannel.parent.mkdir()
        flannel.write_text(NETWORK)
    held = node.tmp / "networks" / "cbr0" / "10.52.2.7"
    held.parent.mkdir(parents=True)
    held.write_text("a pod of before, still running\n")
    tool = node.tmp / "bin" / "ip"
    tool.write_text('#!/bin/sh\ncase "$*" in\n'
                    f'"-4 route show root 10.52.0.0/16") printf "%s" "{ROUTES}" ;;\n'
                    f'*" del "*) echo "ip $*" >> "{calls}" ;;\nesac\n')
    tool.chmod(0o755)
    left = node.files()
    if tombstone:
        left.pop("flannel/subnet.env", None)
    env = {**node.env(), "SPATIUM_FLANNEL_SUBNET_ENV": str(flannel),
           "SPATIUM_CNI_NETWORKS_DIR": str(node.tmp / "networks"),
           "SPATIUM_K3S_CONFIG": str(node.tmp / "config.yaml")}
    run = subprocess.run(["bash", str(JOIN), *shlex.split(STEP)[1:]], env=env, text=True,
                         capture_output=True, timeout=60, check=False)
    assert run.returncode == 0
    went = known and tombstone
    assert (calls.read_text().splitlines() if calls.exists() else []) == (
        ROUTES_GO if went else [])
    assert ("removed the old cluster's pod route" in run.stderr) == went
    now = node.files()
    now.pop("log/cluster-join.log", None)
    now.pop("calls", None)
    assert now == left
