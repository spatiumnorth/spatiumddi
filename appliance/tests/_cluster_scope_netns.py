"""Network-namespace rig for test_cluster_scope.py. Not a test module.

Run under ``unshare --user --map-root-user --net --mount``: everything it
creates lives in that throwaway user namespace and goes away with it. Prints
one JSON object, ``{check name: true if the connection worked}``.

A LAN host, three appliances (two cluster members and one that joins later)
and their pods, each in its own namespace, on a bridge. Member "a" also has a
second interface into another network, with a host there. The members run the
real /etc/nftables.conf with its baked drop-ins and the supervisor's rendered
role drop-in, stand-ins for the kube-proxy and flannel iptables rules, and the
routes flannel's host-gw backend installs.
"""

from __future__ import annotations

import json
import os
import select
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import types
from collections import deque
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ETC = REPO / "appliance" / "mkosi.extra" / "etc"
SCRIPT = REPO / "appliance" / "mkosi.extra" / "usr" / "local" / "bin" / "spatium-cluster-scope"

# Not k3s's defaults, so a hard-coded CIDR cannot pass.
POD = ["10.62.0.0/16", "fd00:62::/56"]
SVC = ["10.63.0.0/16", "fd00:63::/112"]

NODES = {"a": (10, 0), "b": (11, 1), "c": (12, 2)}  # LAN host byte, pod subnet

TCP_PORTS = (22, 80, 443, 53, 6443, 8080, 10250)
UDP_PORTS = (53, 67)


def node_ip(node: str, v6: bool = False) -> str:
    byte = NODES[node][0]
    return f"fd00:50::{byte}" if v6 else f"192.168.50.{byte}"


def pod_ip(node: str, n: int, v6: bool = False) -> str:
    sub = NODES[node][1]
    return f"fd00:62:0:{sub}::{n}" if v6 else f"10.62.{sub}.{n}"


def pod_net(node: str, v6: bool = False) -> str:
    sub = NODES[node][1]
    return f"fd00:62:0:{sub}::/64" if v6 else f"10.62.{sub}.0/24"


def net2(host: int, v6: bool = False) -> str:
    """An address on the second network behind "a"."""
    return f"fd00:60::{host}" if v6 else f"192.168.60.{host}"


def claimed(v6: bool) -> dict[str, str]:
    """Pod and Service addresses that a LAN host sends from: one in "a"'s own
    pod subnet (it routes it back to the sender), one no node holds, and one
    Service address."""
    if v6:
        return {
            "own pod subnet": "fd00:62::c8",
            "unused pod subnet": "fd00:62:0:9::9",
            "Service network": "fd00:63::c8",
        }
    return {
        "own pod subnet": "10.62.0.200",
        "unused pod subnet": "10.62.9.9",
        "Service network": "10.63.0.200",
    }


def sh(*cmd: str, ns: str | None = None, check: bool = True, **kw):
    full = ["ip", "netns", "exec", ns, *cmd] if ns else list(cmd)
    r = subprocess.run(full, capture_output=True, text=True, check=False, **kw)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(full)}: {r.stderr.strip()}")
    return r


def serve() -> None:
    """Accept on every test port, both families (runs inside a namespace)."""

    def tcp(family: int, port: int) -> None:
        s = socket.socket(family, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind(("", port))
        s.listen(64)
        # The last ones stay open, for a client that holds its connection.
        open_ones: deque[socket.socket] = deque(maxlen=32)
        while True:
            conn, _ = s.accept()
            conn.sendall(b"ok")
            open_ones.append(conn)

    def udp(family: int, address: str, port: int) -> None:
        s = socket.socket(family, socket.SOCK_DGRAM)
        if family == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind((address, port))
        while True:
            _, peer = s.recvfrom(100)
            s.sendto(b"ok", peer)

    for port in TCP_PORTS:
        for family in (socket.AF_INET, socket.AF_INET6):
            threading.Thread(target=tcp, args=(family, port), daemon=True).start()
    # A UDP reply has to leave from the address that was asked, so one socket
    # per global address.
    addresses = json.loads(sh("ip", "-j", "addr", "show", "scope", "global").stdout)
    for link in addresses:
        for info in filter(None, link.get("addr_info", [])):
            family = socket.AF_INET6 if info["family"] == "inet6" else socket.AF_INET
            for port in UDP_PORTS:
                threading.Thread(
                    target=udp, args=(family, info["local"], port), daemon=True
                ).start()
    print("ready", flush=True)
    threading.Event().wait()


def probe(proto: str, host: str, port: int, source: str = "") -> None:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(family, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    s.settimeout(2.0)
    try:
        if source:
            s.bind((source, 0))
        s.connect((host, port))
        if proto == "udp":
            s.send(b"hi")
        sys.exit(0 if s.recv(2) == b"ok" else 1)
    except OSError:
        sys.exit(1)


def pose(pod: str) -> None:
    """Talk to a pod's UDP 53 by way of "a", with one packet in the pod's name first.

    The packet goes from the pod's address to this host. A node that forwards it
    tracks a connection the pod seems to have opened, and lets the answers in.
    """
    v6 = ":" in pod
    family = socket.AF_INET6 if v6 else socket.AF_INET
    me = "fd00:50::100" if v6 else "192.168.50.100"
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.settimeout(2.0)
    s.bind((me, 0))
    source, dest = socket.inet_pton(family, pod), socket.inet_pton(family, me)
    data = b"x"
    udp = struct.pack("!HHHH", 53, s.getsockname()[1], 8 + len(data), 0) + data
    pseudo = source + dest + struct.pack("!II", len(udp), 17)
    udp = udp[:6] + struct.pack("!H", checksum(pseudo + udp) or 0xFFFF) + udp[8:]
    if v6:
        head = struct.pack("!IHBB", 6 << 28, len(udp), 17, 64) + source + dest
    else:
        head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0) + source + dest
        head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]

    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    raw.bind(("eth0", 0))
    ends = bytes.fromhex(os.environ["NODE_MAC"]) + raw.getsockname()[4]
    kind = struct.pack("!H", 0x86DD if v6 else 0x0800)
    try:
        raw.send(ends + kind + head + udp)
        got, opened = s.recvfrom(10)
        if got != data:
            sys.exit(1)
        s.sendto(b"hi", opened)
        sys.exit(0 if s.recv(2) == b"ok" else 1)
    except OSError:
        sys.exit(1)


def checksum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def reaches(check: tuple) -> bool:
    ns, proto, host, port, *source = check
    return (
        sh(
            sys.executable,
            str(Path(__file__)),
            "probe",
            proto,
            host,
            str(port),
            *source,
            ns=ns,
            check=False,
        ).returncode
        == 0
    )


def run(checks: dict[str, tuple], prefix: str, results: dict[str, bool]) -> None:
    with ThreadPoolExecutor(8) as pool:
        for name, ok in zip(checks, pool.map(reaches, checks.values()), strict=True):
            results[f"{prefix}: {name}"] = ok


def build_network() -> None:
    sh("mount", "-t", "tmpfs", "none", "/run")
    sh("ip", "link", "set", "lo", "up")
    sh("ip", "link", "add", "sw0", "type", "bridge")
    sh("ip", "link", "set", "sw0", "up")
    for ns in ("lan", "a", "b", "c"):
        sh("ip", "netns", "add", ns)
        sh("ip", "link", "set", "lo", "up", ns=ns)
        sh("ip", "link", "add", f"to-{ns}", "type", "veth", "peer", "name", "eth0", "netns", ns)
        sh("ip", "link", "set", f"to-{ns}", "master", "sw0", "up")
        sh("ip", "link", "set", "eth0", "up", ns=ns)
    sh("ip", "addr", "add", "192.168.50.100/24", "dev", "eth0", ns="lan")
    sh("ip", "addr", "add", "fd00:50::100/64", "dev", "eth0", "nodad", ns="lan")
    for node in NODES:
        sh("ip", "addr", "add", f"{node_ip(node)}/24", "dev", "eth0", ns=node)
        sh("ip", "addr", "add", f"{node_ip(node, True)}/64", "dev", "eth0", "nodad", ns=node)
        for key in ("net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1"):
            sh("sysctl", "-qw", key, ns=node)
        sh("ip", "link", "add", "cni0", "type", "bridge", ns=node)
        sh("ip", "link", "set", "cni0", "up", ns=node)
        sh("ip", "addr", "add", f"{pod_ip(node, 1)}/24", "dev", "cni0", ns=node)
        sh("ip", "addr", "add", f"{pod_ip(node, 1, True)}/64", "dev", "cni0", "nodad", ns=node)
        # Same-node pod traffic crosses the IP hooks, as on k3s.
        for key in ("iptables", "ip6tables"):
            sh("sysctl", "-qw", f"net.bridge.bridge-nf-call-{key}=1", ns=node, check=False)
        for n in (5, 6):
            pod = f"{node}{n}"
            sh("ip", "netns", "add", pod)
            sh("ip", "link", "set", "lo", "up", ns=pod)
            sh(
                "ip",
                "link",
                "add",
                f"veth{pod}",
                "netns",
                node,
                "type",
                "veth",
                "peer",
                "name",
                "eth0",
                "netns",
                pod,
            )
            sh("ip", "link", "set", f"veth{pod}", "master", "cni0", "up", ns=node)
            sh("ip", "link", "set", f"veth{pod}", "type", "bridge_slave", "hairpin", "on", ns=node)
            sh("ip", "link", "set", "eth0", "up", ns=pod)
            sh("ip", "addr", "add", f"{pod_ip(node, n)}/24", "dev", "eth0", ns=pod)
            sh("ip", "addr", "add", f"{pod_ip(node, n, True)}/64", "dev", "eth0", "nodad", ns=pod)
            sh("ip", "route", "add", "default", "via", pod_ip(node, 1), ns=pod)
            sh("ip", "-6", "route", "add", "default", "via", pod_ip(node, 1, True), ns=pod)
    # The second network, on "a"'s second interface.
    sh("ip", "netns", "add", "lan2")
    sh("ip", "link", "set", "lo", "up", ns="lan2")
    sh(
        "ip",
        "link",
        "add",
        "eth1",
        "netns",
        "a",
        "type",
        "veth",
        "peer",
        "name",
        "eth0",
        "netns",
        "lan2",
    )
    sh("ip", "link", "set", "eth1", "up", ns="a")
    sh("ip", "link", "set", "eth0", "up", ns="lan2")
    for ns, dev, host in (("a", "eth1", 10), ("lan2", "eth0", 100)):
        sh("ip", "addr", "add", f"{net2(host)}/24", "dev", dev, ns=ns)
        sh("ip", "addr", "add", f"{net2(host, True)}/64", "dev", dev, "nodad", ns=ns)
    sh("ip", "route", "add", "default", "via", net2(10), ns="lan2")
    sh("ip", "-6", "route", "add", "default", "via", net2(10, True), ns="lan2")
    # Hosts that reach the other network by way of "a": the LAN host and a peer.
    for ns in ("lan", "b"):
        sh("ip", "route", "add", "192.168.60.0/24", "via", node_ip("a"), ns=ns)
        sh("ip", "-6", "route", "add", "fd00:60::/64", "via", node_ip("a", True), ns=ns)
    for v6 in (False, True):
        for address in claimed(v6).values():
            # Deprecated, so that the LAN host never picks it on its own.
            extra = ["nodad", "preferred_lft", "0"] if v6 else []
            sh(
                "ip",
                "addr",
                "add",
                f"{address}/{128 if v6 else 32}",
                "dev",
                "eth0",
                *extra,
                ns="lan",
            )
        # "a" answers an address of its own pod subnet to the LAN only when
        # something routes it there, as a sender on the return path would.
        own = claimed(v6)["own pod subnet"]
        lan = "fd00:50::100" if v6 else "192.168.50.100"
        # "proto static": not one of flannel's routes, which name the peers.
        for dst in (own, claimed(v6)["Service network"]):
            sh("ip", "route", "add", dst, "via", lan, "proto", "static", ns="a")
    # The LAN host's static route by way of appliance "a".
    for net in (POD[0], SVC[0]):
        sh("ip", "route", "add", net, "via", node_ip("a"), ns="lan")
    for net in (POD[1], SVC[1]):
        sh("ip", "-6", "route", "add", net, "via", node_ip("a", True), ns="lan")
    # "a" also needs a way to the Service CIDR for its own connections.
    for node in NODES:
        sh("ip", "route", "add", "default", "via", "192.168.50.100", ns=node)
        sh("ip", "-6", "route", "add", "default", "via", "fd00:50::100", ns=node)
    # MetalLB: one address answered for on the LAN (L2), one routed (BGP).
    mac = json.loads(sh("ip", "-j", "link", "show", "eth0", ns="a").stdout)[0]["address"]
    os.environ["NODE_MAC"] = mac.replace(":", "")
    sh("ip", "neigh", "add", "192.168.50.200", "lladdr", mac, "dev", "eth0", ns="lan")
    sh("ip", "route", "add", "198.51.100.10/32", "via", node_ip("a"), ns="lan")


def join(node: str, others: list[str]) -> None:
    """The routes flannel host-gw installs on each side."""
    for other in others:
        for here, there in ((node, other), (other, node)):
            sh("ip", "route", "add", pod_net(there), "via", node_ip(there), ns=here)
            sh(
                "ip",
                "-6",
                "route",
                "add",
                pod_net(there, True),
                "via",
                node_ip(there, True),
                ns=here,
            )


def iptables_rules(node: str) -> None:
    """Stand-ins for kube-proxy's DNAT and flannel's masquerade."""
    for v6 in (False, True):
        cmd = "ip6tables" if v6 else "iptables"
        pod = "fd00:62::/56" if v6 else POD[0]

        def target(address: str, port: int) -> str:
            return f"[{address}]:{port}" if v6 else f"{address}:{port}"

        services = [
            (svc_ip(10, v6), 80, target(pod_ip("a", 5, v6), 8080)),  # pod on a
            (svc_ip(11, v6), 80, target(pod_ip("b", 5, v6), 8080)),  # pod on b
            (svc_ip(1, v6), 443, target(node_ip("a", v6), 6443)),  # host process on a
            (svc_ip(12, v6), 443, target(node_ip("b", v6), 6443)),  # host process on b
            (svc_ip(13, v6), 443, target(node_ip("c", v6), 6443)),  # host process on c
        ]
        if node == "a":
            for local in (node_ip("a", v6), net2(10, v6)):
                services += [
                    (local, 30080, target(pod_ip("a", 5, v6), 8080)),  # NodePort
                    (local, 30081, target(pod_ip("b", 5, v6), 8080)),  # NodePort, other node
                    (local, 30082, target(node_ip("b", v6), 80)),  # other node's process
                    (local, 8888, target(pod_ip("a", 6, v6), 8080)),  # hostPort
                ]
            if not v6:
                services += [
                    ("192.168.50.200", 80, target(pod_ip("a", 5), 8080)),
                    ("198.51.100.10", 80, target(pod_ip("a", 5), 8080)),
                ]
        for chain in ("PREROUTING", "OUTPUT"):
            for address, port, dest in services:
                sh(
                    cmd,
                    "-t",
                    "nat",
                    "-A",
                    chain,
                    "-d",
                    address,
                    "-p",
                    "tcp",
                    "--dport",
                    str(port),
                    "-j",
                    "DNAT",
                    "--to-destination",
                    dest,
                    ns=node,
                )
        # kube-proxy's masquerade of Service traffic from outside the pods,
        # its hairpin rule, and flannel's for traffic leaving the pod network.
        # k3s masquerades that last one for IPv4 only (no flannel-ipv6-masq):
        # an IPv6 pod reaches the LAN from its own address, and the replies
        # arrive on the LAN interface addressed to the pod.
        service_net = SVC[1] if v6 else SVC[0]
        post = [
            ["!", "-s", pod, "-m", "conntrack", "--ctorigdst", service_net, "-j", "MASQUERADE"],
            # NodePort and the other published DNATs, towards a pod elsewhere.
            ["!", "-s", pod, "-m", "conntrack", "--ctstate", "DNAT", "-j", "MASQUERADE"],
            ["-s", pod, "-d", pod, "-m", "conntrack", "--ctstate", "DNAT", "-j", "MASQUERADE"],
            ["-s", pod, "-d", pod, "-j", "RETURN"],
        ]
        if not v6:
            post += [
                ["-s", pod, "-j", "MASQUERADE"],
                ["!", "-s", pod, "-d", pod, "!", "-o", "cni0", "-j", "MASQUERADE"],
            ]
        for rule in post:
            sh(cmd, "-t", "nat", "-A", "POSTROUTING", *rule, ns=node)


def base_firewall(node: str, work: Path) -> Path:
    """The shipped nftables.conf, its baked drop-ins and the role drop-in."""
    sys.modules.setdefault(
        "structlog", types.SimpleNamespace(get_logger=lambda *_: types.SimpleNamespace())
    )
    sys.path.insert(0, str(REPO / "agent" / "supervisor"))
    from spatium_supervisor.firewall_renderer import render_drop_in

    drop_ins = work / node / "nftables.d"
    drop_ins.mkdir(parents=True)
    for baked in (ETC / "nftables.d").glob("*.nft"):
        shutil.copy(baked, drop_ins)
    peers = [f"{node_ip(n, v6)}" for n in NODES if n != node for v6 in (False, True)]
    profile = render_drop_in(
        {"roles": ["dns-bind9", "dhcp"]},
        peers,
        pod_cidrs=POD,
        service_cidrs=SVC,
        cp_member_count=3,
    )
    (drop_ins / "spatium-role.nft").write_text(profile.body)
    conf = work / node / "nftables.conf"
    conf.write_text((ETC / "nftables.conf").read_text().replace("/etc/nftables.d/", f"{drop_ins}/"))
    return conf


def scope_env(node: str, work: Path) -> dict[str, str]:
    """A node's k3s config and flannel env, as the installer and flannel write them."""
    root = work / node
    (root / "config.yaml.d").mkdir(parents=True, exist_ok=True)
    (root / "config.yaml").write_text("flannel-backend: host-gw\n")
    (root / "config.yaml.d" / "spatium-cidrs.yaml").write_text(
        f"cluster-cidr: {','.join(POD)}\nservice-cidr: {','.join(SVC)}\n"
    )
    (root / "subnet.env").write_text(f"FLANNEL_NETWORK={POD[0]}\nFLANNEL_IPV6_NETWORK={POD[1]}\n")
    cluster_has(root / "cluster", nodes="abc", listed="abc")
    (root / "k3s").write_text(
        f"#!/bin/sh\ncase $* in *endpointslices*) cat {root}/cluster;; esac\n"
    )
    (root / "k3s").chmod(0o755)
    (root / "kubeconfig").touch()
    return {
        **os.environ,
        "SPATIUM_K3S_BIN": str(root / "k3s"),
        "SPATIUM_K3S_CONFIG": str(root / "config.yaml"),
        "SPATIUM_K3S_DROPIN_DIR": str(root / "config.yaml.d"),
        "SPATIUM_FLANNEL_SUBNET_ENV": str(root / "subnet.env"),
        "SPATIUM_KUBECONFIG": str(root / "kubeconfig"),
        "SPATIUM_CLUSTER_SCOPE_STATE": str(root / "state.json"),
        "SPATIUM_CLUSTER_SCOPE_NODES": str(root / "nodes.json"),
    }


def cluster_has(answer: Path, nodes: str, listed: str) -> None:
    """What a node's own apiserver says: who is a node of the cluster, and whose apiserver is
    behind the apiserver's Service."""
    parts = (
        " ".join(node_ip(n, v6) for n in who for v6 in (False, True)) for who in (nodes, listed)
    )
    answer.write_text(" / ".join(parts))


def svc_ip(n: int, v6: bool) -> str:
    return f"fd00:63::{n}" if v6 else f"10.63.0.{n}"


def outside_checks() -> dict[str, tuple]:
    out = {}
    for v6, tag in ((False, "v4"), (True, "v6")):
        out |= {
            f"{tag} pod address": ("lan", "tcp", pod_ip("a", 5, v6), 8080),
            f"{tag} pod address on the other node": ("lan", "tcp", pod_ip("b", 5, v6), 8080),
            f"{tag} in the name of a pod": ("lan", "pose", pod_ip("a", 5, v6), 53),
            f"{tag} in the name of a pod on the other node": (
                "lan",
                "pose",
                pod_ip("b", 5, v6),
                53,
            ),
            f"{tag} ClusterIP to a pod": ("lan", "tcp", svc_ip(10, v6), 80),
            f"{tag} ClusterIP to a pod on the other node": ("lan", "tcp", svc_ip(11, v6), 80),
            f"{tag} ClusterIP to a host process": ("lan", "tcp", svc_ip(1, v6), 443),
            f"{tag} ClusterIP to a host process on the other node": (
                "lan",
                "tcp",
                svc_ip(12, v6),
                443,
            ),
        }
    return out


def published_checks() -> dict[str, tuple]:
    out = {}
    for v6, tag in ((False, "v4"), (True, "v6")):
        a = node_ip("a", v6)
        out |= {f"{tag} node tcp {p}": ("lan", "tcp", a, p) for p in (22, 80, 443, 53, 6443)}
        out |= {f"{tag} node udp {p}": ("lan", "udp", a, p) for p in UDP_PORTS}
        out |= {
            f"{tag} NodePort to a process on the other node": ("lan", "tcp", a, 30082),
            f"{tag} second network node tcp 80": ("lan2", "tcp", net2(10, v6), 80),
            f"{tag} second network node udp 53": ("lan2", "udp", net2(10, v6), 53),
            f"{tag} second network NodePort": ("lan2", "tcp", net2(10, v6), 30080),
            f"{tag} second network NodePort across nodes": ("lan2", "tcp", net2(10, v6), 30081),
            f"{tag} second network NodePort to a process": ("lan2", "tcp", net2(10, v6), 30082),
            f"{tag} second network hostPort": ("lan2", "tcp", net2(10, v6), 8888),
            f"{tag} NodePort to a pod": ("lan", "tcp", a, 30080),
            f"{tag} NodePort to a pod on the other node": ("lan", "tcp", a, 30081),
            f"{tag} hostPort": ("lan", "tcp", a, 8888),
            f"{tag} join 6443 from a new node": ("c", "tcp", a, 6443),
        }
    out["v4 MetalLB L2 address"] = ("lan", "tcp", "192.168.50.200", 80)
    out["v4 MetalLB routed address"] = ("lan", "tcp", "198.51.100.10", 80)
    return out


def cluster_checks() -> dict[str, tuple]:
    out = {}
    for v6, tag in ((False, "v4"), (True, "v6")):
        lan = "fd00:50::100" if v6 else "192.168.50.100"
        out |= {
            f"{tag} pod to pod": ("a5", "tcp", pod_ip("a", 6, v6), 8080),
            f"{tag} pod to pod on the other node": ("a5", "tcp", pod_ip("b", 5, v6), 8080),
            f"{tag} pod on the other node to pod": ("b5", "tcp", pod_ip("a", 5, v6), 8080),
            f"{tag} pod to ClusterIP": ("a6", "tcp", svc_ip(10, v6), 80),
            f"{tag} pod to ClusterIP across nodes": ("a5", "tcp", svc_ip(11, v6), 80),
            f"{tag} other node's pod to ClusterIP here": ("b5", "tcp", svc_ip(10, v6), 80),
            f"{tag} hairpin": ("a5", "tcp", svc_ip(10, v6), 80),
            f"{tag} pod to ClusterIP host process": ("a5", "tcp", svc_ip(1, v6), 443),
            f"{tag} pod to ClusterIP host process across nodes": ("a5", "tcp", svc_ip(12, v6), 443),
            f"{tag} node to pod": ("a", "tcp", pod_ip("a", 5, v6), 8080),
            f"{tag} node to ClusterIP": ("a", "tcp", svc_ip(10, v6), 80),
            f"{tag} node to pod on the other node": ("a", "tcp", pod_ip("b", 5, v6), 8080),
            f"{tag} other node to pod": ("b", "tcp", pod_ip("a", 5, v6), 8080),
            f"{tag} other node to ClusterIP": ("b", "tcp", svc_ip(10, v6), 80),
            f"{tag} pod egress to the LAN": ("a5", "tcp", lan, 8080),
            f"{tag} pod egress to the second network": ("a5", "tcp", net2(100, v6), 8080),
            f"{tag} node to the second network": ("a", "tcp", net2(100, v6), 8080),
            f"{tag} pod to its node's kubelet": ("a5", "tcp", node_ip("a", v6), 10250),
            f"{tag} pod to its node's apiserver": ("a5", "tcp", node_ip("a", v6), 6443),
            f"{tag} pod to the other node's kubelet": ("a5", "tcp", node_ip("b", v6), 10250),
            f"{tag} other node's pod to the kubelet here": (
                "b5",
                "tcp",
                node_ip("a", v6),
                10250,
            ),
            f"{tag} other node to the kubelet here": ("b", "tcp", node_ip("a", v6), 10250),
        }
    return out


def forwarded_checks() -> dict[str, tuple]:
    """Through "a" from one network to the other: nothing of the cluster's."""
    out = {}
    for v6, tag in ((False, "v4"), (True, "v6")):
        lan = "fd00:50::100" if v6 else "192.168.50.100"
        out |= {
            f"{tag} LAN to the second network": ("lan", "tcp", net2(100, v6), 8080),
            f"{tag} LAN to the second network, udp": ("lan", "udp", net2(100, v6), 53),
            f"{tag} second network to the LAN": ("lan2", "tcp", lan, 8080),
            f"{tag} second network to the LAN, udp": ("lan2", "udp", lan, 53),
            f"{tag} second network to another node": ("lan2", "tcp", node_ip("b", v6), 80),
            f"{tag} another node to the second network": ("b", "tcp", net2(100, v6), 8080),
        }
    return out


def claimed_checks(port: int) -> dict[str, tuple]:
    """A LAN host opening a port of "a" from a pod or Service address."""
    out = {}
    for v6, tag in ((False, "v4"), (True, "v6")):
        for name, source in claimed(v6).items():
            out[f"{tag} {name} to {port}"] = ("lan", "tcp", node_ip("a", v6), port, source)
    return out


def wait_for(check: tuple, want: bool, limit: float) -> float | None:
    start = time.monotonic()
    while time.monotonic() - start < limit:
        if reaches(check) is want:
            return time.monotonic() - start
        time.sleep(0.2)
    return None


def hold(host: str, port: int) -> None:
    """One UDP flow, kept open: a datagram for every line on stdin."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        sock.connect((host, port))
        for _ in sys.stdin:
            try:
                sock.send(b"ping")
                sock.recv(64)
                print("yes", flush=True)
            except OSError:
                print("no", flush=True)


def listen(host: str, port: int) -> None:
    """One TCP connection, held like a watch: it asks nothing more, its keepalives go on.
    Prints "open", and how it ended if it does."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect((host, port))
        for option, value in ((socket.TCP_KEEPIDLE, 1), (socket.TCP_KEEPINTVL, 1)):
            sock.setsockopt(socket.IPPROTO_TCP, option, value)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        print("open" if sock.recv(2) == b"ok" else "no answer", flush=True)
        sock.settimeout(None)
        try:
            print("ended" if sock.recv(2) == b"" else "heard", flush=True)
        except ConnectionResetError:
            print("reset", flush=True)


class Watch:
    """A ``listen`` in one of the namespaces."""

    def __init__(self, ns: str, host: str, port: int) -> None:
        self.process = subprocess.Popen(
            ["ip", "netns", "exec", ns, sys.executable, str(Path(__file__))]
            + ["listen", host, str(port)],
            stdout=subprocess.PIPE,
            text=True,
        )
        self.said = [self._line()]

    def _line(self) -> str:
        assert self.process.stdout is not None
        return self.process.stdout.readline().strip()

    def end(self, limit: float) -> str:
        """How the connection ended, within ``limit`` seconds, or "" when it stands."""
        if len(self.said) == 1 and select.select([self.process.stdout], [], [], limit)[0]:
            self.said.append(self._line())
        return self.said[1] if len(self.said) > 1 else ""


def apiserver_leaves(
    results: dict[str, bool], answer: Path, restart_watcher: Callable[[], None]
) -> None:
    """ "c" leaves the cluster with its apiserver running, as a node does that Replace took
    out (#6860). "a" holds connections to it. ``answer`` is what the apiserver of "a" says.
    The route to "c" stays, as on a node whose k3s was restarting when "c" left: flannel
    removes a route only when it sees the node go."""
    families = (("v4", False), ("v6", True))
    for tag, v6 in families:
        flag = "-6" if v6 else "-4"
        sh("ip", flag, "route", "replace", pod_net("c", v6), "via", node_ip("c", v6), ns="a")
        sh("ip", flag, "route", "replace", pod_net("a", v6), "via", node_ip("a", v6), ns="c")
    new = {
        f"{tag} {who}": (ns, "tcp", svc_ip(13, v6), 443)
        for tag, v6 in families
        for who, ns in (("pod", "a5"), ("node", "a"))
    }
    for name, check in new.items():
        results[f"apiserver listed: {name}"] = wait_for(check, True, 8) is not None
    through = {name: Watch(ns, host, port) for name, (ns, _, host, port) in new.items()}
    others = {
        f"{tag} {who}": Watch(ns, host, port)
        for tag, v6 in families
        for who, ns, host, port in (
            ("pod to a member", "a5", svc_ip(12, v6), 443),
            ("node to a member", "a", svc_ip(12, v6), 443),
            ("node to its own address, as k3s joins", "a", node_ip("c", v6), 6443),
        )
    }
    held = {**through, **others}

    def look(limit: float, until: Callable[[], bool] = lambda: False) -> None:
        """Any change of a route makes it ask, 10 s after the last time at the earliest."""
        end = time.monotonic() + limit
        while time.monotonic() < end and not until():
            for change in ("add", "del"):
                sh("ip", "route", change, "blackhole", "198.51.100.0/24", ns="a")
            time.sleep(1)

    def resets() -> bool:
        table = sh("nft", "list", "table", "inet", "spatium_cluster_scope", ns="a").stdout
        return "reject" in table

    try:
        for state, nodes, listed in (
            ("listed", "abc", "abc"),
            ("slow", "abc", "ab"),
            ("leaving", "ab", "abc"),
        ):
            cluster_has(answer, nodes, listed)
            look(12)
            for name, watch in held.items():
                stands = watch.said == ["open"] and not watch.end(0)
                results[f"apiserver {state}: {name} stands"] = stands
        # It has left by the time the watcher is started anew.
        cluster_has(answer, "ab", "ab")
        restart_watcher()
        look(25, until=lambda: all(watch.end(0) for watch in through.values()))
        for name, watch in through.items():
            results[f"apiserver leaves: {name} is told"] = watch.end(0) == "reset"
        for name, watch in others.items():
            results[f"apiserver leaves: {name} stands"] = not watch.end(0)
        # The kernel has closed them in its table too, so they are not ended time and again.
        look(15, until=lambda: not resets())
        results["apiserver left: nothing more to end"] = not resets()
        # It is back, and kube-proxy knows it before anybody has asked the cluster again.
        for name, check in new.items():
            results[f"apiserver left: a new one of {name} is not refused"] = reaches(check)
    finally:
        for watch in held.values():
            watch.process.kill()
    for tag, v6 in families:
        sh("ip", "-6" if v6 else "-4", "route", "del", pod_net("c", v6), ns="a")


def ask(held: subprocess.Popen) -> bool:
    assert held.stdin is not None and held.stdout is not None
    held.stdin.write("\n")
    held.stdin.flush()
    return held.stdout.readline() == "yes\n"


def main(work: Path) -> None:
    build_network()
    join("a", ["b"])
    for node in NODES:
        iptables_rules(node)
    confs = {node: base_firewall(node, work) for node in NODES}
    envs = {node: scope_env(node, work) for node in NODES}
    for node, conf in confs.items():
        sh("nft", "-f", str(conf), ns=node)
    servers = [
        subprocess.Popen(
            ["ip", "netns", "exec", ns, sys.executable, str(Path(__file__)), "serve"],
            stdout=subprocess.PIPE,
            text=True,
        )
        for ns in ("lan", "lan2", "a", "b", "c", "a5", "a6", "b5", "b6", "c5")
    ]
    watchers: list[subprocess.Popen] = []

    def start_watcher() -> None:
        for watcher in watchers:
            watcher.kill()
        watchers.append(
            subprocess.Popen(
                ["ip", "netns", "exec", "a", sys.executable, str(SCRIPT), "watch"],
                env=envs["a"],
                stderr=subprocess.DEVNULL,
            )
        )

    results: dict[str, bool] = {}
    try:
        for server in servers:
            assert server.stdout is not None and server.stdout.readline() == "ready\n"
        time.sleep(0.5)
        # Twice: the first pass also resolves every neighbour on the way.
        run(outside_checks(), "before", results)
        run(outside_checks(), "before", results)
        run(forwarded_checks(), "forwarded before", results)
        run(forwarded_checks(), "forwarded before", results)
        # The role drop-in alone, without the table.
        run(claimed_checks(10250), "claimed before", results)
        run(claimed_checks(6443), "claimed before", results)

        for node in ("a", "b"):
            sh(sys.executable, str(SCRIPT), "apply", ns=node, env=envs[node])
        run(outside_checks(), "after", results)
        run(published_checks(), "published", results)
        run(cluster_checks(), "cluster", results)
        run(forwarded_checks(), "forwarded after", results)
        run(claimed_checks(10250), "claimed after", results)
        run(claimed_checks(6443), "claimed after", results)

        # The appliance firewall's own reload replaces inet filter only.
        sh("nft", "-f", str(confs["a"]), ns="a")
        run(outside_checks(), "after reload", results)
        run(forwarded_checks(), "forwarded after reload", results)

        # A peer's process sending from another of its addresses.
        sh("ip", "addr", "add", "fd00:50::1:11/64", "dev", "eth0", "nodad", ns="b")
        results["peer's second address to pod"] = reaches(
            ("b", "tcp", pod_ip("a", 5, True), 8080, "fd00:50::1:11")
        )

        start_watcher()
        time.sleep(1.5)
        # "c" joins: it has a route to "a" first, "a" learns its own last.
        sh("ip", "route", "add", pod_net("a"), "via", node_ip("a"), ns="c")
        new_pod = ("c5", "tcp", pod_ip("a", 5), 8080)
        results["joining node before its route: pod to pod"] = reaches(new_pod)
        sh("ip", "route", "add", pod_net("c"), "via", node_ip("c"), ns="a")
        took = wait_for(new_pod, True, 8)
        print(f"joined node reachable after {took}s", file=sys.stderr)
        results["joined node: pod to pod within 8s"] = took is not None
        # "c" is removed again.
        sh("ip", "route", "del", pod_net("c"), ns="a")
        host = ("c", "tcp", pod_ip("a", 5), 8080)
        results["removed node: dropped within 8s"] = wait_for(host, False, 8) is not None
        apiserver_leaves(results, work / "a" / "cluster", start_watcher)

        off = Path(envs["a"]["SPATIUM_CLUSTER_SCOPE_STATE"]).parent / "disabled"
        lan_check = ("lan", "tcp", "10.63.0.1", 443)
        off.touch()
        results["turned off: reachable within 15s"] = wait_for(lan_check, True, 15) is not None
        run(forwarded_checks(), "turned off", results)
        held = subprocess.Popen(
            [
                "ip",
                "netns",
                "exec",
                "lan",
                sys.executable,
                str(Path(__file__)),
                "hold",
                net2(100, False),
                "53",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        results["flow opened while off: answered"] = ask(held)
        off.unlink()
        results["turned on again: dropped within 15s"] = wait_for(lan_check, False, 15) is not None
        results["flow opened while off: still answered once on"] = ask(held)
        held.kill()

        sh("nft", "delete", "table", "inet", "spatium_cluster_scope", ns="a")
        results["table removed: restored within 15s"] = (
            wait_for(("lan", "tcp", "10.63.0.1", 443), False, 15) is not None
        )
    finally:
        for watcher in watchers:
            watcher.kill()
        for server in servers:
            server.kill()
    print(json.dumps(results))


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve()
<<<<<<< HEAD
    elif sys.argv[1] == "hold":
        hold(sys.argv[2], int(sys.argv[3]))
    elif sys.argv[1] == "listen":
        listen(sys.argv[2], int(sys.argv[3]))
=======
    elif sys.argv[1:3] == ["probe", "pose"]:
        pose(sys.argv[3])
>>>>>>> origin/release/1.1.1
    elif sys.argv[1] == "probe":
        probe(sys.argv[2], sys.argv[3], int(sys.argv[4]), *sys.argv[5:])
    else:
        main(Path(sys.argv[1]))
