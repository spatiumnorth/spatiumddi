"""In Kubernetes the frontend nginx reaches the api without a DNS lookup (#7661).

nginx looked the api Service's name up again every 10 s. Each worker does that
over one UDP socket, and the kernel keeps a socket on the cluster DNS copy that
got its first packet. After a restart that was often another node's copy, and
when that node went away every request through the healthy node hung until
Kubernetes gave the lost node up.

``frontend/18-api-address.envsh`` writes the Service's cluster address into the
config in place of the name. Kubernetes puts that address into the container's
environment (``<SERVICE>_SERVICE_HOST``) for every Service of the pod's own
namespace. Everywhere else the name has to stay, and a wrong guess would send
the console's traffic to another Service, so most cases here are about when the
name is kept.

``frontend/41-api-address-watch.sh`` is the way back: a Service that is deleted
and made again has another address, and then nginx gets the name again.

Both scripts are run here, not read.
"""

from __future__ import annotations

import os
import pathlib
import re
import signal
import subprocess
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

import pytest

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_FRONTEND = _REPO_ROOT / "frontend"
_SCRIPT = _FRONTEND / "18-api-address.envsh"
_WATCH = _FRONTEND / "41-api-address-watch.sh"
_PLAIN = _FRONTEND / "default.conf.template"
_TLS = _REPO_ROOT / "charts" / "spatiumddi" / "templates" / "frontend-tls-config.yaml"

pytestmark = pytest.mark.skipif(
    not _PLAIN.exists(), reason="frontend/ not present in this checkout (dev container)"
)

# What the kubelet writes for a pod of namespace ``spatium``, also on the host
# network (``dnsPolicy: ClusterFirstWithHostNet``); the node's own search
# domains come last.
_POD = """search spatium.svc.cluster.local svc.cluster.local cluster.local lan
nameserver 10.43.0.10
options ndots:5
"""
# What Docker writes for a Compose container.
_COMPOSE = """nameserver 127.0.0.11
search lan
options edns0 trust-ad ndots:0
"""
_HOST = "spatium-control-spatiumddi-api.spatium.svc.cluster.local"
_VAR = "SPATIUM_CONTROL_SPATIUMDDI_API_SERVICE_HOST"


def _upstream(
    tmp_path: pathlib.Path,
    host: str,
    resolv_conf: str | None = _POD,
    **env: str,
) -> str:
    """Source the script the way the image's entrypoint does; the host it leaves."""
    path = tmp_path / "resolv.conf"
    if resolv_conf is not None:
        path.write_text(resolv_conf)
    proc = subprocess.run(
        ["sh", "-c", f". {_SCRIPT} >/dev/null && sh -c 'printf %s \"$API_UPSTREAM_HOST\"'"],
        env={
            "PATH": "/usr/bin:/bin",
            "API_UPSTREAM_HOST": host,
            "SPATIUM_RESOLV_CONF_PATH": str(path),
            **env,
        },
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


@pytest.mark.parametrize(
    ("host", "resolv_conf", "env", "want"),
    [
        (_HOST, _POD, {_VAR: "10.43.12.34"}, "10.43.12.34"),
        # k8s/base: Service ``api`` in namespace ``spatiumddi``.
        (
            "api.spatiumddi.svc.cluster.local",
            _POD.replace("spatium.svc", "spatiumddi.svc"),
            {"API_SERVICE_HOST": "10.96.14.2"},
            "10.96.14.2",
        ),
        # A cluster with another domain, where the operator set the full name.
        (
            "ddi-api.spatium.svc.corp.example",
            _POD.replace("cluster.local", "corp.example"),
            {"DDI_API_SERVICE_HOST": "10.96.14.2"},
            "10.96.14.2",
        ),
        (_HOST + ".", _POD, {_VAR: "10.43.12.34"}, "10.43.12.34"),
        # An IPv6 address needs brackets in a URL.
        (
            _HOST,
            _POD,
            {_VAR: "fd00:10:43::a1b2", "SPATIUM_RESOLVER_IPV6": ""},
            "[fd00:10:43::a1b2]",
        ),
    ],
    ids=["appliance", "k8s-base", "other-cluster-domain", "trailing-dot", "ipv6"],
)
def test_a_service_of_the_pods_own_namespace_is_reached_by_its_address(
    tmp_path: pathlib.Path, host: str, resolv_conf: str, env: dict[str, str], want: str
) -> None:
    assert _upstream(tmp_path, host, resolv_conf, **env) == want


@pytest.mark.parametrize(
    ("host", "resolv_conf", "env"),
    [
        # Docker Compose: a container made again has a new address, so the name
        # has to stay, whatever is in the environment.
        ("api", _COMPOSE, {}),
        ("api", _COMPOSE, {"API_SERVICE_HOST": "172.18.0.5"}),
        # ``frontend.apiUpstream.host`` names a Service of another namespace,
        # and the pod's own namespace has one of the same name.
        (
            "spatium-control-spatiumddi-api.shared.svc.cluster.local",
            _POD,
            {_VAR: "10.43.12.34"},
        ),
        # The same Service name and namespace in another cluster (multi-cluster DNS).
        (
            "spatium-control-spatiumddi-api.spatium.svc.clusterset.local",
            _POD,
            {_VAR: "10.43.12.34"},
        ),
        # Names that only look like the Service's.
        ("x-" + _HOST, _POD, {_VAR: "10.43.12.34"}),
        ("pod-0." + _HOST, _POD, {_VAR: "10.43.12.34"}),
        ("spatium-control-spatiumddi-api.lan", _POD, {_VAR: "10.43.12.34"}),
        ("api.example.com", "search example.com\n", {"API_SERVICE_HOST": "10.43.12.34"}),
        ("192.0.2.10", _POD, {_VAR: "10.43.12.34"}),
        ("[fd00::10]", _POD, {_VAR: "10.43.12.34"}),
        ("$(id).spatium.svc.cluster.local", _POD, {_VAR: "10.43.12.34"}),
        # Kubernetes gave no address: Service links off, the Service made after
        # the pod, or a headless Service.
        (_HOST, _POD, {}),
        (_HOST, _POD, {_VAR: ""}),
        (_HOST, _POD, {_VAR: "None"}),
        (_HOST, _POD, {_VAR: "10.43.12.34; return 200"}),
        (_HOST, _POD, {_VAR: "cafe"}),
        # 17-ipv6.envsh found no address in the container that could reach it.
        (_HOST, _POD, {_VAR: "fd00:10:43::a1b2", "SPATIUM_RESOLVER_IPV6": "ipv6=off"}),
        # The pod does not use the cluster's DNS.
        (_HOST, None, {_VAR: "10.43.12.34"}),
        (_HOST, "nameserver 192.0.2.53\n", {_VAR: "10.43.12.34"}),
    ],
    ids=[
        "compose",
        "compose-with-a-look-alike-variable",
        "other-namespace",
        "other-cluster",
        "longer-name",
        "pod-of-a-headless-service",
        "host-search-domain",
        "not-a-service-domain",
        "ipv4-literal",
        "ipv6-literal",
        "not-a-name",
        "no-variable",
        "empty-variable",
        "headless",
        "not-an-address",
        "hex-word",
        "ipv6-without-a-route",
        "no-resolv-conf",
        "no-search-list",
    ],
)
def test_any_other_host_stays_as_it_is(
    tmp_path: pathlib.Path, host: str, resolv_conf: str | None, env: dict[str, str]
) -> None:
    assert _upstream(tmp_path, host, resolv_conf, **env) == host


@pytest.mark.parametrize("path", [_PLAIN, _TLS], ids=["plain", "tls"])
def test_no_location_reaches_the_api_any_other_way(path: pathlib.Path) -> None:
    """The address is only as good as the locations that use it: each one that
    proxies takes the host from ``API_UPSTREAM_HOST``, in both templates."""
    lines = [line.strip() for line in path.read_text().splitlines()]
    upstreams = [line for line in lines if line.startswith("set $api_upstream ")]
    passes = [line for line in lines if re.match(r"proxy_pass\s", line)]
    assert len(upstreams) == len(passes) > 10
    assert set(upstreams) == {"set $api_upstream http://${API_UPSTREAM_HOST}:${API_UPSTREAM_PORT};"}
    assert all(re.match(r"proxy_pass\s+\$api_upstream[/;]", line) for line in passes)


@pytest.mark.parametrize("name", ["Dockerfile", "Dockerfile.ubi"])
def test_both_images_ship_the_scripts(name: str) -> None:
    dockerfile = (_FRONTEND / name).read_text()
    for script in (_SCRIPT, _WATCH):
        # nginx's entrypoint skips a script that is not executable with no more
        # than a line in its log. It runs them in the order of their numbers, so
        # the first one comes before 20-envsubst-on-templates.sh.
        assert os.access(script, os.X_OK), f"{script.name} must be executable"
        copy = f"COPY frontend/{script.name} /docker-entrypoint.d/{script.name}"
        assert copy in dockerfile.splitlines(), f"{name} does not copy {script.name}"


_TICK = 0.1  # the watcher's interval under test (10 s in the image)

_FAKES = {
    # ``getent ahosts <name>.``: $STATE/dns holds the addresses; without the
    # file DNS does not answer.
    "getent": """#!/bin/sh
echo "getent $*" >> "$LOG"
[ -e "$STATE/dns" ] || exit 2
while read -r a; do echo "$a  STREAM $2"; echo "$a  DGRAM"; done < "$STATE/dns"
""",
    # ``nginx -s reload`` fails while $STATE/down exists (no master yet).
    "nginx": """#!/bin/sh
[ ! -e "$STATE/down" ] || { echo "nginx failed" >> "$LOG"; exit 1; }
echo "nginx $*" >> "$LOG"
""",
    # The image's 20-envsubst-on-templates.sh.
    "render": """#!/bin/sh
echo "render $API_UPSTREAM_HOST" >> "$LOG"
""",
}


@dataclass
class _Rig:
    state: pathlib.Path
    log: pathlib.Path
    env: dict[str, str]
    procs: list[subprocess.Popen[bytes]] = field(default_factory=list)

    def dns(self, *addresses: str) -> None:
        tmp = self.state / "dns.tmp"
        tmp.write_text("".join(f"{a}\n" for a in addresses))
        os.replace(tmp, self.state / "dns")

    def calls(self, what: str) -> list[str]:
        lines = self.log.read_text().splitlines() if self.log.exists() else []
        return [line for line in lines if line.startswith(what)]

    def start(self, address: str) -> subprocess.Popen[bytes]:
        """Run both scripts as the entrypoint does: the first is sourced, and
        the second is launched from that shell."""
        proc = subprocess.Popen(
            ["sh", "-c", f'. {_SCRIPT} && "{_WATCH}"'],
            env={**self.env, _VAR: address},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        self.procs.append(proc)
        assert proc.wait(timeout=5) == 0  # returns at once: nginx starts after it
        return proc


def _wait_for(cond: Callable[[], bool], timeout: float = 5.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return cond()


@pytest.fixture
def rig(tmp_path: pathlib.Path) -> Iterator[_Rig]:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, text in _FAKES.items():
        (bindir / name).write_text(text)
        (bindir / name).chmod(0o755)
    state = tmp_path / "state"
    state.mkdir()
    (tmp_path / "resolv.conf").write_text(_POD)
    log = tmp_path / "calls.log"
    r = _Rig(
        state=state,
        log=log,
        env={
            "PATH": f"{bindir}:/usr/bin:/bin",
            "API_UPSTREAM_HOST": _HOST,
            "SPATIUM_RESOLV_CONF_PATH": str(tmp_path / "resolv.conf"),
            "SPATIUM_API_ADDRESS_INTERVAL": str(_TICK),
            "SPATIUM_ENVSUBST_SCRIPT": str(bindir / "render"),
            "LOG": str(log),
            "STATE": str(state),
        },
    )
    try:
        yield r
    finally:
        for proc in r.procs:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass


@pytest.mark.parametrize(
    ("address", "answer"),
    [
        ("10.43.12.34", ["10.43.12.34"]),
        # Dual-stack: DNS names both addresses, the variable holds the first.
        ("10.43.12.34", ["fd00:10:43::a1b2", "10.43.12.34"]),
        ("fd00:10:43::a1b2", ["fd00:10:43::a1b2", "10.43.12.34"]),
    ],
    ids=["ipv4", "dual-stack-ipv4", "dual-stack-ipv6"],
)
def test_the_address_stays_while_the_service_has_it(
    rig: _Rig, address: str, answer: list[str]
) -> None:
    rig.dns(*answer)
    rig.start(address)
    assert _wait_for(lambda: len(rig.calls("getent")) >= 4)
    assert rig.calls("getent")[0] == f"getent ahosts {_HOST}."
    assert rig.calls("render") == rig.calls("nginx") == []


def test_dns_that_does_not_answer_changes_nothing(rig: _Rig) -> None:
    """The reason for the address: the DNS copy in use went away with its node."""
    rig.start("10.43.12.34")
    assert _wait_for(lambda: len(rig.calls("getent")) >= 4)
    assert rig.calls("render") == rig.calls("nginx") == []


def test_a_service_made_again_brings_the_name_back(rig: _Rig) -> None:
    rig.dns("10.43.12.3")
    rig.start("10.43.12.3")
    assert _wait_for(lambda: len(rig.calls("getent")) >= 2)
    (rig.state / "down").touch()
    # It begins like the old address and is another one all the same.
    rig.dns("10.43.12.34")
    # A reload that finds no nginx yet is tried again.
    assert _wait_for(lambda: len(rig.calls("nginx failed")) >= 2)
    (rig.state / "down").unlink()
    assert _wait_for(lambda: rig.calls("nginx -s") == ["nginx -s reload"])
    assert set(rig.calls("render")) == {f"render {_HOST}"}
    # From here nginx follows the name itself, so nothing is left to watch.
    seen = len(rig.calls("getent"))
    time.sleep(5 * _TICK)
    assert len(rig.calls("getent")) == seen
    assert rig.calls("nginx -s") == ["nginx -s reload"]


def test_nothing_is_watched_while_nginx_has_the_name(rig: _Rig) -> None:
    rig.dns("10.43.77.1")
    rig.start("")
    time.sleep(5 * _TICK)
    assert not rig.log.exists()
