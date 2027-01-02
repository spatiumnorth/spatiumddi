"""#6907: Redis has a password, and its Sentinels answer nobody without it.

The nodes, the copies and their Sentinels are the model of #6719, with what a password adds:
the pod of each copy names the Secret that has it, the supervisor may read what its role
names, and a Sentinel answers the question only after the right password.

What must hold: a copy that waits gets the new node as it does without a password; while the
supervisor is refused, the log says that and why, and never that Redis has no master; and the
password is in no line of the log.
"""

from __future__ import annotations

import base64
import io
import json
import re
import socket
import threading
from collections.abc import Iterator
from typing import Any

import pytest

from spatium_supervisor import appliance_state, k8s_api, redis_order

from .test_helmchartconfig_noop import _render_firstboot_control_values
from .test_redis_order_6719 import (
    FAILED,
    MOVED,
    NO_MASTER,
    NO_MASTER_YET,
    NS,
    REDIS,
    Cluster,
    Connection,
)

SECRET = REDIS
PASSWORD = b"not-for-the-log"
REFUSED = "supervisor.redis.sentinels_refuse"
QUESTION = b"SENTINEL GET-MASTER-ADDR-BY-NAME mymaster\r\n"


def _replies(asked: bytes, wants: bytes, answer: str) -> str:
    """What a Sentinel says to each command. One that wants no password was started before
    #2873, when only Redis itself had one."""
    said = ""
    auth = re.match(rb"\*2\r\n\$4\r\nAUTH\r\n\$(\d+)\r\n", asked)
    if auth:
        end = auth.end() + int(auth[1])
        password, asked = asked[auth.end() : end], asked[end + 2 :]
        if not wants:
            said = "-ERR AUTH <password> called without any password configured\r\n"
        elif password != wants:
            said = "-WRONGPASS invalid username-password pair or user is disabled.\r\n"
        else:
            said, wants = "+OK\r\n", b""
    assert asked == QUESTION
    return said + ("-NOAUTH Authentication required.\r\n" if wants else answer)


class Sentinel(Connection):
    def __init__(self, answer: str, wants: bytes) -> None:
        self.answer, self.wants, self.asked = answer, wants, b""

    def makefile(self, **_: Any) -> io.StringIO:
        return io.StringIO(_replies(self.asked, self.wants, self.answer))


class WithPassword(Cluster):
    def __init__(self) -> None:
        super().__init__()
        self.secret = SECRET  # the one that the pods name
        self.secrets = {SECRET: {"redis-password": PASSWORD}}
        self.role = {SECRET}  # what the supervisor may read
        self.wants: dict[int, bytes] = {}  # a Sentinel that was started with another password
        self.errors: list[str] = []

    def _statefulset(self) -> None:
        super()._statefulset()
        env: list[dict] = [{"name": "REDIS_STS", "value": REDIS}]
        if self.secret:
            ref = {"name": self.secret, "key": "redis-password"}
            env.append({"name": "REDIS_PASSWORD", "valueFrom": {"secretKeyRef": ref}})
        for pod in self.pods.values():
            pod["spec"]["initContainers"] = [{"name": "render-config", "env": env}]

    def connect(self, address: tuple[str, int], timeout: float) -> Connection:
        answer = super().connect(address, timeout).answer
        return Sentinel(answer, self.wants.get(self.asked[-1], PASSWORD))

    def request(self, method: str, path: str, **kw: Any):
        kind, _, name = path.rpartition("/")
        if kind != f"{NS}/secrets":
            return super().request(method, path, **kw)
        assert method == "GET"
        self.reads.append(path)
        data = {
            key: base64.b64encode(value).decode()
            for key, value in self.secrets.get(name, {}).items()
        }
        body = json.dumps({"data": data}).encode()
        if self.fails:
            return 500, body
        if name not in self.role:
            return 403, b"{}"
        return (200, body) if name in self.secrets else (404, b"{}")

    def error(self, event: str, **fields: Any) -> None:
        self.errors.append(event)
        self.warning(event, **fields)

    def waits(self) -> None:
        """The state of #6719, and a node is free again."""
        self.two_on_one()
        self.joins("member-9")

    def moved(self) -> bool:
        return self.on().get(2) == "member-9"


@pytest.fixture
def cluster(monkeypatch: pytest.MonkeyPatch) -> Iterator[WithPassword]:
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "appliance")
    monkeypatch.setattr(appliance_state, "is_control_plane_member", lambda: True)
    monkeypatch.setattr(redis_order, "_failure_logged", "")
    cluster = WithPassword()
    monkeypatch.setattr(k8s_api, "_request", cluster.request)
    monkeypatch.setattr(redis_order.socket, "create_connection", cluster.connect)
    cluster.forms("seed", "member-1", "member-2")
    yield cluster
    kept = f"{cluster.log} {redis_order._failure_logged}"
    for secret in (PASSWORD, base64.b64encode(PASSWORD)):
        assert secret.decode() not in kept


@pytest.mark.parametrize("secret", [SECRET, "my-redis"], ids=["generated", "existingSecret"])
def test_the_copy_that_waits_gets_the_new_node(cluster: WithPassword, secret: str) -> None:
    cluster.secret, cluster.role = secret, {secret}
    cluster.secrets = {secret: {"redis-password": PASSWORD}}
    cluster.waits()
    cluster.run(180)
    assert cluster.moved() and cluster.events == [MOVED]
    assert {path for path in cluster.reads if "secret" in path} == {f"{NS}/secrets/{secret}"}


def test_without_a_password_no_secret_is_read(cluster: WithPassword) -> None:
    cluster.secret, cluster.wants = "", dict.fromkeys(range(3), b"")
    cluster.waits()
    cluster.run(180)
    assert cluster.moved() and cluster.events == [MOVED]
    assert not [path for path in cluster.reads if "secret" in path]


@pytest.mark.parametrize("role", [{SECRET}, set()], ids=["may read it", "may not"])
def test_a_sentinel_from_before_2873_answers_all_the_same(cluster: WithPassword, role: set) -> None:
    cluster.role, cluster.wants = role, dict.fromkeys(range(3), b"")
    cluster.waits()
    cluster.run(180)
    assert cluster.moved() and cluster.events == [MOVED]


@pytest.mark.parametrize(
    ("state", "why"),
    [
        ({"role": set()}, f"the supervisor may not read the Secret {SECRET}"),
        ({"secrets": {}}, f"there is no Secret {SECRET}"),
        (
            {"secrets": {SECRET: {"password": PASSWORD}}},
            f"the Secret {SECRET} has no redis-password",
        ),
        (
            {"secrets": {SECRET: {"redis-password": b""}}},
            f"the Secret {SECRET} has no redis-password",
        ),
        (
            {"secrets": {SECRET: {"redis-password": b"new"}}},
            f"the Secret {SECRET} has another password",
        ),
        ({"secret": ""}, "the pod names no Secret"),
    ],
    ids=["old role", "no Secret", "another key", "an empty one", "changed since", "set by hand"],
)
def test_a_refusal_is_no_missing_master(cluster: WithPassword, state: dict, why: str) -> None:
    before = {name: vars(cluster)[name] for name in state}
    vars(cluster).update(state)
    cluster.waits()
    cluster.run(1500)
    assert cluster.deleted == []
    [(event, fields)] = cluster.log
    assert cluster.errors == [event] == [REFUSED]
    assert "docs/TROUBLESHOOTING.md" in fields.pop("reason")
    refusal = f"-NOAUTH Authentication required. ({why})"
    assert fields == {
        "copy": f"{REDIS}-2",
        "sentinels": {f"{REDIS}-0": refusal, f"{REDIS}-1": refusal},
    }
    # It asks again in every round, so it goes on as soon as that is mended.
    vars(cluster).update(before)
    cluster.run(60)
    assert cluster.moved() and cluster.events == [REFUSED, MOVED]


def test_one_answer_of_two_is_not_enough(cluster: WithPassword) -> None:
    cluster.wants = {0: b"another"}
    cluster.waits()
    cluster.run(1500)
    assert cluster.deleted == [] and cluster.events == [REFUSED]
    [(_, fields)] = cluster.log
    assert fields["sentinels"][f"{REDIS}-1"] == f"{REDIS}-0"


def test_what_changes_is_said_again(cluster: WithPassword) -> None:
    cluster.role = set()
    cluster.waits()
    cluster.run(120)
    cluster.role, cluster.secrets = {SECRET}, {}
    cluster.run(120)
    assert cluster.events == [REFUSED, REFUSED]
    # Now they answer, and each names itself.
    cluster.secrets, cluster.says = {SECRET: {"redis-password": PASSWORD}}, {0: 0, 1: 1}
    cluster.run(120)
    assert cluster.events == [REFUSED, REFUSED, NO_MASTER_YET]
    cluster.run(600)
    assert cluster.events == [REFUSED, REFUSED, NO_MASTER_YET, NO_MASTER]
    assert cluster.deleted == []


def test_a_failed_read_is_tried_again(cluster: WithPassword) -> None:
    cluster.waits()
    cluster.fails = "the Secret"
    cluster.run(300)
    assert cluster.deleted == []
    assert cluster.log == [(FAILED, {"error": f"Secret {SECRET}: kubeapi status 500"})]
    cluster.fails = ""
    cluster.run(60)
    assert cluster.moved()


@pytest.mark.parametrize("wants", [b'a b"\r\n$3 \xff', b"another"], ids=["right", "wrong"])
def test_over_a_real_connection(cluster: WithPassword, monkeypatch: Any, wants: bytes) -> None:
    """The whole password goes over as it is, whatever is in it."""
    password = b'a b"\r\n$3 \xff'
    cluster.secrets = {SECRET: {"redis-password": password}}
    monkeypatch.undo()
    monkeypatch.setattr(k8s_api, "_request", cluster.request)
    with socket.create_server(("127.0.0.1", 0)) as listener:
        monkeypatch.setattr(redis_order, "SENTINEL_PORT", listener.getsockname()[1])

        def sentinel() -> None:
            with listener.accept()[0] as peer:
                answer = f"*2\r\n$9\r\n{REDIS}-1.{REDIS}-headless\r\n$4\r\n6379\r\n"
                peer.sendall(_replies(peer.recv(200), wants, answer).encode())

        thread = threading.Thread(target=sentinel)
        thread.start()
        pod = cluster.pods[0] | {"status": {"podIP": "127.0.0.1"}}
        says = redis_order._sentinel_says(pod)
        thread.join(5)
    refused = f"-NOAUTH Authentication required. (the Secret {SECRET} has another password)"
    assert says == (f"{REDIS}-1" if wants == password else refused)


def test_first_boot_lets_the_supervisor_read_it() -> None:
    """The control plane's chart has the role, and makes it when Redis has a password."""
    redis = _render_firstboot_control_values()["redis"]
    assert redis["auth"] == {"supervisorRBAC": {"enabled": True}}
